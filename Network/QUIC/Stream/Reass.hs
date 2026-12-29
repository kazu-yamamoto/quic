{-# LANGUAGE MultiWayIf #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RecordWildCards #-}

module Network.QUIC.Stream.Reass (
    takeRecvStreamQwithSize,
    putRxStreamData,
    putRxCryptoData,
    FlowCntl (..),
    tryReassemble,
    reassCost,
    dropReass,
) where

import Control.Concurrent.STM
import Data.ByteString qualified as BS
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Sequence (Seq, ViewL (..), ViewR (..), viewl, viewr, (><), (|>))
import Data.Sequence qualified as Seq
import Network.Control (RxFlow (..))

import {-# SOURCE #-} Network.QUIC.Connection.Types (connReassCost, flowRx)
import Network.QUIC.Imports
import Network.QUIC.Stream.Misc
import Network.QUIC.Stream.Queue
import Network.QUIC.Stream.Types
import Network.QUIC.Types

----------------------------------------------------------------

getEndOfStream :: Stream -> IO Bool
getEndOfStream Stream{..} = readTVarIO $ endOfStream streamRecvQ

setEndOfStream :: Stream -> IO ()
setEndOfStream Stream{..} = atomically $ writeTVar (endOfStream streamRecvQ) True

readPendingData :: Stream -> IO (Maybe ByteString)
readPendingData Stream{..} = readTVarIO $ pendingData streamRecvQ

writePendingData :: Stream -> ByteString -> IO ()
writePendingData Stream{..} bs = atomically $ writeTVar (pendingData streamRecvQ) $ Just bs

clearPendingData :: Stream -> IO ()
clearPendingData Stream{..} = atomically $ writeTVar (pendingData streamRecvQ) Nothing

----------------------------------------------------------------

takeRecvStreamQwithSize
    :: Stream
    -> Int
    -- ^ Number of bytes to receive.
    -> IO ByteString
takeRecvStreamQwithSize strm siz0 = do
    eos <- getEndOfStream strm
    if eos
        then return ""
        else do
            mb <- readPendingData strm
            case mb of
                Nothing -> do
                    b0 <- takeRecvStreamQ strm
                    if b0 == ""
                        then do
                            setEndOfStream strm
                            return ""
                        else handleBytes b0
                Just b0 -> do
                    clearPendingData strm
                    handleBytes b0
  where
    handleBytes b0 =
        let len = BS.length b0
         in case len `compare` siz0 of
                LT -> tryRead (siz0 - len) (b0 :)
                EQ -> return b0
                GT -> do
                    let (b1, b2) = BS.splitAt siz0 b0
                    writePendingData strm b2
                    return b1
    tryRead siz build = do
        mb <- tryTakeRecvStreamQ strm
        case mb of
            Nothing -> return $ BS.concat $ build []
            Just b -> do
                if b == ""
                    then do
                        setEndOfStream strm
                        return $ BS.concat $ build []
                    else do
                        let len = BS.length b
                        case len `compare` siz of
                            LT -> tryRead (siz - len) (build . (b :))
                            EQ -> return $ BS.concat $ build [b]
                            GT -> do
                                let (b1, b2) = BS.splitAt siz b
                                writePendingData strm b2
                                return $ BS.concat $ build [b1]

----------------------------------------------------------------
----------------------------------------------------------------

data FlowCntl
    = -- | Past the octets the peer is allowed to have outstanding.
      OverLimit
    | -- | Past what we will hold out of order, as 'reassCost' charges it.
      TooFragmented
    | -- | Nothing that had not been delivered or held already.
      Duplicated
    | -- | Taken, with the number of octets which are new.
      Reassembled Int
    deriving (Eq, Show)

putRxStreamData :: Stream -> RxStreamData -> IO FlowCntl
putRxStreamData s rx@(RxStreamData _ off len _) = do
    lim <- getRxMaxStreamData s
    if fromIntegral len + off > lim
        then return OverLimit
        else do
            let conn = streamConnection s
            win <- rxfBufSize <$> readIORef (streamFlowRx s)
            cwin <- rxfBufSize <$> readIORef (flowRx conn)
            tryReassemble
                (capOf win)
                (Just (connReassCost conn, capOf cwin))
                s
                rx
                put
                putFin
  where
    capOf w = reassWindowFactor * fromIntegral w
    put "" = return ()
    put d = do
        addRxStreamData s $ len64 d
        putRecvStreamQ s d
    putFin = putRecvStreamQ s ""

-- | Feed a CRYPTO frame to the reassembly of its stream, refusing anything
--   that would leave us holding more than @lim@ octets past the point the
--   stream has reached in order.
--
-- CRYPTO frames sit outside the flow control that bounds stream data -- they
-- have to, since they carry the handshake that settles those limits -- so
-- this is the only thing standing between a peer and an unbounded pile of
-- fragments at scattered offsets.  Bounding the window bounds the pile: every
-- fragment we keep lies within it.
putRxCryptoData
    :: Stream -> Int -> RxStreamData -> (StreamData -> IO ()) -> IO FlowCntl
putRxCryptoData s lim rx@(RxStreamData _ off len _) put = do
    StreamState off0 _ <- readIORef $ streamStateRx s
    if off + fromIntegral len > off0 + fromIntegral lim
        then return OverLimit
        else tryReassemble (reassWindowFactor * lim) Nothing s rx put (return ())

-- | Take the octets of a frame which are neither delivered nor held,
--   deliver whatever that makes contiguous, and say how many were new.
--
-- What is held is kept disjoint, so a copy sent again with other boundaries
-- -- a retransmission, or a CRYPTO flight repacketized after a PTO -- adds
-- exactly what it brings.  It is also kept joined, so the fragments held
-- are the gaps, however many frames filled them.
--
-- What it holds may cost at most @cap@, and, with a connection's total and
-- its cap, the total may not go past that either.
tryReassemble
    :: Int
    -> Maybe (IORef Int, Int)
    -> Stream
    -> RxStreamData
    -> (StreamData -> IO ())
    -> IO ()
    -> IO FlowCntl
tryReassemble cap mtotal Stream{..} (RxStreamData dat off len fin) put putFin = do
    StreamState off0 fin0 <- readIORef streamStateRx
    r0@(Reass held mfin bytes _) <- readIORef streamReass
    -- What is behind the point reached, which is at most all of it.
    let behind = fromIntegral $ min (len64 dat) $ max 0 (off0 - off)
        new = uncovered held (max off off0) $ BS.drop behind dat
        newLen = sum $ map (BS.length . snd) new
        -- 'streamFin' is set by the first FIN, or when we stop receiving.
        finNew = fin && not fin0
        mfin1 = if finNew then Just (off + fromIntegral len) else mfin
        (ready, held1, off1)
            -- In order with nothing held, the common case: no Map at all.
            | Map.null held && off == off0 =
                ([dat | not (BS.null dat)], held, off0 + len64 dat)
            | otherwise = deliverable off0 $ foldr (uncurry insertFrag) held new
        done = mfin1 == Just off1
        r1 =
            r0
                { reassFrags = held1
                , reassFin = if done then Nothing else mfin1
                , reassBytes = bytes + newLen - sum (map BS.length ready)
                }
        delta = reassCost r1 - reassCost r0
    total0 <- maybe (return 0) (readIORef . fst) mtotal
    if
        | newLen == 0 && not finNew -> return Duplicated
        | reassCost r1 > cap -> return TooFragmented
        | Just (_, tcap) <- mtotal
        , delta > 0 && total0 + delta > tcap ->
            return TooFragmented
        | otherwise -> do
            -- Against 'dropReass' from the application's thread: once the
            -- stream is gone, what it holds is not counted any more.
            counted <- atomicModifyIORef' streamReass $ \cur ->
                if reassGone cur then (cur, False) else (r1, True)
            case mtotal of
                Just (total, _) | counted && delta /= 0 -> atomicModifyIORef'' total (+ delta)
                _ -> return ()
            atomicModifyIORef'' streamStateRx $ \(StreamState _ f) ->
                StreamState off1 (f || fin)
            mapM_ put ready
            when done putFin
            return $ Reassembled newLen

-- | What holding the fragments costs: their octets, and 'reassFragmentCost'
--   for each.
reassCost :: Reass -> Int
reassCost r = reassBytes r + reassFragmentCost * Map.size (reassFrags r)

-- | Forget what a stream holds, and take it out of the connection's total.
dropReass :: Stream -> IO ()
dropReass Stream{..} = do
    c <- atomicModifyIORef' streamReass $ \r ->
        (emptyReass{reassGone = True}, if reassGone r then 0 else reassCost r)
    when (c > 0) $
        atomicModifyIORef'' (connReassCost streamConnection) (subtract c)

-- | The parts of the octets at an offset which no held fragment covers.
uncovered :: Map Offset Frag -> Offset -> StreamData -> [(Offset, StreamData)]
uncovered held = go
  where
    go s d
        | BS.null d = []
        | Just (_, Frag e _) <- Map.lookupLE s held
        , e > s =
            -- Less than the held fragment, so an Int.
            go e $ BS.drop (fromIntegral (e - s)) d
        | Just (k, _) <- Map.lookupGT s held
        , k < s + len64 d =
            let (d1, d2) = BS.splitAt (fromIntegral (k - s)) d in (s, d1) : go k d2
        | otherwise = [(s, d)]

-- | Hold octets no fragment covers, joined to the fragments they touch.
insertFrag :: Offset -> StreamData -> Map Offset Frag -> Map Offset Frag
insertFrag s d m0 = Map.insert s1 (Frag e2 ds2) m2
  where
    e = s + len64 d
    (s1, ds1) = case Map.lookupLT s m0 of
        Just (k, Frag e0 ds) | e0 == s -> (k, joinChunks ds $ Seq.singleton d)
        _ -> (s, Seq.singleton d)
    (e2, ds2, m2) = case Map.lookup e m0 of
        Just (Frag e' ds) -> (e', joinChunks ds1 ds, Map.delete e m0)
        Nothing -> (e, ds1, m0)

-- | Two sequences of chunks one after the other, copying the two that meet
--   into one if both are small.  A large one is never copied again, or each
--   octet after a held block would cost a copy of the block.
joinChunks :: Seq StreamData -> Seq StreamData -> Seq StreamData
joinChunks xs ys = case (viewr xs, viewl ys) of
    (xs' :> x, y :< ys')
        | BS.length x < minReassChunk && BS.length y < minReassChunk ->
            (xs' |> (x <> y)) >< ys'
    _ -> xs >< ys

-- | The fragment which starts at an offset, if any: being joined to all it
--   touches, it is all that can be delivered.
deliverable
    :: Offset -> Map Offset Frag -> ([StreamData], Map Offset Frag, Offset)
deliverable o m = case Map.minViewWithKey m of
    Just ((k, Frag e ds), m') | k == o -> (toList ds, m', e)
    _ -> ([], m, o)

len64 :: StreamData -> Offset
len64 = fromIntegral . BS.length
