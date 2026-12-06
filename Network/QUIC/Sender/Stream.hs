-- | Taking what the streams have queued as STREAM frames, as much as the
--   transport has room for.  The transport decides when and how much: it
--   pulls, and what it has no room for stays queued.
module Network.QUIC.Sender.Stream (
    StreamFrames (..),
    streamFrameMaxOverhead,
    takeStreamFrames,
) where

import Control.Concurrent (yield)
import qualified Data.ByteString as BS

import Network.QUIC.Connection
import Network.QUIC.Imports
import Network.QUIC.Stream
import Network.QUIC.Types

data StreamFrames = StreamFrames
    { sfFrames :: [Frame]
    , sfFinished :: [Stream]
    -- ^ The streams whose FIN is among the frames, to 'syncFinTx' once sent
    , sfCarried :: [Stream]
    -- ^ The streams the frames carry data of
    }

-- | Upper bound on what a stream frame takes on top of its data
streamFrameMaxOverhead :: Int
streamFrameMaxOverhead =
    sum
        [ 1 -- type
        , 8 -- stream ID
        , 8 -- offset
        , 2 -- length
        ]

-- | STREAM frames taking at most the given octets, or 'Nothing' if nothing
--   is queued.  Entries are merged into one frame where they follow on in
--   the same stream.  An entry too large for the room left stops the taking;
--   the first one is split instead, and the rest put back in its place.
takeStreamFrames :: Connection -> Int -> IO (Maybe StreamFrames)
takeStreamFrames conn budget = do
    mx <- peekLive
    case mx of
        Nothing -> return Nothing
        Just tx -> Just <$> first tx
  where
    first (TxStreamData s off dats len fin)
        | len + streamFrameMaxOverhead > budget = do
            let n = budget - streamFrameMaxOverhead
                (dats1, dats2) = splitData n dats
            replaceSendStreamQ conn $
                TxStreamData s (off + fromIntegral n) dats2 (len - n) fin
            return $ StreamFrames [StreamF (streamId s) off dats1 False] [] [s]
        | otherwise = do
            _ <- takeSendStreamQ conn
            fin' <- packFin conn s fin
            let frame = StreamF (streamId s) off dats fin'
                sb = if fin' then (s :) else id
            loop s frame (len + streamFrameMaxOverhead) id sb (s :)
    -- Giving the application a moment, so that what it is about to queue
    -- goes out in the same packet.
    peekMore = do
        mx <- tryPeekSendStreamQ conn
        case mx of
            Nothing -> yield >> peekLive
            Just _ -> dropReset mx
    peekLive = tryPeekSendStreamQ conn >>= dropReset
    -- RFC 9000 Sec 3.3: no STREAM frame for a stream in "Reset Sent", so
    -- what a reset stream has queued goes nowhere.
    dropReset mx = case mx of
        Just (TxStreamData s _ _ _ fin) -> do
            reset <- isTxStreamReset s
            if reset
                then do
                    _ <- takeSendStreamQ conn
                    when fin $ syncFinTx s
                    peekLive
                else return mx
        Nothing -> return mx
    loop
        :: Stream
        -> Frame
        -> Int
        -> ([Frame] -> [Frame])
        -> ([Stream] -> [Stream])
        -> ([Stream] -> [Stream])
        -> IO StreamFrames
    loop s frame total build sb cb = do
        mx <- peekMore
        case mx of
            Nothing -> done
            Just (TxStreamData s1 off1 dats1 len1 fin1) -> do
                -- Entries of the same stream are merged into one frame,
                -- any other stream needs a frame of its own.
                -- Merged only where it follows on.
                let sid = streamId s
                    sid1 = streamId s1
                    (off, dats) = case frame of
                        StreamF _ o d _ -> (o, d)
                        _ -> error "takeStreamFrames"
                    merged = sid == sid1 && off + fromIntegral (totalLen dats) == off1
                    cost
                        | merged = len1
                        | otherwise = len1 + streamFrameMaxOverhead
                    total1 = cost + total
                if total1 <= budget
                    then do
                        _ <- takeSendStreamQ conn -- cf peekMore
                        fin1' <- packFin conn s1 fin1 -- must be after takeSendStreamQ
                        let sb1 = if fin1' then sb . (s1 :) else sb
                        if merged
                            then do
                                let frame1 = StreamF sid off (dats ++ dats1) fin1'
                                loop s1 frame1 total1 build sb1 cb
                            else do
                                let frame1 = StreamF sid1 off1 dats1 fin1'
                                loop s1 frame1 total1 (build . (frame :)) sb1 (cb . (s1 :))
                    else done
      where
        done = return $ StreamFrames (build [frame]) (sb []) (cb [])

-- | Taking the FIN queued right after, if it is for the same stream.
packFin :: Connection -> Stream -> Bool -> IO Bool
packFin _ _ True = return True
packFin conn s False = do
    mx <- tryPeekSendStreamQ conn
    case mx of
        Just (TxStreamData s1 _ [] 0 True)
            | streamId s == streamId s1 -> do
                _ <- takeSendStreamQ conn
                return True
        _ -> return False

-- | Splitting data at the given octets, slicing one piece if it must.
splitData :: Int -> [ByteString] -> ([ByteString], [ByteString])
splitData _ [] = ([], [])
splitData n bbs@(b : bs)
    | n <= 0 = ([], bbs)
    | len <= n = let (xs, ys) = splitData (n - len) bs in (b : xs, ys)
    | otherwise = let (u, v) = BS.splitAt n b in ([u], v : bs)
  where
    len = BS.length b
