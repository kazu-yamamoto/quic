{-# LANGUAGE MultiWayIf #-}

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
--   the same stream.  An entry too large for the room left is split, and
--   the rest put back in its place, unless the room is too small to bother.
takeStreamFrames :: HasSession c => c -> Int -> IO (Maybe StreamFrames)
takeStreamFrames conn budget = go id Nothing [] 0
  where
    -- The frames done, the one being filled, the streams whose FIN is among
    -- them, and the octets they take.
    go
        :: ([Piece] -> [Piece])
        -> Maybe Piece
        -> [Stream]
        -> Int
        -> IO (Maybe StreamFrames)
    go done mcur fins total = do
        mx <- if isNothing mcur then peekLive else peekMore
        case mx of
            Nothing -> return $ result done mcur fins
            Just (TxStreamData s off dats len fin) -> do
                let merged = case mcur of
                        Just (Piece s0 off0 dats0 _) ->
                            streamId s0 == streamId s
                                && off0 + fromIntegral (totalLen dats0) == off
                        Nothing -> False
                    overhead = if merged then 0 else streamFrameMaxOverhead
                    room = budget - total - overhead
                    -- Where what is taken of this entry goes.
                    add dats' fin' = case mcur of
                        Just (Piece s0 off0 dats0 _)
                            | merged -> (done, Piece s0 off0 (dats0 ++ dats') fin')
                        Just cur -> (done . (cur :), Piece s off dats' fin')
                        Nothing -> (done, Piece s off dats' fin')
                if
                    | len <= room -> do
                        _ <- takeSendStreamQ conn -- cf peekMore
                        fin' <- packFin conn s fin -- must be after takeSendStreamQ
                        let fins' = if fin' then s : fins else fins
                            (done', cur) = add dats fin'
                        go done' (Just cur) fins' (total + overhead + len)
                    | room >= minPiece || isNothing mcur && room > 0 -> do
                        let (dats1, dats2) = splitData room dats
                            (done', cur) = add dats1 False
                        replaceSendStreamQ conn $
                            TxStreamData s (off + fromIntegral room) dats2 (len - room) fin
                        return $ result done' (Just cur) fins
                    | otherwise -> return $ result done mcur fins
    result _ Nothing _ = Nothing
    result done (Just cur) fins =
        let pieces = done [cur]
         in Just $
                StreamFrames
                    { sfFrames = [StreamF (streamId s) off dats fin | Piece s off dats fin <- pieces]
                    , sfFinished = fins
                    , sfCarried = [s | Piece s _ _ _ <- pieces]
                    }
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

-- | A STREAM frame being filled: its stream, offset, data and FIN.
data Piece = Piece Stream Offset [StreamData] Bool

-- | Below this, the room left in a packet is not worth a piece of an entry.
minPiece :: Int
minPiece = 32

-- | Taking the FIN queued right after, if it is for the same stream.
packFin :: HasSession c => c -> Stream -> Bool -> IO Bool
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
