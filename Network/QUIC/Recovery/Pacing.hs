{-# LANGUAGE RecordWildCards #-}

-- | RFC 9002 Sec 7.7: packets in flight are paced with a leaky bucket.
module Network.QUIC.Recovery.Pacing (
    pacingRoom,
    pacingDelay,
    pacingWaited,
    pacingSent,
) where

import Control.Concurrent.STM

import Network.QUIC.Imports
import Network.QUIC.Recovery.Types
import Network.QUIC.Types

-- | What may be sent now, in octets, for packets of the given size.
pacingRoom :: LDCC -> Int -> TimeMicrosecond -> IO Int
pacingRoom ldcc@LDCC{..} pktSiz now = do
    mrate <- getRate ldcc pktSiz
    case mrate of
        Nothing -> do
            writeIORef pacer $ Pacer (kBurstPackets * pktSiz) now
            return maxBound
        Just rate -> atomicModifyIORef' pacer $ \p@Pacer{..} ->
            -- What was gained while waiting may be more than the burst.
            let filled = min (burst rate pktSiz) $ gained rate p now
                room = max pacerRoom filled
             in (Pacer room now, room)

-- | How long to wait for the room of one packet.
pacingDelay :: LDCC -> Int -> TimeMicrosecond -> IO (Maybe Microseconds)
pacingDelay ldcc pktSiz now = do
    room <- pacingRoom ldcc pktSiz now
    if room >= pktSiz
        then return Nothing
        else do
            mrate <- getRate ldcc pktSiz
            return $ timeFor (pktSiz - room) <$> mrate

-- | The wait is over.  A timer may be far later than asked for, 18 ms on
--   Windows: all the time is counted, or the rate would not be kept.
pacingWaited :: LDCC -> Int -> TimeMicrosecond -> IO ()
pacingWaited ldcc@LDCC{..} pktSiz now = do
    mrate <- getRate ldcc pktSiz
    case mrate of
        Nothing -> return ()
        Just rate@(Rate cwnd _) -> atomicModifyIORef'' pacer $ \p ->
            Pacer (min cwnd $ gained rate p now) now

pacingSent :: LDCC -> Int -> IO ()
pacingSent LDCC{..} bytes =
    atomicModifyIORef'' pacer $ \p -> p{pacerRoom = pacerRoom p - bytes}

----------------------------------------------------------------

-- | 1.25 times the congestion window per smoothed RTT.
data Rate = Rate Int Microseconds

-- | 'Nothing' if not to be paced: without an RTT sample, or with a window
--   no larger than a burst.
getRate :: LDCC -> Int -> IO (Maybe Rate)
getRate LDCC{..} pktSiz = do
    RTT{..} <- readIORef recoveryRTT
    CC{..} <- readTVarIO recoveryCC
    let rate = Rate congestionWindow $ max 1 smoothedRTT
        paced = latestRTT /= Microseconds 0 && congestionWindow > burst rate pktSiz
    return $ if paced then Just rate else Nothing

-- | The initial window RFC 9002 recommends.
kBurstPackets :: Int
kBurstPackets = 10

-- | Timers are 1 ms or so apart at best: at a high rate, 2 ms of it.
burst :: Rate -> Int -> Int
burst rate pktSiz = max (kBurstPackets * pktSiz) $ gain rate $ Microseconds 2000

gained :: Rate -> Pacer -> TimeMicrosecond -> Int
gained rate Pacer{..} now =
    pacerRoom + gain rate (elapsedTimeMicrosecond now pacerTime)

-- | No longer than a second, not to overflow.
gain :: Rate -> Microseconds -> Int
gain (Rate cwnd (Microseconds rtt)) (Microseconds us) =
    fromIntegral $ (fromIntegral cwnd * 5 * max 0 (min 1000000 us)) `div` (4 * rtt)

timeFor :: Int -> Rate -> Microseconds
timeFor bytes (Rate cwnd (Microseconds rtt)) =
    Microseconds $ (4 * rtt * fromIntegral bytes) `div` (5 * fromIntegral cwnd) + 1
