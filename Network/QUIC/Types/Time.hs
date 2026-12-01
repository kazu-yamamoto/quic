{-# LANGUAGE GeneralizedNewtypeDeriving #-}

module Network.QUIC.Types.Time (
    Milliseconds (..),
    Microseconds (..),
    milliToMicro,
    microToMilli,
    TimeMicrosecond (..),
    timeMicrosecond0,
    getTimeMicrosecond,
    getElapsedTimeMicrosecond,
    elapsedTimeMicrosecond,
    getTimeoutInMicrosecond,
    getPastTimeMicrosecond,
    getFutureTimeMicrosecond,
    addMicroseconds,
    toDelay,
) where

import GHC.Clock (getMonotonicTimeNSec)

import Network.QUIC.Imports

----------------------------------------------------------------

newtype Milliseconds = Milliseconds Int64 deriving (Eq, Ord, Num, Bits)
newtype Microseconds = Microseconds Int64 deriving (Eq, Ord, Num, Bits)

instance Show Milliseconds where
    show (Milliseconds n) = show n

instance Show Microseconds where
    show (Microseconds n) = show n

{-# INLINE milliToMicro #-}
milliToMicro :: Milliseconds -> Microseconds
milliToMicro (Milliseconds n) = Microseconds (min n (maxBound `div` 1000) * 1000)

microToMilli :: Microseconds -> Milliseconds
microToMilli (Microseconds n) = Milliseconds (n `div` 1000)

----------------------------------------------------------------

-- | A point in time, in microseconds of a monotonic clock: the wall clock
--   can be set back or forward, and timers on it with it.
newtype TimeMicrosecond = TimeMicrosecond Int64 deriving (Eq, Ord, Show)

timeMicrosecond0 :: TimeMicrosecond
timeMicrosecond0 = TimeMicrosecond 0

----------------------------------------------------------------

getTimeMicrosecond :: IO TimeMicrosecond
getTimeMicrosecond = TimeMicrosecond . fromIntegral . (`div` 1000) <$> getMonotonicTimeNSec

----------------------------------------------------------------

getElapsedTimeMicrosecond :: TimeMicrosecond -> IO Microseconds
getElapsedTimeMicrosecond base = do
    c <- getTimeMicrosecond
    return $ elapsedTimeMicrosecond c base

elapsedTimeMicrosecond :: TimeMicrosecond -> TimeMicrosecond -> Microseconds
elapsedTimeMicrosecond (TimeMicrosecond c) (TimeMicrosecond base) = Microseconds (c - base)

getTimeoutInMicrosecond :: TimeMicrosecond -> IO Microseconds
getTimeoutInMicrosecond tmout = do
    c <- getTimeMicrosecond
    return $ elapsedTimeMicrosecond tmout c

----------------------------------------------------------------

getPastTimeMicrosecond :: Microseconds -> IO TimeMicrosecond
getPastTimeMicrosecond us = (`addMicroseconds` negate us) <$> getTimeMicrosecond

getFutureTimeMicrosecond :: Microseconds -> IO TimeMicrosecond
getFutureTimeMicrosecond us = (`addMicroseconds` us) <$> getTimeMicrosecond

addMicroseconds :: TimeMicrosecond -> Microseconds -> TimeMicrosecond
addMicroseconds (TimeMicrosecond t) (Microseconds n) = TimeMicrosecond (t + n)

-- | For 'threadDelay' and 'registerDelay', which take an 'Int': past
--   what it holds, as long as it can.
toDelay :: Microseconds -> Int
toDelay (Microseconds n) = fromIntegral $ max 0 $ min n $ fromIntegral (maxBound :: Int)
