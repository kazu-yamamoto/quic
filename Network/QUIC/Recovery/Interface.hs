{-# LANGUAGE RecordWildCards #-}

module Network.QUIC.Recovery.Interface (
    checkWindowOpenSTM,
    windowRoomSTM,
    takePingSTM,
    isEmptyPingSTM,
    speedup,
    resender,
) where

import Control.Concurrent.STM
import qualified Data.Sequence as Seq
import System.Log.FastLogger (LogStr)

import Network.QUIC.Imports
import Network.QUIC.Qlog
import Network.QUIC.Recovery.Misc
import Network.QUIC.Recovery.Release
import Network.QUIC.Recovery.Timer
import Network.QUIC.Recovery.Types
import Network.QUIC.Recovery.Utils
import Network.QUIC.Types

checkWindowOpenSTM :: LDCC -> Int -> STM ()
checkWindowOpenSTM LDCC{..} siz = do
    CC{..} <- readTVar recoveryCC
    check (siz <= congestionWindow - bytesInFlight)

-- | What the congestion window has room for, in octets.
windowRoomSTM :: LDCC -> STM Int
windowRoomSTM LDCC{..} = do
    CC{..} <- readTVar recoveryCC
    return $ congestionWindow - bytesInFlight

isEmptyPingSTM :: LDCC -> STM Bool
isEmptyPingSTM LDCC{..} = isNothing <$> readTVar ptoPing

takePingSTM :: LDCC -> STM EncryptionLevel
takePingSTM LDCC{..} = do
    mx <- readTVar ptoPing
    check $ isJust mx
    writeTVar ptoPing Nothing
    return $ fromJust mx

speedup :: LDCC -> EncryptionLevel -> LogStr -> IO ()
speedup ldcc@LDCC{..} lvl desc = do
    setSpeedingUp ldcc
    qlogDebug ldcc $ Debug desc
    packets <- atomicModifyIORef' (sentPackets ! lvl) $
        \(SentPackets db) -> (emptySentPackets, db)
    -- don't clear PeerPacketNumbers.
    unless (null packets) $ do
        onPacketsLost ldcc packets
        retransmit ldcc packets
        -- Nothing to resend: a PING, to hurry the peer along all the same.
        unless (any spAckEliciting packets) $ sendPing ldcc lvl
        setLossDetectionTimer ldcc

-- | Returning once @stop@ does.
resender :: STM () -> LDCC -> IO ()
resender stop ldcc@LDCC{..} = loop
  where
    loop = do
        lost <-
            atomically $
                ( do
                    lostPackets <- readTVar lostCandidates
                    check (lostPackets /= emptySentPackets)
                    return True
                )
                    `orElse` (False <$ stop)
        when lost $ do
            resend
            loop
    resend = do
        delay $ Microseconds 10000 -- fixme
        packets <- atomically $ do
            SentPackets pkts <- readTVar lostCandidates
            writeTVar lostCandidates emptySentPackets
            return pkts
        when (packets /= Seq.empty) $ do
            onPacketsLost ldcc packets
            retransmit ldcc packets
