{-# LANGUAGE RecordWildCards #-}

module Network.QUIC.Recovery.Utils (
    retransmit,
    sendPing,
    mergeLostCandidates,
    mergeLostCandidatesAndClear,
    peerCompletedAddressValidation,
    antiDeadlockLevel,
    countAckEli,
    inFlightBytes,
    isCounted,
    addInFlight,
    removeInFlight,
    inCongestionRecovery,
    delay,
) where

import Control.Concurrent
import Control.Concurrent.STM
import Data.Sequence (Seq, ViewL (..), (<|))
import Data.Sequence qualified as Seq

import Network.QUIC.Connector
import Network.QUIC.Imports
import Network.QUIC.Recovery.Types
import Network.QUIC.Types

----------------------------------------------------------------

-- | Resending the ack-eliciting packets lost.  Lost ACK-only packets need
--   nothing: a PING for them used to send a probe outside the congestion
--   window and resend a packet that was not lost.
retransmit :: LDCC -> Seq SentPacket -> IO ()
retransmit ldcc lostPackets = mapM_ put packetsToBeResent
  where
    packetsToBeResent = Seq.filter spAckEliciting lostPackets
    put spkt = putRetrans ldcc (spPlainPacket spkt) (spStreamResets spkt)

----------------------------------------------------------------

sendPing :: LDCC -> EncryptionLevel -> IO ()
sendPing LDCC{..} lvl = do
    now <- getTimeMicrosecond
    atomicModifyIORef'' (lossDetection ! lvl) $ \ld ->
        ld
            { timeOfLastAckElicitingPacket = now
            }
    atomically $ writeTVar ptoPing $ Just lvl

----------------------------------------------------------------

mergeLostCandidates :: LDCC -> Seq SentPacket -> IO ()
mergeLostCandidates LDCC{..} lostPackets = atomically $ do
    SentPackets old <- readTVar lostCandidates
    let new = merge old lostPackets
    writeTVar lostCandidates $ SentPackets new

mergeLostCandidatesAndClear :: LDCC -> Seq SentPacket -> IO (Seq SentPacket)
mergeLostCandidatesAndClear LDCC{..} lostPackets = atomically $ do
    SentPackets old <- readTVar lostCandidates
    writeTVar lostCandidates emptySentPackets
    return $ merge old lostPackets

merge :: Seq SentPacket -> Seq SentPacket -> Seq SentPacket
merge s1 s2 = case Seq.viewl s1 of
    EmptyL -> s2
    x :< s1' -> case Seq.viewl s2 of
        EmptyL -> s1
        y :< s2'
            | spPacketNumber x < spPacketNumber y -> x <| merge s1' s2
            | otherwise -> y <| merge s1 s2'

----------------------------------------------------------------

-- Sec 6.2.1. Computing PTO
-- "That is, a client does not reset the PTO backoff factor on
--  receiving acknowledgements until it receives a HANDSHAKE_DONE
--  frame or an acknowledgement for one of its Handshake or 1-RTT
--  packets."
peerCompletedAddressValidation :: LDCC -> IO Bool
-- For servers: assume clients validate the server's address implicitly.
peerCompletedAddressValidation ldcc
    | isServer ldcc = return True
-- For clients: a Handshake ACK or the confirmed handshake (RFC 9002 A.8).
peerCompletedAddressValidation ldcc@LDCC{..} = do
    confirmed <- isConnectionEstablished ldcc
    if confirmed
        then return True
        else (>= 0) . largestAckedPacket <$> readIORef (lossDetection ! HandshakeLevel)

-- | The level of an anti-deadlock probe: Handshake if its keys are
-- available, Initial otherwise (RFC 9002 A.8).
antiDeadlockLevel :: LDCC -> IO EncryptionLevel
antiDeadlockLevel ldcc = do
    lvl <- getEncryptionLevel ldcc
    return $ if lvl >= HandshakeLevel then HandshakeLevel else InitialLevel

----------------------------------------------------------------

countAckEli :: SentPacket -> Int
countAckEli sentPacket
    | spAckEliciting sentPacket = 1
    | otherwise = 0

-- | RFC 9002 section 2: "Packets are considered in flight when they are
-- ack-eliciting or contain a PADDING frame".
--
-- Which is what 'inFlight' on a frame already says -- everything but ACK and
-- the two CONNECTION_CLOSEs -- so a packet is in flight when any frame in it
-- is.  That predicate has been sitting in Types.Frame unused.
--
-- Both places that move bytesInFlight ask this, and they ask it of the same
-- SentPacket: the one in the sent-packet database, padding included, since
-- padding is added before 'onPacketSent' stores it.  So the two answers
-- cannot disagree and the count cannot drift.
inFlightBytes :: SentPacket -> Int
inFlightBytes sentPacket
    | any inFlight $ plainFrames plain = spSentBytes sentPacket
    | otherwise = 0
  where
    PlainPacket _ plain = spPlainPacket sentPacket

----------------------------------------------------------------

-- | Whether the congestion controller is of the path the packet went on
--   (RFC 9000 Sec 9.4), and not of a later one.
isCounted :: CC -> SentPacket -> Bool
isCounted cc sentPacket = spPath sentPacket >= ccPath cc

addInFlight :: CC -> SentPacket -> CC
addInFlight = moveInFlight 1

removeInFlight :: CC -> SentPacket -> CC
removeInFlight = moveInFlight (-1)

-- | 'numOfAckEliciting' is of all the paths: the timer is to detect the
--   loss of what went on an earlier one too.
moveInFlight :: Int -> CC -> SentPacket -> CC
moveInFlight sign cc sentPacket =
    cc
        { bytesInFlight = bytesInFlight cc + counted
        , newestPathBytes = newestPathBytes cc + newest
        , numOfAckEliciting = numOfAckEliciting cc + sign * countAckEli sentPacket
        }
  where
    bytes = sign * inFlightBytes sentPacket
    counted = if isCounted cc sentPacket then bytes else 0
    newest = if spPath sentPacket == newestPath cc then bytes else 0

----------------------------------------------------------------

inCongestionRecovery :: TimeMicrosecond -> Maybe TimeMicrosecond -> Bool
inCongestionRecovery _ Nothing = False
inCongestionRecovery sentTime (Just crst) = sentTime <= crst

----------------------------------------------------------------

delay :: Microseconds -> IO ()
delay us = threadDelay $ toDelay us
