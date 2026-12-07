{-# LANGUAGE OverloadedStrings #-}

-- | QUIC as the transport of the stream layer.
module Network.QUIC.Connection.Transport (
    quicTransport,
) where

import qualified Control.Exception as E
import qualified Data.ByteString as BS

import Network.QUIC.Connection.Misc
import Network.QUIC.Connection.Queue
import Network.QUIC.Connection.State
import Network.QUIC.Connection.Timeout
import Network.QUIC.Connection.Types
import Network.QUIC.Connector
import Network.QUIC.Imports
import Network.QUIC.Parameters
import Network.QUIC.Recovery.Persistent (getPTO)
import Network.QUIC.Types
import qualified Network.Socket as NS

-- | The connection is the one being made: lazily, see 'newConnection'.
quicTransport :: Connection -> Transport
quicTransport ~conn =
    Transport
        { tSendControl = \frames -> sendStreamControl conn frames
        , tSendDatagram = \dat -> sendDatagramFrame conn dat
        , tIsClosed = isConnectionClosed conn
        , tKeepAlive = keepAlive conn
        , tAbort = abortConnection conn
        , tPing = sendFrames conn RTT1Level [Ping]
        , tSetNormalClose = setNormalClose conn
        , tSockAddrs = do
            mysa <- getPathSocket conn >>= NS.getSocketName
            peersa <- peerSockAddr <$> getPathInfo conn
            return (mysa, peersa)
        , tProbeTimeout = getPTO $ connLDCC conn
        }

-- | RFC 9000 Sec 12.4: frames of the stream layer go in 0-RTT or 1-RTT
--   packets only.  A server sends no 0-RTT.
sendStreamControl :: Connection -> [Frame] -> IO ()
sendStreamControl conn frames = do
    ready <- isConnection1RTTReady conn
    let lvl
            | ready || isServer conn = RTT1Level
            | otherwise = RTT0Level
    sendFrames conn lvl frames
    -- A new limit is sent twice, in case the first is lost while the peer
    -- waits for it.
    let limits = filter isLimit frames
    unless (null limits) $
        fire conn (Microseconds 50000) $
            sendFrames conn RTT1Level limits
  where
    isLimit MaxData{} = True
    isLimit MaxStreamData{} = True
    isLimit MaxStreams{} = True
    isLimit _ = False

sendDatagramFrame :: Connection -> ByteString -> IO ()
sendDatagramFrame conn dat = do
    -- Determine the send level from connection readiness state rather than
    -- the encryptionLevel TVar, which is not set to RTT0Level during 0-RTT.
    ready1rtt <- isConnection1RTTReady conn
    lvl <-
        if ready1rtt
            then return RTT1Level
            else do
                ready0rtt <- isConnection0RTTReady conn
                if ready0rtt
                    then return RTT0Level
                    else E.throwIO $ ConnectionIsClosed "Cannot send DATAGRAM"
    limitBytes <- maxDatagramFrameSize <$> getPeerParameters conn
    when (limitBytes == 0) $
        E.throwIO $
            ConnectionIsClosed "DATAGRAM not supported by peer"
    let frameOverhead = 1 + BS.length (encodeInt (fromIntegral $ BS.length dat))
    when (fromIntegral (BS.length dat + frameOverhead) > limitBytes) $
        E.throwIO $
            ConnectionIsClosed "DATAGRAM size violation"
    -- RFC 9221 Sec 5: a DATAGRAM frame cannot be split across packets.
    room <- subtract packetOverhead <$> getMaxPacketSize conn
    when (BS.length dat + frameOverhead > room) $
        E.throwIO $
            ConnectionIsClosed "DATAGRAM too large for a packet"
    let frame = Datagram False dat
    putOutput conn $ OutControl lvl [frame]
