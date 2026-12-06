-- | The streams of CRYPTO frames, one for each packet number space.
--   QUIC's own, kept apart from the streams of the stream layer.
module Network.QUIC.Connection.CryptoStream (
    setupCryptoStreams,
    clearCryptoStream,
    getCryptoStream,
) where

import Control.Concurrent.STM

import Network.QUIC.Connection.Types
import Network.QUIC.Stream
import Network.QUIC.Types

setupCryptoStreams :: Connection -> IO ()
setupCryptoStreams conn = do
    stbl <- insertCryptoStreams (connSession conn) emptyStreamTable
    atomically $ writeTVar (connCryptoStreams conn) stbl

clearCryptoStream :: Connection -> EncryptionLevel -> IO ()
clearCryptoStream conn lvl =
    atomically $ modifyTVar' (connCryptoStreams conn) $ deleteCryptoStream lvl

getCryptoStream :: Connection -> EncryptionLevel -> IO (Maybe Stream)
getCryptoStream conn lvl =
    lookupCryptoStream lvl <$> readTVarIO (connCryptoStreams conn)

----------------------------------------------------------------

initialCryptoStreamId, handshakeCryptoStreamId, rtt1CryptoStreamId :: StreamId
initialCryptoStreamId = -1
handshakeCryptoStreamId = -2
rtt1CryptoStreamId = -3

toCryptoStreamId :: EncryptionLevel -> StreamId
toCryptoStreamId InitialLevel = initialCryptoStreamId
-- This is to generate an error packet of CRYPTO in 0-RTT
toCryptoStreamId RTT0Level = rtt1CryptoStreamId
toCryptoStreamId HandshakeLevel = handshakeCryptoStreamId
toCryptoStreamId RTT1Level = rtt1CryptoStreamId

----------------------------------------------------------------

insertCryptoStreams :: Session -> StreamTable -> IO StreamTable
insertCryptoStreams conn stbl = do
    strm1 <- newStream conn initialCryptoStreamId 0 0
    strm2 <- newStream conn handshakeCryptoStreamId 0 0
    strm3 <- newStream conn rtt1CryptoStreamId 0 0
    return $
        insertStream initialCryptoStreamId strm1 $
            insertStream handshakeCryptoStreamId strm2 $
                insertStream rtt1CryptoStreamId strm3 stbl

deleteCryptoStream :: EncryptionLevel -> StreamTable -> StreamTable
deleteCryptoStream InitialLevel = deleteStream initialCryptoStreamId
deleteCryptoStream RTT0Level = deleteStream rtt1CryptoStreamId
deleteCryptoStream HandshakeLevel = deleteStream handshakeCryptoStreamId
deleteCryptoStream RTT1Level = deleteStream rtt1CryptoStreamId

----------------------------------------------------------------

lookupCryptoStream :: EncryptionLevel -> StreamTable -> Maybe Stream
lookupCryptoStream lvl stbl = lookupStream sid stbl
  where
    sid = toCryptoStreamId lvl
