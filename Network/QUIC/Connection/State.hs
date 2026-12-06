{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RecordWildCards #-}
{-# LANGUAGE ViewPatterns #-}

module Network.QUIC.Connection.State (
    setConnection0RTTReady,
    isConnection0RTTReady,
    isConnection1RTTReady,
    setConnection1RTTReady,
    isConnectionEstablished,
    setConnectionEstablished,
    setConnectionEstablishedOnce,
    isConnectionClosed,
    setConnectionClosed,
    wait0RTTReady,
    wait1RTTReady,
    waitEstablished,
    wait0RTTReadySTM,
    wait1RTTReadySTM,
    waitEstablishedSTM,
    wait0RTTReadyWith,
    wait1RTTReadyWith,
    waitEstablishedWith,
    readConnectionFlowTx,
    addTxData,
    setTxMaxData,
    resetTxMaxData,
    getRxMaxData,
    updateFlowRx,
    checkRxMaxData,
    addTxBytes,
    getTxBytes,
    addRxBytes,
    getRxBytes,
    addPathTxBytes,
    addPathRxBytes,
    setAddressValidated,
    PathWait (..),
    waitAntiAmplificationFree,
    checkAntiAmplificationFree,
    antiAmplificationRoom,
) where

import Control.Concurrent.STM
import Network.Control

import Network.QUIC.Connection.Types
import Network.QUIC.Connector
import Network.QUIC.Imports
import Network.QUIC.Recovery
import Network.QUIC.Types (QUICException (..))

----------------------------------------------------------------

setConnectionState :: Connection -> ConnectionState -> IO ()
setConnectionState Connection{..} st =
    atomically $ writeTVar (connectionState connState) st

setConnection0RTTReady :: Connection -> IO ()
setConnection0RTTReady conn = setConnectionState conn ReadyFor0RTT

setConnection1RTTReady :: Connection -> IO ()
setConnection1RTTReady conn = do
    setConnectionState conn ReadyFor1RTT
    writeIORef (shared1RTTReady $ shared conn) True

setConnectionEstablished :: Connection -> IO ()
setConnectionEstablished conn = setConnectionState conn Established

-- | 'True' if the connection was not 'Established' yet, and now is.
setConnectionEstablishedOnce :: Connection -> IO Bool
setConnectionEstablishedOnce Connection{..} = atomically $ do
    st <- readTVar $ connectionState connState
    if st < Established
        then writeTVar (connectionState connState) Established >> return True
        else return False

setConnectionClosed :: Connection -> IO ()
setConnectionClosed conn = setConnectionState conn Closed

----------------------------------------------------------------

isConnection0RTTReady :: Connection -> IO Bool
isConnection0RTTReady Connection{..} = atomically $ do
    st <- readTVar $ connectionState connState
    return (st >= ReadyFor0RTT && st /= Closed)

isConnection1RTTReady :: Connection -> IO Bool
isConnection1RTTReady Connection{..} = atomically $ do
    st <- readTVar $ connectionState connState
    return (st >= ReadyFor1RTT && st /= Closed)

isConnectionClosed :: Connection -> IO Bool
isConnectionClosed Connection{..} = atomically $ do
    st <- readTVar $ connectionState connState
    return (st == Closed)

----------------------------------------------------------------

-- | Waiting until 0-RTT data can be sent.
wait0RTTReady :: Connection -> IO ()
wait0RTTReady = atomically . wait0RTTReadySTM

-- | Waiting until 1-RTT data can be sent.
wait1RTTReady :: Connection -> IO ()
wait1RTTReady = atomically . wait1RTTReadySTM

-- | For clients, waiting until HANDSHAKE_DONE is received.
--   For servers, waiting until a TLS stack reports that the handshake is complete.
waitEstablished :: Connection -> IO ()
waitEstablished = atomically . waitEstablishedSTM

-- | 'wait0RTTReady' in 'STM', to be combined with 'orElse'.
--
--   @since 0.4.0
wait0RTTReadySTM :: Connection -> STM ()
wait0RTTReadySTM conn = waitStateSTM conn ReadyFor0RTT

-- | 'wait1RTTReady' in 'STM', to be combined with 'orElse'.
--
--   @since 0.4.0
wait1RTTReadySTM :: Connection -> STM ()
wait1RTTReadySTM conn = waitStateSTM conn ReadyFor1RTT

-- | 'waitEstablished' in 'STM', to be combined with 'orElse'.
--
--   @since 0.4.0
waitEstablishedSTM :: Connection -> STM ()
waitEstablishedSTM conn = waitStateSTM conn Established

-- | 'wait0RTTReady', giving up with 'Left' once the 'STM' action returns.
--
--   @since 0.4.0
wait0RTTReadyWith :: Connection -> STM a -> IO (Either a ())
wait0RTTReadyWith conn = waitWith (wait0RTTReadySTM conn)

-- | 'wait1RTTReady', giving up with 'Left' once the 'STM' action returns.
--
--   @since 0.4.0
wait1RTTReadyWith :: Connection -> STM a -> IO (Either a ())
wait1RTTReadyWith conn = waitWith (wait1RTTReadySTM conn)

-- | 'waitEstablished', giving up with 'Left' once the 'STM' action returns.
--
--   @since 0.4.0
waitEstablishedWith :: Connection -> STM a -> IO (Either a ())
waitEstablishedWith conn = waitWith (waitEstablishedSTM conn)

waitWith :: STM () -> STM a -> IO (Either a ())
waitWith ready giveUp = atomically $ (Right <$> ready) `orElse` (Left <$> giveUp)

-- | A closed connection reaches no state any more: 'ConnectionIsClosed'
--   is thrown then, rather than waiting for ever.
waitStateSTM :: Connection -> ConnectionState -> STM ()
waitStateSTM conn@Connection{..} st = ready `orElse` waitFinishedSTM conn
  where
    ready = do
        cs <- readTVar $ connectionState connState
        when (cs == Closed) $ throwSTM $ ConnectionIsClosed "connection is closed"
        check (cs >= st)

----------------------------------------------------------------

readConnectionFlowTx :: HasSession c => c -> STM TxFlow
readConnectionFlowTx (toSession -> Session{..}) = readTVar flowTx

----------------------------------------------------------------

addTxData :: HasSession c => c -> Int -> STM ()
addTxData (toSession -> Session{..}) n = modifyTVar' flowTx add
  where
    add flow = flow{txfSent = txfSent flow + fromIntegral n}

setTxMaxData :: HasSession c => c -> Int64 -> IO ()
setTxMaxData (toSession -> Session{..}) n = atomically $ modifyTVar' flowTx set
  where
    set flow
        | txfLimit flow < n = flow{txfLimit = n}
        | otherwise = flow

-- | 'setTxMaxData' that may lower: only for 0-RTT rejected.
resetTxMaxData :: HasSession c => c -> Int64 -> IO ()
resetTxMaxData (toSession -> Session{..}) n =
    atomically $ modifyTVar' flowTx $ \flow -> flow{txfLimit = n}

----------------------------------------------------------------

getRxMaxData :: HasSession c => c -> IO Int64
getRxMaxData (toSession -> Session{..}) = rxfLimit <$> readIORef flowRx

updateFlowRx :: HasSession c => c -> Int64 -> IO (Maybe Int64)
updateFlowRx (toSession -> Session{..}) consumed =
    atomicModifyIORef' flowRx $ maybeOpenRxWindow consumed FCTMaxData

checkRxMaxData :: HasSession c => c -> Int64 -> IO Bool
checkRxMaxData (toSession -> Session{..}) len =
    atomicModifyIORef' flowRx $ checkRxLimit len

----------------------------------------------------------------

addTxBytes :: Connection -> Int -> IO ()
addTxBytes Connection{..} n = modifyIORef' bytesTx (+ fromIntegral n)

getTxBytes :: Connection -> IO Int64
getTxBytes Connection{..} = readIORef bytesTx

addRxBytes :: Connection -> Int -> IO ()
addRxBytes Connection{..} n = modifyIORef' bytesRx (+ fromIntegral n)

getRxBytes :: Connection -> IO Int64
getRxBytes Connection{..} = readIORef bytesRx

addPathTxBytes :: PathInfo -> Int -> IO ()
addPathTxBytes PathInfo{..} n = atomically $ modifyTVar' pathBytesTx (+ fromIntegral n)

addPathRxBytes :: PathInfo -> Int -> IO ()
addPathRxBytes PathInfo{..} n = atomically $ modifyTVar' pathBytesRx (+ fromIntegral n)

----------------------------------------------------------------

setAddressValidated :: PathInfo -> IO ()
setAddressValidated PathInfo{..} = atomically $ writeTVar addressValidated True

-- Three times rule for anti amplification

-- | What waiting for a path to be free ended with.
data PathWait a
    = PathFree
    | -- | Gone back from: the path in use is another.
      PathGone
    | ConnectionOver
    | -- | The action given, tried while waiting, succeeded.
      Meanwhile a

waitAntiAmplificationFree
    :: Connection -> PathInfo -> Int -> STM a -> IO (PathWait a)
waitAntiAmplificationFree conn@Connection{..} pathInfo siz meanwhile = do
    ok <- checkAntiAmplificationFree pathInfo siz
    if ok
        then return PathFree
        else do
            beforeAntiAmp connLDCC
            atomically $
                (PathFree <$ (checkAntiAmplificationFreeSTM pathInfo siz >>= check))
                    `orElse` (PathGone <$ (readTVar (pathAbandoned pathInfo) >>= check))
                    `orElse` (ConnectionOver <$ connectionEndedSTM conn)
                    `orElse` (Meanwhile <$> meanwhile)

-- setLossDetectionTimer is called eventually.

checkAntiAmplificationFreeSTM :: PathInfo -> Int -> STM Bool
checkAntiAmplificationFreeSTM PathInfo{..} siz = do
    validated <- readTVar addressValidated
    if validated
        then return True
        else do
            tx <- readTVar pathBytesTx
            rx <- readTVar pathBytesRx
            return (tx + fromIntegral siz <= 3 * rx)

checkAntiAmplificationFree :: PathInfo -> Int -> IO Bool
checkAntiAmplificationFree pathInfo siz =
    atomically $ checkAntiAmplificationFreeSTM pathInfo siz

-- | How many octets the path may be sent now, 'maxBound' if not limited.
antiAmplificationRoom :: Connection -> PathInfo -> IO Int
antiAmplificationRoom conn PathInfo{..}
    | isClient conn = return maxBound
    | otherwise = atomically $ do
        validated <- readTVar addressValidated
        tx <- readTVar pathBytesTx
        rx <- readTVar pathBytesRx
        return $ if validated then maxBound else fromIntegral $ 3 * rx - tx
