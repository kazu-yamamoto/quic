{-# LANGUAGE RecordWildCards #-}
{-# OPTIONS_GHC -Wno-incomplete-record-updates #-}

module Network.QUIC.Connection.Role (
    setToken,
    getToken,
    getResumptionInfo,
    setRetried,
    getRetried,
    setServerSCID,
    getServerSCID,
    setIncompatibleVN,
    getIncompatibleVN,
    setResumptionSession,
    setNewToken,
    setResumptionParameters,
    setRegister,
    getRegister,
    getUnregister,
    setTokenManager,
    getTokenManager,
    setStopServer,
    getStopServer,
    setCertificateChain,
    getCertificateChain,
    setSockConnected,
    getSockConnected,
) where

import Crypto.Token qualified as CT
import Data.X509 (CertificateChain)

import Network.QUIC.Connection.Misc
import Network.QUIC.Connection.Types
import Network.QUIC.Connector
import Network.QUIC.Imports
import Network.QUIC.Parameters
import Network.QUIC.Types

----------------------------------------------------------------

setToken :: Connection -> Token -> IO ()
setToken Connection{..} token = atomicModifyIORef'' roleInfo $
    \ci -> ci{clientInitialToken = token}

getToken :: Connection -> IO Token
getToken Connection{..} = do
    ri <- readIORef roleInfo
    case ri of
        ClientInfo{..} -> return clientInitialToken
        _ -> return emptyToken

----------------------------------------------------------------

-- | Getting information about resumption.
getResumptionInfo :: Connection -> IO ResumptionInfo
getResumptionInfo Connection{..} = do
    ri <- readIORef roleInfo
    case ri of
        ClientInfo{..} -> return resumptionInfo
        _ -> return defaultResumptionInfo

-- | Only a client has it: nothing is done on a server.
modifyResumptionInfo
    :: Connection -> (ResumptionInfo -> ResumptionInfo) -> IO ()
modifyResumptionInfo Connection{..} f = atomicModifyIORef'' roleInfo $ \ri ->
    case ri of
        ClientInfo{..} -> ri{resumptionInfo = f resumptionInfo}
        _ -> ri

----------------------------------------------------------------

setRetried :: Connection -> Bool -> IO ()
setRetried conn@Connection{..} r
    | isClient conn = modifyResumptionInfo conn $ \resumInfo ->
        resumInfo{resumptionRetry = r}
    | otherwise = atomicModifyIORef'' roleInfo $ \si -> si{askRetry = r}

-- | The server's Source CID, once the first Initial from it decrypted.
setServerSCID :: Connection -> CID -> IO ()
setServerSCID conn@Connection{..} cid
    | isClient conn = atomicModifyIORef'' roleInfo $ \ci -> ci{serverSCID = Just cid}
    | otherwise = return ()

getServerSCID :: Connection -> IO (Maybe CID)
getServerSCID Connection{..} = do
    ri <- readIORef roleInfo
    case ri of
        ClientInfo{..} -> return serverSCID
        _ -> return Nothing

getRetried :: Connection -> IO Bool
getRetried Connection{..} = do
    ri <- readIORef roleInfo
    case ri of
        ClientInfo{..} -> return $ resumptionRetry resumptionInfo
        ServerInfo{..} -> return askRetry

----------------------------------------------------------------

setIncompatibleVN :: Connection -> Bool -> IO ()
setIncompatibleVN conn@Connection{..} icvn
    | isClient conn = atomicModifyIORef'' roleInfo $ \ci ->
        ci
            { incompatibleVN = icvn
            }
    | otherwise = return ()

getIncompatibleVN :: Connection -> IO Bool
getIncompatibleVN Connection{..} = do
    ri <- readIORef roleInfo
    case ri of
        ClientInfo{..} -> return incompatibleVN
        _ -> return False

----------------------------------------------------------------

setResumptionSession :: Connection -> SessionEstablish
setResumptionSession conn si sd = do
    ver <- getVersion conn
    modifyResumptionInfo conn $ \resumInfo ->
        resumInfo
            { resumptionVersion = ver
            , resumptionSession = (si, sd) : resumptionSession resumInfo
            }
    return Nothing

setNewToken :: Connection -> Token -> IO ()
setNewToken conn token = do
    ver <- getVersion conn
    modifyResumptionInfo conn $ \resumInfo ->
        resumInfo
            { resumptionVersion = ver
            , resumptionToken = token
            }

setResumptionParameters :: Connection -> Parameters -> IO ()
setResumptionParameters conn params =
    modifyResumptionInfo conn $ \resumInfo ->
        parametersToResumption resumInfo params

parametersToResumption :: ResumptionInfo -> Parameters -> ResumptionInfo
parametersToResumption ri Parameters{..} =
    ri
        { resumptionActiveConnectionIdLimit = activeConnectionIdLimit
        , resumptionInitialMaxData = initialMaxData
        , resumptionInitialMaxStreamDataBidiLocal = initialMaxStreamDataBidiLocal
        , resumptionInitialMaxStreamDataBidiRemote = initialMaxStreamDataBidiRemote
        , resumptionInitialMaxStreamDataUni = initialMaxStreamDataUni
        , resumptionInitialMaxStreamsBidi = initialMaxStreamsBidi
        , resumptionInitialMaxStreamsUni = initialMaxStreamsUni
        , resumptionMaxDatagramFrameSize = maxDatagramFrameSize
        }

----------------------------------------------------------------

setRegister
    :: Connection -> (CID -> Connection -> IO ()) -> (CID -> IO ()) -> IO ()
setRegister Connection{..} regisrer unregister = atomicModifyIORef'' roleInfo $ \si ->
    si
        { registerCID = regisrer
        , unregisterCID = unregister
        }

getRegister :: Connection -> IO (CID -> Connection -> IO ())
getRegister Connection{..} = do
    ri <- readIORef roleInfo
    case ri of
        ServerInfo{..} -> return registerCID
        _ -> return $ \_ _ -> return ()

getUnregister :: Connection -> IO (CID -> IO ())
getUnregister Connection{..} = do
    ri <- readIORef roleInfo
    case ri of
        ServerInfo{..} -> return unregisterCID
        _ -> return $ \_ -> return ()

----------------------------------------------------------------

setTokenManager :: Connection -> CT.TokenManager -> IO ()
setTokenManager Connection{..} mgr = atomicModifyIORef'' roleInfo $
    \si -> si{tokenManager = mgr}

getTokenManager :: Connection -> IO CT.TokenManager
getTokenManager Connection{..} = do
    ri <- readIORef roleInfo
    case ri of
        ServerInfo{..} -> return tokenManager
        _ -> return $ error "getTokenManager: not a server"

----------------------------------------------------------------

setStopServer :: Connection -> IO () -> IO ()
setStopServer Connection{..} action = atomicModifyIORef'' roleInfo $
    \si -> si{stopServer = action}

getStopServer :: Connection -> IO (IO ())
getStopServer Connection{..} = do
    ri <- readIORef roleInfo
    case ri of
        ServerInfo{..} -> return stopServer
        _ -> return $ return ()

----------------------------------------------------------------

setCertificateChain :: Connection -> Maybe CertificateChain -> IO ()
setCertificateChain Connection{..} mcc = atomicModifyIORef'' roleInfo $
    \si -> si{certChain = mcc}

getCertificateChain :: Connection -> IO (Maybe CertificateChain)
getCertificateChain Connection{..} = do
    ri <- readIORef roleInfo
    case ri of
        ServerInfo{..} -> return certChain
        _ -> return Nothing

----------------------------------------------------------------

setSockConnected :: Connection -> Bool -> IO ()
setSockConnected Connection{..} b = atomicModifyIORef'' roleInfo $
    \ci -> ci{sockConnected = b}

getSockConnected :: Connection -> IO Bool
getSockConnected Connection{..} = do
    ri <- readIORef roleInfo
    case ri of
        ClientInfo{..} -> return sockConnected
        _ -> return False
