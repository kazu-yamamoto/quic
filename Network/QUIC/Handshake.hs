{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}

module Network.QUIC.Handshake where

import Control.Concurrent.STM (atomically, orElse)
import Control.Exception qualified as E
import Data.ByteString.Short qualified as Short
import Data.List (intersect)
import Network.TLS qualified as TLS
import Network.TLS.QUIC

import Network.QUIC.Config
import Network.QUIC.Connection
import Network.QUIC.Connector
import Network.QUIC.Crypto
import Network.QUIC.Imports
import Network.QUIC.Info
import Network.QUIC.Logger
import Network.QUIC.Parameters
import Network.QUIC.Qlog
import Network.QUIC.Recovery
import Network.QUIC.TLS
import Network.QUIC.Types

----------------------------------------------------------------

newtype HndState = HndState
    { hsRecvCnt :: Int -- number of 'recv' calls since last 'send'
    }

newHndStateRef :: IO (IORef HndState)
newHndStateRef = newIORef HndState{hsRecvCnt = 0}

sendCompleted :: IORef HndState -> IO ()
sendCompleted hsr = atomicModifyIORef'' hsr $ \hs -> hs{hsRecvCnt = 0}

recvCompleted :: IORef HndState -> IO Int
recvCompleted hsr = atomicModifyIORef' hsr $ \hs ->
    let cnt = hsRecvCnt hs in (hs{hsRecvCnt = cnt + 1}, cnt)

rxLevelChanged :: IORef HndState -> IO ()
rxLevelChanged = sendCompleted

----------------------------------------------------------------

sendCryptoData :: Connection -> Output -> IO ()
sendCryptoData = putOutput

-- | Throwing why the connection ended, if it does first: the handshaker
--   is the thread waiting here, and it ends with that.
recvCryptoData :: Connection -> IO Crypto
recvCryptoData conn =
    atomically $ takeCryptoSTM conn `orElse` waitFinishedSTM conn

recvTLS
    :: Connection
    -> IORef HndState
    -> CryptLevel
    -> IO (Either TLS.TLSError ByteString)
recvTLS conn hsr level =
    case level of
        CryptInitial -> go InitialLevel
        CryptMainSecret -> failure "QUIC does not receive data < TLS 1.3"
        CryptEarlySecret -> failure "QUIC does not send early data with TLS library"
        CryptHandshakeSecret -> go HandshakeLevel
        CryptApplicationSecret -> go RTT1Level
  where
    failure = return . Left . internalError

    -- RFC 9000 Sec 13.2.1: Initial and Handshake packets are acknowledged
    -- immediately.  Our answer does so, but none comes before the rest of
    -- the message, which the peer's window may hold until then.
    recvMore expected
        | isServer conn = do
            n <- hsRecvCnt <$> readIORef hsr
            mx <- atomically $ (Just <$> takeCryptoSTM conn) `orElse` return Nothing
            case mx of
                Just x -> return x
                Nothing -> do
                    when (n >= 1) $ sendCryptoData conn $ OutControl expected []
                    recvCryptoData conn
        | otherwise = recvCryptoData conn

    go expected = do
        InpHandshake actual bs <- recvMore expected
        if bs == ""
            then
                return $ Left TLS.Error_EOF
            else
                if actual /= expected
                    then
                        failure $
                            "encryption level mismatch: expected "
                                ++ show expected
                                ++ " but got "
                                ++ show actual
                    else do
                        n <- recvCompleted hsr
                        when (isClient conn) $ do
                            -- Sending ACKs for three times rule
                            when ((n `mod` 3) == 1) $
                                sendCryptoData conn $
                                    OutControl HandshakeLevel []
                        return $ Right bs

sendTLS :: Connection -> IORef HndState -> [(CryptLevel, ByteString)] -> IO ()
sendTLS conn hsr x = do
    mapM convertLevel x >>= sendCryptoData conn . OutHandshake
    sendCompleted hsr
  where
    convertLevel (CryptInitial, bs) = return (InitialLevel, bs)
    convertLevel (CryptMainSecret, _) = errorTLS "QUIC does not send data < TLS 1.3"
    convertLevel (CryptEarlySecret, _) = errorTLS "QUIC does not receive early data with TLS library"
    convertLevel (CryptHandshakeSecret, bs) = return (HandshakeLevel, bs)
    convertLevel (CryptApplicationSecret, bs) = return (RTT1Level, bs)

internalError :: String -> TLS.TLSError
internalError msg = TLS.Error_Protocol msg TLS.InternalError

----------------------------------------------------------------

handshakeClient :: ClientConfig -> Connection -> AuthCIDs -> IO (IO ())
handshakeClient conf conn myAuthCIDs = do
    qlogParamsSet conn (ccParameters conf, "local") -- fixme
    handshakeClient' conf' conn myAuthCIDs <$> getVersion conn <*> newHndStateRef
  where
    conf' =
        conf
            { ccParameters =
                (ccParameters conf)
                    { maxDatagramFrameSize = fromIntegral $ ccMaxDatagramFrameSize conf
                    }
            }

handshakeClient'
    :: ClientConfig -> Connection -> AuthCIDs -> Version -> IORef HndState -> IO ()
handshakeClient' conf conn myAuthCIDs ver hsr = handshaker
  where
    handshaker =
        clientHandshaker qc conf ver myAuthCIDs setter use0RTT
            `E.catch` sendCCTLSError conn
    qc =
        QUICCallbacks
            { quicSend = sendTLS conn hsr
            , quicRecv = recvTLS conn hsr
            , quicInstallKeys = installKeysClient
            , quicNotifyExtensions = setPeerParams conn
            , quicDone = done
            }
    setter = setResumptionSession conn
    installKeysClient _ctx (InstallEarlyKeys Nothing) = return ()
    installKeysClient _ctx (InstallEarlyKeys (Just (EarlySecretInfo cphr cts))) = do
        setCipher conn RTT0Level cphr
        initializeCoder conn RTT0Level (cts, ServerTrafficSecret "")
        setConnection0RTTReady conn
    installKeysClient _ctx (InstallHandshakeKeys (HandshakeSecretInfo cphr tss)) = do
        setCipher conn HandshakeLevel cphr
        setCipher conn RTT1Level cphr
        initializeCoder conn HandshakeLevel tss
        setEncryptionLevel conn HandshakeLevel
        rxLevelChanged hsr
    installKeysClient ctx (InstallApplicationKeys appSecInf@(ApplicationSecretInfo tss)) = do
        storeNegotiated conn ctx appSecInf
        initializeCoder1RTT conn tss
        setEncryptionLevel conn RTT1Level
        rxLevelChanged hsr
        setConnection1RTTReady conn
        cidInfo <- getNewMyCID conn
        putOutput conn $ OutHandshake [] -- for h3spec testing
        sendFrames conn RTT1Level [NewConnectionID cidInfo 0]
    done _ctx = do
        -- Validating Chosen Version
        mPeerVerInfo <- versionInformation <$> getPeerParameters conn
        case mPeerVerInfo of
            Nothing -> return ()
            Just peerVerInfo -> do
                hdrVer <- getVersion conn
                when (hdrVer /= chosenVersion peerVerInfo) sendCCVNError
        info <- getConnectionInfo conn
        connDebugLog conn $ bhow info
    use0RTT = ccUse0RTT conf

----------------------------------------------------------------

handshakeServer
    :: ServerConfig -> Connection -> AuthCIDs -> StatelessResetToken -> IO (IO ())
handshakeServer conf conn myAuthCIDs srt =
    handshakeServer' conf conn
        <$> getVersion conn
        <*> newHndStateRef
        <*> newIORef params
  where
    params =
        (setCIDsToParameters myAuthCIDs $ scParameters conf)
            { statelessResetToken = Just srt
            , maxDatagramFrameSize = fromIntegral $ scMaxDatagramFrameSize conf
            }

handshakeServer'
    :: ServerConfig
    -> Connection
    -> Version
    -> IORef HndState
    -> IORef Parameters
    -> IO ()
handshakeServer' conf conn ver hsRef paramRef = handshaker
  where
    handshaker =
        serverHandshaker qc conf ver getParams
            `E.catch` sendCCTLSError conn
    qc =
        QUICCallbacks
            { quicSend = sendTLS conn hsRef
            , quicRecv = recvTLS conn hsRef
            , quicInstallKeys = installKeysServer
            , quicNotifyExtensions = setPeerParams conn
            , quicDone = done
            }
    installKeysServer _ctx (InstallEarlyKeys Nothing) = return ()
    installKeysServer _ctx (InstallEarlyKeys (Just (EarlySecretInfo cphr cts))) = do
        setCipher conn RTT0Level cphr
        initializeCoder conn RTT0Level (cts, ServerTrafficSecret "")
        setConnection0RTTReady conn
    installKeysServer _ctx (InstallHandshakeKeys (HandshakeSecretInfo cphr tss)) = do
        setCipher conn HandshakeLevel cphr
        setCipher conn RTT1Level cphr
        initializeCoder conn HandshakeLevel tss
        setEncryptionLevel conn HandshakeLevel
        rxLevelChanged hsRef
    installKeysServer ctx (InstallApplicationKeys appSecInf@(ApplicationSecretInfo tss)) = do
        storeNegotiated conn ctx appSecInf
        initializeCoder1RTT conn tss
    -- will switch to RTT1Level after client Finished
    -- is received and verified
    done ctx = do
        setEncryptionLevel conn RTT1Level
        TLS.getClientCertificateChain ctx >>= setCertificateChain conn
        fire conn (Microseconds 100000) $ do
            let ldcc = connLDCC conn
            discarded0 <- getAndSetPacketNumberSpaceDiscarded ldcc RTT0Level
            unless discarded0 $ dropSecrets conn RTT0Level
            discarded1 <- getAndSetPacketNumberSpaceDiscarded ldcc HandshakeLevel
            unless discarded1 $ do
                dropSecrets conn HandshakeLevel
                onPacketNumberSpaceDiscarded (connLDCC conn) HandshakeLevel
            clearCryptoStream conn HandshakeLevel
            clearCryptoStream conn RTT1Level
        setConnection1RTTReady conn
        setConnectionEstablished conn
        getConnectionInfo conn >>= onConnectionEstablished (connHooks conn)
        --        sendFrames conn RTT1Level [HandshakeDone]
        --
        info <- getConnectionInfo conn
        connDebugLog conn $ bhow info
    getParams = do
        params <- readIORef paramRef
        verInfo <- getVersionInfo conn
        return params{versionInformation = Just verInfo}

----------------------------------------------------------------

setPeerParams :: Connection -> TLS.Context -> [ExtensionRaw] -> IO ()
setPeerParams conn ctx peerExts = do
    tpId <- extensionIDForTtransportParameter <$> getVersion conn
    case getTP tpId peerExts of
        Nothing ->
            sendCCTLSAlert conn TLS.MissingExtension "QUIC transport parameters are mssing"
        Just (ExtensionRaw _ bs) -> setPP bs
  where
    getTP n = find (\(ExtensionRaw extid _) -> extid == n)
    setPP bs = case decodeParameters bs of
        Nothing -> sendCCParamError
        Just params -> do
            checkAuthCIDs params
            checkInvalid params
            setParams params
            -- RFC 9000 Sec 18.2: "UDP datagrams with payloads larger than
            -- this limit are not likely to be processed by the receiver."
            siz <- getMaxPacketSize conn
            setMaxPacketSize conn $
                fromIntegral $
                    min (fromIntegral siz) $
                        maxUdpPayloadSize params
            qlogParamsSet conn (params, "remote")
            if isClient conn
                then
                    setResumptionParameters conn params
                else
                    serverVersionNegotiation $ versionInformation params

    checkAuthCIDs params = do
        peerAuthCIDs <- getPeerAuthCIDs conn
        ensure (initialSourceConnectionId params) $ initSrcCID peerAuthCIDs
        when (isClient conn) $ do
            ensure (originalDestinationConnectionId params) $ origDstCID peerAuthCIDs
            -- RFC 9000 Sec 7.3: present if and only if we took a Retry.
            when
                (retrySourceConnectionId params /= retrySrcCID peerAuthCIDs)
                sendCCParamError
    ensure _ Nothing = return ()
    ensure v0 v1
        | v0 == v1 = return ()
        | otherwise = sendCCParamError
    checkInvalid params = do
        when (maxUdpPayloadSize params < 1200) sendCCParamError
        when (ackDelayExponent params > 20) sendCCParamError
        when (maxAckDelay params >= 2 ^ (14 :: Int)) sendCCParamError
        when (activeConnectionIdLimit params < 2) sendCCParamError
        -- RFC 9000 Sec 18.2: "values above 2^60 are invalid".  A stream id
        -- has 62 bits with two taken for who opened it and whether it is
        -- bidirectional, so a count past 2^60 names no stream.  The
        -- MAX_STREAMS frame is already checked for this; the parameter that
        -- sets the same limit at the start was not.
        when (initialMaxStreamsBidi params > 2 ^ (60 :: Int)) sendCCParamError
        when (initialMaxStreamsUni params > 2 ^ (60 :: Int)) sendCCParamError
        -- Sec 18.2 gives the token as sixteen octets, and Sec 10.3 reads
        -- exactly that many from the end of a datagram to compare against.
        -- A token of some other length could never match one, so it is not
        -- a token.
        case statelessResetToken params of
            Nothing -> return ()
            Just (StatelessResetToken srt) ->
                when (Short.length srt /= 16) sendCCParamError
        when (isServer conn) $ do
            when (isJust $ originalDestinationConnectionId params) sendCCParamError
            when (isJust $ preferredAddress params) sendCCParamError
            when (isJust $ retrySourceConnectionId params) sendCCParamError
            when (isJust $ statelessResetToken params) sendCCParamError
        let vi = case versionInformation params of
                Nothing -> VersionInfo Version1 [Version1]
                Just vi0 -> vi0
        -- One that could not be parsed, 'brokenVersionInfo', has a zero too.
        when (Negotiation `elem` chosenVersion vi : otherVersions vi) sendCCParamError
        -- RFC 9368 Sec 4: a server checks what the client chose.
        case versionInformation params of
            Just (VersionInfo chosen available) | isServer conn -> do
                when (chosen `notElem` available) sendCCParamError
                -- Not the version we may have moved to since.
                when (chosen /= getOriginalVersion conn) sendCCVNError
            _ -> return ()
        -- Always False for servers
        isICVN <- getIncompatibleVN conn
        when isICVN $ do
            when (isNothing $ versionInformation params) sendCCVNError
            -- Validating Other Version fields.
            verInfo <- getVersionInfo conn
            let myVer = chosenVersion verInfo
                myVers = filter (not . isGreasingVersion) $ otherVersions verInfo
                peerVers = otherVersions vi
            case myVers `intersect` peerVers of
                ver : _ | ver == myVer -> return ()
                _ -> sendCCVNError

    setParams params = do
        -- Also without 0-RTT sent: the limits remembered for it were set
        -- all the same, and tls may not send it, e.g. with a ticket expired.
        rejected <- if isClient conn then check0RTT params else return False
        setPeerParameters conn params
        -- RFC 9001 Sec 4.6.2: a client whose 0-RTT is rejected resets what
        -- it set up for it.  What it sent is resent as 1-RTT; the limits it
        -- remembered go, lower or not, for those the server gives now.
        -- Nothing has raised them before these parameters.
        when rejected $ do
            resetTxMaxData conn $ initialMaxData params
            resetTxMaxStreams conn $ initialMaxStreamsBidi params
            resetTxUniMaxStreams conn $ initialMaxStreamsUni params
            resetTxStreamLimits conn $ parametersLimits params
        case statelessResetToken params of
            Nothing -> return ()
            Just srt -> setPeerStatelessResetToken conn srt
        setTxMaxData conn $ initialMaxData params
        -- My 'maxIdleTimeout' is already set 'minIdleTimeout'
        -- This selects the minimum of mine and peer's.
        setMinIdleTimeout conn $ milliToMicro $ maxIdleTimeout params
        setMaxAckDaley (connLDCC conn) $ milliToMicro $ maxAckDelay params
        setTxMaxStreams conn $ initialMaxStreamsBidi params
        setTxUniMaxStreams conn $ initialMaxStreamsUni params

    -- True unless 0-RTT was accepted.
    check0RTT params = do
        minfo <- TLS.contextGetInformation ctx
        let accepted = (minfo >>= TLS.infoTLS13HandshakeMode) == Just TLS.RTT0
        when accepted $ do
            storedParams <- getPeerParameters conn
            -- RFC 9221 Sec 3, for 0-RTT accepted only.
            let storedMaxDatagram = maxDatagramFrameSize storedParams
                newMaxDatagram = maxDatagramFrameSize params
            when (storedMaxDatagram > 0 && newMaxDatagram < storedMaxDatagram) $
                E.throwIO WrongDatagramSizeParameter
            -- RFC 9000 Sec 7.4.1: "If 0-RTT data is accepted by the
            -- server, the server MUST NOT reduce any limits".
            when (lowered storedParams params) $
                E.throwIO Wrong0RTTLimitParameter
        return $ not accepted

    lowered old new =
        or
            [ f new < f old
            | f <-
                [ activeConnectionIdLimit
                , initialMaxData
                , initialMaxStreamDataBidiLocal
                , initialMaxStreamDataBidiRemote
                , initialMaxStreamDataUni
                , initialMaxStreamsBidi
                , initialMaxStreamsUni
                ]
            ]

    serverVersionNegotiation Nothing = return ()
    serverVersionNegotiation (Just peerVerInfo) = do
        myVerInfo <- getVersionInfo conn
        let clientVer = chosenVersion myVerInfo
            myVers = filter (not . isGreasingVersion) $ otherVersions myVerInfo
            peerVers = otherVersions peerVerInfo
        -- Server's preference should be preferred.
        case myVers `intersect` peerVers of
            vers@(serverVer : _)
                | clientVer /= serverVer -> do
                    -- Before the keys below replace them: the client keeps
                    -- retransmitting in the version it started with until
                    -- our answer reaches it.
                    keepInitialKeys conn
                    setVersionInfo conn $ VersionInfo serverVer vers
                    dcid <- getClientDstCID conn
                    initializeCoder conn InitialLevel $ initialSecrets serverVer dcid
                    qlogDebug conn $ Debug "Version changed"
            _ -> return ()

storeNegotiated :: Connection -> TLS.Context -> ApplicationSecretInfo -> IO ()
storeNegotiated conn ctx appSecInf = do
    appPro <- TLS.getNegotiatedProtocol ctx
    minfo <- TLS.contextGetInformation ctx
    let mode = fromMaybe FullHandshake (minfo >>= TLS.infoTLS13HandshakeMode)
    setNegotiated conn mode appPro appSecInf

----------------------------------------------------------------

sendCCParamError :: IO ()
sendCCParamError = E.throwIO WrongTransportParameter

sendCCVNError :: IO ()
sendCCVNError = E.throwIO WrongVersionInformation

sendCCTLSError :: Connection -> TLS.TLSException -> IO ()
sendCCTLSError conn (TLS.HandshakeFailed (TLS.Error_Misc "WrongTransportParameter")) = closeConnection conn TransportParameterError "Transport parameter error"
sendCCTLSError conn (TLS.HandshakeFailed (TLS.Error_Misc "WrongVersionInformation")) = closeConnection conn VersionNegotiationError "Version negotiation error"
sendCCTLSError conn (TLS.HandshakeFailed (TLS.Error_Misc "WrongDatagramSizeParameter")) = closeConnection conn ProtocolViolation "0-RTT datagram size violation"
sendCCTLSError conn (TLS.HandshakeFailed (TLS.Error_Misc "Wrong0RTTLimitParameter")) = closeConnection conn ProtocolViolation "0-RTT limits lowered"
sendCCTLSError conn e = closeConnection conn err msg
  where
    tlserr = getErrorCause e
    err = cryptoError $ errorToAlertDescription tlserr
    msg = shortpack $ errorToAlertMessage tlserr

sendCCTLSAlert :: Connection -> TLS.AlertDescription -> ReasonPhrase -> IO ()
sendCCTLSAlert conn a msg = closeConnection conn (cryptoError a) msg

getErrorCause :: TLS.TLSException -> TLS.TLSError
getErrorCause (TLS.Terminated _ _ e) = e
getErrorCause (TLS.HandshakeFailed e) = e
getErrorCause (TLS.PostHandshake e) = e
getErrorCause (TLS.Uncontextualized e) = e
getErrorCause e =
    let msg = "unexpected TLS exception: " ++ show e
     in TLS.Error_Protocol msg TLS.InternalError
