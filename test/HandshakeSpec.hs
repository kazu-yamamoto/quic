{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}

module HandshakeSpec where

import Control.Concurrent
import Control.Concurrent.Async (wait, withAsync)
import Control.Concurrent.STM hiding (retry)
import Control.Exception qualified as E
import Control.Monad
import Data.ByteString qualified as BS
import Data.ByteString.Internal qualified as BSI
import Data.IORef
import Data.Maybe (listToMaybe)
import Network.Control (newRate)
import Network.Socket qualified as NS
import Network.Socket.ByteString qualified as NSB
import Network.TLS (Group (..), HandshakeMode13 (..))
import Network.TLS qualified as TLS
import Network.TLS.Extra.Cipher (
    cipher13_AES_128_GCM_SHA256,
    cipher13_AES_256_GCM_SHA384,
    cipher13_CHACHA20_POLY1305_SHA256,
 )
import Network.TLS.QUIC (ExtensionID (..), ExtensionRaw (..))
import System.Timeout qualified as Timeout
import Test.Hspec

import Network.QUIC
import Network.QUIC.Client as C
import Network.QUIC.Internal hiding (RTT0)
import Network.QUIC.Server as S

import Config
import PacketSpec (makeConnectionsOf)

spec :: Spec
spec = do
    sc0' <- runIO makeTestServerConfig
    smgr <- runIO newSessionManager
    var <- runIO newEmptyMVar
    let sc0 =
            sc0'
                { scSessionManager = smgr
                , scHooks =
                    (scHooks sc0')
                        { onServerReady = putMVar var ()
                        }
                }
    -- With a timeout: 'run' reports a server it could not start, but it is
    -- reported to whoever forked it, and that is not us.  Without this the
    -- take never returns and the whole suite stops rather than failing.
    let waitS =
            Timeout.timeout 5000000 (takeMVar var) >>= \r -> case r of
                Just () -> return ()
                Nothing -> expectationFailure "server never became ready"
    describe "handshakes going on" $ do
        let v4 = addrKey $ NS.SockAddrInet 443 $ NS.tupleToHostAddress (192, 0, 2, 1)
            v6 a = addrKey $ NS.SockAddrInet6 443 0 (0x20010db8, 0, 0, a) 0
            admitted = fst
        it "counts an IPv6 /64 as one address" $
            v6 1 `shouldBe` v6 2
        it "counts an IPv4-mapped address as the IPv4 one" $
            addrKey (NS.SockAddrInet6 443 0 (0, 0, 0xffff, 0xc0000201) 0) `shouldBe` v4
        it "answers an address not validated with a Retry over either limit" $ do
            let (a1, hs1) = admitHandshakeWith 2 1 False v4 noHandshakes
            a1 `shouldBe` Admitted
            admitted (admitHandshakeWith 2 1 False v4 hs1) `shouldBe` NeedRetry
            let (_, hs2) = admitHandshakeWith 2 1 False (v6 1) hs1
            admitted (admitHandshakeWith 2 0 False (v6 9) hs2) `shouldBe` NeedRetry
        it "refuses a validated address over its own limit only" $ do
            let (_, hs1) = admitHandshakeWith 1 1 True v4 noHandshakes
            admitted (admitHandshakeWith 1 1 True v4 hs1) `shouldBe` Refused
            admitted (admitHandshakeWith 1 1 True (v6 1) hs1) `shouldBe` Admitted
        it "counts validated and not validated apart" $ do
            let (_, hs1) = admitHandshakeWith 0 1 False v4 noHandshakes
            admitted (admitHandshakeWith 0 1 True v4 hs1) `shouldBe` Admitted
        it "gives the place back" $ do
            let (_, hs1) = admitHandshakeWith 0 1 False v4 noHandshakes
            releaseHandshakeWith False v4 hs1 `shouldBe` noHandshakes
    describe "handshake" $ do
        it "can handshake in the normal case" $ do
            let cc = testClientConfig
                sc = sc0
            testHandshake cc sc waitS FullHandshake
        it "can request and accept a client certificate" $ do
            let TLS.Credentials credentials = scCredentials sc0
            credential <- case credentials of
                [] ->
                    expectationFailure "test server has no credentials"
                        >> fail "missing credentials"
                cred : _ -> pure cred
            let clientHooks =
                    (ccTlsHooks testClientConfig)
                        { TLS.onCertificateRequest = const (pure (Just credential))
                        }
                serverHooks =
                    (scTlsHooks sc0)
                        { TLS.onClientCertificate = const (pure TLS.CertificateUsageAccept)
                        , TLS.onUnverifiedClientCert = pure True
                        }
                cc = testClientConfig{ccTlsHooks = clientHooks}
                sc =
                    sc0
                        { scWantClientCert = True
                        , scTlsHooks = serverHooks
                        }
            testHandshake cc sc waitS FullHandshake
        it "can handshake in the case of TLS hello retry" $ do
            let cc = testClientConfig
                sc = sc0{scGroups = [P256], scGroupsTLS13 = [[P256]]}
            testHandshake cc sc waitS HelloRetryRequest
        it "can handshake in the case of QUIC retry" $ do
            let cc = testClientConfig
                sc = sc0{scRequireRetry = True}
            testHandshake cc sc waitS FullHandshake
        -- A token that proves nothing does not stand in for the Retry.
        it "requires a Retry of a client with an invalid token" $ do
            let cc =
                    testClientConfig
                        { ccResumption =
                            (ccResumption testClientConfig)
                                { resumptionToken = "invalid token"
                                , resumptionVersion = ccVersion testClientConfig
                                }
                        }
                sc = sc0{scRequireRetry = True}
            E.bracket (forkIO $ S.run sc $ \_ -> threadDelay 2000000) killThread $ \_ -> do
                waitS
                C.run cc (\conn -> waitEstablished conn >> retry <$> getConnectionInfo conn)
                    `shouldReturn` True
        -- The token takes room of an Initial, which the CRYPTO frame was not
        -- made smaller for: its end was cut off.
        forM_ [(n, siz) | n <- [200, 400, 520], siz <- [1200, 1350]] $ \(n, siz) ->
            it ("can handshake with a token of " ++ show n ++ " in packets of " ++ show siz) $ do
                let cc = bigHello{ccPacketSize = Just siz} `withToken` n
                testHandshake cc sc0 waitS FullHandshake
        forM_ [900, 1300] $ \n ->
            it ("can handshake with a token of " ++ show n ++ ", not using it") $
                testHandshake (bigHello `withToken` n) sc0 waitS FullHandshake
        -- The client's window of four packets shut before the end of the
        -- ClientHello, as the server acknowledged nothing until it had all.
        forM_ [6, 20] $ \n ->
            it ("can handshake with a ClientHello of " ++ show n ++ " packets or more") $ do
                let long = ExtensionRaw (ExtensionID 0xffa5) $ BS.replicate (n * 1024) 0
                    cc =
                        testClientConfig
                            { ccHooks = (ccHooks testClientConfig){onTLSExtensionCreated = (++ [long])}
                            }
                testHandshake cc sc0 waitS FullHandshake
        -- The server has not asked for the Retry, so its parameters do not
        -- agree with it.  Finding that takes the whole of the ClientHello.
        it "divides the ClientHello again for the token of a Retry" $
            E.bracket (forkIO $ S.run sc0 $ \_ -> threadDelay 2000000) killThread $ \_ -> do
                waitS
                withRetrying testOtherPort testServerPort (BS.replicate 180 0x41) $
                    C.run
                        bigHello{ccPortName = show testOtherPort, ccPacketSize = Just 1200}
                        waitEstablished
                        `shouldThrow` transportParameterError
        -- The CONNECTION_CLOSE was not, and the server discards such a one.
        it "expands every datagram of a client with an Initial packet [Transport 14.1]" $ do
            sizes <- newIORef []
            over <- newTVarIO False
            E.bracket (NS.socket NS.AF_INET NS.Datagram NS.defaultProtocol) NS.close $ \s -> do
                NS.bind s $ NS.SockAddrInet testOtherPort $ NS.tupleToHostAddress (127, 0, 0, 1)
                let collect = do
                        r <- NSB.recvFromWith s 2048 (check =<< readTVar over)
                        case r of
                            Left () -> return ()
                            Right (b, _) -> modifyIORef' sizes (BS.length b :) >> collect
                withAsync collect $ \_ -> do
                    -- The ClientHello, not answered, then the end.
                    void
                        ( Timeout.timeout 100000 $
                            C.run testClientConfig{ccPortName = show testOtherPort} waitEstablished
                        )
                        `E.finally` (threadDelay 50000 >> atomically (writeTVar over True))
            ns <- readIORef sizes
            length ns `shouldSatisfy` (>= 2)
            filter (< 1200) ns `shouldBe` []
        -- After the first two, a server that had closed answered nothing.
        -- However often the client is heard: a pause ended it too.
        forM_ [(5000, 110), (20000, 30), (100000, 6)] $ \(interval, times) -> do
            let title = "repeats CONNECTION_CLOSE for a client heard every "
                ms = show (interval `div` 1000)
            it (title ++ ms ++ " ms [Transport 10.2.1]") $ do
                fin <- newEmptyMVar
                deaf <- newTVarIO False
                lost <- newIORef (0 :: Int)
                let server conn = waitEstablished conn >> takeMVar fin
                    -- What the server says once it closes does not arrive.
                    fromServer = do
                        d <- readTVarIO deaf
                        when d $ atomicModifyIORef' lost $ \n -> (n + 1, ())
                        return $ not d
                withAsync (S.run sc0 server) $ \_ -> do
                    waitS
                    withRelay testOtherPort testServerPort fromServer $
                        C.run testClientConfig{ccPortName = show testOtherPort} $ \conn -> do
                            waitEstablished conn
                            strm <- stream conn
                            threadDelay 200000
                            atomically $ writeTVar deaf True
                            putMVar fin ()
                            replicateM_ times $ sendStream strm "x" >> threadDelay interval
                            -- Within a second: a Stateless Reset may come after that.
                            readIORef lost >>= (`shouldSatisfy` (> 2))
        it "keeps the application's reason out of the handshake [Transport 10.2.3]" $ do
            stopRef <- newEmptyMVar
            let sc =
                    sc0
                        { scCloseReason = (ApplicationProtocolError 0x100, "secret")
                        , scShutdownGrace = 0
                        , scInstallShutdownHandler = putMVar stopRef
                        }
                -- Without the client's Finished, the server's is not over.
                noFinished lcs = (filter ((/= HandshakeLevel) . fst) lcs, False)
                cc =
                    testClientConfig
                        { ccHooks = (ccHooks testClientConfig){onTLSHandshakeCreated = noFinished}
                        }
                converted (TransportErrorIsReceived ApplicationError "") = True
                converted _ = False
            E.bracket (forkIO $ S.run sc $ \_ -> threadDelay 2000000) killThread $ \_ -> do
                waitS
                C.run
                    cc
                    (\_ -> threadDelay 100000 >> join (takeMVar stopRef) >> threadDelay 3000000)
                    `shouldThrow` converted
        it "divides CRYPTO frames without losing anything" $ do
            let dat = BS.pack $ take 1000 $ cycle [0 ..]
                parts = divideCrypto 300 [Ping, CryptoF 50 dat, CryptoF 1050 "abc"]
                crypto = [(off, d) | CryptoF off d <- concat parts]
            map (\fs -> sum [BS.length d | CryptoF _ d <- fs]) parts
                `shouldBe` [300, 300, 300, 103]
            BS.concat (map snd crypto) `shouldBe` dat <> "abc"
            map fst crypto `shouldBe` [50, 350, 650, 950, 1050]
            length (divideCrypto 300 []) `shouldBe` 1
        it "can handshake in the case of resumption" $ do
            let cc = testClientConfig
                sc = sc0
            testHandshake2 cc sc waitS (FullHandshake, PreSharedKey) False
        it "can handshake in the case of 0-RTT" $ do
            let cc = testClientConfig
                sc = sc0{scUse0RTT = True}
            testHandshake2 cc sc waitS (FullHandshake, RTT0) True
        it "answers PATH_CHALLENGE in 0-RTT [Transport 12.4]" $ do
            let sc = sc0{scUse0RTT = True}
                through res = return res
            testHandshake2With'
                through
                challengeIn0RTT
                testClientConfig
                sc
                waitS
                (FullHandshake, RTT0)
                True
        it "can do 0-RTT with ResumptionInfo encoded and decoded" $ do
            let cc = testClientConfig
                sc = sc0{scUse0RTT = True}
                through res = do
                    let bs = encodeResumptionInfo res
                    decodeResumptionInfo (BS.init bs) `shouldBe` Nothing
                    decodeResumptionInfo (bs <> "x") `shouldBe` Nothing
                    let mres = decodeResumptionInfo bs
                    mres `shouldBe` Just res
                    maybe (E.throwIO $ userError "not decoded") return mres
            testHandshake2With through cc sc waitS (FullHandshake, RTT0) True
        -- tls cannot encode an SNI longer than 65535 octets.
        it "leaves out of ResumptionInfo a session tls cannot encode" $ do
            let cc = testClientConfig
                sc = sc0{scUse0RTT = True}
                through res = do
                    let longSNI (sid, sd) = (sid, sd{TLS.sessionClientSNI = Just $ replicate 70000 'a'})
                        res' =
                            res
                                { resumptionSession = map longSNI (resumptionSession res) ++ resumptionSession res
                                }
                    decodeResumptionInfo (encodeResumptionInfo res') `shouldBe` Just res
                    return res
            testHandshake2With through cc sc waitS (FullHandshake, RTT0) True
        it "keeps 0-RTT within the limits the previous connection gave" $ do
            let cc = testClientConfig
                sc =
                    sc0
                        { scUse0RTT = True
                        , scParameters =
                            (scParameters sc0)
                                { initialMaxData = fromIntegral limit
                                , initialMaxStreamDataBidiRemote = fromIntegral limit
                                }
                        }
            test0RTTFlowControl cc sc waitS
        it "keeps a resumed connection to the limits the server gives now" $ do
            testLoweredLimits testClientConfig sc0 waitS
                `shouldReturn` (PreSharedKey, 3)
        it "drops the remembered limits when 0-RTT is rejected" $ do
            testRejected0RTTLimits testClientConfig sc0 waitS
                `shouldReturn` (PreSharedKey, 3)
        it "drops the remembered limits when no 0-RTT is sent" $ do
            testExpired0RTTLimits testClientConfig sc0 waitS
                `shouldReturn` (FullHandshake, 3)
        it "refuses 0-RTT when the server allows less than it did" $ do
            let lower sc = sc{scParameters = (scParameters sc){initialMaxStreamsBidi = 50}}
            testLowered0RTT testClientConfig sc0{scUse0RTT = True} waitS lower
                `shouldReturn` PreSharedKey
        it "refuses 0-RTT accepted with the limits lowered" $ do
            -- Lowered in what is sent only, so that the server accepts.
            let lower sc =
                    sc
                        { scHooks =
                            (scHooks sc)
                                { onTransportParametersCreated = \p -> p{initialMaxStreamsBidi = 50}
                                }
                        }
            testLowered0RTT testClientConfig sc0{scUse0RTT = True} waitS lower
                `shouldThrow` protocolViolation
        it "MUST send FRAME_ENCODING_ERROR on an empty NEW_TOKEN [Transport 19.7]" $ do
            let sc = sc0{scHooks = (scHooks sc0){onPlainCreated = emptyNewToken}}
            E.bracket (forkIO $ S.run sc $ \_ -> threadDelay 2000000) killThread $ \_ -> do
                waitS
                C.run testClientConfig (\_ -> threadDelay 1000000)
                    `shouldThrow` frameEncodingErrorSent
        it
            "MUST send TRANSPORT_PARAMETER_ERROR on retry_source_connection_id without a Retry [Transport 7.3]"
            $ do
                let withRetrySrc p = p{retrySourceConnectionId = Just $ toCID "\x01\x02\x03\x04"}
                    sc = sc0{scHooks = (scHooks sc0){onTransportParametersCreated = withRetrySrc}}
                E.bracket (forkIO $ S.run sc $ \_ -> threadDelay 2000000) killThread $ \_ -> do
                    waitS
                    C.run testClientConfig (\_ -> threadDelay 1000000)
                        `shouldThrow` transportParameterErrorSent
        it "takes a repeated HANDSHAKE_DONE once" $ do
            let sc = sc0{scHooks = (scHooks sc0){onPlainCreated = doubleHandshakeDone}}
            count <- newIORef (0 :: Int)
            let bump _ = atomicModifyIORef' count $ \n -> (n + 1, ())
                cc =
                    testClientConfig
                        { ccHooks = (ccHooks testClientConfig){onConnectionEstablished = bump}
                        }
            E.bracket (forkIO $ S.run sc $ \_ -> threadDelay 2000000) killThread $ \_ -> do
                waitS
                C.run cc $ \conn -> do
                    waitEstablished conn
                    threadDelay 200000
                    getConnectionState conn `shouldReturn` Established
            readIORef count `shouldReturn` 1
        it "sends 0-RTT data without waiting for the handshake" $ do
            let sc = sc0{scUse0RTT = True}
            test0RTTSendsEarly sc waitS
        it "fails with unknown server certificate" $ do
            let cc1 =
                    testClientConfig
                        { ccValidate = True -- ouch, default should be reversed
                        }
                cc2 = testClientConfig
                sc = sc0
                certificateRejected e
                    | TransportErrorIsSent te@(TransportError _) _ <- e =
                        te == cryptoError TLS.CertificateUnknown
                    | otherwise = False
            testHandshake3 cc1 cc2 sc waitS certificateRejected
        it "fails with no group in common" $ do
            let cc1 = testClientConfig{ccGroups = [X25519]}
                cc2 = testClientConfig{ccGroups = [P256]}
                sc = sc0{scGroups = [P256], scGroupsTLS13 = [[P256]]}
                handshakeFailure e
                    | TransportErrorIsReceived te@(TransportError _) _ <- e =
                        te == cryptoError TLS.HandshakeFailure
                    | otherwise = False
            testHandshake3 cc1 cc2 sc waitS handshakeFailure
        it "sends CONNECTION_REFUSED no more than 100 a second" $ do
            rate <- newRate
            sent <- replicateM 150 $ withinRefusalLimit rate
            length (filter id sent) `shouldBe` 100
        -- RFC 9000 Sec 5.2.2: a connection over the limit is refused with
        -- CONNECTION_REFUSED, and one ending makes room for another (#170).
        it "refuses a connection over scMaxConnections" $ do
            let sc = sc0{scMaxConnections = 1}
            first <- newEmptyMVar
            done <- newEmptyMVar
            let holder = C.run testClientConfig $ \conn -> do
                    waitEstablished conn
                    putMVar first ()
                    takeMVar done
                refused (TransportErrorIsReceived ConnectionRefused _) = True
                refused _ = False
                establish = C.run testClientConfig waitEstablished
                again 0 = establish
                again n =
                    establish `E.catch` \(_ :: QUICException) ->
                        threadDelay 200000 >> again (n - 1 :: Int)
            E.bracket (forkIO $ S.run sc $ \_ -> threadDelay 10000000) killThread $ \_ -> do
                waitS
                withAsync holder $ \h -> do
                    takeMVar first
                    establish `shouldThrow` refused
                    putMVar done ()
                    wait h
                again 10
        -- A handshake is held open by a client stalling in its certificate
        -- hook, while the server waits for its flight.
        describe "with handshakes held open" $ do
            let TLS.Credentials credentials = scCredentials sc0
                certClient stall =
                    testClientConfig
                        { ccTlsHooks =
                            (ccTlsHooks testClientConfig)
                                { TLS.onCertificateRequest = \_ -> stall >> pure (listToMaybe credentials)
                                }
                        }
                scCert =
                    sc0
                        { scWantClientCert = True
                        , scTlsHooks =
                            (scTlsHooks sc0)
                                { TLS.onClientCertificate = const (pure TLS.CertificateUsageAccept)
                                , TLS.onUnverifiedClientCert = pure True
                                }
                        }
                retried = C.run (certClient (return ())) $ \conn ->
                    waitEstablished conn >> retry <$> getConnectionInfo conn
                -- Runs the body with n clients stalled in their handshakes.
                withStalled sc n body =
                    E.bracket (forkIO $ S.run sc $ \_ -> threadDelay 5000000) killThread $ \_ -> do
                        waitS
                        release <- newEmptyMVar
                        let go 0 = body
                            go k = do
                                started <- newEmptyMVar
                                let stall = putMVar started () >> readMVar release
                                withAsync (C.run (certClient stall) waitEstablished) $ \_ -> do
                                    takeMVar started
                                    go (k - 1 :: Int)
                        go n `E.finally` putMVar release ()
            it "answers with a Retry over scMaxHandshakes" $ do
                let sc = scCert{scMaxHandshakes = 1, scMaxHandshakesPerAddress = 0}
                withStalled sc 1 $ retried `shouldReturn` True
            it "answers with a Retry over scMaxHandshakesPerAddress" $ do
                let sc = scCert{scMaxHandshakes = 0, scMaxHandshakesPerAddress = 1}
                withStalled sc 1 $ retried `shouldReturn` True
            it "refuses a validated address over scMaxHandshakesPerAddress" $ do
                let sc = scCert{scMaxHandshakes = 0, scMaxHandshakesPerAddress = 1}
                    refused (TransportErrorIsReceived ConnectionRefused _) = True
                    refused _ = False
                withStalled sc 2 $ retried `shouldThrow` refused
        -- The first connection stays open while the second is made.
        it "counts a handshake out once it is done" $ do
            let sc = sc0{scMaxHandshakes = 0, scMaxHandshakesPerAddress = 1}
                retried = C.run testClientConfig $ \conn ->
                    waitEstablished conn >> retry <$> getConnectionInfo conn
            first <- newEmptyMVar
            done <- newEmptyMVar
            let holder = C.run testClientConfig $ \conn -> do
                    waitEstablished conn
                    putMVar first ()
                    takeMVar done
            E.bracket (forkIO $ S.run sc $ \_ -> threadDelay 5000000) killThread $ \_ -> do
                waitS
                withAsync holder $ \h -> do
                    takeMVar first
                    retried `shouldReturn` False
                    putMVar done ()
                    wait h
        -- The second went to the queue of the first, and was not answered.
        it "tells clients of the same Source Connection ID apart [Transport 5.2]" $ do
            let scid = toCID "same"
                initial dcid = do
                    (conn, _) <- makeConnectionsOf sc0 Version1 (toCID dcid) scid
                    let hdr = Initial Version1 (toCID dcid) scid ""
                        ppkt = PlainPacket hdr $ Plain (Flags 0) 0 [Ping] 0
                    BSI.createAndTrim 1200 $ \buf ->
                        fst <$> encodePlainPacket conn (SizedBuffer buf 1200) ppkt (Just 1200)
            E.bracket (forkIO $ S.run sc0 $ \_ -> return ()) killThread $ \_ -> do
                waitS
                forM_ ["client-1", "client-2"] $ \dcid -> do
                    bs <- initial dcid >>= sendRaw . (: [])
                    -- Its own CID, and one the server has chosen.
                    fmap (\(_, d, _) -> d) (decodeLongHeaderInvariants bs)
                        `shouldBe` Just scid
        it "answers a version it does not know by the invariants alone [Transport 6.1]" $ do
            -- No QUIC bit, and a Destination Connection ID longer than v1's.
            -- The datagram too small to answer goes first, with a Source
            -- Connection ID of its own: the one answer must be the other's.
            -- No receive waits for an answer that does not come, which a
            -- timeout does not end on Windows.
            let dcid = BS.replicate 21 1
                datagram scid n =
                    let hdr =
                            BS.concat ["\x80\x0a\x0b\x0c\x0d", BS.singleton 21, dcid, BS.singleton 4, scid]
                     in hdr <> BS.replicate (n - BS.length hdr) 0
                small = BS.replicate 4 2
                large = BS.replicate 4 3
            E.bracket (forkIO $ S.run sc0 $ \_ -> threadDelay 2000000) killThread $ \_ -> do
                waitS
                bs <- sendRaw [datagram small 1199, datagram large 1200]
                decodeLongHeaderInvariants bs
                    `shouldBe` Just (Negotiation, toCID large, toCID dcid)
        it "reconnects with the version a Version Negotiation offers" $ do
            let cc = testClientConfig{ccVersion = Version2, ccVersions = [Version2, Version1]}
                sc = sc0{scVersions = [Version1]}
            E.bracket (forkIO $ S.run sc $ \_ -> threadDelay 2000000) killThread $ \_ -> do
                waitS
                C.run cc (\conn -> waitEstablished conn >> getVersion conn)
                    `shouldReturn` Version1
        -- RFC 9368 Sec 4: what the peer says of the versions is checked.
        let refusedBy terr info = do
                let hook = \p -> p{versionInformation = Just info}
                    cc =
                        testClientConfig
                            { ccHooks = (ccHooks testClientConfig){onTransportParametersCreated = hook}
                            }
                    refused (TransportErrorIsReceived e _) = e == terr
                    refused _ = False
                withAsync (S.run sc0 $ \_ -> threadDelay 2000000) $ \_ -> do
                    waitS
                    C.run cc (\_ -> threadDelay 1000000) `shouldThrow` refused
            used = ccVersion testClientConfig
            unused = if used == Version1 then Version2 else Version1
        it "refuses a Chosen Version other than the one in use [RFC 9368 4]" $
            refusedBy VersionNegotiationError $
                VersionInfo unused [Version1, Version2]
        it "refuses a Chosen Version not among the Available ones [RFC 9368 4]" $
            refusedBy TransportParameterError $
                VersionInfo used [unused]
        it "refuses a Chosen Version of zero [RFC 9368 4]" $
            refusedBy TransportParameterError $
                VersionInfo Negotiation [Version1, Version2]
        it "refuses no Version Information after a Version Negotiation [RFC 9368 4]" $ do
            let cc = testClientConfig{ccVersion = Version2, ccVersions = [Version2, Version1]}
                hidden p = p{versionInformation = Nothing}
                sc =
                    sc0
                        { scVersions = [Version1]
                        , scHooks = (scHooks sc0){onTransportParametersCreated = hidden}
                        }
                refused (TransportErrorIsSent VersionNegotiationError _) = True
                refused _ = False
            withAsync (S.run sc $ \_ -> threadDelay 2000000) $ \_ -> do
                waitS
                C.run cc (\_ -> threadDelay 1000000) `shouldThrow` refused
        it "goes on without Version Information otherwise [RFC 9368 4]" $ do
            let hidden p = p{versionInformation = Nothing}
                sc = sc0{scHooks = (scHooks sc0){onTransportParametersCreated = hidden}}
                cc =
                    testClientConfig
                        { ccHooks = (ccHooks testClientConfig){onTransportParametersCreated = hidden}
                        }
            withAsync (S.run sc $ \_ -> threadDelay 2000000) $ \_ -> do
                waitS
                C.run cc waitEstablished
        it "fails with no version in common" $ do
            let cc1 = testClientConfig{ccVersion = Version1, ccVersions = [Version1]}
                cc2 = testClientConfig
                sc = sc0{scVersions = [Version2]}
                failed VersionNegotiationFailed = True
                failed _ = False
            testHandshake3 cc1 cc2 sc waitS failed
        it "keeps serving after datagrams too large to receive" $ do
            mvar <- newEmptyMVar
            let serv conn = waitEstablished conn >> putMVar mvar ()
            E.bracket (forkIO $ S.run sc0 serv) killThread $ \_ -> do
                waitS
                -- Winsock fails a receive into a buffer too small for the
                -- datagram, where POSIX truncates it.
                sendOversized 3
                r <- Timeout.timeout 5000000 $
                    C.run testClientConfig $ \conn -> do
                        waitEstablished conn
                        takeMVar mvar
                r `shouldBe` Just ()
        it "can handshake with large HE from a client" $ do
            let cc0 = testClientConfig
                params =
                    (ccParameters cc0)
                        { grease = Just (BS.pack (replicate 2400 0))
                        }
                cc = cc0{ccParameters = params}
                sc = sc0
            testHandshake cc sc waitS FullHandshake
        it "can handshake with large EE from a server (3-times rule)" $ do
            let cc = testClientConfig
                params =
                    (scParameters sc0)
                        { grease = Just (BS.pack (replicate 3800 0))
                        }
                sc = sc0{scParameters = params}
            testHandshake cc sc waitS FullHandshake
    -- Each suite has its own coders, AES-GCM through crypton's one-call
    -- interface and ChaCha20-Poly1305 apart, so each is run end to end.
    describe "each cipher suite"
        $ forM_
            [ cipher13_AES_128_GCM_SHA256
            , cipher13_AES_256_GCM_SHA384
            , cipher13_CHACHA20_POLY1305_SHA256
            ]
        $ \c -> do
            let cc = testClientConfig{ccCiphers = [c]}
            it ("exchanges data with " ++ show c) $
                testEcho cc sc0 waitS c
            it ("does 0-RTT with " ++ show c) $
                testHandshake2 cc sc0{scUse0RTT = True} waitS (FullHandshake, RTT0) True
            it ("updates the keys both ways with " ++ show c) $
                testKeyUpdates cc sc0 waitS c
    -- RFC 9001 Sec 6.6: the connection was closed at the limit.
    describe "a key near the limit of its AEAD" $
        it "is replaced, and the connection goes on" $
            testKeyLimit
                testClientConfig{ccCiphers = [cipher13_AES_128_GCM_SHA256]}
                sc0
                waitS

-- | The client sends enough for many packets each way, the server echoes
--   it back, and both ends must have agreed on the cipher suite.
testEcho :: ClientConfig -> ServerConfig -> IO () -> TLS.Cipher -> IO ()
testEcho cc sc waitS c = do
    mvar <- newEmptyMVar
    E.bracket (forkIO $ server mvar) killThread $ \_ -> client mvar
  where
    content = BS.pack $ take 300000 $ cycle [0 .. 250]
    client mvar = do
        waitS
        C.run cc $ \conn -> do
            waitEstablished conn
            cipher <$> getConnectionInfo conn `shouldReturn` c
            s <- stream conn
            sendStream s content
            shutdownStream s
            recvAllOf s `shouldReturn` content
            putMVar mvar ()
    -- The server holds the connection until the client has it all back.
    server mvar = S.run sc $ \conn -> do
        cipher <$> getConnectionInfo conn `shouldReturn` c
        s <- acceptStream conn
        recvAllOf s >>= sendStream s
        closeStream s
        takeMVar mvar

-- | Both ends keep starting key updates while the client sends and the
--   server echoes; the client sends until each end has made two, however
--   fast or slow the run is, and must get all of it back.
testKeyUpdates :: ClientConfig -> ServerConfig -> IO () -> TLS.Cipher -> IO ()
testKeyUpdates cc sc waitS c = do
    mvar <- newEmptyMVar
    cref <- newIORef (0 :: Int)
    sref <- newIORef (0 :: Int)
    r <-
        Timeout.timeout 30000000 $
            E.bracket (forkIO $ server mvar sref) killThread $ \_ ->
                client mvar cref sref
    counts <- (,) <$> readIORef cref <*> readIORef sref
    (r, counts) `shouldSatisfy` \(x, (n, m)) -> x == Just () && n >= 2 && m >= 2
  where
    chunk = BS.pack $ take 100000 $ cycle [0 .. 250]
    client mvar cref sref = do
        waitS
        C.run cc $ \conn -> do
            waitEstablished conn
            cipher <$> getConnectionInfo conn `shouldReturn` c
            updating conn cref $ do
                s <- stream conn
                let enough = (&&) <$> twice cref <*> twice sref
                    send n = do
                        sendStream s chunk
                        done <- enough
                        if done then shutdownStream s >> return n else send (n + 1)
                withAsync (send (1 :: Int)) $ \a -> do
                    got <- recvAllOf s
                    n <- wait a
                    got `shouldBe` BS.concat (replicate n chunk)
            putMVar mvar ()
    -- The server holds the connection until the client has it all back.
    server mvar sref = S.run sc $ \conn -> do
        cipher <$> getConnectionInfo conn `shouldReturn` c
        updating conn sref $ do
            s <- acceptStream conn
            let echo = do
                    bs <- recvStream s 65536
                    unless (BS.null bs) $ sendStream s bs >> echo
            echo
            closeStream s
        takeMVar mvar
    twice ref = (>= 2) <$> readIORef ref
    updating conn ref body = do
        let update = forever $ do
                ok <- initiateKeyUpdate conn
                when ok $ modifyIORef' ref (+ 1)
                threadDelay 1000
        withAsync update $ \_ -> body

-- | The keys of both ends, then of the client alone, are taken for almost
--   worn out: what is left is more than a flow control window, and less
--   than what is echoed each time.
testKeyLimit :: ClientConfig -> ServerConfig -> IO () -> IO ()
testKeyLimit cc sc waitS = do
    sconn <- newEmptyMVar
    mvar <- newEmptyMVar
    r <-
        Timeout.timeout 30000000 $
            E.bracket (forkIO $ server sconn mvar) killThread $ \_ -> do
                waitS
                C.run cc $ \conn -> do
                    waitEstablished conn
                    c <- cipher <$> getConnectionInfo conn
                    peer <- takeMVar sconn
                    let maxPackets = confidentialityLimit c
                        protected x = readIORef $ connKeyPackets x
                        wear x n = atomicWriteIORef (connKeyPackets x) n
                    s <- stream conn
                    replicateM_ 2 $ do
                        mapM_ (\x -> wear x $ maxPackets - 1000) [conn, peer]
                        echoed s
                        mapM_
                            (\x -> protected x >>= (`shouldSatisfy` (< maxPackets `div` 2)))
                            [conn, peer]
                    -- An update the peer starts gives new keys to send with too.
                    wear conn $ maxPackets - 1000
                    wear peer $ maxPackets `div` 4
                    echoed s
                    protected peer >>= (`shouldSatisfy` (< maxPackets `div` 4))
                    shutdownStream s
                    putMVar mvar ()
    r `shouldBe` Just ()
  where
    chunk = BS.pack $ take 4000000 $ cycle [0 .. 250]
    echoed s = withAsync (sendStream s chunk) $ \a -> do
        got <- recvN s $ BS.length chunk
        wait a
        (got == chunk) `shouldBe` True
    recvN _ 0 = return BS.empty
    recvN s n = do
        bs <- recvStream s n
        if BS.null bs then return bs else BS.append bs <$> recvN s (n - BS.length bs)
    server sconn mvar = S.run sc $ \conn -> do
        waitEstablished conn
        putMVar sconn conn
        s <- acceptStream conn
        let echo = do
                bs <- recvStream s 65536
                unless (BS.null bs) $ sendStream s bs >> echo
        echo
        takeMVar mvar

recvAllOf :: Stream -> IO BS.ByteString
recvAllOf s = BS.concat <$> go
  where
    go = do
        bs <- recvStream s 65536
        if BS.null bs then return [] else (bs :) <$> go

-- | Datagrams larger than the server's receive buffer, to the test server.
sendOversized :: Int -> IO ()
sendOversized n = do
    let hints = NS.defaultHints{NS.addrSocketType = NS.Datagram}
    addr : _ <-
        NS.getAddrInfo (Just hints) (Just "127.0.0.1") (Just $ show testServerPort)
    E.bracket (NS.openSocket addr) NS.close $ \s ->
        replicateM_ n $ NSB.sendTo s (BS.replicate 4000 0) (NS.addrAddress addr)

-- | Datagrams to the test server from one socket, and the first answer.
--   Sent again until one comes: on Windows, the last test's server can
--   still hold the port for a while, and take them.  'recvFromWith' gives
--   up where a timeout around a receive does not on Windows.
sendRaw :: [BS.ByteString] -> IO BS.ByteString
sendRaw bss = do
    let hints = NS.defaultHints{NS.addrSocketType = NS.Datagram}
    addr : _ <-
        NS.getAddrInfo (Just hints) (Just "127.0.0.1") (Just $ show testServerPort)
    E.bracket (NS.openSocket addr) NS.close $ \s -> do
        let try' :: Int -> IO BS.ByteString
            try' 0 = fail "no answer"
            try' n = do
                mapM_ (\bs -> NSB.sendTo s bs (NS.addrAddress addr)) bss
                expired <- registerDelay 250000
                r <- NSB.recvFromWith s 2048 (readTVar expired >>= check)
                either (\_ -> try' (n - 1)) (return . fst) r
        try' 40

onE :: IO b -> IO a -> IO a
onE h b = E.onException b h

testHandshake
    :: ClientConfig -> ServerConfig -> IO () -> HandshakeMode13 -> IO ()
testHandshake cc sc waitS mode = do
    mvar <- newEmptyMVar
    E.bracket (forkIO $ server mvar) killThread $ \_ -> client mvar
  where
    client mvar = do
        waitS
        C.run cc $ \conn -> do
            waitEstablished conn
            handshakeMode <$> getConnectionInfo conn `shouldReturn` mode
            takeMVar mvar
    server mvar = S.run sc $ \conn -> do
        waitEstablished conn
        handshakeMode <$> getConnectionInfo conn `shouldReturn` mode
        putMVar mvar ()

-- | A client whose ClientHello takes more than a packet.
bigHello :: ClientConfig
bigHello = testClientConfig{ccGroups = [X25519MLKEM768, X25519]}

withToken :: ClientConfig -> Int -> ClientConfig
withToken cc n =
    cc
        { ccResumption =
            (ccResumption cc)
                { resumptionToken = BS.replicate n 0x41
                , resumptionVersion = ccVersion cc
                }
        }

transportParameterError :: QUICException -> Bool
transportParameterError (TransportErrorIsSent TransportParameterError _) = True
transportParameterError _ = False

-- | Relaying between a client and a server, passing what the server says
--   when the action tells to.
withRelay :: NS.PortNumber -> NS.PortNumber -> IO Bool -> IO a -> IO a
withRelay from to fromServer action =
    E.bracket (udp from) NS.close $ \sc -> E.bracket (udp 0) NS.close $ \ss -> do
        client <- newEmptyMVar
        over <- newTVarIO False
        let recvEach sock act = do
                r <- NSB.recvFromWith sock 2048 (check =<< readTVar over)
                case r of
                    Left () -> return ()
                    Right (b, sa) -> act b sa >> recvEach sock act
            up = recvEach sc $ \b sa -> do
                -- What an earlier client left behind, a short packet, is not
                -- from the client of this test.
                when (BS.length b >= 1200) $ void $ tryPutMVar client sa
                latched <- tryReadMVar client
                when (latched == Just sa) $ void $ NSB.sendTo ss b $ local to
            down = recvEach ss $ \b _ -> do
                pass <- fromServer
                when pass $ readMVar client >>= void . NSB.sendTo sc b
        withAsync up $ \u -> withAsync down $ \d ->
            action `E.finally` (atomically (writeTVar over True) >> wait u >> wait d)
  where
    local = flip NS.SockAddrInet $ NS.tupleToHostAddress (127, 0, 0, 1)
    udp port = do
        s <- NS.socket NS.AF_INET NS.Datagram NS.defaultProtocol
        NS.bind s $ local port
        return s

-- | Relaying between a client and a server, answering the first Initial with
--   a Retry of the token.
withRetrying :: NS.PortNumber -> NS.PortNumber -> BS.ByteString -> IO a -> IO a
withRetrying from to token action =
    E.bracket (udp from) NS.close $ \sc -> E.bracket (udp 0) NS.close $ \ss -> do
        client <- newEmptyMVar
        over <- newTVarIO False
        -- Told to stop: on Windows, a thread in a plain receive cannot be
        -- cancelled.
        let recvEach sock act = do
                r <- NSB.recvFromWith sock 2048 (check =<< readTVar over)
                case r of
                    Left () -> return ()
                    Right (b, sa) -> act b sa >> recvEach sock act
            up = recvEach sc $ \b c -> do
                let (dcid, r) = cidAt 5 b
                    (scid, _) = cidAt r b
                    answer = RetryPacket (versionOf b) scid (toCID "retrying") token (Left dcid)
                first <- tryPutMVar client (c, dcid)
                if first
                    then encodeRetryPacket answer >>= \x -> void $ NSB.sendTo sc x c
                    else do
                        -- What was sent before the Retry arrived is dropped.
                        (_, dcid0) <- readMVar client
                        when (dcid /= dcid0) $ void $ NSB.sendTo ss b server
            down = recvEach ss $ \b _ -> readMVar client >>= void . NSB.sendTo sc b . fst
        withAsync up $ \_ -> withAsync down $ \_ ->
            action `E.finally` atomically (writeTVar over True)
  where
    server = local to
    local p = NS.SockAddrInet p $ NS.tupleToHostAddress (127, 0, 0, 1)
    udp p = do
        s <- NS.socket NS.AF_INET NS.Datagram NS.defaultProtocol
        NS.bind s $ local p
        return s
    versionOf b =
        Version $
            BS.foldl' (\a w -> a * 256 + fromIntegral w) 0 $
                BS.take 4 $
                    BS.drop 1 b
    cidAt i b =
        let n = fromIntegral $ BS.index b i
         in (toCID $ BS.take n $ BS.drop (i + 1) b, i + 1 + n)

query :: BS.ByteString -> Connection -> IO ()
query content conn = do
    waitEstablished conn
    s <- stream conn
    sendStream s content
    shutdownStream s
    void $ recvStream s 1024

-- | The limit the server gives, which the second connection sends more than.
limit :: Int
limit = 1024

-- | A client sending 0-RTT is held to the limits the previous connection
--   gave it (RFC 9000 Sec 7.4.1).
--
-- 0-RTT stream data used to bypass the flow control check altogether: it
-- went onto the send queue and the window was told about it afterwards, so
-- a resuming client spent a connection window it had not been given.  A
-- server that counts -- ours does -- answers that with FLOW_CONTROL_ERROR
-- before the handshake has even finished.
--
-- The data has to be written before the handshake completes for any of this
-- to be exercised, so this does not go through 'query', which waits for the
-- connection to be established first.
test0RTTFlowControl :: ClientConfig -> ServerConfig -> IO () -> IO ()
test0RTTFlowControl cc1 sc waitS = do
    mvar <- newEmptyMVar
    E.bracket (forkIO $ server mvar) killThread $ \_ -> client mvar
  where
    content = BS.replicate (limit * 4) 97
    client mvar = do
        waitS
        res <- C.run cc1 $ \conn -> do
            query "first" conn
            takeResumptionInfo conn
        threadDelay 50000
        let cc2 = cc1{ccResumption = res, ccUse0RTT = True}
        C.run cc2 $ \conn -> do
            s <- stream conn
            sendStream s content
            shutdownStream s
            void $ recvStream s 1024
        takeMVar mvar
    server mvar = S.run sc serv
      where
        serv conn = do
            s <- acceptStream conn
            bs <- recvAll s id
            sendStream s "bye"
            closeStream s
            when (bs == content) $ putMVar mvar ()
    recvAll s build = do
        bs <- recvStream s 1024
        if BS.null bs
            then return $ BS.concat $ build []
            else recvAll s (build . (bs :))

-- | The remembered limits are what let 0-RTT carry anything at all.
--
-- The connection's own send limit starts at zero and the handshake is what
-- raises it, so a client that checks the connection window before the
-- handshake -- which it has to, see above -- has nothing to spend until the
-- handshake is over, and 0-RTT carries no data.  What it may spend is what
-- the previous connection gave it.
--
-- Every packet from the server is dropped here, so the handshake cannot
-- finish and a send that waits for it waits for good.
test0RTTSendsEarly :: ServerConfig -> IO () -> IO ()
test0RTTSendsEarly sc waitS =
    E.bracket (forkIO server) killThread $ \_ -> do
        waitS
        resVar <- newEmptyMVar
        withPipe (DropServerPacket []) $ do
            res <- C.run testClientConfigR $ \conn -> do
                query "first" conn
                takeResumptionInfo conn
            putMVar resVar res
        res <- takeMVar resVar
        threadDelay 50000
        let cc =
                testClientConfigR
                    { ccResumption = res
                    , ccUse0RTT = True
                    }
        sent <- newEmptyMVar
        -- The client is held open past the send so that the connection does
        -- not tear down before the take below, and killed with the test so
        -- that it does not outlive it.  Left to run out its own delay, it
        -- went on sending Initial packets to the port the relay had just
        -- given up, and the relay of whatever test came next latched onto
        -- it: that test's client was then ignored for every datagram it
        -- sent and failed on the idle timeout, ten seconds later and with
        -- nothing to say why.
        let client = ignoreQUIC $ C.run cc $ \conn -> do
                s <- stream conn
                sendStream s $ BS.replicate limit 97
                putMVar sent ()
                threadDelay 5000000
        withPipe (DropServerPacket [0 .. 50]) $
            E.bracket (forkIO client) killThread $ \_ ->
                Timeout.timeout 2000000 (takeMVar sent) `shouldReturn` Just ()
  where
    server = S.run sc $ \conn -> do
        s <- acceptStream conn
        void $ recvStream s 1024
        sendStream s "bye"
        closeStream s
    ignoreQUIC :: IO () -> IO ()
    ignoreQUIC act = act `E.catch` \(_ :: E.SomeException) -> return ()

testHandshake2
    :: ClientConfig
    -> ServerConfig
    -> IO ()
    -> (HandshakeMode13, HandshakeMode13)
    -> Bool
    -> IO ()
testHandshake2 = testHandshake2With return

-- | 'testHandshake2', with what the first connection gave for resumption
--   passed through the action before the second connection uses it.
testHandshake2With
    :: (ResumptionInfo -> IO ResumptionInfo)
    -> ClientConfig
    -> ServerConfig
    -> IO ()
    -> (HandshakeMode13, HandshakeMode13)
    -> Bool
    -> IO ()
testHandshake2With through = testHandshake2With' through (\_ -> return ())

-- | 'testHandshake2With', running the action first on the second connection.
testHandshake2With'
    :: (ResumptionInfo -> IO ResumptionInfo)
    -> (Connection -> IO ())
    -> ClientConfig
    -> ServerConfig
    -> IO ()
    -> (HandshakeMode13, HandshakeMode13)
    -> Bool
    -> IO ()
testHandshake2With' through early cc1 sc waitS (mode1, mode2) use0RTT = do
    mvar <- newEmptyMVar
    E.bracket (forkIO $ server mvar) killThread $ \_ -> client mvar
  where
    runClient cc mode action = C.run cc $ \conn -> do
        void $ action conn
        handshakeMode <$> getConnectionInfo conn `shouldReturn` mode
        takeResumptionInfo conn
    client mvar = do
        waitS
        res <- runClient cc1 mode1 (query "first") >>= through
        threadDelay 50000
        let cc2 =
                cc1
                    { ccResumption = res
                    , ccUse0RTT = use0RTT
                    }
        void $ runClient cc2 mode2 $ \conn -> early conn >> query "second" conn
        takeMVar mvar
    server mvar = S.run sc serv
      where
        serv conn = do
            s <- acceptStream conn
            bs <- recvStream s 1024
            sendStream s "bye"
            closeStream s
            when (bs == "second") $ putMVar mvar ()

testHandshake3
    :: ClientConfig
    -> ClientConfig
    -> ServerConfig
    -> IO ()
    -> (QUICException -> Bool)
    -> IO ()
testHandshake3 cc1 cc2 sc waitS selector = do
    mvar <- newEmptyMVar
    E.bracket (forkIO $ server mvar) killThread $ \_ -> client mvar
  where
    client mvar = do
        waitS
        C.run cc1 (query "first") `shouldThrow` selector
        C.run cc2 (query "second") `shouldReturn` ()
        takeMVar mvar
    server mvar = S.run sc $ \conn -> do
        s <- acceptStream conn
        recvStream s 1024 `shouldReturn` "second"
        sendStream s "bye"
        closeStream s
        putMVar mvar ()

-- | A first connection to a server allowing a hundred streams, for its
--   resumption information.
resumeFrom :: ClientConfig -> ServerConfig -> IO () -> IO ResumptionInfo
resumeFrom cc sc waitS =
    -- The server is waited for: on Windows, one still ending takes what is
    -- for the next, on the same port.
    withAsync (S.run sc1 serv) $ \_ -> do
        waitS
        C.run cc $ \conn -> do
            s <- stream conn
            sendStream s "first"
            shutdownStream s
            _ <- recvStream s 1024
            takeResumptionInfo conn
  where
    sc1 = sc{scParameters = (scParameters sc){initialMaxStreamsBidi = 100}}
    serv conn = do
        s <- acceptStream conn
        _ <- recvStream s 1024
        sendStream s "bye"
        closeStream s

-- | The same server, as far as its session tickets go, then allowing
--   three streams.  RFC 9000 Sec 7.4.1 has the client keep to what it
--   remembers only for 0-RTT.  The limits only ever rose on the client, so
--   a resumed connection went on opening streams up to the hundred, and the
--   server closed it with STREAM_LIMIT_ERROR.
--
-- Answers how the second connection went and how many streams it opened
-- in a second and a half.
testLoweredLimits
    :: ClientConfig -> ServerConfig -> IO () -> IO (HandshakeMode13, Int)
testLoweredLimits cc1 sc waitS = do
    res <- resumeFrom cc1 sc waitS
    threadDelay 100000
    E.bracket (forkIO $ S.run sc2 serv) killThread $ \_ -> do
        waitS
        C.run cc1{ccResumption = res} $ \conn -> do
            opened <- newIORef (0 :: Int)
            _ <- Timeout.timeout 1500000 $ forever $ do
                s <- stream conn
                sendStream s "x"
                atomicModifyIORef' opened $ \x -> (x + 1, ())
            (,) <$> (handshakeMode <$> getConnectionInfo conn) <*> readIORef opened
  where
    sc2 = sc{scParameters = (scParameters sc){initialMaxStreamsBidi = 3}}
    serv conn = forever $ void $ acceptStream conn

-- | As above, but the client sends 0-RTT, which the server rejects.  RFC
--   9001 Sec 4.6.2: the client then resets what it set up for 0-RTT.  It
--   kept the hundred streams it remembered and the server closed it with
--   STREAM_LIMIT_ERROR.
testRejected0RTTLimits
    :: ClientConfig -> ServerConfig -> IO () -> IO (HandshakeMode13, Int)
testRejected0RTTLimits cc1 sc waitS = do
    res <- resumeFrom cc1 sc{scUse0RTT = True} waitS
    threadDelay 100000
    E.bracket (forkIO $ S.run sc2 serv) killThread $ \_ -> do
        waitS
        C.run cc1{ccResumption = res, ccUse0RTT = True} $ \conn -> do
            waitEstablished conn
            opened <- newIORef (0 :: Int)
            _ <- Timeout.timeout 1500000 $ forever $ do
                s <- stream conn
                sendStream s "x"
                atomicModifyIORef' opened $ \x -> (x + 1, ())
            (,) <$> (handshakeMode <$> getConnectionInfo conn) <*> readIORef opened
  where
    sc2 =
        sc
            { scUse0RTT = False
            , scParameters = (scParameters sc){initialMaxStreamsBidi = 3}
            }
    serv conn = forever $ void $ acceptStream conn

-- | As above, but the ticket has expired, so tls sends no 0-RTT while the
--   client has set the limits it remembered for 0-RTT all the same.
testExpired0RTTLimits
    :: ClientConfig -> ServerConfig -> IO () -> IO (HandshakeMode13, Int)
testExpired0RTTLimits cc1 sc waitS = do
    res <- resumeFrom cc1 sc{scUse0RTT = True, scTicketLifetime = 1} waitS
    threadDelay 2000000
    E.bracket (forkIO $ S.run sc2 serv) killThread $ \_ -> do
        waitS
        C.run cc1{ccResumption = res, ccUse0RTT = True} $ \conn -> do
            waitEstablished conn
            opened <- newIORef (0 :: Int)
            _ <- Timeout.timeout 1500000 $ forever $ do
                s <- stream conn
                sendStream s "x"
                atomicModifyIORef' opened $ \x -> (x + 1, ())
            (,) <$> (handshakeMode <$> getConnectionInfo conn) <*> readIORef opened
  where
    sc2 =
        sc
            { scUse0RTT = True
            , scParameters = (scParameters sc){initialMaxStreamsBidi = 3}
            }
    serv conn = forever $ void $ acceptStream conn

-- | As above, but with 0-RTT and fifty streams where the server gave a
--   hundred before, lowered as 'lower' says.  RFC 9000 Sec 7.4.1: a
--   server that lowers them MUST NOT accept 0-RTT, and a client MAY close
--   on one that does.  The client opens one stream, within either.
--   Answers how the connection went.
testLowered0RTT
    :: ClientConfig
    -> ServerConfig
    -> IO ()
    -> (ServerConfig -> ServerConfig)
    -> IO HandshakeMode13
testLowered0RTT cc1 sc waitS lower = do
    res <- resumeFrom cc1 sc waitS
    threadDelay 100000
    E.bracket (forkIO $ S.run sc2 serv) killThread $ \_ -> do
        waitS
        C.run cc1{ccResumption = res, ccUse0RTT = True} $ \conn -> do
            s <- stream conn
            sendStream s "x"
            -- The mode says nothing before.
            waitEstablished conn
            threadDelay 1000000
            handshakeMode <$> getConnectionInfo conn
  where
    -- The hundred streams 'resumeFrom' allows, lowered.
    sc2 = lower sc{scParameters = (scParameters sc){initialMaxStreamsBidi = 100}}
    serv conn = forever $ void $ acceptStream conn

-- | Sent before the handshake is over, so in 0-RTT.
challengeIn0RTT :: Connection -> IO ()
challengeIn0RTT conn =
    sendFrames
        conn
        RTT0Level
        [PathChallenge (PathData "\x01\x02\x03\x04\x05\x06\x07\x08")]

doubleHandshakeDone :: EncryptionLevel -> Plain -> Plain
doubleHandshakeDone _ plain = plain{plainFrames = concatMap twice $ plainFrames plain}
  where
    twice HandshakeDone = [HandshakeDone, HandshakeDone]
    twice f = [f]

emptyNewToken :: EncryptionLevel -> Plain -> Plain
emptyNewToken _ plain = plain{plainFrames = map empty $ plainFrames plain}
  where
    empty (NewToken _) = NewToken ""
    empty f = f

frameEncodingErrorSent :: QUICException -> Bool
frameEncodingErrorSent (TransportErrorIsSent FrameEncodingError _) = True
frameEncodingErrorSent _ = False

transportParameterErrorSent :: QUICException -> Bool
transportParameterErrorSent (TransportErrorIsSent TransportParameterError _) = True
transportParameterErrorSent _ = False

protocolViolation :: QUICException -> Bool
protocolViolation (TransportErrorIsSent ProtocolViolation _) = True
protocolViolation _ = False
