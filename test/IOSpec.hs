{-# LANGUAGE NumericUnderscores #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE TypeApplications #-}

module IOSpec where

import Control.Concurrent
import Control.Concurrent.Async
import Control.Concurrent.STM (
    STM,
    atomically,
    check,
    newTVarIO,
    orElse,
    readTVar,
    readTVarIO,
    registerDelay,
    writeTVar,
 )
import Control.Exception qualified as E
import Control.Monad
import Data.Bits (shiftR)
import Data.ByteString qualified as BS
import Data.ByteString.Short qualified as Short
import Data.Foldable (toList)
import Data.IORef
import Data.Maybe (isNothing)
import Data.Sequence qualified as Seq
import GHC.Conc (getUncaughtExceptionHandler, setUncaughtExceptionHandler)
import Network.Control (TxFlow (..), txfSent)
import Network.Socket qualified as NS
import Network.Socket.ByteString qualified as NSB
import System.Directory (listDirectory)
import System.FilePath ((</>))
import System.Timeout qualified as Timeout
import Test.Hspec

import Network.QUIC
import Network.QUIC.Client qualified as C
import Network.QUIC.Internal
import Network.QUIC.Server

import Config
import PacketSpec (makeConnections)

spec :: Spec
spec = do
    runIO prepareQlog
    sc0 <- runIO makeTestServerConfigR
    var <- runIO newEmptyMVar
    let sc =
            sc0
                { scHooks =
                    (scHooks sc0)
                        { onServerReady = putMVar var ()
                        }
                }
    let cc = setClientQlog testClientConfigR
    -- With a timeout: 'run' reports a server it could not start, but it is
    -- reported to whoever forked it, and that is not us.  Without this the
    -- take never returns and the whole suite stops rather than failing.
    let waitS =
            Timeout.timeout 5000000 (takeMVar var) >>= \r -> case r of
                Just () -> return ()
                Nothing -> expectationFailure "server never became ready"
    -- RFC 9000 Sec 6.2 and 17.2.5.2: once a packet from the server has been
    -- processed, a Version Negotiation or Retry packet is to be discarded.
    -- The connection has moved to Version2 by compatible negotiation.
    describe "a forged packet after the handshake" $ do
        it "ignores Version Negotiation" $
            testInjected cc sc waitS $ \dcid scid ->
                encodeVersionNegotiationPacket $
                    VersionNegotiationPacket dcid scid [Version1]
        it "ignores Retry" $
            testInjected cc sc waitS $ \dcid scid ->
                encodeRetryPacket $
                    RetryPacket Version2 dcid (toCID "forged") "token" (Left scid)
    -- The offset of queued data used to be taken when it was sent.  A
    -- sender cancelled after taking an entry from the queue lost it, and
    -- the next entry was then sent at its offset (HTTP/3 got DATA where
    -- its HEADERS were and closed with H3_FRAME_UNEXPECTED).
    describe "queued stream data" $
        it "has its offset from when it was queued" $ do
            scq <- makeTestServerConfig
            (clientConn, _) <- makeConnections scq Version1
            strm <- addStream clientConn 0
            setTxMaxData clientConn 1000
            setTxMaxStreamData strm 1000
            sendStream strm "HEADER"
            sendStream strm $ BS.replicate 16 0
            let offset (TxStreamData _ off _ len _) = (off, len)
            -- The first one taken and lost: the second keeps its offset.
            _ <- takeSendStreamQ clientConn
            offset <$> takeSendStreamQ clientConn `shouldReturn` (6, 16)
    -- A client is known by the CID it chose for the server until it hears of
    -- the server's.  The queue of one that ended used to stay.
    describe "the queue of a connection by the client's choice" $ do
        it "is forgotten when the connection ends" $ do
            dict <- newRecvQDict
            let key = toCID "12345678"
            (q1, found1) <- lookupInsertRecvQDict dict key
            found1 `shouldBe` False
            (q1', found1') <- lookupInsertRecvQDict dict key
            (q1' == q1, found1') `shouldBe` (True, True)
            -- Another connection's queue is not forgotten for this one.
            q0 <- newRecvQ =<< newRecvBudget maxBound
            deleteRecvQDict dict key q0
            snd <$> lookupInsertRecvQDict dict key `shouldReturn` True
            deleteRecvQDict dict key q1
            (q2, found2) <- lookupInsertRecvQDict dict key
            (q2 == q1, found2) `shouldBe` (False, False)
        -- An LRU of 100 used to push it out, and a retransmitted Initial
        -- then started a second connection.
        it "is kept however many connections come after it" $ do
            dict <- newRecvQDict
            let key = toCID "first and longer"
            _ <- lookupInsertRecvQDict dict key
            forM_ [1 .. 200 :: Int] $ \i ->
                lookupInsertRecvQDict dict $ toCID $ BS.pack [fromIntegral i]
            snd <$> lookupInsertRecvQDict dict key `shouldReturn` True
    -- RFC 9000 Sec 10.1: 0 is no idle timeout, the effective one is the
    -- smaller of the two advertised, and it is at least three times the PTO.
    describe "the idle timeout" $ do
        it "is the peer's when ours is 0, and none when both are" $ do
            sci <- makeTestServerConfig
            (conn, _) <- makeConnections sci Version1
            writeIORef (minIdleTimeout conn) 0
            getIdleTimeout conn `shouldReturn` Nothing
            setMinIdleTimeout conn 0
            getIdleTimeout conn `shouldReturn` Nothing
            setMinIdleTimeout conn 20_000_000
            getIdleTimeout conn `shouldReturn` Just 20_000_000
            setMinIdleTimeout conn 30_000_000
            getIdleTimeout conn `shouldReturn` Just 20_000_000
        it "is at least three times the PTO" $ do
            sci <- makeTestServerConfig
            (conn, _) <- makeConnections sci Version1
            writeIORef (minIdleTimeout conn) 1000
            pto <- getPTO $ connLDCC conn
            getIdleTimeout conn `shouldReturn` Just (3 * pto)
    -- Waiting for the FIN to go out could only end with the connection.
    describe "closeStreamWith" $
        it "gives up waiting for the FIN, with it queued and the stream closed" $ do
            scg <- makeTestServerConfig
            (clientConn, _) <- makeConnections scg Version1
            s <- addStream clientConn 0
            -- No sender runs here: the FIN is never sent.
            closeStreamWith s (ApplicationProtocolError 0) (return "given up")
                `shouldReturn` Left ("given up" :: String)
            let fin (TxStreamData _ _ _ _ f) = f
            fin <$> takeSendStreamQ clientConn `shouldReturn` True
            isTxStreamClosed s `shouldReturn` True
            isRxStreamClosed s `shouldReturn` True
    -- What a stream or the connection has ready comes first, and giving up
    -- takes nothing: the stream is read on, the stream accepted later.
    describe "recvStreamWith and acceptStreamWith" $ do
        it "give up with nothing taken, and leave the stream to read on" $ do
            scr <- makeTestServerConfig
            (clientConn, _) <- makeConnections scr Version1
            s <- addStream clientConn 0
            recvStreamWith s 10 (return ("given up" :: String))
                `shouldReturn` Left "given up"
            putRecvStreamQ s "data"
            recvStreamWith s 10 (return ("given up" :: String)) `shouldReturn` Right "data"
        it "accept a stream waiting rather than give up" $ do
            scr <- makeTestServerConfig
            (clientConn, _) <- makeConnections scr Version1
            fmap streamId <$> acceptStreamWith clientConn (return ("given up" :: String))
                `shouldReturn` Left "given up"
            s <- addStream clientConn 1
            putInput clientConn $ InpStream s
            fmap streamId <$> acceptStreamWith clientConn (return ("given up" :: String))
                `shouldReturn` Right 1
    -- RFC 9000 Sec 13.3: stream data is resent unless the stream is reset.
    describe "a lost STREAM frame" $
        it "is not resent once its stream is reset" $ do
            scr <- makeTestServerConfig
            (clientConn, _) <- makeConnections scr Version1
            s0 <- addStream clientConn 0
            s4 <- addStream clientConn 4
            now <- getTimeMicrosecond
            let frames = [StreamF 0 0 ["zero"] False, StreamF 4 0 ["four"] False]
                hdr = Short $ toCID ""
                spkt =
                    ( mkSentPacket
                        1
                        RTT1Level
                        (PlainPacket hdr (Plain (Flags 0) 1 frames 0))
                        emptyPeerPacketNumbers
                        True
                    )
                        { spTimeSent = now
                        , spStreamResets =
                            StreamResets [(0, streamResetTx s0), (4, streamResetTx s4)]
                        }
            -- Reset after it was sent: the stream also leaves the table.
            resetStream s0 $ ApplicationProtocolError 0
            gone <- isNothing <$> findStream clientConn 0
            gone `shouldBe` True
            retransmit (connLDCC clientConn) $ Seq.singleton spkt
            Just (PlainPacket _ plain, resets) <-
                atomically $ takeRetransSTM clientConn RTT1Level
            adjustForRetransmit clientConn resets (plainFrames plain)
                `shouldReturn` [StreamF 4 0 ["four"] False]
    -- RFC 9000 Sec 4.1: two streams sending at once used to both see the
    -- same connection window and queue twice what MAX_DATA allowed.
    describe "the connection window" $
        it "is not given to two streams sending at once" $ do
            scw <- makeTestServerConfig
            (clientConn, _) <- makeConnections scw Version1
            overs <- forM [0 .. 999] $ \i -> do
                s1 <- addStream clientConn (8 * i)
                s2 <- addStream clientConn (8 * i + 4)
                setTxMaxStreamData s1 100
                setTxMaxStreamData s2 100
                base <- txfSent <$> atomically (readConnectionFlowTx clientConn)
                setTxMaxData clientConn $ base + 100
                let send s = Timeout.timeout 1000 $ sendStream s $ BS.replicate 100 0
                _ <- concurrently (send s1) (send s2)
                sent <- txfSent <$> atomically (readConnectionFlowTx clientConn)
                return $ sent - base
            filter (> 100) overs `shouldBe` []
    -- A stream reset while 'sendStream' waits for the window used to have
    -- its data counted by the connection but not in the final size.
    describe "a stream reset while sending" $
        it "takes nothing from the connection window" $ do
            scr <- makeTestServerConfig
            (clientConn, _) <- makeConnections scr Version1
            s <- addStream clientConn 0
            setTxMaxStreamData s 100
            base <- txfSent <$> atomically (readConnectionFlowTx clientConn)
            setTxMaxData clientConn base
            r <- newEmptyMVar
            _ <- forkIO $ E.try (sendStream s $ BS.replicate 100 0) >>= putMVar r
            threadDelay 100000 -- waiting for the window
            resetStream s $ ApplicationProtocolError 0
            setTxMaxData clientConn $ base + 100
            res <- takeMVar r :: IO (Either QUICException ())
            sent <- txfSent <$> atomically (readConnectionFlowTx clientConn)
            sent - base `shouldBe` 0
            either show (const "sent") res `shouldBe` show StreamIsClosed
    -- The peer's windows were the only bound, so one that opened them wide
    -- could have us queue all that the application had to send.
    describe "the queue of stream data" $ do
        let chunk = BS.replicate 65536 0
            chunks = maxSendStreamQBytes `div` BS.length chunk
            wide = do
                scq <- makeTestServerConfig
                (conn, _) <- makeConnections scq Version1
                s <- addStream conn 0
                setTxMaxStreamData s $ 2 ^ (60 :: Int)
                setTxMaxData conn $ 2 ^ (60 :: Int)
                return (conn, s)
            soon s dat = do
                late <- registerDelay 50000
                sendStreamWith s dat $ readTVar late >>= check
            fill s = replicateM_ chunks $ sendStream s chunk
        it "makes a sender wait when full, until half of it is taken" $ do
            (conn, s) <- wide
            fill s
            soon s chunk `shouldReturn` Left ()
            replicateM_ (chunks `div` 2 - 1) $ takeSendStreamQ conn
            soon s chunk `shouldReturn` Left ()
            -- A part of an entry counts too.
            Just (TxStreamData _ off dats len _) <- tryPeekSendStreamQ conn
            let rest = map (BS.drop 100) dats
            replaceSendStreamQ conn $ TxStreamData s (off + 100) rest (len - 100) False
            soon s chunk `shouldReturn` Left ()
            void $ takeSendStreamQ conn
            soon s chunk `shouldReturn` Right ()
        it "takes one large write whole" $ do
            (_, s) <- wide
            soon s (BS.replicate (4 * maxSendStreamQBytes) 0) `shouldReturn` Right ()
        it "lets go of a sender when its stream is reset" $ do
            (_, s) <- wide
            fill s
            withAsync (sendStream s chunk) $ \a -> do
                threadDelay 20000
                resetStream s $ ApplicationProtocolError 0
                wait a `shouldThrow` (\e -> case e of StreamIsClosed -> True; _ -> False)
        it "lets go of a sender when the connection ends" $ do
            (conn, s) <- wide
            fill s
            withAsync (sendStream s chunk) $ \a -> do
                threadDelay 20000
                setConnectionEnd conn $ E.toException $ ConnectionIsClosed "end"
                wait a `shouldThrow` (\e -> case e of ConnectionIsClosed _ -> True; _ -> False)
    describe "giving up" $ do
        it "gives up sending when the window stays closed" $ do
            scg <- makeTestServerConfig
            (clientConn, _) <- makeConnections scg Version1
            s <- addStream clientConn 0
            setTxMaxStreamData s 100
            base <- txfSent <$> atomically (readConnectionFlowTx clientConn)
            setTxMaxData clientConn base
            late <- registerDelay 100000
            sendStreamWith s (BS.replicate 100 0) (readTVar late >>= check)
                `shouldReturn` Left ()
        it "gives up opening a stream when the peer allows no more" $ do
            scg <- makeTestServerConfig
            (clientConn, _) <- makeConnections scg Version1
            let open n
                    | n > (1000 :: Int) = return False
                    | otherwise =
                        streamWith clientConn (return ())
                            >>= either (const $ return True) (const $ open (n + 1))
            open 0 `shouldReturn` True
        it "gives up the handshake with runWith" $
            E.bracket (NS.socket NS.AF_INET NS.Datagram NS.defaultProtocol) NS.close $ \s -> do
                NS.bind s $ NS.SockAddrInet 0 $ NS.tupleToHostAddress (127, 0, 0, 1)
                port <- NS.socketPort s
                late <- registerDelay 300000
                let ccg =
                        cc
                            { ccServerName = "127.0.0.1"
                            , ccPortName = show port
                            }
                r <-
                    Timeout.timeout 5000000 $
                        C.runWith ccg (\_ -> return ()) (readTVar late >>= check >> return "late")
                r `shouldBe` Just (Left "late" :: Either String ())
        it "gives up an established connection with runWith" $
            withSilentServer $ do
                late <- registerDelay 500000
                r <-
                    Timeout.timeout 5000000 $
                        C.runWith
                            testClientConfig
                            (\conn -> waitEstablished conn >> threadDelay 3000000 >> return "done")
                            (readTVar late >>= check >> return "late")
                r `shouldBe` Just (Left ("late" :: String) :: Either String String)
        it "returns what is done before it gives up with runWith" $
            withSilentServer $ do
                late <- registerDelay 3000000
                r <-
                    Timeout.timeout 5000000 $
                        C.runWith
                            testClientConfig
                            (\conn -> waitEstablished conn >> return "done")
                            (readTVar late >>= check >> return "late")
                r `shouldBe` Just (Right "done" :: Either String String)
        it "does not give up on a client done when the give-up comes" $
            -- The protocol threads were still finishing when the give-up
            -- came, and it won over what the client had returned.
            withSilentServer $ do
                fired <- newTVarIO False
                r <-
                    Timeout.timeout 5000000 $
                        C.runWith
                            testClientConfig
                            ( \conn -> do
                                waitEstablished conn
                                atomically $ writeTVar fired True
                                return "done"
                            )
                            (readTVar fired >>= check >> return "late")
                r `shouldBe` Just (Right "done" :: Either String String)
        -- The server closing with NO_ERROR ended the watcher of the give-up,
        -- and an action at work on something else was waited for anyway.
        it "gives up an action at work after the server closed with runWith" $
            withServerDoing (return ()) $ do
                late <- registerDelay 500000
                r <-
                    Timeout.timeout 5000000 $
                        C.runWith
                            testClientConfig
                            (\conn -> waitEstablished conn >> threadDelay 10000000 >> return "done")
                            (readTVar late >>= check >> return "late")
                r `shouldBe` Just (Left ("late" :: String) :: Either String String)
    -- The closers went on sending on the listening sockets for 3 PTO after
    -- 'run' had returned and the caller was free to close them.
    describe "a server stopped with a connection" $
        it "returns once the connection's closer is done" $ do
            scs <- makeTestServerConfig
            closed <- newIORef False
            ready <- newEmptyMVar
            let scs' =
                    scs
                        { scHooks =
                            (scHooks scs)
                                { onServerReady = putMVar ready ()
                                , -- Slow, for a closer still at it when the
                                  -- connection's own thread has ended.
                                  onCloseCompleted = threadDelay 2000000 >> writeIORef closed True
                                }
                        }
                server conn = waitEstablished conn >> stop conn >> threadDelay 3000000
                client = do
                    takeMVar ready
                    void $
                        E.try @E.SomeException $
                            C.run testClientConfig $ \conn ->
                                waitEstablished conn >> threadDelay 3000000
            -- Read as soon as 'run' returns: the client's own ending, when
            -- it is killed, takes long enough to hide a closer still at it.
            r <- E.bracket (forkIO client) killThread $ \_ ->
                Timeout.timeout 10000000 (run scs' server >> readIORef closed)
            r `shouldBe` Just True
    describe "a stateless reset to the client" $
        it "ends the connection with ConnectionIsReset" $
            testStatelessResetReceived cc sc waitS
    describe "max_udp_payload_size" $ do
        it "bounds the datagrams each side sends" $ do
            let small p = p{maxUdpPayloadSize = 1200}
                cc' = cc{ccParameters = small $ ccParameters cc}
                sc' = sc{scParameters = small $ scParameters sc}
            ref <- newIORef []
            withPipe (RecordSizes ref) $ testEcho cc' sc' waitS 20
            sizes <- readIORef ref
            [siz | (True, siz) <- sizes] `shouldSatisfy` all (<= 1200)
            [siz | (False, siz) <- sizes] `shouldSatisfy` all (<= 1200)
            -- Data went both ways in full-sized packets.
            [siz | (True, siz) <- sizes] `shouldSatisfy` elem 1200
            [siz | (False, siz) <- sizes] `shouldSatisfy` elem 1200
    describe "STOP_SENDING in a burst" $ do
        it "resets every stream (20)" $ testStopMany cc sc waitS 20
        it "resets every stream (40)" $ testStopMany cc sc waitS 40
    describe "handshake" $ do
        it "can exchange data when the server's first flight is lost" $ do
            withPipe (DropServerPacket [0, 1, 2]) $ testSendRecv cc sc waitS 20
    describe "send & recv" $ do
        it "can exchange data on random dropping" $ do
            withPipe (Randomly 20) $ testSendRecv cc sc waitS 1000
        it "can exchange data on server 0" $ do
            withPipe (DropServerPacket [0]) $ testSendRecv cc sc waitS 20
        it "can exchange data on server 1" $ do
            withPipe (DropServerPacket [1]) $ testSendRecv cc sc waitS 20
        it "can exchange data on server 2" $ do
            withPipe (DropServerPacket [2]) $ testSendRecv cc sc waitS 20
        it "can exchange data on server 3" $ do
            withPipe (DropServerPacket [3]) $ testSendRecv cc sc waitS 20
        it "can exchange data on server 4" $ do
            withPipe (DropServerPacket [4]) $ testSendRecv cc sc waitS 20
        it "can exchange data on server 5" $ do
            withPipe (DropServerPacket [5]) $ testSendRecv cc sc waitS 20
        it "can exchange data on server 6" $ do
            withPipe (DropServerPacket [6]) $ testSendRecv cc sc waitS 20
        it "can exchange data on server 7" $ do
            withPipe (DropServerPacket [7]) $ testSendRecv cc sc waitS 20
        it "can exchange data on server 8" $ do
            withPipe (DropServerPacket [8]) $ testSendRecv cc sc waitS 20
        it "can exchange data on server 9" $ do
            withPipe (DropServerPacket [9]) $ testSendRecv cc sc waitS 20
        it "can exchange data on server 10" $ do
            withPipe (DropServerPacket [10]) $ testSendRecv cc sc waitS 20
        it "can exchange data on server 11" $ do
            withPipe (DropServerPacket [11]) $ testSendRecv cc sc waitS 20
        it "can exchange data on client 0" $ do
            withPipe (DropClientPacket [0]) $ testSendRecv cc sc waitS 20
        it "can exchange data on client 1" $ do
            withPipe (DropClientPacket [1]) $ testSendRecv cc sc waitS 20
        it "can exchange data on client 2" $ do
            withPipe (DropClientPacket [2]) $ testSendRecv cc sc waitS 20
        it "can exchange data on client 3" $ do
            withPipe (DropClientPacket [3]) $ testSendRecv cc sc waitS 20
        it "can exchange data on client 4" $ do
            withPipe (DropClientPacket [4]) $ testSendRecv cc sc waitS 20
        it "can exchange data on client 5" $ do
            withPipe (DropClientPacket [5]) $ testSendRecv cc sc waitS 20
        it "can exchange data on client 6" $ do
            withPipe (DropClientPacket [6]) $ testSendRecv cc sc waitS 20
        it "can exchange data on client 7" $ do
            withPipe (DropClientPacket [7]) $ testSendRecv cc sc waitS 20
        it "can exchange data on client 8" $ do
            withPipe (DropClientPacket [8]) $ testSendRecv cc sc waitS 20
        it "can exchange data on client 9" $ do
            withPipe (DropClientPacket [9]) $ testSendRecv cc sc waitS 20
        it "can exchange data on client 10" $ do
            withPipe (DropClientPacket [10]) $ testSendRecv cc sc waitS 20
        it "can exchange data on client 11" $ do
            withPipe (DropClientPacket [11]) $ testSendRecv cc sc waitS 20
    describe "recvStream" $ do
        -- https://github.com/kazu-yamamoto/quic/pull/54
        it "don't block if client stop sending first" $ do
            withPipe (Randomly 20) $ testRecvStreamClientStopFirst cc sc waitS
        it "don't block if server stop sending first" $ do
            withPipe (Randomly 20) $ testRecvStreamServerStopFirst cc sc waitS
        -- RFC 9000: https://www.rfc-editor.org/rfc/rfc9000.html
        -- Section 3.5 says STOP_SENDING asks the peer to send RESET_STREAM.
        -- Sections 4.5 and 19.4 define RESET_STREAM Final Size as the
        -- number of bytes sent by the RESET_STREAM sender.
        it "sends RESET_STREAM with the bytes sent as final size" $ do
            withPipe (DropClientPacket []) $ testResetStreamFinalSize cc sc waitS
        it "sends RESET_STREAM with the bytes queued as final size" $ do
            withPipe (DropClientPacket []) $ testResetAfterSend cc sc waitS
        it "tells a stream that was reset from one that ended" $ do
            withPipe (DropClientPacket []) $ testResetReceived cc sc waitS
    describe "closed stream" $ do
        it "ignores a late copy of the data it received on a stream it opened" $ do
            withPipe (DelayServerPacket 300) $ testLateCopy False cc sc waitS
        it "ignores a late copy of the data it received on a stream the peer opened" $ do
            withPipe (DelayClientPacket 300) $ testLateCopy True cc sc waitS
    -- RFC 9000 Sec 17.2.3: 0-RTT goes from client to server only.
    describe "a frame received in 0-RTT" $ do
        let replied serverConn = do
                out <- atomically $ takeOutputSTM serverConn
                case out of
                    OutControl lvl frames -> return (lvl, frames)
                    _ -> fail "no control frames"
        it "has its ACK sent in 1-RTT" $ do
            scz <- makeTestServerConfig
            (_, serverConn) <- makeConnections scz Version1
            processFrame serverConn RTT0Level Ping
            fst <$> replied serverConn `shouldReturn` RTT1Level
        it "has its RESET_STREAM sent in 1-RTT" $ do
            scz <- makeTestServerConfig
            (_, serverConn) <- makeConnections scz Version1
            _ <- addStream serverConn 0
            processFrame serverConn RTT0Level $ StopSending 0 $ ApplicationProtocolError 0
            (lvl, frames) <- replied serverConn
            lvl `shouldBe` RTT1Level
            frames `shouldSatisfy` any isResetStream
    describe "stream limits" $ do
        -- #86: the number the peer may have open is no longer fixed.
        it "announces a raised limit at once and holds a lowered one" $ do
            scl <- makeTestServerConfig
            (_, serverConn) <- makeConnections scl Version1
            let initial = initialMaxStreamsBidi $ getMyParameters serverConn
            setMaxBidiStreams serverConn $ initial + 10
            out <- atomically $ takeOutputSTM serverConn
            case out of
                OutControl RTT1Level [MaxStreams Bidirectional n] -> n `shouldBe` initial + 10
                _ -> expectationFailure "no MAX_STREAMS"
            -- MAX_STREAMS cannot go down, and closing one stream of many
            -- under a lower target gives the peer no new one.
            setMaxBidiStreams serverConn 1
            atomically (isEmptyOutputSTM serverConn) `shouldReturn` True
            checkStreamIdRoom serverConn Bidirectional `shouldReturn` Nothing
        it "keeps the peer's open bidirectional streams within the limit" $ do
            withPipe (DropClientPacket []) $ testOpenStreams cc sc waitS
        it "raises the limit on unidirectional streams by their own number" $ do
            withPipe (DropClientPacket []) $ testUniStreams cc sc waitS
        it "ignores STOP_SENDING for a unidirectional stream it has closed" $ do
            withPipe (DropClientPacket []) $ testStopClosedUni cc sc waitS
    describe "a stream closed before the peer finishes it" $ do
        it "is forgotten once the peer answers STOP_SENDING" $ do
            withPipe (DropClientPacket []) $ testDepartedForgotten cc sc waitS
        it "is kept within the limit when the peer does not answer" $ do
            withPipe (DropClientPacket []) $ testDepartedBounded cc sc waitS
        it "is forgotten when its FIN crosses the close" $ do
            withPipe (DropClientPacket []) $ testFinCrossesClose cc sc waitS
    describe "the server's path" $ do
        it "stays put for a short header packet that does not decrypt" $
            testForgedPath cc sc waitS $ \_ (CID dcid) ->
                BS.concat [BS.singleton 0x40, Short.fromShort dcid, BS.replicate 1100 0x11]
        it "stays put for a Handshake packet that does not decrypt" $
            testForgedPath cc sc waitS $ \ver (CID dcid) ->
                let Version v = ver
                    typ = if ver == Version2 then 0x30 else 0x20
                 in BS.concat
                        [ BS.singleton (0xc0 + typ)
                        , BS.pack [fromIntegral (v `shiftR` n) | n <- [24, 16, 8, 0]]
                        , BS.singleton (fromIntegral $ Short.length dcid)
                        , Short.fromShort dcid
                        , BS.pack [0, 0x44, 0x00]
                        , BS.replicate 1024 0x11
                        ]
        it "follows a client that rebinds" $ testRebindPath cc sc waitS
        it "follows a client back to the address it left" $
            testReturnPath cc sc waitS
        it "follows a client whose old address is dead at once" $
            testMoveAtOnce cc sc waitS
        it "follows a client that moves on before the new one is validated" $
            testMoveTwice cc sc waitS
        it "sends no more than three times what came to a spoofed address" $
            testSpoofedPath cc sc waitS
        it "answers a probe on the path it came in on" $
            testProbeAside cc sc waitS
        it "goes back when the new one is not validated" $
            testSpuriousMigration cc sc waitS 1500000
        -- RFC 9000 Sec 9.3.3.  The new path answers nothing, so a
        -- PATH_CHALLENGE in the client's qlog came on the old one.
        -- The server's socket for a path is the one its packets came in
        -- on.  It used to be the last socket any packet came in on, and the
        -- IPv4 old path was then challenged through the IPv6 socket.
        it "sends each path's packets on that path's socket" $ do
            let sc46 = sc{scAddresses = [("127.0.0.1", testServerPort), ("::1", testServerPort)]}
            testSpuriousMigration6 cc sc46 waitS
        it "challenges the old path too" $
            withTempDir "quic-old-path-qlog" $ \dir -> do
                testSpuriousMigration cc{ccQLog = Just dir} sc waitS 1500000
                logs <- listDirectory dir >>= mapM (BS.readFile . (dir </>))
                any ("path_challenge" `BS.isInfixOf`) logs `shouldBe` True
    describe "a stateless reset" $ do
        it "is smaller than the packet it answers" $ do
            withAsync (run sc $ \_ -> return ()) $ \_ -> do
                waitS
                -- A reset of the server's, sent back to it, as another
                -- server would.  It used to be answered at the same size.
                sizes <- resetSizes [1280, 640, 60]
                sizes `shouldBe` [Just 640, Just 320, Just 30]
    describe "the client's socket" $ do
        it "is closed when the peer ends the connection" $ do
            withPipe (DropClientPacket []) $ testSocketClosed cc sc waitS
    describe "a connection the peer ended with an error" $ do
        it "lets waiting for a state give up" $ do
            withPipe (DropClientPacket []) $ testWaitStateClosed cc sc waitS
        it "lets the application finish by itself" $ do
            withPipe (DropClientPacket []) $ testAppFinishes cc sc waitS
        it "lets the server's application finish by itself" $ do
            withPipe (DropClientPacket []) $ testServerAppFinishes cc sc waitS
        it "cancels an application that does not finish" $ do
            withPipe (DropClientPacket []) $ testAppCancelled cc sc waitS
        it "wakes a thread waiting in acceptStream" $ do
            withPipe (DropClientPacket []) $
                testForkedWait cc sc waitS $
                    \conn -> void $ acceptStream conn
        it "wakes a thread waiting in recvStream" $ do
            withPipe (DropClientPacket []) $
                testForkedWait cc sc waitS $ \conn -> do
                    strm <- stream conn
                    void $ recvStream strm 1024
        it "wakes a thread waiting for a stream the peer allows" $ do
            let sc1 = sc{scParameters = (scParameters sc){initialMaxStreamsBidi = 1}}
            withPipe (DropClientPacket []) $
                testForkedWait cc sc1 waitS $
                    \conn -> void $ stream conn
        it "wakes a thread waiting in waitReadableSTM" $ do
            withPipe (DropClientPacket []) $
                testForkedWait cc sc waitS $ \conn -> do
                    strm <- stream conn
                    atomically $ waitReadableSTM strm
                    void $ recvStream strm 1024
        it "wakes a thread waiting in waitAcceptableSTM" $ do
            withPipe (DropClientPacket []) $
                testForkedWait cc sc waitS $ \conn -> do
                    atomically $ waitAcceptableSTM conn
                    void $ acceptStream conn
        it "wakes a thread waiting in waitFinishedSTM" $ do
            withPipe (DropClientPacket []) $
                testForkedWait cc sc waitS $
                    \conn -> atomically $ waitFinishedSTM conn
        it "wakes a thread waiting for flow control in sendStream" $ do
            withPipe (DropClientPacket []) $
                testForkedWait cc sc waitS $ \conn -> do
                    strm <- stream conn
                    forever $ sendStream strm $ BS.replicate 65536 0
    describe "abortConnection" $ do
        it "wakes a thread waiting in acceptStream at once" $ do
            withPipe (DropClientPacket []) $ testAbortWakes cc sc waitS
    describe "the protocol threads" $ do
        it "return by themselves when one fails" $ do
            ended <- newTVarIO False
            let failing = do
                    atomically $ writeTVar ended True
                    E.throwIO $ userError "failed"
                waiting = atomically $ readTVar ended >>= check
            r <-
                Timeout.timeout 500000 $
                    E.try @E.IOException $
                        runProtocolThreadsWith (return Nothing) [waiting, failing, waiting]
            case r of
                Just (Left _) -> return ()
                _ -> expectationFailure $ show r
        it "cancel one that does not return" $ do
            cancelled <- newEmptyMVar
            let stuck =
                    forever (threadDelay 1000000)
                        `E.catch` \(e :: E.SomeAsyncException) ->
                            putMVar cancelled () >> E.throwIO e
                failing = E.throwIO $ userError "failed"
            r <-
                E.try @E.IOException $ runProtocolThreadsWith (return Nothing) [stuck, failing]
            either (const True) (const False) r `shouldBe` True
            tryTakeMVar cancelled `shouldReturn` Just ()
    describe "the idle timeout" $ do
        it "ends an unused connection as one closed with no error" $ do
            withPipe (DropClientPacket []) $ testIdleTimeout cc sc waitS
        it "times out a connection with a stream waiting on the peer" $ do
            withPipe (DropClientPacket []) $ testIdleStream cc sc waitS
        it "is kept from ending by keepAlive" $ do
            withPipe (DropClientPacket []) $ testKeepAlive cc sc waitS
        it "times out a peer gone during keepAlive" $ do
            silence <- newEmptyMVar
            withPipe (SilenceServer silence) $
                testKeepAliveGone cc sc waitS silence
        it "restarts on the first ack-eliciting packet sent" $ do
            silence <- newEmptyMVar
            withPipe (SilenceServer silence) $
                testIdleRestart cc sc waitS silence
    describe "a client cancelled from outside" $
        it "tells the server it is closing" $
            withPipe (DropClientPacket []) $
                testCancelledClient cc sc waitS
    describe "waitClosers" $ do
        it "waits for a closer until its PTO-based deadline" $
            testWaitClosers (Microseconds 4000000) 3500000 (Just True)
        it "stops a closer past its deadline" $
            testWaitClosers (Microseconds 3500000) 10000000 (Just False)
    describe "a client's own protocol error" $
        it "is told to the server before the application unwinds" $
            withPipe (DropClientPacket []) $
                testClientErrorAtOnce cc sc waitS
    describe "runWith after the client is done" $
        it "gives up sending what is left to a silent peer" $ do
            silence <- newEmptyMVar
            withPipe (SilenceServer silence) $
                testGiveUpFlush cc sc waitS silence
    describe "waiting in STM" $ do
        it "waits for data, and then for what a read leaves" $ do
            withPipe (DropClientPacket []) $ testWaitReadable cc sc waitS
        it "waits for a stream the peer opens" $ do
            withPipe (DropClientPacket []) $ testWaitAcceptable cc sc waitS
    describe "the peer closing with NO_ERROR" $ do
        it "wakes a client waiting in recvStream" $ do
            withPipe (DropClientPacket []) $
                testPeerClosed cc sc waitS Nothing $ \conn -> do
                    strm <- stream conn
                    sendStream strm "ping"
                    void $ recvStream strm 1024
                    recvStream strm 1024
        it "wakes a client waiting in acceptStream" $ do
            withPipe (DropClientPacket []) $
                testPeerClosed cc sc waitS Nothing $ \conn -> do
                    strm <- stream conn
                    sendStream strm "ping"
                    void $ recvStream strm 1024
                    void $ acceptStream conn
                    return ""
        it "lets a client that is not waiting finish" $ do
            withPipe (DropClientPacket []) $
                testPeerClosed cc sc waitS (Just "done") $ \conn -> do
                    strm <- stream conn
                    sendStream strm "ping"
                    void $ recvStream strm 1024
                    threadDelay 300000
                    return "done"
    describe "stream state" $ do
        it "can still send after the peer's RESET_STREAM" $ do
            withPipe (DropClientPacket []) $ testSendAfterReset cc sc waitS
        it "cannot send after the peer's STOP_SENDING" $ do
            withPipe (DropClientPacket []) $ testStopSending cc sc waitS
        it "ends the stream for the reader when it is reset" $ do
            withPipe (DropClientPacket []) $ testRecvAfterReset cc sc waitS
        it "accepts a stream the peer only reset" $ do
            withPipe (DropClientPacket []) $ testResetOnly cc sc waitS
        it "accepts a reset that overtook the data it followed" $ do
            withPipe (DropClientPacket []) $ testResetOvertakes cc sc waitS
        it "accepts a stream the peer is only blocked on" $ do
            withPipe (DropClientPacket []) $ testDataBlockedOpens cc sc waitS
    -- RFC 9000 Sec 13.2.5: the peer takes the delay off its RTT sample.
    it "reports for how long an ACK was held back" $ do
        sconn <- newEmptyMVar
        let server conn = putMVar sconn conn >> forever (acceptStream conn)
            delaysOf conn = do
                SentPackets pkts <- getSentPackets (connLDCC conn) RTT1Level
                return
                    [ ackDelayMicro 3 d
                    | spkt <- toList pkts
                    , let PlainPacket _ plain = spPlainPacket spkt
                    , Ack _ d <- plainFrames plain
                    ]
        withPipe (DropServerPacket []) $
            withAsync (run sc server) $ \_ -> do
                waitS
                C.run cc $ \conn -> do
                    waitEstablished conn
                    strm <- stream conn
                    threadDelay 200000
                    -- One packet alone is acknowledged after 20 ms.
                    sendStream strm "x"
                    threadDelay 100000
                    delays <- takeMVar sconn >>= delaysOf
                    last delays
                        `shouldSatisfy` (\d -> Microseconds 15000 <= d && d < Microseconds 100000)
    -- A peer may close as soon as it has the FIN, before the sender has
    -- marked it as sent: 'shutdownStream' took it for unsent then.
    describe "waiting for the FIN to go out" $ do
        let endedConn = do
                scz <- makeTestServerConfig
                (conn, _) <- makeConnections scz Version1
                strm <- addStream conn 0
                setConnectionEnd conn $ E.toException $ ConnectionIsClosed ""
                return (conn, strm)
            closed (ConnectionIsClosed _) = True
            closed _ = False
        it "waits for the mark if the connection ends while it is being sent" $ do
            (conn, strm) <- endedConn
            atomically $ writeTVar (sessionFinSending $ toSession conn) True
            withAsync (waitFinTx strm) $ \a -> do
                Timeout.timeout 50000 (wait a) `shouldReturn` Nothing
                syncFinTx strm
                atomically $ writeTVar (sessionFinSending $ toSession conn) False
                Timeout.timeout 1000000 (wait a) `shouldReturn` Just ()
        it "throws if the connection ends before it is sent" $ do
            (_, strm) <- endedConn
            waitFinTx strm `shouldThrow` closed
    -- RFC 9000 Sec 3.1: they may arrive before any other frame for a stream
    -- the peer has opened, and used to be lost then.
    describe "STOP_SENDING and MAX_STREAM_DATA before STREAM" $ do
        let newServerConn = do
                scz <- makeTestServerConfig
                snd <$> makeConnections scz Version1
            stopSending sid = StopSending sid $ ApplicationProtocolError 0
        it "stops a stream before its data comes" $
            withPipe (DropClientPacket []) $
                testStopFirst cc sc waitS
        it "raises the limit of a stream before its data comes" $ do
            serverConn <- newServerConn
            processFrame serverConn RTT1Level $ MaxStreamData 0 12345
            mstrm <- findStream serverConn 0
            case mstrm of
                Nothing -> expectationFailure "no stream"
                Just strm -> do
                    txfLimit <$> atomically (readStreamFlowTx strm) `shouldReturn` 12345
                    streamId <$> acceptStream serverConn `shouldReturn` 0
        it "opens no stream again which has been closed" $ do
            serverConn <- newServerConn
            processFrame serverConn RTT1Level $ stopSending 0
            Just strm <- findStream serverConn 0
            delStream serverConn strm
            processFrame serverConn RTT1Level $ stopSending 0
            isNothing <$> findStream serverConn 0 `shouldReturn` True
        it "refuses a stream past the limit" $ do
            serverConn <- newServerConn
            let n = initialMaxStreamsBidi $ getMyParameters serverConn
                overLimit (TransportErrorIsSent StreamLimitError _) = True
                overLimit _ = False
            processFrame serverConn RTT1Level (stopSending $ fromIntegral n * 4)
                `shouldThrow` overLimit
    describe "final size" $ do
        it "refuses a final size that is not the one already known" $ do
            withPipe (DropClientPacket []) $
                testFinalSize cc sc waitS [StreamF 0 0 ["ab"] True, StreamF 0 0 ["abcd"] True]
        it "refuses a final size below what the stream has reached" $ do
            withPipe (DropClientPacket []) $
                testFinalSize cc sc waitS [StreamF 0 0 ["abcd"] False, StreamF 0 0 ["ab"] True]
        it "refuses stream data beyond the final size" $ do
            withPipe (DropClientPacket []) $
                testFinalSize cc sc waitS [StreamF 0 0 ["ab"] True, StreamF 0 2 ["cd"] False]
        it "counts what the application never reads against the connection" $ do
            withPipe (DropClientPacket []) $ testCloseWithoutReading cc sc waitS
        it "counts what arrives after the application has closed the stream" $ do
            withPipe (DropClientPacket []) $ testCloseWhileArriving cc sc waitS
        it "counts a reset stream's final size against the connection" $ do
            withPipe (DropClientPacket []) $ testResetCountsAgainstTheWindow cc sc waitS
        it "holds a reset stream's final size to the stream's limit" $ do
            withPipe (DropClientPacket []) $ testResetOverStreamLimit cc sc waitS
        it "counts the gaps of a stream against the connection" $ do
            withPipe (DropClientPacket []) $ testGapCountsAgainstTheWindow cc sc waitS
        it "holds a closed stream to the stream's limit" $ do
            withPipe (DropClientPacket []) $
                testDepartedOverLimit (100000, 1000) cc sc waitS
        it "holds a closed stream to the connection's limit" $ do
            withPipe (DropClientPacket []) $
                testDepartedOverLimit (1000, 100000) cc sc waitS
    describe "closing" $ do
        it "tells the peer when the application gives up" $ do
            withPipe (DropClientPacket []) $ testServerThrows cc sc waitS
        it "says why the peer ended the connection, not what the application made of it" $ do
            withPipe (DropClientPacket []) $ testPeerReasonWins cc sc waitS
        it
            "closes a normal end with the application's code, a normal end to a peer told of it"
            $ do
                withPipe (DropClientPacket []) $ testNormalClose cc sc waitS True
                withPipe (DropClientPacket []) $ testNormalClose cc sc waitS False
        it "wakes a thread waiting on a connection taken down from outside" $ do
            withPipe (DropClientPacket []) $ testTakenDown cc sc waitS
        it "tells the peer before waiting for the application" $ do
            withPipe (DropClientPacket []) $ testSlowApp cc sc waitS
        it "leaves nothing uncaught when stopped as a connection ends" $ do
            withPipe (DropClientPacket []) $ noUncaught $ testSlowApp cc sc waitS
    describe "port handover" $ do
        it "ignores a leftover datagram from the connection that just closed" $
            withPipeStray (Randomly 20) $
                testSendRecv cc sc waitS 20
    describe "concurrency" $ do
        it "can handle multiple clients" $ do
            withPipe (Randomly 20) $ testMultiSendRecv cc sc waitS 500
    describe "packing" $ do
        it "fits the frames of many streams with tiny writes into a packet" $ do
            withPipe (DropClientPacket []) $ testTinyWrites cc sc waitS
        -- 1024-octet writes, as a file server makes, used to go one to a
        -- packet, the rest of which was padding: a third of what was sent.
        it "fills a packet with writes that do not fit it evenly" $ do
            (conn, _) <- makeConnections sc Version1
            s <- createStream conn 0
            forM_ [0 .. 9] $ \i ->
                putSendStreamQ conn $
                    TxStreamData s (i * 1024) [BS.replicate 1024 97] 1024 False
            let budget = 1200
            Just sf <- takeStreamFrames conn budget
            case sfFrames sf of
                [StreamF 0 0 dats False] ->
                    sum (map BS.length dats) `shouldBe` budget - 19
                frames -> expectationFailure $ show frames
            -- The rest of the entry split stays first in the queue.
            Just (TxStreamData _ off _ len _) <- tryPeekSendStreamQ conn
            (off, len) `shouldBe` (fromIntegral (budget - 19), 2 * 1024 - (budget - 19))
    describe "abortConnection" $ do
        it "can abort connection" $ do
            withPipe (Randomly 20) $ testAbort cc sc waitS

-- | Writing data to many, many streams doesn't cause a buffer overrun
testTinyWrites :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testTinyWrites cc sc0 waitS = do
    doneVar <- newChan
    withAsync (server doneVar) $ \_ -> client doneVar
  where
    nStreams = 400
    sc =
        sc0
            { scParameters =
                (scParameters sc0){initialMaxStreamsBidi = fromIntegral (2 * nStreams)}
            }

    client doneVar = do
        waitS
        C.run cc $ \conn -> do
            strms <- replicateM nStreams (stream conn)
            forM_ strms $ \strm -> sendStream strm "a"
            threadDelay 200_000
            forM_ strms $ \strm -> sendStream strm "b"
            -- Wait for the server to have read both bytes of every stream
            -- before closing the connection.
            mres <- Timeout.timeout 10_000_000 $ replicateM_ nStreams $ readChan doneVar
            mres `shouldBe` Just ()

    server doneVar = run sc $ \conn -> forever $ do
        strm <- acceptStream conn
        void $ forkIO $ do
            consumeBytes strm 2
            writeChan doneVar ()

consumeBytes :: Stream -> Int -> IO ()
consumeBytes _ 0 = return ()
consumeBytes strm left = do
    bs <- recvStream strm 1024
    when (BS.null bs) $ expectationFailure "no enough bytes received"
    let len = BS.length bs
    when (len > left) $ expectationFailure "extra bytes received"
    consumeBytes strm (left - len)

assertEndOfStream :: Stream -> IO ()
assertEndOfStream strm = recvStream strm 1024 `shouldReturn` ""

testResetStreamFinalSize
    :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testResetStreamFinalSize cc0 sc waitS = do
    finalSizeVar <- newEmptyMVar
    doneVar <- newEmptyMVar
    let request = "open"
        payload = BS.replicate 1234 0
        hooks = (ccHooks cc0){onResetStreamReceived2 = record finalSizeVar}
        cc = cc0{ccHooks = hooks}
    withAsync (server request payload doneVar) $ \_ ->
        client cc request payload finalSizeVar doneVar
  where
    aerr = ApplicationProtocolError 0

    record finalSizeVar _strm _aerr finalSize = void $ tryPutMVar finalSizeVar finalSize

    client cc request payload finalSizeVar doneVar = do
        waitS
        C.run cc $ \conn -> do
            strm <- stream conn
            sendStream strm request
            consumeBytes strm (BS.length payload)
            stopStream strm aerr
            mres <- Timeout.timeout 5000000 $ takeMVar finalSizeVar
            mres `shouldBe` Just (fromIntegral (BS.length payload))
            putMVar doneVar ()

    server request payload doneVar = run sc $ \conn -> do
        strm <- acceptStream conn
        consumeBytes strm (BS.length request)
        sendStream strm payload
        takeMVar doneVar

-- | A reset straight after 'sendStream' finds most of the data still
--   queued.  The final size has to cover it, and none of it may follow the
--   RESET_STREAM: either makes the peer close with FINAL_SIZE_ERROR.
testResetAfterSend :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testResetAfterSend cc0 sc waitS = do
    finalSizeVar <- newEmptyMVar
    doneVar <- newEmptyMVar
    let hooks = (ccHooks cc0){onResetStreamReceived2 = record finalSizeVar}
        cc = cc0{ccHooks = hooks}
    withAsync (server doneVar) $ \_ -> client cc finalSizeVar doneVar
  where
    payload = BS.replicate 100000 0
    record finalSizeVar _strm _aerr finalSize = void $ tryPutMVar finalSizeVar finalSize

    client cc finalSizeVar doneVar = do
        waitS
        C.run cc $ \conn -> do
            strm <- stream conn
            sendStream strm "open"
            mres <- Timeout.timeout 5000000 $ takeMVar finalSizeVar
            mres `shouldBe` Just (fromIntegral (BS.length payload))
            -- The connection is still there once anything sent after the
            -- RESET_STREAM would have arrived.
            strm2 <- stream conn
            sendStream strm2 "ping"
            shutdownStream strm2
            recvStream strm2 4 `shouldReturn` "ping"
            putMVar doneVar ()

    server doneVar = run sc $ \conn -> do
        strm <- acceptStream conn
        consumeBytes strm 4
        sendStream strm payload
        resetStream strm $ ApplicationProtocolError 0
        strm2 <- acceptStream conn
        consumeBytes strm2 4
        sendStream strm2 "ping"
        shutdownStream strm2
        takeMVar doneVar

-- | One end has read a stream to its end and closed it while a packet for
--   it is still on the way.  That packet was taken for lost and its data sent
--   again, so what arrives late is a copy, well past the initial window of
--   256K.  It must not open the stream anew: the new stream holds the copy to
--   that window and calls it a flow control error, or else hands the
--   application a stream that was never opened.
testLateCopy :: Bool -> C.ClientConfig -> ServerConfig -> IO () -> IO ()
testLateCopy upload cc sc waitS =
    withAsync server $ \_ -> client
  where
    (upLen, downLen)
        | upload = (1000000, 10)
        | otherwise = (10, 1000000)

    client = do
        waitS
        C.run cc $ \conn -> do
            exchange conn
            -- The copy arrives while we wait.
            threadDelay 200000
            exchange conn
    exchange conn = do
        strm <- stream conn
        sendStream strm (BS.replicate upLen 0)
        shutdownStream strm
        consumeBytes strm downLen
        assertEndOfStream strm
        closeStream strm

    server = run sc $ \conn -> forever $ do
        strm <- acceptStream conn
        consumeBytes strm upLen
        assertEndOfStream strm
        sendStream strm (BS.replicate downLen 0)
        closeStream strm

-- | After a RESET_STREAM, 'recvStream' returns "" just as at the end of the
-- stream; 'resetReceived' tells the two apart.  The client ends one stream
-- and resets another, and the server looks at both.
testResetReceived :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testResetReceived cc sc waitS = do
    resultVar <- newEmptyMVar
    withAsync (server resultVar) $ \_ -> client resultVar
  where
    aerr = ApplicationProtocolError 7

    client resultVar = do
        waitS
        C.run cc $ \conn -> do
            strm0 <- stream conn
            sendStream strm0 "ended"
            shutdownStream strm0
            strm1 <- stream conn
            sendStream strm1 "reset"
            -- Let the data go first.
            threadDelay 100000
            resetStream strm1 aerr
            mres <- Timeout.timeout 5000000 $ takeMVar resultVar
            mres `shouldBe` Just (Nothing, Just aerr)

    server resultVar = run sc $ \conn -> do
        strm0 <- acceptStream conn
        strm1 <- acceptStream conn
        let drain strm = do
                bs <- recvStream strm 1024
                unless (BS.null bs) $ drain strm
        drain strm0
        drain strm1
        r0 <- resetReceived strm0
        r1 <- resetReceived strm1
        putMVar resultVar (r0, r1)
        threadDelay 1000000

-- | The server closes one stream in ten and keeps the others open; the
-- client opens streams for as long as it is let.  No more than
-- initial_max_streams_bidi may be open at once (RFC 9000, section 4.6).
--
-- The limit used to be raised to the highest stream opened plus the initial
-- number whenever a stream was closed, so that the client was given a whole
-- new window each time: over three thousand were held open within seconds.
testOpenStreams :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testOpenStreams cc sc waitS = do
    maxOpen <- newIORef (0 :: Int)
    withAsync (server maxOpen) $ \_ -> do
        client
        readIORef maxOpen
            >>= (`shouldSatisfy` (<= fromIntegral (initialMaxStreamsBidi (scParameters sc))))
  where
    client = do
        waitS
        C.run cc $ \conn -> do
            _ <- Timeout.timeout 1500000 $ forever $ do
                strm <- stream conn
                sendStream strm "x"
            return ()
    server maxOpen = run sc $ \conn -> do
        openRef <- newIORef (0 :: Int)
        forM_ [0 :: Int ..] $ \n -> do
            strm <- acceptStream conn
            _ <- recvStream strm 1
            if n `mod` 10 == 0
                then closeStream strm
                else do
                    o <- atomicModifyIORef' openRef $ \x -> (x + 1, x + 1)
                    atomicModifyIORef' maxOpen $ \m -> (max m o, ())

-- | The server reads a byte of each request and closes the stream, the
--   client never sends a FIN.  What the server kept of each, to give back
--   the window late frames spend, stayed for as long as the connection did;
--   STOP_SENDING now has the client reset them, which settles them.
testDepartedForgotten :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testDepartedForgotten cc sc waitS = do
    left <- newEmptyMVar
    withAsync (server left) $ \_ -> do
        waitS
        C.run cc $ \conn -> do
            replicateM_ n $ do
                strm <- stream conn
                sendStream strm "x"
            takeMVar left `shouldReturn` 0
  where
    n = 300 :: Int
    server left = run sc $ \conn -> do
        replicateM_ n $ do
            strm <- acceptStream conn
            _ <- recvStream strm 1
            closeStream strm
        let departed = length <$> readTVarIO (departedStreams $ toSession conn)
            settle :: Int -> IO Int
            settle 0 = departed
            settle k = do
                d <- departed
                if d == 0 then return 0 else threadDelay 10000 >> settle (k - 1)
        settle 300 >>= putMVar left

-- | As above, but the client does not hear the STOP_SENDING.  The streams
--   it leaves unfinished are not given back to its limit, so the server
--   keeps no more of them than it allows open at once.
testDepartedBounded :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testDepartedBounded cc sc0 waitS = do
    most <- newIORef (0 :: Int)
    opened <- newIORef (0 :: Int)
    withAsync (server most) $ \_ -> do
        waitS
        C.run cc $ \conn -> do
            _ <- Timeout.timeout 1500000 $ forever $ do
                strm <- stream conn
                sendStream strm "x"
                atomicModifyIORef' opened $ \x -> (x + 1, ())
            return ()
        readIORef opened >>= (`shouldSatisfy` ((<= limit) . fromIntegral))
        readIORef most >>= (`shouldSatisfy` ((<= limit) . fromIntegral))
  where
    limit = initialMaxStreamsBidi $ scParameters sc0
    sc = sc0{scHooks = (scHooks sc0){onPlainCreated = hide}}
    hide _ plain = plain{plainFrames = map unstop $ plainFrames plain}
    unstop StopSending{} = Ping
    unstop f = f
    server most = run sc $ \conn -> forever $ do
        strm <- acceptStream conn
        _ <- recvStream strm 1
        closeStream strm
        d <- length <$> readTVarIO (departedStreams $ toSession conn)
        atomicModifyIORef' most $ \m -> (max m d, ())

-- | The server closes each stream as soon as it has read a byte, while the
--   client's FIN for it is on its way.  The FIN is the only thing that ends
--   the stream here: the server's STOP_SENDING is hidden.  Every stream is
--   to be forgotten, and given back to the client's limit, in the end.
--
-- Closing used to take the stream out of the table and keep what it owed
-- in two steps, and a frame handled in between was counted in neither.  The
-- window was a few microseconds and this does not hit it; it checks that
-- FINs crossing the close, now one transaction against it, still settle.
testFinCrossesClose :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testFinCrossesClose cc sc0 waitS = do
    left <- newEmptyMVar
    withAsync (server left) $ \_ -> do
        waitS
        r <- Timeout.timeout 20000000 $ C.run cc $ \conn -> do
            replicateM_ n $ do
                strm <- stream conn
                sendStream strm "x"
                shutdownStream strm
            takeMVar left
        r `shouldBe` Just 0
  where
    n = 2000 :: Int
    sc = sc0{scHooks = (scHooks sc0){onPlainCreated = hide}}
    hide _ plain = plain{plainFrames = map unstop $ plainFrames plain}
    unstop StopSending{} = Ping
    unstop f = f
    server left = run sc $ \conn -> do
        replicateM_ n $ do
            strm <- acceptStream conn
            _ <- recvStream strm 1
            closeStream strm
        let departed = length <$> readTVarIO (departedStreams $ toSession conn)
            settle :: Int -> IO Int
            settle 0 = departed
            settle k = do
                d <- departed
                if d == 0 then return 0 else threadDelay 10000 >> settle (k - 1)
        settle 300 >>= putMVar left

-- | The server closes the first unidirectional stream and keeps the rest.
-- The client may then have initial_max_streams_uni plus one.  The limit was
-- raised by initial_max_streams_bidi instead, 64 against 3.
testUniStreams :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testUniStreams cc sc waitS = do
    opened <- newIORef (0 :: Int)
    withAsync server $ \_ -> do
        client opened
        readIORef opened
            >>= (`shouldSatisfy` (<= fromIntegral (initialMaxStreamsUni (scParameters sc) + 1)))
  where
    client opened = do
        waitS
        C.run cc $ \conn -> do
            _ <- Timeout.timeout 1500000 $ forever $ do
                strm <- unidirectionalStream conn
                sendStream strm "x"
                modifyIORef' opened (+ 1)
            return ()
    server = run sc $ \conn -> do
        strm0 <- acceptStream conn
        _ <- recvStream strm0 1
        closeStream strm0
        forever $ do
            strm <- acceptStream conn
            recvStream strm 1

isResetStream :: Frame -> Bool
isResetStream ResetStream{} = True
isResetStream _ = False

-- | A unidirectional stream used to be checked against the counter of
--   bidirectional ones, so a client that had opened none of those closed the
--   connection with STREAM_STATE_ERROR on a STOP_SENDING for stream 2.
testStopClosedUni :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testStopClosedUni cc sc waitS = do
    closed <- newEmptyMVar
    stopped <- newEmptyMVar
    withAsync (server closed stopped) $ \_ -> client closed stopped
  where
    client closed stopped = do
        waitS
        C.run cc $ \conn -> do
            uni <- unidirectionalStream conn
            sendStream uni "x"
            closeStream uni
            putMVar closed ()
            () <- takeMVar stopped
            threadDelay 200000
            strm <- stream conn
            sendStream strm "ping"
            shutdownStream strm
            recvStream strm 4 `shouldReturn` "pong"
    server closed stopped = run sc $ \conn -> do
        uni <- acceptStream conn
        recvStream uni 1 `shouldReturn` "x"
        () <- takeMVar closed
        -- Sent as is: 'stopStream' sends nothing for a stream whose FIN
        -- has arrived, and a peer's may cross it.
        sendFrames
            conn
            RTT1Level
            [StopSending (streamId uni) $ ApplicationProtocolError 0]
        putMVar stopped ()
        strm <- acceptStream conn
        _ <- recvStream strm 4
        sendStream strm "pong"
        shutdownStream strm

testRecvStreamClientStopFirst
    :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testRecvStreamClientStopFirst cc sc waitS = do
    mvar <- newEmptyMVar
    withAsync (server mvar) $ \_ -> client mvar
  where
    aerr = ApplicationProtocolError 0

    client mvar = do
        waitS
        C.run cc $ \conn -> do
            strm <- stream conn
            sendStream strm (BS.replicate 10000 0)
            takeMVar mvar `shouldReturn` ()
            stopStream strm aerr
            resetStream strm aerr
            takeMVar mvar `shouldReturn` ()
    server mvar = run sc $ \conn -> do
        strm <- acceptStream conn
        consumeBytes strm 10000 `shouldReturn` ()
        -- notify client to stop stream after all bytes are received.
        putMVar mvar ()
        -- verify that recvStream does not block
        assertEndOfStream strm
        putMVar mvar ()

testRecvStreamServerStopFirst
    :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testRecvStreamServerStopFirst cc sc waitS = do
    mvar <- newEmptyMVar
    withAsync (server mvar) $ \_ -> client mvar
  where
    aerr = ApplicationProtocolError 0

    client mvar = do
        waitS
        C.run cc $ \conn -> do
            strm <- stream conn
            sendStream strm (BS.replicate 10000 0)
            takeMVar mvar `shouldReturn` ()
    server mvar = run sc $ \conn -> do
        strm <- acceptStream conn
        consumeBytes strm 10000 `shouldReturn` ()
        -- ask client to stop sending.
        stopStream strm aerr
        -- verify that recvStream does not block
        assertEndOfStream strm
        resetStream strm aerr
        putMVar mvar ()

testSendRecv :: C.ClientConfig -> ServerConfig -> IO () -> Int -> IO ()
testSendRecv cc sc waitS times = do
    mvar <- newEmptyMVar
    withAsync (server mvar) $ \_ -> client mvar
  where
    client mvar = do
        waitS
        C.run cc $ \conn -> do
            strm <- stream conn
            let bs = BS.replicate 10000 0
            replicateM_ times $ sendStream strm bs
            shutdownStream strm
            takeMVar mvar `shouldReturn` ()
    server mvar = run sc $ \conn -> do
        strm <- acceptStream conn
        consumeBytes strm (10000 * times)
        assertEndOfStream strm
        putMVar mvar ()

-- | The client sends @times@ blocks and the server sends them back.
testEcho :: C.ClientConfig -> ServerConfig -> IO () -> Int -> IO ()
testEcho cc sc waitS times = do
    mvar <- newEmptyMVar
    withAsync (server mvar) $ \_ -> client mvar
  where
    len = 10000 * times
    client mvar = do
        waitS
        C.run cc $ \conn -> do
            strm <- stream conn
            let bs = BS.replicate 10000 0
            replicateM_ times $ sendStream strm bs
            shutdownStream strm
            consumeBytes strm len
            assertEndOfStream strm
            putMVar mvar ()
    -- Until the client has it all: returning closes the connection, and
    -- the client was then now and then reset before it had read it.
    server mvar = run sc $ \conn -> do
        strm <- acceptStream conn
        consumeBytes strm len
        assertEndOfStream strm
        replicateM_ times $ sendStream strm $ BS.replicate 10000 0
        shutdownStream strm
        takeMVar mvar

-- | Exchanging data after the client has been sent a forged packet.  The
--   client is to run its action once, to the end.
testInjected
    :: C.ClientConfig
    -> ServerConfig
    -> IO ()
    -> (CID -> CID -> IO BS.ByteString)
    -> IO ()
testInjected cc sc waitS mk = do
    trigger <- newEmptyMVar
    runs <- newIORef (0 :: Int)
    mvar <- newEmptyMVar
    r <- Timeout.timeout 10_000_000 $
        withPipe (InjectToClient trigger mk) $
            withAsync (server mvar) $
                \_ -> client trigger runs mvar
    r `shouldBe` Just ()
    readIORef runs `shouldReturn` 1
  where
    client trigger runs mvar = do
        waitS
        C.run cc $ \conn -> do
            atomicModifyIORef' runs $ \n -> (n + 1, ())
            waitEstablished conn
            void $ tryPutMVar trigger ()
            threadDelay 100_000
            strm <- stream conn
            sendStream strm $ BS.replicate 10000 0
            shutdownStream strm
            takeMVar mvar
    server mvar = run sc $ \conn -> do
        strm <- acceptStream conn
        consumeBytes strm 10000
        assertEndOfStream strm
        putMVar mvar ()

-- | 'testSpuriousMigration', with the client's packet forwarded to the
--   server's IPv6 socket.
testSpuriousMigration6 :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testSpuriousMigration6 cc sc waitS = do
    paths <- newEmptyMVar
    trigger <- newEmptyMVar
    withPipe (ForwardAside6 trigger) $
        withAsync (pathEchoServer sc paths) $ \_ -> do
            waitS
            C.run cc $ \conn -> do
                strm <- stream conn
                echo strm "ping1" `shouldReturn` Just "ping1"
                original <- takeMVar paths
                putMVar trigger ()
                sendStream strm "ping2"
                Timeout.timeout 1500000 (recvStream strm 1024)
                    `shouldReturn` Just "ping2"
                _ <- takeMVar paths
                echo strm "ping3" `shouldReturn` Just "ping3"
                takeMVar paths `shouldReturn` original

-- | A stateless reset with the token the server gave.  The client's reader
--   threw 'ConnectionIsReset' to the connection's main thread; it now asks
--   the protocol threads to end with it.
testStatelessResetReceived :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testStatelessResetReceived cc sc waitS = do
    trigger <- newEmptyMVar
    tokenVar <- newEmptyMVar
    let mk _ _ = readMVar tokenVar >>= makeStatelessReset 64
    withPipe (InjectToClient trigger mk) $
        withAsync (run sc $ \_ -> threadDelay 5_000_000) $ \_ -> do
            waitS
            noUncaught $
                C.run cc (go trigger tokenVar) `shouldThrow` isReset
  where
    go trigger tokenVar conn = do
        waitEstablished conn
        mtoken <- statelessResetToken <$> getPeerParameters conn
        case mtoken of
            Nothing -> expectationFailure "no stateless_reset_token"
            Just token -> do
                putMVar tokenVar token
                putMVar trigger ()
                threadDelay 3_000_000
    isReset ConnectionIsReset = True
    isReset _ = False

-- | The server asks the client to stop sending on @n@ streams at once.
testStopMany :: C.ClientConfig -> ServerConfig -> IO () -> Int -> IO ()
testStopMany cc sc waitS n = do
    mvar <- newEmptyMVar
    ref <- newIORef 0
    r <- Timeout.timeout 10_000_000 $
        withPipe (DropServerPacket []) $
            withAsync (server mvar) $
                \_ -> client mvar >>= writeIORef ref
    r `shouldBe` Just ()
    readIORef ref `shouldReturn` n
  where
    client mvar = do
        waitS
        C.run cc $ \conn -> do
            strms <- replicateM n $ do
                strm <- stream conn
                sendStream strm "x"
                return strm
            () <- takeMVar mvar
            threadDelay 300_000
            rs <- forM strms $ \strm ->
                E.try (sendStream strm "y") :: IO (Either QUICException ())
            return $ length [() | Left _ <- rs]
    server mvar = run sc $ \conn -> do
        strms <- replicateM n $ acceptStream conn
        mapM_ (\strm -> stopStream strm $ ApplicationProtocolError 0) strms
        putMVar mvar ()
        threadDelay 1_000_000

testMultiSendRecv :: C.ClientConfig -> ServerConfig -> IO () -> Int -> IO ()
testMultiSendRecv cc sc waitS times = do
    mvars <- replicateM concurrency newEmptyMVar
    withAsync (server mvars) $ \_ -> client mvars
  where
    concurrency = 10
    chunklen = 12345
    chunk = BS.replicate chunklen 0
    client mvars = do
        waitS
        C.run cc $ \conn -> foldr1 concurrently_ $ replicate concurrency $ go conn
      where
        go conn = do
            strm <- stream conn
            let n = streamId strm `div` 4
            sendStream strm $ BS.singleton $ fromIntegral n
            replicateM_ times $ sendStream strm chunk
            shutdownStream strm
            takeMVar (mvars !! fromIntegral n) `shouldReturn` ()
    server mvars = run sc loop
      where
        loop conn = do
            strm <- acceptStream conn
            void $ forkIO $ do
                bs <- recvStream strm 1
                case BS.uncons bs of
                    Nothing -> return ()
                    Just (w, _) -> do
                        let n = fromIntegral w
                        consumeBytes strm (chunklen * times)
                        assertEndOfStream strm
                        putMVar (mvars !! n) ()
            loop conn

appErr :: QUICException -> Bool
appErr (ApplicationProtocolErrorIsReceived _ _) = True
appErr _ = False

testAbort :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testAbort cc sc waitS = do
    withAsync server $ \_ ->
        client `shouldThrow` appErr
  where
    client = do
        waitS
        C.run cc $ \conn -> do
            strm <- stream conn
            sendStream strm "foo"
            void $ recvStream strm 10
    server = run sc loop
      where
        loop conn = do
            _strm <- acceptStream conn
            void $
                forkIO $
                    abortConnection
                        conn
                        (ApplicationProtocolError 1)
                        "testing abortConnection"
            loop conn

-- | RESET_STREAM ends the peer's sending part alone (RFC 9000, section 3.2).
--   What we have to send on a bidirectional stream must still go out.
testSendAfterReset :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testSendAfterReset cc sc waitS = do
    res <- newEmptyMVar
    withAsync (server res) $ \_ -> do
        client
        takeMVar res >>= (`shouldBe` True)
  where
    client = do
        waitS
        C.run cc $ \conn -> do
            strm <- stream conn
            sendStream strm "ping"
            -- The reply says the "ping" has arrived, so that the
            -- RESET_STREAM cannot overtake it and be dropped as a frame
            -- for a stream that does not exist yet.
            _ <- recvStream strm 1024
            resetStream strm (ApplicationProtocolError 0)
            threadDelay 300000
    server res = run sc $ \conn -> do
        strm <- acceptStream conn
        _ <- recvStream strm 1024
        sendStream strm "ack"
        -- An empty ByteString: the pseudo FIN that the RESET_STREAM left.
        let recvEOF = do
                bs <- recvStream strm 1024
                unless (bs == "") recvEOF
        recvEOF
        sent <-
            (True <$ sendStream strm "pong") `E.catch` \e -> case e of
                StreamIsClosed -> return False
                _ -> E.throwIO e
        putMVar res sent

-- | STOP_SENDING makes us reset our sending part (RFC 9000, section 3.5),
--   so nothing more may go out on it.
testStopSending :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testStopSending cc sc waitS =
    withAsync server $ \_ -> client
  where
    client = do
        waitS
        C.run cc $ \conn -> do
            strm <- stream conn
            sendStream strm "ping"
            stopped <-
                ( do
                    _ <- Timeout.timeout 2000000 $ forever $ do
                        threadDelay 20000
                        sendStream strm "x"
                    return False
                )
                    `E.catch` \e -> case e of
                        StreamIsClosed -> return True
                        _ -> E.throwIO e
            stopped `shouldBe` True
    server = run sc $ \conn -> do
        strm <- acceptStream conn
        _ <- recvStream strm 1024
        stopStream strm (ApplicationProtocolError 0)
        threadDelay 3000000

-- | STOP_SENDING comes first: the server still receives what is sent on the
--   stream, and cannot send on it.
testStopFirst :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testStopFirst cc sc waitS = do
    result <- newEmptyMVar
    withAsync (server result) $ \_ -> do
        waitS
        C.run cc $ \conn -> do
            waitEstablished conn
            strm <- stream conn
            putOutput conn $
                OutControl RTT1Level [StopSending (streamId strm) $ ApplicationProtocolError 7]
            threadDelay 100000
            sendStream strm "question"
            r <- Timeout.timeout 3000000 $ takeMVar result
            r `shouldBe` Just ("question", True)
  where
    server result = run sc $ \conn -> do
        strm <- acceptStream conn
        bs <- recvStream strm 1024
        stopped <-
            (False <$ sendStream strm "answer") `E.catch` \e -> case e of
                StreamIsClosed -> return True
                _ -> E.throwIO e
        putMVar result (bs, stopped)
        threadDelay 1000000

-- | 'resetStream' leaves nothing to wait for.  An application that resets a
--   stream because 'sendStream' failed does so with the sending part closed
--   by the peer's STOP_SENDING already, and 'recvStream' has to end there
--   rather than block: what the peer sends afterwards is dropped anyway,
--   the stream being out of the table.
testRecvAfterReset :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testRecvAfterReset cc sc waitS =
    withAsync server $ \_ -> client
  where
    client = do
        waitS
        C.run cc $ \conn -> do
            strm <- stream conn
            sendStream strm "ping"
            _ <-
                ( do
                    _ <- Timeout.timeout 2000000 $ forever $ do
                        threadDelay 20000
                        sendStream strm "x"
                    return ()
                )
                    `E.catch` \e -> case e of
                        StreamIsClosed -> return ()
                        _ -> E.throwIO e
            resetStream strm (ApplicationProtocolError 0)
            mbs <- Timeout.timeout 1000000 $ recvStream strm 1024
            mbs `shouldBe` Just ""
    server = run sc $ \conn -> do
        strm <- acceptStream conn
        _ <- recvStream strm 1024
        stopStream strm (ApplicationProtocolError 0)
        threadDelay 3000000

-- | RFC 9000, section 3.2: the receiving part of a stream the peer opened is
--   created when the first STREAM, STREAM_DATA_BLOCKED or RESET_STREAM frame
--   for it arrives.  Here the client never sends on the stream, so the
--   RESET_STREAM is the first the server hears of it.
testResetOnly :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testResetOnly cc sc waitS = do
    got <- newEmptyMVar
    withAsync (server got) $ \_ -> do
        client
        -- With a timeout: without the stream, 'acceptStream' on the server
        -- never returns, and the test would hang rather than fail.
        r <- Timeout.timeout 1000000 $ takeMVar got
        r `shouldBe` Just (Just aerr)
  where
    aerr = ApplicationProtocolError 7
    client = do
        waitS
        C.run cc $ \conn -> do
            strm <- stream conn
            resetStream strm aerr
            threadDelay 300000
    server got = run sc $ \conn -> do
        strm <- acceptStream conn
        bs <- recvStream strm 1024
        bs `shouldBe` ""
        resetReceived strm >>= putMVar got

-- | The same, for the reset that follows data on the stream.  It overtakes
--   the data: the sender empties the queue the RESET_STREAM is on before the
--   one the STREAM frame is on.
testResetOvertakes :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testResetOvertakes cc sc waitS = do
    got <- newEmptyMVar
    withAsync (server got) $ \_ -> do
        client
        -- With a timeout: without the stream, 'acceptStream' on the server
        -- never returns, and the test would hang rather than fail.
        r <- Timeout.timeout 1000000 $ takeMVar got
        r `shouldBe` Just (Just aerr)
  where
    aerr = ApplicationProtocolError 7
    client = do
        waitS
        C.run cc $ \conn -> do
            strm <- stream conn
            sendStream strm "ping"
            resetStream strm aerr
            threadDelay 300000
    server got = run sc $ \conn -> do
        strm <- acceptStream conn
        let recvEOF = do
                bs <- recvStream strm 1024
                unless (bs == "") recvEOF
        recvEOF
        resetReceived strm >>= putMVar got

-- | RFC 9000, section 3.2 again, for the other frame of the three: a
--   STREAM_DATA_BLOCKED opens the stream it names as well.
testDataBlockedOpens :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testDataBlockedOpens cc0 sc waitS = do
    got <- newEmptyMVar
    withAsync (server got) $ \_ -> do
        client
        r <- Timeout.timeout 1000000 $ takeMVar got
        r `shouldBe` Just 0
  where
    cc = cc0{ccHooks = (ccHooks cc0){onPlainCreated = blockedOnStream0}}
    blockedOnStream0 lvl plain
        | lvl == RTT1Level =
            plain{plainFrames = StreamDataBlocked 0 0 : plainFrames plain}
        | otherwise = plain
    client = do
        waitS
        -- No stream of its own: the frame above is all the server hears of
        -- stream 0.
        C.run cc $ \_conn -> threadDelay 300000
    server got = run sc $ \conn -> do
        strm <- acceptStream conn
        putMVar got $ streamId strm

-- | RFC 9000, section 4.5: where a stream ends, once said, cannot be said
--   differently, and nothing may arrive past it.  The frames go in by a hook,
--   since a well-behaved client sends none of these.
testFinalSize
    :: C.ClientConfig -> ServerConfig -> IO () -> [Frame] -> IO ()
testFinalSize cc0 sc waitS frames =
    withAsync quietServer $ \_ -> client `shouldThrow` finalSizeError
  where
    quietServer = run sc $ \conn -> forever $ void $ acceptStream conn
    cc = cc0{ccHooks = (ccHooks cc0){onPlainCreated = inject}}
    inject lvl plain
        | lvl == RTT1Level = plain{plainFrames = frames ++ plainFrames plain}
        | otherwise = plain
    client = do
        waitS
        C.run cc $ \_conn -> threadDelay 1000000

finalSizeError :: QUICException -> Bool
finalSizeError (TransportErrorIsReceived FinalSizeError _) = True
finalSizeError _ = False

flowControlError :: QUICException -> Bool
flowControlError (TransportErrorIsReceived FlowControlError _) = True
flowControlError _ = False

-- | RFC 9000, section 4.5: "A receiver SHOULD use the final size to account
--   for all bytes sent on the stream in its connection-level flow
--   controller."  A hundred thousand octets is well past what this server
--   allows for the whole connection, so a stream reset at that final size,
--   none of which arrives, is over the limit and should be answered as one.
--
-- Uncounted, as it was, it cost the peer nothing at all: the window we
-- advertise fell behind what the peer believed it had spent, by the tail of
-- every stream it reset, and nothing here noticed.
testResetCountsAgainstTheWindow
    :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testResetCountsAgainstTheWindow cc0 sc0 waitS =
    withAsync quietServer $ \_ -> client `shouldThrow` flowControlError
  where
    sc = sc0{scParameters = (scParameters sc0){initialMaxData = 1000}}
    quietServer = run sc $ \conn -> forever $ void $ acceptStream conn
    cc = cc0{ccHooks = (ccHooks cc0){onPlainCreated = inject}}
    inject lvl plain
        | lvl == RTT1Level =
            plain
                { plainFrames =
                    ResetStream 0 (ApplicationProtocolError 0) 100000 : plainFrames plain
                }
        | otherwise = plain
    client = do
        waitS
        C.run cc $ \_conn -> threadDelay 1000000

-- | RFC 9000, section 4.5: the final size counts against the stream's
--   limit as well as the connection's.  Only the connection's was checked,
--   so a reset could claim far more than the stream was ever allowed.
testResetOverStreamLimit :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testResetOverStreamLimit cc0 sc0 waitS =
    withAsync quietServer $ \_ -> client `shouldThrow` flowControlError
  where
    sc =
        sc0
            { scParameters =
                (scParameters sc0)
                    { initialMaxData = 1000000
                    , initialMaxStreamDataBidiRemote = 1000
                    }
            }
    quietServer = run sc $ \conn -> forever $ void $ acceptStream conn
    cc = cc0{ccHooks = (ccHooks cc0){onPlainCreated = inject}}
    inject lvl plain
        | lvl == RTT1Level =
            plain
                { plainFrames =
                    ResetStream 0 (ApplicationProtocolError 0) 5000 : plainFrames plain
                }
        | otherwise = plain
    client = do
        waitS
        C.run cc $ \_conn -> threadDelay 1000000

-- | RFC 9000, section 4.1: what the peer has spent is the largest offset
--   it has sent on each stream, gaps and all.  One octet at offset five
--   thousand spends five thousand and one, well past this server's thousand;
--   only the one octet was counted.
testGapCountsAgainstTheWindow
    :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testGapCountsAgainstTheWindow cc0 sc0 waitS =
    withAsync quietServer $ \_ -> client `shouldThrow` flowControlError
  where
    sc = sc0{scParameters = (scParameters sc0){initialMaxData = 1000}}
    quietServer = run sc $ \conn -> forever $ void $ acceptStream conn
    cc = cc0{ccHooks = (ccHooks cc0){onPlainCreated = inject}}
    inject lvl plain
        | lvl == RTT1Level =
            plain{plainFrames = StreamF 0 5000 ["x"] False : plainFrames plain}
        | otherwise = plain
    client = do
        waitS
        C.run cc $ \_conn -> threadDelay 1000000

-- | A stream the application has closed, and the peer has not finished, is
--   still held to the limits it was sent under: here a frame for it goes
--   past the limit given as (connection, stream).  Nothing was checked for
--   such a frame.  The server's STOP_SENDING is hidden, so that the client
--   does not reset the stream and end it.
testDepartedOverLimit
    :: (Int, Int) -> C.ClientConfig -> ServerConfig -> IO () -> IO ()
testDepartedOverLimit (connLim, strmLim) cc0 sc0 waitS =
    withAsync server $ \_ -> client `shouldThrow` flowControlError
  where
    sc =
        sc0
            { scParameters =
                (scParameters sc0)
                    { initialMaxData = fromIntegral connLim
                    , initialMaxStreamDataBidiRemote = fromIntegral strmLim
                    }
            , scHooks = (scHooks sc0){onPlainCreated = hide}
            }
    hide _ plain = plain{plainFrames = map unstop $ plainFrames plain}
    unstop StopSending{} = Ping
    unstop f = f
    server = run sc $ \conn -> forever $ do
        strm <- acceptStream conn
        _ <- recvStream strm 1
        closeStream strm
    -- One octet at offset 5000 of stream 0, past whichever limit is the
    -- smaller, along with the data of stream 4, which goes out only once
    -- the server has closed stream 0.
    cc = cc0{ccHooks = (ccHooks cc0){onPlainCreated = inject}}
    inject lvl plain
        | lvl == RTT1Level && any onStream4 (plainFrames plain) =
            plain{plainFrames = StreamF 0 5000 ["x"] False : plainFrames plain}
        | otherwise = plain
    onStream4 (StreamF 4 _ _ _) = True
    onStream4 _ = False
    client = do
        waitS
        C.run cc $ \conn -> do
            s0 <- stream conn
            sendStream s0 "x"
            threadDelay 300000
            s1 <- stream conn
            sendStream s1 "y"
            threadDelay 1000000

-- | RFC 9000, section 10.2: an endpoint that ends a connection sends
--   CONNECTION_CLOSE.  Anything thrown in here that is not already on its way
--   to the peer used to end the connection in silence, leaving the peer to
--   wait out its own idle timeout.
testServerThrows :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testServerThrows cc sc waitS =
    withAsync server $ \_ -> client `shouldThrow` internalError
  where
    server = run sc $ \_conn -> E.throwIO $ userError "the application gave up"
    client = do
        waitS
        C.run cc $ \conn -> do
            strm <- stream conn
            sendStream strm "ping"
            void $ recvStream strm 1024

-- | The server ends the connection with an application error, and the
--   client's application fails of it in its own way: the client's run used
--   to throw that, and to send INTERNAL_ERROR to a peer that had closed.
testPeerReasonWins :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testPeerReasonWins cc sc waitS =
    withAsync server $ \_ -> do
        waitS
        r <- E.try $ C.run cc $ \conn -> do
            strm <- stream conn
            sendStream strm "ping"
            void (recvStream strm 1024) `E.catch` \(_ :: QUICException) ->
                E.throwIO $ userError "the application's own"
        case r of
            Left e
                | Just (ApplicationProtocolErrorIsReceived (ApplicationProtocolError 1) _) <-
                    E.fromException e ->
                    return ()
            _ -> expectationFailure $ show (r :: Either E.SomeException ())
  where
    server = run sc $ \conn -> do
        strm <- acceptStream conn
        _ <- recvStream strm 1024
        abortConnection conn (ApplicationProtocolError 1) "bye"
        threadDelay 1000000

-- | The client ends normally, having said its normal end is closed with
--   0x100.  A server told the same sees a normal end; one not told sees
--   the application's code.
testNormalClose :: C.ClientConfig -> ServerConfig -> IO () -> Bool -> IO ()
testNormalClose cc sc waitS told = do
    seen <- newEmptyMVar
    withAsync (server seen) $ \_ -> do
        waitS
        C.run cc $ \conn -> do
            setNormalClose conn code
            strm <- stream conn
            sendStream strm "ping"
            threadDelay 100000
        r <- Timeout.timeout 3000000 $ takeMVar seen
        case r of
            Just (Just e)
                | told, Just (ConnectionIsClosed _) <- E.fromException e -> return ()
                | not told
                , Just (ApplicationProtocolErrorIsReceived c _) <- E.fromException e
                , c == code ->
                    return ()
            _ -> expectationFailure $ show r
  where
    code = ApplicationProtocolError 0x100
    server seen = run sc $ \conn -> do
        when told $ setNormalClose conn code
        strm <- acceptStream conn
        _ <- recvStream strm 1024
        r <- E.try $ atomically $ waitFinishedSTM conn
        putMVar seen $ either Just (const Nothing) (r :: Either E.SomeException ())

-- | A thread of the application's own, outside the managers, waiting on
--   a stream: the client's run is killed, and nothing ever woke it.
testTakenDown :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testTakenDown cc sc waitS =
    withAsync server $ \_ -> do
        waitS
        woken <- newEmptyMVar
        ready <- newEmptyMVar
        withAsync
            ( C.run cc $ \conn -> do
                strm <- stream conn
                sendStream strm "ping"
                _ <- forkIO $ do
                    r <- E.try $ recvStream strm 1024
                    putMVar woken $ either (\(_ :: QUICException) -> True) (const False) r
                putMVar ready ()
                threadDelay 10000000
            )
            $ \client -> do
                takeMVar ready
                threadDelay 100000
                cancel client
                Timeout.timeout 3000000 (takeMVar woken) `shouldReturn` Just True
  where
    server = run sc $ \conn -> do
        strm <- acceptStream conn
        _ <- recvStream strm 1024
        threadDelay 10000000

internalError :: QUICException -> Bool
internalError (TransportErrorIsReceived InternalError _) = True
internalError _ = False

-- | The peer hears of a transport error at once, however long the
--   application takes to unwind.
--
-- The protocol threads and the application run under one 'concurrently_',
-- which cancels the application when they fail and then waits for it, under
-- 'uninterruptibleMask_'.  Said after that, the CONNECTION_CLOSE waits with
-- it, and a peer told nothing waits out its own idle timeout.  Here the
-- application sits for three seconds after it is cancelled and the client
-- allows one and a half.
testSlowApp :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testSlowApp cc0 sc waitS =
    withAsync server $ \_ -> client `shouldThrow` frameEncodingError
  where
    server = run sc $ \conn ->
        forever (void $ acceptStream conn) `E.catch` \(e :: E.SomeException) -> do
            threadDelay 3000000
            E.throwIO e
    cc = cc0{ccHooks = (ccHooks cc0){onPlainCreated = inject}}
    inject lvl plain
        | lvl == RTT1Level =
            plain
                { plainFrames = MaxStreams Bidirectional (2 ^ (61 :: Int)) : plainFrames plain
                }
        | otherwise = plain
    client = do
        waitS
        C.run cc $ \_conn -> threadDelay 1500000

-- | Running an action and failing if any thread let an exception go
--   uncaught meanwhile.
--
-- Stopping a server told each connection to close by throwing to its main
-- thread.  'testSlowApp' stops the server while its connection waits for an
-- application that is slow to unwind, and the exception arrived in the
-- teardown, where nothing caught it: the runtime reported an uncaught
-- 'Abort' every time.
noUncaught :: IO () -> IO ()
noUncaught act = do
    caught <- newIORef []
    old <- getUncaughtExceptionHandler
    setUncaughtExceptionHandler $ \e ->
        atomicModifyIORef' caught $ \es -> (show e : es, ())
    act `E.finally` setUncaughtExceptionHandler old
    readIORef caught `shouldReturn` []

frameEncodingError :: QUICException -> Bool
frameEncodingError (TransportErrorIsReceived FrameEncodingError _) = True
frameEncodingError _ = False

-- | A server that answers without reading the body still gives the octets
--   back to the connection's window.
--
-- They were counted as received and, read by nobody, were never counted as
-- consumed, so the window we advertise stayed that much smaller for the rest
-- of the connection.  Here twenty streams of four kilobytes go to a server
-- that reads one octet of each, against a window of thirty-two: uncounted,
-- the client is blocked before it is halfway through.
-- | The octets that arrive for a stream after the application has closed
--   it are given back to the connection's window too.
--
-- They go nowhere -- the stream is gone from the table and the data is
-- dropped -- but the peer spent its connection window on them all the same.
-- Counted by nobody, the window we advertise falls that much behind what
-- the peer believes it has spent, for the rest of the connection.
--
-- The stream is written in two halves with a pause between them, so that the
-- server reads its one octet and closes while the second half is still on
-- its way.  Without the pause this is a race the server usually loses --
-- which is why 'testCloseWithoutReading' passed on one machine and failed on
-- a slower one.
testCloseWhileArriving :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testCloseWhileArriving cc sc0 waitS =
    withAsync server $ \_ -> client
  where
    sc = sc0{scParameters = (scParameters sc0){initialMaxData = 32768}}
    server = run sc $ \conn -> forever $ do
        strm <- acceptStream conn
        _ <- recvStream strm 1
        closeStream strm
    client = do
        waitS
        r <- Timeout.timeout 5000000 $ C.run cc $ \conn ->
            replicateM_ 20 $ do
                strm <- stream conn
                sendStream strm $ BS.replicate 2048 0
                threadDelay 2000
                -- The server's STOP_SENDING may have reset the stream by now.
                E.handle stopped $ do
                    sendStream strm $ BS.replicate 2048 0
                    shutdownStream strm
                closeStream strm
        r `shouldBe` Just ()

    stopped StreamIsClosed = return ()
    stopped e = E.throwIO e

testCloseWithoutReading :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testCloseWithoutReading cc sc0 waitS =
    withAsync server $ \_ -> client
  where
    sc = sc0{scParameters = (scParameters sc0){initialMaxData = 32768}}
    server = run sc $ \conn -> forever $ do
        strm <- acceptStream conn
        _ <- recvStream strm 1
        closeStream strm
    client = do
        waitS
        r <- Timeout.timeout 5000000 $ C.run cc $ \conn ->
            replicateM_ 20 $ do
                strm <- stream conn
                -- The server's STOP_SENDING may reset the stream meanwhile.
                E.handle stopped $ do
                    sendStream strm $ BS.replicate 4096 0
                    shutdownStream strm
                closeStream strm
        r `shouldBe` Just ()
    stopped StreamIsClosed = return ()
    stopped e = E.throwIO e

-- | Only the closer closed the client's socket, and a connection the peer
--   ends has none: the socket was left open.
testSocketClosed :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testSocketClosed cc sc waitS = do
    ref <- newIORef Nothing
    withAsync server $ \_ -> do
        waitS
        r <- E.try $ C.run cc $ \conn -> do
            getSocket conn >>= writeIORef ref . Just
            strm <- stream conn
            sendStream strm "ping"
            void $ recvStream strm 1024
        case r of
            Left (ApplicationProtocolErrorIsReceived _ _) -> return ()
            _ -> expectationFailure $ show r
        msock <- readIORef ref
        case msock of
            Nothing -> expectationFailure "no socket"
            Just sock -> NS.withFdSocket sock return `shouldReturn` (-1)
  where
    server = run sc $ \conn -> do
        strm <- acceptStream conn
        _ <- recvStream strm 1024
        abortConnection conn (ApplicationProtocolError 1) "bye"

-- | A thread the application forked may wait for a state after the
--   connection has ended.  Only a peer closing with NO_ERROR woke it, and
--   one ended otherwise was waited on for ever.
testWaitStateClosed :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testWaitStateClosed cc sc waitS = do
    ref <- newIORef Nothing
    withAsync server $ \_ -> do
        waitS
        r <- E.try $ C.run cc $ \conn -> do
            writeIORef ref $ Just conn
            strm <- stream conn
            sendStream strm "ping"
            void $ recvStream strm 1024
        case r of
            Left (ApplicationProtocolErrorIsReceived _ _) -> return ()
            _ -> expectationFailure $ show r
        mconn <- readIORef ref
        case mconn of
            Nothing -> expectationFailure "no connection"
            Just conn ->
                forM_ [wait0RTTReady, wait1RTTReady, waitEstablished] $ \waitFor -> do
                    w <- Timeout.timeout 1000000 $ E.try $ waitFor conn
                    case w of
                        Just (Left (ConnectionIsClosed _)) -> return ()
                        Nothing -> expectationFailure "waited for ever"
                        Just ex -> expectationFailure $ show ex
  where
    server = run sc $ \conn -> do
        strm <- acceptStream conn
        _ <- recvStream strm 1024
        abortConnection conn (ApplicationProtocolError 1) "bye"

-- | The application of 'run', waiting on the connection when the peer
--   ends it with an error, is told why rather than cancelled.
testAppFinishes :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testAppFinishes cc sc waitS = do
    told <- newEmptyMVar
    withAsync abortingServer $ \_ -> do
        waitS
        r <- E.try $ C.run cc $ \conn -> do
            strm <- stream conn
            sendStream strm "ping"
            -- Tidying up takes a moment, which a cancel cut short.
            void (recvStream strm 1024) `E.catch` \(e :: QUICException) -> do
                threadDelay 100000
                putMVar told e
                E.throwIO e
        case r of
            Left (ApplicationProtocolErrorIsReceived _ _) -> return ()
            _ -> expectationFailure $ show r
        w <- tryTakeMVar told
        case w of
            Just (ApplicationProtocolErrorIsReceived _ _) -> return ()
            _ -> expectationFailure $ "the application was told " ++ show w
  where
    abortingServer = run sc $ \conn -> do
        strm <- acceptStream conn
        _ <- recvStream strm 1024
        abortConnection conn (ApplicationProtocolError 1) "bye"

-- | The same for a server's application, the client ending the connection.
testServerAppFinishes :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testServerAppFinishes cc sc waitS = do
    told <- newEmptyMVar
    let server = run sc $ \conn -> do
            strm <- acceptStream conn
            _ <- recvStream strm 1024
            void (recvStream strm 1024) `E.catch` \(e :: QUICException) -> do
                threadDelay 100000
                putMVar told e
                E.throwIO e
    withAsync server $ \_ -> do
        waitS
        _ <- E.try @QUICException $ C.run cc $ \conn -> do
            strm <- stream conn
            sendStream strm "ping"
            threadDelay 100000
            abortConnection conn (ApplicationProtocolError 1) "bye"
            threadDelay 1000000 :: IO ()
        w <- Timeout.timeout 3000000 $ takeMVar told
        case w of
            Just (ApplicationProtocolErrorIsReceived _ _) -> return ()
            _ -> expectationFailure $ "the application was told " ++ show w

-- | One that goes on with something else is cancelled after the grace
--   period, and 'run' throws why the connection ended.
testAppCancelled :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testAppCancelled cc sc waitS =
    withAsync server $ \_ -> do
        waitS
        r <- Timeout.timeout 5000000 $ E.try $ C.run cc $ \conn -> do
            strm <- stream conn
            sendStream strm "ping"
            threadDelay 10000000
        case r of
            Just (Left (ApplicationProtocolErrorIsReceived _ _)) -> return ()
            _ -> expectationFailure $ show r
  where
    server = run sc $ \conn -> do
        strm <- acceptStream conn
        _ <- recvStream strm 1024
        abortConnection conn (ApplicationProtocolError 1) "bye"

-- | A connection nobody uses times out on the receiver's deadline, which
--   is waited for beside the packets rather than thrown at the wait.
-- | Nothing waits on the server: what waits for it to open a stream is
--   told the connection closed.
testIdleTimeout :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testIdleTimeout cc0 sc waitS =
    withAsync (run sc $ \_ -> threadDelay 10000000) $ \_ -> do
        waitS
        r <- Timeout.timeout 5000000 $ E.try @QUICException $ C.run (shortIdle cc0) $ \conn -> do
            waitEstablished conn
            E.try @QUICException $ acceptStream conn
        case r of
            Just (Right (Left (ConnectionIsClosed _))) -> return ()
            _ -> expectationFailure $ show $ fmap (fmap (fmap (const ()))) r

-- | A stream waits for the server, which says nothing.
testIdleStream :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testIdleStream cc0 sc waitS =
    withAsync (run sc $ \_ -> threadDelay 10000000) $ \_ -> do
        waitS
        r <- Timeout.timeout 5000000 $ E.try @QUICException $ C.run (shortIdle cc0) $ \conn -> do
            waitEstablished conn
            strm <- stream conn
            sendStream strm "hello"
            recvStream strm 1024
        case r of
            Just (Left (ConnectionIsTimeout _)) -> return ()
            _ -> expectationFailure $ show r

-- | Four idle timeouts pass in 'keepAlive', and the connection is there.
testKeepAlive :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testKeepAlive cc0 sc waitS =
    withAsync (run sc $ \_ -> threadDelay 10000000) $ \_ -> do
        waitS
        r <- Timeout.timeout 5000000 $ E.try @QUICException $ C.run (shortIdle cc0) $ \conn -> do
            waitEstablished conn
            keepAlive conn $ threadDelay 2000000
            strm <- stream conn
            sendStream strm "hello"
            return ("alive" :: String)
        case r of
            Just (Right "alive") -> return ()
            _ -> expectationFailure $ show r

-- | The server falls silent in 'keepAlive': its PINGs go unanswered.
testKeepAliveGone
    :: C.ClientConfig -> ServerConfig -> IO () -> MVar () -> IO ()
testKeepAliveGone cc0 sc waitS silence =
    withAsync (run sc $ \_ -> threadDelay 10000000) $ \_ -> do
        waitS
        r <- Timeout.timeout 5000000 $ E.try @QUICException $ C.run (shortIdle cc0) $ \conn -> do
            waitEstablished conn
            putMVar silence ()
            keepAlive conn $ threadDelay 10000000
        case r of
            Just (Left (ConnectionIsTimeout _)) -> return ()
            _ -> expectationFailure $ show r

-- | 'C.run' cancelled by 'Timeout.timeout' sends CONNECTION_CLOSE.  The
--   server used to hear nothing and wait until its idle timeout, 30 sec.
testCancelledClient :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testCancelledClient cc sc waitS = do
    ended <- newEmptyMVar
    let server conn = do
            r <- E.try @QUICException $ acceptStream conn
            putMVar ended $ either Just (const Nothing) r
    withAsync (run sc server) $ \_ -> do
        waitS
        _ <- Timeout.timeout 500000 $ C.run cc $ \conn ->
            waitEstablished conn >> threadDelay 10000000
        r <- Timeout.timeout 3000000 $ takeMVar ended
        case r of
            Just (Just (ConnectionIsClosed _)) -> return ()
            _ -> expectationFailure $ show r

-- | A closer allowed the first time, which takes the second.  Whether it
--   ran to its end, once 'waitClosers' has returned within 5 sec.  A
--   fixed 3 sec used to stop one allowed longer.
testWaitClosers :: Microseconds -> Int -> Maybe Bool -> IO ()
testWaitClosers allowed takes want = do
    sc <- makeTestServerConfig
    E.bracket (newDispatch sc) clearDispatch $ \d -> do
        ended <- newIORef False
        forkCloserOn d allowed (threadDelay takes >> writeIORef ended True) (return ())
        r <- Timeout.timeout 5000000 $ waitClosers d
        got <- traverse (const $ readIORef ended) r
        got `shouldBe` want

-- | The server sends on a stream only the client may open, and the client
--   fails of it.  Its application takes 1.5 sec to unwind; the server is
--   told at once, where it used to wait for the application.
testClientErrorAtOnce :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testClientErrorAtOnce cc sc0 waitS = do
    failed <- newEmptyMVar
    told <- newEmptyMVar
    let server conn = do
            _ <- E.try @QUICException $ acceptStream conn
            getTimeMicrosecond >>= putMVar told
    withAsync (run sc server) $ \_ -> do
        waitS
        _ <- E.try @E.SomeException $ C.run cc $ \conn ->
            (waitEstablished conn >> void (acceptStream conn))
                `E.catch` \(_ :: QUICException) -> do
                    getTimeMicrosecond >>= putMVar failed
                    threadDelay 1500000
        t0 <- takeMVar failed
        r <- Timeout.timeout 3000000 $ takeMVar told
        case r of
            Just t1 -> (t1 `elapsedTimeMicrosecond` t0) `shouldSatisfy` (< Microseconds 500000)
            Nothing -> expectationFailure "the server was not told"
  where
    sc = sc0{scHooks = (scHooks sc0){onPlainCreated = inject}}
    inject RTT1Level plain =
        plain{plainFrames = plainFrames plain ++ [StreamF 2 0 ["x"] False]}
    inject _ plain = plain

-- | The client returns with data still queued for a server gone silent.
--   The give-up ends the flush, and what the client returned is returned.
--   It used to be waited for until the idle timeout, 30 sec.
testGiveUpFlush
    :: C.ClientConfig -> ServerConfig -> IO () -> MVar () -> IO ()
testGiveUpFlush cc sc waitS silence =
    withAsync (run sc $ \_ -> threadDelay 10000000) $ \_ -> do
        waitS
        late <- registerDelay 1000000
        r <-
            Timeout.timeout 5000000 $
                C.runWith
                    cc
                    ( \conn -> do
                        waitEstablished conn
                        putMVar silence ()
                        strm <- stream conn
                        sendStream strm $ BS.replicate 100000 0
                        return "done"
                    )
                    (readTVar late >>= check >> return "late")
        r `shouldBe` Just (Right "done" :: Either String String)

shortIdle :: C.ClientConfig -> C.ClientConfig
shortIdle cc0 =
    cc0
        { ccParameters =
            (ccParameters cc0){maxIdleTimeout = Milliseconds 500}
        }

-- | With the server silenced, the client sends after a second, which
--   restarts its 2 sec idle timer: the timeout comes after 3 sec, not 2.
--   Shorter, three times the PTO would be in effect instead.
testIdleRestart
    :: C.ClientConfig -> ServerConfig -> IO () -> MVar () -> IO ()
testIdleRestart cc0 sc waitS silence =
    withAsync (run sc $ \_ -> threadDelay 10000000) $ \_ -> do
        waitS
        ref <- newIORef Nothing
        r <- Timeout.timeout 10000000 $ E.try $ C.run cc $ \conn -> do
            waitEstablished conn
            t0 <- silenceSettled conn silence
            strm <- stream conn
            sendStream strm "ping"
            -- Thrown when the connection ends, which is what is timed.
            _ <- E.try @QUICException $ recvStream strm 1024
            getElapsedTimeMicrosecond t0 >>= writeIORef ref . Just
        elapsed <- readIORef ref
        case r of
            Just (Left (ConnectionIsTimeout _)) ->
                elapsed `shouldSatisfy` maybe False (>= Microseconds 2600000)
            _ -> expectationFailure $ show r
  where
    cc =
        cc0
            { ccParameters =
                (ccParameters cc0){maxIdleTimeout = Milliseconds 2000}
            }

-- | Silencing the server for a second with nothing ack-eliciting sent by
--   the client since it last received, so that its next one restarts the
--   idle timer.  Under load, one sent in that second may be what it is.
silenceSettled :: Connection -> MVar () -> IO TimeMicrosecond
silenceSettled conn silence = do
    let sent = connAckElicitingSent conn
    atomically $ readTVar sent >>= check . not
    putMVar silence ()
    t0 <- getTimeMicrosecond
    threadDelay 1000000
    unsettled <- readTVarIO sent
    if unsettled
        then takeMVar silence >> silenceSettled conn silence
        else return t0

-- | 'abortConnection' ends the connection for a thread waiting on it,
--   well within the grace period after which it would be cancelled.
testAbortWakes :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testAbortWakes cc sc waitS =
    withAsync (run sc $ \_ -> threadDelay 10000000) $ \_ -> do
        waitS
        res <- newEmptyMVar
        _ <- E.try @QUICException $ C.run cc $ \conn -> do
            waitEstablished conn
            _ <- forkIO $ E.try (acceptStream conn) >>= putMVar res
            threadDelay 10000
            abortConnection conn (ApplicationProtocolError 1) "bye"
            threadDelay 10000000
        w <- Timeout.timeout 500000 $ takeMVar res
        case w of
            Just (Left (ApplicationProtocolErrorIsSent _ _)) -> return ()
            _ -> expectationFailure $ show w

-- | Whether a wait in STM would return now.
readyNow :: STM () -> IO Bool
readyNow w = atomically $ (True <$ w) `orElse` return False

-- | 'waitReadableSTM' returns when 'recvStream' would not block: for data,
--   for what a read left pending, and for the end of the stream once read.
testWaitReadable :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testWaitReadable cc sc waitS =
    withAsync server $ \_ -> do
        waitS
        r <- Timeout.timeout 5000000 $ C.run cc $ \conn -> do
            strm <- stream conn
            readyNow (waitReadableSTM strm) `shouldReturn` False
            sendStream strm "ping"
            Timeout.timeout 2000000 (atomically $ waitReadableSTM strm)
                `shouldReturn` Just ()
            recvStream strm 3 `shouldReturn` "abc"
            readyNow (waitReadableSTM strm) `shouldReturn` True
            rest <- recvAll strm
            rest `shouldBe` "def"
            readyNow (waitReadableSTM strm) `shouldReturn` True
        r `shouldBe` Just ()
  where
    server = run sc $ \conn -> do
        strm <- acceptStream conn
        _ <- recvStream strm 1024
        sendStream strm "abcdef"
        shutdownStream strm
        threadDelay 3000000
    recvAll strm = do
        bs <- recvStream strm 1024
        if BS.null bs then return "" else (bs <>) <$> recvAll strm

-- | 'waitAcceptableSTM' returns when 'acceptStream' would not block.
testWaitAcceptable :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testWaitAcceptable cc sc waitS =
    withAsync server $ \_ -> do
        waitS
        r <- Timeout.timeout 5000000 $ C.run cc $ \conn -> do
            readyNow (waitAcceptableSTM conn) `shouldReturn` False
            strm <- stream conn
            sendStream strm "ping"
            Timeout.timeout 2000000 (atomically $ waitAcceptableSTM conn)
                `shouldReturn` Just ()
            s <- acceptStream conn
            recvStream s 1024 `shouldReturn` "x"
        r `shouldBe` Just ()
  where
    server = run sc $ \conn -> do
        strm <- acceptStream conn
        _ <- recvStream strm 1024
        s <- stream conn
        sendStream s "x"
        threadDelay 3000000

-- | A thread the application forked, waiting on the connection when the
--   peer ends it with an error, is told so.  Only a peer closing with
--   NO_ERROR woke one, and any other ending left it waiting for ever.
testForkedWait
    :: C.ClientConfig -> ServerConfig -> IO () -> (Connection -> IO ()) -> IO ()
testForkedWait cc sc waitS body = do
    res <- newEmptyMVar
    tref <- newIORef Nothing
    withAsync server $ \_ -> do
        waitS
        r <- E.try $ C.run cc $ \conn -> do
            strm <- stream conn
            sendStream strm "ping"
            tid <- forkIO $ E.try (body conn) >>= putMVar res
            writeIORef tref $ Just tid
            void $ recvStream strm 1024
        case r of
            Left (ApplicationProtocolErrorIsReceived _ _) -> return ()
            _ -> expectationFailure $ show r
        w <- Timeout.timeout 1000000 $ takeMVar res
        readIORef tref >>= mapM_ killThread
        case w of
            Just (Left (ApplicationProtocolErrorIsReceived _ _)) -> return ()
            Nothing -> expectationFailure "waited for ever"
            Just ex -> expectationFailure $ show ex
  where
    server = run sc $ \conn -> do
        strm <- acceptStream conn
        _ <- recvStream strm 1024
        abortConnection conn (ApplicationProtocolError 1) "bye"

-- | The server answers a "ping" and returns, which closes the connection
--   with NO_ERROR.  A client waiting on the server then gets
--   'ConnectionIsClosed' at once rather than at the idle timeout, and one
--   not waiting returns what it returns.  'Nothing' expects the former.
--   Either way, the client's socket is closed.
testPeerClosed
    :: C.ClientConfig
    -> ServerConfig
    -> IO ()
    -> Maybe BS.ByteString
    -> (Connection -> IO BS.ByteString)
    -> IO ()
testPeerClosed cc sc waitS expected body = do
    done <- newEmptyMVar
    ref <- newIORef Nothing
    withAsync (server done) $ \_ -> do
        waitS
        r <- Timeout.timeout 3000000 $ E.try $ C.run cc $ \conn -> do
            getSocket conn >>= writeIORef ref . Just
            body conn
        case r of
            Nothing -> expectationFailure "the client waited for the idle timeout"
            Just (Left e) -> case (e, expected) of
                (ConnectionIsClosed _, Nothing) -> return ()
                _ -> expectationFailure $ show e
            Just (Right bs) -> Just bs `shouldBe` expected
        msock <- readIORef ref
        case msock of
            Nothing -> expectationFailure "no socket"
            Just sock -> NS.withFdSocket sock return `shouldReturn` (-1)
        takeMVar done
  where
    server done = run sc $ \conn -> do
        strm <- acceptStream conn
        _ <- recvStream strm 1024
        sendStream strm "pong"
        putMVar done ()

-- | Sending the server a short header packet of each size for a connection
--   it does not know, and the size of the stateless reset it answers with.
resetSizes :: [Int] -> IO [Maybe Int]
resetSizes lens = do
    addr : _ <-
        NS.getAddrInfo
            (Just NS.defaultHints{NS.addrSocketType = NS.Datagram})
            (Just "127.0.0.1")
            (Just $ show testServerPort)
    E.bracket (NS.openSocket addr) NS.close $ \s -> forM lens $ \len -> do
        _ <-
            NSB.sendTo s (BS.cons 0x40 $ BS.replicate (len - 1) 0x11) $ NS.addrAddress addr
        fmap (BS.length . fst) <$> Timeout.timeout 1000000 (NSB.recvFrom s 2048)

-- | A server that echoes, and tells after each echo where it sent it.
pathEchoServer :: ServerConfig -> MVar NS.SockAddr -> IO ()
pathEchoServer sc paths = run sc $ \conn -> do
    strm <- acceptStream conn
    let loop = do
            bs <- recvStream strm 1024
            unless (bs == "") $ do
                sendStream strm bs
                peerSockAddr <$> getPathInfo conn >>= putMVar paths
                loop
    loop

echo :: Stream -> BS.ByteString -> IO (Maybe BS.ByteString)
echo strm bs = do
    sendStream strm bs
    Timeout.timeout 2000000 $ recvStream strm 1024

-- | RFC 9000 Sec 9.3: only a packet that decrypts moves the peer.  The
--   server took a new address from any packet with its CID on it, before
--   decrypting it, and sent everything there from then on.
testForgedPath
    :: C.ClientConfig
    -> ServerConfig
    -> IO ()
    -> (Version -> CID -> BS.ByteString)
    -> IO ()
testForgedPath cc sc waitS forge = do
    paths <- newEmptyMVar
    withPipe (DropClientPacket []) $
        withAsync (pathEchoServer sc paths) $ \_ -> do
            waitS
            C.run cc $ \conn -> do
                strm <- stream conn
                echo strm "ping1" `shouldReturn` Just "ping1"
                original <- takeMVar paths
                ver <- getVersion conn
                dcid <- getPeerCID conn
                addr : _ <-
                    NS.getAddrInfo
                        (Just NS.defaultHints{NS.addrSocketType = NS.Datagram})
                        (Just "127.0.0.1")
                        (Just $ show testServerPort)
                E.bracket (NS.openSocket addr) NS.close $ \s ->
                    void $ NSB.sendTo s (forge ver dcid) $ NS.addrAddress addr
                threadDelay 300000
                echo strm "ping2" `shouldReturn` Just "ping2"
                takeMVar paths `shouldReturn` original

-- | A client that moves to a new port is still followed, now that the move
--   is taken from decrypted packets.
testRebindPath :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testRebindPath cc sc waitS = do
    paths <- newEmptyMVar
    -- Straight to the server: the relay would drop the new port.
    let cc' = cc{C.ccPortName = show testServerPort}
    withAsync (pathEchoServer sc paths) $ \_ -> do
        waitS
        C.run cc' $ \conn -> do
            strm <- stream conn
            echo strm "ping1" `shouldReturn` Just "ping1"
            original <- takeMVar paths
            void $ controlConnection conn NATRebinding
            -- The first echo may still go out on the old path, while the
            -- new one is being validated.
            let untilMoved (0 :: Int) = expectationFailure "the server never moved"
                untilMoved n = do
                    echo strm "ping" `shouldReturn` Just "ping"
                    p <- takeMVar paths
                    when (p == original) $ do
                        threadDelay 100000
                        untilMoved (n - 1)
            untilMoved 20

-- | RFC 9000 Sec 9.3: a client that moves and then comes back to the
--   address it left is followed back there too.
testReturnPath :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testReturnPath cc sc waitS = do
    paths <- newEmptyMVar
    there <- newEmptyMVar
    back <- newEmptyMVar
    withPipe (MoveAndBack there back) $
        withAsync (pathEchoServer sc paths) $ \_ -> do
            waitS
            C.run cc $ \conn -> do
                strm <- stream conn
                echo strm "ping1" `shouldReturn` Just "ping1"
                original <- takeMVar paths
                let untilPath _ (0 :: Int) = expectationFailure "the server did not follow"
                    untilPath ok n = do
                        echo strm "ping" `shouldReturn` Just "ping"
                        p <- takeMVar paths
                        unless (ok p) $ do
                            threadDelay 100000
                            untilPath ok (n - 1)
                putMVar there ()
                untilPath (/= original) 30
                putMVar back ()
                untilPath (== original) 30

-- | RFC 9000 Sec 9.3: a client that moves to a third address while the
--   second is being validated is followed there.  The server went on sending
--   to the second one until its validation failed, after 3 s.
testMoveTwice :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testMoveTwice cc sc waitS = do
    paths <- newEmptyMVar
    trigger <- newEmptyMVar
    withPipe (MoveTwice trigger) $
        withAsync (pathEchoServer sc paths) $ \_ -> do
            waitS
            C.run cc $ \conn -> do
                strm <- stream conn
                echo strm "ping1" `shouldReturn` Just "ping1"
                original <- takeMVar paths
                -- Until the client has nothing else to send.
                threadDelay 300000
                putMVar trigger ()
                sendStream strm "ping2"
                Timeout.timeout 2000000 (recvStream strm 1024)
                    `shouldReturn` Just "ping2"
                _ <- takeMVar paths
                echo strm "ping3" `shouldReturn` Just "ping3"
                moved <- takeMVar paths
                moved `shouldNotBe` original

-- | A client probing a path without moving there is answered on it, in
--   full size and with a CID of its own (RFC 9000 Sec 8.2.2 and 9.5), and
--   the rest stays on the path in use.
testProbeAside :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testProbeAside cc sc waitS = do
    paths <- newEmptyMVar
    trigger <- newEmptyMVar
    back <- newIORef []
    withPipe (ProbeAside trigger back) $
        withAsync (pathEchoServer sc paths) $ \_ -> do
            waitS
            C.run cc $ \conn -> do
                strm <- stream conn
                echo strm "ping1" `shouldReturn` Just "ping1"
                original <- takeMVar paths
                -- Until the client has nothing else to send.
                threadDelay 300000
                inUse <- getMyCID conn
                pathInfo <- getPathInfo conn
                putMVar trigger ()
                pdat <- newPathData
                putOutput conn $ OutPathProbe pathInfo Nothing [PathChallenge pdat]
                threadDelay 300000
                bss <- readIORef back
                map BS.length bss `shouldSatisfy` (\ns -> length ns == 1 && all (>= 1200) ns)
                forM_ bss $ \bs ->
                    toCID (BS.take 8 $ BS.drop 1 bs) `shouldNotBe` inUse
                echo strm "ping2" `shouldReturn` Just "ping2"
                takeMVar paths `shouldReturn` original

-- | RFC 9000 Sec 9.3.2: a packet of the client's, forwarded from another
--   address, moves the server there, and the validation of that address
--   fails.  The server waited for the PATH_RESPONSE for ever and went on
--   sending to the address that never answered.  Then it waited for the
--   validation to time out (about 3 s), though the client's next packets
--   came from the old address; they now send it back at once.
testSpuriousMigration :: C.ClientConfig -> ServerConfig -> IO () -> Int -> IO ()
testSpuriousMigration cc sc waitS within = do
    paths <- newEmptyMVar
    trigger <- newEmptyMVar
    withPipe (ForwardAside trigger) $
        withAsync (pathEchoServer sc paths) $ \_ -> do
            waitS
            C.run cc $ \conn -> do
                strm <- stream conn
                echo strm "ping1" `shouldReturn` Just "ping1"
                original <- takeMVar paths
                putMVar trigger ()
                -- Answered on the spurious path, and so not heard until
                -- the server is back on the old one.
                sendStream strm "ping2"
                Timeout.timeout within (recvStream strm 1024)
                    `shouldReturn` Just "ping2"
                _ <- takeMVar paths
                echo strm "ping3" `shouldReturn` Just "ping3"
                takeMVar paths `shouldReturn` original

-- | A server pushing a little at a time, to a client which only
--   acknowledges.
pushServer :: ServerConfig -> Int -> Int -> IO ()
pushServer sc siz interval = run sc $ \conn -> do
    strm <- unidirectionalStream conn
    let loop = sendStream strm (BS.replicate siz 0) >> threadDelay interval >> loop
    loop

consumeAtLeast :: Stream -> Int -> IO ()
consumeAtLeast strm left = when (left > 0) $ do
    bs <- recvStream strm 16384
    when (BS.null bs) $ expectationFailure "no enough bytes received"
    consumeAtLeast strm (left - BS.length bs)

-- | RFC 9000 Sec 8.2.1: one small ACK from the new address does not allow
--   a full-sized PATH_CHALLENGE.  The sender waited for the credit, then
--   for a congestion window full of what was lost on the old path, which
--   only the probe it was to send itself could open.
testMoveAtOnce :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testMoveAtOnce cc sc waitS = do
    trigger <- newEmptyMVar
    withPipe (MoveAtOnce trigger) $
        withAsync (pushServer sc 500 50000) $ \_ -> do
            waitS
            C.run cc $ \conn -> do
                strm <- acceptStream conn
                consumeAtLeast strm 5000
                putMVar trigger ()
                -- 2 s of it; 3 s is what a failed validation takes.
                Timeout.timeout 2900000 (consumeAtLeast strm 20000)
                    `shouldReturn` Just ()

-- | RFC 9000 Sec 8: with GSO, all the congestion window allowed went to
--   an address not validated.
testSpoofedPath :: C.ClientConfig -> ServerConfig -> IO () -> IO ()
testSpoofedPath cc sc waitS = do
    trigger <- newEmptyMVar
    out <- newIORef 0
    back <- newIORef 0
    withPipe (SpoofAside trigger out back) $
        withAsync (pushServer sc 16384 0) $ \_ -> do
            waitS
            C.run cc $ \conn -> do
                strm <- acceptStream conn
                consumeAtLeast strm 3000000
                withAsync (consumeAtLeast strm maxBound) $ \_ -> do
                    putMVar trigger ()
                    threadDelay 1000000
    sent <- readIORef out
    got <- readIORef back
    sent `shouldSatisfy` (> 0)
    got `shouldSatisfy` (<= 3 * sent)

-- | Running a server which answers nothing, for a while.
withSilentServer :: IO a -> IO a
withSilentServer = withServerDoing $ threadDelay 3000000

-- | A server which does the action once a connection is established, and
--   then closes it with NO_ERROR.
withServerDoing :: IO () -> IO a -> IO a
withServerDoing act body = do
    scs <- makeTestServerConfig
    let server = E.handle (\(E.SomeException _) -> return ()) $
            run scs $
                \conn -> waitEstablished conn >> act
    E.bracket (forkIO server) killThread $ \_ -> threadDelay 300000 >> body
