{-# LANGUAGE OverloadedStrings #-}

module MigrationSpec where

import Control.Concurrent
import Control.Concurrent.Async (concurrently, mapConcurrently, wait, withAsync)
import Control.Concurrent.STM
import Control.Exception qualified as E
import Control.Monad (forM, forM_, void)
import Data.ByteArray qualified as BA
import Data.ByteString qualified as BS
import Data.ByteString.Short qualified as Short
import Data.IORef (modifyIORef', readIORef)
import Data.Int (Int64)
import Network.Control (txfLimit)
import Network.Socket (
    SockAddr (..),
    connect,
    getSocketName,
    tupleToHostAddress,
    withFdSocket,
 )
import Network.TLS.Extra.Cipher (cipher13_AES_128_GCM_SHA256)
import System.Timeout qualified as T
import Test.Hspec

import Network.QUIC.Internal

import Config
import PacketSpec (makeConnections, makeConnectionsOf)

spec :: Spec
spec = do
    serverConf <- runIO makeTestServerConfig
    -- The dispatcher calls this for every packet that arrives from an
    -- address the connection has not seen, before anything has
    -- authenticated the packet, and 'findPathInfo' knows the address in use
    -- and the one before it and nothing else.  A peer that moves its port
    -- -- which asks no spoofing of it -- is therefore unknown on every
    -- packet it sends.  One of those packets is a migration; the rest are
    -- nothing.  See #167.
    -- RFC 9000 Sec 8.2.1: a challenge lost was not sent again, so one
    -- loss failed the validation.  It is sent again, each time with a new
    -- payload, and a late answer to an earlier one still counts.
    describe "validatePath" $
        it "sends the challenge again with a new payload until answered" $ do
            (_, serverConn) <- makeConnections serverConf Version1
            pathInfo <- getPathInfo serverConn >>= newPathInfo . peerSockAddr
            withAsync (validatePath serverConn pathInfo Nothing) $ \validation -> do
                let challenge = do
                        out <- T.timeout 3000000 $ atomically $ takeOutputSTM serverConn
                        case out of
                            Just (OutPathProbe _ _ [PathChallenge pdat]) -> return pdat
                            _ -> fail "no challenge"
                p1 <- challenge
                p2 <- challenge
                p2 `shouldNotBe` p1
                checkResponse serverConn p1
                wait validation `shouldReturn` True

    -- RFC 9000 Sec 9.5: a client that changed its CID to move gets a new
    -- CID of its own on the new path, while the old path keeps the old
    -- one; the old one was given up at once, and the old path's challenge
    -- went out with the new.
    -- #223: a NEW_CONNECTION_ID retiring every CID it does not bring
    -- left none to use, and the connection ended with INTERNAL_ERROR.
    describe "addPeerCIDAndRetire" $ do
        let cid :: Int64 -> CID
            cid i = toCID $ BS.replicate 8 $ fromIntegral i
            srt i = StatelessResetToken $ Short.toShort $ BS.replicate 16 $ fromIntegral i
            info i = newCIDInfo i (cid i) (srt i)
        it "moves to the new CID when all the others are retired" $ do
            (_, serverConn) <- makeConnections serverConf Version1
            addPeerCIDAndRetire serverConn (info 1) 1 `shouldReturn` Just [0]
            getPeerCID serverConn `shouldReturn` cid 1
        it "moves past a sequence number not there" $ do
            (_, serverConn) <- makeConnections serverConf Version1
            addPeerCIDAndRetire serverConn (info 2) 0 `shouldReturn` Just []
            choosePeerCIDForPrivacy serverConn
            getPeerCID serverConn `shouldReturn` cid 2
        it "lets a CID exceed the limit when the excess is retired" $ do
            (_, serverConn) <- makeConnections serverConf Version1
            let lim = activeConnectionIdLimit $ getMyParameters serverConn
            forM_ [1 .. lim - 1] $ \i ->
                addPeerCIDAndRetire serverConn (info i) 0 `shouldReturn` Just []
            addPeerCIDAndRetire serverConn (info lim) 0 `shouldReturn` Nothing
            addPeerCIDAndRetire serverConn (info lim) lim
                `shouldReturn` Just [0 .. lim - 1]
            getPeerCID serverConn `shouldReturn` cid lim

    describe "validateMigration" $ do
        let next conn = do
                out <- T.timeout 4000000 $ atomically $ takeOutputSTM conn
                maybe (fail "no output") return out
            setup = do
                (_, serverConn) <- makeConnections serverConf Version1
                old <- getPeerCID serverConn
                let new = toCID "\1\2\3\4\5\6\7\8"
                    srt = StatelessResetToken $ Short.toShort $ BS.replicate 16 1
                _ <- addPeerCID serverConn $ newCIDInfo 1 new srt
                pathInfo <- getPathInfo serverConn >>= newPathInfo . peerSockAddr
                return (serverConn, old, new, pathInfo)
            challenges conn = do
                o1 <- next conn
                o2 <- next conn
                case (o1, o2) of
                    ( OutPathProbe _ mcid [PathChallenge _]
                        , OutPathProbe _ Nothing [PathChallenge pdat]
                        ) -> return (mcid, pdat)
                    _ -> fail "not two challenges"
        it "keeps the old CID for the old path and retires it once moved" $ do
            (conn, old, new, pathInfo) <- setup
            withAsync (validateMigration conn pathInfo True) $ \v -> do
                (mcid, pdat) <- challenges conn
                mcid `shouldBe` Just old
                getPeerCID conn `shouldReturn` new
                checkResponse conn pdat
                wait v `shouldReturn` True
                o <- next conn
                case o of
                    OutControl RTT1Level [RetireConnectionID 0] -> return ()
                    _ -> fail "old CID not retired"
        it "goes back to the old CID and retires the new one if not moved" $ do
            (conn, old, _, pathInfo) <- setup
            withAsync (validateMigration conn pathInfo True) $ \v -> do
                (mcid, _) <- challenges conn
                mcid `shouldBe` Just old
                wait v `shouldReturn` False
                getPeerCID conn `shouldReturn` old
                -- After the challenges sent again.
                let retired = do
                        o <- next conn
                        case o of
                            OutControl RTT1Level [RetireConnectionID n] -> return n
                            _ -> retired
                retired `shouldReturn` 1
        it "does not go back to a CID retired while it ran" $ do
            (conn, _, _, pathInfo) <- setup
            let cid2 = toCID "\2\2\2\2\2\2\2\2"
                srt2 = StatelessResetToken $ Short.toShort $ BS.replicate 16 2
            withAsync (validateMigration conn pathInfo True) $ \v -> do
                _ <- challenges conn
                addPeerCIDAndRetire conn (newCIDInfo 2 cid2 srt2) 2
                    `shouldReturn` Just [0, 1]
                wait v `shouldReturn` False
                getPeerCID conn `shouldReturn` cid2

    -- RFC 9000 Sec 9.5: no CID is used for two of the peer's addresses.
    describe "peerCIDForProbed" $ do
        let cid :: Int64 -> CID
            cid i = toCID $ BS.replicate 8 $ fromIntegral i
            info i =
                newCIDInfo i (cid i) $
                    StatelessResetToken $
                        Short.toShort $
                            BS.replicate 16 $
                                fromIntegral i
            addr port = SockAddrInet port $ tupleToHostAddress (127, 0, 0, 1)
            setup spares = do
                (_, conn) <- makeConnectionsOf serverConf Version1 (cid 9) (cid 0)
                forM_ spares $ addPeerCID conn . info
                return conn
            retired conn = do
                out <- T.timeout 1000000 $ atomically $ takeOutputSTM conn
                case out of
                    Just (OutControl RTT1Level [RetireConnectionID n]) -> return n
                    _ -> fail "nothing retired"
        it "keeps one CID for the path" $ do
            conn <- setup [1, 2]
            peerCIDForProbed conn (addr 1) `shouldReturn` Just (cid 1)
            peerCIDForProbed conn (addr 1) `shouldReturn` Just (cid 1)
            -- It is not taken for the path in use.
            choosePeerCIDForPrivacy conn
            getPeerCID conn `shouldReturn` cid 2
        it "gives none if there is none to spare" $ do
            conn <- setup []
            peerCIDForProbed conn (addr 1) `shouldReturn` Nothing
        it "gives the one in use if it is of zero length" $ do
            (_, conn) <- makeConnections serverConf Version1
            peerCIDForProbed conn (addr 1) `shouldReturn` Just (toCID "")
        it "retires the CID of the path probed before" $ do
            conn <- setup [1, 2]
            _ <- peerCIDForProbed conn (addr 1)
            peerCIDForProbed conn (addr 2) `shouldReturn` Just (cid 2)
            retired conn `shouldReturn` 1
        it "forgets a CID the peer has retired" $ do
            conn <- setup [1]
            _ <- peerCIDForProbed conn (addr 1)
            addPeerCIDAndRetire conn (info 2) 2 `shouldReturn` Just [0, 1]
            addPeerCIDAndRetire conn (info 3) 2 `shouldReturn` Just []
            peerCIDForProbed conn (addr 1) `shouldReturn` Just (cid 3)
        -- The peer is not seen to change its CID then: it did by the probe.
        it "gives the path its CID once the peer moves there" $ do
            conn <- setup [1, 2]
            _ <- peerCIDForProbed conn (addr 1)
            pathInfo <- newPathInfo $ addr 1
            withAsync (validateMigration conn pathInfo False) $ \v -> do
                _ <- atomically $ takeOutputSTM conn
                out <- atomically $ takeOutputSTM conn
                getPeerCID conn `shouldReturn` cid 1
                case out of
                    OutPathProbe _ _ [PathChallenge pdat] -> checkResponse conn pdat
                    _ -> fail "no challenge"
                wait v `shouldReturn` True
                retired conn `shouldReturn` 0

    -- RFC 9000 Sec 9.4: the window and the RTT found on the old path say
    -- nothing of the new one, unless only the port has changed.
    describe "congestion control and the RTT" $ do
        let slow = Microseconds 7000
            movedTo peersa answer = do
                (_, conn) <- makeConnections serverConf Version1
                let ldcc = connLDCC conn
                setMaxPacketSize conn 1200
                atomically $ modifyTVar' (recoveryCC ldcc) $ \cc ->
                    cc{congestionWindow = 1000000, ssthresh = 500000}
                modifyIORef' (recoveryRTT ldcc) $ \rtt ->
                    rtt{latestRTT = slow, smoothedRTT = slow, minRTT = slow}
                old <- getPathInfo conn
                pathInfo <- newPathInfo $ peersa $ peerSockAddr old
                withAsync (validateMigration conn pathInfo False) $ \v -> do
                    _ <- atomically $ takeOutputSTM conn
                    out <- atomically $ takeOutputSTM conn
                    case out of
                        OutPathProbe _ _ [PathChallenge pdat]
                            | answer -> checkResponse conn pdat
                            | otherwise -> do
                                abandonMigration conn `shouldReturn` True
                                restorePathInfo conn old
                        _ -> fail "no challenge"
                    wait v `shouldReturn` answer
                (,)
                    <$> (congestionWindow <$> readTVarIO (recoveryCC ldcc))
                    <*> (smoothedRTT <$> readIORef (recoveryRTT ldcc))
            otherHost _ = SockAddrInet 4433 $ tupleToHostAddress (192, 0, 2, 1)
            otherPort sa = case sa of
                SockAddrInet _ h -> SockAddrInet 9 h
                SockAddrInet6 _ f h i -> SockAddrInet6 9 f h i
                _ -> sa
        it "start afresh once a new address is validated" $
            movedTo otherHost True
                `shouldReturn` (kInitialWindow 1200, smoothedRTT initialRTT)
        it "are kept if only the port has changed" $
            movedTo otherPort True `shouldReturn` (1000000, slow)
        it "are kept if the new address is not validated" $
            movedTo otherHost False `shouldReturn` (1000000, slow)

    -- The PTO probe is for the path in use.  A PATH_CHALLENGE for another
    -- path took it, and the probe went to that path instead.
    describe "a path probe" $ do
        it "leaves a pending PTO probe for the path in use" $ do
            (_, serverConn) <- makeConnections serverConf Version1
            let ldcc = connLDCC serverConn
            -- What 'run' sets up, so that the window is open.
            setInitialCongestionWindow ldcc 1200
            pathInfo <- getPathInfo serverConn >>= newPathInfo . peerSockAddr
            atomically $ writeTVar (addressValidated pathInfo) True
            sendPing ldcc RTT1Level
            pdat <- newPathData
            sendOutput serverConn $ OutPathProbe pathInfo Nothing [PathChallenge pdat]
            atomically (isEmptyPingSTM ldcc) `shouldReturn` False

        let sendProbe received = do
                (_, serverConn) <- makeConnections serverConf Version1
                -- The window is shut: 'setInitialCongestionWindow' is not called.
                setMaxPacketSize serverConn 1350
                setCipher serverConn RTT1Level cipher13_AES_128_GCM_SHA256
                let secret = BA.convert . BS.replicate 32
                initializeCoder1RTT
                    serverConn
                    (ClientTrafficSecret $ secret 1, ServerTrafficSecret $ secret 2)
                peersa <- peerSockAddr <$> getPathInfo serverConn
                sock <- getSocket serverConn
                pathInfo <- newPathInfoOn sock received peersa
                pdat <- newPathData
                r <-
                    T.timeout 2000000 $
                        sendOutput serverConn $
                            OutPathProbe pathInfo Nothing [PathChallenge pdat]
                r `shouldBe` Just ()
                (,)
                    <$> readTVarIO (pathBytesTx pathInfo)
                    <*> readTVarIO (pathProbedShort pathInfo)
        it "goes out though the congestion window is shut" $ do
            (sent, short) <- sendProbe 2000
            sent `shouldSatisfy` (>= 1200)
            short `shouldBe` False
        it "goes out short when the path may not be sent the full size" $ do
            (sent, short) <- sendProbe 32
            sent `shouldSatisfy` (\n -> 0 < n && n <= 96)
            short `shouldBe` True
        -- RFC 9000 Sec 8.2.1: 1200 octets at least, if the limit permits them.
        it "is of all the path may be sent when that is 1200 octets or more" $ do
            sendProbe 400 `shouldReturn` (1200, True)
            sendProbe 449 `shouldReturn` (1347, True)
            (sent, short) <- sendProbe 399
            sent `shouldSatisfy` (\n -> 0 < n && n < 1200)
            short `shouldBe` True

    -- RFC 9001 Sec 4.6.2: a stream opened as 0-RTT is found rejected is
    -- held to the server's new limit too.  It read the old parameters,
    -- missed the reset that ran before it was in the table, and kept them.
    describe "resetTxStreamLimits" $
        it "reaches a stream opened while it runs" $ do
            (clientConn, _) <- makeConnections serverConf Version1
            base <- getPeerParameters clientConn
            let params n = base{initialMaxStreamDataBidiRemote = n}
            limits <- forM [0, 4 .. 4 * 1999] $ \sid -> do
                setPeerParameters clientConn $ params 100
                (strm, _) <-
                    concurrently
                        (addStream clientConn sid)
                        ( do
                            setPeerParameters clientConn $ params 10
                            resetTxStreamLimits clientConn $ parametersLimits $ params 10
                        )
                txfLimit <$> atomically (readStreamFlowTx strm)
            filter (/= 10) limits `shouldBe` []

    describe "claimMigration" $ do
        it "gives the migration to one caller and refuses the rest" $ do
            (_, serverConn) <- makeConnections serverConf Version1
            rs <- mapConcurrently (const $ claimMigration serverConn) [1 .. 200 :: Int]
            length (filter id rs) `shouldBe` 1
        it "refuses while the validation it started is unfinished" $ do
            (_, serverConn) <- makeConnections serverConf Version1
            claimMigration serverConn `shouldReturn` True
            claimMigration serverConn `shouldReturn` False

    -- 'rebind' swaps a new socket in and has to end the reader of the old
    -- one.  It used to do that by closing the old socket under it, which
    -- works only because the event manager tells a blocked thread that the
    -- descriptor closed; the reader is told now.  Retiring the wrong one of
    -- the two leaves a connection whose socket nobody reads, and both
    -- readers are alive either way, so this watches which variable is set.
    -- See #173.
    describe "rebind" $ do
        it "retires the reader of the socket it replaced, not the new one" $ do
            (clientConn, _) <- makeConnections serverConf Version1
            oldSock <- getSocket clientConn
            oldRetired <- getSocketRetire clientConn
            rebind clientConn
            newSock <- getSocket clientConn
            newRetired <- getSocketRetire clientConn
            readTVarIO oldRetired `shouldReturn` True
            readTVarIO newRetired `shouldReturn` False
            (newSock == oldSock) `shouldBe` False
            -- The reader 'rebind' forked is on the new socket; let it go.
            atomically $ writeTVar newRetired True

        it "closes the socket it replaced even if the connection ends first" $ do
            (clientConn, _) <- makeConnections serverConf Version1
            oldSock <- getSocket clientConn
            -- A reader on the socket, as 'runClient' has.
            peersa <- peerSockAddr <$> getPathInfo clientConn
            connect oldSock peersa
            retired <- getSocketRetire clientConn
            forkManaged clientConn "QUIC reader" $ readerClient retired oldSock clientConn
            threadDelay 100000
            rebind clientConn
            -- Over at once, torn down as 'runClient' does.
            setDead clientConn
            killReaders clientConn
            freeResources clientConn
            -- A closed socket has its descriptor taken away.
            withFdSocket oldSock return `shouldReturn` (-1)

        it "leaves its socket for the sender when rebind has swapped it out" $ do
            (clientConn, _) <- makeConnections serverConf Version1
            sock <- getSocket clientConn
            peersa <- peerSockAddr <$> getPathInfo clientConn
            connect sock peersa
            retired <- getSocketRetire clientConn
            done <- newEmptyMVar
            void $ forkIO $ readerClient retired sock clientConn >> putMVar done ()
            threadDelay 100000
            -- What 'rebind' does: swap first, retire second.
            newSock <- natRebinding False peersa
            newRetired <- newTVarIO False
            _ <- swapSocket clientConn newSock newRetired
            atomically $ writeTVar retired True
            returned <- T.timeout 2000000 $ takeMVar done
            returned `shouldBe` Just ()
            -- Left, not closed: the sender could still be inside a send on
            -- it, and it is the sender which closes it.
            void $ getSocketName sock
            closeRetiredSockets clientConn
            getSocketName sock `shouldThrow` anyException
            atomically $ writeTVar newRetired True

        it "leaves its socket even when it is killed rather than told" $ do
            (clientConn, _) <- makeConnections serverConf Version1
            sock <- getSocket clientConn
            peersa <- peerSockAddr <$> getPathInfo clientConn
            connect sock peersa
            retired <- getSocketRetire clientConn
            tid <- forkIO $ readerClient retired sock clientConn
            threadDelay 100000
            newSock <- natRebinding False peersa
            newRetired <- newTVarIO False
            _ <- swapSocket clientConn newSock newRetired
            -- As 'killReaders' does: thrown at, not told.
            killThread tid
            threadDelay 100000
            closeRetiredSockets clientConn
            getSocketName sock `shouldThrow` anyException
            atomically $ writeTVar newRetired True

        it "leaves its socket to the connection when the connection ends" $ do
            (clientConn, _) <- makeConnections serverConf Version1
            sock <- getSocket clientConn
            peersa <- peerSockAddr <$> getPathInfo clientConn
            connect sock peersa
            retired <- getSocketRetire clientConn
            done <- newEmptyMVar
            void $ forkIO $ readerClient retired sock clientConn >> putMVar done ()
            -- As the receiver's idle timeout does.
            setConnectionEnd clientConn $ E.toException $ ConnectionIsTimeout "idle"
            returned <-
                T.timeout 2000000 $ takeMVar done
            returned `shouldBe` Just ()
            -- The sender, between two sends, does not close it under
            -- the connection.
            closeRetiredSockets clientConn
            void $ getSocketName sock

        it "closes a socket it was left even if nothing drains it" $ do
            (clientConn, _) <- makeConnections serverConf Version1
            peersa <- peerSockAddr <$> getPathInfo clientConn
            sock <- natRebinding False peersa
            -- getSocketName says nothing of an unbound socket on Windows.
            connect sock peersa
            retireSocket clientConn sock
            void $ getSocketName sock
            -- No sender to drain it, so the teardown is what closes it.
            freeResources clientConn
            getSocketName sock `shouldThrow` anyException

        it "lets a retired reader return, leaving its socket open" $ do
            (clientConn, _) <- makeConnections serverConf Version1
            sock <- getSocket clientConn
            -- The reader waits for the socket to be bound, and on Windows
            -- getSocketName says so only once it is.  A client binds it by
            -- sending; nothing is sent here, so connect does it instead.
            peersa <- peerSockAddr <$> getPathInfo clientConn
            connect sock peersa
            retired <- getSocketRetire clientConn
            done <- newEmptyMVar
            void $ forkIO $ readerClient retired sock clientConn >> putMVar done ()
            threadDelay 100000
            atomically $ writeTVar retired True
            returned <- T.timeout 2000000 $ takeMVar done
            returned `shouldBe` Just ()
            -- The socket belongs to whoever retired the reader: it is still
            -- open for them to close, which getSocketName would not be on a
            -- closed one.
            void $ getSocketName sock
