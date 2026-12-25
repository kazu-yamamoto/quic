{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}

-- | Stopping a server through the handler it hands out.
--
-- The point of it is what it does not do.  A server used to be stopped by
-- closing the socket under the dispatcher waiting on it, which takes an IO
-- manager that can wake a thread out of a wait by closing its file
-- descriptor, and tells the peers of every connection nothing at all.
module ShutdownSpec where

import Control.Concurrent
import Control.Concurrent.Async
import Control.Concurrent.STM (atomically)
import Control.Exception qualified as E
import Network.Socket qualified as NS
import System.Timeout qualified as T
import Test.Hspec

import Network.QUIC
import Network.QUIC.Client qualified as C
import Network.QUIC.Internal
import Network.QUIC.Server

import Config

spec :: Spec
spec = describe "the shutdown handler" $ do
    it "ends a server that has no connection to end it through" $
        withServerSocket $ \sock -> do
            (sc, ready, stopVar) <- shutdownServerConfig
            withAsync (runWithSockets [sock] sc $ \_ -> return ()) $ \server -> do
                takeMVar ready
                stopNow <- takeMVar stopVar
                stopNow
                ended <- T.timeout 5000000 $ wait server
                ended `shouldBe` Just ()
            -- The socket is the caller's, and still is: stopping the server
            -- did not close it.
            NS.getSocketName sock `shouldReturn` serverSockAddr

    it "tells a connected client before it goes" $
        withServerSocket $ \sock -> do
            (sc, ready, stopVar) <- shutdownServerConfig
            -- Said from the server's side of the connection, not the
            -- client's: the server reaches its application once the
            -- handshake is behind it and the connection is one it has, and
            -- stopping before that is a race the client cannot see.
            serving <- newEmptyMVar
            withAsync (runWithSockets [sock] sc $ \_ -> putMVar serving () >> forever') $
                \server -> do
                    takeMVar ready
                    stopNow <- takeMVar stopVar
                    withAsync (C.run clientConfig (\_ -> forever')) $ \peer -> do
                        takeMVar serving
                        stopNow
                        -- The server first, so that a server that did not
                        -- stop is not reported as a client that was not
                        -- told.
                        ended <- T.timeout 5000000 $ wait server
                        ended `shouldBe` Just ()
                        told <- T.timeout 5000000 $ waitCatch peer
                        told `shouldSatisfy` wasToldTheServerIsClosing

    -- The caller owns the socket and closes it once this returns, so
    -- returning while a connection still runs hands that connection a
    -- closed descriptor.  What it loses is the CONNECTION_CLOSE it was in
    -- the middle of sending, and the peer then waits out its idle timeout
    -- hearing nothing.
    it "waits for a connection whose application is still finishing" $
        withServerSocket $ \sock -> do
            (sc, ready, stopVar) <- shutdownServerConfig
            serving <- newEmptyMVar
            finished <- newEmptyMVar
            -- An application that takes its time on the way out, and says
            -- when it is done.
            let slowApp _ =
                    (putMVar serving () >> forever')
                        `E.finally` (threadDelay 1500000 >> putMVar finished ())
            withAsync (runWithSockets [sock] sc slowApp) $ \server -> do
                takeMVar ready
                stopNow <- takeMVar stopVar
                withAsync (C.run clientConfig (\_ -> forever')) $ \_ -> do
                    takeMVar serving
                    stopNow
                    ended <- T.timeout 10000000 $ wait server
                    ended `shouldBe` Just ()
                    -- Already finished by the time the server returned,
                    -- which is the whole point: a take that has to wait
                    -- here is a server that returned too early.
                    tryTakeMVar finished `shouldReturn` Just ()

    describe "with a grace" $ do
        it "tells a connection, which still hears its peer, and returns once it ends" $
            withServerSocket $ \sock -> do
                (sc, ready, stopVar) <- graceServerConfig 3000000
                serving <- newEmptyMVar
                -- Told, then answering a stream opened after the stop.
                let app conn = do
                        putMVar serving ()
                        atomically $ waitServerStoppingSTM conn
                        strm <- acceptStream conn
                        _ <- recvStream strm 1024
                        sendStream strm "bye"
                        closeStream strm
                withAsync (runWithSockets [sock] sc app) $ \server -> do
                    takeMVar ready
                    stopNow <- takeMVar stopVar
                    r <- C.run clientConfig $ \conn -> do
                        takeMVar serving
                        stopNow
                        strm <- stream conn
                        sendStream strm "hi"
                        shutdownStream strm
                        recvStream strm 1024
                    r `shouldBe` "bye"
                    -- Well within the grace.
                    ended <- T.timeout 2000000 $ wait server
                    ended `shouldBe` Just ()

        it "closes a connection still open once the grace is over" $
            withServerSocket $ \sock -> do
                (sc, ready, stopVar) <- graceServerConfig 1000000
                serving <- newEmptyMVar
                let app _ = putMVar serving () >> forever'
                withAsync (runWithSockets [sock] sc app) $ \server -> do
                    takeMVar ready
                    stopNow <- takeMVar stopVar
                    withAsync (C.run clientConfig (\_ -> forever')) $ \peer -> do
                        takeMVar serving
                        stopNow
                        early <- T.timeout 500000 $ waitCatch peer
                        early `shouldSatisfy` isNothing'
                        ended <- T.timeout 5000000 $ wait server
                        ended `shouldBe` Just ()
                        told <- T.timeout 5000000 $ waitCatch peer
                        told `shouldSatisfy` wasToldTheServerIsClosing

        -- A second stop used to be waited out to the end of the grace,
        -- with the dispatchers no longer reading.
        it "stops at once when told to stop again" $
            withServerSocket $ \sock -> do
                (sc, ready, stopVar) <- graceServerConfig 10000000
                serving <- newEmptyMVar
                let app _ = putMVar serving () >> forever'
                withAsync (runWithSockets [sock] sc app) $ \server -> do
                    takeMVar ready
                    stopNow <- takeMVar stopVar
                    withAsync (C.run clientConfig (\_ -> forever')) $ \peer -> do
                        takeMVar serving
                        stopNow
                        threadDelay 200000
                        stopNow
                        ended <- T.timeout 3000000 $ wait server
                        ended `shouldBe` Just ()
                        told <- T.timeout 5000000 $ waitCatch peer
                        told `shouldSatisfy` wasToldTheServerIsClosing

        it "refuses a new connection meanwhile" $
            withServerSocket $ \sock -> do
                (sc, ready, stopVar) <- graceServerConfig 3000000
                serving <- newEmptyMVar
                let app _ = putMVar serving () >> forever'
                withAsync (runWithSockets [sock] sc app) $ \_ -> do
                    takeMVar ready
                    stopNow <- takeMVar stopVar
                    withAsync (C.run clientConfig (\_ -> forever')) $ \_ -> do
                        takeMVar serving
                        stopNow
                        C.run clientConfig (\_ -> return ()) `shouldThrow` refused
  where
    forever' = threadDelay 30000000
    isNothing' = maybe True (const False)
    refused (TransportErrorIsReceived te _) = te == ConnectionRefused
    refused _ = False

-- | 'shutdownServerConfig' with a grace.
graceServerConfig :: Int -> IO (ServerConfig, MVar (), MVar (IO ()))
graceServerConfig grace = do
    (sc, ready, stopVar) <- shutdownServerConfig
    return (sc{scShutdownGrace = grace}, ready, stopVar)

-- | Whether the client ended because the server said so, rather than
--   because it waited out its idle timeout on a connection that had stopped
--   answering.
wasToldTheServerIsClosing :: Maybe (Either E.SomeException ()) -> Bool
wasToldTheServerIsClosing (Just (Left se)) = case E.fromException se of
    Just (ApplicationProtocolErrorIsReceived _ reason) -> reason == serverIsClosing
    _ -> False
wasToldTheServerIsClosing _ = False

-- | What a stopping server says, which is 'scCloseReason's default.
serverIsClosing :: ReasonPhrase
serverIsClosing = "server is closing"

-- A port of its own.  Two UDP sockets may hold one port between them, so a
-- port another spec has not finished with is not a bind that fails, it is a
-- test that reads someone else's datagrams.
serverPort :: NS.PortNumber
serverPort = testOtherPort

serverSockAddr :: NS.SockAddr
serverSockAddr = NS.SockAddrInet serverPort $ NS.tupleToHostAddress (127, 0, 0, 1)

withServerSocket :: (NS.Socket -> IO a) -> IO a
withServerSocket = E.bracket (serverSocket ("127.0.0.1", serverPort)) NS.close

clientConfig :: ClientConfig
clientConfig = testClientConfig{ccPortName = show serverPort}

-- | A server that says when it is ready and hands out the action that stops
--   it, with no grace: it closes its connections at once.
shutdownServerConfig :: IO (ServerConfig, MVar (), MVar (IO ()))
shutdownServerConfig = do
    sc0 <- makeTestServerConfig
    ready <- newEmptyMVar
    stopVar <- newEmptyMVar
    let sc =
            sc0
                { scHooks = (scHooks sc0){onServerReady = putMVar ready ()}
                , scInstallShutdownHandler = putMVar stopVar
                , scShutdownGrace = 0
                }
    return (sc, ready, stopVar)
