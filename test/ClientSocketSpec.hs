{-# LANGUAGE OverloadedStrings #-}

module ClientSocketSpec where

import Control.Concurrent
import qualified Control.Exception as E
import Control.Monad
import Data.IORef
import qualified Network.Socket as NS
import qualified System.Info as Info
import System.IO.Error (isUserError)
import qualified System.Timeout as Timeout
import Test.Hspec

import Network.QUIC
import Network.QUIC.Client as C
import Network.QUIC.Internal (Hooks (..), ServerConfig (..))
import Network.QUIC.Server as S

import Config

spec :: Spec
spec = describe "ccSocket" $ do
    it "refuses an unconnected socket without making one" $ do
        called <- newIORef False
        let cc =
                testClientConfig
                    { ccSocket = Just $ \_ -> do
                        writeIORef called True
                        E.throwIO $ userError "the socket must not be made"
                    , ccSockConnected = False
                    }
        C.run cc (\_ -> return ()) `shouldThrow` isUserError
        readIORef called `shouldReturn` False

    it "refuses and closes a socket that is not connected" $ do
        made <- newIORef Nothing
        let cc =
                testClientConfig
                    { ccSockConnected = True
                    , ccSocket = Just $ \_ -> do
                        s <- NS.socket NS.AF_INET NS.Datagram NS.defaultProtocol
                        NS.bind s $ loopback 0
                        writeIORef made $ Just s
                        return s
                    }
        C.run cc (\_ -> return ()) `shouldThrow` isUserError
        Just s <- readIORef made
        -- A closed socket has no descriptor.
        NS.withFdSocket s return `shouldReturn` (-1)

    -- A client connected to its peer and bound to a server's port gets that
    -- peer's datagrams, and the server keeps everything else.
    it "shares a port with a server" $ do
        when (Info.os /= "linux") $
            pendingWith "port sharing is only checked on Linux"
        sc <- makeTestServerConfig
        sharedReady <- newEmptyMVar
        remoteReady <- newEmptyMVar
        seenFrom <- newEmptyMVar
        let server port readyVar =
                sc
                    { scAddresses = [("127.0.0.1", port)]
                    , scHooks = (scHooks sc){onServerReady = putMVar readyVar ()}
                    }
            shared = S.run (server sharedPort sharedReady) $ \conn ->
                waitEstablished conn >> threadDelay 1000000
            remote = S.run (server remotePort remoteReady) $ \conn -> do
                waitEstablished conn
                getConnectionInfo conn >>= void . tryPutMVar seenFrom . remoteSockAddr
                threadDelay 1000000
            sharing =
                testClientConfig
                    { ccPortName = show remotePort
                    , ccSockConnected = True
                    , ccSocket = Just $ \peer ->
                        E.bracketOnError
                            (NS.socket NS.AF_INET NS.Datagram NS.defaultProtocol)
                            NS.close
                            $ \s -> do
                                NS.setSocketOption s NS.ReuseAddr 1
                                NS.bind s $ loopback sharedPort
                                NS.connect s peer
                                return s
                    }
            plain = testClientConfig{ccPortName = show sharedPort}
        E.bracket (forkIO shared) killThread $ \_ ->
            E.bracket (forkIO remote) killThread $ \_ -> do
                ready sharedReady
                ready remoteReady
                done <- Timeout.timeout 10000000 $
                    C.run sharing $ \conn -> do
                        waitEstablished conn
                        -- The server on the shared port still hears its own
                        -- clients while the sharing one is open.
                        C.run plain waitEstablished
                done `shouldBe` Just ()
                Timeout.timeout 5000000 (takeMVar seenFrom)
                    `shouldReturn` Just (loopback sharedPort)
  where
    sharedPort = 15006 :: NS.PortNumber
    remotePort = 15005 :: NS.PortNumber
    loopback port = NS.SockAddrInet port $ NS.tupleToHostAddress (127, 0, 0, 1)
    ready var =
        Timeout.timeout 5000000 (takeMVar var) >>= \r -> case r of
            Just () -> return ()
            Nothing -> expectationFailure "server never became ready"
