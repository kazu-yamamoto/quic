{-# LANGUAGE OverloadedStrings #-}

module WaitSpec where

import Control.Concurrent
import Control.Concurrent.STM hiding (retry)
import qualified Control.Concurrent.STM as STM
import qualified Control.Exception as E
import Test.Hspec

import Network.QUIC
import qualified Network.QUIC.Client as C
import Network.QUIC.Internal
import Network.QUIC.Server

import Config

spec :: Spec
spec = describe "waitEstablishedWith" $ do
    it "returns Right once the handshake is done" $
        withServer id $ do
            r <- C.run testClientConfig $ \conn ->
                waitEstablishedWith conn =<< deadline 2000000
            r `shouldBe` Right ()
    it "gives up with Left when HANDSHAKE_DONE never comes" $
        withServer noHandshakeDone $ do
            r <- C.run testClientConfig $ \conn -> do
                wait1RTTReady conn
                waitEstablishedWith conn =<< deadline 500000
            r `shouldBe` Left ()
    it "throws ConnectionIsClosed on a closed connection" $
        withServer id $ do
            conn <- C.run testClientConfig $ \conn -> waitEstablished conn >> return conn
            waitEstablishedWith conn STM.retry `shouldThrow` isClosed
  where
    isClosed (ConnectionIsClosed _) = True
    isClosed _ = False

-- | An 'STM' action returning once the microseconds pass.
deadline :: Int -> IO (STM ())
deadline us = do
    tv <- registerDelay us
    return $ readTVar tv >>= check

withServer :: (ServerConfig -> ServerConfig) -> IO a -> IO a
withServer f body = do
    sc <- f <$> makeTestServerConfig
    E.bracket (forkIO $ run sc serve) killThread $ \_ -> do
        threadDelay 500000 -- give enough time to the server
        body
  where
    serve _ = threadDelay 3000000

-- | A server whose HANDSHAKE_DONE is replaced with PING.
noHandshakeDone :: ServerConfig -> ServerConfig
noHandshakeDone sc = sc{scHooks = (scHooks sc){onPlainCreated = drop'}}
  where
    drop' _ p = p{plainFrames = map replace $ plainFrames p}
    replace HandshakeDone = Ping
    replace fr = fr
