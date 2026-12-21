{-# LANGUAGE OverloadedStrings #-}

module ServerX where

import Control.Exception qualified as E
import Control.Monad
import Data.ByteString qualified as BS
import Data.ByteString.Builder
import Network.ByteOrder
import System.ThreadManager qualified as T

import H3
import Network.QUIC
import Network.QUIC.Internal

serverHQ :: Connection -> IO ()
serverHQ conn = connDebugLog conn "Connection terminated" `onE` body
  where
    body = serving conn $ \s -> do
        consume conn s
        let sid = streamId s
        when (isClientInitiatedBidirectional sid) $ do
            sendStream s html
            closeStream s

serverH3 :: Connection -> IO ()
serverH3 conn =
    connDebugLog conn "Connection terminated" `onE` do
        s3 <- unidirectionalStream conn
        s7 <- unidirectionalStream conn
        s11 <- unidirectionalStream conn
        -- 0: control, 4 settings
        sendStream s3 (BS.pack [0, 4, 8, 1, 80, 0, 6, 128, 0, 128, 0])
        -- 2: from encoder to decoder
        sendStream s7 (BS.pack [2])
        -- 3: from decoder to encoder
        sendStream s11 (BS.pack [3])
        hdrblock <- taglen 1 <$> qpackServer
        let bdyblock = taglen 0 html
            hdrbdy = [hdrblock, bdyblock]
        -- The streams' threads end with the connection.
        -- Told to stop, the requests accepted are answered first.  The
        -- peer's control and QPACK streams last as long as the connection.
        T.withThreadManager 1000000 $ \others ->
            T.withThreadManager 1000000 $ \reqs -> do
                accepting conn $ \s ->
                    if isClientInitiatedBidirectional (streamId s)
                        then T.forkManaged reqs "request" $ quietOnClose $ do
                            consume conn s
                            sendStreamMany s hdrbdy
                            closeStream s
                        else T.forkManaged others "stream" $ quietOnClose $ consume conn s
                T.waitUntilAllGone reqs

-- | Sending the octets asked for on each stream.  The client closes the
--   connection: closing it here could lose data not yet acknowledged.
serverPF :: Connection -> IO ()
serverPF conn =
    connDebugLog conn "Connection terminated"
        `onE` serving
            conn
            ( \s ->
                when (isClientInitiatedBidirectional $ streamId s) $ do
                    bs <- recvStream s 8
                    n <- withReadBuffer bs read64
                    loop s n
                    closeStream s
            )
  where
    bs1024 = BS.replicate 1024 65
    loop _ 0 = return ()
    loop s n
        | n < 1024 = sendStream s $ BS.replicate (fromIntegral n) 65
        | otherwise = do
            sendStream s bs1024
            loop s (n - 1024)

-- | Serving each stream in a thread of its own, so that a stream which
--   does not end does not hold up the others or the stop.  Told to stop,
--   the streams accepted are served first.
serving :: Connection -> (Stream -> IO ()) -> IO ()
serving conn act = T.withThreadManager 1000000 $ \mgr -> do
    accepting conn $ T.forkManaged mgr "stream" . quietOnClose . act
    T.waitUntilAllGone mgr

-- | Accepting streams until the server is told to stop, which ends the
--   connection once what was accepted is done.
accepting :: Connection -> (Stream -> IO ()) -> IO ()
accepting conn act = loop
  where
    loop = do
        es <- acceptStreamWith conn $ waitServerStoppingSTM conn
        case es of
            Left () -> return ()
            Right s -> act s >> loop

consume :: Connection -> Stream -> IO ()
consume conn s = loop
  where
    loop = do
        bs <- recvStream s 1024
        if bs == ""
            then connDebugLog conn "FIN received"
            else do
                connDebugLog conn $ byteString bs
                loop

-- | A stream's thread ends quietly when the peer closes the connection.
quietOnClose :: IO () -> IO ()
quietOnClose = E.handle $ \e -> case e of
    ConnectionIsClosed _ -> return ()
    _ -> E.throwIO e

onE :: IO b -> IO a -> IO a
h `onE` b = b `E.onException` h
