{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RecordWildCards #-}

module ClientX (
    Misc (..),
    Cli,
    clientHQ,
    clientH3,
    clientPF,
) where

import Control.Concurrent
import Control.Concurrent.STM
import qualified Control.Exception as E
import Control.Monad
import qualified Data.ByteString as BS
import qualified Data.ByteString.Char8 as C8
import Data.IORef
import Network.ByteOrder
import System.IO
import System.IO.Error (isEOFError)
import qualified System.ThreadManager as T

import H3
import Network.QUIC hiding (retry)
import qualified Network.QUIC.Internal as QUIC

data Misc = Misc
    { miscAuthority :: String
    , miscDebug :: String -> IO ()
    , miscShow :: ByteString -> IO ()
    , miscCheckClose :: IO Bool
    , miscH3NegoDone :: IORef Bool
    , miscInteractive :: Bool
    }

type Cli = Misc -> [ByteString] -> Connection -> IO ()

clientHQ :: Int -> Cli
clientHQ n0 misc paths conn =
    runAll $ map (clientHQ' n0 misc conn) paths

clientHQ' :: Int -> Misc -> Connection -> ByteString -> IO ()
clientHQ' n0 misc@Misc{..} conn path = loop n0
  where
    cmd = "GET " <> path <> "\r\n"
    loop 0 = miscDebug "Connection finished"
    loop 1 = do
        miscDebug "GET"
        get
    loop n = do
        miscDebug "GET"
        get
        threadDelay 100000
        loop (n - 1)
    get = do
        s <- stream conn
        sendStream s cmd
        shutdownStream s
        consume misc s

clientH3 :: Int -> Cli
clientH3 n0 misc paths conn = do
    done <- readIORef $ miscH3NegoDone misc
    unless done $ do
        s2 <- unidirectionalStream conn
        s6 <- unidirectionalStream conn
        s10 <- unidirectionalStream conn
        -- 0: control, 4 settings
        sendStream s2 (BS.pack [0, 4, 8, 1, 80, 0, 6, 128, 0, 128, 0])
        -- 2: from encoder to decoder
        sendStream s6 (BS.pack [2])
        -- 3: from decoder to encoder
        sendStream s10 (BS.pack [3])
        writeIORef (miscH3NegoDone misc) True
    if miscInteractive misc then console paths go conn else go
  where
    go = runAll $ map (clientH3' n0 misc conn) paths

-- | Running the actions in threads of their own, until all are done or
--   one throws: the others are then killed, and its exception thrown.
runAll :: [IO ()] -> IO ()
runAll ios = T.withThreadManager 1000000 $ \mgr -> do
    ms <- mapM (T.forkManagedResult mgr "client") ios
    let failed m = T.waitManagedSTM m >>= either return (const retry)
        anyFailed = foldr (orElse . failed) retry ms
    r <-
        atomically $
            (Just <$> anyFailed) `orElse` (Nothing <$ mapM_ T.waitManagedSTM ms)
    case r of
        Nothing -> return ()
        Just e -> E.throwIO e

clientH3' :: Int -> Misc -> Connection -> ByteString -> IO ()
clientH3' n0 misc@Misc{..} conn path = do
    hdrblk <- taglen 1 <$> qpackClient path miscAuthority
    loop n0 hdrblk
  where
    loop 0 _ = miscDebug "Connection finished"
    loop 1 hdrblk = do
        miscDebug "GET"
        get hdrblk
    loop n hdrblk = do
        miscDebug "GET"
        get hdrblk
        threadDelay 100000
        loop (n - 1) hdrblk
    get hdrblk = do
        s <- stream conn
        sendStream s hdrblk
        shutdownStream s
        consume misc s

consume :: Misc -> Stream -> IO ()
consume misc@Misc{..} s = do
    bs <- recvStream s 1024
    if bs == ""
        then do
            miscDebug "Fin received"
            closeStream s
        else do
            miscShow bs
            miscDebug $ show (BS.length bs) ++ " bytes received"
            consume misc s

clientPF :: Word64 -> Cli
clientPF n Misc{..} _paths conn = do
    cmd <- withWriteBuffer 8 $ \wbuf -> write64 wbuf n
    s <- stream conn
    sendStream s cmd
    shutdownStream s
    loop s
  where
    loop s = do
        bs <- recvStream s 1024
        if bs == ""
            then do
                miscDebug "Connection finished"
                closeStream s
            else do
                miscShow bs
                loop s

console :: [ByteString] -> IO () -> Connection -> IO ()
console paths client conn = do
    waitEstablished conn
    putStrLn "q -- quit"
    putStrLn "g -- get"
    putStrLn "p -- ping"
    putStrLn "M -- change server CID"
    putStrLn "N -- change client CID"
    putStrLn "B -- NAT rebinding"
    putStrLn "A -- address mobility"
    loop
  where
    -- The end of the input or of the connection ends the console.
    loop = do
        hSetBuffering stdout NoBuffering
        putStr "> "
        hSetBuffering stdout LineBuffering
        ml <- readLineOrEnd conn
        case ml of
            Nothing -> return ()
            Just l -> command l
    command l =
        case l of
            "q" -> putStrLn "bye"
            "g" -> do
                mapM_ (\p -> putStrLn $ "GET " ++ C8.unpack p) paths
                client
                loop
            "p" -> do
                putStrLn "Ping"
                QUIC.sendFrames conn QUIC.RTT1Level [QUIC.Ping]
                loop
            "M" -> do
                QUIC.controlConnection conn QUIC.ChangeServerCID >>= print
                loop
            "N" -> do
                QUIC.controlConnection conn QUIC.ChangeClientCID >>= print
                loop
            "B" -> do
                QUIC.controlConnection conn QUIC.NATRebinding >>= print
                loop
            "A" -> do
                QUIC.controlConnection conn QUIC.ActiveMigration >>= print
                loop
            _ -> do
                putStrLn "No such command"
                loop

-- | A line from the console, or 'Nothing' at the end of the input or once
--   the connection is over.  The line is read in a thread of its own,
--   left blocked then: a read cannot be cancelled on every platform.
readLineOrEnd :: Connection -> IO (Maybe String)
readLineOrEnd conn = do
    var <- newEmptyTMVarIO
    _ <- forkIO $ do
        ml <-
            (Just <$> getLine) `E.catch` \e ->
                if isEOFError e then return Nothing else E.throwIO e
        atomically $ putTMVar var ml
    r <- E.try $ atomically $ takeTMVar var `orElse` QUIC.waitFinishedSTM conn
    case r of
        Right ml -> return ml
        Left e -> do
            putStrLn $ "Connection ended: " ++ show (e :: QUIC.QUICException)
            return Nothing
