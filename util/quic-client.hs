{-# LANGUAGE MultiWayIf #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RecordWildCards #-}

module Main where

import Control.Concurrent
import Control.Concurrent.STM hiding (retry)
import Control.Concurrent.STM qualified as STM
import Control.Monad
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.ByteString.Char8 qualified as C8
import Data.UnixTime
import Data.Word
import Foreign.C.Types
import Network.TLS.QUIC
import System.Console.GetOpt
import System.Environment
import System.Exit
import System.IO (hPutStrLn, stderr)
import Text.Printf

import ClientX
import Common
import Network.QUIC
import Network.QUIC.Client
import Network.QUIC.Internal hiding (RTT0)
import Signal

data Options = Options
    { optDebugLog :: Bool
    , optShow :: Bool
    , optQLogDir :: Maybe FilePath
    , optKeyLogFile :: Maybe FilePath
    , optGroups :: Maybe String
    , optValidate :: Bool
    , optHQ :: Bool
    , optVerNego :: Bool
    , optResumption :: Bool
    , opt0RTT :: Bool
    , optRetry :: Bool
    , optQuantum :: Bool
    , optInteractive :: Bool
    , optMigration :: Maybe ConnectionControl
    , optPacketSize :: Maybe Int
    , optPerformance :: Word64
    , optNumOfReqs :: Int
    , optSockConnected :: Bool
    , optTimeout :: Int
    }
    deriving (Show)

defaultOptions :: Options
defaultOptions =
    Options
        { optDebugLog = False
        , optShow = False
        , optQLogDir = Nothing
        , optKeyLogFile = Nothing
        , optGroups = Nothing
        , optHQ = False
        , optValidate = False
        , optVerNego = False
        , optResumption = False
        , opt0RTT = False
        , optRetry = False
        , optQuantum = False
        , optInteractive = False
        , optMigration = Nothing
        , optPacketSize = Nothing
        , optPerformance = 0
        , optNumOfReqs = 1
        , optSockConnected = False
        , optTimeout = 30
        }

usage :: String
usage = "Usage: quic-client [OPTION] addr port [path]"

options :: [OptDescr (Opt Options)]
options =
    [ Option
        ['d']
        ["debug"]
        (NoArg (\o -> Right o{optDebugLog = True}))
        "print debug info"
    , Option
        ['v']
        ["show-content"]
        (NoArg (\o -> Right o{optShow = True}))
        "print downloaded content"
    , Option
        ['q']
        ["qlog-dir"]
        (ReqArg (\dir o -> Right o{optQLogDir = Just dir}) "<dir>")
        "directory to store qlog"
    , Option
        ['l']
        ["key-log-file"]
        (ReqArg (\file o -> Right o{optKeyLogFile = Just file}) "<file>")
        "a file to store negotiated secrets"
    , Option
        ['g']
        ["groups"]
        (ReqArg (\gs o -> Right o{optGroups = Just gs}) "<groups>")
        "groups for key exchange"
    , Option
        ['e']
        ["validate"]
        (NoArg (\o -> Right o{optValidate = True}))
        "validate server's certificate"
    , Option
        ['9']
        ["hq"]
        (NoArg (\o -> Right o{optHQ = True}))
        "prefer hq (HTTP/0.9)"
    , Option
        ['s']
        ["packet-size"]
        (ReqArg (positiveArg "packet size" $ \n o -> o{optPacketSize = Just n}) "<size>")
        "specify QUIC packet size (UDP payload size)"
    , Option
        ['i']
        ["interactive"]
        (NoArg (\o -> Right o{optInteractive = True}))
        "enter interactive mode"
    , Option
        ['V']
        ["vernego"]
        (NoArg (\o -> Right o{optVerNego = True}))
        "try version negotiation"
    , Option
        ['R']
        ["resumption"]
        (NoArg (\o -> Right o{optResumption = True}))
        "try session resumption"
    , Option
        ['Z']
        ["0rtt"]
        (NoArg (\o -> Right o{opt0RTT = True}))
        "try sending early data"
    , Option
        ['S']
        ["stateless-retry"]
        (NoArg (\o -> Right o{optRetry = True}))
        "check stateless retry"
    , Option
        ['Q']
        ["quantum"]
        (NoArg (\o -> Right o{optQuantum = True}))
        "try sending large Initials"
    , Option
        ['M']
        ["change-server-cid"]
        (NoArg (\o -> Right o{optMigration = Just ChangeServerCID}))
        "use a new server CID"
    , Option
        ['N']
        ["change-client-cid"]
        (NoArg (\o -> Right o{optMigration = Just ChangeClientCID}))
        "use a new client CID"
    , Option
        ['B']
        ["nat-rebinding"]
        (NoArg (\o -> Right o{optMigration = Just NATRebinding}))
        "use a new client port"
    , Option
        ['A']
        ["address-mobility"]
        (NoArg (\o -> Right o{optMigration = Just ActiveMigration}))
        "use a new client address and a new server CID"
    , Option
        ['t']
        ["performance"]
        (ReqArg (numArg "size" $ \n o -> o{optPerformance = n}) "<size>")
        "measure performance"
    , Option
        ['n']
        ["number-of-requests"]
        (ReqArg (positiveArg "number of requests" $ \n o -> o{optNumOfReqs = n}) "<n>")
        "specify the number of requests"
    , Option
        ['u']
        ["use-connected-socket"]
        (NoArg (\o -> Right o{optSockConnected = True}))
        "use connected sockets instead of unconnected sockets"
    , Option
        ['T']
        ["timeout"]
        (ReqArg (numArg "timeout" $ \n o -> o{optTimeout = n}) "<sec>")
        "give up a connection after this (0: never, default: 30; not with -i)"
    ]

showUsageAndExit :: String -> IO a
showUsageAndExit = exitUsage usage options

clientOpts :: [String] -> IO (Options, [String])
clientOpts = parseOpts usage options defaultOptions

main :: IO ()
main = reportingErrors quicErrors $ do
    args <- getArgs
    (opts@Options{..}, ips) <- clientOpts args
    (host, port, paths) <- case ips of
        [] -> showUsageAndExit ""
        _ : [] -> showUsageAndExit ""
        h : p : [] -> return (h, p, ["/"])
        h : p : ps -> return (h, p, C8.pack <$> ps)
    -- Filled by each connection's closer, never blocking it: with -R or
    -- -Z a second connection closes before the first fill is taken.
    closed <- newEmptyTMVarIO
    keylog <- getLogger optKeyLogFile
    let ccalpn ver
            | optPerformance /= 0 = return $ Just ["perf"]
            | otherwise =
                let (h3X, hqX) = makeProtos ver
                    protos
                        | optHQ = [hqX, h3X]
                        | otherwise = [h3X, hqX]
                 in return $ Just protos
        gvers vers
            | optVerNego = GreasingVersion : vers
            | otherwise = vers
        setTPQuantum params
            | optQuantum =
                let bs = BS.replicate 1200 0
                 in params{grease = Just bs}
            | otherwise = params
        cc0 = defaultClientConfig
        cc =
            cc0
                { ccServerName = host
                , ccPortName = port
                , ccALPN = ccalpn
                , ccValidate = optValidate
                , ccPacketSize = optPacketSize
                , ccDebugLog = optDebugLog
                , ccVersions = gvers $ ccVersions cc0
                , ccParameters = setTPQuantum $ ccParameters cc0
                , ccKeyLog = keylog
                , ccGroups = getGroups (ccGroups cc0) optGroups
                , ccQLog = optQLogDir
                , ccHooks =
                    defaultHooks
                        { onCloseCompleted = atomically $ void $ tryPutTMVar closed ()
                        }
                , ccSockConnected = optSockConnected
                , ccWatchDog = optSockConnected
                }
        debug
            | optDebugLog = putStrLn
            | otherwise = \_ -> return ()
        showContent
            | optShow = C8.putStrLn
            | otherwise = \_ -> return ()
    let misc =
            Misc
                { miscAuthority = host
                , miscDebug = debug
                , miscShow = showContent
                , miscCheckClose = do
                    expired <- registerDelay 1000000
                    atomically $
                        (True <$ takeTMVar closed)
                            `orElse` (False <$ (readTVar expired >>= check))
                , miscInteractive = optInteractive
                }
    interrupted <- newTVarIO False
    onInterrupt $ atomically $ writeTVar interrupted True
    runClient (givingUp opts interrupted) cc opts misc paths

runClient
    :: IO (STM GivenUp) -> ClientConfig -> Options -> Misc -> [ByteString] -> IO ()
runClient giveUp cc opts@Options{..} misc@Misc{..} paths = do
    miscDebug "------------------------"
    (info1, info2, res, mig, client') <- runOrGiveUp giveUp cc $ \conn -> do
        i1 <- getConnectionInfo conn
        let client = case alpn i1 of
                Just proto
                    | "hq" `BS.isPrefixOf` proto -> clientHQ optNumOfReqs
                    | "h3" `BS.isPrefixOf` proto -> clientH3 optNumOfReqs
                _ -> clientPF optPerformance
        m <- case optMigration of
            Nothing -> return False
            Just mtyp -> do
                x <- controlConnection conn mtyp
                miscDebug $ "Migration by " ++ show mtyp
                return x
        t1 <- getUnixTime
        client misc paths conn
        stats <- getConnectionStats conn
        print stats
        t2 <- getUnixTime
        i2 <- getConnectionInfo conn
        r <- getResumptionInfo conn
        printThroughput t1 t2 stats
        return (i1, i2, r, m, client)
    if
        | optVerNego -> do
            putStrLn "Result: (V) version negotiation ... OK"
            exitSuccess
        | optQuantum -> do
            putStrLn "Result: (Q) quantum ... OK"
            exitSuccess
        | optResumption -> do
            if isResumptionPossible res
                then do
                    info3 <- runClient2 giveUp cc opts misc paths res client'
                    if handshakeMode info3 == PreSharedKey
                        then do
                            putStrLn "Result: (R) TLS resumption ... OK"
                            exitSuccess
                        else do
                            putStrLn "Result: (R) TLS resumption ... NG"
                            exitFailure
                else do
                    putStrLn "Result: (R) TLS resumption ... NG"
                    exitFailure
        | opt0RTT -> do
            if is0RTTPossible res
                then do
                    info3 <- runClient2 giveUp cc opts misc paths res client'
                    if handshakeMode info3 == RTT0
                        then do
                            putStrLn "Result: (Z) 0-RTT ... OK"
                            exitSuccess
                        else do
                            putStrLn "Result: (Z) 0-RTT ... NG"
                            exitFailure
                else do
                    putStrLn "Result: (Z) 0-RTT ... NG"
                    exitFailure
        | optRetry -> do
            if retry info1
                then do
                    putStrLn "Result: (S) retry ... OK"
                    exitSuccess
                else do
                    putStrLn "Result: (S) retry ... NG"
                    exitFailure
        | otherwise -> case optMigration of
            Just ChangeServerCID -> do
                let changed = remoteCID info1 /= remoteCID info2
                if mig && remoteCID info1 /= remoteCID info2
                    then do
                        putStrLn "Result: (M) change server CID ... OK"
                        exitSuccess
                    else do
                        putStrLn $ "Result: (M) change server CID ... NG " ++ show (mig, changed)
                        exitFailure
            Just ChangeClientCID -> do
                let changed = localCID info1 /= localCID info2
                if mig && changed
                    then do
                        putStrLn "Result: (N) change client CID ... OK"
                        exitSuccess
                    else do
                        putStrLn $ "Result: (N) change client CID ... NG " ++ show (mig, changed)
                        exitFailure
            Just NATRebinding -> do
                putStrLn "Result: (B) NAT rebinding ... OK"
                exitSuccess
            Just ActiveMigration -> do
                let changed = remoteCID info1 /= remoteCID info2
                if mig && changed
                    then do
                        putStrLn "Result: (A) address mobility ... OK"
                        exitSuccess
                    else do
                        putStrLn $ "Result: (A) address mobility ... NG " ++ show (mig, changed)
                        exitFailure
            Nothing -> do
                putStrLn "Result: (H) handshake ... OK"
                putStrLn "Result: (D) stream data ... OK"
                closeCompleted <- miscCheckClose
                when closeCompleted $ putStrLn "Result: (C) close completed ... OK"
                case alpn info1 of
                    Nothing -> return ()
                    Just alpn ->
                        when ("h3" `BS.isPrefixOf` alpn) $
                            putStrLn "Result: (3) H3 transaction ... OK"
                exitSuccess

runClient2
    :: IO (STM GivenUp)
    -> ClientConfig
    -> Options
    -> Misc
    -> [ByteString]
    -> ResumptionInfo
    -> Cli
    -> IO ConnectionInfo
runClient2 giveUp cc Options{..} misc@Misc{..} paths res client = do
    threadDelay 100000
    miscDebug "<<<< next connection >>>>"
    miscDebug "------------------------"
    runOrGiveUp giveUp cc' $ \conn -> do
        void $ client misc paths conn
        getConnectionInfo conn
  where
    cc' =
        cc
            { ccResumption = res
            , ccUse0RTT = opt0RTT && is0RTTPossible res
            }

-- | What a connection gives up on: its deadline, made as it starts, unless
--   it is interactive or has none, and an interrupt.
givingUp :: Options -> TVar Bool -> IO (STM GivenUp)
givingUp Options{..} interrupted = do
    deadline <-
        if optInteractive || optTimeout <= 0
            then return STM.retry
            else do
                expired <- registerDelay $ secondsToMicro optTimeout
                return $ TimedOut <$ (readTVar expired >>= check)
    return $ deadline `orElse` (Interrupted <$ (readTVar interrupted >>= check))

-- | Why a connection was given up on.
data GivenUp = TimedOut | Interrupted deriving (Show)

-- | 'runWith', failing with why it gave up.
--   The exit code is 124 for a timeout and 130 for an interrupt.
runOrGiveUp :: IO (STM GivenUp) -> ClientConfig -> (Connection -> IO a) -> IO a
runOrGiveUp giveUp cc client = do
    g <- giveUp
    r <- runWith cc client g
    case r of
        Right x -> return x
        Left TimedOut -> do
            hPutStrLn stderr "Gave up: timeout"
            exitWith $ ExitFailure 124
        Left Interrupted -> do
            hPutStrLn stderr "Gave up: interrupted"
            exitWith $ ExitFailure 130

printThroughput :: UnixTime -> UnixTime -> ConnectionStats -> IO ()
printThroughput t1 t2 stats =
    printf
        "Throughput %.2f Mbps (%d bytes in %d msecs)\n"
        bytesPerSeconds
        (rxBytes stats)
        millisecs
  where
    UnixDiffTime (CTime s) u = t2 `diffUnixTime` t1
    millisecs :: Int
    millisecs = fromIntegral s * 1000 + fromIntegral u `div` 1000
    bytesPerSeconds :: Double
    bytesPerSeconds =
        fromIntegral (rxBytes stats)
            * (1000 :: Double)
            * 8
            / fromIntegral millisecs
            / 1024
            / 1024
