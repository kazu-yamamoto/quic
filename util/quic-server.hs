{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RecordWildCards #-}
{-# LANGUAGE TupleSections #-}

module Main where

import Control.Exception qualified as E
import Control.Monad (when)
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.List qualified as L
import Network.TLS (Credentials (..), credentialLoadX509)
import Network.TLS.SessionManager qualified as SM
import System.Console.GetOpt
import System.Environment (getArgs)
import System.IO
import Text.Read (readMaybe)

import Common
import Network.QUIC
import Network.QUIC.Internal
import Network.QUIC.Server
import ServerX
import Signal

data Options = Options
    { optDebugLogDir :: Maybe FilePath
    , optQLogDir :: Maybe FilePath
    , optKeyLogFile :: Maybe FilePath
    , optGroups :: Maybe String
    , optIdleTimeout :: Int
    , optGrace :: Int
    , optCertFile :: FilePath
    , optKeyFile :: FilePath
    , optRetry :: Bool
    }
    deriving (Show)

defaultOptions :: Options
defaultOptions =
    Options
        { optDebugLogDir = Nothing
        , optQLogDir = Nothing
        , optKeyLogFile = Nothing
        , optGroups = Nothing
        , optIdleTimeout = 30
        , optGrace = 30
        , optCertFile = "servercert.pem"
        , optKeyFile = "serverkey.pem"
        , optRetry = False
        }

options :: [OptDescr (Opt Options)]
options =
    [ Option
        ['D']
        ["debug-log-dir"]
        (ReqArg (\dir o -> Right o{optDebugLogDir = Just dir}) "<dir>")
        "directory to store a debug file"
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
        ['c']
        ["cert"]
        (ReqArg (\fl o -> Right o{optCertFile = fl}) "<file>")
        "certificate file"
    , Option
        ['k']
        ["key"]
        (ReqArg (\fl o -> Right o{optKeyFile = fl}) "<file>")
        "key file"
    , Option
        ['S']
        ["retry"]
        (NoArg (\o -> Right o{optRetry = True}))
        "require stateless retry"
    , Option
        ['I']
        ["idle-timeout"]
        (ReqArg (numArg "idle timeout" $ \n o -> o{optIdleTimeout = n}) "<sec>")
        "give up a connection idle for this (0: never, default: 30)"
    , Option
        ['G']
        ["grace"]
        (ReqArg (numArg "grace" $ \n o -> o{optGrace = n}) "<sec>")
        "wait for connections after a stop (0: close at once, default: 30)"
    ]

usage :: String
usage = "Usage: quic-server [OPTION] addr [addrs] port"

showUsageAndExit :: String -> IO a
showUsageAndExit = exitUsage usage options

serverOpts :: [String] -> IO (Options, [String])
serverOpts = parseOpts usage options defaultOptions

chooseALPN :: Version -> [ByteString] -> IO ByteString
chooseALPN _ protos
    | "perf" `elem` protos = return "perf"
chooseALPN ver protos = return $ case mh3idx of
    Nothing -> case mhqidx of
        Nothing -> ""
        Just _ -> hqX
    Just h3idx -> case mhqidx of
        Nothing -> h3X
        Just hqidx -> if h3idx < hqidx then h3X else hqX
  where
    (h3X, hqX) = makeProtos ver
    mh3idx = h3X `L.elemIndex` protos
    mhqidx = hqX `L.elemIndex` protos

main :: IO ()
main = reportingErrors quicErrors $ do
    hSetBuffering stdout NoBuffering
    args <- getArgs
    (Options{..}, ips) <- serverOpts args
    when (length ips < 2) $ showUsageAndExit "cannot recognize <addr> and <port>\n"
    aps <- case (,) <$> mapM readMaybe (init ips) <*> readMaybe (last ips) of
        Nothing -> showUsageAndExit "cannot parse <addr> or <port>\n"
        Just (addrs, port) -> return $ (,port) <$> addrs
    smgr <- SM.newSessionManager SM.defaultConfig
    let loadCred =
            credentialLoadX509 optCertFile optKeyFile
                `E.catch` \e -> return $ Left $ show (e :: E.IOException)
    cred@(!_cc, !_priv) <-
        loadCred >>= either (exitError . ("cannot load credentials: " ++)) return
    keylog <- getLogger optKeyLogFile
    let sc0 = defaultServerConfig
        sc =
            sc0
                { scAddresses = aps
                , scALPN = Just chooseALPN
                , scRequireRetry = optRetry
                , scSessionManager = smgr
                , scUse0RTT = True
                , scDebugLog = optDebugLogDir
                , scKeyLog = keylog
                , scGroups = getGroups (scGroups sc0) optGroups
                , scQLog = optQLogDir
                , scCredentials = Credentials [cred]
                , scParameters =
                    (scParameters sc0)
                        { maxIdleTimeout = Milliseconds $ fromIntegral optIdleTimeout * 1000
                        }
                , scShutdownGrace = secondsToMicro optGrace
                , scInstallShutdownHandler = \stopping ->
                    onInterrupt $ hPutStrLn stderr "stopping" >> stopping
                }
    -- Stopped by a signal, it drains and returns: a normal end.
    run sc serve
    hPutStrLn stderr "stopped"
  where
    serve conn = do
        info <- getConnectionInfo conn
        let server = case alpn info of
                Just proto
                    | "perf" == proto -> serverPF
                    | "hq" `BS.isPrefixOf` proto -> serverHQ
                _ -> serverH3
        server conn
