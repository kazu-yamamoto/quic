{-# LANGUAGE OverloadedStrings #-}

module Common (
    getGroups,
    getLogger,
    makeProtos,
    Opt,
    numArg,
    positiveArg,
    parseOpts,
    secondsToMicro,
    exitUsage,
    exitError,
    reportingErrors,
    quicErrors,
) where

import Control.Concurrent (newMVar, withMVar)
import Control.Exception qualified as E
import Control.Monad (foldM)
import Data.Bits
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.ByteString.Char8 qualified as C8
import Data.Maybe
import Network.TLS hiding (Version)
import System.Console.GetOpt
import System.Environment (getProgName)
import System.Exit
import System.IO (hPutStr, hPutStrLn, stderr)
import Text.Read (readMaybe)

import Network.QUIC.Internal

namedGroups :: [(String, Group)]
namedGroups =
    [ ("ffdhe2048", FFDHE2048)
    , ("ffdhe3072", FFDHE3072)
    , ("ffdhe4096", FFDHE4096)
    , ("ffdhe6144", FFDHE6144)
    , ("ffdhe8192", FFDHE8192)
    , ("p256", P256)
    , ("p384", P384)
    , ("p521", P521)
    , ("x25519", X25519)
    , ("x448", X448)
    ]

getGroups :: [Group] -> Maybe String -> [Group]
getGroups grps Nothing = grps
getGroups _ (Just gs) = mapMaybe (`lookup` namedGroups) $ split ',' gs

split :: Char -> String -> [String]
split _ "" = []
split c s = case break (c ==) s of
    ("", r) -> split c (drop 1 r)
    (s', "") -> [s']
    (s', r) -> s' : split c (drop 1 r)

-- | Logging keys to the file if given.  One at a time: a file being
--   written cannot be opened again.
getLogger :: Maybe FilePath -> IO (String -> IO ())
getLogger Nothing = return defaultKeyLogger
getLogger (Just file) = do
    lock <- newMVar ()
    return $ \msg -> withMVar lock $ \_ -> appendFile file (msg ++ "\n")

makeProtos :: Version -> (ByteString, ByteString)
makeProtos Version1 = ("h3", "hq-interop")
makeProtos Version2 = ("h3", "hq-interop")
makeProtos ver = (h3X, hqX)
  where
    verbs = C8.pack $ show $ fromVersion ver
    h3X = "h3-" `BS.append` verbs
    hqX = "hq-" `BS.append` verbs

fromVersion :: Version -> Int
fromVersion (Version ver) = fromIntegral (0x000000ff .&. ver)

-- | An option, which may refuse its argument.
type Opt o = o -> Either String o

-- | A numeric option, refused unless it reads as a non-negative number.
numArg :: (Read a, Ord a, Num a) => String -> (a -> o -> o) -> String -> Opt o
numArg name set str o = case readMaybe str of
    Just n | n >= 0 -> Right $ set n o
    _ -> Left $ "bad " ++ name ++ ": " ++ str ++ "\n"

-- | A numeric option, refused unless it reads as a positive number.
positiveArg
    :: (Read a, Ord a, Num a) => String -> (a -> o -> o) -> String -> Opt o
positiveArg name set str o = case readMaybe str of
    Just n | n > 0 -> Right $ set n o
    _ -> Left $ "bad " ++ name ++ ": " ++ str ++ "\n"

-- | Parsing the options, or showing the usage and exiting with 2.
parseOpts :: String -> [OptDescr (Opt o)] -> o -> [String] -> IO (o, [String])
parseOpts usage options def argv = case getOpt Permute options argv of
    (fs, n, []) ->
        either (exitUsage usage options) (\o -> return (o, n)) $ foldM (flip id) def fs
    (_, _, errs) -> exitUsage usage options $ concat errs

-- | Showing the message and the usage on stderr, and exiting with 2.
exitUsage :: String -> [OptDescr a] -> String -> IO b
exitUsage usage options msg = do
    hPutStr stderr msg
    hPutStr stderr $ usageInfo usage options
    exitWith $ ExitFailure 2

-- | Seconds in microseconds, clamped to what an 'Int' holds.
secondsToMicro :: Int -> Int
secondsToMicro s
    | s >= maxBound `div` 1000000 = maxBound
    | otherwise = s * 1000000

-- | Showing the message after the program name on stderr, and exiting
--   with 1.
exitError :: String -> IO b
exitError msg = do
    name <- getProgName
    hPutStrLn stderr $ name ++ ": " ++ msg
    exitWith $ ExitFailure 1

-- | Running the program, reporting an 'E.IOException', or an exception
--   which the selector gives a message for, in one line with 'exitError'.
--   The second Ctrl-C on Windows, thrown by "Signal" as
--   'E.UserInterrupt', exits with 130.  Other exceptions pass through.
reportingErrors :: (E.SomeException -> Maybe String) -> IO a -> IO a
reportingErrors select =
    E.handleJust interrupt (\_ -> exitWith $ ExitFailure 130)
        . E.handleJust reported exitError
  where
    interrupt e = if e == E.UserInterrupt then Just () else Nothing
    reported e = case E.fromException e of
        Just ioe -> Just $ show (ioe :: E.IOException)
        Nothing -> select e

-- | The selector of 'reportingErrors' for this package's exceptions.
quicErrors :: E.SomeException -> Maybe String
quicErrors e = show <$> (E.fromException e :: Maybe QUICException)
