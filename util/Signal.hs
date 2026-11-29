{-# LANGUAGE CPP #-}

-- | Signals as every util program takes them: the first SIGINT or SIGTERM
--   (Ctrl-C on Windows) runs the action, to stop gracefully, and the
--   second ends the process.
module Signal (onInterrupt) where

#if defined(mingw32_HOST_OS)
import Control.Concurrent (myThreadId, throwTo)
import Control.Monad (void)
import Data.IORef
import GHC.ConsoleHandler
import System.Exit (ExitCode (..))
#else
import Control.Monad (forM_)
import System.Posix.Signals
#endif

-- | Running the action on the first interrupt.  On Unix the second one
--   takes its default action, killing the process; on Windows it exits the
--   main thread, which must be the caller, with 1.
onInterrupt :: IO () -> IO ()
#if defined(mingw32_HOST_OS)
onInterrupt action = do
    mainThread <- myThreadId
    seen <- newIORef False
    void $ installHandler $ Catch $ \_ -> do
        again <- atomicModifyIORef' seen (\s -> (True, s))
        if again then throwTo mainThread (ExitFailure 1) else action
#else
onInterrupt action =
    forM_ [sigINT, sigTERM] $ \sig -> installHandler sig (CatchOnce action) Nothing
#endif
