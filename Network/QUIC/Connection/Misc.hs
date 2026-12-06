{-# LANGUAGE MultiWayIf #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RecordWildCards #-}
{-# LANGUAGE TupleSections #-}

module Network.QUIC.Connection.Misc (
    setVersionInfo,
    getVersionInfo,
    setVersion,
    getVersion,
    getOriginalVersion,
    getSocket,
    getPathSocket,
    setSocket,
    getSocketRetire,
    swapSocket,
    clearSocket,
    retireSocket,
    closeRetiredSockets,
    getPathInfo,
    addPathInfo,
    getPrevPathInfo,
    restorePathInfo,
    findPathInfo,
    getPeerAuthCIDs,
    setPeerAuthCIDs,
    getClientDstCID,
    getMyParameters,
    getPeerParameters,
    setPeerParameters,
    modifytPeerParameters,
    delayedAck,
    resetDealyedAck,
    setMaxPacketSize,
    setupGSO,
    disableGSO,
    forkManaged,
    waitManaged,
    killReaders,
    addResource,
    freeResources,
    getIdleTimeout,
    setMinIdleTimeout,
    withIdle,
    keepAlive,
    workInProgress,
    sendFrames,
    closeConnection,
    abortConnection,
    setNormalClose,
    requestEnd,
    watchAbortRequest,
    abortRequested,
    concurrentlyApp,
    runProtocolThreads,
    runProtocolThreadsWith,
    appGracePeriod,
) where

import Control.Concurrent.STM (
    TVar,
    atomically,
    modifyTVar',
    orElse,
    readTVar,
    readTVarIO,
    registerDelay,
    retry,
    writeTVar,
 )
import Control.Exception qualified as E
import Control.Monad.STM qualified as STM
import Foreign.Marshal.Alloc (free, mallocBytes)
import Network.Socket (SockAddr (..), Socket, unsafeClose)
import System.ThreadManager qualified as T
import System.Watchdog qualified as W

import Network.QUIC.Connection.Queue
import Network.QUIC.Connection.Timeout
import Network.QUIC.Connection.Types
import Network.QUIC.Connector
import Network.QUIC.Imports
import Network.QUIC.Parameters
import Network.QUIC.Recovery (getPTO, startPath)
import Network.QUIC.Socket (udpGSO)
import Network.QUIC.Stream (streamId, tableStreams)
import Network.QUIC.Types

----------------------------------------------------------------

setVersionInfo :: Connection -> VersionInfo -> IO ()
setVersionInfo Connection{..} ver = writeIORef quicVersionInfo ver

getVersionInfo :: Connection -> IO VersionInfo
getVersionInfo Connection{..} = readIORef quicVersionInfo

setVersion :: Connection -> Version -> IO ()
setVersion Connection{..} ver = atomicModifyIORef'' quicVersionInfo $ \vi ->
    vi{chosenVersion = ver}

getVersion :: Connection -> IO Version
getVersion conn = chosenVersion <$> getVersionInfo conn

getOriginalVersion :: Connection -> Version
getOriginalVersion = chosenVersion . origVersionInfo

----------------------------------------------------------------

getSocket :: Connection -> IO Socket
getSocket Connection{..} = fst <$> readIORef connSocket

-- | The socket the path in use sends on: a server's path has its own.
getPathSocket :: Connection -> IO Socket
getPathSocket conn = do
    PeerInfo pinfo _ <- readIORef $ peerInfo conn
    maybe (getSocket conn) return $ pathSocket pinfo

-- | Swapping the socket alone, leaving the reader of the old one to be
--   retired through the variable they share.
setSocket :: Connection -> Socket -> IO Socket
setSocket Connection{..} sock =
    atomicModifyIORef' connSocket $ \(old, retire) -> ((sock, retire), old)

-- | The variable which retires the reader of the current socket.
getSocketRetire :: Connection -> IO (TVar Bool)
getSocketRetire Connection{..} = snd <$> readIORef connSocket

-- | Swapping the socket and the variable which retires its reader at
--   once, returning the pair they replace.  The two go together, so
--   nothing can see one of them swapped and not the other.
swapSocket :: Connection -> Socket -> TVar Bool -> IO (Socket, TVar Bool)
swapSocket Connection{..} sock retire =
    atomicModifyIORef' connSocket ((sock, retire),)

-- | Leaving a socket this connection has finished with for the sender to
--   close.  Said by the reader on its way out, so that the only thread
--   which could still be inside a call on it is the sender.
--
-- The close is registered as a resource as well, so that leaving one here
-- is all it takes: a connection whose sender never wakes again closes it
-- in 'freeResources' instead.  Closing an already closed socket does
-- nothing, so it does not matter which gets there first.
retireSocket :: Connection -> Socket -> IO ()
retireSocket conn@Connection{..} sock = do
    atomicModifyIORef' connRetiredSocks $ \socks -> (sock : socks, ())
    addResource conn $ unsafeClose sock

-- | Closing what 'retireSocket' has left.  The caller must not be inside a
--   call on any of them, which is why this is the sender between two sends.
--   Nobody is waiting on them, so @close(2)@ is enough.
closeRetiredSockets :: Connection -> IO ()
closeRetiredSockets Connection{..} = do
    socks <- atomicModifyIORef' connRetiredSocks ([],)
    mapM_ unsafeClose socks

-- fixme
clearSocket :: Connection -> IO Socket
clearSocket Connection{..} =
    atomicModifyIORef' connSocket $ \(old, retire) -> ((undefined, retire), old)

----------------------------------------------------------------

getPathInfo :: Connection -> IO PathInfo
getPathInfo Connection{..} = currPathInfo <$> readIORef peerInfo

-- | The path before the one in use, unless forgotten.
getPrevPathInfo :: Connection -> IO (Maybe PathInfo)
getPrevPathInfo Connection{..} = prevPathInfo <$> readIORef peerInfo

-- | Moving to a path.  One where only the peer's port differs is not taken
--   for another by congestion control (RFC 9000 Sec 9.4).  A client moving
--   by itself cannot tell what else has changed.
addPathInfo :: Connection -> PathInfo -> IO ()
addPathInfo conn@Connection{..} newpi = do
    oldpi <- getPathInfo conn
    number <-
        if isServer conn && sameHost (peerSockAddr oldpi) (peerSockAddr newpi)
            then readTVarIO $ pathNumber oldpi
            else startPath connLDCC
    atomically $ writeTVar (pathNumber newpi) number
    atomicModifyIORef'' peerInfo $ \(PeerInfo old _) -> PeerInfo newpi $ Just old
  where
    sameHost (SockAddrInet _ a) (SockAddrInet _ b) = a == b
    sameHost (SockAddrInet6 _ _ a _) (SockAddrInet6 _ _ b _) = a == b
    sameHost _ _ = False

-- | Going back to a path, forgetting the one in use.
restorePathInfo :: Connection -> PathInfo -> IO ()
restorePathInfo Connection{..} oldpi = do
    PeerInfo failed _ <- readIORef peerInfo
    writeIORef peerInfo $ PeerInfo oldpi Nothing
    atomically $ writeTVar (pathAbandoned failed) True

findPathInfo :: Connection -> SockAddr -> IO (Maybe PathInfo)
findPathInfo Connection{..} sa = do
    PeerInfo currpi mprevpi <- readIORef peerInfo
    return $
        if peerSockAddr currpi == sa
            then Just currpi
            else
                if (peerSockAddr <$> mprevpi) == Just sa
                    then mprevpi
                    else Nothing

----------------------------------------------------------------

getMyAuthCIDs :: Connection -> IO AuthCIDs
getMyAuthCIDs Connection{..} = readIORef connMyAuthCIDs

getPeerAuthCIDs :: Connection -> IO AuthCIDs
getPeerAuthCIDs Connection{..} = readIORef connPeerAuthCIDs

setPeerAuthCIDs :: Connection -> (AuthCIDs -> AuthCIDs) -> IO ()
setPeerAuthCIDs Connection{..} f = atomicModifyIORef'' connPeerAuthCIDs f

getClientDstCID :: Connection -> IO CID
getClientDstCID conn = do
    cids <-
        if isClient conn
            then getPeerAuthCIDs conn
            else getMyAuthCIDs conn
    return $ case retrySrcCID cids of
        Nothing -> fromJust $ origDstCID cids
        Just dcid -> dcid

----------------------------------------------------------------

getMyParameters :: Connection -> Parameters
getMyParameters Connection{..} = myParameters

----------------------------------------------------------------

getPeerParameters :: Connection -> IO Parameters
getPeerParameters Connection{..} = readIORef peerParameters

-- | Kept in step with what the stream layer goes by.
setPeerParameters :: Connection -> Parameters -> IO ()
setPeerParameters Connection{..} params = do
    writeIORef peerParameters params
    writeIORef (peerLimits connSession) $ parametersLimits params

modifytPeerParameters :: Connection -> ResumptionInfo -> IO ()
modifytPeerParameters conn@Connection{..} ri = do
    params <- resumptionToParameters ri <$> readIORef peerParameters
    setPeerParameters conn params

resumptionToParameters :: ResumptionInfo -> Parameters -> Parameters
resumptionToParameters ResumptionInfo{..} params =
    params
        { activeConnectionIdLimit = resumptionActiveConnectionIdLimit
        , initialMaxData = resumptionInitialMaxData
        , initialMaxStreamDataBidiLocal = resumptionInitialMaxStreamDataBidiLocal
        , initialMaxStreamDataBidiRemote = resumptionInitialMaxStreamDataBidiRemote
        , initialMaxStreamDataUni = resumptionInitialMaxStreamDataUni
        , initialMaxStreamsBidi = resumptionInitialMaxStreamsBidi
        , initialMaxStreamsUni = resumptionInitialMaxStreamsUni
        , maxDatagramFrameSize = resumptionMaxDatagramFrameSize
        }

----------------------------------------------------------------

delayedAck :: Connection -> IO ()
delayedAck conn@Connection{..} = do
    todo <- atomicModifyIORef' delayedAckState $ \(DelayedAck n armed) ->
        if
            | n >= 1 -> (DelayedAck 0 armed, sendAck)
            | armed -> (DelayedAck 1 True, return ())
            | otherwise -> (DelayedAck 1 True, fire conn (Microseconds 20000) expire)
    todo
  where
    sendAck = putOutput conn $ OutControl RTT1Level []
    -- A running timer is kept, not cancelled: it was set before any
    -- packet now waiting arrived, so none waits longer than 20 ms.
    expire = do
        pending <- atomicModifyIORef' delayedAckState $ \(DelayedAck n _) ->
            (DelayedAck 0 False, n > 0)
        when pending sendAck

resetDealyedAck :: Connection -> IO ()
resetDealyedAck Connection{..} =
    atomicModifyIORef'' delayedAckState $ \(DelayedAck _ armed) -> DelayedAck 0 armed

----------------------------------------------------------------

-- | Sending with UDP GSO, where the platform has it and it is wanted, to
--   the socket and the address the action gives for the path.  Its buffer
--   is freed with the connection.
setupGSO :: Connection -> Bool -> (PathInfo -> IO (Socket, SockAddr)) -> IO ()
setupGSO conn use target = case udpGSO of
    Just gso | use -> do
        buf <- mallocBytes gsoBufferSize
        addResource conn $ free buf
        let send pathInfo b len seg = do
                (s, sa) <- target pathInfo
                gso s sa b len seg
        writeIORef (connGSO conn) $ Just $ GSO send $ SizedBuffer buf gsoBufferSize
    _ -> return ()

-- | No more GSO: the kernel has refused it.
disableGSO :: Connection -> IO ()
disableGSO conn = writeIORef (connGSO conn) Nothing

setMaxPacketSize :: Connection -> Int -> IO ()
setMaxPacketSize Connection{..} n = writeIORef (maxPacketSize connState) n

----------------------------------------------------------------

addResource :: Connection -> IO () -> IO ()
addResource Connection{..} f = atomicModifyIORef'' connResources $ \fs -> f' >> fs
  where
    f' = f `E.catch` ignore

freeResources :: Connection -> IO ()
freeResources Connection{..} =
    join $ atomicModifyIORef' connResources (return (),)

----------------------------------------------------------------

forkManaged :: Connection -> String -> IO () -> IO ()
forkManaged Connection{..} = T.forkManaged readers

-- | Waiting until this connection's 'forkManaged' threads are all done.
--
-- What they are done with is the connection's buffers, so this has to come
-- between stopping them and 'freeResources'.
--
-- No cap on the wait: these are all this library's own threads and they
-- end on the exception 'killReaders' throws.  What http2 and http3 cap is
-- a wait that includes the application's handler.
waitManaged :: Connection -> IO ()
waitManaged Connection{..} = T.waitUntilAllGone readers

-- | Killing the threads of 'forkManaged' and seeing them out.  One forked
--   after this is refused rather than run.
--
-- 'T.stopAfter' returns once the kills are on their way, not once the
-- threads have ended, so without the wait a caller which goes
-- on to use what those threads were using -- the connection's socket, in
-- 'Network.QUIC.Closer' -- is racing them.  'waitManaged' says why there is
-- no cap on it.
killReaders :: Connection -> IO ()
killReaders conn@Connection{..} = do
    -- Telling the reader of the current socket to go: it waits on this
    -- variable beside its receive.
    retired <- getSocketRetire conn
    atomically $ writeTVar retired True
    T.stopAfter readers (return ()) $ \_ -> return ()
    waitManaged conn

----------------------------------------------------------------

-- | The idle timeout in effect, if any (RFC 9000 Sec 10.1): the smaller of
--   the two advertised, 0 being none, and at least three times the PTO.
getIdleTimeout :: Connection -> IO (Maybe Microseconds)
getIdleTimeout Connection{..} = do
    ito <- readIORef minIdleTimeout
    if ito == Microseconds 0
        then return Nothing
        else do
            pto <- getPTO connLDCC
            return $ Just $ max ito (3 * pto)

-- | Running the protocol threads under the idle timer.  The receiver
--   ends the connection by itself when it times out; should it not, the
--   others are asked to, rather than thrown at.
withIdle :: Connection -> IO a -> IO a
withIdle conn body = do
    setupIdle conn
    W.withWatchdog (connIdle conn) lastResort body
  where
    lastResort = requestEnd conn $ ConnectionIsTimeout "idle timeout"

-- | Telling the idle timer how long the connection may stay idle, whether
--   to keep it alive, and how.
setupIdle :: Connection -> IO ()
setupIdle conn =
    W.update (const $ Idle (getIdleTimeout conn) busy ping) $ connIdle conn
  where
    busy = (> 0) <$> readTVarIO (connBusy conn)
    -- The watchdog's probe: it must return at once, and enqueueing does.
    ping = do
        established <- isConnectionEstablished conn
        when established $ sendFrames conn RTT1Level [Ping]

-- | Keeping the connection from idling out while the action runs: when
--   the peer has been quiet for half the idle timeout, a PING goes out,
--   whose acknowledgment restarts the timer.  A peer which is gone still
--   times out (RFC 9000 10.1.2).
--
-- @since 0.4.0
keepAlive :: Connection -> IO a -> IO a
keepAlive conn = E.bracket_ (change 1) (change (-1))
  where
    -- Changed, so that the watchdog decides again.
    change n = atomically $ do
        modifyTVar' (connBusy conn) (+ n)
        touchIdle conn

-- | Whether something waits on the peer: a 'keepAlive' running, or a
--   bidirectional stream open.  An idle timeout then is the peer failing
--   it; otherwise the connection was merely unused.
workInProgress :: Connection -> IO Bool
workInProgress conn = do
    busy <- readTVarIO $ connBusy conn
    strms <- tableStreams <$> readTVarIO (streamTable $ toSession conn)
    return $ busy > 0 || any (isBidirectional . streamId) strms

setMinIdleTimeout :: Connection -> Microseconds -> IO ()
setMinIdleTimeout Connection{..} us
    | us == Microseconds 0 = return ()
    | otherwise = atomicModifyIORef'' minIdleTimeout modify
  where
    -- Ours being none, the peer's alone is in effect.
    modify (Microseconds 0) = us
    modify us0 = min us us0

----------------------------------------------------------------

sendFrames :: Connection -> EncryptionLevel -> [Frame] -> IO ()
sendFrames conn lvl frames = putOutput conn $ OutControl lvl frames

-- | Closing a connection with/without a transport error.
--   Internal threads should use this.
closeConnection :: HasSession c => c -> TransportError -> ReasonPhrase -> IO ()
closeConnection _conn err desc = E.throwIO quicexc
  where
    quicexc = TransportErrorIsSent err desc

-- | Closing a connection with an application protocol error.
--
-- This asks and returns; the connection's protocol threads act on it
-- ('watchAbortRequest').  It used to throw to the connection's main thread,
-- and a connection that had just ended took the exception where nothing
-- caught it: in its teardown, or on the way out of the thread running it,
-- where the runtime reported it as uncaught.  A server stopping caught one
-- of its connections there now and then.  A connection already over now
-- just never looks.  The first request is the one acted on.
abortConnection
    :: Connection -> ApplicationProtocolError -> ReasonPhrase -> IO ()
abortConnection conn err desc = requestEnd conn $ Abort err desc

-- | Closing a connection which ends normally with this application
--   protocol error code, rather than with the transport's NO_ERROR: an
--   application protocol such as HTTP/3 (H3_NO_ERROR, RFC 9114 Sec 5.2)
--   asks for that.  Read when the connection closes; an abnormal end
--   closes as it would anyway.  The peer closing with this code is a
--   normal end too, as one with NO_ERROR is.
--
-- @since 0.4.0
setNormalClose :: Connection -> ApplicationProtocolError -> IO ()
setNormalClose Connection{..} err = writeIORef connNormalClose $ Just err

-- | Asking the connection's protocol threads to end it with this
--   exception, as 'abortConnection' does.  For threads outside them, such
--   as a reader, which used to throw to the connection's main thread.
requestEnd :: E.Exception e => Connection -> e -> IO ()
requestEnd Connection{..} e =
    atomically $ modifyTVar' connAbortRequest $ \r -> r <|> Just (E.toException e)

-- | A connection's ending, as 'requestEnd' asked for it if it did.
--   An application that asks and returns at once can see the protocol
--   threads end before they have acted on it; it is what it asked for all
--   the same.
abortRequested
    :: Connection -> Either E.SomeException a -> IO (Either E.SomeException a)
abortRequested Connection{..} ex@(Right _) = do
    req <- readTVarIO connAbortRequest
    return $ maybe ex Left req
abortRequested _ ex = return ex

-- | Waiting for 'requestEnd' and raising what it was asked with:
--   one of a connection's protocol threads, so that it ends the connection
--   as any of them failing does.  Returning once it has ended otherwise.
--   The 'STM.STM' action given up on ends it with NO_ERROR.  When the
--   application is done by then, what it returned is not given up on, but
--   what is left to send is: it ends as the application's end does.
watchAbortRequest :: Connection -> STM.STM () -> IO ()
watchAbortRequest conn@Connection{..} giveUp = do
    me <-
        atomically $
            (Just . Right <$> (readTVar connAbortRequest >>= maybe retry return))
                -- Not once the connection has ended otherwise: that is why.
                `orElse` ( Just . Left
                            <$> ( readTVar (sessionEnd connSession)
                                    >>= STM.check . isNothing
                                    >> giveUp
                                    >> readTVar connDone
                                )
                         )
                `orElse` (Nothing <$ connectionEndedSTM conn)
    case me of
        Nothing -> return ()
        Just (Right se) -> E.throwIO se
        -- The flush after the application waited for a peer gone silent
        -- until the idle timeout, or for ever without one.
        Just (Left True) -> E.throwIO ExitConnection
        -- A give-up is a normal end: closed as one ('setNormalClose').
        Just (Left False) ->
            readIORef connNormalClose
                >>= maybe
                    (E.throwIO $ TransportErrorIsSent NoError "given up")
                    (\err -> E.throwIO $ Abort err "given up")

----------------------------------------------------------------

-- | Running the protocol threads and the application side by side, each a
--   thread of a manager of their own.  When the protocol threads fail, the application is
--   not cancelled at once: what it waits on in the connection throws why
--   the connection ended, and it has 'appGracePeriod' to finish by itself.
--   Only then is it cancelled.  The protocol threads' exception is thrown
--   either way, as it was.
--
--   When the application fails, the protocol threads are asked to end the
--   connection with its exception ('requestEnd') and given the same grace.
--   They used to be cancelled at once, in the middle of a send at worst.
--
--   When the protocol threads end normally, the application runs to its
--   end, unless the 'STM.STM' action succeeds first: it is then given the same
--   grace, and 'ConnectionIsClosed' is thrown.
concurrentlyApp :: Connection -> STM.STM () -> IO a -> IO b -> IO (a, b)
concurrentlyApp conn giveUp protocol app =
    -- Whatever is left after the graces below is killed, as the last
    -- resort, and given 'killedTimeout' to unwind.
    T.withThreadManager killedTimeout $ \mgr -> do
        ap' <- T.forkManagedResult mgr "QUIC protocol" protocol
        aa <- T.forkManagedResult mgr "QUIC application" app
        r <-
            atomically $
                (Left <$> T.waitManagedSTM ap') `orElse` (Right <$> T.waitManagedSTM aa)
        case r of
            -- The watcher of the give-up has returned with the protocol
            -- threads, and a client could no longer give up on its action.
            Left (Right x) -> do
                done <-
                    atomically $
                        (True <$ T.waitManagedSTM aa) `orElse` (False <$ giveUp)
                if done
                    then (,) x <$> T.waitManaged aa
                    else do
                        expired <- registerDelay appGracePeriod
                        atomically $
                            void (T.waitManagedSTM aa) `orElse` (readTVar expired >>= STM.check)
                        E.throwIO $ ConnectionIsClosed "given up"
            Left (Left e) -> do
                expired <- registerDelay appGracePeriod
                atomically $
                    void (T.waitManagedSTM aa) `orElse` (readTVar expired >>= STM.check)
                E.throwIO e
            Right (Right y) -> (,y) <$> T.waitManaged ap'
            Right (Left e) -> do
                -- Already over, the application failed of it: what ended
                -- the connection is the reason, not what it made of it.
                over <- isConnectionEnded conn
                requestEnd conn e
                expired <- registerDelay appGracePeriod
                void $
                    atomically $
                        void (T.waitManagedSTM ap') `orElse` (readTVar expired >>= STM.check)
                cause <- if over then connectionEndCause conn else return Nothing
                E.throwIO $ fromMaybe e cause

-- | Running the protocol threads until each has returned.  When one
--   fails, the connection has ended and the others see it and return by
--   themselves; those still running after 'appGracePeriod' are cancelled
--   as a last resort.  The first failure is rethrown.
runProtocolThreads :: Connection -> [IO ()] -> IO ()
runProtocolThreads conn = runProtocolThreadsWith $ connectionEndCause conn

-- | 'runProtocolThreads', with what ended the connection first, if known.
runProtocolThreadsWith :: IO (Maybe E.SomeException) -> [IO ()] -> IO ()
runProtocolThreadsWith endCause acts = T.withThreadManager killedTimeout $ \mgr -> do
    as <- mapM (T.forkManagedResult mgr "QUIC protocol thread") acts
    mfailed <- atomically $ do
        -- The last one first, as when each was in the scope of the one
        -- before: the handshaker, first, fails of what ended the others.
        rs <- mapM T.pollManagedSTM $ reverse as
        case [e | Just (Left e) <- rs] of
            e : _ -> return $ Just e
            []
                | all isJust rs -> return Nothing
                | otherwise -> retry
    case mfailed of
        Nothing -> return ()
        Just e -> do
            expired <- registerDelay appGracePeriod
            atomically $
                mapM_ T.waitManagedSTM as `orElse` (readTVar expired >>= STM.check)
            -- What ended the connection first, rather than a thread failing
            -- of it which happened to be seen first.
            cause <- endCause
            E.throwIO $ fromMaybe e cause

-- | How long the application, and then each protocol thread, has to
--   finish by itself once the protocol threads have failed (microseconds).
appGracePeriod :: Int
appGracePeriod = 1000000

-- | How long a thread killed as the last resort is given to unwind before
--   it is left (microseconds), as http2 and http3 give theirs.
killedTimeout :: Int
killedTimeout = 5000000
