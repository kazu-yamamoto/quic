{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RecordWildCards #-}
{-# LANGUAGE ScopedTypeVariables #-}

module Network.QUIC.Server.Run (
    run,
    runWithSockets,
    stop,
) where

import Control.Concurrent.STM
import qualified Control.Exception as E
import qualified System.ThreadManager as T
import qualified Network.Socket as NS

import Network.QUIC.Closer
import Network.QUIC.Common
import Network.QUIC.Config
import Network.QUIC.Connection
import Network.QUIC.Crypto
import Network.QUIC.Exception
import Network.QUIC.Handshake
import Network.QUIC.Imports
import Network.QUIC.Logger
import Network.QUIC.Packet
import Network.QUIC.Parameters
import Network.QUIC.QLogger
import Network.QUIC.Qlog
import Network.QUIC.Receiver
import Network.QUIC.Recovery
import Network.QUIC.Sender
import Network.QUIC.Server.Reader
import Network.QUIC.Socket
import Network.QUIC.Types

----------------------------------------------------------------

-- | Running a QUIC server.
--   The action is executed with a new connection
--   in a new lightweight thread.
run :: ServerConfig -> (Connection -> IO ()) -> IO ()
run conf server = do
    labelMe "QUIC run"
    -- Outside handleLogUnit on purpose.  If the addresses cannot be bound
    -- there is no server, and that is the caller's business: swallowing it
    -- returned from 'run' as if all were well, having never reached
    -- onServerReady, and left anyone waiting on that hook waiting for good.
    -- An IOSpec run wedged for two and a half days that way, on a port the
    -- previous test had not finished releasing.
    E.bracket setup teardown $ \(dispatch, _) -> handleLogUnit debugLog $ do
        onServerReady $ scHooks conf
        waitStopped conf dispatch
  where
    debugLog _msg = return ()
    -- 'setup' is this bracket's acquire, so 'teardown' does not run when it
    -- throws -- and it does throw: a server given two addresses whose second
    -- port is taken leaves the first socket bound and the token manager
    -- thread running, for good.  Each step frees what the steps before it
    -- took, which for a list means each element frees itself.
    setup = do
        dispatch <- newDispatch conf
        installShutdownHandler conf $ stopServerNow dispatch
        let forkConn acc =
                spawnConnection
                    dispatch
                    (runServer conf server dispatch acc)
                    (serverDone dispatch acc)
        flip E.onException (clearDispatch dispatch) $ do
            ssas <- openAll $ scAddresses conf
            runAll dispatch conf forkConn ssas
                `E.onException` do
                    stopServerHard dispatch
                    waitNoDispatcher dispatch
                    mapM_ NS.unsafeClose ssas
            return (dispatch, ssas)
    -- Telling the dispatchers, and then waiting for them.  They end where
    -- they wait, on the state 'stopServerHard' sets; nothing is thrown at
    -- them, which matters because on Windows an exception would not reach a
    -- thread blocked in a socket call anyway.
    --
    -- The waiting is what lets the sockets be closed below: a dispatcher
    -- which has returned has given up its receive, and the connections
    -- waited for after it are what send on those sockets.  Telling a thread
    -- to stop is not the same as it having stopped.
    --
    -- The usual way here is through the shutdown handler, which has already
    -- done this; doing it again is free.  The way that had not, until now,
    -- is 'run' being cancelled from outside.
    teardown :: (Dispatch, [NS.Socket]) -> IO ()
    teardown (dispatch, ssas) = do
        stopServerHard dispatch
        clearDispatch dispatch
        waitNoDispatcher dispatch
        shutdownConnections conf dispatch
        -- The closers send on the sockets the caller is about to close.
        waitClosers dispatch
        mapM_ NS.unsafeClose ssas
    openAll [] = return []
    openAll (a : as) =
        E.bracketOnError (serverSocket a) NS.unsafeClose $ \s -> (s :) <$> openAll as

-- | Running a QUIC server.
--   The action is executed with a new connection
--   in a new lightweight thread.
runWithSockets :: [NS.Socket] -> ServerConfig -> (Connection -> IO ()) -> IO ()
runWithSockets ssas conf server = do
    labelMe "QUIC runWithSockets"
    -- As in 'run'.
    E.bracket setup teardown $ \dispatch -> handleLogUnit debugLog $ do
        onServerReady $ scHooks conf
        waitStopped conf dispatch
  where
    debugLog _msg = return ()
    -- As in 'run'.  The sockets are the caller's here, so only the token
    -- manager and the dispatchers are ours to free.
    setup = do
        dispatch <- newDispatch conf
        installShutdownHandler conf $ stopServerNow dispatch
        let forkConn acc =
                spawnConnection
                    dispatch
                    (runServer conf server dispatch acc)
                    (serverDone dispatch acc)
        flip E.onException (clearDispatch dispatch) $ do
            runAll dispatch conf forkConn ssas
                `E.onException` (stopServerHard dispatch >> waitNoDispatcher dispatch)
            return dispatch
    -- As in 'run'.  The caller's sockets are not closed here, but the
    -- dispatchers are still waited for: the caller is free to close them
    -- the moment this returns.
    teardown :: Dispatch -> IO ()
    teardown dispatch = do
        stopServerHard dispatch
        clearDispatch dispatch
        waitNoDispatcher dispatch
        shutdownConnections conf dispatch
        -- The closers send on the sockets the caller is about to close.
        waitClosers dispatch

-- | Handing the caller the action that stops this server.
--
-- 'stop' is the same action, reached through a connection; a server with no
-- connections cannot be stopped that way, and a server is at its emptiest
-- when someone wants it to stop.
--
-- Stopping closes no socket and raises nothing.  The dispatchers wait for a
-- datagram and for this at once, so they see it where they wait and end
-- there; 'run' then ends the connections and returns, and the sockets are
-- the caller's to close.  Which matters beyond being tidy: waking a thread
-- out of a wait by closing the file descriptor under it is what
-- @closeFdWith@ is for, and the IO manager that provides it is not the only
-- one there will be.
installShutdownHandler :: ServerConfig -> IO () -> IO ()
installShutdownHandler = scInstallShutdownHandler

-- | Waiting until this server is told to stop.  Told to drain, it waits
--   for its connections to end, for 'scShutdownGrace' at most, and then
--   stops: the dispatchers end, and the connections left are closed.
-- The dispatchers wait on the state and on their receive at once, so
-- setting it is all there is to stopping them.
waitStopped :: ServerConfig -> Dispatch -> IO ()
waitStopped conf dispatch = do
    st <- atomically $ do
        st <- readTVar $ serverState dispatch
        check $ st /= Running
        return st
    -- Draining ends early when the connections are gone, or when told to
    -- stop again: the dispatchers have then stopped reading.
    when (st == Draining) $ do
        expired <- registerDelay $ scShutdownGrace conf
        atomically $
            noConnectionSTM dispatch
                `orElse` (readTVar (serverState dispatch) >>= check . (== Stopped))
                `orElse` (readTVar expired >>= check)
        stopServerHard dispatch

-- | Ending the connections the server still has, while the sockets are
--   still open.
--
-- Killing the dispatchers above is what stops the server taking new
-- connections: nothing reads the sockets any more, so an Initial that
-- arrives now goes unanswered and is retried a PTO later -- by which time
-- the successor has the port and answers it instead.
--
-- What killing them cannot do is say anything to the connections that are
-- already here.  Left alone they find out when the sockets close under
-- them, which is too late to tell anyone, and each peer is left with a
-- connection that answers nothing until its idle timeout expires half a
-- minute later.  So each of them is ended here, through the same path that
-- ends a connection for any other reason, and the peer is sent a
-- CONNECTION_CLOSE while there is still a socket to send it on.  A peer
-- that hears it can open a new connection at once, and the successor is
-- there to answer.
--
-- Hearing the peers is another matter: once the successor has the port, on
-- Linux it is the successor that receives.  See Note [Binding the same port
-- twice].  Sending still works, which is what this relies on.

-- | Telling every connection to stop, and waiting until none is left.
--
-- Waiting matters because the caller owns the sockets.  Returning while a
-- connection still runs leaves it using a socket the caller is about to
-- close, and what that costs is not theoretical: the connection's last
-- CONNECTION_CLOSE went out on a closed descriptor and was lost, so the
-- peer heard nothing and sat until its idle timeout.  It is also a thread
-- reading a descriptor number that the kernel may hand to someone else.
--
-- Telling is 'abortConnection', which only asks, so telling a connection
-- again does nothing.  Every second the table is looked at again, for the
-- connections that were not in it yet.
--
-- There is no cap on the wait.  An application that never finishes with a
-- connection therefore keeps the server from returning, which is a
-- deliberate choice: the alternative is returning while it runs, which is
-- what this changed.  http3 caps the wait it does of its own, so an H3
-- connection comes back within that cap however its handler behaves.
shutdownConnections :: ServerConfig -> Dispatch -> IO ()
shutdownConnections conf dispatch = loop
  where
    (err, reason) = scCloseReason conf
    shut conn = abortConnection conn err reason
    loop = do
        liveConnections dispatch >>= mapM_ shut
        done <- waitNoConnection dispatch 1000000
        unless done loop

-- | Running a dispatcher on each socket.  The caller ends them all
--   together, by telling them, so there is nothing to undo here for the
--   ones already running.
runAll
    :: Dispatch
    -> ServerConfig
    -> (Accept -> IO ())
    -> [NS.Socket]
    -> IO ()
runAll dispatch conf forkConn =
    mapM_ $ runDispatcher dispatch conf (serverState dispatch) forkConn

-- | What a connection's thread gives back when it ends, run by
--   'spawnConnection'.
serverDone :: Dispatch -> Accept -> IO ()
serverDone dispatch acc = do
    closeRecvQ $ accRecvQ acc
    accForget acc
    accHandshakeOver acc
    releaseConnection dispatch

-- Typically, ConnectionIsClosed breaks acceptStream.
-- And the exception should be ignored.
runServer
    :: ServerConfig
    -> (Connection -> IO ())
    -> Dispatch
    -> Accept
    -> IO ()
runServer conf server0 dispatch acc = do
    labelMe "QUIC runServer"
    E.bracket open clse $ \(ConnRes conn myAuthCIDs _reader) ->
        handleLogUnit (debugLog conn) $ do
            let conf' =
                    conf
                        { scParameters =
                            (scParameters conf)
                                { versionInformation = Just $ accVersionInfo acc
                                }
                        }
            let srt = genStatelessReset dispatch $ fromJust $ initSrcCID myAuthCIDs
            handshaker <- handshakeServer conf' conn myAuthCIDs srt
            let server = do
                    wait1RTTReady conn
                    accHandshakeOver acc
                    afterHandshakeServer conf conn
                    server0 conn
                    mainDone conn
                ldcc = connLDCC conn
            -- Each says why it ended, as the sender and the receiver
            -- already did.  The one that failed is the one that ended the
            -- connection, and the others return when they see it ended -- it
            -- was these four that said nothing, leaving no reason anywhere.
            --
            -- Being cancelled, the last resort, is not worth a line: the
            -- sender and the receiver already say when the connection is
            -- taken down from outside, and everything else follows them.
            let named nm act =
                    act `E.catch` \e -> do
                        case E.fromException e of
                            Just (T.KilledByThreadManager _) -> return ()
                            Nothing -> connDebugLog conn $ "debug: " <> nm <> ": " <> bhow e
                        E.throwIO e
            let rec = recordingEnd conn
                s1 = labelMe "handshaker" >> rec (named "handshaker" handshaker)
                s2 = labelMe "sender" >> rec (sender conn)
                s3 = labelMe "receiver" >> rec (receiver conn)
                s4 = labelMe "resender" >> rec (named "resender" (resender ended ldcc))
                s5 = labelMe "ldccTimer" >> rec (named "ldccTimer" (ldccTimer ended ldcc))
                s6 = labelMe "QUIC server" >> named "server" server
                s7 = labelMe "abort watcher" >> rec (watchAbortRequest conn retry)
                ended = connectionEndedSTM conn
                protocol = withIdle conn $ runProtocolThreads conn [s1, s2, s3, s4, s5, s7]
                -- Telling the peer here, and not below, because here is the
                -- one place where it can be done at all:
                -- 'runProtocolThreads' has waited for every protocol
                -- thread, so the encode buffer is ours alone -- it is shared
                -- with the sender -- and the application is still running, so
                -- nothing has begun waiting for it yet.
                --
                -- Below, after 'runThreads', is too late.  The
                -- 'concurrentlyApp' on this line cancels the application when
                -- the protocol threads fail and then waits for it to unwind,
                -- for up to 'killedTimeout'.
                -- The CONNECTION_CLOSE waited with it, and a peer told
                -- nothing waits out its own idle timeout: seen against an
                -- HTTP/3 server whose application was slow to die just as the
                -- handshake finished, where a transport error the server had
                -- raised correctly never reached the client at all.
                --
                -- 'closure' is said once; it rethrows, and the call below
                -- finds the peer already told.
                c5 =
                    labelMe "concurrently5"
                        >> void
                            ( concurrentlyApp
                                conn
                                retry
                                (tellThenRaise conn ldcc (protocol `E.catch` exitedNormally))
                                s6
                            )
                runThreads = c5
            ex <- E.try runThreads >>= abortRequested conn
            setConnectionEnd conn $ either id (const endedNormally) ex
            sendFinal conn
            setConnectionClosed conn
            closure conn ldcc ex
  where
    open = createServerConnection conf dispatch acc
    -- 'killReaders' stops this connection's own threads and sees them out,
    -- which has to happen before the buffers they use are freed.  Nothing
    -- stopped them here at all: a path validation outlived the connection it
    -- was validating a path for, and went on reading and writing buffers
    -- that had been handed back.
    clse connRes = do
        let conn = connResConnection connRes
        setDead conn
        killReaders conn
        freeResources conn
    -- Say why the connection ended.  This used to discard it, so a server
    -- connection that died of anything 'closure' does not turn into a
    -- CONNECTION_CLOSE -- which is to say anything but the four it names --
    -- went without a word to the peer and without a word in the log.  The
    -- peer talks on to a connection that is gone until the dispatcher, a
    -- second later once the connection IDs are unregistered, answers it with
    -- a Stateless Reset.
    debugLog conn msg = connDebugLog conn $ "runServer: " <> msg

createServerConnection
    :: ServerConfig
    -> Dispatch
    -> Accept
    -> IO ConnRes
createServerConnection conf@ServerConfig{..} dispatch Accept{..} = do
    retire0 <- newTVarIO False
    sref <- newIORef (accMySocket, retire0)
    pathInfo <- newPathInfoOn accMySocket accPeerSockAddr
    piref <- newIORef $ PeerInfo pathInfo Nothing
    let send buf siz = void $ do
            PeerInfo pinfo _ <- readIORef piref
            sock <- maybe (fst <$> readIORef sref) return $ pathSocket pinfo
            NS.sendBufTo sock buf siz $ peerSockAddr pinfo
        recv = recvServer accRecvQ
    let myCID = fromJust $ initSrcCID accMyAuthCIDs
        ocid = fromJust $ origDstCID accMyAuthCIDs
    -- Nothing here is under 'runServer's bracket: that bracket's acquire is
    -- this function, so whatever it has taken when it throws is released by
    -- nobody.  It was taking two log files, three 2048-byte buffers and a
    -- registration in the dispatcher, and a connection setup does fail --
    -- 'dirQLogger' says how, and that is what it was doing in the field.
    --
    -- One releaser is in force at a time.  The logs stay this function's own
    -- until the end and are handed to the connection only once nothing is
    -- left that can throw, so 'freeResources' and the handlers here never
    -- both close the same thing.
    (qLog, qclean) <- dirQLogger scQLog accTime ocid "server"
    (debugLog, dclean) <- dirDebugLogger scDebugLog ocid `E.onException` qclean
    flip E.onException (dclean >> qclean) $ do
        debugLog $ "Original CID: " <> bhow ocid
        connRecvDatagramQ <- newDatagramQ
        conn <-
            serverConnection
                conf
                accVersionInfo
                accMyAuthCIDs
                accPeerAuthCIDs
                debugLog
                qLog
                scHooks
                sref
                piref
                accRecvQ
                connRecvDatagramQ
                send
                recv
                (genStatelessReset dispatch)
        flip E.onException (setDead conn >> freeResources conn) $ do
            case udpGSO of
                Just gso | scUseGSO -> setSendGSO conn $ Just $ \buf siz seg -> do
                    PeerInfo pinfo _ <- readIORef piref
                    sock <- maybe (fst <$> readIORef sref) return $ pathSocket pinfo
                    gso sock (peerSockAddr pinfo) buf siz seg
                _ -> return ()
            let cid = fromMaybe ocid $ retrySrcCID accMyAuthCIDs
                ver = chosenVersion accVersionInfo
            initializeCoder conn InitialLevel $ initialSecrets ver cid
            setupCryptoStreams conn -- fixme: cleanup
            let peersa = accPeerSockAddr
                -- RFC9000 \S14.2
                -- "In the absence of these mechanisms, QUIC endpoints SHOULD
                -- NOT send datagrams larger than the smallest allowed maximum
                -- datagram size."
                --
                -- Thus use 1200 bytes for minimum packet size.
                pktSiz =
                    (defaultQUICPacketSize `max` accPacketSize)
                        `min` maximumPacketSize peersa
            setMaxPacketSize conn pktSiz
            setInitialCongestionWindow (connLDCC conn) pktSiz
            debugLog $ "Packet size: " <> bhow pktSiz <> " (" <> bhow accPacketSize <> ")"
            when accAddressValidated $ setAddressValidated pathInfo
            --
            let retried = isJust $ retrySrcCID accMyAuthCIDs
            when retried $ do
                qlogRecvInitial conn
                qlogSentRetry conn
            --
            let mgr = tokenMgr dispatch
            setTokenManager conn mgr
            --
            setStopServer conn $ stopServerNow dispatch
            atomically $ writeTVar (connServerStopping conn) $ serverStoppingSTM dispatch
            writeIORef (connForkCloser conn) $ forkCloserOn dispatch
            --
            setRegister conn accRegister accUnregister
            accRegister myCID conn
            addResource conn $ do
                myCIDs <- getMyCIDs conn
                mapM_ accUnregister myCIDs
            -- Handing the logs over.  Nothing below can throw, so from here
            -- 'freeResources' is the only releaser and the handlers above
            -- have nothing left to free.
            addResource conn qclean
            addResource conn dclean
            return $ ConnRes conn accMyAuthCIDs undefined

afterHandshakeServer :: ServerConfig -> Connection -> IO ()
afterHandshakeServer ServerConfig{..} conn = handleLogT logAction $ do
    --
    cidInfo <- getNewMyCID conn
    register <- getRegister conn
    register (cidInfoCID cidInfo) conn
    --
    ver <- getVersion conn
    pathInfo <- getPathInfo conn
    cryptoToken <- generateToken ver scTicketLifetime $ peerSockAddr pathInfo
    mgr <- getTokenManager conn
    token <- encryptToken mgr cryptoToken
    let ncid = NewConnectionID cidInfo 0
    sendFrames conn RTT1Level [NewToken token, ncid, HandshakeDone]
  where
    logAction msg = connDebugLog conn $ "afterHandshakeServer: " <> msg

-- | Stopping the server this connection belongs to, as the action given to
--   'scInstallShutdownHandler' does: with 'scShutdownGrace', its
--   connections are given that long to end first.
stop :: Connection -> IO ()
stop conn = do
    action <- getStopServer conn
    action
