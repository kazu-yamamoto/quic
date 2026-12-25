{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RecordWildCards #-}

module Network.QUIC.Server.Reader (
    Dispatch,
    newDispatch,
    clearDispatch,
    runDispatcher,
    liveConnections,
    spawnConnection,
    waitNoConnection,
    noConnectionSTM,
    releaseConnection,
    spawnDispatcher,
    forkCloserOn,
    waitClosers,
    waitNoDispatcher,
    tokenMgr,
    genStatelessReset,
    stopServerNow,
    stopServerHard,
    serverStoppingSTM,
    serverState,

    -- * Accepting
    Accept (..),

    -- * Handshakes going on
    Handshakes (..),
    noHandshakes,
    AddrKey (..),
    addrKey,
    Admission (..),
    admitHandshakeWith,
    releaseHandshakeWith,

    -- * Receiving and reading
    RecvQ,
    RecvQDict,
    newRecvQDict,
    lookupInsertRecvQDict,
    deleteRecvQDict,
    recvServer,
    ServerState (..),
) where

import Control.Concurrent (threadDelay)
import Control.Concurrent.STM
import Control.Exception qualified as E
import Control.Monad.STM qualified as STM
import Crypto.Token qualified as CT
import Data.ByteString qualified as BS
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as M
import Network.ByteOrder
import Network.Control (Rate, newRate)
import Network.Socket (
    HostAddress,
    SockAddr (..),
    Socket,
    isClosedSocketError,
    tupleToHostAddress,
 )
import Network.Socket.ByteString qualified as NSB
import System.ThreadManager qualified as T

import Network.QUIC.Common
import Network.QUIC.Config
import Network.QUIC.Connection
import Network.QUIC.Connector
import Network.QUIC.Exception
import Network.QUIC.Imports
import Network.QUIC.Logger
import Network.QUIC.Packet
import Network.QUIC.Parameters
import Network.QUIC.Socket (enableGRO, recvDatagramsWith)
import Network.QUIC.Types

----------------------------------------------------------------

data Dispatch = Dispatch
    { tokenMgr :: CT.TokenManager
    , dstTable :: IORef ConnectionDict
    , initialTable :: RecvQDict
    , genStatelessReset :: CID -> StatelessResetToken
    , statelessResetRate :: Rate
    , refusalRate :: Rate
    , connectionThreads :: T.ThreadManager
    , dispatcherThreads :: T.ThreadManager
    -- ^ The threads reading the listening sockets.  They are waited for
    -- rather than killed: 'stopServerNow' is what ends them, and a thread
    -- blocked in a socket call is not reachable by an exception on Windows
    -- anyway.
    , stopServerNow :: IO ()
    -- ^ Stopping this server: what the shutdown handler is handed, and
    -- what a connection's 'stop' reaches it by.  With 'scShutdownGrace',
    -- this starts draining rather than stopping.
    , serverState :: TVar ServerState
    -- ^ Read by the dispatchers, and by the connections through
    -- 'serverStoppingSTM'.
    , connectionCount :: TVar Int
    -- ^ Connections forked and not yet ended, for 'scMaxConnections'.
    , closerThreads :: T.ThreadManager
    -- ^ The closers, which send on the listening sockets for 3 PTO after
    -- their connections have ended.
    , closerDeadline :: IORef TimeMicrosecond
    -- ^ When the last of the closers forked so far is to have ended.
    , handshakes :: TVar Handshakes
    -- ^ Handshakes going on, for 'scMaxHandshakes' and
    -- 'scMaxHandshakesPerAddress'.
    }

-- | All of them, and those of each address, validated or not.
data Handshakes = Handshakes Int (Map (Bool, AddrKey) Int)
    deriving (Eq, Show)

noHandshakes :: Handshakes
noHandshakes = Handshakes 0 M.empty

-- | An IPv4 address, or an IPv6 /64: a host has a /64 of its own.
data AddrKey = AddrKey4 HostAddress | AddrKey6 Word32 Word32 | AddrKeyOther
    deriving (Eq, Ord, Show)

addrKey :: SockAddr -> AddrKey
addrKey (SockAddrInet _ ha) = AddrKey4 ha
addrKey (SockAddrInet6 _ _ (a, b, c, d) _)
    -- IPv4-mapped: the tuple is in host byte order, a 'HostAddress' is not.
    | a == 0 && b == 0 && c == 0xffff =
        AddrKey4 $ tupleToHostAddress (byte 24, byte 16, byte 8, byte 0)
    | otherwise = AddrKey6 a b
  where
    byte n = fromIntegral (d `shiftR` n)
addrKey _ = AddrKeyOther

data Admission = Admitted | NeedRetry | Refused
    deriving (Eq, Show)

-- | Counting a handshake in under the two limits, unless they say a Retry
--   or a refusal.  A Retry for an address not validated: one that is
--   spoofed is not counted against the address, so it cannot lock the
--   real one out.
admitHandshakeWith
    :: Int -> Int -> Bool -> AddrKey -> Handshakes -> (Admission, Handshakes)
admitHandshakeWith maxAll maxAddr valid key hs@(Handshakes n m)
    | not valid && (overAll || overAddr) = (NeedRetry, hs)
    | overAddr = (Refused, hs)
    | otherwise = (Admitted, Handshakes (n + 1) (M.insert (valid, key) (k + 1) m))
  where
    k = M.findWithDefault 0 (valid, key) m
    overAll = maxAll > 0 && n >= maxAll
    overAddr = maxAddr > 0 && k >= maxAddr

releaseHandshakeWith :: Bool -> AddrKey -> Handshakes -> Handshakes
releaseHandshakeWith valid key (Handshakes n m) =
    Handshakes (n - 1) (M.update dec (valid, key) m)
  where
    dec k
        | k <= 1 = Nothing
        | otherwise = Just (k - 1)

admitHandshake :: Dispatch -> ServerConfig -> Bool -> AddrKey -> STM Admission
admitHandshake Dispatch{..} ServerConfig{..} valid key =
    stateTVar handshakes $
        admitHandshakeWith scMaxHandshakes scMaxHandshakesPerAddress valid key

releaseHandshake :: Dispatch -> Bool -> AddrKey -> STM ()
releaseHandshake Dispatch{..} valid key =
    modifyTVar' handshakes $ releaseHandshakeWith valid key

newDispatch :: ServerConfig -> IO Dispatch
newDispatch ServerConfig{..} = do
    stvar <- newTVarIO Running
    let next Running | scShutdownGrace > 0 = Draining
        next _ = Stopped
        stopNow = atomically $ modifyTVar' stvar next
    Dispatch
        <$> CT.spawnTokenManager conf
        <*> newIORef emptyConnectionDict
        <*> newRecvQDict
        <*> makeGenStatelessReset
        <*> newRate
        <*> newRate
        <*> T.newThreadManager
        <*> T.newThreadManager
        <*> pure stopNow
        <*> pure stvar
        <*> newTVarIO 0
        <*> T.newThreadManager
        <*> (getTimeMicrosecond >>= newIORef)
        <*> newTVarIO noHandshakes
  where
    conf =
        CT.defaultConfig
            { CT.tokenLifetime = scTicketLifetime
            , CT.threadName = "QUIC token manager"
            }

-- | Stopping this server at once, draining or not.
stopServerHard :: Dispatch -> IO ()
stopServerHard Dispatch{..} = atomically $ writeTVar serverState Stopped

-- | Returning once this server is told to stop.
serverStoppingSTM :: Dispatch -> STM ()
serverStoppingSTM Dispatch{..} = readTVar serverState >>= STM.check . (/= Running)

clearDispatch :: Dispatch -> IO ()
clearDispatch d = CT.killTokenManager $ tokenMgr d

----------------------------------------------------------------

newtype ConnectionDict = ConnectionDict (Map CID Connection)

emptyConnectionDict :: ConnectionDict
emptyConnectionDict = ConnectionDict M.empty

lookupConnectionDict :: IORef ConnectionDict -> CID -> IO (Maybe Connection)
lookupConnectionDict ref cid = do
    ConnectionDict tbl <- readIORef ref
    return $ M.lookup cid tbl

registerConnectionDict :: IORef ConnectionDict -> CID -> Connection -> IO ()
registerConnectionDict ref cid conn = atomicModifyIORef'' ref $
    \(ConnectionDict tbl) -> ConnectionDict $ M.insert cid conn tbl

unregisterConnectionDict :: IORef ConnectionDict -> CID -> IO ()
unregisterConnectionDict ref cid = atomicModifyIORef'' ref $
    \(ConnectionDict tbl) -> ConnectionDict $ M.delete cid tbl

-- | The connections the server still has, each of them once.
liveConnections :: Dispatch -> IO [Connection]
liveConnections Dispatch{..} = do
    ConnectionDict tbl <- readIORef dstTable
    -- A connection is in the table under each of the CIDs it answers to, so
    -- the elements repeat.  Its main thread is what it has one of.
    return $ M.elems $ M.fromList [(mainThreadId conn, conn) | conn <- M.elems tbl]

-- | Running a connection on a thread of its own, counted from before the
--   fork.  'dstTable' cannot say when the last of them is done: a
--   connection leaves it a second after it ends, and it is in there under
--   several keys.  What is to be done once it ends, whatever way it ends,
--   is put in place before the thread runs, so that a thread stopped at
--   once still gives back what was taken for it.
spawnConnection :: Dispatch -> IO () -> IO () -> IO ()
spawnConnection Dispatch{..} =
    T.forkManagedFinally connectionThreads "QUIC connection"

-- | Counting a connection in, unless there are 'scMaxConnections' already.
reserveConnection :: Dispatch -> Int -> IO Bool
reserveConnection Dispatch{..} lim = atomically $ do
    n <- readTVar connectionCount
    if lim <= 0 || n < lim
        then writeTVar connectionCount (n + 1) >> return True
        else return False

-- | Counting a connection out.
releaseConnection :: Dispatch -> IO ()
releaseConnection Dispatch{..} = atomically $ modifyTVar' connectionCount (subtract 1)

-- | Waiting until no connection is running, for at most this many
--   microseconds, and answering whether none is.
-- | Returning once no connection is left.
noConnectionSTM :: Dispatch -> STM ()
noConnectionSTM Dispatch{..} = T.isAllGone connectionThreads >>= STM.check

waitNoConnection :: Dispatch -> Int -> IO Bool
waitNoConnection Dispatch{..} = T.waitUntilAllGoneFor connectionThreads

-- | Forking a closer as a thread of the server's, so that the server can
--   wait for it before the caller closes the sockets.  It is to end within
--   the time given, which moves 'closerDeadline'.  The final action is run
--   however the closer ends.
forkCloserOn :: Dispatch -> Microseconds -> IO () -> IO () -> IO ()
forkCloserOn Dispatch{..} span' body final = do
    end <- getFutureTimeMicrosecond span'
    atomicModifyIORef' closerDeadline $ \d -> (max d end, ())
    void $ T.forkManagedFinally closerThreads "QUIC closer" body final

-- | Waiting for the closers until the last of them is to have ended, for
--   at least 'minCloserWait' and at most 'maxCloserWait'.  Those left then
--   are stopped, and their final actions waited for.  One forked while
--   waiting moves the deadline.
waitClosers :: Dispatch -> IO ()
waitClosers Dispatch{..} = do
    started <- getTimeMicrosecond
    let loop = do
            left <- readIORef closerDeadline >>= getTimeoutInMicrosecond
            spent <- getElapsedTimeMicrosecond started
            let us = min (max left (minCloserWait - spent)) (maxCloserWait - spent)
            done <- T.waitUntilAllGoneFor closerThreads $ toDelay (max 0 us)
            if done || us <= 0 then return done else loop
    done <- loop
    unless done $ do
        T.stopAfter closerThreads (return ()) $ \_ -> return ()
        T.waitUntilAllGone closerThreads

-- | The shortest the server waits for its closers, however small their
--   PTO: a closer also calls 'onCloseCompleted', which takes what it takes.
minCloserWait :: Microseconds
minCloserWait = Microseconds 3000000

-- | The longest the server waits for its closers, however
--   large their PTO: a peer can make its RTT seem as long as it likes.
maxCloserWait :: Microseconds
maxCloserWait = Microseconds 10000000

spawnDispatcher :: Dispatch -> IO () -> IO ()
spawnDispatcher Dispatch{..} = T.forkManaged dispatcherThreads "QUIC dispatcher"

-- | Waiting until every dispatcher has returned.  Nothing is left reading
--   the listening sockets once this does, which is what lets the caller
--   close them.
waitNoDispatcher :: Dispatch -> IO ()
waitNoDispatcher Dispatch{..} = T.waitUntilAllGone dispatcherThreads

----------------------------------------------------------------

-- The Destination CID a client chose, or a Retry gave it -> RecvQ
-- It is unpredictable and of 8 octets or more (RFC 9000 Sec 7.2), while two
-- clients may have the same Source CID.
-- Initials and RTT0 are queued before Conneciton is created.
--
-- One entry per connection, taken out when it ends ('deleteRecvQDict'), so
-- this is as large as the connections are many.  It was an LRU of 100: an
-- entry pushed out by newer ones made a retransmitted Initial of its client
-- start a second connection.
data RecvQDict = RecvQDict RecvBudget (IORef (Map CID RecvQ))

-- | The queues share one budget, the endpoint's (#170).
newRecvQDict :: IO RecvQDict
newRecvQDict =
    RecvQDict
        <$> newRecvBudget recvBudgetLimit
        <*> newIORef M.empty

-- | Looking up and inserting a new RecvQ if not exist, at once: two
--   dispatchers cannot both insert one.
lookupInsertRecvQDict :: RecvQDict -> CID -> IO (RecvQ, Bool)
lookupInsertRecvQDict (RecvQDict budget ref) key = do
    new <- newRecvQ budget
    atomicModifyIORef' ref $ \m -> case M.lookup key m of
        Just q -> (m, (q, True))
        Nothing -> (M.insert key new m, (new, False))

lookupRecvQDict :: RecvQDict -> CID -> IO (Maybe RecvQ)
lookupRecvQDict (RecvQDict _ ref) key = M.lookup key <$> readIORef ref

-- | Forgetting the queue of a connection that has ended, unless the key has
--   another one by now.  Kept, the next connection from the same key went
--   to it unheard.
deleteRecvQDict :: RecvQDict -> CID -> RecvQ -> IO ()
deleteRecvQDict (RecvQDict _ ref) key q = atomicModifyIORef'' ref $ \m ->
    case M.lookup key m of
        Just q' | q' == q -> M.delete key m
        _ -> m

----------------------------------------------------------------

data Accept = Accept
    { accVersionInfo :: VersionInfo
    , accMyAuthCIDs :: AuthCIDs
    , accPeerAuthCIDs :: AuthCIDs
    , accMySocket :: Socket
    , accPeerSockAddr :: SockAddr
    , accRecvQ :: RecvQ
    , accPacketSize :: Int
    , accRegister :: CID -> Connection -> IO ()
    , accUnregister :: CID -> IO ()
    , accForget :: IO ()
    -- ^ Taking the receive queue out of the initial table, once ended
    , accAddressValidated :: Bool
    , accTime :: TimeMicrosecond
    , accHandshakeOver :: IO ()
    -- ^ Counting the handshake out, once however often it is called
    }

----------------------------------------------------------------

runDispatcher
    :: Dispatch
    -> ServerConfig
    -> TVar ServerState
    -> (Accept -> IO ())
    -> Socket
    -> IO ()
runDispatcher d conf stvar forkConn mysock =
    spawnDispatcher d $ dispatcher d conf stvar forkConn mysock

-- | 'Draining' keeps the dispatchers reading for the connections there
--   are, and refuses new ones.
data ServerState = Running | Draining | Stopped deriving (Eq, Show)

dispatcher
    :: Dispatch
    -> ServerConfig
    -> TVar ServerState
    -> (Accept -> IO ())
    -> Socket
    -> IO ()
dispatcher d conf stvar forkConnection mysock = do
    labelMe "QUIC dispatcher"
    gro <- if scUseGSO conf then enableGRO mysock else return Nothing
    handleLogUnit logAction $ loop gro
  where
    -- The receive and the stop variable are waited for at once, so stopping
    -- the dispatcher needs nothing put into the socket and nothing thrown
    -- into this thread: 'recvFromWith' gives up on the receive itself.  It
    -- used to be woken with an empty datagram to its own address, which was
    -- the only way that held on Windows.
    loop gro = do
        er <- safeRecv $ recvDatagramsWith gro mysock stopped
        case er of
            Left () -> return ()
            Right (bss, peersa) -> do
                mapM_ (datagram peersa) bss
                loop gro
    datagram peersa bs = do
        now <- getTimeMicrosecond
        let send' b = void $ NSB.sendTo mysock b peersa
            -- cf: greaseQuicBit $ getMyParameters conn
            quicBit = greaseQuicBit $ scParameters conf
        let bytes = BS.length bs
            switch = dispatch d conf forkConnection logAction mysock peersa send' bytes now
        -- One datagram's failure is one datagram's problem.
        --
        -- Letting it out of the loop ends the dispatcher, and nothing
        -- restarts it.  The socket stays bound, because 'run' holds it
        -- for as long as the server lives, so the server goes on
        -- looking like a server and answers nothing for the rest of
        -- its life -- with the handler above logging it to a logger
        -- that discards what it is given.  Whatever a peer could find
        -- that raises in here would be one datagram against the whole
        -- server, from any address, before any handshake.
        handleLogUnit logAction $ case decodeLongHeaderInvariants bs of
            -- RFC 9000 Sec 6.1: a version we do not know, in a
            -- datagram large enough to start a connection with.
            Just (peerVer, dCID, sCID)
                | peerVer /= Negotiation && peerVer `notElem` scVersions conf ->
                    when (bytes >= defaultQUICPacketSize) $ do
                        let offerVersions
                                | peerVer == GreasingVersion = GreasingVersion2 : scVersions conf
                                | otherwise = GreasingVersion : scVersions conf
                        encodeVersionNegotiationPacket
                            (VersionNegotiationPacket sCID dCID offerVersions)
                            >>= send'
            _ -> do
                cpckts <- decodeCryptPackets bs (not quicBit)
                mapM_ switch cpckts

    stopped = do
        st <- readTVar stvar
        STM.check $ st == Stopped

    logAction _msg = return ()

    -- One datagram's failure is one datagram's problem here too: a receive
    -- which fails is tried again, however often, rather than ending the
    -- dispatcher.
    safeRecv rcv = do
        ex <- E.try rcv
        case ex of
            Right x -> return x
            Left se | isAsyncException se -> E.throwIO (se :: E.SomeException)
            Left se -> case E.fromException se of
                -- The socket was closed under the receive, which is not a
                -- datagram's failure and not something to try again.
                Just e | isClosedSocketError e -> E.throwIO se
                _ -> do
                    logAction $ "recv again: " <> bhow se
                    -- An error that persists would otherwise spin.
                    threadDelay recvRetryDelay
                    safeRecv rcv

----------------------------------------------------------------

-- If client initial is fragmented into multiple packets,
-- there is no way to put the all packets into a single queue.
-- Rather, each fragment packet is put into its own queue.
-- For the first fragment, handshake would successif others are
-- retransmitted.
-- For the other fragments, handshake will fail since its socket
-- cannot be connected.
dispatch
    :: Dispatch
    -> ServerConfig
    -> (Accept -> IO ())
    -> DebugLogger
    -> Socket
    -> SockAddr
    -> (ByteString -> IO ())
    -> Int
    -> TimeMicrosecond
    -> (CryptPacket, EncryptionLevel, Int)
    -> IO ()
dispatch
    d@Dispatch{..}
    conf@ServerConfig{..}
    forkConnection
    logAction
    mysock
    peersa
    send'
    bytes
    tim
    (cpkt@(CryptPacket (Initial peerVer dCID sCID token) _), lvl, siz)
        | bytes < defaultQUICPacketSize = do
            logAction $ "too small " <> bhow bytes <> ", " <> bhow peersa
        -- RFC 9000 Sec 7.2: a client chooses one of 8 octets or more, and
        -- ours are of 8.
        | snd (unpackCID dCID) < 8 = do
            logAction $ "too short DCID " <> bhow dCID <> ", " <> bhow peersa
        | token == "" = do
            mconn <- lookupConnectionDict dstTable dCID
            case mconn of
                Nothing
                    | scRequireRetry -> sendRetry
                    | otherwise -> pushToAcceptFirst False
                Just conn -> passPacket conn $ mkReceivedPacket cpkt tim siz lvl
        | otherwise = do
            mconn <- lookupConnectionDict dstTable dCID
            case mconn of
                Nothing -> do
                    mct <- decryptToken tokenMgr token
                    case mct of
                        Just ct
                            | isRetryToken ct -> do
                                ok <- isRetryTokenValid ct
                                if ok then pushToAcceptRetried ct else sendRetry
                            | otherwise -> do
                                -- A token we issued in NEW_TOKEN.  It carries
                                -- a lifetime and the address it was issued
                                -- to, and both have to hold.
                                --
                                -- RFC 9000 Sec 8.1.3: "Tokens sent in
                                -- NEW_TOKEN frames MUST include information
                                -- that allows the server to verify that the
                                -- client IP address has not changed from when
                                -- the token was issued.  ...  If the client IP
                                -- address has changed, the server MUST adhere
                                -- to the anti-amplification limit".  The token
                                -- is still a token -- we do not answer with a
                                -- Retry -- but the address it arrives from has
                                -- proved nothing.
                                fresh <- isTokenFresh ct
                                if fresh && isTokenAddress ct peersa
                                    then pushToAcceptFirst True
                                    else unvalidated
                        -- A token we cannot decrypt is not a token.  RFC 9000
                        -- section 8.1.3: "If the token is invalid, then the
                        -- server SHOULD proceed as if the client did not have
                        -- a validated address".  Treating it as validated
                        -- instead left a peer better off for sending
                        -- rubbish than for sending nothing, and turned off
                        -- the anti-amplification limit for an address that
                        -- had proved nothing.
                        Nothing -> unvalidated
                Just conn -> passPacket conn $ mkReceivedPacket cpkt tim siz lvl
      where
        myVersions = scVersions
        -- An address no token has validated: a Retry if one is required,
        -- as for an Initial with no token at all.
        unvalidated
            | scRequireRetry = sendRetry
            | otherwise = pushToAcceptFirst False
        pushToAcceptQ myAuthCIDs peerAuthCIDs addrValid = do
            mq <- lookupRecvQDict initialTable dCID
            case mq of
                -- A retransmission of an Initial already accepted.
                Just q -> writeRecvQ q $ mkReceivedPacket cpkt tim siz lvl
                Nothing -> do
                    draining <- (/= Running) <$> readTVarIO serverState
                    if draining
                        then refuse
                        else do
                            adm <- atomically $ admitHandshake d conf addrValid akey
                            case adm of
                                NeedRetry -> sendRetry
                                Refused -> refuse
                                Admitted -> do
                                    ok <- reserveConnection d scMaxConnections
                                    if ok
                                        then accept myAuthCIDs peerAuthCIDs addrValid
                                        else do
                                            atomically $ releaseHandshake d addrValid akey
                                            refuse
        akey = addrKey peersa
        -- RFC 9000 Sec 5.2.2: "If a server refuses to accept a new
        -- connection, it SHOULD send an Initial packet containing a
        -- CONNECTION_CLOSE frame with error code CONNECTION_REFUSED."
        refuse = do
            ok <- withinRefusalLimit refusalRate
            when ok $ encodeInitialRefusal peerVer sCID dCID >>= send'
        accept myAuthCIDs peerAuthCIDs addrValid = do
            (q, exist) <- lookupInsertRecvQDict initialTable dCID
            writeRecvQ q $ mkReceivedPacket cpkt tim siz lvl
            -- Another dispatcher got there first.
            when exist $ do
                releaseConnection d
                atomically $ releaseHandshake d addrValid akey
            unless exist $ do
                overRef <- newIORef False
                let over = do
                        first <- atomicModifyIORef' overRef $ \b -> (True, b)
                        unless first $ atomically $ releaseHandshake d addrValid akey
                let reg = registerConnectionDict dstTable
                    unreg cid =
                        fire' (Microseconds 1000000) $ unregisterConnectionDict dstTable cid
                    acc =
                        Accept
                            { accVersionInfo = VersionInfo peerVer myVersions
                            , accMyAuthCIDs = myAuthCIDs
                            , accPeerAuthCIDs = peerAuthCIDs
                            , accMySocket = mysock
                            , accPeerSockAddr = peersa
                            , accRecvQ = q
                            , accPacketSize = bytes
                            , accRegister = reg
                            , accUnregister = unreg
                            , accForget = deleteRecvQDict initialTable dCID q
                            , accAddressValidated = addrValid
                            , accTime = tim
                            , accHandshakeOver = over
                            }
                forkConnection acc
        -- Initial: DCID=S1, SCID=C1 ->
        --                                     <- Initial: DCID=C1, SCID=S2
        --                               ...
        -- 1-RTT: DCID=S2 ->
        --                                                <- 1-RTT: DCID=C1
        --
        -- initial_source_connection_id       = S2   (newdCID)
        -- original_destination_connection_id = S1   (dCID)
        -- retry_source_connection_id         = Nothing
        pushToAcceptFirst addrValid = do
            newdCID <- newCID
            let myAuthCIDs =
                    defaultAuthCIDs
                        { initSrcCID = Just newdCID
                        , origDstCID = Just dCID
                        }
                peerAuthCIDs =
                    defaultAuthCIDs
                        { initSrcCID = Just sCID
                        }
            pushToAcceptQ myAuthCIDs peerAuthCIDs addrValid
        -- Initial: DCID=S1, SCID=C1 ->
        --                                       <- Retry: DCID=C1, SCID=S2
        -- Initial: DCID=S2, SCID=C1 ->
        --                                     <- Initial: DCID=C1, SCID=S3
        --                               ...
        -- 1-RTT: DCID=S3 ->
        --                                                <- 1-RTT: DCID=C1
        --
        -- initial_source_connection_id       = S3   (dCID)  S2 in our server
        -- original_destination_connection_id = S1   (o)
        -- retry_source_connection_id         = S2   (dCID)
        pushToAcceptRetried (CryptoToken _ _ _ (Just (_, _, o)) _) = do
            let myAuthCIDs =
                    defaultAuthCIDs
                        { initSrcCID = Just dCID
                        , origDstCID = Just o
                        , retrySrcCID = Just dCID
                        }
                peerAuthCIDs =
                    defaultAuthCIDs
                        { initSrcCID = Just sCID
                        }
            pushToAcceptQ myAuthCIDs peerAuthCIDs True
        pushToAcceptRetried _ = return ()
        isTokenFresh ct@(CryptoToken _ life _ _ _) = do
            diff <- getTokenAge ct
            return $ diff <= Microseconds (fromIntegral life * 1000000)
        isRetryTokenValid ct@(CryptoToken _tver life _ (Just (l, r, _)) _) = do
            diff <- getTokenAge ct
            return $
                diff <= Microseconds (fromIntegral life * 1000000)
                    && dCID == l
                    && sCID == r
                    -- Initial for ACK contains the retry token but
                    -- the version would be already version 2, sigh.
                    && _tver == peerVer
                    -- The address it was issued to, as for NEW_TOKEN above.
                    -- The hole is the same one: whoever holds a token of
                    -- ours can otherwise have any address treated as
                    -- validated, and the CIDs this is tied to were ours to
                    -- give and are known to whoever we gave them to.  A
                    -- Retry is answered within the round trip that prompted
                    -- it, so a client's address has had no chance to move.
                    && isTokenAddress ct peersa
        isRetryTokenValid _ = return False
        sendRetry = do
            newdCID <- newCID
            retryToken <-
                generateRetryToken peerVer scTicketLifetime newdCID sCID dCID peersa
            -- It reads an IORef and encrypts: nothing to time out.
            newtoken <- encryptToken tokenMgr retryToken
            bss <- encodeRetryPacket $ RetryPacket peerVer sCID newdCID newtoken (Left dCID)
            send' bss
----------------------------------------------------------------
dispatch
    Dispatch{..}
    _
    _
    _
    _mysock
    _
    _
    _
    tim
    (cpkt@(CryptPacket (RTT0 _ dCID _) _), lvl, siz) = do
        let rpkt = mkReceivedPacket cpkt tim siz lvl
        -- Once the client has heard the server, it uses the server's CID.
        mconn <- lookupConnectionDict dstTable dCID
        case mconn of
            Just conn -> passPacket conn rpkt
            Nothing -> do
                mq <- lookupRecvQDict initialTable dCID
                case mq of
                    Just q -> writeRecvQ q rpkt
                    Nothing -> return ()
----------------------------------------------------------------
dispatch
    Dispatch{..}
    _
    _
    logAction
    mysock
    peersa
    send'
    bytes
    tim
    (cpkt@(CryptPacket (Short dCID) _), lvl, siz) = do
        mconn <- lookupConnectionDict dstTable dCID
        case mconn of
            -- The size first, so that a packet too small to answer uses
            -- up nothing of the rate.
            Nothing -> case statelessResetSizeFor bytes of
                Nothing -> return ()
                Just rsiz -> do
                    ok <- withinStatelessResetLimit statelessResetRate
                    when ok $ do
                        statelessReset <- makeStatelessReset rsiz $ genStatelessReset dCID
                        send' statelessReset
                        logAction $ "Stateless reset is sent to " <> bhow peersa
            Just conn -> do
                -- Whether the peer has moved is for the receiver to say,
                -- once the packet has decrypted: anyone who has seen the
                -- CID can send one from anywhere.
                let rpkt = mkReceivedPacket cpkt tim siz lvl
                passPacket conn rpkt{rpPeerAddr = Just (mysock, peersa)}
----------------------------------------------------------------
dispatch
    Dispatch{..}
    _
    _
    logAction
    _
    peersa
    _
    _
    tim
    (cpkt@(CryptPacket hdr _crypt), lvl, siz) = do
        let dCID = headerMyCID hdr
        mconn <- lookupConnectionDict dstTable dCID
        case mconn of
            Nothing -> logAction $ "CID no match: " <> bhow dCID <> ", " <> bhow peersa
            Just conn -> do
                -- No new path from here: this packet has not decrypted, and
                -- the peer may not migrate during the handshake anyway
                -- (RFC 9000 Sec 9).
                passPacket conn $ mkReceivedPacket cpkt tim siz lvl

-- | Giving a packet to its connection.  For one that has ended, only its
--   closer is told, which repeats the CONNECTION_CLOSE (RFC 9000 Sec
--   10.2.1).
passPacket :: Connection -> ReceivedPacket -> IO ()
passPacket conn rpkt = do
    alive <- getAlive conn
    if alive
        then writeRecvQ (connRecvQ conn) rpkt
        else atomically $ writeTVar (connLateArrival conn) True

recvServer :: RecvQ -> STM ReceivedPacket
recvServer = readRecvQSTM
