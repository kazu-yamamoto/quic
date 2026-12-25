{-# LANGUAGE MultiWayIf #-}
{-# LANGUAGE OverloadedStrings #-}

module Network.QUIC.Closer (closure, tellThenRaise) where

import Control.Concurrent.STM
import Control.Exception qualified as E
import Data.Either (isRight)
import Foreign.Marshal.Alloc
import Foreign.Ptr
import Network.Socket qualified as NS

import Network.QUIC.Common
import Network.QUIC.Config
import Network.QUIC.Connection
import Network.QUIC.Connector
import Network.QUIC.Imports
import Network.QUIC.Logger
import Network.QUIC.Packet
import Network.QUIC.Recovery
import Network.QUIC.Sender
import Network.QUIC.Types

closure :: Connection -> LDCC -> Either E.SomeException a -> IO a
closure conn ldcc (Right x) = do
    mcode <- readIORef $ connNormalClose conn
    closure' conn ldcc $ case mcode of
        Nothing -> ConnectionClose NoError 0 ""
        Just err -> ConnectionCloseApp err ""
    return x
closure conn ldcc (Left se)
    | Just e@(TransportErrorIsSent err desc) <- E.fromException se = do
        closure' conn ldcc $ ConnectionClose err 0 desc
        E.throwIO e
    | Just e@(ApplicationProtocolErrorIsSent err desc) <- E.fromException se = do
        closure' conn ldcc $ ConnectionCloseApp err desc
        E.throwIO e
    | Just (Abort err desc) <- E.fromException se = do
        closure' conn ldcc $ ConnectionCloseApp err desc
        E.throwIO $ ApplicationProtocolErrorIsSent err desc
    | Just (VerNego vers) <- E.fromException se = do
        E.throwIO $ NextVersion vers
    -- Nothing to say: the connection is over for a reason the peer knows at
    -- least as well as we do.  An idle timeout is closed in silence (RFC 9000
    -- Sec 10.1); the rest are the peer having closed, or told us to stop.
    | isOver se = E.throwIO se
    -- Asynchronous, so we are the ones being taken down, as a 'run' cancelled
    -- from outside is.  The peer is told, as for a give-up, unless it ended
    -- the connection first: it was left waiting until its idle timeout.
    | isAsyncException se = do
        cause <- connectionEndCause conn
        unless (maybe False isOver cause) $ do
            mcode <- readIORef $ connNormalClose conn
            closure' conn ldcc $ case mcode of
                Nothing -> ConnectionClose NoError 0 "cancelled"
                Just err -> ConnectionCloseApp err "cancelled"
        E.throwIO se
    -- Anything else went wrong in here.  RFC 9000 Sec 10.2: an endpoint that
    -- ends a connection sends CONNECTION_CLOSE.  Without one the peer is left
    -- talking to a connection that is gone until its own idle timeout, or
    -- until a Stateless Reset reaches it -- which, for a server, is a second
    -- away, since the dispatcher holds a dead connection's IDs that long.
    --
    -- The reason phrase says nothing of what it was.  It goes to the peer,
    -- and what went wrong in here is our business; the debug log has it.
    | otherwise = do
        closure' conn ldcc $ ConnectionClose InternalError 0 "internal error"
        E.throwIO se
  where
    isOver e = case E.fromException e of
        Just (ConnectionIsClosed _) -> True
        Just (ConnectionIsTimeout _) -> True
        Just ConnectionIsReset -> True
        Just (TransportErrorIsReceived _ _) -> True
        Just (ApplicationProtocolErrorIsReceived _ _) -> True
        _ -> False

-- | Telling the peer as soon as the protocol threads fail, while the
--   application may still be unwinding, and rethrowing.  Not when killed:
--   the thread is being taken down, and the end of 'run' tells the peer.
tellThenRaise :: Connection -> LDCC -> IO a -> IO a
tellThenRaise conn ldcc act =
    act `E.catch` \e -> do
        when (isAsyncException e) $ E.throwIO e
        sendFinal conn
        setConnectionClosed conn
        closure conn ldcc (Left e)

-- | Telling the peer the connection is over, once.
--
-- Once, because it is said at the first place that knows: where the protocol
-- threads have finished and the application has not.  What comes here after
-- that is the same ending on its way out, and the peer has heard it.
closure' :: Connection -> LDCC -> Frame -> IO ()
closure' conn ldcc frame = do
    already <- atomicModifyIORef' (connCloseSent conn) $ \b -> (True, b)
    unless already $ closure'' conn ldcc frame

closure'' :: Connection -> LDCC -> Frame -> IO ()
closure'' conn ldcc frame = do
    sock <- getPathSocket conn
    peersa <- peerSockAddr <$> getPathInfo conn
    connected <- getSockConnected conn
    -- send
    let bufsiz = maximumUdpPayloadSize
        lateArrival = do
            readTVar (connLateArrival conn) >>= check
            writeTVar (connLateArrival conn) False
    -- Both buffers are taken before anything that can throw, and one action
    -- frees them.  They used to be taken either side of 'encodeCC' and
    -- 'killReaders' with nothing to free them if those threw, and this runs
    -- on the way out of every connection.
    sendbuf <- mallocBytes bufsiz
    mrecvbuf <-
        if isServer conn
            then return Nothing
            else Just <$> mallocBytes bufsiz `E.onException` free sendbuf
    let freeBufs = do
            free sendbuf
            case mrecvbuf of
                Nothing -> return ()
                Just recvbuf -> free recvbuf
    -- Masked from the preparation's end to the fork, so that the buffers
    -- are freed by this thread or by the closer, never by both.
    E.mask $ \restore -> do
        (pto, send, recvWithin, hook, clos) <- (`E.onException` freeBufs) $ restore $ do
            -- This must be called before freeResourcesin runClient.
            siz <- encodeCC conn sendbuf bufsiz frame
            let send
                    | connected = void $ NS.sendBuf sock sendbuf siz
                    | otherwise = void $ NS.sendBufTo sock sendbuf siz peersa
            -- recv and clos
            killReaders conn -- client only
            let (recvWithin, clos) = case mrecvbuf of
                    Nothing ->
                        -- The server reads its datagrams from a queue, not from
                        -- a socket: the deadline is waited for beside it.
                        -- Once the connection has ended, the dispatcher only
                        -- tells that one has come.
                        ( \(Microseconds us) -> do
                            expired <- registerDelay $ toDelay (Microseconds us)
                            atomically $
                                (True <$ connRecv conn)
                                    `orElse` (True <$ lateArrival)
                                    `orElse` (False <$ (readTVar expired >>= check))
                        , return ()
                        )
                    Just recvbuf ->
                        -- The deadline is waited for beside the receive rather
                        -- than thrown at it: an asynchronous exception does not
                        -- reach a thread blocked in a socket call on Windows.
                        -- Nothing is abandoned, so nothing has to be closed to
                        -- end it either.
                        let recv' (Microseconds us) = do
                                expired <- registerDelay $ toDelay (Microseconds us)
                                let giveUp = check =<< readTVar expired
                                    again = recv' (Microseconds us)
                                if connected
                                    then isRight <$> NS.recvBufWith sock recvbuf bufsiz giveUp
                                    else do
                                        r <- NS.recvBufFromWith sock recvbuf bufsiz giveUp
                                        case r of
                                            Left () -> return False
                                            Right (_, sa)
                                                | sa /= peersa -> again
                                                | otherwise -> return True
                            -- 'killReaders' above has seen the readers out,
                            -- and this runs on the way out of the closer, the
                            -- last thread to send or receive on it: @close(2)@
                            -- is enough.
                            clos' = do
                                NS.unsafeClose sock
                                -- This is just in case.
                                getSocket conn >>= NS.unsafeClose
                         in (recv', clos')
            -- hook
            let hook = onCloseCompleted $ connHooks conn
            pto <- getPTO ldcc
            -- The first one goes out here, in the thread that is ending the
            -- connection, rather than in the closer below: a server that is
            -- stopping lets go of its sockets as soon as its connections have
            -- ended, and a CONNECTION_CLOSE still waiting its turn on a thread
            -- of its own misses them.  The closer repeats it for a peer that
            -- did not hear it, which is what it is for.  It failing would
            -- replace why the connection ended, and leak what is freed below.
            sendOrLose conn send
            return (pto, send, recvWithin, hook, clos)
        -- The socket is not left owned by a closer which was never forked.
        -- It outlives the connection, for 3 PTO at most.
        writeIORef (connCloserOwnsSocket conn) True
        forkCloser <- readIORef $ connForkCloser conn
        -- 3 PTO, and a margin.
        forkCloser
            (5 * pto)
            ( do
                labelMe "QUIC closer"
                e <- E.try $ restore $ closer conn pto send recvWithin hook
                case e of
                    -- Whoever stops the closer, as 'waitClosers' does, is told.
                    Left e'
                        | isAsyncException e' -> E.throwIO e'
                        | otherwise -> connDebugLog conn $ "closure' " <> bhow (e' :: E.SomeException)
                    Right _ -> return ()
            )
            (freeBufs >> clos)

-- | The datagram telling the peer.  Until the handshake is over, the peer
--   may not have the keys of the level we are at, and is told in Initial too.
encodeCC :: Connection -> Buffer -> BufferSize -> Frame -> IO Int
encodeCC conn sendbuf bufsiz frame = do
    lvl <- getEncryptionLevel conn
    let lvls = case lvl of
            RTT1Level -> [RTT1Level]
            HandshakeLevel -> [InitialLevel, HandshakeLevel]
            _ -> [InitialLevel]
    pkts <- encode Nothing lvls
    let siz = total pkts
        hasInitial = InitialLevel `elem` map fst pkts
    -- RFC 9000 Sec 14.1: a client expands what carries an Initial packet,
    -- or the server discards it.
    if isClient conn && hasInitial && siz < defaultQUICPacketSize
        then total <$> encode (Just defaultQUICPacketSize) (map fst pkts)
        else return siz
  where
    total = sum . map snd
    -- The packets there were keys for, one after the other, with their
    -- sizes.  The last is expanded so that they take the size, if given.
    encode mtotal = go 0
      where
        go _ [] = return []
        go off (lvl : lvls) = do
            let mlen
                    | null lvls = subtract off <$> mtotal
                    | otherwise = Nothing
            siz <- encCC (sendbuf `plusPtr` off) (bufsiz - off) lvl mlen
            if siz > 0
                then ((lvl, siz) :) <$> go (off + siz) lvls
                else go off lvls
    encCC buf len lvl mlen = do
        header <- mkHeader conn lvl
        mypn <- nextPacketNumber conn
        let plain = Plain (Flags 0) mypn [closeFrameFor lvl frame] 0
            ppkt = PlainPacket header plain
        siz <- fst <$> encodePlainPacket conn (SizedBuffer buf len) ppkt mlen
        when (siz > 0) $ getTimeMicrosecond >>= qlogSent conn ppkt
        return siz

-- | RFC 9000 Sec 10.2.3: what the application says is not for Initial and
--   Handshake packets, which carry a CONNECTION_CLOSE of type 0x1c instead.
closeFrameFor :: EncryptionLevel -> Frame -> Frame
closeFrameFor lvl ConnectionCloseApp{}
    | lvl `elem` [InitialLevel, HandshakeLevel] =
        ConnectionClose ApplicationError 0 ""
closeFrameFor _ frame = frame

-- | Repeating CONNECTION_CLOSE for a peer that is still heard, at most once
--   a PTO (RFC 9000 Sec 10.2.1), for 3 PTO.  Once the peer is silent for
--   half a PTO, one that is to close its socket ends earlier, as Sec 10.2
--   allows: a client, and a server told to stop.
--
-- The fourth argument receives a datagram within the given time,
-- answering 'False' if none came.
closer
    :: Connection
    -> Microseconds
    -> IO ()
    -> (Microseconds -> IO Bool)
    -> IO ()
    -> IO ()
closer conn (Microseconds pto) send recvWithin hook = do
    labelMe "QUIC closer"
    begun <- getTimeMicrosecond
    let loop = do
            send
            getTimeMicrosecond >>= discard
            listen
        listen = do
            Microseconds elapsed <- getElapsedTimeMicrosecond begun
            let left = 3 * pto - elapsed
            got <- receive $ min left (pto !>>. 1)
            closing <- closingSocket
            if
                | got -> loop
                | left <= 0 || closing -> hook
                | otherwise -> listen
    loop
  where
    -- What comes within a PTO of the last one is not answered.
    discard sent = do
        Microseconds elapsed <- getElapsedTimeMicrosecond sent
        got <- receive $ pto - elapsed
        when got $ discard sent
    receive us
        | us > 0 = recvWithin $ Microseconds us
        | otherwise = return False
    closingSocket
        | isClient conn = return True
        | otherwise =
            atomically $ (True <$ waitServerStoppingSTM conn) `orElse` return False
