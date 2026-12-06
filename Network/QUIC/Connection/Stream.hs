{-# LANGUAGE BinaryLiterals #-}
{-# LANGUAGE RecordWildCards #-}
{-# LANGUAGE ViewPatterns #-}

module Network.QUIC.Connection.Stream (
    getMyStreamId,
    possibleMyStreams,
    waitMyNewStreamId,
    waitMyNewUniStreamId,
    waitMyNewStreamIdWith,
    waitMyNewUniStreamIdWith,
    setTxMaxStreams,
    setTxUniMaxStreams,
    resetTxMaxStreams,
    resetTxUniMaxStreams,
    checkRxMaxStreams,
    updatePeerStreamId,
    checkStreamIdRoom,
    releasePeerStream,
    setMaxBidiStreams,
    setMaxUniStreams,
) where

import Control.Concurrent.STM
import qualified Control.Exception as E

import Network.QUIC.Connection.Misc
import Network.QUIC.Connection.Timeout
import Network.QUIC.Connection.Types
import Network.QUIC.Connector
import Network.QUIC.Imports
import Network.QUIC.Types

-- | The last stream we opened of the kind 'StreamId' is.
getMyStreamId :: Connection -> StreamId -> IO Int64
getMyStreamId (toSession -> Session{..}) sid = do
    let tvar
            | isUnidirectional sid = myUniStreamId
            | otherwise = myStreamId
    next <- currentStream <$> readTVarIO tvar
    return $ next - 4

possibleMyStreams :: Connection -> IO Int64
possibleMyStreams (toSession -> Session{..}) = do
    Concurrency{..} <- readTVarIO myStreamId
    let StreamIdBase base = maxStreams
    return (base - (currentStream !>>. 2))

waitMyNewStreamId :: Connection -> IO StreamId
waitMyNewStreamId conn@(toSession -> Session{..}) = atomically $ get conn myStreamId

waitMyNewUniStreamId :: Connection -> IO StreamId
waitMyNewUniStreamId conn@(toSession -> Session{..}) = atomically $ get conn myUniStreamId

-- | 'waitMyNewStreamId' which gives up once the 'STM' action succeeds.
waitMyNewStreamIdWith :: Connection -> STM a -> IO (Either a StreamId)
waitMyNewStreamIdWith conn@(toSession -> Session{..}) giveUp =
    atomically $ (Right <$> get conn myStreamId) `orElse` (Left <$> giveUp)

-- | 'waitMyNewUniStreamId' which gives up once the 'STM' action succeeds.
waitMyNewUniStreamIdWith :: Connection -> STM a -> IO (Either a StreamId)
waitMyNewUniStreamIdWith conn@(toSession -> Session{..}) giveUp =
    atomically $ (Right <$> get conn myUniStreamId) `orElse` (Left <$> giveUp)

get :: Connection -> TVar Concurrency -> STM Int64
get conn tvar = do
    checkConnectionEndSTM conn
    conc@Concurrency{..} <- readTVar tvar
    let streamType = currentStream .&. 0b11
        StreamIdBase base = maxStreams
    check (currentStream < base * 4 + streamType)
    let currentStream' = currentStream + 4
    writeTVar tvar conc{currentStream = currentStream'}
    return currentStream

-- From "Peer", but set it to "My".
-- So, using "Tx".
setTxMaxStreams :: Connection -> Int64 -> IO ()
setTxMaxStreams (toSession -> Session{..}) = set myStreamId

setTxUniMaxStreams :: Connection -> Int64 -> IO ()
setTxUniMaxStreams (toSession -> Session{..}) = set myUniStreamId

-- | Setting the limits on the streams I may open even lower: only for
--   0-RTT rejected.
resetTxMaxStreams :: Connection -> Int64 -> IO ()
resetTxMaxStreams (toSession -> Session{..}) = reset myStreamId

resetTxUniMaxStreams :: Connection -> Int64 -> IO ()
resetTxUniMaxStreams (toSession -> Session{..}) = reset myUniStreamId

reset :: TVar Concurrency -> Int64 -> IO ()
reset tvar mx = atomically $ modifyTVar' tvar $ \conc -> conc{maxStreams = StreamIdBase mx}

-- | Raising the limit on the streams I may open.
--
-- A MAX_STREAMS that does not raise it is ignored (RFC 9000, section 4.6).
-- One of them reordered on the way, or retransmitted after a newer one has
-- gone out, would otherwise lower the limit.  @setTxMaxData@ and
-- @setTxMaxStreamData@ guard the limits on data the same way.
set :: TVar Concurrency -> Int64 -> IO ()
set tvar mx = atomically $ modifyTVar' tvar raise
  where
    raise conc@Concurrency{..}
        | fromStreamIdBase maxStreams < mx = conc{maxStreams = StreamIdBase mx}
        | otherwise = conc

updatePeerStreamId :: Connection -> StreamId -> IO ()
updatePeerStreamId conn sid = do
    when
        ( (isClient conn && isServerInitiatedBidirectional sid)
            || (isServer conn && isClientInitiatedBidirectional sid)
        )
        $ do
            atomicModifyIORef'' (peerStreamId (toSession conn)) checkConc
    when
        ( (isClient conn && isServerInitiatedUnidirectional sid)
            || (isServer conn && isClientInitiatedUnidirectional sid)
        )
        $ do
            atomicModifyIORef'' (peerUniStreamId (toSession conn)) checkConc
  where
    checkConc conc@Concurrency{..}
        | currentStream < sid = conc{currentStream = sid}
        | otherwise = conc

checkRxMaxStreams :: Connection -> StreamId -> IO Bool
checkRxMaxStreams conn@(toSession -> Session{..}) sid = do
    Concurrency{..} <- if isClient conn then readForClient else readForServer
    let StreamIdBase base = maxStreams
        ok = sid < base * 4 + streamType
    return ok
  where
    streamType = sid .&. 0b11
    readForClient = case streamType of
        0 -> readTVarIO myStreamId
        1 -> readIORef peerStreamId
        2 -> readTVarIO myUniStreamId
        3 -> readIORef peerUniStreamId
        _ -> E.throwIO MustNotReached
    readForServer = case streamType of
        0 -> readIORef peerStreamId
        1 -> readTVarIO myStreamId
        2 -> readIORef peerUniStreamId
        3 -> readTVarIO myUniStreamId
        _ -> E.throwIO MustNotReached

-- | Counting one of the peer's streams as done with, and answering the new
--   limit for MAX_STREAMS if it is time to announce one.
--
-- The limit is the initial one plus the number of the peer's streams we are
-- done with, so that no more than the initial number are open at once
-- (RFC 9000, section 4.6).  It is announced once it has gone up by half the
-- initial number, rather than for every stream.
--
-- It used to be the highest stream the peer had opened plus the initial
-- number, whenever a stream was closed and the peer was close to its limit.
-- A peer keeping its streams open was then given a whole new window every
-- time we closed one of them, and could keep any number open: one closing a
-- tenth of what it opened held over three thousand open within seconds,
-- against a limit of 64.  The initial number was taken from the limit for
-- bidirectional streams for unidirectional ones too.
checkStreamIdRoom :: Connection -> Direction -> IO (Maybe Int64)
checkStreamIdRoom conn dir = do
    let ref
            | dir == Bidirectional = peerStreamId (toSession conn)
            | otherwise = peerUniStreamId (toSession conn)
    atomicModifyIORef' ref checkConc
  where
    checkConc conc@Concurrency{..} =
        let StreamIdBase base = maxStreams
            closed = closedStreams + 1
            base' = targetStreams + closed
            conc' = conc{closedStreams = closed}
         in if base' - base >= max 1 (targetStreams `div` 2)
                then (conc'{maxStreams = StreamIdBase base'}, Just base')
                else (conc', Nothing)

-- | Counting a stream of the peer's as done with, and announcing a new
--   MAX_STREAMS if that is due.  Nothing for a stream we opened.
releasePeerStream :: Connection -> StreamId -> IO ()
releasePeerStream conn sid
    | peers = do
        mx <- checkStreamIdRoom conn dir
        case mx of
            Nothing -> return ()
            Just nms -> do
                sendFrames conn RTT1Level [MaxStreams dir nms]
                fire conn (Microseconds 50000) $
                    sendFrames conn RTT1Level [MaxStreams dir nms]
    | otherwise = return ()
  where
    peers
        | isClient conn = isServerInitiated sid
        | otherwise = isClientInitiated sid
    dir
        | isUnidirectional sid = Unidirectional
        | otherwise = Bidirectional

-- | Setting how many bidirectional streams the peer may have open at once,
--   'Network.QUIC.Internal.initialMaxStreamsBidi' to begin with.  A larger number is announced
--   at once.  MAX_STREAMS cannot go down (RFC 9000 Sec 4.6), so a smaller
--   one takes effect as the peer's open streams are closed.
setMaxBidiStreams :: Connection -> Int64 -> IO ()
setMaxBidiStreams conn = setMaxStreams conn Bidirectional

-- | 'setMaxBidiStreams' for unidirectional streams.
setMaxUniStreams :: Connection -> Int64 -> IO ()
setMaxUniStreams conn = setMaxStreams conn Unidirectional

setMaxStreams :: Connection -> Direction -> Int64 -> IO ()
setMaxStreams conn dir n0 = do
    mx <- atomicModifyIORef' ref retarget
    case mx of
        Nothing -> return ()
        Just nms -> sendFrames conn RTT1Level [MaxStreams dir nms]
  where
    ref
        | dir == Bidirectional = peerStreamId (toSession conn)
        | otherwise = peerUniStreamId (toSession conn)
    -- RFC 9000 Sec 4.6: no more than 2^60 streams.
    n = max 0 $ min n0 (2 ^ (60 :: Int))
    retarget conc@Concurrency{..} =
        let StreamIdBase base = maxStreams
            base' = min (2 ^ (60 :: Int)) (n + closedStreams)
            conc' = conc{targetStreams = n}
         in if base' > base
                then (conc'{maxStreams = StreamIdBase base'}, Just base')
                else (conc', Nothing)
