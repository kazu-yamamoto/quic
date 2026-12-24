module Network.QUIC.Connection.Queue where

import Control.Concurrent.STM
import Control.Monad (void, when)

import Network.QUIC.Connection.Types
import Network.QUIC.Recovery (StreamResets)
import Network.QUIC.Stream
import Network.QUIC.Types

----------------------------------------------------------------

takeInput :: Connection -> IO Input
takeInput = atomically . takeInputSTM

takeInputSTM :: Connection -> STM Input
takeInputSTM conn = readTQueue (inputQ conn) `orElse` waitFinishedSTM conn

-- | Waiting until 'Network.QUIC.acceptStream' would not block: a stream
--   the peer opened is waiting, or the connection has ended.
--
--   @since 0.3.25
waitAcceptableSTM :: Connection -> STM ()
waitAcceptableSTM conn =
    void (peekTQueue $ inputQ conn) `orElse` connectionEndedSTM conn

putInput :: Connection -> Input -> IO ()
putInput conn inp = atomically $ writeTQueue (inputQ conn) inp

----------------------------------------------------------------

takeCrypto :: Connection -> IO Crypto
takeCrypto = atomically . takeCryptoSTM

takeCryptoSTM :: Connection -> STM Crypto
takeCryptoSTM conn = readTQueue (cryptoQ conn)

putCrypto :: Connection -> Crypto -> IO ()
putCrypto conn inp = atomically $ writeTQueue (cryptoQ conn) inp

isEmptyCryptoSTM :: Connection -> STM Bool
isEmptyCryptoSTM conn = isEmptyTQueue $ cryptoQ conn

----------------------------------------------------------------

takeOutputSTM :: Connection -> STM Output
takeOutputSTM conn = do
    out <- readTQueue (outputQ conn)
    modifyTVar' (queuedControls conn) (subtract $ countControls out)
    return out

tryTakeOutput :: Connection -> IO (Maybe Output)
tryTakeOutput conn = atomically $ do
    mout <- tryReadTQueue (outputQ conn)
    case mout of
        Nothing -> return ()
        Just out -> modifyTVar' (queuedControls conn) (subtract $ countControls out)
    return mout

tryPeekOutput :: Connection -> IO (Maybe Output)
tryPeekOutput conn = atomically $ tryPeekTQueue (outputQ conn)

putOutput :: Connection -> Output -> IO ()
putOutput conn out = atomically $ do
    writeTQueue (outputQ conn) out
    modifyTVar' (queuedControls conn) (+ countControls out)

-- | Control frames waiting for the sender, which a peer that keeps the
--   congestion window shut can make us pile up (CVE-2024-22189).
getQueuedControls :: Connection -> IO Int
getQueuedControls conn = readTVarIO $ queuedControls conn

isEmptyOutputSTM :: Connection -> STM Bool
isEmptyOutputSTM conn = isEmptyTQueue $ outputQ conn

-- | Taking the oldest path probe, wherever it is in the queue: it is not to
--   wait for what is before it.
takePathProbeSTM :: Connection -> STM Output
takePathProbeSTM conn = do
    outs <- flushTQueue (outputQ conn)
    case break isProbe outs of
        (before, out : after) -> do
            mapM_ (writeTQueue (outputQ conn)) $ before ++ after
            modifyTVar' (queuedControls conn) (subtract $ countControls out)
            return out
        _ -> retry
  where
    isProbe OutPathProbe{} = True
    isProbe _ = False

-- | Take the oldest queued retransmission at this level, leaving the rest of
-- the queue in order.
--
-- A PTO probe may be sent past a full congestion window, and this is how it
-- reaches the packet that needs sending.  Once a packet has been declared
-- lost it is no longer in the sent-packet database, so 'releaseOldest' cannot
-- find it; it is here, waiting for a window that may not open until it has
-- gone out.
takeRetransSTM
    :: Connection -> EncryptionLevel -> STM (Maybe (PlainPacket, StreamResets))
takeRetransSTM conn lvl = do
    outs <- flushTQueue (outputQ conn)
    let (found, rest) = pick outs
    mapM_ (writeTQueue (outputQ conn)) rest
    case found of
        Nothing -> return ()
        Just (ppkt, resets) ->
            modifyTVar' (queuedControls conn) $
                subtract $
                    countControls $
                        OutRetrans ppkt resets
    return found
  where
    pick [] = (Nothing, [])
    pick (o@(OutRetrans ppkt@(PlainPacket hdr _) resets) : os)
        | levelOf hdr == lvl = (Just (ppkt, resets), os)
        | otherwise = let (f, r) = pick os in (f, o : r)
    pick (o : os) = let (f, r) = pick os in (f, o : r)
    levelOf hdr
        | l == RTT0Level = RTT1Level
        | otherwise = l
      where
        l = packetEncryptionLevel hdr

----------------------------------------------------------------

takeSendStreamQ :: Connection -> IO TxStreamData
takeSendStreamQ = atomically . takeSendStreamQSTM

takeSendStreamQSTM :: Connection -> STM TxStreamData
takeSendStreamQSTM conn = do
    x <- readTQueue $ sharedSendStreamQ $ shared conn
    addSendStreamQBytes conn $ negate $ queuedLength x
    return x

tryPeekSendStreamQ :: Connection -> IO (Maybe TxStreamData)
tryPeekSendStreamQ conn = atomically $ tryPeekTQueue $ sharedSendStreamQ $ shared conn

-- | Putting back, in place of what was taken, the part of it that did
--   not fit: it stays ahead of what the stream queued after it.
replaceSendStreamQ :: Connection -> TxStreamData -> IO ()
replaceSendStreamQ conn rest = atomically $ do
    let q = sharedSendStreamQ $ shared conn
    x <- readTQueue q
    unGetTQueue q rest
    addSendStreamQBytes conn $ queuedLength rest - queuedLength x

putSendStreamQSTM :: Connection -> TxStreamData -> STM ()
putSendStreamQSTM conn x = do
    writeTQueue (sharedSendStreamQ $ shared conn) x
    addSendStreamQBytes conn $ queuedLength x

putSendStreamQ :: Connection -> TxStreamData -> IO ()
putSendStreamQ conn = atomically . putSendStreamQSTM conn

queuedLength :: TxStreamData -> Int
queuedLength (TxStreamData _ _ _ len _) = len

addSendStreamQBytes :: Connection -> Int -> STM ()
addSendStreamQBytes conn diff = when (diff /= 0) $ do
    n <- (+ diff) <$> readTVar bytes
    writeTVar bytes n
    full <- readTVar isFull
    let full'
            | full = n > maxSendStreamQBytes `div` 2
            | otherwise = n >= maxSendStreamQBytes
    when (full' /= full) $ writeTVar isFull full'
  where
    bytes = sharedSendStreamQBytes $ shared conn
    isFull = sharedSendStreamQFull $ shared conn

-- | Waiting until more stream data may be queued.
waitSendStreamQSTM :: Connection -> STM ()
waitSendStreamQSTM conn = readTVar (sharedSendStreamQFull $ shared conn) >>= check . not

isEmptyStreamSTM :: Connection -> STM Bool
isEmptyStreamSTM conn = isEmptyTQueue $ sharedSendStreamQ $ shared conn
