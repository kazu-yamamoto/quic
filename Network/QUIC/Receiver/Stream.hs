{-# LANGUAGE OverloadedStrings #-}

-- | The frames of the stream layer, which QUIC and QMux share: the
--   transport checks where a frame may come before handing it here.
module Network.QUIC.Receiver.Stream (
    streamFrameName,
    processStreamFrame,
) where

import qualified Data.ByteString as BS

import Network.QUIC.Config
import Network.QUIC.Connection
import Network.QUIC.Connector
import Network.QUIC.Imports
import Network.QUIC.Stream
import Network.QUIC.Types as QUIC

-- | The name of a frame of the stream layer, or 'Nothing' for any other.
streamFrameName :: Frame -> Maybe ReasonPhrase
streamFrameName ResetStream{} = Just "RESET_STREAM"
streamFrameName StopSending{} = Just "STOP_SENDING"
streamFrameName StreamF{} = Just "STREAM"
streamFrameName MaxData{} = Just "MAX_DATA"
streamFrameName MaxStreamData{} = Just "MAX_STREAM_DATA"
streamFrameName MaxStreams{} = Just "MAX_STREAMS"
streamFrameName DataBlocked{} = Just "DATA_BLOCKED"
streamFrameName StreamDataBlocked{} = Just "STREAM_DATA_BLOCKED"
streamFrameName StreamsBlocked{} = Just "STREAMS_BLOCKED"
streamFrameName _ = Nothing

processStreamFrame :: Connection -> Frame -> IO ()
processStreamFrame conn (ResetStream sid aerr finlen) = do
    when (isSendOnly conn sid) $
        closeConnection conn StreamStateError "Received in a send-only stream"
    updatePeerStreamId conn sid
    -- FLOW CONTROL: MAX_STREAMS: recv: rejecting if over my limit
    ok <- checkRxMaxStreams conn sid
    unless ok $ closeConnection conn StreamLimitError "stream id is too large"
    -- RFC 9000 Sec 3.2: "The receiving part of a stream initiated by a peer
    -- ... is created when the first STREAM, STREAM_DATA_BLOCKED, or
    -- RESET_STREAM frame is received for that stream."  Only a STREAM frame
    -- created it here, and a RESET_STREAM that arrived before one was
    -- dropped without a word.
    --
    -- It arrives first whenever the peer resets a stream it has just sent
    -- on: the sender empties the queue the RESET_STREAM is on before the one
    -- the data is on, so the reset overtakes it.  The peer's application had
    -- then said its piece and been ignored, and ours waited on 'recvStream'
    -- for a stream that would never end, until the idle timeout.
    --
    -- FLOW CONTROL: MAX_DATA: recv: what the final size takes the stream
    -- past will never arrive, and nobody will read it, so it is given back
    -- at once.  Left to the close, a peer resetting streams the application
    -- is slow to close is kept waiting.
    a <- noteRxArrival conn sid finlen True True
    case a of
        ArrivedLive strm r -> reset (Just strm) strm r
        -- As for a STREAM frame arriving for a stream the application has
        -- closed: this says where the stream ends, so what the peer spent on
        -- it is known in full and owed in full.
        ArrivedDeparted r -> do
            onResetStreamReceived2 (connHooks conn) Nothing aerr finlen
            creditDeparted conn sid r
        ArrivedNowhere -> do
            guardStream conn sid Nothing
            -- 'openStream' answers Nothing for a stream that has been closed
            -- since, so a late copy does not open one anew.
            mstrm <- openStream conn sid
            case mstrm of
                Nothing -> onResetStreamReceived2 (connHooks conn) Nothing aerr finlen
                Just strm -> do
                    r <- noteRxFinalSize strm finlen
                    case r of
                        Right n -> addRxCredited strm n
                        Left _ -> return ()
                    reset Nothing strm r
  where
    reset found strm r = do
        onResetStreamReceived2 (connHooks conn) (Just strm) aerr finlen
        -- FLOW CONTROL: MAX_STREAM_DATA: recv: rejecting if over my limit.
        -- The final size is what the peer spent on the stream, and it was
        -- taken however far past the stream's limit it was.
        lim <- getRxMaxStreamData strm
        when (finlen > lim) $
            closeConnection conn FlowControlError "Flow control error for stream"
        -- RFC 9000 Sec 4.5, as for a STREAM frame that ends the stream.
        countedRx conn r >>= giveBack conn
        -- After the two checks above, not before: the application has no
        -- business serving a stream the frame that opened it is about to
        -- close the connection over.  As for a STREAM frame (#131).
        deliverStream conn found strm
        onResetStreamReceived (connHooks conn) strm aerr
        -- Before the pseudo FIN below, so that whoever reads it can
        -- tell it was not a real one.
        setResetReceived strm aerr
        -- RESET_STREAM ends the peer's sending part alone
        -- (RFC 9000, section 3.2).  Our own sending part is untouched,
        -- so that a reply to what the peer sent before the reset can
        -- still go out.  It used to be closed here as well, and
        -- 'sendStream' then threw StreamIsClosed.
        setRxStreamClosed strm
        delStream conn strm
processStreamFrame conn (StopSending sid err) = do
    when (isReceiveOnly conn sid) $
        closeConnection conn StreamStateError "Receive-only stream"
    mstrm <- findStream conn sid
    case mstrm of
        Nothing -> streamNotCreatedYet conn sid "No such stream for STOP_SENDING"
        Just strm -> do
            -- Once per stream, however often the peer asks: a reset sending
            -- part has said all it will (RFC 9000, section 3.5).
            reset <- isTxStreamReset strm
            unless reset $ do
                -- No more STREAM frames may go out on it.  Without this,
                -- 'sendStream' went on working after the RESET_STREAM.
                finalSize <- resetTxStream strm
                sendFrames conn RTT1Level [ResetStream sid err finalSize]
processStreamFrame conn (StreamF sid off dats fin)
    -- An empty frame without FIN says nothing: the stream is not opened.
    | BS.null dat && not fin = do
        -- FLOW CONTROL: MAX_STREAMS: recv: rejecting if over my limit
        ok <- checkRxMaxStreams conn sid
        unless ok $ closeConnection conn StreamLimitError "stream id is too large"
        when (isSendOnly conn sid) $
            closeConnection conn StreamStateError "send-only stream"
        mstrm <- findStream conn sid
        guardStream conn sid mstrm
    | otherwise = do
        when (off == 0) $ updatePeerStreamId conn sid
        -- FLOW CONTROL: MAX_STREAMS: recv: rejecting if over my limit
        ok <- checkRxMaxStreams conn sid
        unless ok $ closeConnection conn StreamLimitError "stream id is too large"
        when (isSendOnly conn sid) $
            closeConnection conn StreamStateError "send-only stream"
        receiveStreamFrame conn sid off dat fin
  where
    -- One piece as decoded.
    dat = BS.concat dats
processStreamFrame conn (MaxData n) = do
    setTxMaxData conn n
processStreamFrame conn (MaxStreamData sid n) = do
    when (isReceiveOnly conn sid) $
        closeConnection conn StreamStateError "Receive-only stream"
    mstrm <- findStream conn sid
    case mstrm of
        Nothing -> streamNotCreatedYet conn sid "No such stream for MAX_STREAM_DATA"
        Just strm -> setTxMaxStreamData strm n
processStreamFrame conn (MaxStreams dir n) = do
    when (n > 2 ^ (60 :: Int)) $
        closeConnection conn FrameEncodingError "Too large MAX_STREAMS"
    if dir == Bidirectional
        then setTxMaxStreams conn n
        else setTxUniMaxStreams conn n
processStreamFrame _ DataBlocked{} = return ()
processStreamFrame conn (StreamDataBlocked sid _) = do
    when (isSendOnly conn sid) $
        closeConnection conn StreamStateError "Received in a send-only stream"
    updatePeerStreamId conn sid
    -- FLOW CONTROL: MAX_STREAMS: recv: rejecting if over my limit
    ok <- checkRxMaxStreams conn sid
    unless ok $ closeConnection conn StreamLimitError "stream id is too large"
    mstrm0 <- findStream conn sid
    guardStream conn sid mstrm0
    -- RFC 9000 Sec 3.2: the receiving part of a stream the peer opened is
    -- created by the first STREAM, STREAM_DATA_BLOCKED or RESET_STREAM frame
    -- for it.  #129 did the last of the three; this is the other.  The peer
    -- has nothing it can send on the stream and is saying so, which is a
    -- thing to hear only when we have told it nothing may be sent -- an
    -- initial_max_stream_data of zero for that kind of stream.
    mstrm <- maybe (openStream conn sid) (return . Just) mstrm0
    case mstrm of
        Nothing -> return ()
        Just strm -> deliverStream conn mstrm0 strm
processStreamFrame conn (StreamsBlocked _dir n) = do
    when (n > 2 ^ (60 :: Int)) $
        closeConnection conn FrameEncodingError "Too large STREAMS_BLOCKED"
processStreamFrame conn _ =
    closeConnection conn ProtocolViolation "Frame is not allowed"

----------------------------------------------------------------

isSendOnly :: Connection -> StreamId -> Bool
isSendOnly conn sid
    | isClient conn = isClientInitiatedUnidirectional sid
    | otherwise = isServerInitiatedUnidirectional sid

isReceiveOnly :: Connection -> StreamId -> Bool
isReceiveOnly conn sid
    | isClient conn = isServerInitiatedUnidirectional sid
    | otherwise = isClientInitiatedUnidirectional sid

isInitiated :: Connection -> StreamId -> Bool
isInitiated conn sid
    | isClient conn = isClientInitiated sid
    | otherwise = isServerInitiated sid

-- | Closing the connection over a final size that does not hold together
--   (RFC 9000 Sec 4.5).
closeOverFinalSize :: Connection -> FinalSizeProblem -> IO ()
closeOverFinalSize conn problem =
    closeConnection conn FinalSizeError $ reason problem
  where
    reason FinalSizeChanged = "a final size that is not the one already known"
    reason FinalSizeTooSmall = "a final size below what the stream has reached"
    reason DataPastFinalSize = "stream data beyond the final size"

guardStream :: Connection -> StreamId -> Maybe Stream -> IO ()
guardStream conn sid Nothing =
    streamNotCreatedYet
        conn
        sid
        ( "a locally-initiated stream that has not yet been created, sid = "
            <> shortpack (show sid)
        )
guardStream _ _ _ = return ()

streamNotCreatedYet :: Connection -> StreamId -> ReasonPhrase -> IO ()
streamNotCreatedYet conn sid emsg
    | isInitiated conn sid = do
        curSid <- getMyStreamId conn sid
        when (sid > curSid) $
            closeConnection conn StreamStateError emsg
streamNotCreatedYet _ _ _ = return ()

-- | Opening a stream for a frame that found none, unless the stream was open
--   once and has been closed since.  'guardStream' has already refused one of
--   ours that we have not created yet.
--
-- The application is not given the stream here; 'deliverStream' does that,
-- once the frame that opened it has been looked over.  Handed the stream
-- first, the application could answer on it in the moment before a first
-- STREAM frame past the flow control limit closed the connection.  An HTTP/3
-- server did: it sent a response on a stream the peer had never opened, and
-- the peer called that a STREAM_STATE_ERROR, as RFC 9000 Sec 19.8 says to,
-- before our own FLOW_CONTROL_ERROR had reached it.
openStream :: Connection -> StreamId -> IO (Maybe Stream)
openStream conn sid
    | isInitiated conn sid = return Nothing
    | otherwise = do
        new <- claimPeerStream conn sid
        if new then Just <$> addStream conn sid else return Nothing

-- | Handing a stream the peer opened to the application, if it is new to us.
deliverStream :: Connection -> Maybe Stream -> Stream -> IO ()
deliverStream conn found strm =
    when (isNothing found) $ putInput conn $ InpStream strm

-- | Counting as received what a frame took a stream past what had been
--   seen of it, and refusing it if that is past the connection's limit.
--
-- RFC 9000 Sec 4.1 has the octets received be "the sum of the largest
-- received offsets on all streams", which is what the peer counts as spent.
-- They were the octets reassembled instead, so a stream's gaps -- what the
-- peer sent and we never saw -- were counted by nobody, and a peer could go
-- past its limit by them unnoticed.
countedRx :: Connection -> Either FinalSizeProblem Int64 -> IO Int64
countedRx conn r = case r of
    Left problem -> do
        closeOverFinalSize conn problem
        return 0 -- not reached: closeConnection throws
    Right n -> do
        -- FLOW CONTROL: MAX_DATA: recv: rejecting if over my limit
        when (n > 0) $ do
            ok <- checkRxMaxData conn n
            unless ok $
                closeConnection conn FlowControlError "Flow control error for connection"
        return n

-- | Counting octets nobody will read as consumed, and announcing a new
--   MAX_DATA if that is due.
giveBack :: Connection -> Int64 -> IO ()
giveBack conn n = when (n > 0) $ do
    mx <- updateFlowRx conn n
    case mx of
        Nothing -> return ()
        Just newMax -> do
            sendFrames conn RTT1Level [MaxData newMax]
            fire conn (Microseconds 50000) $ sendFrames conn RTT1Level [MaxData newMax]

-- | A frame for a stream the application has closed: counted as received
--   and, since nobody will read it, as consumed, and the stream given back
--   to the peer's limit once it has ended.
creditDeparted
    :: Connection
    -> StreamId
    -> Either (TransportError, ReasonPhrase) (Int64, Bool)
    -> IO ()
creditDeparted conn sid r =
    case r of
        Left (err, why) -> closeConnection conn err why
        Right (n, done) -> do
            -- FLOW CONTROL: MAX_DATA: recv: rejecting if over my limit
            when (n > 0) $ do
                ok <- checkRxMaxData conn n
                unless ok $
                    closeConnection conn FlowControlError "Flow control error for connection"
            giveBack conn n
            when done $ releasePeerStream conn sid

-- | A STREAM frame whose stream id has been looked over.
receiveStreamFrame
    :: Connection -> StreamId -> Offset -> ByteString -> Bool -> IO ()
receiveStreamFrame conn sid off dat fin = do
    -- FLOW CONTROL: MAX_DATA: recv: counted by how far it takes the stream,
    -- before the reassembly drops what it has seen already.
    a <- noteRxArrival conn sid end fin False
    case a of
        ArrivedLive strm r -> take' (Just strm) strm r
        -- The stream is closed and the data goes nowhere, but the peer spent
        -- its connection window on it and is owed that back.
        ArrivedDeparted r -> creditDeparted conn sid r
        ArrivedNowhere -> do
            guardStream conn sid Nothing
            -- Nothing when the stream has been closed.  What arrives for it
            -- now is a copy of something already received, sent again
            -- because our acknowledgement crossed it.  Opening the stream
            -- anew would hold the copy to the initial window and call it a
            -- flow control error.
            mstrm <- openStream conn sid
            case mstrm of
                Nothing -> return ()
                Just strm -> noteRxFrame strm end fin >>= take' Nothing strm
  where
    len = BS.length dat
    end = off + fromIntegral len
    take' found strm r = do
        -- RFC 9000 Sec 4.5: where the stream ends, once said, cannot be
        -- said differently, and nothing may arrive past it.
        _ <- countedRx conn r
        fc <- putRxStreamData strm $ RxStreamData dat off len fin
        case fc of
            -- FLOW CONTROL: MAX_STREAM_DATA: recv: rejecting if over my limit
            OverLimit ->
                closeConnection conn FlowControlError "Flow control error for stream"
            -- Not a flow control error: the peer is inside its window, it is
            -- just spending it in more pieces than we will hold.  Rate
            -- control answers with InternalError too.
            TooFragmented ->
                closeConnection conn QUIC.InternalError "Too many stream fragments"
            Duplicated -> return ()
            Reassembled _ -> return ()
        deliverStream conn found strm
