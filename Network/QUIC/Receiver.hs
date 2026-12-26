{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RecordWildCards #-}

module Network.QUIC.Receiver (
    receiver,
    receiverWith,
    processFrame,
    processReceivedPacket,
    processReceivedPacketHandshake,
) where

import Control.Concurrent.STM (
    TVar,
    atomically,
    newTVarIO,
    orElse,
    readTVar,
    registerDelay,
    retry,
    writeTVar,
 )
import Control.Exception qualified as E
import Control.Monad.STM qualified as STM
import Data.ByteString qualified as BS
import Network.Socket (SockAddr, Socket)
import Network.TLS (AlertDescription (..))
import System.Log.FastLogger
import System.Watchdog (timedOutSTM)

import Network.QUIC.Config
import Network.QUIC.Connection
import Network.QUIC.Connector
import Network.QUIC.Crypto
import Network.QUIC.Exception
import Network.QUIC.Imports
import Network.QUIC.Info
import Network.QUIC.Logger
import Network.QUIC.Packet
import Network.QUIC.Parameters
import Network.QUIC.Qlog
import Network.QUIC.Recovery
import Network.QUIC.Stream
import Network.QUIC.Types as QUIC

receiver :: Connection -> IO ()
receiver conn = do
    -- A server's handshake has 'handshakeTimeout', however busy the peer.
    hsExpired <-
        if isServer conn
            then
                let Microseconds us = milliToMicro handshakeTimeout
                 in registerDelay (fromIntegral us)
            else newTVarIO False
    receiverWith conn hsExpired

-- | 'receiver' whose handshake times out once the variable is 'True'.
receiverWith :: Connection -> TVar Bool -> IO ()
receiverWith conn hsExpired = handleLogT logAction body
  where
    body = loopHandshake
    -- 'Nothing' once another thread has ended the connection.
    recvTimeout inHandshake = do
        -- The idle timer is the connection's watchdog, waited for beside
        -- the packet.
        -- The handshake's deadline comes before the packet: a peer that
        -- keeps the queue full would otherwise never meet it.
        got <-
            atomically $
                (Ended <$ connectionEndedSTM conn)
                    `orElse` handshakeOver inHandshake
                    `orElse` (Got <$> connRecv conn)
                    `orElse` (Expired <$ timedOutSTM (connIdle conn))
        case got of
            HandshakeExpired -> do
                qlogDebug conn $ Debug "handshake timeout"
                writeIORef (connCloseSent conn) True
                E.throwIO $ ConnectionIsTimeout "Server handshake"
            Expired -> do
                qlogDebug conn $ Debug "recv timeout"
                -- RFC 9000 Sec 10.1: closed silently, with no
                -- CONNECTION_CLOSE.
                writeIORef (connCloseSent conn) True
                -- Nothing waited on the peer: the connection was merely
                -- unused, and it ends as one closed with no error does.
                inProgress <- workInProgress conn
                if inProgress
                    then do
                        st <- getConnectionState conn
                        let msg0
                                | isClient conn = "Client"
                                | otherwise = "Server"
                        E.throwIO $ ConnectionIsTimeout $ msg0 ++ " " ++ show st
                    else E.throwIO $ ConnectionIsClosed "idle timeout"
            Got x -> return $ Just x
            _ -> return Nothing
    -- Not once the handshake is over: this loop learns that only from the
    -- next packet, which an idle peer may not send.
    handshakeOver inHandshake
        | inHandshake = do
            readTVar hsExpired >>= STM.check
            st <- readTVar $ connectionState $ connState conn
            STM.check $ st < Established
            return HandshakeExpired
        | otherwise = retry
    -- RFC 9000 Sec 10.1: the timer restarts on a packet received and
    -- processed successfully, and on the first ack-eliciting packet sent
    -- after that.  A packet that does not decrypt restarts nothing.
    processed ok = when ok $ atomically $ do
        writeTVar (connAckElicitingSent conn) False
        touchIdle conn
    loopHandshake = do
        mrpkt <- recvTimeout True
        -- Not 'forM_', which would leave each loop a frame to return to.
        case mrpkt of
            Nothing -> return ()
            Just rpkt -> do
                processReceivedPacketHandshake'' conn rpkt >>= processed
                established <- isConnectionEstablished conn
                if established then loopEstablished else loopHandshake
    loopEstablished = do
        mrpkt <- recvTimeout False
        case mrpkt of
            Nothing -> return ()
            Just rpkt -> do
                let CryptPacket hdr _ = rpCryptPacket rpkt
                    cid = headerMyCID hdr
                -- Before 'setMyCID' below, which makes it the one in use.
                cidChanged <- (/= cid) <$> getMyCID conn
                included <- myCIDsInclude conn cid
                case included of
                    Just nseq -> do
                        -- RFC 9000 Sec 5.1.1: If an endpoint provided fewer
                        -- connection IDs than the peer's
                        -- active_connection_id_limit, it MAY supply a new
                        -- connection ID when it receives a packet with a
                        -- previously unused connection ID.
                        shouldUpdate <- shouldUpdateMyCID conn nseq
                        capOK <- checkPeerCIDCapacity conn
                        when (shouldUpdate && capOK) $ do
                            setMyCID conn cid
                            cidInfo <- getNewMyCID conn
                            when (isServer conn) $ do
                                register <- getRegister conn
                                register (cidInfoCID cidInfo) conn
                            sent <- readIORef (sentRetirePriorTo conn)
                            writeIORef (sentRetirePriorTo conn) False
                            unless sent $
                                sendFrames conn RTT1Level [NewConnectionID cidInfo 0]
                        processReceivedPacket' conn (Just cidChanged) rpkt >>= processed
                        shouldUpdatePeer <-
                            if shouldUpdate
                                then shouldUpdatePeerCID conn
                                else return False
                        when shouldUpdatePeer $ choosePeerCIDForPrivacy conn
                    _ -> do
                        qlogDropped conn (hdr, "unknown_connection_id" :: String)
                        connDebugLog conn $ bhow cid <> " is unknown"
                loopEstablished
    logAction msg = connDebugLog conn ("debug: receiver: " <> msg)

data Got = Got ReceivedPacket | Expired | HandshakeExpired | Ended

processReceivedPacketHandshake :: Connection -> ReceivedPacket -> IO ()
processReceivedPacketHandshake conn = void . processReceivedPacketHandshake'' conn

-- | 'True' if the packet decrypted and was processed.
processReceivedPacketHandshake'' :: Connection -> ReceivedPacket -> IO Bool
processReceivedPacketHandshake'' conn rpkt
    | serverZeroRTT conn rpkt = dropServerZeroRTT conn rpkt >> return False
    | otherwise = processReceivedPacketHandshake' conn rpkt

processReceivedPacketHandshake' :: Connection -> ReceivedPacket -> IO Bool
processReceivedPacketHandshake' conn rpkt = do
    let CryptPacket hdr crypt = rpCryptPacket rpkt
        lvl = rpEncryptionLevel rpkt
    mx <- waitWithin (Microseconds 10000) $ waitEncryptionLevelSTM conn lvl
    case mx of
        Nothing -> do
            kept <- putOffCrypto conn lvl rpkt
            unless kept $ qlogDropped conn (hdr, "too_many_pending" :: String)
            when (isClient conn) $ do
                lvl' <- getEncryptionLevel conn
                speedup (connLDCC conn) lvl' ("not decryptable: " <> toLogStr (show lvl))
            return False
        -- RFC 9000 Sec 7.2 and RFC 9001 Sec 4.9.1: what a packet tells us of
        -- the connection is taken only once it decrypts, or anyone on the
        -- path could break the handshake with a packet of garbage.
        Just ()
            | isClient conn -> do
                mver <- case hdr of
                    Initial peerVer _ _ _ -> do
                        myVer <- getVersion conn
                        let firstTime = myVer == getOriginalVersion conn
                        return $
                            if firstTime && myVer /= peerVer
                                then Just peerVer
                                else Nothing
                    _ -> return Nothing
                -- RFC 9000 Sec 7.2: once an Initial has decrypted, a long
                -- header packet with another Source CID is discarded.
                mscid <- getServerSCID conn
                let longHeader = lvl == InitialLevel || lvl == HandshakeLevel
                    otherSCID = longHeader && maybe False (/= headerPeerCID hdr) mscid
                case mver of
                    -- RFC 9368 Sec 4: only a version we offered.
                    Just peerVer
                        | peerVer `notElem` otherVersions (origVersionInfo conn) -> do
                            qlogDropped conn (hdr, "unoffered_version" :: String)
                            return False
                    _
                        | otherSCID -> do
                            qlogDropped conn (hdr, "different_scid" :: String)
                            return False
                    _ -> do
                        dcid <- getClientDstCID conn
                        mplain <- decryptReceived conn rpkt $ case mver of
                            Nothing -> decryptCrypt conn crypt lvl
                            Just peerVer -> do
                                cipher <- getCipher conn InitialLevel
                                keys <-
                                    genNiteCoder True peerVer cipher $
                                        initialSecrets peerVer dcid
                                decryptCryptWithKeys conn crypt lvl keys
                        when (isJust mplain) $ do
                            case mver of
                                Nothing -> return ()
                                Just peerVer -> do
                                    setVersion conn peerVer
                                    initializeCoder conn InitialLevel $
                                        initialSecrets peerVer dcid
                                    qlogDebug conn $ Debug "Version changed"
                            -- Only the first Initial's Source CID is taken.
                            when (lvl == InitialLevel && isNothing mscid) $ do
                                peercid <- getPeerCID conn
                                let newPeerCID = headerPeerCID hdr
                                when (peercid /= newPeerCID) $
                                    resetPeerCID conn newPeerCID
                                setPeerAuthCIDs conn $ \auth ->
                                    auth{initSrcCID = Just newPeerCID}
                                setServerSCID conn newPeerCID
                        processDecrypted conn Nothing rpkt mplain
            | otherwise -> do
                mplain <- decryptReceived conn rpkt $ decryptCrypt conn crypt lvl
                when (isJust mplain) $ do
                    mycid <- getMyCID conn
                    when
                        ( lvl == HandshakeLevel
                            || (lvl == InitialLevel && mycid == headerMyCID hdr)
                        )
                        $ do
                            getPathInfo conn >>= setAddressValidated
                    when (lvl == HandshakeLevel) $ do
                        let ldcc = connLDCC conn
                        discarded <- getAndSetPacketNumberSpaceDiscarded ldcc InitialLevel
                        unless discarded $ fire conn (Microseconds 100000) $ do
                            dropSecrets conn InitialLevel
                            clearCryptoStream conn InitialLevel
                            onPacketNumberSpaceDiscarded ldcc InitialLevel
                processDecrypted conn Nothing rpkt mplain

processReceivedPacket :: Connection -> ReceivedPacket -> IO ()
processReceivedPacket conn = void . processReceivedPacket' conn Nothing

-- | With whether the packet came on a CID other than the one in use, once
--   the handshake is over: only then may the peer migrate.  'True' if it
--   decrypted and was processed.
processReceivedPacket' :: Connection -> Maybe Bool -> ReceivedPacket -> IO Bool
processReceivedPacket' conn mcidChanged rpkt
    | serverZeroRTT conn rpkt = dropServerZeroRTT conn rpkt >> return False
    | otherwise = do
        let CryptPacket _ crypt = rpCryptPacket rpkt
        mplain <- decryptReceived conn rpkt $ decryptCrypt conn crypt lvl
        processDecrypted conn mcidChanged rpkt mplain
  where
    lvl = rpEncryptionLevel rpkt

-- | RFC 9001 Sec 5.6: a server sends no 0-RTT packet, and the client's key
--   for receiving one comes of an empty secret that anyone can derive.
--   Decrypted, a forged one could close the connection or answer a request.
serverZeroRTT :: Connection -> ReceivedPacket -> Bool
serverZeroRTT conn rpkt = isClient conn && rpEncryptionLevel rpkt == RTT0Level

dropServerZeroRTT :: Connection -> ReceivedPacket -> IO ()
dropServerZeroRTT conn rpkt = do
    let CryptPacket hdr _ = rpCryptPacket rpkt
    qlogDropped conn (hdr, "0-RTT from the server" :: String)

-- | Counting the packet for the path, then decrypting it as given.
decryptReceived
    :: Connection -> ReceivedPacket -> IO (Maybe Plain) -> IO (Maybe Plain)
decryptReceived conn rpkt decrypt = do
    -- Before the decryption below.  RFC 9000, section 8.1: "servers MUST
    -- count all of the payload bytes received in datagrams that are uniquely
    -- attributed to a single connection.  This includes datagrams that
    -- contain packets that are discarded."
    --
    -- Counted only for what it could read, a server that stops being able to
    -- read the peer stops earning the credit it needs to answer, and the
    -- anti-amplification limit holds its sender for good.  Whatever the peer
    -- retransmits from then on is discarded and buys nothing, so the
    -- connection does not recover; it hangs until the idle timeout.
    pathInfo <- getPathInfo conn
    addPathRxBytes pathInfo $ rpReceivedBytes rpkt
    decrypt

-- | Processing what 'decryptReceived' gave, 'Nothing' if it did not decrypt.
--   'True' if it was a new packet that decrypted.
processDecrypted
    :: Connection -> Maybe Bool -> ReceivedPacket -> Maybe Plain -> IO Bool
processDecrypted conn mcidChanged rpkt mplain = do
    let CryptPacket hdr crypt = rpCryptPacket rpkt
        lvl = rpEncryptionLevel rpkt
        tim = rpTimeRecevied rpkt
    dup <- case mplain of
        Just Plain{..} -> not <$> recordPeerPacketNumber conn lvl plainPacketNumber
        Nothing -> return False
    case mplain of
        -- RFC 9000 Sec 12.3: a packet processed already is discarded.
        Just _ | dup -> do
            qlogDropped conn (hdr, "duplicate" :: String)
            return False
        Just plain@Plain{..} -> do
            addRxBytes conn $ rpReceivedBytes rpkt
            when (isIllegalReservedBits plainMarks || isNoFrames plainMarks) $
                closeConnection conn ProtocolViolation "Non 0 RR bits or no frames"
            when (isUnknownFrame plainMarks) $
                closeConnection conn FrameEncodingError "Unknown or truncated frame"
            enforcePathAndCIDFrameLimit conn plainFrames
            -- For Ping, record PPN first, then send an ACK.
            onPacketReceived (connLDCC conn) lvl plainPacketNumber tim
            largest <- (plainPacketNumber >) <$> getPeerPacketNumber conn lvl
            setPeerPacketNumber conn lvl plainPacketNumber
            qlogReceived conn (PlainPacket hdr plain) tim
            let ackEli = any ackEliciting plainFrames
            let Flags flags = plainFlags
            when (lvl == RTT1Level) $
                followKeyPhase conn (flags `testBit` 2) plainPacketNumber
            checkRetireOfArrivalCID conn hdr plainFrames
            -- Before the frames, so that what they are answered with goes
            -- back to a peer heard on the old path again.
            frames <- case (mcidChanged, rpPeerAddr rpkt) of
                (Just cidChanged, Just (sock, peersa)) -> do
                    let moved = largest && any (not . isProbing) plainFrames
                    -- First, for the path to have its CID by the migration.
                    rest <- answerElsewhere conn rpkt sock peersa moved plainFrames
                    when moved $ checkMigration conn rpkt sock peersa cidChanged
                    return rest
                _ -> return plainFrames
            reached0 <- cryptoReached conn lvl
            mapM_ (processFrame conn lvl) frames
            -- After the ACK that may make it possible.
            when (lvl == RTT1Level) $ updateWornKey conn
            -- What the frames above made us queue, a NEW_CONNECTION_ID
            -- flood in particular, must not pile up for good.
            enforceQueuedControlLimit conn
            when ackEli $ do
                case lvl of
                    RTT0Level -> return ()
                    RTT1Level -> delayedAck conn
                    _ -> do
                        sup <- getSpeedingUp (connLDCC conn)
                        reached <- cryptoReached conn lvl
                        if sup
                            then do
                                qlogDebug conn $ Debug "ping for speedup"
                                sendFrames conn lvl [Ping]
                            else
                                -- What reaches the handshaker is acknowledged
                                -- by it.  See 'recvTLS'.
                                when (isServer conn && reached == reached0) $
                                    sendFrames conn lvl []
            return True
        Nothing -> do
            -- RFC 9001 Sec 6.6: "endpoints MUST count the number of received
            -- packets that fail authentication during the lifetime of a
            -- connection.  If the total number ... exceeds the integrity
            -- limit for the selected AEAD, the endpoint MUST immediately
            -- close the connection with a connection error of type
            -- AEAD_LIMIT_REACHED and not process any more packets."  That
            -- limit is what stands between a peer and as many guesses at our
            -- keys as it cares to send.
            failures <- atomicModifyIORef' (connAuthFailures conn) $ \n -> (n + 1, n + 1)
            cipher <- getCipher conn RTT1Level
            when (failures > integrityLimit cipher) $
                closeConnection conn AeadLimitReached "too many packets failed authentication"
            qlogDropped conn (hdr, "decrypt_error" :: String)
            connDebugLog conn $
                "debug: cannot decrypt: "
                    <> bhow lvl
                    <> " size = "
                    <> bhow (BS.length $ cryptPacket crypt)
            return False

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

-- | For a frame about our sending part of a stream, which may come before
--   any other for one the peer has opened (RFC 9000 Sec 3.1 and 3.2): the
--   stream is opened then.  Nothing is done for one closed already.
withPeerStream
    :: Connection -> StreamId -> ReasonPhrase -> (Stream -> IO ()) -> IO ()
withPeerStream conn sid emsg action = do
    mstrm0 <- findStream conn sid
    case mstrm0 of
        Just strm -> action strm
        Nothing -> do
            streamNotCreatedYet conn sid emsg
            unless (isInitiated conn sid) $ do
                updatePeerStreamId conn sid
                -- FLOW CONTROL: MAX_STREAMS: recv: rejecting if over my limit
                ok <- checkRxMaxStreams conn sid
                unless ok $ closeConnection conn StreamLimitError "stream id is too large"
                mstrm <- openStream conn sid
                case mstrm of
                    Nothing -> return ()
                    Just strm -> action strm >> deliverStream conn Nothing strm

-- | Handing a stream the peer opened to the application, if it is new to us.
deliverStream :: Connection -> Maybe Stream -> Stream -> IO ()
deliverStream conn found strm =
    when (isNothing found) $ putInput conn $ InpStream strm

-- | Refusing a RETIRE_CONNECTION_ID that retires the connection ID the
--   packet carrying it was addressed to.
--
-- RFC 9000 Sec 19.16: "The sequence number specified in a
-- RETIRE_CONNECTION_ID frame MUST NOT refer to the Destination Connection
-- ID field of the packet in which the frame is contained.  The peer MAY
-- treat this as a connection error of type PROTOCOL_VIOLATION."
--
-- Here rather than in 'processFrame', which is handed the level and one
-- frame and not the header the sequence number has to be read against.
-- Giving all twenty-eight of its equations an argument for the sake of this
-- one is a worse trade than reading the frames twice.
--
-- A peer with nothing wrong with it cannot trip this: it has to stop using
-- a connection ID before retiring it, so the packet that retires one is
-- addressed to another.  A retransmission cannot either -- it goes to a
-- connection ID we still have, and the retired one we no longer answer on
-- at all.
-- | RFC 9000 Sec 9.3: the peer has moved when a packet that decrypts,
--   carries a non-probing frame and is the largest so far comes from a new
--   address.  Nothing before decryption: anyone who has seen the CID can
--   send a packet from anywhere.
checkMigration
    :: Connection -> ReceivedPacket -> Socket -> SockAddr -> Bool -> IO ()
checkMigration conn rpkt sock peersa cidChanged = do
    mPathInfo <- findPathInfo conn peersa
    current <- peerSockAddr <$> getPathInfo conn
    case mPathInfo of
        Just _ | peersa == current -> return ()
        -- The previous path: the peer is still there if the new one is
        -- being validated, and has come back to it if not.
        Just previous -> do
            abandoned <- abandonMigration conn
            -- Here rather than in the thread validating the path: the next
            -- packet would be taken for one more migration until it did.
            if abandoned then restorePathInfo conn previous else migrate
        -- A third address while the second is being validated: that is
        -- given up, back to the last validated one, to move from there.
        Nothing -> do
            validated <- getPrevPathInfo conn
            abandoned <- abandonMigration conn
            if abandoned
                then do
                    case validated of
                        Nothing -> return ()
                        Just path -> restorePathInfo conn path
                    forkManaged conn "QUIC migration" $ do
                        waitClaimMigration conn
                        -- Unless a later packet has done it meanwhile.
                        now <- peerSockAddr <$> getPathInfo conn
                        if now == peersa
                            then migrationOver conn
                            else onClientMigration conn rpkt sock peersa cidChanged
                else migrate
  where
    -- Claimed before the thread rather than inside it, so that a peer
    -- moving gets one thread for the migration and not one for every
    -- packet.
    migrate = do
        claimed <- claimMigration conn
        when claimed $
            forkManaged conn "QUIC migration" $
                onClientMigration conn rpkt sock peersa cidChanged

-- | RFC 9000 Sec 8.2.2: a PATH_CHALLENGE is answered on the path it came
--   in on, if that is not the one in use.  Without a CID for the path it is
--   not (Sec 9.5), unless the peer has moved there.  The frames left.
answerElsewhere
    :: Connection
    -> ReceivedPacket
    -> Socket
    -> SockAddr
    -> Bool
    -> [Frame]
    -> IO [Frame]
answerElsewhere conn rpkt sock peersa moved frames
    | null challenges = return frames
    | otherwise = do
        current <- peerSockAddr <$> getPathInfo conn
        if peersa == current
            then return frames
            else do
                dats <- filterM (\_ -> withinPathResponseLimit conn) challenges
                unless (null dats) $ do
                    mcid <- peerCIDForProbed conn peersa
                    when (isJust mcid || moved) $ do
                        -- What it has earned by this datagram.
                        pathInfo <- newPathInfoOn sock (rpReceivedBytes rpkt) peersa
                        putOutput conn $
                            OutPathProbe pathInfo mcid $
                                map PathResponse dats
                return $ filter (not . isChallenge) frames
  where
    challenges = [dat | PathChallenge dat <- frames]
    isChallenge PathChallenge{} = True
    isChallenge _ = False

-- | Frames that do not move the peer (RFC 9000 Sec 9.1).
isProbing :: Frame -> Bool
isProbing Padding{} = True
isProbing PathChallenge{} = True
isProbing PathResponse{} = True
isProbing NewConnectionID{} = True
isProbing _ = False

-- | Carry out the migration the caller has claimed with 'claimMigration'.
onClientMigration
    :: Connection -> ReceivedPacket -> Socket -> SockAddr -> Bool -> IO ()
onClientMigration conn rpkt sock peersa cidChanged = handleLogUnit logAction $ do
    -- fixme: should not block
    let CryptPacket hdr _ = rpCryptPacket rpkt
        newdCID = headerMyCID hdr
        msg = "Migration: " <> bhow peersa <> " (" <> bhow newdCID <> ")"
    qlogDebug conn $ Debug $ toLogStr msg
    connDebugLog conn $ "debug: onClientMigration: " <> msg
    -- What moved the peer earns the new path its first credit.
    pathInfo <- newPathInfoOn sock (rpReceivedBytes rpkt) peersa
    ok <- validateMigration conn pathInfo cidChanged
    unless ok $
        connDebugLog conn $
            "debug: onClientMigration: no response from " <> bhow peersa
  where
    logAction msg = connDebugLog conn ("debug: onClientMigration: " <> msg)

checkRetireOfArrivalCID :: Connection -> Header -> [Frame] -> IO ()
checkRetireOfArrivalCID conn hdr frames = do
    mseq <- myCIDsInclude conn $ headerMyCID hdr
    case mseq of
        Nothing -> return ()
        Just sn ->
            when (sn `elem` retired) $
                closeConnection
                    conn
                    ProtocolViolation
                    "RETIRE_CONNECTION_ID for the CID it arrived on"
  where
    retired = [n | RetireConnectionID n <- frames]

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
    :: Connection -> ReasonPhrase -> StreamId -> Offset -> ByteString -> Bool -> IO ()
receiveStreamFrame conn space sid off dat fin = do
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
                closeConnection conn FlowControlError $
                    "Flow control error for stream in " <> space
            -- Not a flow control error: the peer is inside its window, it is
            -- just spending it in more pieces than we will hold.  Rate
            -- control answers with InternalError too.
            TooFragmented ->
                closeConnection conn QUIC.InternalError "Too many stream fragments"
            Duplicated -> return ()
            Reassembled _ -> return ()
        deliverStream conn found strm

-- | The level to answer a frame received at: 0-RTT goes from client to
--   server only, so a server answers 0-RTT in 1-RTT (RFC 9000 Sec 17.2.3).
replyLevel :: EncryptionLevel -> EncryptionLevel
replyLevel RTT0Level = RTT1Level
replyLevel lvl = lvl

processFrame :: Connection -> EncryptionLevel -> Frame -> IO ()
processFrame _ _ Padding{} = return ()
processFrame conn lvl Ping = do
    -- see ackEli above
    when (lvl /= InitialLevel && lvl /= RTT1Level) $
        sendFrames conn (replyLevel lvl) []
processFrame conn lvl (Ack ackInfo@(AckInfo largestAcked _ _) ackDelay) = do
    when (lvl == RTT0Level) $ closeConnection conn ProtocolViolation "ACK"
    -- RFC 9000 Sec 19.3.1: walking the ranges down from the largest
    -- acknowledged, "if the value of the Gap field or the value calculated is
    -- negative, an endpoint MUST generate a connection error of type
    -- FRAME_ENCODING_ERROR".
    unless (validAckInfo ackInfo) $
        closeConnection conn FrameEncodingError "Invalid ACK range"
    -- RFC 9000 Sec 13.1: "An endpoint SHOULD treat receipt of an
    -- acknowledgment for a packet it did not send as a connection error of
    -- type PROTOCOL_VIOLATION, if it is able to detect that condition."  We
    -- are able to: packet numbers come from one counter, so anything at or
    -- past the next one has never left here.
    nextPN <- getPacketNumber conn
    when (largestAcked >= nextPN) $
        closeConnection conn ProtocolViolation "ACK for a packet never sent"
    e <- ackDelayExponent <$> getPeerParameters conn
    -- At most 20, checked in the transport parameters.
    onAckReceived (connLDCC conn) lvl ackInfo $
        ackDelayMicro (fromIntegral e) ackDelay
processFrame conn lvl (ResetStream sid aerr finlen) = do
    when (lvl == InitialLevel || lvl == HandshakeLevel) $
        closeConnection conn ProtocolViolation "RESET_STREAM"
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
processFrame conn lvl (StopSending sid err) = do
    when (lvl == InitialLevel || lvl == HandshakeLevel) $
        closeConnection conn ProtocolViolation "STOP_SENDING"
    when (isReceiveOnly conn sid) $
        closeConnection conn StreamStateError "Receive-only stream"
    withPeerStream conn sid "No such stream for STOP_SENDING" $ \strm -> do
        -- Once per stream, however often the peer asks: a reset sending
        -- part has said all it will (RFC 9000, section 3.5).
        reset <- isTxStreamReset strm
        unless reset $ do
            -- No more STREAM frames may go out on it.  Without this,
            -- 'sendStream' went on working after the RESET_STREAM.
            finalSize <- resetTxStream strm
            sendFrames conn (replyLevel lvl) [ResetStream sid err finalSize]
processFrame _ _ (CryptoF _ "") = return ()
processFrame conn lvl (CryptoF off cdat) = do
    when (lvl == RTT0Level) $
        closeConnection conn ProtocolViolation "CRYPTO in 0-RTT"
    let len = BS.length cdat
        rx = RxStreamData cdat off len False
    case lvl of
        InitialLevel -> do
            dup <- putRxCrypto conn lvl rx
            when dup $ speedup (connLDCC conn) lvl "duplicated"
        RTT0Level -> do
            connDebugLog conn $ "processFrame: invalid packet type " <> bhow lvl
        HandshakeLevel -> do
            dup <- putRxCrypto conn lvl rx
            when dup $ speedup (connLDCC conn) lvl "duplicated"
        RTT1Level
            | isClient conn ->
                void $ putRxCrypto conn lvl rx
            | otherwise ->
                closeConnection conn (cryptoError UnexpectedMessage) "CRYPTO in 1-RTT"
processFrame conn lvl (NewToken token) = do
    when (isServer conn || lvl /= RTT1Level) $
        closeConnection conn ProtocolViolation "NEW_TOKEN for server or in 1-RTT"
    -- RFC 9000 Sec 19.7: an empty token is a FRAME_ENCODING_ERROR.
    when (BS.null token) $
        closeConnection conn FrameEncodingError "empty NEW_TOKEN"
    when (isClient conn) $ setNewToken conn token
processFrame conn RTT0Level (StreamF sid off (dat : _) fin) = do
    when (off == 0) $ updatePeerStreamId conn sid
    -- FLOW CONTROL: MAX_STREAMS: recv: rejecting if over my limit
    ok <- checkRxMaxStreams conn sid
    unless ok $ closeConnection conn StreamLimitError "stream id is too large"
    when (isSendOnly conn sid) $
        closeConnection conn StreamStateError "send-only stream"
    receiveStreamFrame conn "0-RTT" sid off dat fin
processFrame conn RTT1Level (StreamF sid _ [""] False) = do
    -- FLOW CONTROL: MAX_STREAMS: recv: rejecting if over my limit
    ok <- checkRxMaxStreams conn sid
    unless ok $ closeConnection conn StreamLimitError "stream id is too large"
    when (isSendOnly conn sid) $
        closeConnection conn StreamStateError "send-only stream"
    mstrm <- findStream conn sid
    guardStream conn sid mstrm
processFrame conn RTT1Level (StreamF sid off (dat : _) fin) = do
    when (off == 0) $ updatePeerStreamId conn sid
    -- FLOW CONTROL: MAX_STREAMS: recv: rejecting if over my limit
    ok <- checkRxMaxStreams conn sid
    unless ok $ closeConnection conn StreamLimitError "stream id is too large"
    when (isSendOnly conn sid) $
        closeConnection conn StreamStateError "send-only stream"
    receiveStreamFrame conn "1-RTT" sid off dat fin
processFrame conn lvl (MaxData n) = do
    when (lvl == InitialLevel || lvl == HandshakeLevel) $
        closeConnection conn ProtocolViolation "MAX_DATA in Initial or Handshake"
    setTxMaxData conn n
processFrame conn lvl (MaxStreamData sid n) = do
    when (lvl == InitialLevel || lvl == HandshakeLevel) $
        closeConnection conn ProtocolViolation "MAX_STREAM_DATA in Initial or Handshake"
    when (isReceiveOnly conn sid) $
        closeConnection conn StreamStateError "Receive-only stream"
    withPeerStream conn sid "No such stream for MAX_STREAM_DATA" $ \strm ->
        setTxMaxStreamData strm n
processFrame conn lvl (MaxStreams dir n) = do
    when (lvl == InitialLevel || lvl == HandshakeLevel) $
        closeConnection conn ProtocolViolation "MAX_STREAMS in Initial or Handshake"
    when (n > 2 ^ (60 :: Int)) $
        closeConnection conn FrameEncodingError "Too large MAX_STREAMS"
    if dir == Bidirectional
        then setTxMaxStreams conn n
        else setTxUniMaxStreams conn n
processFrame conn lvl DataBlocked{} =
    when (lvl == InitialLevel || lvl == HandshakeLevel) $
        closeConnection conn ProtocolViolation "DATA_BLOCKED in Initial or Handshake"
processFrame conn lvl (StreamDataBlocked sid _) = do
    when (lvl == InitialLevel || lvl == HandshakeLevel) $
        closeConnection
            conn
            ProtocolViolation
            "STREAM_DATA_BLOCKED in Initial or Handshake"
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
processFrame conn lvl (StreamsBlocked _dir n) = do
    when (lvl == InitialLevel || lvl == HandshakeLevel) $
        closeConnection conn ProtocolViolation "STREAMS_BLOCKED in Initial or Handshake"
    when (n > 2 ^ (60 :: Int)) $
        closeConnection conn FrameEncodingError "Too large STREAMS_BLOCKED"
processFrame conn lvl (NewConnectionID cidInfo retirePriorTo) = do
    when (lvl == InitialLevel || lvl == HandshakeLevel) $
        closeConnection
            conn
            ProtocolViolation
            "NEW_CONNECTION_ID in Initial or Handshake"
    let (_, cidlen) = unpackCID $ cidInfoCID cidInfo
        seqNum = cidInfoSeq cidInfo
    when (cidlen < 1 || 20 < cidlen || retirePriorTo > seqNum) $
        closeConnection conn FrameEncodingError "NEW_CONNECTION_ID parameter error"
    -- RFC 9000 Sec 19.15 says:
    -- If an endpoint receives a NEW_CONNECTION_ID frame that repeats a
    -- previously issued connection ID with a different Stateless Reset
    -- Token field value or a different Sequence Number field value, or
    -- if a sequence number is used for different connection IDs, the
    -- endpoint MAY treat that receipt as a connection error of type
    -- PROTOCOL_VIOLATION.
    --
    -- Before the retirement below: a frame that contradicts what the
    -- peer has already said is not one to act on.
    consistent <- isPeerCIDConsistent conn cidInfo
    unless consistent $
        closeConnection conn ProtocolViolation "NEW_CONNECTION_ID repeated differently"
    prevRetirePriorTo <- getPeerRetirePriorTo conn
    if seqNum < prevRetirePriorTo
        then
            -- RFC 9000 Sec 19.15 says:
            -- An endpoint that receives a NEW_CONNECTION_ID frame
            -- with a sequence number smaller than the Retire Prior To
            -- field of a previously received NEW_CONNECTION_ID frame
            -- MUST send a corresponding RETIRE_CONNECTION_ID frame
            -- that retires the newly received connection ID, unless
            -- it has already done so for that sequence number.
            --
            -- Retire Prior To is not above seqNum here, so it does not
            -- increase and is ignored (RFC 9000 Sec 19.15).
            sendFrames conn RTT1Level [RetireConnectionID seqNum]
        else do
            -- RFC 9000 Sec 5.1.1 says:
            -- An endpoint MAY send connection IDs that temporarily exceed a
            -- peer's limit if the NEW_CONNECTION_ID frame also requires the
            -- retirement of any excess, by including a sufficiently large
            -- value in the Retire Prior To field.
            --
            -- The new CID is added along with the retirement, so that one
            -- retiring all the others leaves it to use (#223).
            mseqNums <- addPeerCIDAndRetire conn cidInfo retirePriorTo
            case mseqNums of
                Nothing ->
                    closeConnection conn ConnectionIdLimitError "NEW_CONNECTION_ID limit error"
                Just seqNums ->
                    unless (null seqNums) $
                        sendFrames conn RTT1Level $
                            map RetireConnectionID seqNums
processFrame conn RTT1Level (RetireConnectionID sn) = do
    -- RFC 9000 Sec 19.16: "Receipt of a RETIRE_CONNECTION_ID frame
    -- containing a sequence number greater than any previously sent to the
    -- peer MUST be treated as a connection error of type
    -- PROTOCOL_VIOLATION."  One we have sent and already retired is not
    -- that, and is ignored below.
    issued <- isMyCIDSeqNumIssued conn sn
    unless issued $
        closeConnection conn ProtocolViolation "RETIRE_CONNECTION_ID never issued"
    -- The sequence number it must not refer to is the one the packet was
    -- addressed to, and the header is not here.  See
    -- 'checkRetireOfArrivalCID'.
    mcidInfo <- retireMyCID conn sn
    case mcidInfo of
        Nothing -> return ()
        Just cidInfo -> do
            -- Don't send NewConnectionID since we don't know it is
            -- ping or pong. If this is a pong, NewConnectionID should
            -- not be send back. Instead, loopEstablished sends it
            -- when CID is changed.
            when (isServer conn) $ do
                unregister <- getUnregister conn
                unregister $ cidInfoCID cidInfo
-- RFC 9000 Sec 12.4: allowed in 0-RTT too, unlike RETIRE_CONNECTION_ID and
-- PATH_RESPONSE.  The answer goes in 1-RTT, as always.
processFrame conn lvl (PathChallenge dat) | lvl == RTT0Level || lvl == RTT1Level = do
    -- A client changing its socket between the arrival of a challenge and
    -- here answers from the new one, against RFC 9000 Sec 8.2.2.  Left so:
    -- rare, and no worse than a lost challenge, as it has left that path.
    ok <- withinPathResponseLimit conn
    when ok $ sendFrames conn RTT1Level [PathResponse dat]
processFrame conn RTT1Level (PathResponse dat) =
    -- RTT0Level falls intentionally
    checkResponse conn dat
processFrame conn _lvl (ConnectionClose NoError _ftyp reason) = do
    setPeerClosed conn reason
    E.throwIO $ ConnectionIsClosed reason
processFrame _conn _lvl (ConnectionClose err _ftyp reason) = do
    let quicexc = TransportErrorIsReceived err reason
    E.throwIO quicexc
processFrame conn _lvl (ConnectionCloseApp err reason) = do
    -- The application's normal end ('setNormalClose') is one closed with
    -- no error.
    normal <- (== Just err) <$> readIORef (connNormalClose conn)
    if normal
        then do
            setPeerClosed conn reason
            E.throwIO $ ConnectionIsClosed reason
        else E.throwIO $ ApplicationProtocolErrorIsReceived err reason
processFrame conn lvl HandshakeDone = do
    when (isServer conn || lvl /= RTT1Level) $
        closeConnection conn ProtocolViolation "HANDSHAKE_DONE for server"
    -- Only the first one counts: a repeated HANDSHAKE_DONE ran the hook
    -- again, and set the state back to Established from what it had become.
    first <- setConnectionEstablishedOnce conn
    when first $ do
        fire conn (Microseconds 100000) $ do
            let ldcc = connLDCC conn
            discarded0 <- getAndSetPacketNumberSpaceDiscarded ldcc RTT0Level
            unless discarded0 $ dropSecrets conn RTT0Level
            discarded1 <- getAndSetPacketNumberSpaceDiscarded ldcc HandshakeLevel
            unless discarded1 $ do
                dropSecrets conn HandshakeLevel
                onPacketNumberSpaceDiscarded ldcc HandshakeLevel
            clearCryptoStream conn HandshakeLevel
            clearCryptoStream conn RTT1Level
        getConnectionInfo conn >>= onConnectionEstablished (connHooks conn)
        -- to receive NewSessionTicket
        fire conn (Microseconds 1000000) $ killHandshaker conn lvl
processFrame conn lvl (Datagram hasLen dat) = do
    when (lvl /= RTT0Level && lvl /= RTT1Level) $
        closeConnection conn ProtocolViolation "DATAGRAM in Initial or Handshake"
    let limitBytes = maxDatagramFrameSize (getMyParameters conn)
    let lenSize = if hasLen then BS.length (encodeInt . fromIntegral $ BS.length dat) else 0
    when (limitBytes == 0) $
        closeConnection conn ProtocolViolation "DATAGRAM not supported"
    when (fromIntegral (1 + lenSize + BS.length dat) > limitBytes) $
        closeConnection conn ProtocolViolation "DATAGRAM size violation"
    writeDatagramQ (connRecvDatagramQ conn) dat
processFrame conn _ _ = closeConnection conn ProtocolViolation "Frame is not allowed"

-- | How far the CRYPTO stream of Initial or Handshake has been handed over
--   in order.
cryptoReached :: Connection -> EncryptionLevel -> IO Offset
cryptoReached _ RTT0Level = return 0
cryptoReached _ RTT1Level = return 0
cryptoReached conn lvl = do
    mstrm <- getCryptoStream conn lvl
    case mstrm of
        Nothing -> return 0
        Just strm -> getRxStreamOffset strm 0

-- Return value indicates duplication.
putRxCrypto :: Connection -> EncryptionLevel -> RxStreamData -> IO Bool
putRxCrypto conn lvl rx = do
    mstrm <- getCryptoStream conn lvl
    case mstrm of
        Nothing -> return False
        Just strm -> do
            let put = putCrypto conn . InpHandshake lvl
            fc <- putRxCryptoData strm cryptoBufferSize rx put
            case fc of
                -- RFC 9000 Sec 7.5: "If an endpoint does not expand its
                -- buffer, it MUST close the connection with a
                -- CRYPTO_BUFFER_EXCEEDED error code."
                OverLimit -> do
                    closeConnection conn CryptoBufferExceeded "CRYPTO buffer exceeded"
                    return False -- not reached: closeConnection throws
                TooFragmented -> do
                    closeConnection conn QUIC.InternalError "Too many CRYPTO fragments"
                    return False -- not reached: closeConnection throws
                Duplicated -> return True
                Reassembled _ -> return False

killHandshaker :: Connection -> EncryptionLevel -> IO ()
killHandshaker conn lvl = putCrypto conn $ InpHandshake lvl ""
