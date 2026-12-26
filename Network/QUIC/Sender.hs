{-# LANGUAGE MultiWayIf #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RecordWildCards #-}
{-# LANGUAGE ScopedTypeVariables #-}

module Network.QUIC.Sender (
    sendOrLose,
    sender,
    mkHeader,
    sendFinal,
    sendOutput,
    adjustForRetransmit,
) where

import Control.Concurrent.STM
import Control.Exception qualified as E
import Data.ByteString qualified as BS
import Foreign.Marshal.Alloc (allocaBytes)
import Foreign.Ptr (plusPtr)
import Network.Socket qualified as NS

import Network.QUIC.Config
import Network.QUIC.Connection
import Network.QUIC.Connector
import Network.QUIC.Crypto (confidentialityLimit)
import Network.QUIC.Exception
import Network.QUIC.Imports
import Network.QUIC.Logger (bhow)
import Network.QUIC.Packet
import Network.QUIC.Parameters
import Network.QUIC.Qlog
import Network.QUIC.Recovery
import Network.QUIC.Sender.Stream
import Network.QUIC.Socket (gsoRefused)
import Network.QUIC.Stream
import Network.QUIC.Types

----------------------------------------------------------------

cryptoFrame :: Connection -> CryptoData -> EncryptionLevel -> IO Frame
cryptoFrame conn crypto lvl = do
    let len = BS.length crypto
    mstrm <- getCryptoStream conn lvl
    case mstrm of
        Nothing -> E.throwIO MustNotReached
        Just strm -> do
            off <- getTxStreamOffset strm len
            return $ CryptoF off crypto

----------------------------------------------------------------

sendPacket :: Connection -> [SentPacket] -> IO ()
sendPacket _ [] = return ()
sendPacket conn spkts0 = getMaxPacketSize conn >>= go
  where
    ldcc = connLDCC conn
    -- RFC 9002 section 7: "packets containing only ACK frames do not count
    -- toward bytes in flight and are not congestion controlled".  Waiting
    -- for the window before sending one is therefore wrong on its own terms,
    -- and it wedges the sender: there is one sender thread, it blocks inside
    -- here until the window opens, and everything queued behind it waits --
    -- including the retransmission of a CRYPTO frame the peer needs before
    -- it can acknowledge anything and let the window open at all.
    --
    -- A stalled handshake caught in IOSpec has exactly that shape.  The
    -- client's Finished is declared lost and queued for retransmission, and
    -- the queue never moves again because the sender is holding an ACK-only
    -- Handshake packet against a full window.  The PTO keeps firing and
    -- keeps sending a bare PING, because what is being held is not
    -- ack-eliciting and so is not a probe; twenty seconds later the idle
    -- timeout ends it.
    ackOnly = all (not . spAckEliciting) spkts0
    waitWindow maxSiz
        | ackOnly = \_ -> return $ Just Nothing
        | otherwise = waitRoomSTM ldcc maxSiz
    go maxSiz = do
        mwait <- if ackOnly then return Nothing else startPacing ldcc maxSiz
        -- Once the connection has ended, nothing acknowledges the bytes in
        -- flight and the window stays shut: what does not fit is dropped.
        r <-
            atomically $
                ( maybe (endPacing ldcc maxSiz >> go maxSiz) (send1 maxSiz)
                    <$> waitWindow maxSiz mwait
                )
                    `orElse` (return () <$ connectionEndedSTM conn)
                    `orElse` ((>> go maxSiz) . sendOutput conn <$> takePathProbeSTM conn)
        r
    send1 maxSiz mx =
        case mx of
            -- A PTO probe is the one packet allowed past a full congestion
            -- window.  Normally sendPingPacket is the right way to spend it:
            -- it retransmits the oldest packet still in flight at this level,
            -- and falls back to a PING when there is none.
            --
            -- But when the packet the peer is waiting for has already been
            -- declared lost, it is no longer in flight -- it is here, in
            -- spkts0, waiting for a window that cannot open.  The 1-RTT
            -- packets holding the window shut cannot be acknowledged until
            -- the peer has that very frame, and they are not eligible for
            -- loss detection either, because RFC 9002 section 6.2.1 forbids
            -- arming a timer for Application Data before the handshake is
            -- confirmed.  So the bytes stay in flight, the window stays
            -- full, sendPingPacket finds nothing to retransmit and sends a
            -- PING, and the handshake never finishes.
            --
            -- Hold an ack-eliciting packet at this level and it is a probe in
            -- its own right, so send it instead -- the branch below does.
            -- Anything else is not a probe, and the PING still is.
            Just lvl
                | lvl `elem` [InitialLevel, HandshakeLevel]
                , not (any (\p -> spEncryptionLevel p == lvl && spAckEliciting p) spkts0) -> do
                    sendPingPacket conn lvl
                    go maxSiz
            _ -> sendBuilt conn maxSiz mx spkts0

-- | The timer to wait for before the next packet, if pacing asks to.
startPacing :: LDCC -> Int -> IO (Maybe (TVar Bool))
startPacing ldcc maxSiz = do
    mdelay <- getTimeMicrosecond >>= pacingDelay ldcc maxSiz
    case mdelay of
        Nothing -> return Nothing
        Just us -> Just <$> registerDelay (toDelay us)

endPacing :: LDCC -> Int -> IO ()
endPacing ldcc maxSiz = getTimeMicrosecond >>= pacingWaited ldcc maxSiz

-- | Waiting for the congestion window to have room for a packet, or a PTO
--   probe, which needs none.  'Nothing' once the timer of pacing, waited
--   for first, is over.
waitRoomSTM
    :: LDCC -> Int -> Maybe (TVar Bool) -> STM (Maybe (Maybe EncryptionLevel))
waitRoomSTM ldcc maxSiz mwait = (Just . Just <$> takePingSTM ldcc) `orElse` room
  where
    room = case mwait of
        Nothing -> Just Nothing <$ checkWindowOpenSTM ldcc maxSiz
        Just over -> Nothing <$ (readTVar over >>= check)

-- | Sending packets built from the given ones, the congestion window
--   already waited for; with the level of the PTO probe they are, if so.
sendBuilt
    :: Connection
    -> Int
    -> Maybe EncryptionLevel
    -> [SentPacket]
    -> IO ()
sendBuilt _ _ _ [] = return ()
sendBuilt conn maxSiz mx (spkt0 : spkts0) = do
    when (isJust mx) $ qlogDebug conn $ Debug "probe new"
    (sentPackets, leftsiz) <- buildPackets buf0 bufsiz0 maxSiz spkt0 spkts0 id
    let bytes = bufsiz0 - leftsiz
    mPathInfo <- waitPath bytes
    -- If the secret of this level (e.g. HandshakeLevel)
    -- is already dropped, bytes is 0.
    case mPathInfo of
        Just pathInfo | bytes > 0 -> do
            sendOrLose conn $ sendToPath conn pathInfo buf0 bytes
            accountSent conn pathInfo bytes sentPackets
        _ -> return ()
  where
    -- The path in use, once it may be sent this much.  What frees it is
    -- the answer to a probe, which is sent meanwhile.
    waitPath bytes = do
        pathInfo <- getPathInfo conn
        r <-
            if isServer conn
                then waitAntiAmplificationFree conn pathInfo bytes $ takePathProbeSTM conn
                else return PathFree
        case r of
            PathFree -> return $ Just pathInfo
            PathGone -> waitPath bytes
            ConnectionOver -> return Nothing
            Meanwhile probe -> sendOutput conn probe >> waitPath bytes
    SizedBuffer buf0 bufsiz0 = encryptRes conn
    ackOnly = all (not . spAckEliciting) (spkt0 : spkts0)
    -- Coalesced into one datagram, the last padded if it is to be.
    buildPackets buf bufsiz siz spkt rest build0 = do
        let pkt = spPlainPacket spkt
            -- Pad only what can be acknowledged.  Padding puts a packet in
            -- flight (RFC 9002 Sec 2) and so spends congestion window, but it
            -- does not make the packet ack-eliciting -- and the loss timer is
            -- cancelled, correctly, when nothing ack-eliciting is in flight.
            -- An ACK-only packet padded to the full size therefore takes 1350
            -- bytes of window that nothing will ever give back: no timer, no
            -- loss declared, no release.  Four of them fill a recovering
            -- window and the sender never speaks again.  1-RTT only; the
            -- handshake has its own reasons to pad.
            --
            -- Nor what acknowledges only, from a server: RFC 9000 Sec 14.1
            -- has it expand ack-eliciting Initials.  A client expands all.
            mlen
                | not (null rest) = Nothing
                | isServer conn && ackOnly = Nothing
                | spAckEliciting spkt = Just siz
                | spEncryptionLevel spkt /= RTT1Level = Just siz
                | otherwise = Nothing
        (bytes, padlen) <-
            encodePlainPacket conn (SizedBuffer buf bufsiz) pkt mlen
        let sentPacket = fixSentPacket spkt bytes padlen
        case rest of
            []
                | bytes < 0 -> return (build0 [], bufsiz)
                | otherwise -> return (build0 [sentPacket], bufsiz - bytes)
            next : rest'
                | bytes < 0 -> buildPackets buf bufsiz siz next rest' build0
                | otherwise ->
                    buildPackets
                        (buf `plusPtr` bytes)
                        (bufsiz - bytes)
                        (siz - spSentBytes sentPacket)
                        next
                        rest'
                        (build0 . (sentPacket :))

-- | Sending to the path whose limit was looked at.  'connSend' takes the
--   one in use at the time, which may have become one not validated.  A
--   client's socket may be connected, and so cannot be given an address.
sendToPath :: Connection -> PathInfo -> Buffer -> Int -> IO ()
sendToPath conn pathInfo buf bytes
    | isClient conn = connSend conn buf bytes
    | otherwise = do
        s <- maybe (getSocket conn) return $ pathSocket pathInfo
        void $ NS.sendBufTo s buf bytes $ peerSockAddr pathInfo

-- | Sending a probe to the path given, which may not be the one in use.  It
--   waits neither for the congestion window, which is of the path in use and
--   may be shut for good, nor for the anti-amplification limit: it is sent
--   short of the full size if that is all the path may be sent, or dropped.
sendPathProbe :: Connection -> PathInfo -> Maybe CID -> [Frame] -> IO ()
sendPathProbe conn pathInfo mcid frames = do
    maxSiz <- getMaxPacketSize conn
    room <- antiAmplificationRoom conn pathInfo
    let siz = min room maxSiz
        short = siz < maxSiz
        -- RFC 9000 Sec 8.2.1: 1200 octets at least, if the limit permits.
        padTo = if siz >= defaultQUICPacketSize then Just siz else Nothing
    -- Without an ACK, which could take it past the limit.
    spkts <- mkPlainPacket conn RTT1Level frames emptyPeerPacketNumbers
    -- 'encryptRes' may hold a packet waiting to be sent.
    allocaBytes maxSiz $ \buf -> forM_ (map withCID spkts) $ \spkt -> do
        (bytes, padlen) <-
            encodePlainPacket conn (SizedBuffer buf maxSiz) (spPlainPacket spkt) padTo
        when (bytes > 0 && bytes <= room) $ do
            when short $ atomically $ writeTVar (pathProbedShort pathInfo) True
            sendOrLose conn $ sendToPath conn pathInfo buf bytes
            accountSent conn pathInfo bytes [fixSentPacket spkt bytes padlen]
  where
    withCID spkt = case (mcid, spPlainPacket spkt) of
        (Just cid, PlainPacket Short{} plain) ->
            spkt{spPlainPacket = PlainPacket (Short cid) plain}
        _ -> spkt

-- | What follows the sending of packets, the octets given in all.
accountSent :: Connection -> PathInfo -> Int -> [SentPacket] -> IO ()
accountSent conn pathInfo bytes sentPackets = do
    now <- getTimeMicrosecond
    addTxBytes conn bytes
    addPathTxBytes pathInfo bytes
    path <- readTVarIO $ pathNumber pathInfo
    forM_ sentPackets $ \sentPacket0 -> do
        let sentPacket = sentPacket0{spTimeSent = now, spPath = path}
        qlogSent conn sentPacket now
        onPacketSent (connLDCC conn) sentPacket
    when (any spAckEliciting sentPackets) $ ackElicitingSent conn
    -- RFC 9001 Sec 6.6: "Endpoints MUST count the number of
    -- encrypted packets for each set of keys.  If the total
    -- number of encrypted packets with the same key exceeds
    -- the confidentiality limit for the selected AEAD, the
    -- endpoint MUST stop using those keys."  'updateWornKey'
    -- replaces them long before.  Here the peer has not let it:
    -- "If a key update is not possible ... the endpoint MUST
    -- stop using the connection", and closing with
    -- AEAD_LIMIT_REACHED is how that section recommends doing it.
    let n1rtt =
            length $
                filter ((== RTT1Level) . spEncryptionLevel) sentPackets
    when (n1rtt > 0) $ do
        protected <-
            atomicModifyIORef' (connKeyPackets conn) $
                \n -> let n' = n + fromIntegral n1rtt in (n', n')
        cipher <- getCipher conn RTT1Level
        when (protected > confidentialityLimit cipher) $
            closeConnection
                conn
                AeadLimitReached
                "the key has protected too many packets"

----------------------------------------------------------------

sendPingPacket :: Connection -> EncryptionLevel -> IO ()
sendPingPacket conn lvl = do
    pathInfo <- getPathInfo conn
    maxSiz <- getMaxPacketSize conn
    ok <-
        if isClient conn
            then return True
            else checkAntiAmplificationFree pathInfo maxSiz
    when ok $ do
        let ldcc = connLDCC conn
        mp <- releaseOldest ldcc lvl
        (allFrames, resets) <- case mp of
            Just spkt -> do
                qlogDebug conn $ Debug "probe old"
                let PlainPacket _ plain0 = spPlainPacket spkt
                    resets = spStreamResets spkt
                frames <- adjustForRetransmit conn resets $ plainFrames plain0
                return (frames, resets)
            Nothing -> do
                -- Nothing in flight at this level to resend.  That does not
                -- mean there is nothing to send: a packet already declared
                -- lost has left the sent-packet database and is waiting in
                -- the output queue, behind a congestion window that a probe
                -- is allowed to ignore and it is not.  Spend the probe on it.
                mr <- atomically $ takeRetransSTM conn lvl
                case mr of
                    Just (PlainPacket _ plain0, resets) -> do
                        qlogDebug conn $ Debug "probe retrans"
                        frames <- adjustForRetransmit conn resets $ plainFrames plain0
                        return (frames, resets)
                    Nothing -> do
                        qlogDebug conn $ Debug "probe ping"
                        return ([Ping], emptyStreamResets)
        -- What a Retry's token has left no room for follows the probe.
        fitted <- fitCrypto conn lvl allFrames
        let (frames, rest) = case fitted of
                [] -> ([], [])
                fs : fss -> (fs, fss)
        unless (null rest) $ do
            hdr <- mkHeader conn lvl
            forM_ rest $ \fs ->
                putOutput conn $ OutRetrans (PlainPacket hdr (Plain (Flags 0) 0 fs 0)) resets
        -- A probe must elicit an ACK, whatever was left of the packet.
        let frames' = if any ackEliciting frames then frames else Ping : frames
        xs <- construct conn lvl frames' False
        -- Asking for the last one and asking whether there is one at all are
        -- the same question, so ask it once.
        case reverse xs of
            [] -> qlogDebug conn $ Debug "ping NULL"
            spkt : _ -> do
                let ping = spPlainPacket spkt
                let sizbuf@(SizedBuffer buf _) = encryptRes conn
                (bytes, padlen) <- encodePlainPacket conn sizbuf ping (Just maxSiz)
                when (bytes > 0) $ do
                    now <- getTimeMicrosecond
                    sendOrLose conn $ sendToPath conn pathInfo buf bytes
                    addTxBytes conn bytes
                    addPathTxBytes pathInfo bytes
                    path <- readTVarIO $ pathNumber pathInfo
                    let sentPacket0 = fixSentPacket spkt bytes padlen
                        sentPacket =
                            sentPacket0
                                { spTimeSent = now
                                , spStreamResets = resets
                                , spPath = path
                                }
                    qlogSent conn sentPacket now
                    onPacketSent ldcc sentPacket

----------------------------------------------------------------

construct
    :: Connection
    -> EncryptionLevel
    -> [Frame]
    -> Bool
    -> IO [SentPacket]
construct conn lvl frames multilevel = do
    discarded <- getPacketNumberSpaceDiscarded ldcc lvl
    if discarded
        then return []
        else do
            established <- isConnectionEstablished conn
            if established || multilevel
                then do
                    constructTargetPacket
                else do
                    ppkt0 <- constructLowerAckPacket
                    ppkt1 <- constructTargetPacket
                    return (ppkt0 ++ ppkt1)
  where
    ldcc = connLDCC conn
    constructLowerAckPacket = do
        let lvl' = case lvl of
                HandshakeLevel -> InitialLevel
                RTT1Level -> HandshakeLevel
                _ -> RTT1Level
        if lvl' == RTT1Level
            then return []
            else do
                ppns <- getPeerPacketNumbers ldcc lvl'
                if nullPeerPacketNumbers ppns
                    then return []
                    else mkPlainPacket conn lvl' [] ppns
    constructTargetPacket
        | null frames = do
            -- ACK only packet
            resetDealyedAck conn
            ppns <- getPeerPacketNumbers ldcc lvl
            if nullPeerPacketNumbers ppns
                then return []
                else
                    if lvl == RTT1Level
                        then do
                            prevppns <- getPreviousRTT1PPNs ldcc
                            if ppns /= prevppns
                                then do
                                    setPreviousRTT1PPNs ldcc ppns
                                    mkPlainPacket conn lvl [] ppns
                                else return []
                        else mkPlainPacket conn lvl [] ppns
        | otherwise = do
            resetDealyedAck conn
            ppns <- getPeerPacketNumbers ldcc lvl
            mkPlainPacket conn lvl frames ppns

mkPlainPacket
    :: Connection -> EncryptionLevel -> [Frame] -> PeerPacketNumbers -> IO [SentPacket]
mkPlainPacket conn lvl frames0 ppns = do
    let ackEli
            | null frames0 = False
            | otherwise = True
    frames <- case fromPeerPacketNumbers ppns of
        [] -> return frames0
        l : ls -> do
            heldBack <- getAckDelay (connLDCC conn) lvl l
            return $ mkAck l ls heldBack : frames0
    header <- mkHeader conn lvl
    mypn <- nextPacketNumber conn
    let convert = onPlainCreated $ connHooks conn
        plain = convert lvl $ Plain (Flags 0) mypn frames 0
        ppkt = PlainPacket header plain
    return [mkSentPacket mypn lvl ppkt ppns ackEli]
  where
    mkAck l ls = Ack (capAckInfo maxAckFrameSize $ toAckInfo l ls) . toAckDelay e
    e = fromIntegral $ ackDelayExponent $ getMyParameters conn

-- | What an ACK frame may take.  A 1200-octet 1-RTT packet holding the
--   largest STREAM frame built here (1059) has about 100 octets left
--   after its header and tag; more would be cut off when encoded.
maxAckFrameSize :: Int
maxAckFrameSize = 64

mkHeader :: Connection -> EncryptionLevel -> IO Header
mkHeader conn lvl = do
    ver <- getVersion conn
    mycid <- getMyCID conn
    peercid <- getPeerCID conn
    token <- if lvl == InitialLevel then getToken conn else return ""
    return $ case lvl of
        InitialLevel -> Initial ver peercid mycid token
        RTT0Level -> RTT0 ver peercid mycid
        HandshakeLevel -> Handshake ver peercid mycid
        RTT1Level -> Short peercid

----------------------------------------------------------------

data Switch
    = SwPing EncryptionLevel
    | SwOut Output
    | SwStrm

sender :: Connection -> IO ()
sender conn = handleLogT logAction loop
  where
    loop = do
        next <-
            -- Another thread has ended it: 'sendFinal' sends the rest, and
            -- an application that saw the end and returned is not a normal
            -- end, which is what 'ExitConnection' would say.
            atomically $
                (Ended <$ connectionEndedSTM conn)
                    `orElse` ( do
                                done <- readTVar $ connDone conn
                                a <- isEmptyPingSTM (connLDCC conn)
                                b <- isEmptyOutputSTM conn
                                c <- isEmptyStreamSTM conn
                                if done
                                    then return $ if a && b && c then Exit else Send
                                    else if (not a || not b || not c) then return Send else retry
                             )
        case next of
            Exit -> E.throwIO ExitConnection
            Ended -> return ()
            Send -> do
                -- Between two sends, so this thread is not inside a call
                -- on any of them.
                closeRetiredSockets conn
                sendP conn
                loop
    logAction msg = connDebugLog conn ("debug: sender: " <> msg)

data Next = Send | Exit | Ended

sendP :: Connection -> IO ()
sendP conn = atomically (takeSwitch conn) >>= sendSwitch conn

-- | 'sendP' if something is queued, whether it was.
sendPNow :: Connection -> IO Bool
sendPNow conn = do
    mx <- atomically $ (Just <$> takeSwitch conn) `orElse` return Nothing
    case mx of
        Nothing -> return False
        Just x -> True <$ sendSwitch conn x

takeSwitch :: Connection -> STM Switch
takeSwitch conn =
    (SwPing <$> takePingSTM (connLDCC conn))
        `orElse` (SwOut <$> takeOutputSTM conn)
        `orElse` (SwStrm <$ (isEmptyStreamSTM conn >>= check . not))

sendSwitch :: Connection -> Switch -> IO ()
sendSwitch conn x =
    case x of
        SwPing lvl -> sendPingPacket conn lvl
        SwOut out -> sendOutput conn out
        SwStrm -> sendStreams conn

sendFinal :: Connection -> IO ()
sendFinal conn = do
    -- Draining: nothing goes to a peer that has closed.
    closed <- isPeerClosed conn
    unless closed $ loop 30
  where
    -- What is queued already, without waiting for more.  A timeout of
    -- 10 usec around 'sendP' did this, and could cut a send short.
    loop :: Int -> IO ()
    loop 0 = return ()
    loop n = do
        sent <- sendPNow conn
        when sent $ loop (n - 1)

----------------------------------------------------------------

discardClientInitialPacketNumberSpace :: Connection -> IO ()
discardClientInitialPacketNumberSpace conn
    | isClient conn = do
        let ldcc = connLDCC conn
        discarded <- getAndSetPacketNumberSpaceDiscarded ldcc InitialLevel
        unless discarded $ fire conn (Microseconds 100000) $ do
            dropSecrets conn InitialLevel
            clearCryptoStream conn InitialLevel
            onPacketNumberSpaceDiscarded ldcc InitialLevel
    | otherwise = return ()

sendOutput :: Connection -> Output -> IO ()
sendOutput conn (OutControl RTT1Level []) = do
    exist <- atomically $ do
        b1 <- not <$> isEmptyCryptoSTM conn
        b2 <- not <$> isEmptyOutputSTM conn
        b3 <- not <$> isEmptyStreamSTM conn
        return (b1 || b2 || b3)
    unless exist $ construct conn RTT1Level [] False >>= sendPacket conn
sendOutput conn (OutControl lvl frames) = do
    mout <- tryPeekOutput conn
    room <- subtract packetOverhead <$> getMaxPacketSize conn
    case mout of
        -- Merged only where they all fit in one packet.
        Just (OutControl lvl' frames')
            | lvl == lvl' && sum (map frameBound $ frames ++ frames') <= room -> do
                construct conn lvl (frames ++ frames') False >>= sendPacket conn
                void $ atomically $ takeOutputSTM conn
        _ -> construct conn lvl frames False >>= sendPacket conn
    when (lvl == HandshakeLevel) $ discardClientInitialPacketNumberSpace conn
sendOutput conn (OutHandshake lcs0) = do
    let convert = onTLSHandshakeCreated $ connHooks conn
        (lcs, wait) = convert lcs0
    -- only for h3spec
    when wait $ wait0RTTReady conn
    sendCryptoFragments conn lcs
    when (any (\(l, _) -> l == HandshakeLevel) lcs) $
        discardClientInitialPacketNumberSpace conn
sendOutput conn (OutPathProbe pathInfo mcid frames) =
    sendPathProbe conn pathInfo mcid frames
sendOutput conn (OutRetrans (PlainPacket hdr0 plain0) resets) = do
    frames <- adjustForRetransmit conn resets $ plainFrames plain0
    let lvl = levelFromHeader hdr0
    fitted <- fitCrypto conn lvl frames
    forM_ fitted $ \fs ->
        construct conn lvl fs False >>= sendPacket conn . withStreamResets resets

levelFromHeader :: Header -> EncryptionLevel
levelFromHeader hdr
    | lvl == RTT0Level = RTT1Level
    | otherwise = lvl
  where
    lvl = packetEncryptionLevel hdr

streamResets :: [Stream] -> StreamResets
streamResets ss = StreamResets [(streamId s, streamResetTx s) | s <- ss]

-- | Giving the packets the streams whose STREAM frames they may carry.
withStreamResets :: StreamResets -> [SentPacket] -> [SentPacket]
withStreamResets resets = map $ \spkt -> spkt{spStreamResets = resets}

adjustForRetransmit :: Connection -> StreamResets -> [Frame] -> IO [Frame]
adjustForRetransmit conn (StreamResets resets) = go
  where
    go [] = return []
    go (Padding{} : xs) = go xs
    go (Ack{} : xs) = go xs
    go (MaxStreamData sid _ : xs) = do
        mstrm <- findStream conn sid
        case mstrm of
            Nothing -> go xs
            Just strm -> do
                newMax <- getRxMaxStreamData strm
                let r = MaxStreamData sid newMax
                rs <- go xs
                return (r : rs)
    go (MaxData{} : xs) = do
        newMax <- getRxMaxData conn
        let r = MaxData newMax
        rs <- go xs
        return (r : rs)
    go (Datagram{} : xs) = go xs
    -- RFC 9000 Sec 13.3: "Responses to path validation using PATH_RESPONSE
    -- frames are sent just once."  The peer sends a new PATH_CHALLENGE if
    -- it needs one.  Resent, a PATH_RESPONSE flood would never leave us.
    go (PathResponse{} : xs) = go xs
    -- RFC 9000 Sec 13.3: a new payload each time, so never resent.  Resent,
    -- it also went to the path in use, whichever path it was for.
    go (PathChallenge{} : xs) = go xs
    -- RFC 9000 Sec 13.3: stream data is resent "unless the endpoint has sent
    -- a RESET_STREAM for that stream".
    go (x@(StreamF sid _ _ _) : xs) = do
        reset <- case lookup sid resets of
            Nothing -> return False
            Just var -> (== ResetSent) <$> readTVarIO var
        rs <- go xs
        return $ if reset then rs else x : rs
    go (x : xs) = do
        rs <- go xs
        return (x : rs)

limitationC :: Int
limitationC = 1024

-- | How much CRYPTO data a packet of the level may carry.  The token of a
--   client's Initial, which the server chooses, takes its room.
cryptoLimit :: Connection -> EncryptionLevel -> IO Int
cryptoLimit conn InitialLevel = do
    maxSiz <- getMaxPacketSize conn
    min limitationC . cryptoRoom maxSiz <$> getToken conn
cryptoLimit _ _ = return limitationC

-- | The frames to be sent again, divided into packets.  A CRYPTO frame may
--   have been made before a Retry gave a longer token.
fitCrypto :: Connection -> EncryptionLevel -> [Frame] -> IO [[Frame]]
fitCrypto conn InitialLevel frames = do
    most <- cryptoLimit conn InitialLevel
    return $ divideCrypto most frames
fitCrypto _ _ frames = return [frames]

thresholdC :: Int
thresholdC = 200

sendCryptoFragments :: Connection -> [(EncryptionLevel, CryptoData)] -> IO ()
sendCryptoFragments _ [] = return ()
sendCryptoFragments conn lcs@((lvl0, _) : _) = do
    room <- cryptoLimit conn lvl0
    loop room id lcs
  where
    multilevel = length lcs >= 2
    loop
        :: Int
        -> ([SentPacket] -> [SentPacket])
        -> [(EncryptionLevel, CryptoData)]
        -> IO ()
    loop _ build0 [] = do
        let spkts0 = build0 []
        unless (null spkts0) $ sendPacket conn spkts0
    loop len0 build0 ((lvl, bs) : xs) | BS.length bs > len0 = do
        let (target, rest) = BS.splitAt len0 bs
        frame1 <- cryptoFrame conn target lvl
        spkts1 <- construct conn lvl [frame1] multilevel
        sendPacket conn $ build0 spkts1
        -- to calculate multilevel again, let's call sendCryptoFragments
        sendCryptoFragments conn ((lvl, rest) : xs)
    loop _ build0 [(lvl, bs)] = do
        frame1 <- cryptoFrame conn bs lvl
        spkts1 <- construct conn lvl [frame1] multilevel
        sendPacket conn $ build0 spkts1
    loop len0 build0 ((lvl, bs) : xs) | len0 - BS.length bs < thresholdC = do
        frame1 <- cryptoFrame conn bs lvl
        spkts1 <- construct conn lvl [frame1] multilevel
        sendPacket conn $ build0 spkts1
        loop limitationC id xs
    loop len0 build0 ((lvl, bs) : xs) = do
        frame1 <- cryptoFrame conn bs lvl
        spkts1 <- construct conn lvl [frame1] multilevel
        let len1 = len0 - BS.length bs
            build1 = build0 . (spkts1 ++)
        loop len1 build1 xs

----------------------------------------------------------------

-- | What the STREAM frames of a packet of the given size may take: what it
--   has room for past 'packetOverhead', kept for its header, an ACK frame
--   and the AEAD tag, and the header of one STREAM frame.
streamBudget :: Int -> Int
streamBudget maxSiz = maxSiz - packetOverhead + streamFrameMaxOverhead

-- | Sending what the streams have queued, once the congestion window has
--   room for it.  Taken from the queue only then: waiting, it stays there,
--   and the sender goes back to anything else that comes up meanwhile.
sendStreams :: Connection -> IO ()
sendStreams conn = do
    maxSiz <- getMaxPacketSize conn
    mwait <- startPacing ldcc maxSiz
    r <-
        atomically $
            (Just <$> waitRoomSTM ldcc maxSiz mwait)
                `orElse` (Nothing <$ elsewhere)
    case r of
        Nothing -> return ()
        Just Nothing -> endPacing ldcc maxSiz >> sendStreams conn
        Just (Just mx) -> sendWith maxSiz mx
  where
    ldcc = connLDCC conn
    sendWith maxSiz r = case r of
        -- A probe for the handshake, which STREAM frames are not.
        Just lvl
            | lvl `elem` [InitialLevel, HandshakeLevel] -> sendPingPacket conn lvl
        Nothing -> do
            mgso <- readIORef $ connGSO conn
            established <- isConnectionEstablished conn
            room <- atomically $ windowRoomSTM ldcc
            paced <- getTimeMicrosecond >>= pacingRoom ldcc maxSiz
            pathInfo <- getPathInfo conn
            pathRoom <- antiAmplificationRoom conn pathInfo
            let k =
                    minimum
                        [ gsoMaxSegments
                        , room `div` maxSiz
                        , paced `div` maxSiz
                        , pathRoom `div` maxSiz
                        , gsoBufferSize `div` maxSiz
                        ]
            case mgso of
                Just gso | established && k >= 2 -> sendStreamsGSO conn gso pathInfo maxSiz k
                _ -> sendOne Nothing
        mx -> sendOne mx
    -- Control frames go out first, and the end is for the sender loop.
    elsewhere =
        connectionEndedSTM conn
            `orElse` (isEmptyOutputSTM conn >>= check . not)
    sendOne mx = do
        maxSiz <- getMaxPacketSize conn
        msf <- takeStreamFrames conn (streamBudget maxSiz)
        case msf of
            -- All of it was for reset streams: the probe is still owed.
            Nothing -> mapM_ (sendPingPacket conn) mx
            Just sf -> do
                ready <- isConnection1RTTReady conn
                let lvl
                        | ready = RTT1Level
                        | otherwise = RTT0Level
                spkts <- streamPackets conn lvl sf
                sendingFins conn (sfFinished sf) $ sendBuilt conn maxSiz mx spkts

-- | Sending up to the given number of full packets of stream data at
--   once with GSO, to the path that number was found for.  Ack-eliciting
--   packets are padded to the full size (see 'sendBuilt'), so all but the
--   last are the same size, which GSO asks.
sendStreamsGSO :: Connection -> GSO -> PathInfo -> Int -> Int -> IO ()
sendStreamsGSO conn (GSO gso (SizedBuffer buf0 _)) pathInfo maxSiz k = do
    (spkts, finished, bytes, rest) <- fill 0 id [] 0
    sendingFins conn finished $ sendFilled spkts bytes rest
  where
    sendFilled spkts bytes rest = do
        unless (null spkts) $ do
            r <- E.try $ gso pathInfo buf0 bytes maxSiz
            case r of
                Right () -> return ()
                Left (e :: E.IOException)
                    -- Not on this path after all: one datagram at a time from
                    -- now on, these first.
                    | gsoRefused e -> do
                        connDebugLog conn $ "GSO: " <> bhow e
                        disableGSO conn
                        forM_ [0, maxSiz .. bytes - 1] $ \off ->
                            sendOrLose conn $
                                sendToPath conn pathInfo (buf0 `plusPtr` off) (min maxSiz (bytes - off))
                    -- Lost like any datagram, as in 'sendOrLose'.
                    | otherwise -> connDebugLog conn $ "send: " <> bhow e
            accountSent conn pathInfo bytes spkts
        -- What did not make one packet, after what was taken before it.
        sendBuilt conn maxSiz Nothing rest
    -- The packets in the buffer, the streams whose FIN they carry, the
    -- octets they take, and packets to send on their own after them.
    fill i build fins off
        | i >= k = stop
        | otherwise = do
            msf <- takeStreamFrames conn (streamBudget maxSiz)
            case msf of
                Nothing -> stop
                Just sf -> do
                    xs <- streamPackets conn RTT1Level sf
                    case xs of
                        [spkt] -> do
                            let buf = SizedBuffer (buf0 `plusPtr` off) maxSiz
                            (bytes, padlen) <-
                                encodePlainPacket conn buf (spPlainPacket spkt) (Just maxSiz)
                            let fins' = sfFinished sf ++ fins
                                build' = build . (fixSentPacket spkt bytes padlen :)
                            if
                                -- No key any more: nothing to send.
                                | bytes <= 0 -> return (build [], fins', off, [])
                                | bytes == maxSiz -> fill (i + 1) build' fins' (off + bytes)
                                -- Short: it can only be the last.
                                | otherwise -> return (build' [], fins', off + bytes, [])
                        spkts -> return (build [], sfFinished sf ++ fins, off, spkts)
      where
        stop = return (build [], fins, off, [])

----------------------------------------------------------------

-- | Sending what carries the FINs of the streams, then marking them as sent.
sendingFins :: Connection -> [Stream] -> IO () -> IO ()
sendingFins _ [] send = send
sendingFins conn finished send =
    (going True >> send >> mapM_ syncFinTx finished) `E.finally` going False
  where
    going = atomically . writeTVar (connFinSending conn)

-- | The packets of the STREAM frames taken, each knowing the streams it
--   carries data of, so that none is sent again once they are reset.
streamPackets
    :: Connection -> EncryptionLevel -> StreamFrames -> IO [SentPacket]
streamPackets conn lvl StreamFrames{..} =
    withStreamResets (streamResets sfCarried) <$> construct conn lvl sfFrames False

-- | A datagram the socket would not take is lost like any other, and
--   recovery sends what it carried again.  ENETUNREACH while the network
--   changes used to end the connection that migration is there to save.
sendOrLose :: Connection -> IO () -> IO ()
sendOrLose conn io =
    io `E.catch` \(e :: E.IOException) ->
        connDebugLog conn $ "send: " <> bhow e
