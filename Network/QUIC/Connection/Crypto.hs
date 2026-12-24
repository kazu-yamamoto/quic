{-# LANGUAGE CPP #-}
{-# LANGUAGE MultiWayIf #-}
{-# LANGUAGE RecordWildCards #-}

module Network.QUIC.Connection.Crypto (
    setEncryptionLevel,
    waitEncryptionLevelSTM,
    putOffCrypto,
    --
    getCipher,
    setCipher,
    getTLSMode,
    getApplicationProtocol,
    setNegotiated,
    --
    dropSecrets,
    keepInitialKeys,
    getPrevInitialKeys,
    --
    initializeCoder,
    initializeCoder1RTT,
    updateCoder1RTT,
    genNiteCoder,
    getCoder,
    getProtector,
    --
    getCurrentKeyPhase,
    setCurrentKeyPhase,
    initiateKeyUpdate,
    updateWornKey,
    followKeyPhase,
) where

import Control.Concurrent.STM
import Network.QUIC.Types.Int64Set qualified as IntSet
import Network.TLS.QUIC

import Network.QUIC.Connection.Misc
import Network.QUIC.Connection.Types
import Network.QUIC.Connector
import Network.QUIC.Crypto
import Network.QUIC.Imports
import Network.QUIC.Recovery (getLargestAcked)
import Network.QUIC.Types

----------------------------------------------------------------

setEncryptionLevel :: Connection -> EncryptionLevel -> IO ()
setEncryptionLevel Connection{..} lvl = atomically $ do
    writeTVar (encryptionLevel connState) lvl
    case lvl of
        HandshakeLevel -> do
            flush RTT0Level
            flush HandshakeLevel
        RTT1Level -> flush RTT1Level
        _ -> return ()
  where
    -- Emptied as well, or the packets stay for the connection's life.
    flush l = do
        let tv = pendingQ ! l
        readTVar tv >>= mapM_ (prependRecvQ connRecvQ)
        writeTVar tv []

-- | Keeping a packet until its keys are there, unless 'maxPendingPackets'
--   are kept already, which a peer not finishing the handshake could
--   otherwise push without bound.  'False' if it is dropped.
putOffCrypto :: Connection -> EncryptionLevel -> ReceivedPacket -> IO Bool
putOffCrypto Connection{..} lvl rpkt = atomically $ do
    let tv = pendingQ ! lvl
    rpkts <- readTVar tv
    if length rpkts < maxPendingPackets
        then writeTVar tv (rpkt : rpkts) >> return True
        else return False

waitEncryptionLevelSTM :: Connection -> EncryptionLevel -> STM ()
waitEncryptionLevelSTM Connection{..} lvl = do
    l <- readTVar $ encryptionLevel connState
    check (l >= lvl)

----------------------------------------------------------------

getCipher :: Connection -> EncryptionLevel -> IO Cipher
getCipher Connection{..} lvl = readArray ciphers lvl

setCipher :: Connection -> EncryptionLevel -> Cipher -> IO ()
setCipher Connection{..} lvl cipher = writeArray ciphers lvl cipher

----------------------------------------------------------------

getTLSMode :: Connection -> IO HandshakeMode13
getTLSMode Connection{..} = tlsHandshakeMode <$> readIORef negotiated

getApplicationProtocol :: Connection -> IO (Maybe NegotiatedProtocol)
getApplicationProtocol Connection{..} = applicationProtocol <$> readIORef negotiated

setNegotiated
    :: Connection
    -> HandshakeMode13
    -> Maybe NegotiatedProtocol
    -> ApplicationSecretInfo
    -> IO ()
setNegotiated Connection{..} mode mproto appSecInf =
    writeIORef
        negotiated
        Negotiated
            { tlsHandshakeMode = mode
            , applicationProtocol = mproto
            , applicationSecretInfo = appSecInf
            }

----------------------------------------------------------------

dropSecrets :: Connection -> EncryptionLevel -> IO ()
dropSecrets Connection{..} lvl = do
    writeArray coders lvl initialCoder
    writeArray protectors lvl initialProtector
    when (lvl == InitialLevel) $ writeIORef prevInitialKeys Nothing
    -- Nothing more is decrypted there.  0-RTT shares its record with 1-RTT.
    when (lvl == InitialLevel || lvl == HandshakeLevel) $
        writeIORef (peerReceived ! lvl) IntSet.empty

-- | Keeping the Initial keys we have, before they are replaced with the ones
--   for a version we chose ourselves.
--
-- A server that settles on a compatible version (RFC 9368) answers in it, but
-- the client hears of that only when the answer arrives.  Until then it
-- retransmits its Initial packets in the version it started with, and without
-- the keys for that version they are so much noise: the server cannot pick up
-- the handshake from them, and has to wait out its own PTO instead -- a
-- second, then two, then four, with the client's retransmissions falling into
-- it unread.
keepInitialKeys :: Connection -> IO ()
keepInitialKeys conn@Connection{..} = do
    coder <- getCoder conn InitialLevel False
    protector <- getProtector conn InitialLevel
    writeIORef prevInitialKeys $ Just (coder, protector)

getPrevInitialKeys :: Connection -> IO (Maybe (Coder, Protector))
getPrevInitialKeys Connection{..} = readIORef prevInitialKeys

----------------------------------------------------------------

initializeCoder :: Connection -> EncryptionLevel -> TrafficSecrets a -> IO ()
initializeCoder conn lvl sec = do
    ver <-
        if lvl == RTT0Level
            then return $ getOriginalVersion conn
            else getVersion conn
    cipher <- getCipher conn lvl
    (coder, protector) <- genNiteCoder (isClient conn) ver cipher sec
    writeArray (coders conn) lvl coder
    writeArray (protectors conn) lvl protector

initializeCoder1RTT :: Connection -> TrafficSecrets ApplicationSecret -> IO ()
initializeCoder1RTT conn sec = do
    ver <- getVersion conn
    cipher <- getCipher conn RTT1Level
    (coder, protector) <- genNiteCoder (isClient conn) ver cipher sec
    let coder1 = Coder1RTT coder sec
    writeArray (coders1RTT conn) False coder1
    writeArray (protectors conn) RTT1Level protector
    updateCoder1RTT conn True

updateCoder1RTT :: Connection -> Bool -> IO ()
updateCoder1RTT conn nextPhase = do
    ver <- getVersion conn
    cipher <- getCipher conn RTT1Level
    Coder1RTT coder secN <- readArray (coders1RTT conn) (not nextPhase)
    let secN1 = updateSecret ver cipher secN
    coderN1 <- genNiteCoder1RTT (isClient conn) ver cipher secN1 coder
    let nextCoder = Coder1RTT coderN1 secN1
    writeArray (coders1RTT conn) nextPhase nextCoder

updateSecret
    :: Version
    -> Cipher
    -> TrafficSecrets ApplicationSecret
    -> TrafficSecrets ApplicationSecret
updateSecret ver cipher (ClientTrafficSecret cN, ServerTrafficSecret sN) = secN1
  where
    Secret cN1 = nextSecret ver cipher $ Secret cN
    Secret sN1 = nextSecret ver cipher $ Secret sN
    secN1 = (ClientTrafficSecret cN1, ServerTrafficSecret sN1)

genNiteCoder
    :: Bool -> Version -> Cipher -> TrafficSecrets a -> IO (Coder, Protector)
genNiteCoder cli ver cipher (ClientTrafficSecret c, ServerTrafficSecret s) = do
    -- AES-GCM goes through crypton's one-call interface where it can: the
    -- key schedule and the table of multiples of H are built once for the
    -- key rather than once for every packet, and the header protection mask
    -- comes back from the same call as the ciphertext.  ChaCha20-Poly1305
    -- has no equivalent there and takes the path below.
    mgcm <- newGcmMask cipher txHeaderKey
    menc <- case mgcm of
        Just (gm, _, _) -> makeGcmEncrypt cipher gm txPayloadKey txPayloadIV
        Nothing -> return Nothing
    (enc, set, wmask, mgm) <- case (mgcm, menc) of
        (Just (gm, s', w'), Just e) -> return (e, s', w', Just gm)
        _ -> do
            (s', w') <- makeNiteProtector cipher txHeaderKey
            return (makeNiteEncrypt cipher txPayloadKey txPayloadIV, s', w', Nothing)
    let dec = case makeGcmDecrypt cipher rxPayloadKey rxPayloadIV of
            Just d -> d
            Nothing -> makeNiteDecrypt cipher rxPayloadKey rxPayloadIV
    let coder =
            Coder
                { encrypt = enc
                , decrypt = dec
                , gcmMask = mgm
                }
    let protector =
            Protector
                { setSample = set
                , withMask = wmask
                , unprotect = unp
                }
    return (coder, protector)
  where
    txSecret
        | cli = Secret c
        | otherwise = Secret s
    rxSecret
        | cli = Secret s
        | otherwise = Secret c
    txPayloadKey = aeadKey ver cipher txSecret
    txPayloadIV = initialVector ver cipher txSecret
    txHeaderKey = headerProtectionKey ver cipher txSecret
    rxPayloadKey = aeadKey ver cipher rxSecret
    rxPayloadIV = initialVector ver cipher rxSecret
    rxHeaderKey = headerProtectionKey ver cipher rxSecret
    unp = protectionMask cipher rxHeaderKey

genNiteCoder1RTT
    :: Bool -> Version -> Cipher -> TrafficSecrets a -> Coder -> IO Coder
genNiteCoder1RTT cli ver cipher (ClientTrafficSecret c, ServerTrafficSecret s) oldcoder = do
    -- The protector is kept, so with AES-GCM the new key must write the
    -- mask where it reads.
    enc <- case gcmMask oldcoder of
        Just gm -> fromMaybe failed <$> makeGcmEncrypt cipher gm txPayloadKey txPayloadIV
        Nothing -> return $ makeNiteEncrypt cipher txPayloadKey txPayloadIV
    let dec = case makeGcmDecrypt cipher rxPayloadKey rxPayloadIV of
            Just d -> d
            Nothing -> makeNiteDecrypt cipher rxPayloadKey rxPayloadIV
    let coder =
            Coder
                { encrypt = enc
                , decrypt = dec
                , gcmMask = gcmMask oldcoder
                }
    return coder
  where
    txSecret
        | cli = Secret c
        | otherwise = Secret s
    rxSecret
        | cli = Secret s
        | otherwise = Secret c
    txPayloadKey = aeadKey ver cipher txSecret
    txPayloadIV = initialVector ver cipher txSecret
    rxPayloadKey = aeadKey ver cipher rxSecret
    rxPayloadIV = initialVector ver cipher rxSecret
    -- Not reached: the cipher and the key length were good for generation 0.
    failed _ _ _ _ = return (-1)

getCoder :: Connection -> EncryptionLevel -> Bool -> IO Coder
getCoder conn RTT1Level k = coder1RTT <$> readArray (coders1RTT conn) k
getCoder conn lvl _ = readArray (coders conn) lvl

getProtector :: Connection -> EncryptionLevel -> IO Protector
getProtector conn lvl = readArray (protectors conn) lvl

----------------------------------------------------------------

getCurrentKeyPhase :: Connection -> IO (Bool, PacketNumber)
getCurrentKeyPhase Connection{..} = readIORef currentKeyPhase

setCurrentKeyPhase :: Connection -> Bool -> PacketNumber -> IO ()
setCurrentKeyPhase Connection{..} k pn = writeIORef currentKeyPhase (k, pn)

-- | Starting a key update (RFC 9001 Sec 6.1), 'False' if one may not start
--   yet: before the handshake is confirmed, while the peer has not followed
--   the last one, or before a packet sent in the current phase is acked.
initiateKeyUpdate :: Connection -> IO Bool
initiateKeyUpdate conn@Connection{..} = do
    -- Established: Finished verified (server), HANDSHAKE_DONE (client).
    confirmed <- isConnectionEstablished conn
    KeyUpdateState awaiting first <- readIORef keyUpdateState
    acked <- getLargestAcked connLDCC RTT1Level
    if not confirmed || awaiting || acked < first
        then return False
        else do
            (ckp, cpn) <- getCurrentKeyPhase conn
            next <- readIORef $ packetNumber connState
            writeIORef keyUpdateState $ KeyUpdateState True next
            newKeyPackets conn
            -- The keys of the next phase are ready, made with the current.
            setCurrentKeyPhase conn (not ckp) cpn
            return True

-- | Starting a key update once the key in use has protected half of what it
--   may (RFC 9001 Sec 6.6), which leaves the other half for the update to
--   become possible.  To be called by the receiver, as 'followKeyPhase' is.
updateWornKey :: Connection -> IO ()
updateWornKey conn@Connection{..} = do
    protected <- readIORef connKeyPackets
    cipher <- getCipher conn RTT1Level
    when (protected >= confidentialityLimit cipher `div` 2) $
        void $
            initiateKeyUpdate conn

-- | Counting anew for the next key.  Called before the sender can take that
--   key, so that none of the packets it protects is missed.
newKeyPackets :: Connection -> IO ()
newKeyPackets Connection{..} = atomicWriteIORef connKeyPackets 0

-- | Keeping up with the key phase of a 1-RTT packet the peer sent, which
--   decrypted with the keys of that phase.
followKeyPhase :: Connection -> Bool -> PacketNumber -> IO ()
followKeyPhase conn@Connection{..} nkp pn = do
    (ckp, cpn) <- getCurrentKeyPhase conn
    KeyUpdateState awaiting _ <- readIORef keyUpdateState
    if
        -- The peer has followed ours: the old keys give way to the next.
        | awaiting && nkp == ckp -> do
            setCurrentKeyPhase conn ckp pn
            updateCoder1RTT conn (not ckp)
            modifyIORef' keyUpdateState $ \s -> s{keyUpdateAwaiting = False}
        -- The peer has started one.  While ours is not followed, a packet
        -- in the other phase is an old one, not a new update.
        | not awaiting && nkp /= ckp && pn > cpn -> do
            newKeyPackets conn
            setCurrentKeyPhase conn nkp pn
            updateCoder1RTT conn ckp -- ckp is now next
            next <- readIORef $ packetNumber connState
            writeIORef keyUpdateState $ KeyUpdateState False next
        | otherwise -> return ()
