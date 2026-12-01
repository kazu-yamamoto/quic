{-# LANGUAGE CPP #-}

module Network.QUIC.Packet.Encode (
    --    encodePacket
    encodeVersionNegotiationPacket,
    encodeRetryPacket,
    encodePlainPacket,
    encodeInitialRefusal,
    makeStatelessReset,
) where

import qualified Data.ByteString as BS
import qualified Data.ByteString.Short as Short
import Foreign.Marshal.Alloc (allocaBytes)
import System.Random (getStdRandom, randomRIO)
#if MIN_VERSION_random(1,3,0)
import System.Random (uniformByteString)
#else
import System.Random (genByteString)
#endif
import Foreign.ForeignPtr
import Foreign.Ptr
import Foreign.Storable (peek)

import Network.QUIC.Connection
import Network.QUIC.Crypto
import Network.QUIC.Imports
import Network.QUIC.Packet.Frame
import Network.QUIC.Packet.Header
import Network.QUIC.Packet.Number
import Network.QUIC.Parameters
import Network.QUIC.Types

----------------------------------------------------------------

-- | This is not used internally.

{-
encodePacket :: Connection -> PacketO -> IO [ByteString]
encodePacket _    (PacketOV pkt) = (:[]) <$> encodeVersionNegotiationPacket pkt
encodePacket _    (PacketOR pkt) = (:[]) <$> encodeRetryPacket pkt
encodePacket conn (PacketOP pkt) = fst   <$> encodePlainPacket conn pkt Nothing
-}

----------------------------------------------------------------

encodeVersionNegotiationPacket :: VersionNegotiationPacket -> IO ByteString
-- IDs of up to 255 octets each, as any version may have, and the versions.
encodeVersionNegotiationPacket (VersionNegotiationPacket dCID sCID vers) = withWriteBuffer defaultQUICPacketSize $ \wbuf -> do
    Flags flags <- versionNegotiationPacketType
    write8 wbuf flags
    -- ver .. sCID
    encodeLongHeader wbuf Negotiation dCID sCID
    -- vers
    mapM_ (\(Version ver) -> write32 wbuf ver) vers
    -- no header protection
    return ()

----------------------------------------------------------------

-- | An Initial packet closing with CONNECTION_REFUSED, made without a
--   connection: the keys are the ones the client's Destination Connection
--   ID gives (RFC 9001 Sec 5.2), and that ID is our Source Connection ID.
encodeInitialRefusal :: Version -> CID -> CID -> IO ByteString
encodeInitialRefusal ver peerCID origCID =
    allocaBytes bufLen $ \buf -> allocaBytes bufLen $ \encBuf -> do
        (coder, protector) <-
            genNiteCoder False ver defaultCipher $ initialSecrets ver origCID
        wbuf <- newWriteBuffer buf bufLen
        (epn, epnLen) <-
            encodeLongHeaderPP' True wbuf InitialPacketType ver peerCID origCID (Flags 0) 0
        encodeInt' wbuf 0 -- token
        (len, _) <-
            protectPayloadHeader'
                encBuf
                defaultCipher
                coder
                protector
                wbuf
                [ConnectionClose ConnectionRefused 0 Short.empty]
                0
                epn
                epnLen
                buf
                Nothing
                InitialLevel
        if len < 0 then return BS.empty else BS.packCStringLen (castPtr buf, len)
  where
    bufLen = 1500

encodeRetryPacket :: RetryPacket -> IO ByteString
encodeRetryPacket (RetryPacket ver dCID sCID token (Left odCID)) = withWriteBuffer maximumQUICHeaderSize $ \wbuf -> do
    save wbuf
    Flags flags <- retryPacketType ver
    write8 wbuf flags
    encodeLongHeader wbuf ver dCID sCID
    copyByteString wbuf token
    siz <- savingSize wbuf
    pseudo0 <- extractByteString wbuf $ negate siz
    let tag = calculateIntegrityTag ver odCID pseudo0
    copyByteString wbuf tag
    -- no header protection
    return ()
-- only for testing
encodeRetryPacket (RetryPacket ver dCID sCID token (Right (_, tag))) = withWriteBuffer maximumQUICHeaderSize $ \wbuf -> do
    save wbuf
    Flags flags <- retryPacketType ver
    write8 wbuf flags
    encodeLongHeader wbuf ver dCID sCID
    copyByteString wbuf token
    copyByteString wbuf tag
    -- no header protection
    return ()

----------------------------------------------------------------

-- WriteBuffer: protect(header) + encrypt(plain_frames)
-- encodeBuf:   plain_frames

encodePlainPacket
    :: Connection -> SizedBuffer -> PlainPacket -> Maybe Int -> IO (Int, Int)
encodePlainPacket conn (SizedBuffer buf bufsiz) ppkt@(PlainPacket _ plain) mlen = do
    let mlen'
            | isNoPaddings (plainMarks plain) = Nothing
            | otherwise = mlen
    wbuf <- newWriteBuffer buf bufsiz
    encodePlainPacket' conn wbuf ppkt mlen'

encodePlainPacket'
    :: Connection -> WriteBuffer -> PlainPacket -> Maybe Int -> IO (Int, Int)
encodePlainPacket' conn wbuf (PlainPacket (Initial ver dCID sCID token) (Plain flags pn frames _)) mlen = do
    headerBeg <- currentOffset wbuf
    -- flag ... sCID
    (epn, epnLen) <-
        encodeLongHeaderPP conn wbuf InitialPacketType ver dCID sCID flags pn
    -- token
    encodeInt' wbuf $ fromIntegral $ BS.length token
    copyByteString wbuf token
    -- length .. payload
    protectPayloadHeader
        conn
        wbuf
        frames
        pn
        epn
        epnLen
        headerBeg
        mlen
        InitialLevel
        False
encodePlainPacket' conn wbuf (PlainPacket (RTT0 ver dCID sCID) (Plain flags pn frames _)) mlen = do
    headerBeg <- currentOffset wbuf
    -- flag ... sCID
    (epn, epnLen) <-
        encodeLongHeaderPP conn wbuf RTT0PacketType ver dCID sCID flags pn
    -- length .. payload
    protectPayloadHeader
        conn
        wbuf
        frames
        pn
        epn
        epnLen
        headerBeg
        mlen
        RTT0Level
        False
encodePlainPacket' conn wbuf (PlainPacket (Handshake ver dCID sCID) (Plain flags pn frames _)) mlen = do
    headerBeg <- currentOffset wbuf
    -- flag ... sCID
    (epn, epnLen) <-
        encodeLongHeaderPP conn wbuf HandshakePacketType ver dCID sCID flags pn
    -- length .. payload
    protectPayloadHeader
        conn
        wbuf
        frames
        pn
        epn
        epnLen
        headerBeg
        mlen
        HandshakeLevel
        False
encodePlainPacket' conn wbuf (PlainPacket (Short dCID) (Plain flags pn frames marks)) mlen = do
    headerBeg <- currentOffset wbuf
    -- flag
    let (epn, epnLen)
            | is4bytesPN marks = (fromIntegral pn, 4)
            | otherwise = encodePacketNumber 0 {- dummy -} pn
        pp = encodePktNumLength epnLen
    quicBit <- greaseQuicBit <$> getPeerParameters conn
    (keyPhase, _) <- getCurrentKeyPhase conn
    Flags flags' <- encodeShortHeaderFlags flags pp quicBit keyPhase
    write8 wbuf flags'
    -- dCID
    let (dcid, _) = unpackCID dCID
    copyShortByteString wbuf dcid
    protectPayloadHeader
        conn
        wbuf
        frames
        pn
        epn
        epnLen
        headerBeg
        mlen
        RTT1Level
        keyPhase

----------------------------------------------------------------

encodeLongHeader
    :: WriteBuffer
    -> Version
    -> CID
    -> CID
    -> IO ()
encodeLongHeader wbuf (Version ver) dCID sCID = do
    write32 wbuf ver
    let (dcid, dcidlen) = unpackCID dCID
    write8 wbuf dcidlen
    copyShortByteString wbuf dcid
    let (scid, scidlen) = unpackCID sCID
    write8 wbuf scidlen
    copyShortByteString wbuf scid

----------------------------------------------------------------

encodeLongHeaderPP
    :: Connection
    -> WriteBuffer
    -> LongHeaderPacketType
    -> Version
    -> CID
    -> CID
    -> Flags Raw
    -> PacketNumber
    -> IO (EncodedPacketNumber, Int)
encodeLongHeaderPP conn wbuf pkttyp ver dCID sCID flags pn = do
    quicBit <- greaseQuicBit <$> getPeerParameters conn
    encodeLongHeaderPP' quicBit wbuf pkttyp ver dCID sCID flags pn

encodeLongHeaderPP'
    :: Bool
    -> WriteBuffer
    -> LongHeaderPacketType
    -> Version
    -> CID
    -> CID
    -> Flags Raw
    -> PacketNumber
    -> IO (EncodedPacketNumber, Int)
encodeLongHeaderPP' quicBit wbuf pkttyp ver dCID sCID flags pn = do
    let el@(_, pnLen) = encodePacketNumber 0 {- dummy -} pn
        pp = encodePktNumLength pnLen
    Flags flags' <- encodeLongHeaderFlags ver pkttyp flags pp quicBit
    write8 wbuf flags'
    encodeLongHeader wbuf ver dCID sCID
    return el

----------------------------------------------------------------

protectPayloadHeader
    :: Connection
    -> WriteBuffer
    -> [Frame]
    -> PacketNumber
    -> EncodedPacketNumber
    -> Int
    -> Buffer
    -> Maybe Int
    -> EncryptionLevel
    -> Bool
    -> IO (Int, Int)
protectPayloadHeader conn wbuf frames pn epn epnLen headerBeg mlen lvl keyPhase = do
    cipher <- getCipher conn lvl
    coder <- getCoder conn lvl keyPhase
    protector <- getProtector conn lvl
    protectPayloadHeader'
        (encodeBuf conn)
        cipher
        coder
        protector
        wbuf
        frames
        pn
        epn
        epnLen
        headerBeg
        mlen
        lvl

-- | 'protectPayloadHeader' with what it takes from a connection given.
protectPayloadHeader'
    :: Buffer
    -> Cipher
    -> Coder
    -> Protector
    -> WriteBuffer
    -> [Frame]
    -> PacketNumber
    -> EncodedPacketNumber
    -> Int
    -> Buffer
    -> Maybe Int
    -> EncryptionLevel
    -> IO (Int, Int)
protectPayloadHeader' encBuf cipher coder protector wbuf frames pn epn epnLen headerBeg mlen lvl = do
    -- Real size is maximumUdpPayloadSize. But smaller is better.
    let encBufLen = 1500 - 20 - 8
    payloadWithoutPaddingSiz <- encodeFramesWithPadding encBuf encBufLen frames
    -- before length or packer number
    lengthOrPNBeg <- currentOffset wbuf
    (packetLen, headerLen, plainLen, tagLen, padLen) <-
        calcLen lengthOrPNBeg payloadWithoutPaddingSiz
    when (lvl /= RTT1Level) $ writeLen (epnLen + plainLen + tagLen)
    pnBeg <- currentOffset wbuf
    writeEpn epnLen
    -- payload
    cryptoBeg <- currentOffset wbuf
    plaintext <- mkBS encBuf plainLen
    header <- mkBS headerBeg headerLen
    --
    let sampleBeg = pnBeg `plusPtr` 4
    setSample protector sampleBeg
    len <- encrypt coder cryptoBeg plaintext (AssDat header) pn
    --
    if len < 0
        then return (-1, -1)
        else do
            -- protecting header.  The mask is read where it lives rather
            -- than handed out, so the buffer holding it can be one the
            -- garbage collector owns; 'False' is a protector without keys.
            ok <- withMask protector $ protectHeader headerBeg pnBeg epnLen
            return $ if ok then (packetLen, padLen) else (-1, -1)
  where
    calcLen lengthOrPNBeg payloadWithoutPaddingSiz = do
        let headerLen =
                (lengthOrPNBeg `minusPtr` headerBeg)
                    -- length: assuming 2byte length
                    + (if lvl /= RTT1Level then 2 else 0)
                    + epnLen
        let tagLen = tagLength cipher
            -- RFC 9001 Sec 5.4.2: the packet number and the protected payload
            -- together have to run at least four octets past the sample
            -- header protection takes, or the peer cannot take one -- "An
            -- endpoint MUST discard packets that are not long enough to
            -- provide a sufficient sample."
            --
            -- Nothing else here guarantees it.  The smallest thing we build
            -- is a CONNECTION_CLOSE with no reason, three octets of payload,
            -- which with a one-octet packet number and the tag comes to
            -- exactly the floor -- correct by arithmetic rather than by
            -- construction, and with no room for a frame to get smaller.
            minPlainLen = sampleLength cipher + 4 - epnLen - tagLen
            plainLen = max minPlainLen $ case mlen of
                Nothing -> payloadWithoutPaddingSiz
                Just expectedLen -> expectedLen - headerLen - tagLen
            packetLen = headerLen + plainLen + tagLen
            padLen = plainLen - payloadWithoutPaddingSiz
        return (packetLen, headerLen, plainLen, tagLen, padLen)
    -- length: assuming 2byte length
    writeLen len = encodeInt'2 wbuf $ fromIntegral len
    writeEpn 1 = write8 wbuf $ fromIntegral epn
    writeEpn 2 = write16 wbuf $ fromIntegral epn
    writeEpn 3 = write24 wbuf epn
    writeEpn _ = write32 wbuf epn

----------------------------------------------------------------

protectHeader :: Buffer -> Buffer -> Int -> Buffer -> IO ()
protectHeader headerBeg pnBeg epnLen maskBeg = do
    shuffleFlag
    shufflePN 0
    when (epnLen >= 2) $ shufflePN 1
    when (epnLen >= 3) $ shufflePN 2
    when (epnLen == 4) $ shufflePN 3
  where
    mask n = peek (maskBeg `plusPtr` n)
    shuffleFlag = do
        flags <- Flags <$> peek8 headerBeg 0
        mask0 <- mask 0
        let Flags proFlags = protectFlags flags mask0
        poke8 proFlags headerBeg 0
    shufflePN n = do
        p0 <- peek8 pnBeg n
        maskn1 <- mask (n + 1)
        let pp0 = p0 `xor` maskn1
        poke8 pp0 pnBeg n

----------------------------------------------------------------

mkBS :: Buffer -> Int -> IO ByteString
mkBS ptr siz = do
    fptr <- newForeignPtr_ ptr
    return $ PS fptr 0 siz

----------------------------------------------------------------

-- | A Stateless Reset of the given size carrying the given token: the
--   last sixteen octets are the token and the rest is noise.
--
-- RFC 9000 Sec 10.3 fixes the first two bits at 01 -- header form 0 and the
-- QUIC Bit set -- so that it cannot be told from an ordinary short header
-- packet.  They used to be one random bit and one fixed at 0, so the QUIC Bit
-- was clear in half of them, and a peer that has not asked for that bit to be
-- greased (RFC 9287) discards such a packet before anything looks for a token
-- in it.  We are answering a packet we have no connection for, so whether the
-- peer asked is exactly what we cannot know.
--
-- The caller chooses the size with 'statelessResetSizeFor'.
makeStatelessReset :: Int -> StatelessResetToken -> IO ByteString
makeStatelessReset siz srt = do
    r <- randomRIO (0, 255)
    let flag = 0x40 .|. (r .&. 0x3f)
        bodySize = siz - 1 - 16
#if MIN_VERSION_random(1,3,0)
    body <- getStdRandom $ uniformByteString bodySize
#else
    body <- getStdRandom $ genByteString bodySize
#endif
    return $ BS.concat [BS.singleton flag, body, fromStatelessResetToken srt]
