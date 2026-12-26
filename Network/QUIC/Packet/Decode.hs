{-# LANGUAGE OverloadedStrings #-}

module Network.QUIC.Packet.Decode (
    decodePacket,
    decodePackets,
    decodeCryptPackets,
    decodeLongHeaderInvariants,
    decodeStatelessResetToken,
) where

import Control.Exception qualified as E
import Data.ByteString qualified as BS
import Data.ByteString.Short qualified as Short

import Network.QUIC.Imports
import Network.QUIC.Packet.Header
import Network.QUIC.Types

----------------------------------------------------------------

-- Server uses this.
decodeCryptPackets
    :: ByteString -> Bool -> IO [(CryptPacket, EncryptionLevel, Int)]
decodeCryptPackets bs0 checkQuicBit = unwrap <$> decodePackets bs0 checkQuicBit
  where
    unwrap (PacketIC c l s : xs) = loop (c, l, s) xs
    unwrap (_ : xs) = unwrap xs
    unwrap [] = []
    loop p (PacketIC c l s : xs) = p : loop (c, l, s) xs
    -- For anti-amplification, adding the length of broken packets
    -- as if it is pddings.
    loop (c, l, s) (PacketIB BrokenPacket siz : xs) = loop (c, l, s + siz) xs
    loop p (_ : xs) = loop p xs
    loop p [] = [p]

-- | The version and connection IDs of a long header packet as RFC 8999
--   gives them for any version: IDs of up to 255 octets, and no QUIC bit.
--   For answering a version we do not know with Version Negotiation.
decodeLongHeaderInvariants :: ByteString -> Maybe (Version, CID, CID)
decodeLongHeaderInvariants bs0 = do
    (flags, bs1) <- BS.uncons bs0
    guard $ isLong flags
    guard $ BS.length bs1 >= 4
    let (v, bs2) = BS.splitAt 4 bs1
        ver = Version $ BS.foldl' (\a w -> a `shiftL` 8 .|. fromIntegral w) 0 v
    (dCID, bs3) <- cid bs2
    (sCID, _) <- cid bs3
    return (ver, dCID, sCID)
  where
    cid bs = do
        (len, rest) <- BS.uncons bs
        let n = fromIntegral len
        guard $ BS.length rest >= n
        let (c, rest') = BS.splitAt n rest
        return (toCID c, rest')

-- Client uses this.
decodePackets :: ByteString -> Bool -> IO [PacketI]
decodePackets bs0 checkQuicBit = loop bs0 Nothing id
  where
    loop "" _ build = return $ build [] -- fixme
    loop bs mfirst build = do
        (pkt, rest) <- decodePacket bs checkQuicBit
        case pkt of
            PacketIC (CryptPacket hdr _) _ siz -> case mfirst of
                -- RFC 9000 Sec 12.2: a packet for another connection ID
                -- than the first one's is ignored.
                Just cid
                    | cid /= headerMyCID hdr ->
                        loop rest mfirst (build . (PacketIB BrokenPacket siz :))
                _ -> loop rest (Just $ headerMyCID hdr) (build . (pkt :))
            _ -> loop rest mfirst (build . (pkt :))

decodePacket :: ByteString -> Bool -> IO (PacketI, ByteString)
decodePacket bs checkQuicBit = E.handle handler $ withReadBuffer bs $ \rbuf -> do
    save rbuf
    proFlags <- Flags <$> read8 rbuf
    if checkQuicBit && not (isQuic proFlags) && not isVN
        then
            return (PacketIB BrokenPacket len, "")
        else do
            let short = isShort proFlags
            pkt <- decode rbuf proFlags short
            siz <- savingSize rbuf
            let rest = BS.drop siz bs
            return (pkt, rest)
  where
    decode rbuf _proFlags True = do
        header <- Short . makeCID <$> extractShortByteString rbuf myCIDLength
        cpkt <- CryptPacket header <$> makeShortCrypt bs rbuf
        siz <- savingSize rbuf
        return $ PacketIC cpkt RTT1Level siz
    decode rbuf proFlags False = do
        (ver, dCID, sCID) <- decodeLongHeader rbuf
        case ver of
            Negotiation -> do
                decodeVersionNegotiationPacket rbuf dCID sCID
            _ -> case decodeLongHeaderPacketType ver proFlags of
                RetryPacketType -> do
                    decodeRetryPacket rbuf proFlags ver dCID sCID
                RTT0PacketType -> do
                    let header = RTT0 ver dCID sCID
                    cpkt <- CryptPacket header <$> makeLongCrypt bs rbuf
                    siz <- savingSize rbuf
                    return $ PacketIC cpkt RTT0Level siz
                InitialPacketType -> do
                    tokenLen <- decodeLength rbuf
                    token <- extractByteString rbuf tokenLen
                    let header = Initial ver dCID sCID token
                    cpkt <- CryptPacket header <$> makeLongCrypt bs rbuf
                    siz <- savingSize rbuf
                    return $ PacketIC cpkt InitialLevel siz
                HandshakePacketType -> do
                    let header = Handshake ver dCID sCID
                    crypt <- CryptPacket header <$> makeLongCrypt bs rbuf
                    siz <- savingSize rbuf
                    return $ PacketIC crypt HandshakeLevel siz
    handler BufferOverrun = return (PacketIB BrokenPacket len, "")
    len = BS.length bs
    -- RFC 9000 Sec 17.2.1: all but the first bit of a Version Negotiation
    -- packet are arbitrary, so it has no QUIC bit to check.
    isVN = isLong (BS.head bs) && BS.take 4 (BS.drop 1 bs) == "\0\0\0\0"

makeShortCrypt :: ByteString -> ReadBuffer -> IO Crypt
makeShortCrypt bs rbuf = do
    len <- remainingSize rbuf
    here <- savingSize rbuf
    ff rbuf len
    return $ Crypt here bs 0

makeLongCrypt :: ByteString -> ReadBuffer -> IO Crypt
makeLongCrypt bs rbuf = do
    len <- decodeLength rbuf
    here <- savingSize rbuf
    ff rbuf len
    let pkt = BS.take (here + len) bs
    return $ Crypt here pkt 0

----------------------------------------------------------------

decodeLongHeader :: ReadBuffer -> IO (Version, CID, CID)
decodeLongHeader rbuf = do
    ver <- Version <$> read32 rbuf
    dCID <- getCID
    sCID <- getCID
    return (ver, dCID, sCID)
  where
    -- The length is one octet, so it can say up to 255, but RFC 9000 section
    -- 17.2 caps a connection id at 20 and tells an endpoint receiving a
    -- longer one to drop the packet.  Throwing here does that: decodePacket
    -- catches it and answers BrokenPacket.
    getCID = do
        len <- fromIntegral <$> read8 rbuf
        when (len > maxCIDLength) $ E.throwIO BufferOverrun
        makeCID <$> extractShortByteString rbuf len

decodeVersionNegotiationPacket :: ReadBuffer -> CID -> CID -> IO PacketI
decodeVersionNegotiationPacket rbuf dCID sCID = do
    siz <- remainingSize rbuf
    vers <- decodeVersions siz id
    return $ PacketIV $ VersionNegotiationPacket dCID sCID vers
  where
    decodeVersions siz vers
        | siz >= 4 = do
            ver <- Version <$> read32 rbuf
            decodeVersions (siz - 4) ((ver :) . vers)
        | otherwise = return $ vers []

decodeRetryPacket
    :: ReadBuffer -> Flags Protected -> Version -> CID -> CID -> IO PacketI
decodeRetryPacket rbuf _proFlags version dCID sCID = do
    rsiz <- remainingSize rbuf
    -- The integrity tag is the last 16 octets and the token is whatever comes
    -- before it, possibly nothing.  With fewer than 16 octets left this is not
    -- a Retry packet, and the subtraction below would go negative -- which
    -- extractByteString does not refuse.  It reads a negative length
    -- backwards, from before the packet, with no check at all.
    when (rsiz < 16) $ E.throwIO BufferOverrun
    token <- extractByteString rbuf (rsiz - 16)
    siz <- savingSize rbuf
    pseudo <- extractByteString rbuf $ negate siz
    tag <- extractByteString rbuf 16
    return $ PacketIR $ RetryPacket version dCID sCID token (Right (pseudo, tag))

----------------------------------------------------------------

decodeStatelessResetToken :: ByteString -> Maybe StatelessResetToken
decodeStatelessResetToken bs
    | len < 21 = Nothing
    | otherwise = Just $ StatelessResetToken $ Short.toShort token
  where
    len = BS.length bs
    (_, token) = BS.splitAt (len - 16) bs
