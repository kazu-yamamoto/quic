module Network.QUIC.Packet (
    -- * Encode
    encodeVersionNegotiationPacket,
    encodeRetryPacket,
    encodeInitialRefusal,
    encodePlainPacket,
    makeStatelessReset,

    -- * Decode
    decodePacket,
    decodePackets,
    decodeCryptPackets,
    decodeLongHeaderInvariants,
    decryptCrypt,
    decryptCryptWithKeys,
    decodeStatelessResetToken,

    -- * Frame
    encodeFrames,
    decodeFramesBuffer,
    decodeFramesBS,
    countZero, -- testing

    -- * Header
    isLong,
    isShort,
    protectFlags,
    unprotectFlags,
    encodeLongHeaderFlags,
    encodeShortHeaderFlags,
    decodeLongHeaderPacketType,
    encodePktNumLength,
    decodePktNumLength,
    versionNegotiationPacketType,
    retryPacketType,

    -- * Token
    CryptoToken (..),
    isRetryToken,
    isTokenAddress,
    generateToken,
    generateRetryToken,
    getTokenAge,
    encryptToken,
    decryptToken,
) where

import Network.QUIC.Packet.Decode
import Network.QUIC.Packet.Decrypt
import Network.QUIC.Packet.Encode
import Network.QUIC.Packet.Frame
import Network.QUIC.Packet.Header
import Network.QUIC.Packet.Token
