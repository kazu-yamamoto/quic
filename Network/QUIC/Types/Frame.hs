{-# LANGUAGE BinaryLiterals #-}
{-# LANGUAGE OverloadedStrings #-}

module Network.QUIC.Types.Frame where

import Data.ByteString qualified as BS
import Data.ByteString.Short qualified as Short

import Network.QUIC.Imports
import Network.QUIC.Types.Ack
import Network.QUIC.Types.CID
import Network.QUIC.Types.Constants
import Network.QUIC.Types.Delay
import Network.QUIC.Types.Error

----------------------------------------------------------------

type FrameType = Int64

data Direction = Unidirectional | Bidirectional deriving (Eq, Show)

type ReasonPhrase = ShortByteString
type SeqNum = Int64

-- | An offset in a stream: 62 bits on the wire.
type Offset = Int64

data Frame
    = Padding Int
    | Ping
    | Ack AckInfo Delay
    | ResetStream StreamId ApplicationProtocolError Int64
    | StopSending StreamId ApplicationProtocolError
    | CryptoF Offset CryptoData
    | NewToken Token
    | StreamF StreamId Offset [StreamData] Fin
    | MaxData Int64
    | MaxStreamData StreamId Int64
    | MaxStreams Direction Int64
    | DataBlocked Int64
    | StreamDataBlocked StreamId Int64
    | StreamsBlocked Direction Int64
    | NewConnectionID CIDInfo SeqNum -- retire prior to
    | RetireConnectionID SeqNum
    | PathChallenge PathData
    | PathResponse PathData
    | ConnectionClose TransportError FrameType ReasonPhrase
    | ConnectionCloseApp ApplicationProtocolError ReasonPhrase
    | HandshakeDone
    | Datagram Bool ByteString
    | UnknownFrame Int64
    deriving (Eq, Show)

-- | Stream identifier: a 62-bit integer.
type StreamId = Int64

-- | Whether we have reset the sending part of a stream, sending RESET_STREAM
--   (RFC 9000 Sec 3.1).  Once reset, never back.
data TxReset = NotReset | ResetSent deriving (Eq, Show)

-- | Checking if a stream is client-initiated bidirectional.
isClientInitiatedBidirectional :: StreamId -> Bool
isClientInitiatedBidirectional sid = (0b11 .&. sid) == 0

-- | Checking if a stream is server-initiated bidirectional.
isServerInitiatedBidirectional :: StreamId -> Bool
isServerInitiatedBidirectional sid = (0b11 .&. sid) == 1

-- | Checking if a stream is client-initiated unidirectional.
isClientInitiatedUnidirectional :: StreamId -> Bool
isClientInitiatedUnidirectional sid = (0b11 .&. sid) == 2

-- | Checking if a stream is server-initiated unidirectional.
isServerInitiatedUnidirectional :: StreamId -> Bool
isServerInitiatedUnidirectional sid = (0b11 .&. sid) == 3

isClientInitiated :: StreamId -> Bool
isClientInitiated sid = (0b1 .&. sid) == 0

isServerInitiated :: StreamId -> Bool
isServerInitiated sid = (0b1 .&. sid) == 1

isBidirectional :: StreamId -> Bool
isBidirectional sid = (0b10 .&. sid) == 0

isUnidirectional :: StreamId -> Bool
isUnidirectional sid = (0b10 .&. sid) == 2

type Fin = Bool

type CryptoData = ByteString
type StreamData = ByteString

type Token = ByteString -- to be decrypted
emptyToken :: Token
emptyToken = ""

{- FOURMOLU_DISABLE -}
ackEliciting :: Frame -> Bool
ackEliciting Padding{}            = False
ackEliciting Ack{}                = False
ackEliciting ConnectionClose{}    = False
ackEliciting ConnectionCloseApp{} = False
ackEliciting _                    = True

pathValidating :: Frame -> Bool
pathValidating PathChallenge{} = True
pathValidating PathResponse{}  = True
pathValidating _               = False

inFlight :: Frame -> Bool
inFlight Ack{}                = False
inFlight ConnectionClose{}    = False
inFlight ConnectionCloseApp{} = False
inFlight _                    = True

{- FOURMOLU_ENABLE -}

----------------------------------------------------------------

-- | The CRYPTO data an Initial packet of the size has room for beside the
--   token in its header.
cryptoRoom :: Int -> Token -> Int
cryptoRoom maxSiz token = maxSiz - packetOverhead - BS.length token

-- | Dividing frames so that no part has more CRYPTO data than given,
--   a positive number.  Always one part at least.
divideCrypto :: Int -> [Frame] -> [[Frame]]
divideCrypto most = go most id
  where
    go _ build [] = [build []]
    go room build (CryptoF off dat : fs)
        | len <= room = go (room - len) (build . (CryptoF off dat :)) fs
        | room == 0 = build [] : go most id (CryptoF off dat : fs)
        | otherwise =
            let (dat1, dat2) = BS.splitAt room dat
                off2 = off + fromIntegral room
             in build [CryptoF off dat1] : go most id (CryptoF off2 dat2 : fs)
      where
        len = BS.length dat
    go room build (f : fs) = go room (build . (f :)) fs

-- | An upper bound on what a frame takes in a packet, its integers taken
--   to be of eight octets.
frameBound :: Frame -> Int
frameBound frame = case frame of
    Padding n -> n
    Ping -> 1
    Ack (AckInfo _ _ ranges) _ -> ints 4 + 16 * length ranges
    ResetStream{} -> ints 3
    StopSending{} -> ints 2
    CryptoF _ dat -> ints 2 + BS.length dat
    NewToken token -> ints 1 + BS.length token
    StreamF _ _ dats _ -> ints 3 + sum (map BS.length dats)
    MaxData{} -> ints 1
    MaxStreamData{} -> ints 2
    MaxStreams{} -> ints 1
    DataBlocked{} -> ints 1
    StreamDataBlocked{} -> ints 2
    StreamsBlocked{} -> ints 1
    -- The length of a CID, a CID and a stateless reset token.
    NewConnectionID{} -> ints 2 + 1 + 20 + 16
    RetireConnectionID{} -> ints 1
    PathChallenge{} -> 9
    PathResponse{} -> 9
    ConnectionClose _ _ reason -> ints 3 + Short.length reason
    ConnectionCloseApp _ reason -> ints 2 + Short.length reason
    HandshakeDone -> 1
    Datagram _ dat -> ints 1 + BS.length dat
    UnknownFrame{} -> 8
  where
    ints n = 1 + 8 * n
