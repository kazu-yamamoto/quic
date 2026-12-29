module Network.QUIC.Types.Constants where

import Network.QUIC.Types.Time

maximumUdpPayloadSize :: Int
maximumUdpPayloadSize = 2048 -- no global locking when allocating ByteString

----------------------------------------------------------------

defaultQUICPacketSize :: Int
defaultQUICPacketSize = 1200

-- | Room kept in a packet for the header, an ACK frame and the AEAD tag.
packetOverhead :: Int
packetOverhead = 160

-- Google paper: UDP payload size = 1350
--    http://www.audentia-gestion.fr/Recherche-Research-Google/46403.pdf

defaultQUICPacketSizeForIPv4 :: Int
defaultQUICPacketSizeForIPv4 = 1350

defaultQUICPacketSizeForIPv6 :: Int
defaultQUICPacketSizeForIPv6 = 1330

----------------------------------------------------------------

-- Not from spec. retry token is 128 sometime.
maximumQUICHeaderSize :: Int
maximumQUICHeaderSize = 256

----------------------------------------------------------------

-- | How many unidirectional streams a peer may have open at once, to begin
--   with.
--
-- Three is what HTTP/3 needs and no more: a control stream and the two QPACK
-- streams (RFC 9114 Sec 6.2).  A peer given three can open nothing else --
-- not a push stream, not a stream of a type from an extension, and not one
-- of the reserved types it is meant to open now and then so that the types
-- stay extensible.  It was three here, so a client on these defaults could
-- never be pushed to, and an unknown stream type could never be tried on
-- one.
--
-- Ten leaves room for those without leaving the peer unbounded: the limit
-- counts what is open at once, and a stream gives its place back when it is
-- closed.
defaultMaxStreamsUni :: Int
defaultMaxStreamsUni = 10

----------------------------------------------------------------

idleTimeout :: Milliseconds
idleTimeout = Milliseconds 30000

-- | How long a server gives a handshake, whatever the peer sends meanwhile.
handshakeTimeout :: Milliseconds
handshakeTimeout = Milliseconds 10000

----------------------------------------------------------------

-- | How much out-of-order CRYPTO data one encryption level will hold.
--
-- RFC 9000 section 7.5 asks an endpoint to buffer at least 4096 octets and
-- lets it hold more during the handshake.  4096 alone is too tight to be
-- useful: losing one packet early in a peer's flight leaves the rest of a
-- certificate chain waiting behind the gap, which is ordinary rather than
-- hostile.  This is well above the floor and still a bound.
cryptoBufferSize :: Int
cryptoBufferSize = 65536

----------------------------------------------------------------

-- | What a held fragment is charged on top of its octets.
--
-- Flow control bounds the octets a stream may hold, not the pieces they
-- arrive in, and a piece costs far more than the octet it carries: a
-- ByteString, a heap node, a place in a sequence.  Contiguous octets are
-- held as one fragment, so this is charged per gap.
reassFragmentCost :: Int
reassFragmentCost = 256

-- | A stream, and all the streams of a connection, may hold out of order
--   this many times their receive window, octets and fragments charged.
--   A peer filling its window in full-sized frames stays well below it.
reassWindowFactor :: Int
reassWindowFactor = 2

-- | Two chunks of a held fragment which meet are copied into one if both are
--   below this, so that contiguous one-octet frames cannot buy what scattered
--   ones are refused: no two chunks next to each other are below this.
minReassChunk :: Int
minReassChunk = 256

----------------------------------------------------------------

-- | How long a reader waits before receiving again after an error, in
--   microseconds.
recvRetryDelay :: Int
recvRetryDelay = 1000

-- | How many packets one encryption level keeps until its keys are there.
--
-- Reordering around a key change brings a few; a full initial congestion
-- window of 0-RTT is about a dozen.
maxPendingPackets :: Int
maxPendingPackets = 32

-- | How many octets of stream data a connection queues before 'sendStream'
--   waits for the sender to take some.
--
-- The peer's flow control windows do not bound it: they are as large as the
-- peer likes, and it can open them wide and then acknowledge nothing.
maxSendStreamQBytes :: Int
maxSendStreamQBytes = 1048576
