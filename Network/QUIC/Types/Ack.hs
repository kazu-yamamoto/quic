module Network.QUIC.Types.Ack where

import Data.Int (Int64)

import Network.QUIC.Types.Int64Set (Int64Set)
import Network.QUIC.Types.Int64Set qualified as IntSet

type PacketNumber = Int64

-- | How far below the largest a received packet number is remembered.  Older
--   ones are taken as duplicates (RFC 9000 Sec 12.3), and are not
--   acknowledged again (Sec 13.2.3).
receivedWindow :: PacketNumber
receivedWindow = 4096

type Range = Int64
type Gap = Int64

data AckInfo = AckInfo PacketNumber Range [(Gap, Range)]
    deriving (Eq, Show)

ackInfo0 :: AckInfo
ackInfo0 = AckInfo (-1) 0 []

-- | Whether the ranges name packet numbers that could exist.
--
-- RFC 9000 section 19.3.1 walks the ranges downward from the largest
-- acknowledged.  Each gap gives the largest of the next range as
-- @previous_smallest - gap - 2@, and "if the value of the Gap field or the
-- value calculated is negative, an endpoint MUST generate a connection error
-- of type FRAME_ENCODING_ERROR".
--
-- Nothing checked this.  The ranges were turned into a predicate and asked
-- about packets we had sent; ones reaching below zero simply matched nothing.
validAckInfo :: AckInfo -> Bool
validAckInfo (AckInfo lpn fr grs) = lpn >= 0 && fr >= 0 && stt >= 0 && go stt grs
  where
    stt = lpn - fr
    go _ [] = True
    go s ((g, r) : xs)
        | g < 0 || r < 0 = False
        | z < 0 || lo < 0 = False
        | otherwise = go lo xs
      where
        z = s - g - 2
        lo = z - r

-- |
-- >>> toAckInfo 9 []
-- AckInfo 9 0 []
-- >>> toAckInfo 9 [8,7]
-- AckInfo 9 2 []
-- >>> toAckInfo 8 [7,3,2]
-- AckInfo 8 1 [(2,1)]
-- >>> toAckInfo 9 [8,7,5,4]
-- AckInfo 9 2 [(0,1)]
toAckInfo :: PacketNumber -> [PacketNumber] -> AckInfo
toAckInfo l ls = ack l ls 0
  where
    ack _ [] fr = AckInfo l fr []
    ack p (x : xs) fr
        | p - 1 == x = ack x xs (fr + 1)
        | otherwise = AckInfo l fr $ ranges x xs (fromIntegral (p - x) - 2) 0
    ranges _ [] g r = [(g, r)]
    ranges p (x : xs) g r
        | p - 1 == x = ranges x xs g (r + 1)
        | otherwise = (g, r) : ranges x xs (fromIntegral (p - x) - 2) 0

-- |
-- >>> fromAckInfo $ AckInfo 9 0 []
-- [9]
-- >>> fromAckInfo $ AckInfo 9 2 []
-- [7,8,9]
-- >>> fromAckInfo $ AckInfo 8 1 [(2,1)]
-- [2,3,7,8]
-- >>> fromAckInfo $ AckInfo 9 2 [(0,1)]
-- [4,5,7,8,9]
fromAckInfo :: AckInfo -> [PacketNumber]
fromAckInfo (AckInfo lpn fr grs) = loop grs stt [stt .. lpn]
  where
    stt = lpn - fromIntegral fr
    -- Carrying the smallest of the range just built, rather than reading it
    -- back off the front of the accumulator.  Taking it off the front needs a
    -- clause for the accumulator being empty, which it never is -- and that
    -- clause was an error call sitting on a path the peer's ACK ranges reach.
    loop [] _ acc = acc
    loop ((g, r) : xs) s acc = loop xs lo ([lo .. z] ++ acc)
      where
        z = s - fromIntegral g - 2
        lo = z - fromIntegral r

-- | Keeping only the newest ranges so that the ACK frame, with its type
--   and a four-octet ACK Delay, takes at most the given octets.  The
--   largest acknowledged always stays (RFC 9000 Sec 13.2.3).
capAckInfo :: Int -> AckInfo -> AckInfo
capAckInfo limit (AckInfo lpn fr grs) = AckInfo lpn fr $ take n grs
  where
    base = 5 + varIntLen lpn + varIntLen fr
    sizes = scanl1 (+) [varIntLen g + varIntLen r | (g, r) <- grs]
    fits k siz = base + varIntLen k + siz <= limit
    n = length $ takeWhile id $ zipWith fits [1 ..] sizes

varIntLen :: Int64 -> Int
varIntLen i
    | i < 0x40 = 1
    | i < 0x4000 = 2
    | i < 0x40000000 = 4
    | otherwise = 8

fromAckInfoToPred :: AckInfo -> (PacketNumber -> Bool)
fromAckInfoToPred (AckInfo lpn fr grs) =
    \x -> any (f x) $ loop grs stt [(stt, lpn)]
  where
    f x (l, u) = l <= x && x <= u
    stt = lpn - fromIntegral fr
    -- As in 'fromAckInfo': carry the smallest of the range just built instead
    -- of reading it back off the accumulator, so there is no empty case to
    -- answer for.  The peer chooses these ranges.
    loop [] _ acc = acc
    loop ((g, r) : xs) s acc = loop xs lo ((lo, z) : acc)
      where
        z = s - fromIntegral g - 2
        lo = z - fromIntegral r

----------------------------------------------------------------

newtype PeerPacketNumbers = PeerPacketNumbers Int64Set
    deriving (Eq, Show)

emptyPeerPacketNumbers :: PeerPacketNumbers
emptyPeerPacketNumbers = PeerPacketNumbers IntSet.empty
