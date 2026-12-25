{-# LANGUAGE OverloadedStrings #-}

module FrameSpec where

import Control.Exception qualified as E
import Data.ByteString qualified as BS
import Data.Word
import Foreign.Marshal.Alloc
import Foreign.Marshal.Utils (fillBytes)
import Foreign.Ptr
import Foreign.Storable
import Test.Hspec

import Network.QUIC.Internal

spec :: Spec
spec = do
    -- Variable-length integers go up to 2^62 - 1, past a 32-bit Int.
    describe "62-bit values" $ do
        it "survive encoding and decoding" $ do
            let big = 2 ^ (62 :: Int) - 1
                frames =
                    [ MaxData big
                    , MaxStreamData big big
                    , DataBlocked big
                    , ResetStream big (ApplicationProtocolError big) big
                    , StreamF (2 ^ (40 :: Int)) (2 ^ (40 :: Int)) ["x"] False
                    , RetireConnectionID big
                    , ConnectionCloseApp (ApplicationProtocolError big) "bye"
                    ]
            bs <- encodeFrames frames
            decodeFramesBS bs `shouldReturn` Just frames
    -- Frames are merged into a packet by it.
    describe "frameBound" $
        it "is never less than what a frame takes" $ do
            let big = 2 ^ (62 :: Int) - 1
                err = ApplicationProtocolError big
                cid = toCID $ BS.replicate 20 1
                srt = StatelessResetToken "0123456789abcdef"
                frames =
                    [ Padding 3
                    , Ping
                    , Ack (AckInfo big 2 [(1, 0), (big, big)]) noDelay
                    , ResetStream big err big
                    , StopSending big err
                    , CryptoF big "crypto"
                    , NewToken "token"
                    , StreamF big big ["a", "bc"] True
                    , MaxData big
                    , MaxStreamData big big
                    , MaxStreams Bidirectional big
                    , DataBlocked big
                    , StreamDataBlocked big big
                    , StreamsBlocked Unidirectional big
                    , NewConnectionID (newCIDInfo big cid srt) big
                    , RetireConnectionID big
                    , PathChallenge $ PathData "01234567"
                    , PathResponse $ PathData "01234567"
                    , ConnectionClose ProtocolViolation 0x1f "why"
                    , ConnectionCloseApp err "bye"
                    , HandshakeDone
                    , Datagram True "datagram"
                    ]
            -- With a PING behind it, a DATAGRAM is given its length.
            takes <- mapM (\f -> subtract 1 . BS.length <$> encodeFrames [f, Ping]) frames
            [f | (f, n) <- zip frames takes, n > frameBound f] `shouldBe` []
    describe "ACK_ECN" $ do
        it "is decoded as ACK with its ECN counts skipped" $ do
            let ack = Ack (AckInfo 5 2 [(1, 0)]) noDelay
            bs <- encodeFrames [ack, Ping]
            -- Type 0x03, then the three ECN counts after the ranges.
            let (body, ping) = BS.splitAt (BS.length bs - 2) $ BS.drop 1 bs
                ecn = BS.concat [BS.singleton 0x03, body, BS.pack [1, 2, 0x40, 3], ping]
            decodeFramesBS ecn `shouldReturn` Just [ack, Ping]
    describe "countZero" $ do
        it "counts 0 correctly" $ do
            let siz = 512
            E.bracket (mallocBytes siz) free $ \beg -> do
                let (+.) = plusPtr
                    end = beg +. siz
                fillBytes beg 0 $ fromIntegral siz
                countZero beg end `shouldReturn` siz
                countZero (beg +. 1) end `shouldReturn` (siz - 1)
                countZero (beg +. 2) end `shouldReturn` (siz - 2)
                countZero (beg +. 3) end `shouldReturn` (siz - 3)
                countZero (beg +. 4) end `shouldReturn` (siz - 4)
                countZero (beg +. 5) end `shouldReturn` (siz - 5)
                countZero (beg +. 6) end `shouldReturn` (siz - 6)
                countZero (beg +. 7) end `shouldReturn` (siz - 7)
                countZero (beg +. 8) end `shouldReturn` (siz - 8)
                poke (end +. (-1)) (1 :: Word8)
                countZero (beg +. 3) end `shouldReturn` (siz - 4)
                poke (end +. (-2)) (2 :: Word8)
                countZero (beg +. 3) end `shouldReturn` (siz - 5)
                poke (end +. (-3)) (3 :: Word8)
                countZero (beg +. 3) end `shouldReturn` (siz - 6)
                countZero (beg +. 1) (beg +. 2) `shouldReturn` 1
                countZero (beg +. 1) (beg +. 3) `shouldReturn` 2
                countZero (beg +. 1) (beg +. 4) `shouldReturn` 3
                countZero (beg +. 1) (beg +. 5) `shouldReturn` 4
                countZero (beg +. 1) (beg +. 6) `shouldReturn` 5
                countZero (beg +. 1) (beg +. 7) `shouldReturn` 6
                countZero (beg +. 1) (beg +. 8) `shouldReturn` 7
                countZero (beg +. 1) (beg +. 9) `shouldReturn` 8
                countZero (beg +. 1) (beg +. 10) `shouldReturn` 9
                countZero (beg +. 1) (beg +. 11) `shouldReturn` 10
                countZero (beg +. 2) (beg +. 3) `shouldReturn` 1
                poke (beg +. 10) (1 :: Word8)
                countZero beg end `shouldReturn` 10
                countZero (beg +. 1) end `shouldReturn` 9
                countZero (beg +. 2) end `shouldReturn` 8
                countZero (beg +. 3) end `shouldReturn` 7
