{-# LANGUAGE OverloadedStrings #-}

module ReassSpec where

import Data.ByteString qualified as BS
import Data.Foldable (toList)
import Data.IORef
import Data.Int (Int64)
import Network.Control (RxFlow (..))
import Test.Hspec

import Network.QUIC.Internal

import Config
import PacketSpec (makeConnections)

spec :: Spec
spec = do
    serverConf <- runIO makeTestServerConfig
    describe "putRxStreamData" $ do
        -- Flow control bounds the octets a stream may hold, not the pieces
        -- they arrive in.  A peer spending its window one octet at a time at
        -- scattered offsets stays inside the only thing that was counted,
        -- while every piece costs a ByteString, a heap node and a place in a
        -- sequence to hold.
        it "refuses to hold a stream past twice its window, fragments charged" $ do
            strm <- scratchStream serverConf
            let put n = putRxStreamData strm $ RxStreamData "x" (n * 2 + 1) 1 False
            -- Odd offsets, so none of them is ever adjacent to another and
            -- none can be delivered: every one has to be held.
            held <- mapM put [1 .. scatteredMax]
            map isReassembled held `shouldSatisfy` and
            put (scatteredMax + 1) `shouldReturn` TooFragmented
        -- A peer filling its window in full-sized frames is not refused.
        it "holds a whole window behind a gap in full-sized frames" $ do
            strm <- scratchStream serverConf
            -- Every other frame of 1200 octets, each its own fragment.
            let frames = [1, 3 .. fromIntegral (scratchWindow `div` 1200) - 1]
            answers <- mapM (\i -> putFrag strm (i * 1200) (i * 1200 + 1200) False) frames
            answers `shouldSatisfy` all (== Reassembled 1200)
        it "forgets what a stream held once it is gone" $ do
            strm <- scratchStream serverConf
            let conn = streamConnection strm
            mapM_ (\i -> putFrag strm (i * 2 + 1) (i * 2 + 2) False) [1 .. 100]
            readIORef (connReassCost conn) `shouldReturn` 100 * (reassFragmentCost + 1)
            dropReass strm
            readIORef (connReassCost conn) `shouldReturn` 0
            -- Taken after that, but no longer counted.
            putFrag strm 1001 1002 False `shouldReturn` Reassembled 1
            readIORef (connReassCost conn) `shouldReturn` 0
        it "refuses to hold the streams of a connection past twice its window" $ do
            (conn, _) <- makeConnections serverConf Version1
            cwin <- rxfBufSize <$> readIORef (flowRx conn)
            let streams = fromIntegral cwin `div` fromIntegral scratchWindow + 1
                fill sid = do
                    strm <- newStream conn sid scratchWindow scratchWindow
                    mapM
                        (\n -> putRxStreamData strm $ RxStreamData "x" (n * 2 + 1) 1 False)
                        [1 .. scatteredMax]
            answers <- concat <$> mapM fill [0, 4 .. (streams - 1) * 4]
            -- Each stream alone is within its own limit.
            total <- readIORef (connReassCost conn)
            total `shouldSatisfy` (<= reassWindowFactor * fromIntegral cwin)
            filter (== TooFragmented) answers `shouldSatisfy` (not . null)
            -- Data in order is still taken.
            strm <- newStream conn 1000 scratchWindow scratchWindow
            putFrag strm 0 10 False `shouldReturn` Reassembled 10
        -- One lost packet leaves one gap, however many frames follow it.
        it "holds the frames behind a gap as one fragment" $ do
            strm <- scratchStream serverConf
            let n = 2048
            answers <- mapM (\i -> putFrag strm (i * 100) (i * 100 + 100) False) [1 .. n]
            answers `shouldSatisfy` all (== Reassembled 100)
            putFrag strm 0 100 False `shouldReturn` Reassembled 100
            takeRecvStreamQwithSize strm 1000000 `shouldReturn` octets 0 (n * 100 + 100)
            -- Nothing held, nothing charged.
            readIORef (connReassCost $ streamConnection strm) `shouldReturn` 0
        it "holds one-octet frames behind a gap" $ do
            strm <- scratchStream serverConf
            let n = 8192
            answers <- mapM (\i -> putFrag strm i (i + 1) False) [1 .. n]
            answers `shouldSatisfy` all (== Reassembled 1)
            putFrag strm 0 1 False `shouldReturn` Reassembled 1
            takeRecvStreamQwithSize strm 1000000 `shouldReturn` octets 0 (n + 1)
            readIORef (connReassCost $ streamConnection strm) `shouldReturn` 0
        -- Copying a large chunk for each octet joined to it is quadratic.
        it "does not copy a large chunk to join one-octet frames to it" $ do
            strm <- scratchStream serverConf
            let block = 32768
                n = 2048
                s0 = n + 1
                e0 = s0 + block
            putFrag strm s0 e0 False `shouldReturn` Reassembled (fromIntegral block)
            up <- mapM (\i -> putFrag strm i (i + 1) False) [e0 .. e0 + n - 1]
            down <- mapM (\i -> putFrag strm i (i + 1) False) [n, n - 1 .. 1]
            up ++ down `shouldSatisfy` all (== Reassembled 1)
            sizes <- chunkSizes strm
            -- The block is as it came, and the octets are held together.
            filter (>= fromIntegral block) sizes `shouldBe` [fromIntegral block]
            zip sizes (drop 1 sizes)
                `shouldSatisfy` all (\(x, y) -> max x y >= minReassChunk)
            putFrag strm 0 1 False `shouldReturn` Reassembled 1
            takeRecvStreamQwithSize strm 1000000 `shouldReturn` octets 0 (e0 + n)
        it "keeps taking fragments it can deliver" $ do
            strm <- scratchStream serverConf
            -- In order, so each one goes straight out and nothing is held.
            answers <-
                mapM
                    (\n -> putRxStreamData strm (RxStreamData "x" n 1 False))
                    [0 .. scatteredMax + 100]
            map isReassembled answers `shouldSatisfy` and
        -- A copy sent again with other boundaries brings octets of its own,
        -- and taking none of them leaves a gap that is never filled.
        it "takes the new part of a fragment overlapping delivered data" $ do
            strm <- scratchStream serverConf
            putFrag strm 0 10 False `shouldReturn` Reassembled 10
            putFrag strm 5 20 False `shouldReturn` Reassembled 10
            takeRecvStreamQwithSize strm 100 `shouldReturn` octets 0 20
        it "takes data with a FIN when an earlier FIN is held" $ do
            strm <- scratchStream serverConf
            putFrag strm 10 20 True `shouldReturn` Reassembled 10
            putFrag strm 0 20 True `shouldReturn` Reassembled 10
            takeRecvStreamQwithSize strm 100 `shouldReturn` octets 0 20
            takeRecvStreamQwithSize strm 100 `shouldReturn` ""
        it "delivers past a held piece the others cover" $ do
            strm <- scratchStream serverConf
            mapM_
                (\(s, e) -> putFrag strm s e False)
                [(20, 30), (35, 38), (40, 50), (30, 40), (0, 20)]
            takeRecvStreamQwithSize strm 100 `shouldReturn` octets 0 50
        -- Counting a copy twice would charge the connection's window for
        -- octets it already paid for, and the pieces it holds for nothing.
        it "neither counts nor holds a copy of a held fragment" $ do
            strm <- scratchStream serverConf
            putFrag strm 10 20 False `shouldReturn` Reassembled 10
            answers <- mapM (const $ putFrag strm 12 18 False) [0 .. 1024 :: Int]
            answers `shouldSatisfy` all (== Duplicated)
            putFrag strm 5 25 False `shouldReturn` Reassembled 10
            putFrag strm 0 5 False `shouldReturn` Reassembled 5
            takeRecvStreamQwithSize strm 100 `shouldReturn` octets 0 25

-- | The octets from one offset up to another, each its offset modulo 256.
octets :: Int64 -> Int64 -> BS.ByteString
octets s e = BS.pack $ map fromIntegral [s .. e - 1]

putFrag :: Stream -> Int64 -> Int64 -> Bool -> IO FlowCntl
putFrag strm s e fin =
    putRxStreamData strm $ RxStreamData (octets s e) s (fromIntegral (e - s)) fin

-- | The sizes of the chunks a stream holds, in order.
chunkSizes :: Stream -> IO [Int]
chunkSizes strm = do
    held <- reassFrags <$> readIORef (streamReass strm)
    return $ map BS.length $ concatMap (toList . fragData) held

scratchStream :: ServerConfig -> IO Stream
scratchStream serverConf = do
    (conn, _) <- makeConnections serverConf Version1
    newStream conn 0 scratchWindow scratchWindow

scratchWindow :: Int64
scratchWindow = 1000000

-- | How many scattered one-octet fragments a scratch stream may hold.
scatteredMax :: Int64
scatteredMax =
    fromIntegral $
        reassWindowFactor * fromIntegral scratchWindow `div` (reassFragmentCost + 1)

isReassembled :: FlowCntl -> Bool
isReassembled (Reassembled _) = True
isReassembled _ = False
