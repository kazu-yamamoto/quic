{-# LANGUAGE OverloadedStrings #-}

module RecoverySpec where

import Control.Concurrent (getNumCapabilities, setNumCapabilities)
import Control.Concurrent.Async (concurrently)
import Control.Concurrent.STM
import Control.Exception qualified as E
import Control.Monad (forM_, void)
import Data.ByteString.Short ()
import Data.IORef (modifyIORef', newIORef, readIORef)
import Data.Maybe (isJust)
import Data.Sequence qualified as Seq
import Test.Hspec

import Network.QUIC.Internal

spec :: Spec
spec = do
    describe "lost candidates" $ do
        it "are released only by an ACK in the 1-RTT space" $ do
            cs <- newConnState Client
            ldcc <- newLDCC cs (\_ -> return ()) (\_ _ -> return ())
            let lost = (sp 1 True $ TimeMicrosecond (0 * 1000000)){spEncryptionLevel = RTT1Level}
                candidates = (\(SentPackets db) -> db) <$> readTVarIO (lostCandidates ldcc)
            atomically $ writeTVar (lostCandidates ldcc) $ SentPackets $ Seq.singleton lost
            -- A Handshake ACK for the same packet number is not for it.
            onAckReceived ldcc HandshakeLevel (AckInfo 1 0 []) 0
            candidates `shouldReturn` Seq.singleton lost
            onAckReceived ldcc RTT1Level (AckInfo 1 0 []) 0
            candidates `shouldReturn` Seq.empty
    -- Only an acknowledged ACK makes them fewer otherwise, and a peer sending
    -- nothing but PINGs acknowledges none.
    describe "the packet numbers to acknowledge" $
        it "are kept only near the largest" $ do
            cs <- newConnState Server
            ldcc <- newLDCC cs (\_ -> return ()) (\_ _ -> return ())
            let receive pn = onPacketReceived ldcc RTT1Level pn timeMicrosecond0
                kept = fromPeerPacketNumbers <$> getPeerPacketNumbers ldcc RTT1Level
                largest = 3 * receivedWindow
                late = largest - 10
            mapM_ receive $ filter (/= late) [0 .. largest]
            -- One that comes late is still acknowledged.
            receive late
            kept `shouldReturn` [largest, largest - 1 .. largest - receivedWindow]
    describe "PTO" $ do
        it "is armed for the space that expires first" $ do
            cs <- newConnState Server
            ldcc <- newLDCC cs (\_ -> return ()) (\_ _ -> return ())
            -- Far in the future so that the timer does not fire.
            now <- getTimeMicrosecond
            let at lvl pn s =
                    (sp pn True $ now `addMicroseconds` Microseconds (s * 1000000))
                        { spEncryptionLevel = lvl
                        , spSentBytes = 1200
                        , spPlainPacket = PlainPacket (Short $ toCID "") (Plain (Flags 0) pn [Ping] 0)
                        }
            onPacketSent ldcc $ at HandshakeLevel 0 100
            onPacketSent ldcc $ at InitialLevel 1 200
            fmap snd <$> getPtoTimeAndSpace ldcc `shouldReturn` Just HandshakeLevel
        it "sends an anti-deadlock probe at the Handshake level once it has the keys" $ do
            cs <- newConnState Client
            ldcc <- newLDCC cs (\_ -> return ()) (\_ _ -> return ())
            fmap snd <$> getPtoTimeAndSpace ldcc `shouldReturn` Just InitialLevel
            atomically $ writeTVar (encryptionLevel cs) RTT1Level
            fmap snd <$> getPtoTimeAndSpace ldcc `shouldReturn` Just HandshakeLevel
        it "needs no anti-deadlock probe once a Handshake ACK arrives" $ do
            cs <- newConnState Client
            ldcc <- newLDCC cs (\_ -> return ()) (\_ _ -> return ())
            atomically $ writeTVar (encryptionLevel cs) RTT1Level
            onAckReceived ldcc HandshakeLevel (AckInfo 0 0 []) 0
            getPtoTimeAndSpace ldcc `shouldReturn` Nothing
    -- An ACK that leaves nothing in flight cancelled the timer that a
    -- packet sent meanwhile on another thread had just armed.
    describe "the loss detection timer" $
        it "stays armed for a packet sent while an ACK cancels it" $ do
            let once = do
                    cs <- newConnState Server
                    atomically $ writeTVar (connectionState cs) Established
                    ldcc <- newLDCC cs (\_ -> return ()) (\_ _ -> return ())
                    now <- getTimeMicrosecond
                    let pkt pn =
                            (sp pn True now)
                                { spEncryptionLevel = RTT1Level
                                , spSentBytes = 1200
                                , spPlainPacket = PlainPacket (Short $ toCID "") (Plain (Flags 0) pn [Ping] 0)
                                }
                    onPacketSent ldcc $ pkt 0
                    _ <-
                        concurrently
                            (onPacketSent ldcc $ pkt 1)
                            (onAckReceived ldcc RTT1Level (AckInfo 0 0 []) 0)
                    q <- readTVarIO $ timerInfoQ ldcc
                    return $ case q of
                        Empty -> 1 :: Int
                        Next _ -> 0
            -- Two capabilities at least, or the threads never overlap.
            n <- getNumCapabilities
            lost <-
                E.bracket_ (setNumCapabilities (max 4 n)) (setNumCapabilities n) $
                    sum <$> mapM (const once) [1 .. 200000 :: Int]
            lost `shouldBe` 0
    -- RFC 9002 B.8: only packets in flight make a congestion event.
    describe "a lost packet" $ do
        let lostWith frames = do
                cs <- newConnState Client
                ldcc <- newLDCC cs (\_ -> return ()) (\_ _ -> return ())
                now <- getTimeMicrosecond
                let lost =
                        (sp 1 (any ackEliciting frames) now)
                            { spEncryptionLevel = RTT1Level
                            , spSentBytes = 1200
                            , spPlainPacket = PlainPacket (Short $ toCID "") (Plain (Flags 0) 1 frames 0)
                            }
                onPacketsLost ldcc $ Seq.singleton lost
                retransmit ldcc $ Seq.singleton lost
                -- A congestion event starts a recovery period.
                event <- isJust . congestionRecoveryStartTime <$> readTVarIO (recoveryCC ldcc)
                ping <- readTVarIO $ ptoPing ldcc
                return (event, ping)
        it "is no congestion event and needs no PING if it carried only an ACK" $
            lostWith [Ack (AckInfo 0 0 []) noDelay] `shouldReturn` (False, Nothing)
        it "is a congestion event if it was in flight" $
            fst <$> lostWith [Ping] `shouldReturn` True
    -- RFC 9000 Sec 9.4: what was sent on the old path says nothing of the
    -- new one, but its loss is still to be detected.
    describe "an RTT sample" $
        it "is the time measured, however short [Recovery 5.1]" $ do
            cs <- newConnState Client
            ldcc <- newLDCC cs (\_ -> return ()) (\_ _ -> return ())
            now <- getTimeMicrosecond
            onPacketSent ldcc (sp 0 True now){spEncryptionLevel = RTT1Level}
            onAckReceived ldcc RTT1Level (AckInfo 0 0 []) 0
            elapsed <- getElapsedTimeMicrosecond now
            rtt <- readIORef $ recoveryRTT ldcc
            latestRTT rtt `shouldSatisfy` (\r -> r > 0 && r <= max 1 elapsed)
            (smoothedRTT rtt, minRTT rtt) `shouldBe` (latestRTT rtt, latestRTT rtt)

    -- What is not made use of says nothing of what the path can take.
    describe "the congestion window" $ do
        let acked n = do
                cs <- newConnState Client
                ldcc <- newLDCC cs (\_ -> return ()) (\_ _ -> return ())
                setInitialCongestionWindow ldcc 1200
                now <- getTimeMicrosecond
                forM_ [0 .. n - 1] $ \pn ->
                    onPacketSent
                        ldcc
                        (sp pn True now)
                            { spEncryptionLevel = RTT1Level
                            , spSentBytes = 1200
                            , spPlainPacket =
                                PlainPacket (Short $ toCID "") (Plain (Flags 0) pn [Ping] 0)
                            }
                let window = congestionWindow <$> readTVarIO (recoveryCC ldcc)
                window0 <- window
                onAckReceived ldcc RTT1Level (AckInfo 0 0 []) 0
                window1 <- window
                return $ window1 - window0
        it "grows if it is made use of" $ do
            acked 4 `shouldReturn` 1200
            acked 2 `shouldReturn` 1200
        it "does not grow if less than half of it is in flight [Recovery 7.8]" $
            acked 1 `shouldReturn` 0

    describe "pacing [Recovery 7.7]" $ do
        let siz = 1000
            -- A window of 100 packets and an RTT of 100 ms: 1250 octets a ms.
            paced window = do
                cs <- newConnState Client
                ldcc <- newLDCC cs (\_ -> return ()) (\_ _ -> return ())
                atomically $ modifyTVar' (recoveryCC ldcc) $ \cc ->
                    cc{congestionWindow = window}
                modifyIORef' (recoveryRTT ldcc) $ \rtt ->
                    rtt{latestRTT = 100000, smoothedRTT = 100000}
                now <- getTimeMicrosecond
                pacingRoom ldcc siz now
                    `shouldReturn` max 10000 (if window <= 10000 then maxBound else 0)
                return (ldcc, now)
            sent ldcc n =
                forM_ [1 .. n :: Int] $ \_ ->
                    onPacketSent ldcc $
                        (sp 0 True timeMicrosecond0)
                            { spEncryptionLevel = RTT1Level
                            , spSentBytes = siz
                            , spPlainPacket =
                                PlainPacket (Short $ toCID "") (Plain (Flags 0) 0 [Ping] 0)
                            }
        it "lets 10 packets go at once, and then asks to wait" $ do
            (ldcc, now) <- paced 100000
            sent ldcc 9
            pacingDelay ldcc siz now `shouldReturn` Nothing
            sent ldcc 1
            pacingDelay ldcc siz now `shouldReturn` Just 801
            pacingDelay ldcc siz (now `addMicroseconds` 801) `shouldReturn` Nothing
        it "saves no more than that while idle" $ do
            (ldcc, now) <- paced 100000
            sent ldcc 10
            pacingRoom ldcc siz (now `addMicroseconds` 500000) `shouldReturn` 10000
        -- Timers are 18 ms apart on Windows.
        it "counts all of a wait, however late its timer" $ do
            (ldcc, now) <- paced 100000
            sent ldcc 10
            let later = now `addMicroseconds` 20000
            pacingWaited ldcc siz later
            pacingRoom ldcc siz later `shouldReturn` 25000
        it "lets 2 ms go at once if that is more" $ do
            (ldcc, now) <- paced 100000
            atomically $ modifyTVar' (recoveryCC ldcc) $ \cc -> cc{congestionWindow = 1000000}
            pacingRoom ldcc siz (now `addMicroseconds` 500000) `shouldReturn` 25000
        it "leaves alone a window no larger than 10 packets" $
            void $
                paced 10000
        it "waits for an RTT sample" $ do
            (ldcc, now) <- paced 100000
            sent ldcc 20
            modifyIORef' (recoveryRTT ldcc) $ \rtt -> rtt{latestRTT = 0}
            pacingDelay ldcc siz now `shouldReturn` Nothing

    describe "a packet sent on the path before" $ do
        let moved = do
                cs <- newConnState Server
                resent <- newIORef []
                ldcc <-
                    newLDCC cs (\_ -> return ()) $ \(PlainPacket _ plain) _ ->
                        modifyIORef' resent (plainPacketNumber plain :)
                setInitialCongestionWindow ldcc 1200
                now <- getTimeMicrosecond
                let send path pn =
                        onPacketSent ldcc $
                            (sp pn True now)
                                { spEncryptionLevel = RTT1Level
                                , spSentBytes = 1200
                                , spPath = path
                                , spPlainPacket =
                                    PlainPacket (Short $ toCID "") (Plain (Flags 0) pn [Ping] 0)
                                }
                    ack largest range = onAckReceived ldcc RTT1Level (AckInfo largest range []) 0
                    cc = readTVarIO $ recoveryCC ldcc
                mapM_ (send 0) [0, 1]
                new <- startPath ldcc
                -- The old path is challenged after the move.
                mapM_ (uncurry send) [(new, 2), (0, 3), (new, 4)]
                bytesInFlight <$> cc `shouldReturn` 6000
                onPathValidated ldcc new
                atomically $ writeTVar (connectionState cs) Established
                return (ldcc, cc, ack, readIORef resent)
        it "is not in flight on the new one" $ do
            (_, cc, _, _) <- moved
            bytesInFlight <$> cc `shouldReturn` 2400
            numOfAckEliciting <$> cc `shouldReturn` 5
        it "opens no window and gives no RTT sample when acknowledged" $ do
            (ldcc, cc, ack, _) <- moved
            window <- congestionWindow <$> cc
            ack 3 0
            congestionWindow <$> cc `shouldReturn` window
            bytesInFlight <$> cc `shouldReturn` 2400
            latestRTT <$> readIORef (recoveryRTT ldcc) `shouldReturn` Microseconds 0
            ack 4 0
            congestionWindow <$> cc `shouldReturn` window + 1200
            rtt <- latestRTT <$> readIORef (recoveryRTT ldcc)
            rtt `shouldSatisfy` (> Microseconds 0)
        -- Or its loss would go unnoticed when nothing else is sent.
        it "keeps the PTO armed, and is probed for in 1-RTT" $ do
            (ldcc, cc, ack, _) <- moved
            ack 4 0
            ack 2 0
            bytesInFlight <$> cc `shouldReturn` 0
            fmap snd <$> getPtoTimeAndSpace ldcc `shouldReturn` Just RTT1Level
        it "is sent again when lost, and is no congestion event" $ do
            (_, cc, ack, resent) <- moved
            window <- congestionWindow <$> cc
            ack 4 0
            resent `shouldReturn` [1, 0]
            congestionRecoveryStartTime <$> cc `shouldReturn` Nothing
            congestionWindow <$> cc `shouldReturn` window + 1200
            bytesInFlight <$> cc `shouldReturn` 1200
            numOfAckEliciting <$> cc `shouldReturn` 2
    describe "persistent congestion" $ do
        it "does not find a pair" $ do
            findDuration (Seq.fromList [sp0]) 0 `shouldBe` Nothing
            findDuration (Seq.fromList [sp0, sp1]) 0 `shouldBe` Nothing
            findDuration (Seq.fromList [sp0, sp1, sp2]) 0 `shouldBe` Nothing
            findDuration (Seq.fromList [sp0, sp2, sp2, sp3]) 0 `shouldBe` Nothing
            findDuration (Seq.fromList [sp0, sp2, sp2, sp3, sp4]) 0 `shouldBe` Nothing
            findDuration (Seq.fromList [sp0, sp2, sp2, sp3, sp5]) 0 `shouldBe` Nothing
            findDuration (Seq.fromList [sp0, sp2, sp2, sp3, sp4, sp5]) 2 `shouldBe` Nothing
        it "finds a pair" $ do
            findDuration (Seq.fromList [sp0, sp1, sp2, sp3, sp4, sp5]) 0
                `shouldBe` Just (Microseconds (4 * 1000000))
            findDuration (Seq.fromList [sp0, sp1, sp2, sp3, sp4, sp5, sp6]) 0
                `shouldBe` Just (Microseconds (4 * 1000000))
            findDuration (Seq.fromList [sp0, sp1, sp2, sp3, sp4, sp5, sp6, sp7]) 0
                `shouldBe` Just (Microseconds (6 * 1000000))
            findDuration (Seq.fromList [sp0, sp1, sp2, sp3, sp4, sp5, sp6, sp7]) 3
                `shouldBe` Just (Microseconds (2 * 1000000))
            findDuration
                (Seq.fromList [sp0, sp1, sp2, sp3, sp4, sp5, sp6, sp7, sp8, sp9, sp10])
                2
                `shouldBe` Just (Microseconds (5 * 1000000))
            findDuration (Seq.fromList [sp0, sp1, sp2, sp3, sp4, sp5, sp6, sp7, sp8, sp9]) 0
                `shouldBe` Just (Microseconds (6 * 1000000))
            findDuration
                (Seq.fromList [sp0, sp1, sp2, sp3, sp4, sp5, sp6, sp7, sp8, sp9, sp10])
                0
                `shouldBe` Just (Microseconds (9 * 1000000))
            findDuration
                ( Seq.fromList
                    [sp0, sp1, sp2, sp3, sp4, sp5, sp6, sp7, sp8, sp9, sp10, sp20, sp21]
                )
                0
                `shouldBe` Just (Microseconds (22 * 1000000))
            findDuration
                ( Seq.fromList
                    [ sp0
                    , sp1
                    , sp2
                    , sp3
                    , sp4
                    , sp5
                    , sp6
                    , sp7
                    , sp8
                    , sp9
                    , sp10
                    , sp20
                    , sp21
                    , sp30
                    , sp31
                    , sp32
                    , sp33
                    ]
                )
                0
                `shouldBe` Just (Microseconds (29 * 1000000))

sp0
    , sp1
    , sp2
    , sp3
    , sp4
    , sp5
    , sp6
    , sp7
    , sp8
    , sp9
    , sp10
    , sp20
    , sp21
    , sp30
    , sp31
    , sp32
    , sp33
        :: SentPacket
sp0 = sp 0 False $ TimeMicrosecond (0 * 1000000)
sp1 = sp 1 True $ TimeMicrosecond (1 * 1000000)
sp2 = sp 2 False $ TimeMicrosecond (2 * 1000000)
sp3 = sp 3 False $ TimeMicrosecond (3 * 1000000)
sp4 = sp 4 False $ TimeMicrosecond (4 * 1000000)
sp5 = sp 5 True $ TimeMicrosecond (5 * 1000000)
sp6 = sp 6 False $ TimeMicrosecond (6 * 1000000)
sp7 = sp 7 True $ TimeMicrosecond (7 * 1000000)
sp8 = sp 8 False $ TimeMicrosecond (8 * 1000000)
sp9 = sp 9 False $ TimeMicrosecond (9 * 1000000)
sp10 = sp 10 True $ TimeMicrosecond (10 * 1000000)
sp20 = sp 20 True $ TimeMicrosecond (22 * 1000000)
sp21 = sp 21 True $ TimeMicrosecond (44 * 1000000)
sp30 = sp 30 False $ TimeMicrosecond (50 * 1000000)
sp31 = sp 31 True $ TimeMicrosecond (51 * 1000000)
sp32 = sp 32 False $ TimeMicrosecond (55 * 1000000)
sp33 = sp 33 True $ TimeMicrosecond (80 * 1000000)

sp :: PacketNumber -> Bool -> TimeMicrosecond -> SentPacket
sp mypn ackeli tm = spkt{spTimeSent = tm}
  where
    ppkt = PlainPacket (Short $ toCID "") (Plain (Flags 0) 0 [] 0)
    spkt = mkSentPacket mypn InitialLevel ppkt emptyPeerPacketNumbers ackeli
