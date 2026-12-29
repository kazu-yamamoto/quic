{-# LANGUAGE RecordWildCards #-}

module Network.QUIC.Recovery.PeerPacketNumbers (
    getPeerPacketNumbers,
    addPeerPacketNumbers,
    delPeerPacketNumbers,
    clearPeerPacketNumbers,
    reducePeerPacketNumbers,
    setPreviousRTT1PPNs,
    getPreviousRTT1PPNs,
    nullPeerPacketNumbers,
    fromPeerPacketNumbers,
    getAckDelay,
) where

import Network.QUIC.Types.Int64Set qualified as IntSet

import Network.QUIC.Imports hiding (range)
import Network.QUIC.Recovery.Types
import Network.QUIC.Types

----------------------------------------------------------------
-- Peer's packet numbers

{-# INLINE getPeerPacketNumbers #-}
getPeerPacketNumbers :: LDCC -> EncryptionLevel -> IO PeerPacketNumbers
getPeerPacketNumbers LDCC{..} lvl = readIORef (peerPacketNumbers ! lvl)

-- | Remembering a packet number to acknowledge, and forgetting those too old.
--   Each ACK walks what is here, and a peer which is sent nothing but ACKs
--   acknowledges none of them, so nothing else would make it shorter.
{-# INLINE addPeerPacketNumbers #-}
addPeerPacketNumbers :: LDCC -> EncryptionLevel -> PacketNumber -> IO ()
addPeerPacketNumbers LDCC{..} lvl pn =
    atomicModifyIORef'' (peerPacketNumbers ! lvl) add
  where
    add (PeerPacketNumbers pns) =
        PeerPacketNumbers $
            snd $
                IntSet.split (pn - receivedWindow - 1) $
                    IntSet.insert pn pns

{-# INLINE delPeerPacketNumbers #-}
delPeerPacketNumbers :: LDCC -> EncryptionLevel -> PacketNumber -> IO ()
delPeerPacketNumbers LDCC{..} lvl pn =
    atomicModifyIORef'' (peerPacketNumbers ! lvl) del
  where
    del (PeerPacketNumbers pns) = PeerPacketNumbers $ IntSet.delete pn pns

{-# INLINE clearPeerPacketNumbers #-}
clearPeerPacketNumbers :: LDCC -> EncryptionLevel -> IO ()
clearPeerPacketNumbers LDCC{..} lvl =
    atomicModifyIORef'' (peerPacketNumbers ! lvl) $ \_ -> emptyPeerPacketNumbers

{-# INLINE reducePeerPacketNumbers #-}
reducePeerPacketNumbers :: LDCC -> EncryptionLevel -> PeerPacketNumbers -> IO ()
reducePeerPacketNumbers LDCC{..} lvl (PeerPacketNumbers pns) =
    atomicModifyIORef'' (peerPacketNumbers ! lvl) reduce
  where
    reduce (PeerPacketNumbers pns0) = PeerPacketNumbers (pns0 `IntSet.difference` pns)

{-# INLINE setPreviousRTT1PPNs #-}
setPreviousRTT1PPNs :: LDCC -> PeerPacketNumbers -> IO ()
setPreviousRTT1PPNs LDCC{..} ppns = writeIORef previousRTT1PPNs ppns

{-# INLINE getPreviousRTT1PPNs #-}
getPreviousRTT1PPNs :: LDCC -> IO PeerPacketNumbers
getPreviousRTT1PPNs LDCC{..} = readIORef previousRTT1PPNs

-- | For how long the ACK of the largest packet number given has been held
--   back (RFC 9000 Sec 13.2.5).  Nothing is held back but in 1-RTT.
getAckDelay :: LDCC -> EncryptionLevel -> PacketNumber -> IO Microseconds
getAckDelay LDCC{..} lvl largest = do
    (pn, tim) <- readIORef largestRTT1Received
    if lvl == RTT1Level && pn == largest
        then max 0 <$> getElapsedTimeMicrosecond tim
        else return 0

----------------------------------------------------------------

{-# INLINE nullPeerPacketNumbers #-}
nullPeerPacketNumbers :: PeerPacketNumbers -> Bool
nullPeerPacketNumbers (PeerPacketNumbers pns) = IntSet.null pns

{-# INLINE fromPeerPacketNumbers #-}
fromPeerPacketNumbers :: PeerPacketNumbers -> [PacketNumber]
fromPeerPacketNumbers (PeerPacketNumbers pns) = IntSet.toDescList pns
