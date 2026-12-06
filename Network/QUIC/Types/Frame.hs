module Network.QUIC.Types.Frame (
    module Network.QMux.Types.Frame,
    cryptoRoom,
    divideCrypto,
) where

import Data.ByteString qualified as BS

import Network.QMux.Types.Frame
import Network.QUIC.Types.Constants
import Network.QUIC.Types.Error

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
