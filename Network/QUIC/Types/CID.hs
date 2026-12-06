{-# LANGUAGE CPP #-}
{-# LANGUAGE OverloadedStrings #-}

module Network.QUIC.Types.CID (
    module Network.QMux.Types.CID,
    nonZeroLengthCID,
    makeGenStatelessReset,
) where

import Crypto.Hash
import Crypto.KDF.HKDF
import qualified Data.ByteString.Char8 as C8
import qualified Data.ByteString.Short as Short
import Network.Socket (SockAddr)
#if MIN_VERSION_random(1,3,0)
import System.Random (getStdRandom, uniformByteString)
#else
import System.Random (getStdRandom, genByteString)
#endif

import Network.QMux.Types.CID

nonZeroLengthCID :: CID -> SockAddr -> CID
nonZeroLengthCID (CID "") sa = toCID $ C8.pack $ show sa
nonZeroLengthCID x _ = x

makeGenStatelessReset :: IO (CID -> StatelessResetToken)
makeGenStatelessReset = do
#if MIN_VERSION_random(1,3,0)
    salt <- getStdRandom $ uniformByteString 20
    ikm <- getStdRandom $ uniformByteString 20
#else
    salt <- getStdRandom $ genByteString 20
    ikm <- getStdRandom $ genByteString 20
#endif
    let prk = extract salt ikm :: PRK SHA256
        makeStatelessReset dcid = StatelessResetToken $ Short.toShort $ expand prk (fromCID dcid) 16
    return makeStatelessReset
