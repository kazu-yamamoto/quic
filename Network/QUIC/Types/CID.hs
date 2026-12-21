{-# LANGUAGE OverloadedStrings #-}

module Network.QUIC.Types.CID (
    module Network.QMux.Types.CID,
    makeGenStatelessReset,
) where

import Crypto.Hash
import Crypto.KDF.HKDF
import Data.ByteString.Short qualified as Short

import Network.QMux.Types.CID
import Network.QUIC.Utils (getRandomBytesBS)

makeGenStatelessReset :: IO (CID -> StatelessResetToken)
makeGenStatelessReset = do
    salt <- getRandomBytesBS 20
    ikm <- getRandomBytesBS 20
    let prk = extract salt ikm :: PRK SHA256
        makeStatelessReset dcid = StatelessResetToken $ Short.toShort $ expand prk (fromCID dcid) 16
    return makeStatelessReset
