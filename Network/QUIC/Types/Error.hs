module Network.QUIC.Types.Error (
    module Network.QMux.Types.Error,
    cryptoError,
) where

import qualified Network.TLS as TLS
import Network.TLS.QUIC

import Network.QMux.Types.Error

-- | A CRYPTO_ERROR carrying a TLS alert (RFC 9001 Sec 4.8).
cryptoError :: TLS.AlertDescription -> TransportError
cryptoError ad = TransportError ec
  where
    ec = 0x100 + fromIntegral (fromAlertDescription ad)
