module Network.QUIC.Types.Exception (
    module Network.QMux.Types.Exception,
    module Network.QUIC.Types.Exception,
) where

import qualified Control.Exception as E

import Network.QMux.Types.Exception
import Network.QUIC.Types.Error
import Network.QUIC.Types.Frame
import Network.QUIC.Types.Packet

data InternalControl
    = MustNotReached
    | ExitConnection
    | WrongTransportParameter
    | WrongDatagramSizeParameter
    | Wrong0RTTLimitParameter
    | WrongVersionInformation
    | BreakForever
    deriving (Eq, Show)

instance E.Exception InternalControl

newtype NextVersion = NextVersion VersionInfo deriving (Show)

instance E.Exception NextVersion

data Abort
    = Abort ApplicationProtocolError ReasonPhrase
    | VerNego VersionInfo
    deriving (Show)

instance E.Exception Abort
