module Network.QUIC.Connection.Types where

import Control.Concurrent.STM (STM)

data Connection
data Session

class HasSession c

instance HasSession Connection

waitFinishedSTM :: HasSession c => c -> STM a
connectionEndedSTM :: HasSession c => c -> STM ()
instance HasSession Session
