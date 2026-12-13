module Network.QUIC.Connection.Types where

import Control.Concurrent.STM (STM)
import Data.IORef (IORef)
import Network.Control (RxFlow)

data Connection

waitFinishedSTM :: Connection -> STM a
connectionEndedSTM :: Connection -> STM ()
connReassCost :: Connection -> IORef Int
flowRx :: Connection -> IORef RxFlow
