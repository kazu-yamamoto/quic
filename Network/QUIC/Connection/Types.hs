{-# LANGUAGE ExistentialQuantification #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RecordWildCards #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE StrictData #-}
{-# LANGUAGE TypeFamilies #-}

module Network.QUIC.Connection.Types where

import Control.Concurrent
import Control.Concurrent.STM
import Control.Exception qualified as E
import Crypto.Token qualified as CT
import Data.Array.IO
import Data.ByteString.Internal
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.X509 (CertificateChain)
import Foreign.Marshal.Alloc
import Network.Control (
    Rate,
    RxFlow,
    TxFlow,
    newRate,
    newRxFlow,
    newTxFlow,
 )
import Network.Socket (SockAddr, Socket)
import Network.TLS.QUIC
import System.IO (fixIO)
import qualified System.ThreadManager as T
import System.Watchdog (Watchdog, WatchdogFor (..))
import System.Watchdog qualified as W

import Network.QUIC.Config
import Network.QUIC.Connector
import Network.QUIC.Crypto
import Network.QUIC.Imports
import Network.QUIC.Logger
import Network.QUIC.Parameters
import Network.QUIC.Qlog
import Network.QUIC.Recovery
import Network.QUIC.Stream
import Network.QUIC.Types
import Network.QUIC.Types.Int64Map (Int64Map)
import Network.QUIC.Types.Int64Map qualified as IntMap
import Network.QUIC.Types.Int64Set (Int64Set)
import Network.QUIC.Types.Int64Set qualified as IntSet

----------------------------------------------------------------

dummySecrets :: TrafficSecrets a
dummySecrets = (ClientTrafficSecret "", ServerTrafficSecret "")

----------------------------------------------------------------

data RoleInfo
    = ClientInfo
        { clientInitialToken :: Token -- new or retry token
        , resumptionInfo :: ResumptionInfo
        , incompatibleVN :: Bool
        , sockConnected :: Bool
        , serverSCID :: Maybe CID
        -- ^ The Source CID of the first Initial that decrypted
        }
    | ServerInfo
        { tokenManager :: ~CT.TokenManager
        , registerCID :: CID -> Connection -> IO ()
        , unregisterCID :: CID -> IO ()
        , askRetry :: Bool
        , stopServer :: IO ()
        , certChain :: Maybe CertificateChain
        }

defaultClientRoleInfo :: RoleInfo
defaultClientRoleInfo =
    ClientInfo
        { clientInitialToken = emptyToken
        , resumptionInfo = defaultResumptionInfo
        , incompatibleVN = False
        , sockConnected = False
        , serverSCID = Nothing
        }

defaultServerRoleInfo :: RoleInfo
defaultServerRoleInfo =
    ServerInfo
        { tokenManager = undefined
        , registerCID = \_ _ -> return ()
        , unregisterCID = \_ -> return ()
        , askRetry = False
        , stopServer = return ()
        , certChain = Nothing
        }

-- cidInfoSRT in CIDInfo is only used in client
-- which accepts stateless reset.
data CIDDB = CIDDB
    { usedCIDInfo :: CIDInfo
    , cidInfos :: Int64Map CIDInfo
    , revInfos :: Map CID Int64
    , nextSeqNum :: Int64 -- only for mine (new)
    , retirePriorTo :: Int64
    , triggeredByMe :: Bool -- only for peer's
    }
    deriving (Show)

newCIDDB :: CID -> CIDDB
newCIDDB cid =
    CIDDB
        { usedCIDInfo = cidInfo
        , cidInfos = IntMap.singleton 0 cidInfo
        , revInfos = Map.singleton cid 0
        , nextSeqNum = 1
        , retirePriorTo = 1
        , triggeredByMe = False
        }
  where
    cidInfo = newCIDInfo 0 cid $ StatelessResetToken ""

----------------------------------------------------------------

data MigrationState
    = NonMigration
    | MigrationStarted
    | -- | The challenges sent so far, the latest first.
      SendChallenge PathInfo [PathData]
    | RecvResponse
    | MigrationAbandoned

{- FOURMOLU_DISABLE -}
instance Eq MigrationState where
    NonMigration     == NonMigration     = True
    MigrationStarted == MigrationStarted = True
    RecvResponse     == RecvResponse     = True
    MigrationAbandoned == MigrationAbandoned = True
    _                == _                = False
{- FOURMOLU_ENABLE -}

----------------------------------------------------------------

data Coder = Coder
    { encrypt :: Buffer -> PlainText -> AssDat -> PacketNumber -> IO Int
    , decrypt :: Buffer -> CipherText -> AssDat -> PacketNumber -> IO Int
    , gcmMask :: Maybe GcmMask
    -- ^ Where 'encrypt' writes the mask the 'Protector' reads, for AES-GCM:
    --   the coder after a key update must write it too
    }

initialCoder :: Coder
initialCoder =
    Coder
        { encrypt = \_ _ _ _ -> return (-1)
        , decrypt = \_ _ _ _ -> return (-1)
        , gcmMask = Nothing
        }

-- | Where a key update we started stands (RFC 9001 Sec 6.1).
data KeyUpdateState = KeyUpdateState
    { keyUpdateAwaiting :: Bool
    -- ^ We have moved to the next key phase and the peer has not yet
    , keyUpdateFirstSent :: PacketNumber
    -- ^ The first packet we sent in the current key phase
    }

data Coder1RTT = Coder1RTT
    { coder1RTT :: Coder
    , secretN :: TrafficSecrets ApplicationSecret
    }

initialCoder1RTT :: Coder1RTT
initialCoder1RTT =
    Coder1RTT
        { coder1RTT = initialCoder
        , secretN = (ClientTrafficSecret "", ServerTrafficSecret "")
        }

data Protector = Protector
    { setSample :: Buffer -> IO ()
    , withMask :: WithMask
    , unprotect :: Sample -> Mask
    }

initialProtector :: Protector
initialProtector =
    Protector
        { setSample = \_ -> return ()
        , withMask = \_ -> return False
        , unprotect = \_ -> Mask ""
        }

----------------------------------------------------------------

data Negotiated = Negotiated
    { tlsHandshakeMode :: HandshakeMode13
    , applicationProtocol :: Maybe NegotiatedProtocol
    , applicationSecretInfo :: ApplicationSecretInfo
    }

initialNegotiated :: Negotiated
initialNegotiated =
    Negotiated
        { tlsHandshakeMode = FullHandshake
        , applicationProtocol = Nothing
        , applicationSecretInfo = ApplicationSecretInfo defaultTrafficSecrets
        }

----------------------------------------------------------------

newtype StreamIdBase = StreamIdBase {fromStreamIdBase :: Int64}
    deriving (Eq, Show)

data Concurrency = Concurrency
    { currentStream :: StreamId
    , maxStreams :: StreamIdBase
    , closedStreams :: Int64
    -- ^ For the peer's streams: how many of them we are done with
    , targetStreams :: Int64
    -- ^ For the peer's streams: how many may be open at once (#86)
    }
    deriving (Show)

newConcurrency :: Role -> Direction -> Int64 -> Concurrency
newConcurrency rl dir n = Concurrency{..}
  where
    bidi = dir == Bidirectional
    currentStream
        | rl == Client = if bidi then 0 else 2
        | otherwise = if bidi then 1 else 3
    maxStreams = StreamIdBase n
    closedStreams = 0
    targetStreams = n

-- | The peer-initiated streams of one type that have been opened so far.
--
-- Every id below 'openedNext' has been opened, save those in
-- 'openedSkipped': the peer used a higher-numbered stream first, which opens
-- these too (RFC 9000 Sec 3.2), but nothing has arrived for them yet.  A
-- stream that has been opened and is no longer in the stream table has been
-- closed, and a frame for it -- typically a retransmission that crossed our
-- acknowledgement -- must not open it again.
data OpenedStreams = OpenedStreams
    { openedNext :: StreamId
    , openedSkipped :: Int64Set
    }
    deriving (Show)

newOpenedStreams :: Concurrency -> OpenedStreams
newOpenedStreams conc = OpenedStreams (currentStream conc) IntSet.empty

----------------------------------------------------------------

type Send = Buffer -> Int -> IO ()

-- | Sending a buffer as datagrams of the given size (UDP GSO): the path, the
--   buffer, its length and the size.  The last datagram may be shorter.
type SendGSO = PathInfo -> Buffer -> Int -> Int -> IO ()

-- | UDP GSO in use: how to send, and the buffer it sends from.
data GSO = GSO SendGSO SizedBuffer

-- | How large a buffer GSO sends at most, and in how many datagrams
--   (Linux's UDP_MAX_SEGMENTS).
gsoBufferSize, gsoMaxSegments :: Int
gsoBufferSize = 65000
gsoMaxSegments = 64

type Recv = STM ReceivedPacket

-- For migration, two SockAddr for the peer are contained.

-- | Ack-eliciting packets not acknowledged yet, and whether a timer to
--   acknowledge them is running.
data DelayedAck = DelayedAck Int Bool

data PeerInfo = PeerInfo
    { currPathInfo :: PathInfo
    , prevPathInfo :: Maybe PathInfo
    }

data PathInfo = PathInfo
    { peerSockAddr :: SockAddr
    , pathBytesTx :: TVar Int64 -- TVar for anti amplification
    , pathBytesRx :: TVar Int64 -- TVar for anti amplification
    , addressValidated :: TVar Bool
    , pathProbedShort :: TVar Bool
    -- ^ A challenge went out short of the full size, for want of
    --   anti-amplification credit.
    , pathAbandoned :: TVar Bool
    -- ^ Gone back from: a send waiting for its anti-amplification
    --   credit goes to the path now in use instead.
    , pathSocket :: Maybe Socket
    -- ^ A server's socket for the path, the one its packets came in on.
    --   'Nothing' for a client, which sends on the connection's socket.
    , pathNumber :: TVar Int
    -- ^ From 'startPath', once the path is in use
    }

newPathInfo :: SockAddr -> IO PathInfo
newPathInfo = newPathInfo' Nothing 0

-- | A server's path, on the socket its packets came in on.
newPathInfoOn :: Socket -> Int -> SockAddr -> IO PathInfo
newPathInfoOn sock = newPathInfo' $ Just sock

newPathInfo' :: Maybe Socket -> Int -> SockAddr -> IO PathInfo
newPathInfo' pathSocket received peerSockAddr = do
    pathBytesTx <- newTVarIO 0
    pathBytesRx <- newTVarIO $ fromIntegral received
    addressValidated <- newTVarIO False
    pathProbedShort <- newTVarIO False
    pathAbandoned <- newTVarIO False
    pathNumber <- newTVarIO 0
    return PathInfo{..}

----------------------------------------------------------------

-- | What the stream layer asks of the transport under it.
data Transport = Transport
    { tSendControl :: [Frame] -> IO ()
    -- ^ Sending frames of the stream layer, such as MAX_DATA or
    --   RESET_STREAM.  The transport picks the packet they go in.
    , tSendDatagram :: ByteString -> IO ()
    -- ^ Sending a DATAGRAM frame, or throwing why it cannot go.
    , tIsClosed :: IO Bool
    -- ^ Whether the transport has closed, sending nothing more.
    }

-- | The transport parameters the stream layer goes by (RFC 9000 Sec 18.2):
--   what QUIC and QMux both exchange.
data Limits = Limits
    { limMaxData :: Int64
    , limMaxStreamDataBidiLocal :: Int64
    , limMaxStreamDataBidiRemote :: Int64
    , limMaxStreamDataUni :: Int64
    , limMaxStreamsBidi :: Int64
    , limMaxStreamsUni :: Int64
    }
    deriving (Eq, Show)

-- | What the peer allows before it has said.
zeroLimits :: Limits
zeroLimits = Limits 0 0 0 0 0 0

-- | Hooks of the stream layer, for testing.
data StreamHooks = StreamHooks
    { shResetReceived :: Stream -> ApplicationProtocolError -> IO ()
    , shResetReceived2 :: Maybe Stream -> ApplicationProtocolError -> Int64 -> IO ()
    }

{- FOURMOLU_DISABLE -}
-- | The stream layer of a connection, which QUIC and QMux share: the
--   streams, their flow control and the queues to and from them.
data Session = Session
    { sessionRole       :: Role
    , sessionTransport  :: Transport
    , sessionHooks      :: StreamHooks
    , sessionMyLimits   :: Limits
    , peerLimits        :: IORef Limits
    , inputQ            :: InputQ
    , sendStreamQ       :: SendStreamQ
    , recvDatagramQ     :: DatagramQ
    , streamTable       :: TVar StreamTable
    , -- | What a stream the application has closed still owes the
      -- connection's window, for as long as the peer has not finished it.
      -- See 'Network.QUIC.Connection.StreamTable.departStream'.
      departedStreams   :: TVar (Int64Map Departed)
    , myStreamId        :: TVar Concurrency -- C:0 S:1
    , myUniStreamId     :: TVar Concurrency -- C:2 S:3
    , peerStreamId      :: IORef Concurrency -- C:1 S:0
    , peerUniStreamId   :: IORef Concurrency -- C:3 S:2
    , peerOpened        :: IORef OpenedStreams -- C:1 S:0
    , peerUniOpened     :: IORef OpenedStreams -- C:3 S:2
    , flowTx            :: TVar TxFlow
    , flowRx            :: IORef RxFlow
    , peerLimitsReset   :: TVar Int
    -- ^ How many times 'Network.QUIC.Connection.StreamTable.resetTxStreamLimits'
    --   has run, for a stream being added to tell it missed one.
    , sessionEnd        :: TVar (Maybe E.SomeException)
    -- ^ Why the connection ended, however it did: what a wait on the
    --   connection throws.  The first reason recorded stays.
    , sessionEndCause   :: TVar (Maybe E.SomeException)
    -- ^ What 'sessionEnd' was made of, as thrown.
    }

newSession :: Role -> Limits -> DatagramQ -> Transport -> StreamHooks -> IO Session
newSession sessionRole sessionMyLimits recvDatagramQ sessionTransport sessionHooks = do
    peerLimits        <- newIORef zeroLimits
    inputQ            <- newTQueueIO
    sendStreamQ       <- newTQueueIO
    streamTable       <- newTVarIO emptyStreamTable
    departedStreams   <- newTVarIO IntMap.empty
    myStreamId        <- newTVarIO (newConcurrency sessionRole Bidirectional 0)
    myUniStreamId     <- newTVarIO (newConcurrency sessionRole Unidirectional 0)
    peerStreamId      <- newIORef peerConcurrency
    peerUniStreamId   <- newIORef peerUniConcurrency
    peerOpened        <- newIORef (newOpenedStreams peerConcurrency)
    peerUniOpened     <- newIORef (newOpenedStreams peerUniConcurrency)
    flowTx            <- newTVarIO (newTxFlow 0) -- limit is set in Handshake
    flowRx            <- newIORef (newRxFlow $ limMaxData sessionMyLimits)
    peerLimitsReset   <- newTVarIO 0
    sessionEnd        <- newTVarIO Nothing
    sessionEndCause   <- newTVarIO Nothing
    return Session{..}
  where
    peer
        | sessionRole == Client = Server
        | otherwise = Client
    peerConcurrency = newConcurrency peer Bidirectional (limMaxStreamsBidi sessionMyLimits)
    peerUniConcurrency = newConcurrency peer Unidirectional (limMaxStreamsUni sessionMyLimits)
{- FOURMOLU_ENABLE -}

-- | What has a stream layer: a connection of any transport, or the
--   layer itself.
class HasSession c where
    toSession :: c -> Session

instance HasSession Session where
    toSession = id

instance HasSession Connection where
    toSession = connSession

sessionIsClient :: HasSession c => c -> Bool
sessionIsClient c = sessionRole (toSession c) == Client

sessionIsServer :: HasSession c => c -> Bool
sessionIsServer c = sessionRole (toSession c) == Server

{- FOURMOLU_DISABLE -}
-- | A quic connection to carry multiple streams.
data Connection = Connection
    { connState         :: ConnState
    , -- Actions
      connDebugLog      :: DebugLogger
    -- ^ A logger for debugging.
    , connQLog          :: QLogger
    , connHooks         :: Hooks
    , connSend          :: ~Send -- ~ for testing
    , connGSO           :: IORef (Maybe GSO)
    -- ^ Where the platform has it, and until it fails
    , connRecv          :: ~Recv -- ~ for testing
    -- Manage
    , connRecvQ         :: RecvQ
    , connSession       :: Session
    -- ^ The stream layer
    , connSocket        :: IORef (Socket, TVar Bool)
    -- ^ The socket and the variable which retires its reader: setting it
    --   tells the reader that the socket is not its to read any more.
    --   One reference, so that the two cannot be swapped apart.
    , connRetiredSocks  :: IORef [Socket]
    -- ^ Sockets a reader has left and nobody is in any more.  The sender
    --   closes them, because it is the one thread which could otherwise
    --   be inside a send on one, and the connection's teardown closes
    --   what is left.
    , genStatelessResetToken :: CID -> StatelessResetToken
    , readers           :: T.ThreadManager
    , mainThreadId      :: ThreadId
    , pathAndCIDFrameRate :: Rate
    , -- Info
      roleInfo          :: IORef RoleInfo
    , quicVersionInfo   :: IORef VersionInfo
    , origVersionInfo   :: VersionInfo -- chosenVersion is client's ver in Initial
    -- Mine
    , myParameters      :: Parameters
    , myCIDDB           :: IORef CIDDB
    , -- Peer
      peerParameters    :: IORef Parameters
    , peerCIDDB         :: TVar CIDDB
    , peerInfo          :: IORef PeerInfo
    , -- Queues
      cryptoQ           :: CryptoQ
    , connCryptoStreams :: TVar StreamTable
    -- ^ The streams of CRYPTO frames, by packet number space
    , outputQ           :: OutputQ
    , pathResponseRate  :: Rate
    , queuedControls    :: TVar Int
    -- ^ Control frames in 'outputQ' which the sender has not taken yet.
    , shared            :: Shared
    , delayedAckState   :: IORef DelayedAck
    , -- State
      peerPacketNumber  :: Array EncryptionLevel (IORef PacketNumber)
    -- ^ The largest the peer has sent, by level.  0-RTT and 1-RTT share
    --   one, as they share a packet number space.
    , peerReceived      :: Array EncryptionLevel (IORef Int64Set)
    -- ^ The packet numbers processed, by space, kept within
    --   'Network.QUIC.Connection.PacketNumber.receivedWindow' of the largest.
    , migrationState    :: TVar MigrationState
    , probedPath        :: TVar (Maybe (SockAddr, CIDInfo))
    -- ^ The path the peer is probing without having moved to it, and the
    -- CID of the peer's kept for it (RFC 9000 Sec 9.5)
    , sentRetirePriorTo :: IORef Bool
    , minIdleTimeout    :: IORef Microseconds
    , bytesTx           :: IORef Int64
    , bytesRx           :: IORef Int64
    , connDone          :: TVar Bool
    , connAbortRequest  :: TVar (Maybe E.SomeException)
    -- ^ How 'Network.QUIC.Connection.Misc.requestEnd' asked the connection
    --   to end, for its protocol threads to act on.
    , connAckElicitingSent :: TVar Bool
    , connIdle :: Watchdog Idle
    -- ^ The idle timer (RFC 9000 10.1): one watchdog for the connection.
    , connBusy :: TVar Int
    -- ^ How many 'Network.QUIC.Connection.Misc.keepAlive's are running.
    -- ^ Whether an ack-eliciting packet went out since a packet was last
    --   received: the first one restarts the idle timer (RFC 9000 10.1).
    , -- TLS
      pendingQ          :: Array EncryptionLevel (TVar [ReceivedPacket])
    , ciphers           :: IOArray EncryptionLevel Cipher
    , coders            :: IOArray EncryptionLevel Coder
    , coders1RTT        :: IOArray Bool Coder1RTT
    , protectors        :: IOArray EncryptionLevel Protector
    , prevInitialKeys   :: IORef (Maybe (Coder, Protector))
    -- ^ The Initial keys for the version the peer addressed us in, kept
    --   over a compatible version change (RFC 9368)
    , currentKeyPhase   :: IORef (Bool, PacketNumber)
    , keyUpdateState    :: IORef KeyUpdateState
    , negotiated        :: IORef Negotiated
    , connMyAuthCIDs    :: IORef AuthCIDs
    , connPeerAuthCIDs  :: IORef AuthCIDs
    , -- Resources
      encodeBuf         :: Buffer
    , encryptRes        :: SizedBuffer
    , decryptBuf        :: Buffer
    , connResources     :: IORef (IO ())
    , connCloseSent     :: IORef Bool
    -- ^ Whether the peer has been told the connection is over
    , connNormalClose   :: IORef (Maybe ApplicationProtocolError)
    -- ^ The application's code to close with on a normal end, if any
    , connCloserOwnsSocket :: IORef Bool
    -- ^ Whether the closer has taken the client's socket to close
    , connForkCloser :: IORef (Microseconds -> IO () -> IO () -> IO ())
    -- ^ Forking the closer: how long it may run, its body, and what
    -- follows it however it ends
    , connLateArrival :: TVar Bool
    -- ^ Whether a datagram has come since the server's connection ended,
    -- for the closer to answer.  Its 'connRecvQ' is closed by then
    , connFinSending :: TVar Bool
    -- ^ Whether the sender is sending a FIN it has not marked as sent yet
    , connServerStopping :: TVar (STM ())
    -- ^ Returning once the server is told to stop; never for a client
    , connAuthFailures  :: IORef Int64
    -- ^ Packets that have failed authentication, over the whole connection
    , connKeyPackets    :: IORef Int64
    -- ^ Packets the 1-RTT key in use has protected
    , -- Recovery
      connLDCC          :: LDCC
    }
{- FOURMOLU_ENABLE -}

instance KeepQlog Connection where
    keepQlog conn = connQLog conn

instance Connector Connection where
    getRole = role . connState
    getEncryptionLevel = readTVarIO . encryptionLevel . connState
    getMaxPacketSize = readIORef . maxPacketSize . connState
    getConnectionState = readTVarIO . connectionState . connState
    getPacketNumber = readIORef . packetNumber . connState
    getAlive = readIORef . connectionAlive . connState

setDead :: Connection -> IO ()
setDead conn = writeIORef (connectionAlive $ connState conn) False

makePendingQ :: IO (Array EncryptionLevel (TVar [ReceivedPacket]))
makePendingQ = do
    q1 <- newTVarIO []
    q2 <- newTVarIO []
    q3 <- newTVarIO []
    let lst = [(RTT0Level, q1), (HandshakeLevel, q2), (RTT1Level, q3)]
        arr = array (RTT0Level, RTT1Level) lst
    return arr

{- FOURMOLU_DISABLE -}
newConnection
    :: Role
    -> Parameters
    -> VersionInfo
    -> AuthCIDs
    -> AuthCIDs
    -> DebugLogger
    -> QLogger
    -> Hooks
    -> IORef (Socket, TVar Bool)
    -> IORef PeerInfo
    -> RecvQ
    -> DatagramQ
    -> Send
    -> Recv
    -> (CID -> StatelessResetToken)
    -> (Connection -> Transport)
    -> IO Connection
-- The transport is made from the connection being made, so lazily.
newConnection rl myParameters origVersionInfo myAuthCIDs peerAuthCIDs connDebugLog connQLog connHooks connSocket peerInfo connRecvQ connRecvDatagramQ ~connSend ~connRecv genStatelessResetToken mkTransport = fixIO $ \ ~conn -> do
    connState         <- newConnState rl
    -- Manage
    readers           <- T.newThreadManager
    mainThreadId      <- myThreadId
    pathAndCIDFrameRate <- newRate
    -- Info
    roleInfo          <- newIORef roleinfo
    quicVersionInfo   <- newIORef origVersionInfo
    -- Mine
    myCIDDB           <- newIORef (newCIDDB myCID)
    -- Peer
    peerParameters    <- newIORef baseParameters
    peerCIDDB         <- newTVarIO (newCIDDB peerCID)
    -- Queues
    connSession       <- newSession rl (parametersLimits myParameters) connRecvDatagramQ (mkTransport conn) streamHooks
    cryptoQ           <- newTQueueIO
    connCryptoStreams <- newTVarIO emptyStreamTable
    outputQ           <- newTQueueIO
    pathResponseRate  <- newRate
    queuedControls    <- newTVarIO 0
    shared            <- newShared
    delayedAckState   <- newIORef $ DelayedAck 0 False
    -- State
    peerPacketNumber  <- newPerSpace 0
    peerReceived      <- newPerSpace IntSet.empty
    migrationState    <- newTVarIO NonMigration
    probedPath        <- newTVarIO Nothing
    sentRetirePriorTo <- newIORef False
    minIdleTimeout    <- newIORef (milliToMicro $ maxIdleTimeout myParameters)
    bytesTx           <- newIORef 0
    bytesRx           <- newIORef 0
    connDone          <- newTVarIO False
    connAbortRequest  <- newTVarIO Nothing
    connAckElicitingSent <- newTVarIO False
    -- Filled in by 'Network.QUIC.Connection.Misc.setupIdle'.
    connIdle <- W.newWatchdog $ Idle (return Nothing) (return False) (return ())
    connBusy <- newTVarIO 0
    connRetiredSocks  <- newIORef []
    -- TLS
    pendingQ          <- makePendingQ
    ciphers           <- newArray (InitialLevel, RTT1Level) defaultCipher
    coders            <- newArray (InitialLevel, HandshakeLevel) initialCoder
    coders1RTT        <- newArray (False, True) initialCoder1RTT
    protectors        <- newArray (InitialLevel, RTT1Level) initialProtector
    prevInitialKeys   <- newIORef Nothing
    currentKeyPhase   <- newIORef (False, 0)
    keyUpdateState    <- newIORef $ KeyUpdateState False 0
    negotiated        <- newIORef initialNegotiated
    connMyAuthCIDs    <- newIORef myAuthCIDs
    connPeerAuthCIDs  <- newIORef peerAuthCIDs
    -- Resources
    encodeBuf         <- mallocBytes bufsiz -- used sender or closere
    encryptBuf        <- mallocBytes bufsiz
    let encryptRes = SizedBuffer encryptBuf bufsiz -- used sender
    connGSO           <- newIORef Nothing
    decryptBuf        <- mallocBytes bufsiz -- used receiver
    connResources     <- newIORef (free encodeBuf >> free encryptBuf >> free decryptBuf)
    connCloseSent     <- newIORef False
    connNormalClose   <- newIORef Nothing
    connCloserOwnsSocket <- newIORef False
    connForkCloser    <- newIORef $ \_ body final -> void $ forkIO $ body `E.finally` final
    connLateArrival   <- newTVarIO False
    connFinSending    <- newTVarIO False
    connServerStopping <- newTVarIO retry
    connAuthFailures  <- newIORef 0
    connKeyPackets    <- newIORef 0
    -- Recovery
    -- Counted as 'putOutput' does, which this cannot use.
    let put x resets = atomically $ do
            let out = OutRetrans x resets
            writeTQueue outputQ out
            modifyTVar' queuedControls (+ countControls out)
    connLDCC          <- newLDCC connState connQLog put
    return Connection{..}
  where
    isclient = rl == Client
    roleinfo
        | isclient = defaultClientRoleInfo
        | otherwise = defaultServerRoleInfo
    myCID = fromJust $ initSrcCID myAuthCIDs
    streamHooks =
        StreamHooks
            { shResetReceived = onResetStreamReceived connHooks
            , shResetReceived2 = onResetStreamReceived2 connHooks
            }
    peerCID = fromJust $ initSrcCID peerAuthCIDs
    bufsiz = maximumUdpPayloadSize
{- FOURMOLU_ENABLE -}

defaultTrafficSecrets :: (ClientTrafficSecret a, ServerTrafficSecret a)
defaultTrafficSecrets = (ClientTrafficSecret "", ServerTrafficSecret "")

----------------------------------------------------------------

clientConnection
    :: ClientConfig
    -> VersionInfo
    -> AuthCIDs
    -> AuthCIDs
    -> DebugLogger
    -> QLogger
    -> Hooks
    -> IORef (Socket, TVar Bool)
    -> IORef PeerInfo
    -> RecvQ
    -> DatagramQ
    -> Send
    -> Recv
    -> (CID -> StatelessResetToken)
    -> (Connection -> Transport)
    -> IO Connection
clientConnection ClientConfig{..} verInfo myAuthCIDs peerAuthCIDs =
    newConnection Client ccParameters' verInfo myAuthCIDs peerAuthCIDs
  where
    ccParameters' =
        ccParameters
            { maxDatagramFrameSize = fromIntegral ccMaxDatagramFrameSize
            }

serverConnection
    :: ServerConfig
    -> VersionInfo
    -> AuthCIDs
    -> AuthCIDs
    -> DebugLogger
    -> QLogger
    -> Hooks
    -> IORef (Socket, TVar Bool)
    -> IORef PeerInfo
    -> RecvQ
    -> DatagramQ
    -> Send
    -> Recv
    -> (CID -> StatelessResetToken)
    -> (Connection -> Transport)
    -> IO Connection
serverConnection ServerConfig{..} verInfo myAuthCIDs peerAuthCIDs =
    newConnection Server scParameters' verInfo myAuthCIDs peerAuthCIDs
  where
    scParameters' =
        scParameters
            { maxDatagramFrameSize = fromIntegral scMaxDatagramFrameSize
            }

----------------------------------------------------------------

newPerSpace :: a -> IO (Array EncryptionLevel (IORef a))
newPerSpace x = do
    ini <- newIORef x
    app <- newIORef x
    hnd <- newIORef x
    return $
        listArray
            (InitialLevel, RTT1Level)
            [ini, app, hnd, app] -- Initial, 0-RTT, Handshake, 1-RTT

----------------------------------------------------------------

newtype Input = InpStream Stream deriving (Show)
data Crypto = InpHandshake EncryptionLevel ByteString deriving (Show)

data Output
    = OutControl EncryptionLevel [Frame]
    | OutHandshake [(EncryptionLevel, ByteString)]
    | OutRetrans PlainPacket StreamResets
    | -- | 1-RTT frames for a path other than the one in use.
      --   The CID, if given, is the one to send with instead of the one in use.
      OutPathProbe PathInfo (Maybe CID) [Frame]

-- | The control frames of an output, which 'queuedControls' counts.
--   Not data, which flow control bounds, nor what is never resent.
countControls :: Output -> Int
countControls (OutControl _ frames) = length $ filter isControl frames
countControls (OutRetrans (PlainPacket _ plain) _) = length $ filter isControl $ plainFrames plain
countControls OutHandshake{} = 0
countControls (OutPathProbe _ _ frames) = length $ filter isControl frames

isControl :: Frame -> Bool
isControl Padding{} = False
isControl Ack{} = False
isControl StreamF{} = False
isControl CryptoF{} = False
isControl Datagram{} = False
isControl PathResponse{} = False
isControl _ = True

type InputQ = TQueue Input
type CryptoQ = TQueue Crypto
type OutputQ = TQueue Output

----------------------------------------------------------------

type SendStreamQ = TQueue TxStreamData

data Shared = Shared
    { sharedCloseSent :: IORef Bool
    , sharedCloseReceived :: TVar (Maybe ReasonPhrase)
    -- ^ The reason of a CONNECTION_CLOSE(NO_ERROR) from the peer
    , shared1RTTReady :: IORef Bool
    }

newShared :: IO Shared
newShared = do
    sharedCloseSent <- newIORef False
    sharedCloseReceived <- newTVarIO Nothing
    shared1RTTReady <- newIORef False
    return Shared{..}

----------------------------------------------------------------

mainDone :: Connection -> IO ()
mainDone conn = atomically $ writeTVar (connDone conn) True

-- | The peer has closed the connection: we drain, so nothing is sent back
--   (RFC 9000 Sec 10.2.2), and what is waiting on the connection gives up.
setPeerClosed :: Connection -> ReasonPhrase -> IO ()
setPeerClosed conn reason = do
    writeIORef (connCloseSent conn) True
    atomically $ writeTVar (sharedCloseReceived $ shared conn) $ Just reason
    setConnectionEnd conn $ E.toException $ ConnectionIsClosed reason

isPeerClosed :: Connection -> IO Bool
isPeerClosed conn = isJust <$> readTVarIO (sharedCloseReceived $ shared conn)

-- | Recording why the connection ended, unless a reason is recorded
--   already.  Asynchronous exceptions say nothing of why: they are the
--   connection being taken down after it ended.
setConnectionEnd :: HasSession c => c -> E.SomeException -> IO ()
setConnectionEnd conn se = atomically $ do
    let sess = toSession conn
    old <- readTVar $ sessionEnd sess
    when (isNothing old) $ do
        writeTVar (sessionEnd sess) $ Just reason
        writeTVar (sessionEndCause sess) $ Just cause
  where
    -- The connection taken down from outside: recorded too, or whatever
    -- waits on it was never woken, and told as a failure.  Rethrown by
    -- other threads, so not as the asynchronous exception it was.
    cause
        | isAsyncException se = E.toException $ BadThingHappen se
        | otherwise = se
    reason
        | isAsyncException se = cause
        | otherwise = endReason se

-- | What the connection's end was made of, as thrown, if it has ended; an
--   asynchronous exception wrapped in 'BadThingHappen'.
connectionEndCause :: HasSession c => c -> IO (Maybe E.SomeException)
connectionEndCause conn = readTVarIO $ sessionEndCause $ toSession conn

-- | What a wait on the connection is told: what the application knows.
endReason :: E.SomeException -> E.SomeException
endReason se
    | Just (Abort err desc) <- E.fromException se =
        E.toException $ ApplicationProtocolErrorIsSent err desc
    | Just ExitConnection <- E.fromException se = endedNormally
    | Just (_ :: InternalControl) <- E.fromException se =
        E.toException $ BadThingHappen se
    | Just (_ :: QUICException) <- E.fromException se = se
    -- Not ours, an internal failure or the application's: told as ours,
    -- so that a waiter is given a 'QUICException' as documented.
    | otherwise = E.toException $ BadThingHappen se

-- | Recording a synchronous exception as why the connection ended, and
--   throwing it on.  For each protocol thread: which of them ends the
--   connection first records it, before the others are taken down.
recordingEnd :: Connection -> IO a -> IO a
recordingEnd conn action =
    action `E.catch` \se -> setConnectionEnd conn se >> E.throwIO se

-- | The protocol threads ending as they should: the application is done.
--   Any other 'InternalControl' is a failure, not an ending: taken for one,
--   every protocol thread was gone and the application waited for ever.
exitedNormally :: InternalControl -> IO ()
exitedNormally ExitConnection = return ()
exitedNormally e = E.throwIO e

-- | Why a connection which ended normally did, for those still waiting.
endedNormally :: E.SomeException
endedNormally = E.toException $ ConnectionIsClosed "connection is closed"

isConnectionEnded :: HasSession c => c -> IO Bool
isConnectionEnded conn = isJust <$> readTVarIO (sessionEnd $ toSession conn)

-- | Waiting until the connection has finished, however it did, and then
--   throwing why: what 'Network.QUIC.acceptStream', 'Network.QUIC.recvStream'
--   and the like throw once it has.  It never returns, so it can be
--   composed with a wait of the caller's own to give up on that wait.
--
--   @since 0.3.25
waitFinishedSTM :: HasSession c => c -> STM a
waitFinishedSTM conn = readTVar (sessionEnd $ toSession conn) >>= maybe retry throwSTM

-- | Waiting for the sender to mark the FINs it is sending.
waitFinSettledSTM :: Connection -> STM ()
waitFinSettledSTM conn = readTVar (connFinSending conn) >>= check . not

-- | Returning once the server this connection belongs to is told to stop
--   ('scInstallShutdownHandler' or 'Network.QUIC.Server.stop'), to finish what it is doing.
--   With 'scShutdownGrace', the server waits that long for it before
--   closing it.  Never returns for a client.
--
--   @since 0.4.0
waitServerStoppingSTM :: Connection -> STM ()
waitServerStoppingSTM conn = join $ readTVar $ connServerStopping conn

-- | Waiting for the connection to end, without throwing.
connectionEndedSTM :: HasSession c => c -> STM ()
connectionEndedSTM conn = readTVar (sessionEnd $ toSession conn) >>= check . isJust

-- | Telling the idle timer that an ack-eliciting packet was sent.
ackElicitingSent :: Connection -> IO ()
ackElicitingSent conn = atomically $ do
    sent <- readTVar $ connAckElicitingSent conn
    unless sent $ do
        writeTVar (connAckElicitingSent conn) True
        touchIdle conn

-- | Restarting the idle timer: a packet was received, or the first
--   ack-eliciting one since was sent.
touchIdle :: Connection -> STM ()
touchIdle conn = W.updateSTM id $ connIdle conn

-- | A connection, as its idle timer sees it.
data Idle

instance WatchdogFor Idle where
    -- The idle timeout in effect, whether to keep the connection alive,
    -- and how: read when the watchdog looks.
    data ContextFor Idle = Idle (IO (Maybe Microseconds)) (IO Bool) (IO ())
    decide _ (Idle getTimeout getBusy ping) = do
        mto <- getTimeout
        busy <- getBusy
        return $ case mto of
            Nothing -> W.unlimited
            Just (Microseconds us)
                | busy -> W.setTimeoutProbing (fromIntegral us) ping
                | otherwise -> W.setTimeout (fromIntegral us)

-- | Throwing why the connection ended, if it has.
checkConnectionEndSTM :: HasSession c => c -> STM ()
checkConnectionEndSTM conn = waitFinishedSTM conn `orElse` return ()

-- | Sending frames of the stream layer through its transport.
sendControl :: HasSession c => c -> [Frame] -> IO ()
sendControl c = tSendControl $ sessionTransport $ toSession c

-- | Whether the transport has closed, sending nothing more.
transportClosed :: HasSession c => c -> IO Bool
transportClosed c = tIsClosed $ sessionTransport $ toSession c

-- | What the stream layer goes by of the transport parameters.
parametersLimits :: Parameters -> Limits
parametersLimits params =
    Limits
        { limMaxData = initialMaxData params
        , limMaxStreamDataBidiLocal = initialMaxStreamDataBidiLocal params
        , limMaxStreamDataBidiRemote = initialMaxStreamDataBidiRemote params
        , limMaxStreamDataUni = initialMaxStreamDataUni params
        , limMaxStreamsBidi = initialMaxStreamsBidi params
        , limMaxStreamsUni = initialMaxStreamsUni params
        }
