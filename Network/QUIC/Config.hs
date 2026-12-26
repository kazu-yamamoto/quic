{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE TupleSections #-}

module Network.QUIC.Config where

import Data.IP
import Data.X509.CertificateStore (CertificateStore)
import Data.X509.Validation (validateDefault)
import Network.Socket
import Network.TLS hiding (
    Hooks,
    HostName,
    Version,
    defaultHooks,
    defaultSupported,
 )
import Network.TLS.Extra.Cipher
import Network.TLS.QUIC

import Network.QUIC.Imports
import Network.QUIC.Parameters
import Network.QUIC.Stream
import Network.QUIC.Types
import Network.QUIC.Types.Info

----------------------------------------------------------------

-- | Hooks.
--
--   The 'IO' hooks run in this library's own threads and must not catch
--   asynchronous exceptions nor block for long.  A hook that keeps its
--   thread alive past the kill at the end of a connection
--   ('onResetStreamReceived' and 'onResetStreamReceived2' run in the
--   receiver) leaves it using buffers that have been freed.
data Hooks = Hooks
    { onCloseCompleted :: IO ()
    , onPlainCreated :: EncryptionLevel -> Plain -> Plain
    , onTransportParametersCreated :: Parameters -> Parameters
    , onTLSExtensionCreated :: [ExtensionRaw] -> [ExtensionRaw]
    , onTLSHandshakeCreated
        :: [(EncryptionLevel, CryptoData)]
        -> ([(EncryptionLevel, CryptoData)], Bool)
    , onResetStreamReceived :: Stream -> ApplicationProtocolError -> IO ()
    , onResetStreamReceived2
        :: Maybe Stream -> ApplicationProtocolError -> Int64 -> IO ()
    , onServerReady :: IO ()
    , onConnectionEstablished :: ConnectionInfo -> IO ()
    }

-- | Default hooks.
defaultHooks :: Hooks
defaultHooks =
    Hooks
        { onCloseCompleted = return ()
        , onPlainCreated = \_l p -> p
        , onTransportParametersCreated = id
        , onTLSExtensionCreated = id
        , onTLSHandshakeCreated = (,False)
        , onResetStreamReceived = \_ _ -> return ()
        , onResetStreamReceived2 = \_ _ _ -> return ()
        , onServerReady = return ()
        , onConnectionEstablished = \_ -> return ()
        }

-- | The ciphers of QUIC in the order tls prefers on this CPU: AES-GCM
--   first where AES and GHASH are accelerated, ChaCha20-Poly1305 first
--   otherwise.
defaultCiphers :: [Cipher]
defaultCiphers = filter (`elem` quicCiphers) ciphersuite_default
  where
    quicCiphers =
        [ cipher13_AES_128_GCM_SHA256
        , cipher13_AES_256_GCM_SHA384
        , cipher13_CHACHA20_POLY1305_SHA256
        ]

----------------------------------------------------------------

-- | Client configuration.  Durations here are in microseconds.
data ClientConfig = ClientConfig
    { ccVersion :: Version
    -- ^ The version to start with.
    , ccVersions :: [Version]
    -- ^ Compatible versions with 'ccVersion' in the preferred order.
    --
    -- Default: @[Version2, Version1]@
    , ccCiphers :: [Cipher]
    -- ^ Cipher candidates defined in TLS 1.3.
    , ccGroups :: [Group]
    -- ^ Key exchange group candidates defined in TLS 1.3.
    , ccParameters :: Parameters
    , ccKeyLog :: String -> IO ()
    , ccQLog :: Maybe FilePath
    , ccCredentials :: Credentials
    -- ^ TLS credentials.
    , ccHooks :: Hooks
    , ccTlsHooks :: ClientHooks
    , ccUse0RTT :: Bool
    -- ^ Use 0-RTT on the 2nd connection if possible.
    --
    -- Default: 'False'
    , ccMaxDatagramFrameSize :: Int
    -- ^ The largest DATAGRAM frame this end receives (RFC 9221).  0 does
    -- not support DATAGRAM frames.
    --
    -- Default: 0
    -- client original
    , ccServerName :: HostName
    -- ^ Used to create a socket and SNI for TLS.
    , ccPortName :: ServiceName
    -- ^ Used to create a socket.
    , ccALPN :: Version -> IO (Maybe [ByteString])
    -- ^ An ALPN provider.
    , ccValidate :: Bool
    -- ^ Authenticating a server based on its certificate.
    --
    -- Default: 'True'
    , ccOnServerCertificate :: OnServerCertificate
    , ccCAStore :: CertificateStore
    -- ^ The certificate store to validate with.  If empty, the store of the
    --   system is used.  It is loaded once and shared in the process for an
    --   hour.
    --
    -- Default: 'mempty'
    , ccResumption :: ResumptionInfo
    -- ^ Use resumption on the 2nd connection if possible.
    , ccPacketSize :: Maybe Int
    -- ^ QUIC packet size (UDP payload size)
    --
    -- Default: 'Nothing'
    , ccDebugLog :: Bool
    , ccSockConnected :: Bool
    -- ^ If 'True', use a connected socket. Otherwise, use a
    -- unconnected socket.
    --
    -- Default: 'False'
    , ccWatchDog :: Bool
    -- ^ If 'True', a watch dog thread is spawned and 'Network.QUIC.Client.migrate' is
    -- called when network events are observed.
    --
    -- Default: 'False'
    , ccServerNameOverride :: Maybe HostName
    -- ^ Used to specify SNI for TLS intead of `ccServerName`.
    , ccUseServerNameIndication :: Bool
    -- ^ If 'True', SNI is used. Otherwise, the SNI extension is not sent.
    --
    -- Default: 'True'
    , ccSocket :: Maybe (SockAddr -> IO Socket)
    -- ^ The client's socket, made by the caller.  'Nothing' makes one as
    -- usual.  With 'Just', the server named by 'ccServerName' and
    -- 'ccPortName' is resolved and its address passed to the function, and
    -- the socket it returns is used as it is: binding and connecting it are
    -- the caller's job.  The function is called again for each connection
    -- 'Network.QUIC.Client.run' makes, so also after version negotiation.
    -- The connection owns the socket and closes it at the end, as it does
    -- the one it makes itself.  A migration ('Network.QUIC.Client.migrate'),
    -- including one the watch dog ('ccWatchDog') starts, moves to a socket
    -- the library makes, and so off the shared port.
    --
    -- This is for sharing a port with a server, such as for NAT hole
    -- punching: bind the socket to the server's address with
    -- @SO_REUSEADDR@ and connect it to the peer.
    --
    -- * The socket must be connected, and 'ccSockConnected' must be 'True':
    --   'Network.QUIC.Client.run' throws otherwise, and closes a socket
    --   that is not connected.  On Linux an unconnected socket bound to the
    --   server's port takes over all the datagrams for that port, and the
    --   server goes deaf; see the note in "Network.QUIC.Socket".  A
    --   connected one only receives what its peer sends.
    --
    -- * On Linux, between @bind@ and @connect@ the new socket can receive
    --   datagrams meant for the server.  @connect@ does not drop them: the
    --   server loses them, and the client receives them.
    --
    -- * The server name is resolved to one address, the first
    --   'Network.Socket.getAddrInfo' gives, and the socket must be of its
    --   family.  Name the server by an address of the shared server's
    --   family if both IPv4 and IPv6 are possible.
    --
    -- * Socket options are platform-specific and left to the caller.
    --   macOS and the BSDs need @SO_REUSEPORT@ as well, as the server's
    --   socket has there.
    --
    -- Default: 'Nothing'
    --
    -- @since 0.4.0
    , ccUseGSO :: Bool
    -- ^ If 'True', UDP GSO and GRO are used where the platform has them
    -- (Linux).  For finding out whether they are behind a problem.
    --
    -- Default: 'True'
    --
    -- @since 0.4.0
    }

-- | The default value for client configuration.
defaultClientConfig :: ClientConfig
defaultClientConfig =
    ClientConfig
        { ccVersion = Version1
        , ccVersions = [Version2, Version1]
        , ccCiphers = defaultCiphers
        , ccGroups = supportedGroups defaultSupported
        , ccParameters = defaultParameters
        , ccKeyLog = defaultKeyLogger
        , ccQLog = Nothing
        , ccCredentials = mempty
        , ccHooks = defaultHooks
        , ccTlsHooks = defaultClientHooks
        , ccUse0RTT = False
        , ccMaxDatagramFrameSize = 0
        , -- client original
          ccServerName = "127.0.0.1"
        , ccPortName = "4433"
        , ccALPN = \_ -> return Nothing
        , ccValidate = True
        , ccOnServerCertificate = validateDefault
        , ccCAStore = mempty
        , ccResumption = defaultResumptionInfo
        , ccPacketSize = Nothing
        , ccDebugLog = False
        , ccSockConnected = False
        , ccWatchDog = False
        , ccServerNameOverride = Nothing
        , ccUseServerNameIndication = True
        , ccSocket = Nothing
        , ccUseGSO = True
        }

----------------------------------------------------------------

-- | Server configuration.  Durations here are in microseconds, except
--   'scTicketLifetime', which is in seconds.
data ServerConfig = ServerConfig
    { scVersions :: [Version]
    -- ^ Fully-Deployed Versions in the preferred order.
    , scCiphers :: [Cipher]
    -- ^ Cipher candidates defined in TLS 1.3.
    , scGroups :: [Group]
    -- ^ Key exchange group candidates defined in TLS 1.3 (tls <2.4).
    , scGroupsTLS13 :: [[Group]]
    -- ^ Key exchange group candidates defined in TLS 1.3 (tls >= 2.4).
    , scParameters :: Parameters
    , scKeyLog :: String -> IO ()
    , scQLog :: Maybe FilePath
    , scCredentials :: Credentials
    -- ^ Server certificate information.
    , scHooks :: Hooks
    , scTlsHooks :: ServerHooks
    , scUse0RTT :: Bool
    -- ^ Accept 0-RTT on the 2nd connection if possible.
    --
    -- Default: 'False'
    , scMaxDatagramFrameSize :: Int
    -- ^ The largest DATAGRAM frame this end receives (RFC 9221).  0 does
    -- not support DATAGRAM frames.
    --
    -- Default: 0
    -- server original
    , scAddresses :: [(IP, PortNumber)]
    -- ^ Server addresses assigned to used network interfaces.
    , scALPN :: Maybe (Version -> [ByteString] -> IO ByteString)
    -- ^ ALPN handler.
    , scWantClientCert :: Bool
    -- ^ Request a certificate from clients.
    , scRequireRetry :: Bool
    -- ^ Requiring QUIC retry.
    , scMaxConnections :: Int
    -- ^ How many connections may be open at once.  An Initial packet that
    --   would open one more is answered with CONNECTION_REFUSED.  0 or less,
    --   the default being 0, sets no limit; a server open to the Internet
    --   should set one.
    , scMaxHandshakes :: Int
    -- ^ How many handshakes may be going on at once before an Initial
    --   packet from an address not validated yet is answered with a Retry
    --   instead of a new connection.  0 or less sets no limit.  The default
    --   is 1000.
    --
    --   @since 0.3.26
    , scMaxHandshakesPerAddress :: Int
    -- ^ How many handshakes one address, an IPv6 /64 counting as one, may
    --   have going on at once.  Past it, an Initial packet from an address
    --   not validated yet is answered with a Retry, and one from a
    --   validated address is refused.  0 or less sets no limit.  The default
    --   is 100.
    --
    --   @since 0.3.26
    , scSessionManager :: SessionManager
    -- ^ A session manager of TLS 1.3.
    , scDebugLog :: Maybe FilePath
    , scTicketLifetime :: Int
    -- ^ A lifetime (in seconds) for TLS session ticket and QUIC token.
    , scCloseReason :: (ApplicationProtocolError, ReasonPhrase)
    -- ^ What the connections still open are told when the server is
    -- stopped.
    --
    -- An application close rather than a transport one, and deliberately:
    -- a transport CONNECTION_CLOSE carrying NO_ERROR is what a connection
    -- whose application has finished normally sends, and a client makes an
    -- exception of it so that a server finishing is not an error.  A server
    -- that is going away is saying something else, and the application
    -- protocol is where it is said: HTTP/3 has H3_NO_ERROR (0x100) for it.
    , scShutdownGrace :: Int
    -- ^ How long, in microseconds, a server told to stop waits for its
    --   connections to end by themselves before closing them.  Meanwhile
    --   new connections are refused, and 'Network.QUIC.waitServerStoppingSTM' tells
    --   each connection.  The default is 5 sec; 0 or less closes them at
    --   once.
    --
    --   @since 0.4.0
    , scInstallShutdownHandler :: IO () -> IO ()
    -- ^ Handed the action that stops this server, once, as the server
    -- starts.  Keeping it is what lets the caller stop a server that has no
    -- connections to stop it through, and stopping one this way closes no
    -- socket and raises nothing: the dispatchers see it where they wait for
    -- a datagram and end, the connections are told the server is going, and
    -- 'Network.QUIC.Server.run' returns.  With 'scShutdownGrace', the connections are given
    -- that long first.  The default does nothing with it.
    , scUseGSO :: Bool
    -- ^ If 'True', UDP GSO and GRO are used where the platform has them
    -- (Linux).  For finding out whether they are behind a problem.
    --
    -- Default: 'True'
    --
    -- @since 0.4.0
    }

-- | The default value for server configuration.
defaultServerConfig :: ServerConfig
defaultServerConfig =
    ServerConfig
        { scVersions = [Version2, Version1]
        , scCiphers = defaultCiphers
        , scGroups = supportedGroups defaultSupported
        , scGroupsTLS13 = supportedGroupsTLS13 defaultSupported
        , scParameters = defaultParameters
        , scKeyLog = defaultKeyLogger
        , scQLog = Nothing
        , scCredentials = mempty
        , scHooks = defaultHooks
        , scTlsHooks = defaultServerHooks
        , scUse0RTT = False
        , scMaxDatagramFrameSize = 0
        , -- server original
          scAddresses = [("0.0.0.0", 4433), ("::", 4433)]
        , scALPN = Nothing
        , scWantClientCert = False
        , scRequireRetry = False
        , scMaxConnections = 0
        , scMaxHandshakes = 1000
        , scMaxHandshakesPerAddress = 100
        , scSessionManager = noSessionManager
        , scDebugLog = Nothing
        , scTicketLifetime = 7200
        , scCloseReason = (ApplicationProtocolError 0, "server is closing")
        , scShutdownGrace = 5000000
        , scInstallShutdownHandler = \_ -> return ()
        , scUseGSO = True
        }
