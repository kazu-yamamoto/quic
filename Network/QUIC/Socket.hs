{-# LANGUAGE CPP #-}

module Network.QUIC.Socket (
    serverSocket,
    clientSocket,
    resolveServer,
    natRebinding,
    connectOrBind,
    udpGSO,
) where

import qualified Control.Exception as E
import Data.Word (Word8)
import Foreign.Ptr (Ptr)
#if defined(linux_HOST_OS)
import Control.Monad (void)
import Data.ByteString.Internal (unsafeCreate)
import Data.Word (Word16)
import Foreign.Ptr (castPtr)
import Foreign.Storable (poke)
#endif
import Data.IP (IP, toSockAddr)
import qualified Data.List.NonEmpty as NE
import Network.Socket

-- | A new socket for the peer, connected to it if asked.  It is closed
--   here if the connect fails, since nothing else holds it yet.
natRebinding :: Bool -> SockAddr -> IO Socket
natRebinding connected sa = E.bracketOnError open unsafeClose $ \s -> do
    connectOrBind connected s sa
    return s
  where
    family = sockAddrFamily sa
    open = socket family Datagram defaultProtocol

-- | Connecting a client's socket to the peer, or else binding it to the
--   wildcard address, as the first send would.  Either way it is bound
--   before the reader receives on it.
connectOrBind :: Bool -> Socket -> SockAddr -> IO ()
connectOrBind True s sa = connect s sa
connectOrBind False s sa = bind s $ case sa of
    SockAddrInet6{} -> SockAddrInet6 0 0 (0, 0, 0, 0) 0
    _ -> SockAddrInet 0 0

sockAddrFamily :: SockAddr -> Family
sockAddrFamily SockAddrInet{} = AF_INET
sockAddrFamily SockAddrInet6{} = AF_INET6
sockAddrFamily _ = error "sockAddrFamily"

-- | Resolving the server and opening a socket for it.  'getAddrInfo' is a
--   safe foreign call: it takes as long as the resolver does, and nothing
--   can give up on it.
clientSocket :: HostName -> ServiceName -> IO (Socket, SockAddr)
clientSocket host port = do
    addr <- resolveServer host port
    E.bracketOnError (openSocket addr) unsafeClose $ \s -> return (s, addrAddress addr)

-- | Resolving the server alone, for a client whose socket is made by the
--   caller ('Network.QUIC.Config.ccSocket').
resolveServer :: HostName -> ServiceName -> IO AddrInfo
resolveServer host port =
    NE.head <$> getAddrInfo (Just hints) (Just host) (Just port)
  where
    hints = defaultHints{addrSocketType = Datagram, addrFlags = [AI_ADDRCONFIG]}

-- Note [Binding the same port twice]
--
-- A server is replaced by starting its successor while the old process still
-- has the port, so for a moment two processes have the same UDP port bound.
-- What makes that possible, and what happens while it lasts, differs between
-- the platforms.  Both of these were measured, not assumed:
--
-- Linux, SO_REUSEADDR: the second bind succeeds, and the socket bound last
-- receives everything from that moment on.  The old process goes deaf while
-- its socket is still open.  It can still send, which is what the
-- CONNECTION_CLOSE sweep in Network.QUIC.Server.Run relies on.
--
-- macOS and the BSDs, SO_REUSEADDR alone: the second bind is refused with
-- "Address already in use" and the successor cannot start at all.  With
-- SO_REUSEPORT the second bind succeeds, and the socket bound *first* keeps
-- receiving everything until it is closed, at which point the other takes
-- over with nothing lost in between.
--
-- SO_REUSEPORT is deliberately not set on Linux, where it means something
-- else: the kernel load balances datagrams between the two sockets by a hash
-- of the four-tuple, which would split one server's packets across two
-- processes at random.

serverSocket :: (IP, PortNumber) -> IO Socket
serverSocket ip = E.bracketOnError open unsafeClose $ \s -> do
    setSocketOption s ReuseAddr 1
#if defined(darwin_HOST_OS) || defined(freebsd_HOST_OS) || defined(netbsd_HOST_OS) || defined(openbsd_HOST_OS)
    setSocketOption s ReusePort 1
#endif
    withFdSocket s setCloseOnExecIfNeeded
    bind s sa
    return s
  where
    sa = toSockAddr ip
    family = sockAddrFamily sa
    open = socket family Datagram defaultProtocol

-- | Sending a buffer as datagrams of the given size at once, where the
--   platform can: UDP GSO (UDP_SEGMENT, Linux 4.18).  The last datagram
--   may be shorter.
udpGSO :: Maybe (Socket -> SockAddr -> Ptr Word8 -> Int -> Int -> IO ())
#if defined(linux_HOST_OS)
udpGSO = Just $ \s sa buf len seg ->
    void $ sendBufMsg s sa [(buf, len)] [Cmsg udpSegment (size seg)] mempty
  where
    -- SOL_UDP and UDP_SEGMENT
    udpSegment = CmsgId 17 103
    size seg = unsafeCreate 2 $ \p -> poke (castPtr p) (fromIntegral seg :: Word16)
#else
udpGSO = Nothing
#endif
