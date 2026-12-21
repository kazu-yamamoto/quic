{-# LANGUAGE CPP #-}
{-# LANGUAGE ScopedTypeVariables #-}

module Network.QUIC.Socket (
    serverSocket,
    clientSocket,
    resolveServer,
    natRebinding,
    connectOrBind,
    udpGSO,
    gsoRefused,
    GROBuffer,
    enableGRO,
    recvDatagramsWith,
) where

import Control.Concurrent.STM (STM)
import Control.Exception qualified as E
import Control.Monad (when)
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.ByteString.Internal (fromForeignPtr, toForeignPtr0)
import Data.Int (Int32)
import Data.Word (Word8)
import Foreign.C.Error (Errno (..), eINVAL, eIO, eNOPROTOOPT, eOPNOTSUPP)
import Foreign.C.Types (CInt)
import Foreign.ForeignPtr (ForeignPtr, withForeignPtr)
import Foreign.Ptr (Ptr, castPtr)
import Foreign.Storable (peek)
import GHC.IO.Exception (IOException (..))
import Network.Socket.ByteString qualified as NSB
#if defined(linux_HOST_OS)
import Control.Monad (void)
import Foreign.ForeignPtr (mallocForeignPtrBytes)
import Data.ByteString.Internal (unsafeCreate)
import Data.Word (Word16)
import Foreign.Storable (poke)
#endif
import Data.IP (IP, toSockAddr)
import Data.List.NonEmpty qualified as NE
import Network.Socket

import Network.QUIC.Types.Constants (maximumUdpPayloadSize)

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

-- | Anything but IPv6 is taken as IPv4, as in 'connectOrBind'.
sockAddrFamily :: SockAddr -> Family
sockAddrFamily SockAddrInet6{} = AF_INET6
sockAddrFamily _ = AF_INET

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
-- macOS, SO_REUSEADDR alone: the second bind is refused with "Address
-- already in use" and the successor cannot start at all.  With SO_REUSEPORT
-- the second bind succeeds, and which socket receives depends on the
-- address bound.  For a wildcard address (0.0.0.0, ::), the socket that
-- was bound *first* keeps receiving everything until it is closed, at which
-- point the other takes over with nothing lost in between.  For a specific
-- address, the socket bound last receives everything, as on Linux.  The
-- BSDs are expected to be the same but have not been measured.
--
-- SO_REUSEPORT is deliberately not set on Linux, where it means something
-- else: the kernel load balances datagrams between the two sockets by a hash
-- of the four-tuple, which would split one server's packets across two
-- processes at random.

-- | Whether SO_REUSEPORT is set as well, as explained above.
reusePort :: Bool
#if defined(darwin_HOST_OS) || defined(freebsd_HOST_OS) || defined(netbsd_HOST_OS) || defined(openbsd_HOST_OS)
reusePort = True
#else
reusePort = False
#endif

serverSocket :: (IP, PortNumber) -> IO Socket
serverSocket ip = E.bracketOnError open unsafeClose $ \s -> do
    setSocketOption s ReuseAddr 1
    when reusePort $ setSocketOption s ReusePort 1
    withFdSocket s setCloseOnExecIfNeeded
    bind s sa
    return s
  where
    sa = toSockAddr ip
    family = sockAddrFamily sa
    open = socket family Datagram defaultProtocol

-- | From Linux's @<netinet/udp.h>@, which the network package does not have.
solUDP, udpGRO :: CInt
solUDP = 17 -- SOL_UDP
udpGRO = 104 -- UDP_GRO

-- | Sending a buffer as datagrams of the given size at once, where the
--   platform can: UDP GSO (UDP_SEGMENT, Linux 4.18).  The last datagram
--   may be shorter.
udpGSO :: Maybe (Socket -> SockAddr -> Ptr Word8 -> Int -> Int -> IO ())
#if defined(linux_HOST_OS)
udpGSO = Just $ \s sa buf len seg ->
    void $ sendBufMsg s sa [(buf, len)] [Cmsg (CmsgId solUDP udpSegment) (size seg)] mempty
  where
    udpSegment = 103 -- UDP_SEGMENT
    size seg = unsafeCreate 2 $ \p -> poke (castPtr p) (fromIntegral seg :: Word16)
#else
udpGSO = Nothing
#endif

-- | Whether the kernel refused GSO itself, for example a segment above
--   the MTU or no checksum offload, rather than the datagrams failing
--   as they would one by one.
gsoRefused :: E.IOException -> Bool
gsoRefused e = case ioe_errno e of
    Nothing -> False
    Just n -> Errno n `elem` [eINVAL, eIO, eNOPROTOOPT, eOPNOTSUPP]

-- | Where one reader receives what GRO puts together.  Used again for
--   each receive, so only one thread may receive into it.
newtype GROBuffer = GROBuffer (ForeignPtr Word8)

-- | Asking the kernel to hand over the datagrams of one sender that arrive
--   back to back at once (UDP GRO, Linux 5.0), for 'recvDatagramsWith' to
--   take apart.  A buffer for that if it will.
enableGRO :: Socket -> IO (Maybe GROBuffer)
#if defined(linux_HOST_OS)
enableGRO s = do
    ok <-
        (True <$ setSocketOption s (SockOpt solUDP udpGRO) 1)
            `E.catch` \(_ :: E.IOException) -> return False
    if ok
        then Just . GROBuffer <$> mallocForeignPtrBytes groBufferSize
        else return Nothing
#else
enableGRO _ = return Nothing
#endif

-- | Receiving the datagrams which arrived together, with their sender:
--   one, or several where GRO is on ('enableGRO'), all of the same size
--   but the last.  The receive gives up once the 'STM' action succeeds.
recvDatagramsWith
    :: Maybe GROBuffer -> Socket -> STM a -> IO (Either a ([ByteString], SockAddr))
recvDatagramsWith Nothing s giveUp =
    fmap (\(bs, sa) -> ([bs], sa))
        <$> NSB.recvFromWith s maximumUdpPayloadSize giveUp
recvDatagramsWith (Just (GROBuffer fptr)) s giveUp =
    withReadable s giveUp $ withForeignPtr fptr $ \ptr -> do
        (sa, len, cmsgs, _) <- recvBufMsg s [(ptr, groBufferSize)] 64 mempty
        siz <- segmentSize cmsgs
        -- Copied out at their own size: the buffer is used again.  Larger
        -- than we allow the peer to send, dropped: copies stay small
        -- enough to be allocated without the RTS's global lock.
        let bss =
                [ BS.copy x
                | x <- segments siz $ fromForeignPtr fptr 0 len
                , BS.length x <= maximumUdpPayloadSize
                ]
        foldr seq () bss `seq` return (bss, sa)
  where
    -- The size of the datagrams put together, if they were.
    segmentSize cmsgs = case lookupCmsg (CmsgId solUDP udpGRO) cmsgs of
        Just (Cmsg _ dat)
            | BS.length dat >= 4 -> do
                let (fp, _) = toForeignPtr0 dat
                n <- withForeignPtr fp $ \p -> peek (castPtr p) :: IO Int32
                return $ fromIntegral n
        _ -> return 0
    segments siz bs
        | siz <= 0 || BS.length bs <= siz = [bs]
        | otherwise = let (x, rest) = BS.splitAt siz bs in x : segments siz rest

-- | What GRO puts together at most: a UDP datagram's worth.
groBufferSize :: Int
groBufferSize = 65535
