{-# LANGUAGE CPP #-}
{-# LANGUAGE OverloadedStrings #-}

module Network.QUIC.Utils where

import Control.Exception qualified as E
import Crypto.Random qualified as Crypto
import Data.ByteString qualified as BS
import Data.ByteString.Base16
import Data.ByteString.Char8 qualified as C8
import Data.ByteString.Internal (ByteString (..))
import Data.ByteString.Short (ShortByteString)
import Data.ByteString.Short qualified as Short
import Data.Char (chr)
import Data.IORef
#if __GLASGOW_HASKELL__ < 910
import Data.List (foldl')
#endif
import Data.Word
import Foreign.ForeignPtr (withForeignPtr)
import Foreign.Ptr (Ptr, plusPtr)
#if !MIN_VERSION_base(4,17,0)
import Data.Bits (Bits, unsafeShiftL, unsafeShiftR)
#endif
import System.IO.Unsafe (unsafePerformIO)

#if !MIN_VERSION_base(4,17,0)
-- Data.Bits has them from base 4.17 (GHC 9.4) on.
infixl 8 !<<.
(!<<.) :: Bits a => a -> Int -> a
(!<<.) = unsafeShiftL

infixl 8 !>>.
(!>>.) :: Bits a => a -> Int -> a
(!>>.) = unsafeShiftR
#endif

-- GHC 8.0 does not provide fromRight.
fromRight :: b -> Either a b -> b
fromRight _ (Right b) = b
fromRight b _ = b

dec16 :: ByteString -> ByteString
dec16 = fromRight "" . decode

enc16 :: ByteString -> ByteString
enc16 = encode

dec16s :: ShortByteString -> ShortByteString
dec16s = Short.toShort . fromRight "" . decode . Short.fromShort

enc16s :: ShortByteString -> ShortByteString
enc16s = Short.toShort . encode . Short.fromShort

shortToString :: ShortByteString -> String
shortToString = map (chr . fromIntegral) . Short.unpack

-- | A CSPRNG seeded from the system's entropy: connection IDs, stateless
--   reset secrets and the like must not be predictable.  Asking the system
--   each time would cost a system call per packet for the QUIC bit.
theDRG :: IORef Crypto.ChaChaDRG
theDRG = unsafePerformIO $ Crypto.drgNew >>= newIORef
{-# NOINLINE theDRG #-}

getRandomBytesBS :: Int -> IO ByteString
getRandomBytesBS n = atomicModifyIORef' theDRG $ \g ->
    let (bs, g') = Crypto.randomBytesGenerate n g in (g', bs)

getRandomBytes :: Int -> IO ShortByteString
getRandomBytes n = Short.toShort <$> getRandomBytesBS n

getRandomOneByte :: IO Word8
getRandomOneByte = BS.head <$> getRandomBytesBS 1

{-# INLINE totalLen #-}
totalLen :: [ByteString] -> Int
totalLen = foldl' (\n bs -> n + BS.length bs) 0

sum' :: (Functor f, Foldable f) => f Int -> Int
sum' = foldl' (+) 0

withByteString :: ByteString -> (Ptr Word8 -> IO a) -> IO a
withByteString (PS fptr off _) f = withForeignPtr fptr $ \ptr ->
    f (ptr `plusPtr` off)

shortpack :: String -> ShortByteString
shortpack = Short.toShort . C8.pack

ignore :: E.SomeException -> IO ()
ignore se
    | isAsyncException se = E.throwIO se
    | otherwise = return ()

isAsyncException :: E.Exception e => e -> Bool
isAsyncException e =
    case E.fromException (E.toException e) of
        Just (E.SomeAsyncException _) -> True
        Nothing -> False

throughAsync :: IO a -> E.SomeException -> IO a
throughAsync action (E.SomeException e)
    | isAsyncException e = E.throwIO e
    | otherwise = action
