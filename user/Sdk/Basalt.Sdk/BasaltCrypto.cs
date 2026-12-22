using System;
using Basalt.Sip.Common;

namespace Basalt.Sdk
{
    /// <summary>Incremental RFC 6234 SHA-256 streaming hasher with zero allocations per update.</summary>
    public unsafe struct Sha256Hasher
    {
        /// <summary>Returns the RFC 6234 SHA-256 round constant for <paramref name="round"/> (0..63).</summary>
        /// <param name="round">Round index in the range 0..63.</param>
        /// <returns>32-bit SHA-256 round constant.</returns>
        private static uint GetRoundConstant(int round)
        {
            switch (round)
            {
                case 0: return 0x428A2F98U;
                case 1: return 0x71374491U;
                case 2: return 0xB5C0FBCFU;
                case 3: return 0xE9B5DBA5U;
                case 4: return 0x3956C25BU;
                case 5: return 0x59F111F1U;
                case 6: return 0x923F82A4U;
                case 7: return 0xAB1C5ED5U;
                case 8: return 0xD807AA98U;
                case 9: return 0x12835B01U;
                case 10: return 0x243185BEU;
                case 11: return 0x550C7DC3U;
                case 12: return 0x72BE5D74U;
                case 13: return 0x80DEB1FEU;
                case 14: return 0x9BDC06A7U;
                case 15: return 0xC19BF174U;
                case 16: return 0xE49B69C1U;
                case 17: return 0xEFBE4786U;
                case 18: return 0x0FC19DC6U;
                case 19: return 0x240CA1CCU;
                case 20: return 0x2DE92C6FU;
                case 21: return 0x4A7484AAU;
                case 22: return 0x5CB0A9DCU;
                case 23: return 0x76F988DAU;
                case 24: return 0x983E5152U;
                case 25: return 0xA831C66DU;
                case 26: return 0xB00327C8U;
                case 27: return 0xBF597FC7U;
                case 28: return 0xC6E00BF3U;
                case 29: return 0xD5A79147U;
                case 30: return 0x06CA6351U;
                case 31: return 0x14292967U;
                case 32: return 0x27B70A85U;
                case 33: return 0x2E1B2138U;
                case 34: return 0x4D2C6DFCU;
                case 35: return 0x53380D13U;
                case 36: return 0x650A7354U;
                case 37: return 0x766A0ABBU;
                case 38: return 0x81C2C92EU;
                case 39: return 0x92722C85U;
                case 40: return 0xA2BFE8A1U;
                case 41: return 0xA81A664BU;
                case 42: return 0xC24B8B70U;
                case 43: return 0xC76C51A3U;
                case 44: return 0xD192E819U;
                case 45: return 0xD6990624U;
                case 46: return 0xF40E3585U;
                case 47: return 0x106AA070U;
                case 48: return 0x19A4C116U;
                case 49: return 0x1E376C08U;
                case 50: return 0x2748774CU;
                case 51: return 0x34B0BCB5U;
                case 52: return 0x391C0CB3U;
                case 53: return 0x4ED8AA4AU;
                case 54: return 0x5B9CCA4FU;
                case 55: return 0x682E6FF3U;
                case 56: return 0x748F82EEU;
                case 57: return 0x78A5636FU;
                case 58: return 0x84C87814U;
                case 59: return 0x8CC70208U;
                case 60: return 0x90BEFFFAU;
                case 61: return 0xA4506CEBU;
                case 62: return 0xBEF9A3F7U;
                default: return 0xC67178F2U;
            }
        }

        /// <summary>Eight 32-bit SHA-256 chaining state registers.</summary>
        private fixed uint _h[8];

        /// <summary>64-byte message block accumulation buffer.</summary>
        private fixed byte _block[64];

        /// <summary>Current buffered byte count inside the active 64-byte block (0..63).</summary>
        private int _blockLen;

        /// <summary>Cumulative hashed message byte count.</summary>
        private ulong _totalBytes;

        /// <summary>Creates an initialized stack-allocated SHA-256 streaming hasher.</summary>
        /// <returns>Initialized <see cref="Sha256Hasher"/> value.</returns>
        public static Sha256Hasher Create()
        {
            Sha256Hasher h = default;
            h.Reset();
            return h;
        }

        /// <summary>Resets chaining state and buffered bytes to the initial SHA-256 IV.</summary>
        public void Reset()
        {
            _h[0] = 0x6A09E667U;
            _h[1] = 0xBB67AE85U;
            _h[2] = 0x3C6EF372U;
            _h[3] = 0xA54FF53AU;
            _h[4] = 0x510E527FU;
            _h[5] = 0x9B05688CU;
            _h[6] = 0x1F83D9ABU;
            _h[7] = 0x5BE0CD19U;
            _blockLen = 0;
            _totalBytes = 0UL;
        }

        /// <summary>Appends a read-only byte span into the running SHA-256 digest.</summary>
        /// <param name="data">Input bytes to hash.</param>
        public void Update(ReadOnlySpan<byte> data)
        {
            for (int i = 0; i < data.Length; i++)
            {
                _block[_blockLen++] = data[i];
                _totalBytes++;
                if (_blockLen == 64)
                {
                    CompressBlock();
                    _blockLen = 0;
                }
            }
        }

        /// <summary>Appends a slice from <paramref name="data"/> into the running SHA-256 digest.</summary>
        /// <param name="data">Source byte array.</param>
        /// <param name="offset">Starting offset inside <paramref name="data"/>.</param>
        /// <param name="count">Number of bytes to hash.</param>
        public void Update(byte[] data, int offset, int count)
        {
            if (data == null || offset < 0 || count <= 0 || (offset + count) > data.Length)
            {
                return;
            }
            for (int i = 0; i < count; i++)
            {
                _block[_blockLen++] = data[offset + i];
                _totalBytes++;
                if (_blockLen == 64)
                {
                    CompressBlock();
                    _blockLen = 0;
                }
            }
        }

        /// <summary>Finalizes SHA-256 padding and writes the 32-byte digest into <paramref name="destination"/>.</summary>
        /// <param name="destination">Target mutable span (must be at least 32 bytes).</param>
        public void Finish(Span<byte> destination)
        {
            if (destination.Length < 32)
            {
                return;
            }
            PadAndCompress();
            for (int i = 0; i < 8; i++)
            {
                uint v = _h[i];
                destination[(i * 4) + 0] = (byte)(v >> 24);
                destination[(i * 4) + 1] = (byte)(v >> 16);
                destination[(i * 4) + 2] = (byte)(v >> 8);
                destination[(i * 4) + 3] = (byte)v;
            }
            Reset();
        }

        /// <summary>Finalizes SHA-256 padding and writes the 32-byte digest into <paramref name="destination"/> at <paramref name="offset"/>.</summary>
        /// <param name="destination">Target byte array.</param>
        /// <param name="offset">Starting write offset (must have at least 32 bytes available).</param>
        public void Finish(byte[] destination, int offset)
        {
            if (destination == null || offset < 0 || (offset + 32) > destination.Length)
            {
                return;
            }
            PadAndCompress();
            for (int i = 0; i < 8; i++)
            {
                uint v = _h[i];
                destination[offset + (i * 4) + 0] = (byte)(v >> 24);
                destination[offset + (i * 4) + 1] = (byte)(v >> 16);
                destination[offset + (i * 4) + 2] = (byte)(v >> 8);
                destination[offset + (i * 4) + 3] = (byte)v;
            }
            Reset();
        }

        /// <summary>Applies RFC 6234 bit-length padding and compresses the final one or two blocks.</summary>
        private void PadAndCompress()
        {
            ulong bitLen = _totalBytes * 8UL;
            _block[_blockLen++] = 0x80;
            if (_blockLen > 56)
            {
                while (_blockLen < 64)
                {
                    _block[_blockLen++] = 0;
                }
                CompressBlock();
                _blockLen = 0;
            }
            while (_blockLen < 56)
            {
                _block[_blockLen++] = 0;
            }
            _block[56] = (byte)(bitLen >> 56);
            _block[57] = (byte)(bitLen >> 48);
            _block[58] = (byte)(bitLen >> 40);
            _block[59] = (byte)(bitLen >> 32);
            _block[60] = (byte)(bitLen >> 24);
            _block[61] = (byte)(bitLen >> 16);
            _block[62] = (byte)(bitLen >> 8);
            _block[63] = (byte)bitLen;
            CompressBlock();
        }

        /// <summary>Compresses the active 64-byte message block into the chaining state using stack workspace.</summary>
        private void CompressBlock()
        {
            uint* w = stackalloc uint[64];
            for (int i = 0; i < 16; i++)
            {
                int b = i * 4;
                w[i] = ((uint)_block[b] << 24)
                    | ((uint)_block[b + 1] << 16)
                    | ((uint)_block[b + 2] << 8)
                    | _block[b + 3];
            }
            for (int i = 16; i < 64; i++)
            {
                uint s0 = Rotr32(w[i - 15], 7) ^ Rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
                uint s1 = Rotr32(w[i - 2], 17) ^ Rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16] + s0 + w[i - 7] + s1;
            }

            uint a = _h[0];
            uint b0 = _h[1];
            uint c = _h[2];
            uint d = _h[3];
            uint e = _h[4];
            uint f = _h[5];
            uint g = _h[6];
            uint h = _h[7];

            for (int i = 0; i < 64; i++)
            {
                uint s1 = Rotr32(e, 6) ^ Rotr32(e, 11) ^ Rotr32(e, 25);
                uint ch = (e & f) ^ ((~e) & g);
                uint temp1 = h + s1 + ch + GetRoundConstant(i) + w[i];
                uint s0 = Rotr32(a, 2) ^ Rotr32(a, 13) ^ Rotr32(a, 22);
                uint maj = (a & b0) ^ (a & c) ^ (b0 & c);
                uint temp2 = s0 + maj;

                h = g;
                g = f;
                f = e;
                e = d + temp1;
                d = c;
                c = b0;
                b0 = a;
                a = temp1 + temp2;
            }

            _h[0] += a;
            _h[1] += b0;
            _h[2] += c;
            _h[3] += d;
            _h[4] += e;
            _h[5] += f;
            _h[6] += g;
            _h[7] += h;
        }

        /// <summary>Rotates a 32-bit unsigned integer right by <paramref name="bits"/> positions.</summary>
        /// <param name="x">Input 32-bit word.</param>
        /// <param name="bits">Right rotation count.</param>
        /// <returns>Rotated 32-bit word.</returns>
        private static uint Rotr32(uint x, int bits) => (x >> bits) | (x << (32 - bits));
    }

    /// <summary>Public Ring-3 cryptographic primitives (zero-allocation SHA-256, HMAC-SHA256, constant-time equality, and hardware-seeded CSPRNG).</summary>
    public static unsafe class BasaltCrypto
    {
        /// <summary>Computes a zero-allocation 32-byte RFC 6234 SHA-256 digest over <paramref name="data"/>.</summary>
        /// <param name="data">Input message bytes.</param>
        /// <param name="destination">Target mutable span (at least 32 bytes).</param>
        public static void Sha256(ReadOnlySpan<byte> data, Span<byte> destination)
        {
            Sha256Hasher hasher = Sha256Hasher.Create();
            hasher.Update(data);
            hasher.Finish(destination);
        }

        /// <summary>Computes a zero-allocation 32-byte RFC 6234 SHA-256 digest over a slice of <paramref name="data"/>.</summary>
        /// <param name="data">Input byte array.</param>
        /// <param name="offset">Starting offset inside <paramref name="data"/>.</param>
        /// <param name="count">Number of bytes to hash.</param>
        /// <param name="destination">Target 32-byte destination array.</param>
        /// <param name="destOffset">Starting offset inside <paramref name="destination"/>.</param>
        public static void Sha256(byte[] data, int offset, int count, byte[] destination, int destOffset)
        {
            Sha256Hasher hasher = Sha256Hasher.Create();
            hasher.Update(data, offset, count);
            hasher.Finish(destination, destOffset);
        }

        /// <summary>Computes a zero-allocation RFC 2104 32-byte HMAC-SHA256 authentication tag over <paramref name="message"/> with <paramref name="key"/>.</summary>
        /// <param name="key">Secret key bytes.</param>
        /// <param name="message">Message bytes to authenticate.</param>
        /// <param name="destination">Target mutable span (at least 32 bytes).</param>
        public static void HmacSha256(ReadOnlySpan<byte> key, ReadOnlySpan<byte> message, Span<byte> destination)
        {
            if (destination.Length < 32)
            {
                return;
            }
            byte* kBlockPtr = stackalloc byte[64];
            byte* iPadPtr = stackalloc byte[64];
            byte* oPadPtr = stackalloc byte[64];
            byte* innerPtr = stackalloc byte[32];

            for (int i = 0; i < 64; i++)
            {
                kBlockPtr[i] = 0;
            }

            Sha256Hasher hasher = Sha256Hasher.Create();
            if (key.Length > 64)
            {
                hasher.Update(key);
                hasher.Finish(new Span<byte>(kBlockPtr, 32));
            }
            else
            {
                for (int i = 0; i < key.Length; i++)
                {
                    kBlockPtr[i] = key[i];
                }
            }

            for (int i = 0; i < 64; i++)
            {
                iPadPtr[i] = (byte)(kBlockPtr[i] ^ 0x36);
                oPadPtr[i] = (byte)(kBlockPtr[i] ^ 0x5C);
            }

            hasher.Reset();
            hasher.Update(new ReadOnlySpan<byte>(iPadPtr, 64));
            hasher.Update(message);
            hasher.Finish(new Span<byte>(innerPtr, 32));

            hasher.Reset();
            hasher.Update(new ReadOnlySpan<byte>(oPadPtr, 64));
            hasher.Update(new ReadOnlySpan<byte>(innerPtr, 32));
            hasher.Finish(destination);

            for (int i = 0; i < 64; i++)
            {
                kBlockPtr[i] = 0;
                iPadPtr[i] = 0;
                oPadPtr[i] = 0;
            }
            for (int i = 0; i < 32; i++)
            {
                innerPtr[i] = 0;
            }
        }

        /// <summary>Compares two byte spans in constant time without secret-dependent branching.</summary>
        /// <param name="a">First byte span.</param>
        /// <param name="b">Second byte span.</param>
        /// <returns>True when lengths and all byte values match identically.</returns>
        public static bool ConstantTimeEquals(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
        {
            if (a.Length != b.Length)
            {
                return false;
            }
            uint diff = 0U;
            for (int i = 0; i < a.Length; i++)
            {
                diff |= (uint)(a[i] ^ b[i]);
            }
            return diff == 0U;
        }

        /// <summary>Compares two byte-array slices of equal <paramref name="length"/> in constant time.</summary>
        /// <param name="a">First byte array.</param>
        /// <param name="aOffset">Starting offset inside <paramref name="a"/>.</param>
        /// <param name="b">Second byte array.</param>
        /// <param name="bOffset">Starting offset inside <paramref name="b"/>.</param>
        /// <param name="length">Exact number of bytes to compare.</param>
        /// <returns>True when all compared bytes match identically.</returns>
        public static bool ConstantTimeEquals(byte[] a, int aOffset, byte[] b, int bOffset, int length)
        {
            if (a == null || b == null || length < 0 || aOffset < 0 || bOffset < 0 ||
                (aOffset + length) > a.Length || (bOffset + length) > b.Length)
            {
                return false;
            }
            uint diff = 0U;
            for (int i = 0; i < length; i++)
            {
                diff |= (uint)(a[aOffset + i] ^ b[bOffset + i]);
            }
            return diff == 0U;
        }

        /// <summary>Fills <paramref name="destination"/> with cryptographically strong random bytes from the hardware-seeded ChaCha20 CSPRNG.</summary>
        /// <param name="destination">Target mutable byte span.</param>
        /// <param name="domainTag">Optional caller domain separation tag.</param>
        public static void FillRandomBytes(Span<byte> destination, ulong domainTag = 0x42534C54524E4431UL)
        {
            int pos = 0;
            ulong ctr = 0UL;
            while (pos < destination.Length)
            {
                int take = destination.Length - pos;
                if (take > 32)
                {
                    take = 32;
                }
                HardwareCsprng.FillBytes(domainTag ^ ctr, destination.Slice(pos, take));
                pos += take;
                ctr++;
            }
        }

        /// <summary>Generates one 64-bit cryptographically strong random unsigned integer.</summary>
        /// <param name="domainTag">Optional caller domain separation tag.</param>
        /// <returns>64-bit random value.</returns>
        public static ulong NextRandomUInt64(ulong domainTag = 0x42534C54524E4432UL)
            => HardwareCsprng.NextU64(domainTag);
    }
}
