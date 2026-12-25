using System;

namespace Basalt.Sip.Common
{
    /// <summary>Fast-key-erasure RFC 8439 ChaCha20 Ring-3 CSPRNG seeded from BasaltBootPlatformExt with periodic hardware reseeding.</summary>
    public static class HardwareCsprng
    {
        /// <summary>Magic signature validating a 128-byte BasaltBootPlatformExt v1 trailer.</summary>
        public const ulong PlatformExtMagic = 0xBA5A17E870000001UL;

        /// <summary>Byte length of the BasaltBootPlatformExt v1 trailer.</summary>
        public const ulong PlatformExtBytes = 128UL;

        /// <summary>Entropy source flag indicating 64 bytes were captured from UEFI EFI_RNG_PROTOCOL.</summary>
        public const uint SourceUefiRng = 1U;

        /// <summary>Entropy source flag indicating CPU RDRAND (x64) or FEAT_RNG RNDR (ARM64) is available.</summary>
        public const uint SourceCpuRng = 2U;

        /// <summary>Entropy source flag indicating CPU RDSEED (x64) is available.</summary>
        public const uint SourceCpuRdSeed = 4U;

        /// <summary>Number of generation calls between automatic CPU hardware entropy reseeds.</summary>
        private const uint ReseedInterval = 64U;

        /// <summary>CAS spinlock word serializing concurrent CSPRNG state access and fast-key erasure.</summary>
        private static uint _lock;

        /// <summary>Active 256-bit ChaCha20 CSPRNG key erased and replaced on every output generation.</summary>
        private static readonly uint[] _key = new uint[8];

        /// <summary>Reusable 16-word initial ChaCha20 block input state.</summary>
        private static readonly uint[] _state = new uint[16];

        /// <summary>Reusable 16-word ChaCha20 working state.</summary>
        private static readonly uint[] _work = new uint[16];

        /// <summary>Monotonic 64-bit block counter ensuring unique ChaCha20 inputs across every call.</summary>
        private static ulong _counter = 1UL;

        /// <summary>Remaining calls before the next automatic CPU hardware reseed.</summary>
        private static uint _reseedCountdown;

        /// <summary>True once initialized from BasaltBootPlatformExt or an explicit seed.</summary>
        public static bool IsSeeded;

        /// <summary>Active hardware entropy source bitmask reported by Ring 0 in BasaltBootPlatformExt.</summary>
        public static uint EntropyFlags;

        /// <summary>Read-only hardware crypto and vector capability flags reported by Ring 0 in BasaltBootPlatformExt (+0x68).</summary>
        public static ulong CpuFeatureFlags;

        /// <summary>Locates the 64-byte-aligned BasaltBootPlatformExt trailer immediately following the BasaltBootInfo image table.</summary>
        /// <param name="bootInfoVaddr">Mapped readable virtual base address of BasaltBootInfo v1.</param>
        /// <returns>Mapped virtual address of the validated BasaltBootPlatformExt trailer, or 0 if absent.</returns>
        public static ulong FindPlatformExt(ulong bootInfoVaddr)
        {
            if (bootInfoVaddr == 0UL || SipAbi.ReadU64(bootInfoVaddr + 0x00UL) != SipAbi.BootInfoMagic)
            {
                return 0UL;
            }
            ulong imgCount = (ulong)SipAbi.ReadU32(bootInfoVaddr + 0x30UL);
            ulong imgTableOff = (ulong)SipAbi.ReadU32(bootInfoVaddr + 0x34UL);
            ulong rawEnd = imgTableOff + (imgCount * 32UL);
            ulong extOff = (rawEnd + 63UL) & 0xFFFFFFFFFFFFFFC0UL;
            ulong extVaddr = bootInfoVaddr + extOff;
            if (SipAbi.ReadU64(extVaddr + 0x00UL) != PlatformExtMagic || SipAbi.ReadU32(extVaddr + 0x08UL) != (uint)PlatformExtBytes)
            {
                return 0UL;
            }
            return extVaddr;
        }

        /// <summary>Copies a validated 128-byte BasaltBootPlatformExt block into a child service control ring buffer.</summary>
        /// <param name="srcExtVaddr">Source BasaltBootPlatformExt virtual address (or 0 to zero-fill).</param>
        /// <param name="dstVaddr">Writable destination virtual address (128 bytes).</param>
        public static void CopyPlatformExt(ulong srcExtVaddr, ulong dstVaddr)
        {
            if (srcExtVaddr == 0UL || SipAbi.ReadU64(srcExtVaddr + 0x00UL) != PlatformExtMagic)
            {
                SipAbi.MemZero(dstVaddr, PlatformExtBytes);
                return;
            }
            SipAbi.MemCopy(dstVaddr, srcExtVaddr, PlatformExtBytes);
            SipAbi.MemoryFence();
        }

        /// <summary>Acquires the CSPRNG CAS spinlock.</summary>
        private static unsafe void AcquireLock()
        {
            fixed (uint* lk = &_lock)
            {
                while (SipAbi.AtomicCmpXchgU32((ulong)lk, 0U, 1U) != 0U)
                {
                    SipAbi.SpinPause();
                }
            }
        }

        /// <summary>Releases the CSPRNG CAS spinlock with full memory ordering.</summary>
        private static void ReleaseLock()
        {
            SipAbi.MemoryFence();
            _lock = 0U;
        }

        /// <summary>Initializes the fast-key-erasure ChaCha20 CSPRNG from a validated 128-byte BasaltBootPlatformExt block.</summary>
        /// <param name="extVaddr">Mapped readable virtual address of BasaltBootPlatformExt.</param>
        /// <returns>True when a valid BasaltBootPlatformExt block with non-zero hardware entropy flags and seed words was consumed.</returns>
        public static bool SeedFromPlatformExt(ulong extVaddr)
        {
            AcquireLock();
            for (int i = 0; i < 8; i++)
            {
                _key[i] = 0U;
            }
            _counter = 1UL;
            _reseedCountdown = 0U;
            IsSeeded = false;
            EntropyFlags = 0U;
            if (extVaddr == 0UL ||
                SipAbi.ReadU64(extVaddr + 0x00UL) != PlatformExtMagic ||
                SipAbi.ReadU32(extVaddr + 0x08UL) != (uint)PlatformExtBytes)
            {
                CpuFeatureFlags = 0UL;
                ReleaseLock();
                return false;
            }

            CpuFeatureFlags = SipAbi.ReadU64(extVaddr + 0x68UL);
            uint flags = SipAbi.ReadU32(extVaddr + 0x0CUL) & (SourceUefiRng | SourceCpuRng | SourceCpuRdSeed);
            if (flags == 0U)
            {
                ReleaseLock();
                return false;
            }

            ulong seedAny = 0UL;
            for (int w = 0; w < 8; w++)
            {
                ulong word = SipAbi.ReadU64(extVaddr + 0x28UL + ((ulong)w * 8UL));
                seedAny |= word;
                MixSeedWord(w, word);
            }
            if (seedAny == 0UL)
            {
                for (int i = 0; i < 8; i++)
                {
                    _key[i] = 0U;
                }
                ReleaseLock();
                return false;
            }

            EntropyFlags = flags;
            MixSeedWord(0, SipAbi.ReadTsc());
            IsSeeded = true;
            ReseedLocked();
            ReleaseLock();
            return true;
        }

        /// <summary>Mixes fresh CPU hardware random words (when supported) and cycle counter jitter into the active key and immediately ratchets state.</summary>
        public static void Reseed()
        {
            AcquireLock();
            ReseedLocked();
            ReleaseLock();
        }

        /// <summary>Performs a hardware entropy reseed while the caller holds <see cref="_lock"/>.</summary>
        private static void ReseedLocked()
        {
            if (EntropyFlags == 0U)
            {
                IsSeeded = false;
                return;
            }
            for (int i = 0; i < 4; i++)
            {
                if (SipAbi.TryCpuRandom64((ulong)EntropyFlags, out ulong hwWord) != 0U)
                {
                    MixSeedWord(i, hwWord);
                }
                MixSeedWord(i + 4, SipAbi.ReadTsc() ^ ((ulong)i * 0x9E3779B97F4A7C15UL));
            }
            AdvanceStateFastErase(0x5245534545443031UL);
            _reseedCountdown = ReseedInterval;
        }

        /// <summary>Mixes one caller-supplied 64-bit auxiliary entropy word and ratchets forward when hardware entropy is seeded.</summary>
        /// <param name="domainTag">64-bit domain separation constant.</param>
        /// <param name="word">64-bit auxiliary entropy word.</param>
        public static void MixAuxEntropy(ulong domainTag, ulong word)
        {
            AcquireLock();
            if (IsSeeded && EntropyFlags != 0U)
            {
                MixSeedWord(0, word);
                MixSeedWord(1, domainTag);
                AdvanceStateFastErase(domainTag ^ 0x4155584D49583031UL);
            }
            ReleaseLock();
        }

        /// <summary>Generates 32 cryptographically strong random bytes when seeded from hardware entropy.</summary>
        /// <param name="domainTag">64-bit caller domain separation tag.</param>
        /// <param name="out32">Destination 32-byte array.</param>
        /// <returns>True when 32 random bytes were written, or false when hardware entropy is unavailable.</returns>
        public static bool TryFillBytes32(ulong domainTag, byte[] out32)
        {
            if (out32 == null || out32.Length < 32)
            {
                return false;
            }
            AcquireLock();
            if (!IsSeeded || EntropyFlags == 0U)
            {
                ReleaseLock();
                for (int i = 0; i < 32; i++)
                {
                    out32[i] = 0;
                }
                return false;
            }
            if (_reseedCountdown == 0U)
            {
                ReseedLocked();
            }
            _reseedCountdown--;
            RunBlockAndErase(domainTag);
            for (int i = 0; i < 8; i++)
            {
                uint w = _work[8 + i];
                out32[(i * 4) + 0] = (byte)(w & 0xFFU);
                out32[(i * 4) + 1] = (byte)((w >> 8) & 0xFFU);
                out32[(i * 4) + 2] = (byte)((w >> 16) & 0xFFU);
                out32[(i * 4) + 3] = (byte)((w >> 24) & 0xFFU);
            }
            ClearWorkingState();
            ReleaseLock();
            return true;
        }

        /// <summary>Generates 32 cryptographically strong random bytes with immediate ChaCha20 fast key erasure, or zeroes <paramref name="out32"/> when unseeded.</summary>
        /// <param name="domainTag">64-bit caller domain separation tag.</param>
        /// <param name="out32">Destination 32-byte array.</param>
        public static void FillBytes32(ulong domainTag, byte[] out32)
        {
            _ = TryFillBytes32(domainTag, out32);
        }

        /// <summary>Generates cryptographically strong random bytes filling the entire <paramref name="destination"/> span when seeded from hardware entropy.</summary>
        /// <param name="domainTag">64-bit caller domain separation tag.</param>
        /// <param name="destination">Destination byte span of any length.</param>
        /// <returns>True when the full span was filled with random bytes, or false when hardware entropy is unavailable.</returns>
        public static bool TryFillBytes(ulong domainTag, Span<byte> destination)
        {
            if (destination.Length <= 0)
            {
                AcquireLock();
                bool ok = IsSeeded && EntropyFlags != 0U;
                ReleaseLock();
                return ok;
            }
            AcquireLock();
            if (!IsSeeded || EntropyFlags == 0U)
            {
                ReleaseLock();
                for (int i = 0; i < destination.Length; i++)
                {
                    destination[i] = 0;
                }
                return false;
            }
            int offset = 0;
            while (offset < destination.Length)
            {
                if (_reseedCountdown == 0U)
                {
                    ReseedLocked();
                }
                _reseedCountdown--;
                RunBlockAndErase(domainTag);
                int remaining = destination.Length - offset;
                int chunk = remaining < 32 ? remaining : 32;
                for (int i = 0; i < chunk; i++)
                {
                    uint w = _work[8 + (i >> 2)];
                    destination[offset + i] = (byte)((w >> ((i & 3) * 8)) & 0xFFU);
                }
                ClearWorkingState();
                offset += chunk;
            }
            ReleaseLock();
            return true;
        }

        /// <summary>Generates cryptographically strong random bytes filling the entire <paramref name="destination"/> span, or zeroes it when unseeded.</summary>
        /// <param name="domainTag">64-bit caller domain separation tag.</param>
        /// <param name="destination">Destination byte span of any length.</param>
        public static void FillBytes(ulong domainTag, Span<byte> destination)
        {
            _ = TryFillBytes(domainTag, destination);
        }

        /// <summary>Generates one 64-bit cryptographically strong random unsigned integer when seeded from hardware entropy.</summary>
        /// <param name="domainTag">64-bit caller domain separation tag.</param>
        /// <param name="value">Receives the 64-bit random value on success, or 0 when unseeded.</param>
        /// <returns>True when a random word was generated, or false when hardware entropy is unavailable.</returns>
        public static bool TryNextU64(ulong domainTag, out ulong value)
        {
            AcquireLock();
            if (!IsSeeded || EntropyFlags == 0U)
            {
                ReleaseLock();
                value = 0UL;
                return false;
            }
            if (_reseedCountdown == 0U)
            {
                ReseedLocked();
            }
            _reseedCountdown--;
            RunBlockAndErase(domainTag);
            ulong lo = _work[8];
            ulong hi = _work[9];
            ClearWorkingState();
            ReleaseLock();
            value = lo | (hi << 32);
            return true;
        }

        /// <summary>Generates one 64-bit cryptographically strong random unsigned integer with immediate fast key erasure, or returns 0 when unseeded.</summary>
        /// <param name="domainTag">64-bit caller domain separation tag.</param>
        /// <returns>64-bit random value, or 0 when hardware entropy is unavailable.</returns>
        public static ulong NextU64(ulong domainTag)
        {
            _ = TryNextU64(domainTag, out ulong value);
            return value;
        }

        /// <summary>Mixes a 64-bit word into two 32-bit key lanes.</summary>
        /// <param name="wordIndex">Seed word index (0..7).</param>
        /// <param name="word">64-bit value to fold into <see cref="_key"/>.</param>
        private static void MixSeedWord(int wordIndex, ulong word)
        {
            int a = (wordIndex * 2) & 7;
            int b = (a + 1) & 7;
            _key[a] ^= (uint)(word & 0xFFFFFFFFUL);
            _key[b] ^= (uint)(word >> 32);
        }

        /// <summary>Ratchets the internal key forward by one fast-key-erasure block and clears temporary state.</summary>
        /// <param name="domainTag">64-bit domain separation tag.</param>
        private static void AdvanceStateFastErase(ulong domainTag)
        {
            RunBlockAndErase(domainTag);
            ClearWorkingState();
        }

        /// <summary>Evaluates one 20-round RFC 8439 ChaCha20 block, replaces <see cref="_key"/> with words 0..7, and leaves output in words 8..15.</summary>
        /// <param name="domainTag">64-bit nonce domain tag.</param>
        private static void RunBlockAndErase(ulong domainTag)
        {
            _state[0] = 0x61707865U;
            _state[1] = 0x3320646EU;
            _state[2] = 0x79622D32U;
            _state[3] = 0x6B206574U;
            for (int i = 0; i < 8; i++)
            {
                _state[4 + i] = _key[i];
            }
            ulong ctr = _counter;
            _counter++;
            _state[12] = (uint)(ctr & 0xFFFFFFFFUL);
            _state[13] = (uint)(ctr >> 32);
            _state[14] = (uint)(domainTag & 0xFFFFFFFFUL);
            _state[15] = (uint)(domainTag >> 32);

            for (int i = 0; i < 16; i++)
            {
                _work[i] = _state[i];
            }

            for (int round = 0; round < 10; round++)
            {
                QuarterRound(0, 4, 8, 12);
                QuarterRound(1, 5, 9, 13);
                QuarterRound(2, 6, 10, 14);
                QuarterRound(3, 7, 11, 15);
                QuarterRound(0, 5, 10, 15);
                QuarterRound(1, 6, 11, 12);
                QuarterRound(2, 7, 8, 13);
                QuarterRound(3, 4, 9, 14);
            }

            for (int i = 0; i < 16; i++)
            {
                _work[i] += _state[i];
            }
            for (int i = 0; i < 8; i++)
            {
                _key[i] = _work[i];
            }
        }

        /// <summary>Executes one RFC 8439 ChaCha20 quarter round in place on <see cref="_work"/>.</summary>
        /// <param name="a">Index a.</param>
        /// <param name="b">Index b.</param>
        /// <param name="c">Index c.</param>
        /// <param name="d">Index d.</param>
        private static void QuarterRound(int a, int b, int c, int d)
        {
            _work[a] += _work[b];
            _work[d] = Rotl32(_work[d] ^ _work[a], 16);
            _work[c] += _work[d];
            _work[b] = Rotl32(_work[b] ^ _work[c], 12);
            _work[a] += _work[b];
            _work[d] = Rotl32(_work[d] ^ _work[a], 8);
            _work[c] += _work[d];
            _work[b] = Rotl32(_work[b] ^ _work[c], 7);
        }

        /// <summary>Rotates a 32-bit unsigned integer left by <paramref name="bits"/> positions.</summary>
        /// <param name="v">Input 32-bit value.</param>
        /// <param name="bits">Left rotation count (1..31).</param>
        /// <returns>Rotated 32-bit value.</returns>
        private static uint Rotl32(uint v, int bits) => (v << bits) | (v >> (32 - bits));

        /// <summary>Zeroes transient ChaCha20 working state buffers immediately after key erasure.</summary>
        private static void ClearWorkingState()
        {
            for (int i = 0; i < 16; i++)
            {
                _state[i] = 0U;
                _work[i] = 0U;
            }
        }
    }
}
