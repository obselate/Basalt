package Basalt.Sip.Common

/// Fast-key-erasure RFC 8439 ChaCha20 Ring-3 CSPRNG seeded from BasaltBootPlatformExt (UEFI EFI_RNG_PROTOCOL + CPU RDSEED/RDRAND/RNDR) with periodic hardware reseeding.
public shared class HardwareCsprng {
    /// Magic signature validating a 128-byte BasaltBootPlatformExt v1 trailer.
    public const PlatformExtMagic uint64 = 0xBA5A17E870000001UL

    /// Byte length of the BasaltBootPlatformExt v1 trailer.
    public const PlatformExtBytes uint64 = 128UL

    /// Entropy source flag indicating 64 bytes were captured from UEFI EFI_RNG_PROTOCOL.
    public const SourceUefiRng uint32 = 1U

    /// Entropy source flag indicating CPU RDRAND (x64) or FEAT_RNG RNDR (ARM64) is available.
    public const SourceCpuRng uint32 = 2U

    /// Entropy source flag indicating CPU RDSEED (x64) is available.
    public const SourceCpuRdSeed uint32 = 4U

    /// Number of generation calls between automatic CPU hardware entropy reseeds.
    private const ReseedInterval uint32 = 64U

    /// Active 256-bit ChaCha20 CSPRNG key erased and replaced on every output generation.
    private var _key[]uint32 = [8]uint32{}

    /// Reusable 16-word initial ChaCha20 block input state.
    private var _state[]uint32 = [16]uint32{}

    /// Reusable 16-word ChaCha20 working state.
    private var _work[]uint32 = [16]uint32{}

    /// Monotonic 64-bit block counter ensuring unique ChaCha20 inputs across every call.
    private var _counter uint64 = 1UL

    /// Remaining calls before the next automatic CPU hardware reseed.
    private var _reseedCountdown uint32 = 0U

    /// True once initialized from BasaltBootPlatformExt or an explicit seed.
    public var IsSeeded bool = false

    /// Active hardware entropy source bitmask reported by Ring 0 in BasaltBootPlatformExt.
    public var EntropyFlags uint32 = 0U

    /// Read-only hardware crypto and vector capability flags reported by Ring 0 in BasaltBootPlatformExt (+0x68).
    public var CpuFeatureFlags uint64 = 0UL

    /// Locates the 64-byte-aligned BasaltBootPlatformExt trailer immediately following the BasaltBootInfo image table.
    /// @param bootInfoVaddr Mapped readable virtual base address of BasaltBootInfo v1.
    /// @returns Mapped virtual address of the validated BasaltBootPlatformExt trailer, or 0 if absent.
    public func FindPlatformExt(bootInfoVaddr uint64) uint64 {
        if bootInfoVaddr == 0UL || SipAbi.ReadU64(bootInfoVaddr + 0x00UL) != SipAbi.BootInfoMagic {
            return 0UL
        }
        let imgCount = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x30UL))
        let imgTableOff = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x34UL))
        let rawEnd = imgTableOff + (imgCount * 32UL)
        let extOff = (rawEnd + 63UL) & 0xFFFFFFFFFFFFFFC0UL
        let extVaddr = bootInfoVaddr + extOff
        if SipAbi.ReadU64(extVaddr + 0x00UL) != PlatformExtMagic || SipAbi.ReadU32(extVaddr + 0x08UL) != uint32(
            PlatformExtBytes
        ) {
            return 0UL
        }
        return extVaddr
    }

    /// Copies a validated 128-byte BasaltBootPlatformExt block into a child service control ring buffer.
    /// @param srcExtVaddr Source BasaltBootPlatformExt virtual address (or 0 to zero-fill).
    /// @param dstVaddr Writable destination virtual address (128 bytes).
    public func CopyPlatformExt(srcExtVaddr uint64, dstVaddr uint64) void {
        if srcExtVaddr == 0UL || SipAbi.ReadU64(srcExtVaddr + 0x00UL) != PlatformExtMagic {
            SipAbi.MemZero(dstVaddr, PlatformExtBytes)
            return
        }
        SipAbi.MemCopy(dstVaddr, srcExtVaddr, PlatformExtBytes)
        SipAbi.MemoryFence()
    }

    /// Initializes the fast-key-erasure ChaCha20 CSPRNG from a validated 128-byte BasaltBootPlatformExt block.
    /// @param extVaddr Mapped readable virtual address of BasaltBootPlatformExt.
    /// @returns True when a valid BasaltBootPlatformExt block was consumed.
    public func SeedFromPlatformExt(extVaddr uint64) bool {
        var i int32 = 0
        while i < 8 {
            _key[i] = 0U
            i = i + 1
        }
        _counter = 1UL
        _reseedCountdown = 0U
        if extVaddr == 0UL || SipAbi.ReadU64(extVaddr + 0x00UL) != PlatformExtMagic {
            EntropyFlags = 0U
            CpuFeatureFlags = 0UL
            MixSeedWord(0, SipAbi.ReadTsc() ^ 0x9E3779B97F4A7C15UL)
            IsSeeded = true
            AdvanceStateFastErase(0x5345454400000001UL)
            return false
        }

        EntropyFlags = SipAbi.ReadU32(extVaddr + 0x0CUL)
        CpuFeatureFlags = SipAbi.ReadU64(extVaddr + 0x68UL)
        var w int32 = 0
        while w < 8 {
            let word = SipAbi.ReadU64(extVaddr + 0x28UL + (uint64(w) * 8UL))
            MixSeedWord(w, word)
            w = w + 1
        }
        MixSeedWord(0, SipAbi.ReadTsc())
        IsSeeded = true
        Reseed()
        return true
    }

    /// Mixes fresh CPU hardware random words (when supported) and cycle counter jitter into the active key and immediately ratchets state.
    public func Reseed() void {
        var i int32 = 0
        while i < 4 {
            var hwWord uint64 = 0UL
            if SipAbi.TryCpuRandom64(uint64(EntropyFlags), out hwWord) != 0U {
                MixSeedWord(i, hwWord)
            }
            MixSeedWord(i + 4, SipAbi.ReadTsc() ^ (uint64(i) * 0x9E3779B97F4A7C15UL))
            i = i + 1
        }
        AdvanceStateFastErase(0x5245534545443031UL)
        _reseedCountdown = ReseedInterval
    }

    /// Mixes one caller-supplied 64-bit auxiliary entropy word (for example NIC MAC or boot seed) and ratchets forward.
    /// @param domainTag 64-bit domain separation constant.
    /// @param word 64-bit auxiliary entropy word.
    public func MixAuxEntropy(domainTag uint64, word uint64) void {
        if !IsSeeded {
            let _ = SeedFromPlatformExt(0UL)
        }
        MixSeedWord(0, word)
        MixSeedWord(1, domainTag)
        AdvanceStateFastErase(domainTag ^ 0x4155584D49583031UL)
    }

    /// Generates 32 cryptographically strong random bytes with immediate ChaCha20 fast key erasure for forward secrecy.
    /// @param domainTag 64-bit caller domain separation tag.
    /// @param out32 Destination 32-byte array.
    public func FillBytes32(domainTag uint64, out32[]uint8) void {
        if !IsSeeded {
            let _ = SeedFromPlatformExt(0UL)
        }
        if _reseedCountdown == 0U {
            Reseed()
        }
        _reseedCountdown = _reseedCountdown - 1U
        RunBlockAndErase(domainTag)
        var i int32 = 0
        while i < 8 {
            let w = _work[8 + i]
            out32[(i * 4) + 0] = uint8(w & 0xFFU)
            out32[(i * 4) + 1] = uint8((w >> 8) & 0xFFU)
            out32[(i * 4) + 2] = uint8((w >> 16) & 0xFFU)
            out32[(i * 4) + 3] = uint8((w >> 24) & 0xFFU)
            i = i + 1
        }
        ClearWorkingState()
    }

    /// Generates one 64-bit cryptographically strong random unsigned integer with immediate fast key erasure.
    /// @param domainTag 64-bit caller domain separation tag.
    /// @returns 64-bit random value.
    public func NextU64(domainTag uint64) uint64 {
        if !IsSeeded {
            let _ = SeedFromPlatformExt(0UL)
        }
        if _reseedCountdown == 0U {
            Reseed()
        }
        _reseedCountdown = _reseedCountdown - 1U
        RunBlockAndErase(domainTag)
        let lo = uint64(_work[8])
        let hi = uint64(_work[9])
        ClearWorkingState()
        return lo | (hi << 32)
    }

    /// Mixes a 64-bit word into two 32-bit key lanes.
    /// @param wordIndex Seed word index (0..7).
    /// @param word 64-bit value to fold into <see cref="_key"/>.
    private func MixSeedWord(wordIndex int32, word uint64) void {
        let a = (wordIndex * 2) & 7
        let b = (a + 1) & 7
        _key[a] = _key[a] ^ uint32(word & 0xFFFFFFFFUL)
        _key[b] = _key[b] ^ uint32(word >> 32)
    }

    /// Ratchets the internal key forward by one fast-key-erasure block and clears temporary state.
    /// @param domainTag 64-bit domain separation tag.
    private func AdvanceStateFastErase(domainTag uint64) void {
        RunBlockAndErase(domainTag)
        ClearWorkingState()
    }

    /// Evaluates one 20-round RFC 8439 ChaCha20 block, replaces <see cref="_key"/> with words 0..7, and leaves output in <see cref="_work"/>[8..15].
    /// @param domainTag 64-bit nonce domain tag.
    private func RunBlockAndErase(domainTag uint64) void {
        _state[0] = 0x61707865U
        _state[1] = 0x3320646EU
        _state[2] = 0x79622D32U
        _state[3] = 0x6B206574U
        var i int32 = 0
        while i < 8 {
            _state[4 + i] = _key[i]
            i = i + 1
        }
        let ctr = _counter
        _counter = _counter + 1UL
        _state[12] = uint32(ctr & 0xFFFFFFFFUL)
        _state[13] = uint32(ctr >> 32)
        _state[14] = uint32(domainTag & 0xFFFFFFFFUL)
        _state[15] = uint32(domainTag >> 32)

        i = 0
        while i < 16 {
            _work[i] = _state[i]
            i = i + 1
        }

        var round int32 = 0
        while round < 10 {
            QuarterRound(0, 4, 8, 12)
            QuarterRound(1, 5, 9, 13)
            QuarterRound(2, 6, 10, 14)
            QuarterRound(3, 7, 11, 15)
            QuarterRound(0, 5, 10, 15)
            QuarterRound(1, 6, 11, 12)
            QuarterRound(2, 7, 8, 13)
            QuarterRound(3, 4, 9, 14)
            round = round + 1
        }

        i = 0
        while i < 16 {
            _work[i] = _work[i] + _state[i]
            i = i + 1
        }
        i = 0
        while i < 8 {
            _key[i] = _work[i]
            i = i + 1
        }
    }

    /// Executes one RFC 8439 ChaCha20 quarter round in place on <see cref="_work"/>.
    /// @param a Index a.
    /// @param b Index b.
    /// @param c Index c.
    /// @param d Index d.
    private func QuarterRound(a int32, b int32, c int32, d int32) void {
        _work[a] = _work[a] + _work[b]
        _work[d] = Rotl32(_work[d] ^ _work[a], 16)
        _work[c] = _work[c] + _work[d]
        _work[b] = Rotl32(_work[b] ^ _work[c], 12)
        _work[a] = _work[a] + _work[b]
        _work[d] = Rotl32(_work[d] ^ _work[a], 8)
        _work[c] = _work[c] + _work[d]
        _work[b] = Rotl32(_work[b] ^ _work[c], 7)
    }

    /// Rotates a 32-bit unsigned integer left by <paramref name="bits"/> positions.
    /// @param v Input 32-bit value.
    /// @param bits Left rotation count (1..31).
    /// @returns Rotated 32-bit value.
    private func Rotl32(v uint32, bits int32) uint32 -> (v << bits) | (v >> (32 - bits))

    /// Zeroes transient ChaCha20 working state buffers immediately after key erasure.
    private func ClearWorkingState() void {
        var i int32 = 0
        while i < 16 {
            _state[i] = 0U
            _work[i] = 0U
            i = i + 1
        }
    }
}
