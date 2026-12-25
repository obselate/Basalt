package Basalt.Sip.Common

import Basalt.Sip.Heap

/// Per-call mutable Keccak-f[1600] sponge state ensuring thread-safe zero-contention SHAKE128 and SHAKE256 evaluation.
public class ShakeSpongeState {
    /// Active 25-lane Keccak-f[1600] sponge state.
    public var St[]uint64 = [25]uint64{}

    /// Keccak Theta column parity scratch array.
    public var Bc[]uint64 = [5]uint64{}

    /// Active sponge block staging buffer (up to 168-byte SHAKE128 rate).
    public var Buf[]uint8 = [168]uint8{}

    /// Active sponge rate in bytes (136 for SHAKE256, 168 for SHAKE128).
    public var Rate int32 = 136

    /// Current byte index within <see cref="Buf"/>.
    public var Pos int32 = 0

    /// Initializes a zeroed Keccak sponge state instance.
    public init() { }

    /// Zeroes all sponge lanes, parity scratch, and staging bytes.
    public func Zero() void {
        var i int32 = 0
        while i < 25 {
            St[i] = 0UL
            i = i + 1
        }
        i = 0
        while i < 5 {
            Bc[i] = 0UL
            i = i + 1
        }
        i = 0
        while i < 168 {
            Buf[i] = 0U
            i = i + 1
        }
        Pos = 0
    }

    /// Zeroes sensitive sponge contents and releases owned heap buffers.
    public func Release() void {
        Zero()
        SipHeap.Release(St)
        SipHeap.Release(Bc)
        SipHeap.Release(Buf)
    }
}

/// Shared constant-time Ring-3 cryptographic primitives (FIPS 202 SHAKE128/SHAKE256, algebraic constant-time AES-128, and read-only CPU-feature-dispatched register zeroization).
/// Keccak-f[1600] follows tiny_sha3 (MIT). See THIRD-PARTY-NOTICES.txt.
public shared class Shake256AndCrypto {
    /// CPU feature flag bit indicating x86_64 AES-NI hardware acceleration.
    public const CpuFeatX64AesNi uint64 = 1UL << 0

    /// CPU feature flag bit indicating x86_64 PCLMULQDQ hardware acceleration.
    public const CpuFeatX64Pclmul uint64 = 1UL << 1

    /// CPU feature flag bit indicating x86_64 AVX2 hardware acceleration.
    public const CpuFeatX64Avx2 uint64 = 1UL << 2

    /// CPU feature flag bit indicating ARM64 FEAT_AES hardware acceleration.
    public const CpuFeatArm64Aes uint64 = 1UL << 8

    /// SHAKE128 sponge rate in bytes (168 bytes = 1,344 bits).
    public const Shake128Rate int32 = 168

    /// SHAKE256 sponge rate in bytes (136 bytes = 1,088 bits).
    public const Shake256Rate int32 = 136

    /// Immutable Keccak-f[1600] 24-round Iota constants.
    private var _rc[]uint64 = [24]uint64{}

    /// Immutable Keccak-f[1600] Pi lane permutation indices.
    private var _pi[]int32 = [24]int32{}

    /// Immutable Keccak-f[1600] Rho bit rotation amounts.
    private var _rot[]int32 = [24]int32{}

    /// True once immutable Keccak permutation tables are initialized.
    private var _tablesReady bool = false

    /// Initializes the Keccak-f[1600] round constants and permutation tables once.
    public func EnsureTables() void {
        if _tablesReady {
            return
        }
        _rc[0] = 0x0000000000000001UL
        _rc[1] = 0x0000000000008082UL
        _rc[2] = 0x800000000000808AUL
        _rc[3] = 0x8000000080008000UL
        _rc[4] = 0x000000000000808BUL
        _rc[5] = 0x0000000080000001UL
        _rc[6] = 0x8000000080008081UL
        _rc[7] = 0x8000000000008009UL
        _rc[8] = 0x000000000000008AUL
        _rc[9] = 0x0000000000000088UL
        _rc[10] = 0x0000000080008009UL
        _rc[11] = 0x000000008000000AUL
        _rc[12] = 0x000000008000808BUL
        _rc[13] = 0x800000000000008BUL
        _rc[14] = 0x8000000000008089UL
        _rc[15] = 0x8000000000008003UL
        _rc[16] = 0x8000000000008002UL
        _rc[17] = 0x8000000000000080UL
        _rc[18] = 0x000000000000800AUL
        _rc[19] = 0x800000008000000AUL
        _rc[20] = 0x8000000080008081UL
        _rc[21] = 0x8000000000008080UL
        _rc[22] = 0x0000000080000001UL
        _rc[23] = 0x8000000080008008UL

        _pi[0] = 10
        _pi[1] = 7
        _pi[2] = 11
        _pi[3] = 17
        _pi[4] = 18
        _pi[5] = 3
        _pi[6] = 5
        _pi[7] = 16
        _pi[8] = 8
        _pi[9] = 21
        _pi[10] = 24
        _pi[11] = 4
        _pi[12] = 15
        _pi[13] = 23
        _pi[14] = 19
        _pi[15] = 13
        _pi[16] = 12
        _pi[17] = 2
        _pi[18] = 20
        _pi[19] = 14
        _pi[20] = 22
        _pi[21] = 9
        _pi[22] = 6
        _pi[23] = 1

        _rot[0] = 1
        _rot[1] = 3
        _rot[2] = 6
        _rot[3] = 10
        _rot[4] = 15
        _rot[5] = 21
        _rot[6] = 28
        _rot[7] = 36
        _rot[8] = 45
        _rot[9] = 55
        _rot[10] = 2
        _rot[11] = 14
        _rot[12] = 27
        _rot[13] = 41
        _rot[14] = 56
        _rot[15] = 8
        _rot[16] = 25
        _rot[17] = 43
        _rot[18] = 62
        _rot[19] = 18
        _rot[20] = 39
        _rot[21] = 61
        _rot[22] = 20
        _rot[23] = 44
        SipAbi.MemoryFence()
        _tablesReady = true
    }

    /// Initializes a caller-owned Keccak sponge for SHAKE128 (<paramref name="rate"/> = 168) or SHAKE256 (<paramref name="rate"/> = 136).
    /// @param s Caller-owned sponge state instance.
    /// @param rate Sponge rate in bytes (168 for SHAKE128, 136 for SHAKE256).
    public func InitState(s ShakeSpongeState, rate int32) void {
        EnsureTables()
        var i int32 = 0
        while i < 25 {
            s.St[i] = 0UL
            i = i + 1
        }
        s.Rate = rate
        s.Pos = 0
    }

    /// Resets and wipes all state in a caller-owned Keccak sponge.
    /// @param s Caller-owned sponge state instance.
    public func ZeroState(s ShakeSpongeState) void {
        s.Zero()
        SipAbi.MemoryFence()
    }

    /// Absorbs <paramref name="len"/> bytes from <paramref name="data"/> starting at <paramref name="off"/> into <paramref name="s"/>.
    /// @param s Caller-owned sponge state instance.
    /// @param data Source byte array.
    /// @param off Starting byte offset.
    /// @param len Exact number of bytes to absorb.
    public func AbsorbState(s ShakeSpongeState, data[]uint8, off int32, len int32) void {
        var i int32 = 0
        while i < len {
            let lane = s.Pos >> 3
            let shift = (s.Pos & 7) << 3
            s.St[lane] = s.St[lane] ^ (uint64(data[off + i]) << shift)
            s.Pos = s.Pos + 1
            if s.Pos == s.Rate {
                KeccakF1600(s)
                s.Pos = 0
            }
            i = i + 1
        }
    }

    /// Absorbs a single byte into <paramref name="s"/>.
    /// @param s Caller-owned sponge state instance.
    /// @param b Byte value to absorb.
    public func AbsorbByteState(s ShakeSpongeState, b uint8) void {
        let lane = s.Pos >> 3
        let shift = (s.Pos & 7) << 3
        s.St[lane] = s.St[lane] ^ (uint64(b) << shift)
        s.Pos = s.Pos + 1
        if s.Pos == s.Rate {
            KeccakF1600(s)
            s.Pos = 0
        }
    }

    /// Absorbs <paramref name="len"/> bytes directly from mapped Ring-3 virtual address <paramref name="vaddr"/> into <paramref name="s"/>.
    /// @param s Caller-owned sponge state instance.
    /// @param vaddr Mapped readable Ring-3 virtual base address.
    /// @param len Exact byte length to absorb.
    public func AbsorbMappedState(s ShakeSpongeState, vaddr uint64, len uint64) void {
        var i uint64 = 0UL
        while i < len {
            let b = SipAbi.ReadU8(vaddr + i)
            let lane = s.Pos >> 3
            let shift = (s.Pos & 7) << 3
            s.St[lane] = s.St[lane] ^ (uint64(b) << shift)
            s.Pos = s.Pos + 1
            if s.Pos == s.Rate {
                KeccakF1600(s)
                s.Pos = 0
            }
            i = i + 1UL
        }
    }

    /// Applies FIPS 202 SHAKE domain padding (`0x1F .. 0x80`) to <paramref name="s"/> and prepares squeezing.
    /// @param s Caller-owned sponge state instance.
    public func FinalizeState(s ShakeSpongeState) void {
        let lane = s.Pos >> 3
        let shift = (s.Pos & 7) << 3
        s.St[lane] = s.St[lane] ^ (0x1FUL << shift)
        let lastPos = s.Rate - 1
        let lastLane = lastPos >> 3
        let lastShift = (lastPos & 7) << 3
        s.St[lastLane] = s.St[lastLane] ^ (0x80UL << lastShift)
        KeccakF1600(s)
        ExtractSpongeBlock(s)
        s.Pos = 0
    }

    /// Squeezes <paramref name="outLen"/> bytes from finalized sponge <paramref name="s"/> into <paramref name="outBuf"/> at <paramref name="outOff"/>.
    /// @param s Caller-owned sponge state instance.
    /// @param outBuf Destination byte array.
    /// @param outOff Starting destination offset.
    /// @param outLen Exact number of bytes to squeeze.
    public func SqueezeState(s ShakeSpongeState, outBuf[]uint8, outOff int32, outLen int32) void {
        var i int32 = 0
        while i < outLen {
            if s.Pos == s.Rate {
                KeccakF1600(s)
                ExtractSpongeBlock(s)
                s.Pos = 0
            }
            outBuf[outOff + i] = s.Buf[s.Pos]
            s.Pos = s.Pos + 1
            i = i + 1
        }
    }

    /// Squeezes one byte from finalized sponge <paramref name="s"/>, permuting automatically across block boundaries.
    /// @param s Caller-owned sponge state instance.
    /// @returns Next output byte from the SHAKE XOF stream.
    public func SqueezeByteState(s ShakeSpongeState) uint8 {
        if s.Pos == s.Rate {
            KeccakF1600(s)
            ExtractSpongeBlock(s)
            s.Pos = 0
        }
        let b = s.Buf[s.Pos]
        s.Pos = s.Pos + 1
        return b
    }

    /// Computes one-shot FIPS 202 SHAKE256 over <paramref name="data"/> using a per-call sponge state and wipes it before returning.
    /// @param data Input byte array.
    /// @param off Starting offset in <paramref name="data"/>.
    /// @param len Input byte length.
    /// @param outBuf Output byte array.
    /// @param outOff Starting output offset.
    /// @param outLen Desired output byte length.
    public func Shake256Once(data[]uint8, off int32, len int32, outBuf[]uint8, outOff int32, outLen int32) void {
        let s = ShakeSpongeState()
        InitState(s, Shake256Rate)
        AbsorbState(s, data, off, len)
        FinalizeState(s)
        SqueezeState(s, outBuf, outOff, outLen)
        s.Release()
        SipHeap.Release(s)
        SipAbi.MemoryFence()
    }

    /// Computes one-shot FIPS 202 SHAKE256 over mapped Ring-3 virtual memory using a per-call sponge state and wipes it before returning.
    /// @param vaddr Mapped readable Ring-3 virtual base address.
    /// @param len Exact byte length to hash.
    /// @param outBuf Output byte array.
    /// @param outOff Starting output offset.
    /// @param outLen Desired output byte length.
    public func Shake256MappedOnce(vaddr uint64, len uint64, outBuf[]uint8, outOff int32, outLen int32) void {
        let s = ShakeSpongeState()
        InitState(s, Shake256Rate)
        AbsorbMappedState(s, vaddr, len)
        FinalizeState(s)
        SqueezeState(s, outBuf, outOff, outLen)
        s.Release()
        SipHeap.Release(s)
        SipAbi.MemoryFence()
    }

    /// Compares <paramref name="len"/> bytes of <paramref name="a"/> and <paramref name="b"/> in constant time without early exit.
    /// @param a First byte array.
    /// @param aOff Offset into <paramref name="a"/>.
    /// @param b Second byte array.
    /// @param bOff Offset into <paramref name="b"/>.
    /// @param len Number of bytes to compare.
    /// @returns True only when every byte matches.
    public func ConstantTimeEquals(a[]uint8, aOff int32, b[]uint8, bOff int32, len int32) bool {
        var diff uint32 = 0U
        var i int32 = 0
        while i < len {
            diff = diff | (uint32(a[aOff + i]) ^ uint32(b[bOff + i]))
            i = i + 1
        }
        return diff == 0U
    }

    /// Wipes <paramref name="len"/> bytes in <paramref name="buf"/> starting at <paramref name="off"/> and issues a memory fence.
    /// @param buf Sensitive byte array to zero.
    /// @param off Starting offset.
    /// @param len Number of bytes to zero.
    public func ZeroBytes(buf[]uint8, off int32, len int32) void {
        var i int32 = 0
        while i < len {
            buf[off + i] = 0U
            i = i + 1
        }
        SipAbi.MemoryFence()
    }

    /// Computes one FIPS 197 AES SubBytes substitution algebraically over GF(2^8) in strict constant time with zero lookup tables.
    /// @param x Input byte value (0..255).
    /// @returns Substituted S-box output byte.
    public func SubByteConstantTime(x uint8) uint8 {
        let a = uint32(x)
        let x2 = GfMulCt(a, a)
        let x3 = GfMulCt(x2, a)
        let x6 = GfMulCt(x3, x3)
        let x12 = GfMulCt(x6, x6)
        let x15 = GfMulCt(x12, x3)
        let x30 = GfMulCt(x15, x15)
        let x60 = GfMulCt(x30, x30)
        let x120 = GfMulCt(x60, x60)
        let x240 = GfMulCt(x120, x120)
        let x252 = GfMulCt(x240, x12)
        let inv = GfMulCt(x252, x2)
        let s = inv ^ Rotl8(inv, 1) ^ Rotl8(inv, 2) ^ Rotl8(inv, 3) ^ Rotl8(inv, 4) ^ 0x63U
        return uint8(s & 0xFFU)
    }

    /// Encrypts one 16-byte AES-128 block using read-only CPU-feature-dispatched hardware AES when available, or constant-time table-free software AES otherwise.
    /// @param cpuFeatureFlags Read-only CPU feature flags from BasaltBootPlatformExt (pass 0 to force software path).
    /// @param rk Expanded 176-byte AES-128 round-key buffer.
    /// @param inBlk 16-byte input plaintext block.
    /// @param outBlk 16-byte destination ciphertext block (may alias <paramref name="inBlk"/>).
    public func Aes128EncryptBlock(cpuFeatureFlags uint64, rk[]uint8, inBlk[]uint8, outBlk[]uint8) void {
        if SipAbi.Aes128EncryptBlockHw(cpuFeatureFlags, ref rk[0], ref inBlk[0], ref outBlk[0]) != 0U {
            return
        }
        Aes128EncryptBlockSoftwareCt(rk, inBlk, outBlk)
    }

    /// Encrypts one 16-byte AES-128 block using strictly constant-time table-free software AES with per-call working buffers.
    /// @param rk Expanded 176-byte AES-128 round-key buffer.
    /// @param inBlk 16-byte input block.
    /// @param outBlk 16-byte output block.
    public func Aes128EncryptBlockSoftwareCt(rk[]uint8, inBlk[]uint8, outBlk[]uint8) void {
        let aesSt = [16]uint8{}
        let aesTmp = [16]uint8{}
        var i int32 = 0
        while i < 16 {
            aesSt[i] = uint8(uint32(inBlk[i]) ^ uint32(rk[i]))
            i = i + 1
        }

        var round int32 = 1
        while round <= 10 {
            i = 0
            while i < 16 {
                aesSt[i] = SubByteConstantTime(aesSt[i])
                i = i + 1
            }

            let t1 = aesSt[1]
            aesSt[1] = aesSt[5]
            aesSt[5] = aesSt[9]
            aesSt[9] = aesSt[13]
            aesSt[13] = t1

            let t2 = aesSt[2]
            let t6 = aesSt[6]
            aesSt[2] = aesSt[10]
            aesSt[6] = aesSt[14]
            aesSt[10] = t2
            aesSt[14] = t6

            let t15 = aesSt[15]
            aesSt[15] = aesSt[11]
            aesSt[11] = aesSt[7]
            aesSt[7] = aesSt[3]
            aesSt[3] = t15

            if round < 10 {
                var c int32 = 0
                while c < 4 {
                    let p = c * 4
                    let a0 = uint32(aesSt[p + 0])
                    let a1 = uint32(aesSt[p + 1])
                    let a2 = uint32(aesSt[p + 2])
                    let a3 = uint32(aesSt[p + 3])
                    let all = a0 ^ a1 ^ a2 ^ a3
                    aesTmp[p + 0] = uint8(a0 ^ all ^ XtimeCt(a0 ^ a1))
                    aesTmp[p + 1] = uint8(a1 ^ all ^ XtimeCt(a1 ^ a2))
                    aesTmp[p + 2] = uint8(a2 ^ all ^ XtimeCt(a2 ^ a3))
                    aesTmp[p + 3] = uint8(a3 ^ all ^ XtimeCt(a3 ^ a0))
                    c = c + 1
                }
                i = 0
                while i < 16 {
                    aesSt[i] = aesTmp[i]
                    i = i + 1
                }
            }

            let rkOff = round * 16
            i = 0
            while i < 16 {
                aesSt[i] = uint8(uint32(aesSt[i]) ^ uint32(rk[rkOff + i]))
                i = i + 1
            }
            round = round + 1
        }

        i = 0
        while i < 16 {
            outBlk[i] = aesSt[i]
            aesSt[i] = 0U
            aesTmp[i] = 0U
            i = i + 1
        }
        SipHeap.Release(aesTmp)
        SipHeap.Release(aesSt)
    }

    /// Runs FIPS 202 SHAKE256, constant-time AES S-box, and FIPS 197 AES-128 software and hardware-dispatched KAT self-tests.
    /// @returns True when every vector and zeroization check passes.
    public func RunSelfTests() bool {
        let empty = [1]uint8{}
        let dEmpty = [32]uint8{}
        Shake256Once(empty, 0, 0, dEmpty, 0, 32)
        if dEmpty[0] != 0x46U ||
            dEmpty[1] != 0xB9U ||
            dEmpty[2] != 0xDDU ||
            dEmpty[3] != 0x2BU ||
            dEmpty[30] != 0x76U ||
            dEmpty[31] != 0x2FU {
            return false
        }

        let abc = [3]uint8{}
        abc[0] = 0x61U
        abc[1] = 0x62U
        abc[2] = 0x63U
        let dAbc = [32]uint8{}
        Shake256Once(abc, 0, 3, dAbc, 0, 32)
        if dAbc[0] != 0x48U ||
            dAbc[1] != 0x33U ||
            dAbc[2] != 0x66U ||
            dAbc[3] != 0x60U ||
            dAbc[30] != 0x57U ||
            dAbc[31] != 0x39U {
            return false
        }

        if SubByteConstantTime(0x00U) != 0x63U ||
            SubByteConstantTime(0x01U) != 0x7CU ||
            SubByteConstantTime(0x53U) != 0xEDU ||
            SubByteConstantTime(0xFFU) != 0x16U {
            return false
        }

        let key = [16]uint8{}
        key[0] = 0x2BU
        key[1] = 0x7EU
        key[2] = 0x15U
        key[3] = 0x16U
        key[4] = 0x28U
        key[5] = 0xAEU
        key[6] = 0xD2U
        key[7] = 0xA6U
        key[8] = 0xABU
        key[9] = 0xF7U
        key[10] = 0x15U
        key[11] = 0x88U
        key[12] = 0x09U
        key[13] = 0xCFU
        key[14] = 0x4FU
        key[15] = 0x3CU

        let pt = [16]uint8{}
        pt[0] = 0x32U
        pt[1] = 0x43U
        pt[2] = 0xF6U
        pt[3] = 0xA8U
        pt[4] = 0x88U
        pt[5] = 0x5AU
        pt[6] = 0x30U
        pt[7] = 0x8DU
        pt[8] = 0x31U
        pt[9] = 0x31U
        pt[10] = 0x98U
        pt[11] = 0xA2U
        pt[12] = 0xE0U
        pt[13] = 0x37U
        pt[14] = 0x07U
        pt[15] = 0x34U

        let rk = [176]uint8{}
        ExpandAes128KeyCt(key, rk)
        let ctSw = [16]uint8{}
        let ctDisp = [16]uint8{}
        Aes128EncryptBlock(0UL, rk, pt, ctSw)
        Aes128EncryptBlock(HardwareCsprng.CpuFeatureFlags, rk, pt, ctDisp)

        let okSw = ctSw[0] == 0x39U &&
            ctSw[1] == 0x25U &&
            ctSw[2] == 0x84U &&
            ctSw[3] == 0x1DU &&
            ctSw[12] == 0x19U &&
            ctSw[13] == 0x6AU &&
            ctSw[14] == 0x0BU &&
            ctSw[15] == 0x32U
        let okDisp = ConstantTimeEquals(ctSw, 0, ctDisp, 0, 16)
        ZeroBytes(rk, 0, 176)
        ZeroBytes(key, 0, 16)
        SipAbi.ZeroVectorRegs(HardwareCsprng.CpuFeatureFlags)
        return okSw && okDisp
    }

    /// Expands a 16-byte AES-128 key into 176 bytes of round keys using the constant-time algebraic S-box.
    /// @param key 16-byte AES-128 key.
    /// @param rk 176-byte destination round-key array.
    public func ExpandAes128KeyCt(key[]uint8, rk[]uint8) void {
        var i int32 = 0
        while i < 16 {
            rk[i] = key[i]
            i = i + 1
        }
        var rcon uint32 = 1U
        var bytes int32 = 16
        while bytes < 176 {
            var t0 = rk[bytes - 4]
            var t1 = rk[bytes - 3]
            var t2 = rk[bytes - 2]
            var t3 = rk[bytes - 1]
            if (bytes % 16) == 0 {
                let s0 = SubByteConstantTime(t1)
                let s1 = SubByteConstantTime(t2)
                let s2 = SubByteConstantTime(t3)
                let s3 = SubByteConstantTime(t0)
                t0 = uint8(uint32(s0) ^ rcon)
                t1 = s1
                t2 = s2
                t3 = s3
                rcon = XtimeCt(rcon)
            }
            rk[bytes + 0] = uint8(uint32(rk[bytes - 16]) ^ uint32(t0))
            rk[bytes + 1] = uint8(uint32(rk[bytes - 15]) ^ uint32(t1))
            rk[bytes + 2] = uint8(uint32(rk[bytes - 14]) ^ uint32(t2))
            rk[bytes + 3] = uint8(uint32(rk[bytes - 13]) ^ uint32(t3))
            bytes = bytes + 4
        }
    }

    /// Executes the 24-round Keccak-f[1600] permutation in place on <paramref name="s"/>.
    /// @param s Caller-owned sponge state instance.
    private func KeccakF1600(s ShakeSpongeState) void {
        var round int32 = 0
        while round < 24 {
            var x int32 = 0
            while x < 5 {
                s.Bc[x] = s.St[x] ^ s.St[x + 5] ^ s.St[x + 10] ^ s.St[x + 15] ^ s.St[x + 20]
                x = x + 1
            }
            x = 0
            while x < 5 {
                let t = s.Bc[(x + 4) % 5] ^ Rotl64(s.Bc[(x + 1) % 5], 1)
                var y int32 = 0
                while y < 25 {
                    s.St[y + x] = s.St[y + x] ^ t
                    y = y + 5
                }
                x = x + 1
            }

            var tLane = s.St[1]
            var i int32 = 0
            while i < 24 {
                let j = _pi[i]
                s.Bc[0] = s.St[j]
                s.St[j] = Rotl64(tLane, _rot[i])
                tLane = s.Bc[0]
                i = i + 1
            }

            var jRow int32 = 0
            while jRow < 25 {
                x = 0
                while x < 5 {
                    s.Bc[x] = s.St[jRow + x]
                    x = x + 1
                }
                x = 0
                while x < 5 {
                    s.St[jRow + x] = s.St[jRow + x] ^ ((~s.Bc[(x + 1) % 5]) & s.Bc[(x + 2) % 5])
                    x = x + 1
                }
                jRow = jRow + 5
            }

            s.St[0] = s.St[0] ^ _rc[round]
            round = round + 1
        }
    }

    /// Copies the active rate bytes from <paramref name="s"/> into its staging buffer in little-endian lane order.
    /// @param s Caller-owned sponge state instance.
    private func ExtractSpongeBlock(s ShakeSpongeState) void {
        var i int32 = 0
        while i < s.Rate {
            let lane = s.St[i >> 3]
            let shift = (i & 7) << 3
            s.Buf[i] = uint8((lane >> shift) & 0xFFUL)
            i = i + 1
        }
    }

    /// Multiplies two GF(2^8) elements modulo x^8 + x^4 + x^3 + x + 1 in strict branchless constant time.
    /// @param a First GF(2^8) operand.
    /// @param b Second GF(2^8) operand.
    /// @returns Product in GF(2^8).
    private func GfMulCt(a uint32, b uint32) uint32 {
        var p uint32 = 0U
        var aa = a & 0xFFU
        var bb = b & 0xFFU
        var i int32 = 0
        while i < 8 {
            let mask = 0U - (bb & 1U)
            p = p ^ (aa & mask)
            let hi = 0U - ((aa >> 7) & 1U)
            aa = ((aa << 1) ^ (0x1BU & hi)) & 0xFFU
            bb = bb >> 1
            i = i + 1
        }
        return p
    }

    /// Multiplies a GF(2^8) byte by x modulo x^8 + x^4 + x^3 + x + 1 without secret-dependent branches.
    /// @param b Input byte value.
    /// @returns Product byte value.
    private func XtimeCt(b uint32) uint32 {
        let hi = 0U - ((b >> 7) & 1U)
        return ((b << 1) ^ (0x1BU & hi)) & 0xFFU
    }

    /// Rotates an 8-bit value left by <paramref name="n"/> bits.
    /// @param v Input byte.
    /// @param n Shift count (1..7).
    /// @returns Rotated byte value.
    private func Rotl8(v uint32, n int32) uint32 ->
    ((v << n) | (v >> (8 - n))) & 0xFFU

    /// Rotates a 64-bit value left by <paramref name="n"/> bits.
    /// @param v Input 64-bit word.
    /// @param n Shift count (1..63).
    /// @returns Rotated 64-bit word.
    private func Rotl64(v uint64, n int32) uint64 ->
    (v << n) | (v >> (64 - n))
}
