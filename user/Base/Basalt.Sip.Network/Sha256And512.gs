package Basalt.Sip.Network

import Basalt.Sip.Common

/// Pure-G# FIPS 180-4 SHA-256, SHA-384, SHA-512, RFC 2104 HMAC-SHA256, RFC 5869 HKDF-SHA256, and RFC 8446 HKDF-Expand-Label primitives.
public shared class Sha256And512 {
    /// FIPS 180-4 SHA-256 round constants K[0..63].
    private var _k256[]uint32 = [64]uint32{}

    /// FIPS 180-4 SHA-512/SHA-384 round constants K[0..79].
    private var _k512[]uint64 = [80]uint64{}

    /// Reusable 64-word message schedule buffer for SHA-256 block compression.
    private var _w256[]uint32 = [64]uint32{}

    /// Reusable 80-word message schedule buffer for SHA-512 block compression.
    private var _w512[]uint64 = [80]uint64{}

    /// Reusable 128-byte final padding block buffer for SHA-256 and SHA-512.
    private var _padBlock[]uint8 = [128]uint8{}

    /// Reusable 64-byte HMAC key block buffer.
    private var _hmacKeyBlock[]uint8 = [64]uint8{}

    /// Reusable 64-byte HMAC inner pad buffer.
    private var _hmacIpad[]uint8 = [64]uint8{}

    /// Reusable 64-byte HMAC outer pad buffer.
    private var _hmacOpad[]uint8 = [64]uint8{}

    /// Reusable 32-byte HMAC inner digest buffer.
    private var _hmacInnerHash[]uint8 = [32]uint8{}

    /// Reusable 160-byte HKDF-Expand-Label info staging buffer.
    private var _hkdfInfo[]uint8 = [160]uint8{}

    /// Reusable 192-byte HKDF-Expand T(i)||info||counter staging buffer.
    private var _hkdfStep[]uint8 = [192]uint8{}

    /// Reusable 32-byte HKDF zero-salt buffer.
    private var _zeroSalt[]uint8 = [32]uint8{}

    /// Reusable 8-word streaming SHA-256 state for incremental TLS transcript hashing.
    private var _trState[]uint32 = [8]uint32{}

    /// Buffered tail bytes for incremental SHA-256 transcript hashing.
    private var _trBuf[]uint8 = [64]uint8{}

    /// Count of buffered bytes in <see cref="_trBuf"/>.
    private var _trBufLen uint32 = 0U

    /// Cumulative byte count hashed into the incremental SHA-256 transcript.
    private var _trTotalBytes uint64 = 0UL

    /// True once round constant tables have been populated.
    private var _tablesReady bool = false

    /// Reusable 8-word state workspace for SHA-256 transcript snapshots.
    private var _snapSt[]uint32 = [8]uint32{}

    /// Reusable 8-word state workspace for array-backed SHA-256 digests.
    private var _sha256ArrSt[]uint32 = [8]uint32{}

    /// Reusable 8-word state workspace for address-backed SHA-256 digests.
    private var _sha256AddrSt[]uint32 = [8]uint32{}

    /// Reusable 8-word 64-bit state workspace for SHA-384 and SHA-512 digests.
    private var _sha512St[]uint64 = [8]uint64{}

    /// Reusable 8-word inner SHA-256 state workspace for HMAC-SHA256.
    private var _hmacStIn[]uint32 = [8]uint32{}

    /// Reusable 8-word outer SHA-256 state workspace for HMAC-SHA256.
    private var _hmacStOut[]uint32 = [8]uint32{}

    /// Reusable 32-byte previous block buffer for HKDF-Expand-SHA256.
    private var _hkdfPrev[]uint8 = [32]uint8{}

    /// Initializes FIPS 180-4 SHA-256 and SHA-512 round constant tables once.
    public func EnsureTables() void {
        if _tablesReady {
            return
        }
        _k256[0] = 0x428A2F98U
        _k256[1] = 0x71374491U
        _k256[2] = 0xB5C0FBCFU
        _k256[3] = 0xE9B5DBA5U
        _k256[4] = 0x3956C25BU
        _k256[5] = 0x59F111F1U
        _k256[6] = 0x923F82A4U
        _k256[7] = 0xAB1C5ED5U
        _k256[8] = 0xD807AA98U
        _k256[9] = 0x12835B01U
        _k256[10] = 0x243185BEU
        _k256[11] = 0x550C7DC3U
        _k256[12] = 0x72BE5D74U
        _k256[13] = 0x80DEB1FEU
        _k256[14] = 0x9BDC06A7U
        _k256[15] = 0xC19BF174U
        _k256[16] = 0xE49B69C1U
        _k256[17] = 0xEFBE4786U
        _k256[18] = 0x0FC19DC6U
        _k256[19] = 0x240CA1CCU
        _k256[20] = 0x2DE92C6FU
        _k256[21] = 0x4A7484AAU
        _k256[22] = 0x5CB0A9DCU
        _k256[23] = 0x76F988DAU
        _k256[24] = 0x983E5152U
        _k256[25] = 0xA831C66DU
        _k256[26] = 0xB00327C8U
        _k256[27] = 0xBF597FC7U
        _k256[28] = 0xC6E00BF3U
        _k256[29] = 0xD5A79147U
        _k256[30] = 0x06CA6351U
        _k256[31] = 0x14292967U
        _k256[32] = 0x27B70A85U
        _k256[33] = 0x2E1B2138U
        _k256[34] = 0x4D2C6DFCU
        _k256[35] = 0x53380D13U
        _k256[36] = 0x650A7354U
        _k256[37] = 0x766A0ABBU
        _k256[38] = 0x81C2C92EU
        _k256[39] = 0x92722C85U
        _k256[40] = 0xA2BFE8A1U
        _k256[41] = 0xA81A664BU
        _k256[42] = 0xC24B8B70U
        _k256[43] = 0xC76C51A3U
        _k256[44] = 0xD192E819U
        _k256[45] = 0xD6990624U
        _k256[46] = 0xF40E3585U
        _k256[47] = 0x106AA070U
        _k256[48] = 0x19A4C116U
        _k256[49] = 0x1E376C08U
        _k256[50] = 0x2748774CU
        _k256[51] = 0x34B0BCB5U
        _k256[52] = 0x391C0CB3U
        _k256[53] = 0x4ED8AA4AU
        _k256[54] = 0x5B9CCA4FU
        _k256[55] = 0x682E6FF3U
        _k256[56] = 0x748F82EEU
        _k256[57] = 0x78A5636FU
        _k256[58] = 0x84C87814U
        _k256[59] = 0x8CC70208U
        _k256[60] = 0x90BEFFFAU
        _k256[61] = 0xA4506CEBU
        _k256[62] = 0xBEF9A3F7U
        _k256[63] = 0xC67178F2U

        _k512[0] = 0x428A2F98D728AE22UL
        _k512[1] = 0x7137449123EF65CDUL
        _k512[2] = 0xB5C0FBCFEC4D3B2FUL
        _k512[3] = 0xE9B5DBA58189DBBCUL
        _k512[4] = 0x3956C25BF348B538UL
        _k512[5] = 0x59F111F1B605D019UL
        _k512[6] = 0x923F82A4AF194F9BUL
        _k512[7] = 0xAB1C5ED5DA6D8118UL
        _k512[8] = 0xD807AA98A3030242UL
        _k512[9] = 0x12835B0145706FBEUL
        _k512[10] = 0x243185BE4EE4B28CUL
        _k512[11] = 0x550C7DC3D5FFB4E2UL
        _k512[12] = 0x72BE5D74F27B896FUL
        _k512[13] = 0x80DEB1FE3B1696B1UL
        _k512[14] = 0x9BDC06A725C71235UL
        _k512[15] = 0xC19BF174CF692694UL
        _k512[16] = 0xE49B69C19EF14AD2UL
        _k512[17] = 0xEFBE4786384F25E3UL
        _k512[18] = 0x0FC19DC68B8CD5B5UL
        _k512[19] = 0x240CA1CC77AC9C65UL
        _k512[20] = 0x2DE92C6F592B0275UL
        _k512[21] = 0x4A7484AA6EA6E483UL
        _k512[22] = 0x5CB0A9DCBD41FBD4UL
        _k512[23] = 0x76F988DA831153B5UL
        _k512[24] = 0x983E5152EE66DFABUL
        _k512[25] = 0xA831C66D2DB43210UL
        _k512[26] = 0xB00327C898FB213FUL
        _k512[27] = 0xBF597FC7BEEF0EE4UL
        _k512[28] = 0xC6E00BF33DA88FC2UL
        _k512[29] = 0xD5A79147930AA725UL
        _k512[30] = 0x06CA6351E003826FUL
        _k512[31] = 0x142929670A0E6E70UL
        _k512[32] = 0x27B70A8546D22FFCUL
        _k512[33] = 0x2E1B21385C26C926UL
        _k512[34] = 0x4D2C6DFC5AC42AEDUL
        _k512[35] = 0x53380D139D95B3DFUL
        _k512[36] = 0x650A73548BAF63DEUL
        _k512[37] = 0x766A0ABB3C77B2A8UL
        _k512[38] = 0x81C2C92E47EDAEE6UL
        _k512[39] = 0x92722C851482353BUL
        _k512[40] = 0xA2BFE8A14CF10364UL
        _k512[41] = 0xA81A664BBC423001UL
        _k512[42] = 0xC24B8B70D0F89791UL
        _k512[43] = 0xC76C51A30654BE30UL
        _k512[44] = 0xD192E819D6EF5218UL
        _k512[45] = 0xD69906245565A910UL
        _k512[46] = 0xF40E35855771202AUL
        _k512[47] = 0x106AA07032BBD1B8UL
        _k512[48] = 0x19A4C116B8D2D0C8UL
        _k512[49] = 0x1E376C085141AB53UL
        _k512[50] = 0x2748774CDF8EEB99UL
        _k512[51] = 0x34B0BCB5E19B48A8UL
        _k512[52] = 0x391C0CB3C5C95A63UL
        _k512[53] = 0x4ED8AA4AE3418ACBUL
        _k512[54] = 0x5B9CCA4F7763E373UL
        _k512[55] = 0x682E6FF3D6B2B8A3UL
        _k512[56] = 0x748F82EE5DEFB2FCUL
        _k512[57] = 0x78A5636F43172F60UL
        _k512[58] = 0x84C87814A1F0AB72UL
        _k512[59] = 0x8CC702081A6439ECUL
        _k512[60] = 0x90BEFFFA23631E28UL
        _k512[61] = 0xA4506CEBDE82BDE9UL
        _k512[62] = 0xBEF9A3F7B2C67915UL
        _k512[63] = 0xC67178F2E372532BUL
        _k512[64] = 0xCA273ECEEA26619CUL
        _k512[65] = 0xD186B8C721C0C207UL
        _k512[66] = 0xEADA7DD6CDE0EB1EUL
        _k512[67] = 0xF57D4F7FEE6ED178UL
        _k512[68] = 0x06F067AA72176FBAUL
        _k512[69] = 0x0A637DC5A2C898A6UL
        _k512[70] = 0x113F9804BEF90DAEUL
        _k512[71] = 0x1B710B35131C471BUL
        _k512[72] = 0x28DB77F523047D84UL
        _k512[73] = 0x32CAAB7B40C72493UL
        _k512[74] = 0x3C9EBE0A15C9BEBCUL
        _k512[75] = 0x431D67C49C100D4CUL
        _k512[76] = 0x4CC5D4BECB3E42B6UL
        _k512[77] = 0x597F299CFC657E2AUL
        _k512[78] = 0x5FCB6FAB3AD6FAECUL
        _k512[79] = 0x6C44198C4A475817UL

        var z int32 = 0
        while z < 32 {
            _zeroSalt[z] = 0U
            z = z + 1
        }
        _tablesReady = true
    }

    /// Resets the incremental TLS SHA-256 transcript hasher to the FIPS 180-4 initial vector.
    public func TranscriptInit() void {
        EnsureTables()
        _trState[0] = 0x6A09E667U
        _trState[1] = 0xBB67AE85U
        _trState[2] = 0x3C6EF372U
        _trState[3] = 0xA54FF53AU
        _trState[4] = 0x510E527FU
        _trState[5] = 0x9B05688CU
        _trState[6] = 0x1F83D9ABU
        _trState[7] = 0x5BE0CD19U
        _trBufLen = 0U
        _trTotalBytes = 0UL
    }

    /// Feeds <paramref name="len"/> bytes from mapped memory at <paramref name="addr"/> into the incremental SHA-256 transcript.
    /// @param addr Mapped readable virtual address.
    /// @param len Byte length to absorb.
    public func TranscriptUpdateAddr(addr uint64, len uint32) void {
        var i uint32 = 0U
        while i < len {
            _trBuf[int32(_trBufLen)] = SipAbi.ReadU8(addr + uint64(i))
            _trBufLen = _trBufLen + 1U
            _trTotalBytes = _trTotalBytes + 1UL
            if _trBufLen == 64U {
                CompressSha256Array(_trState, _trBuf, 0)
                _trBufLen = 0U
            }
            i = i + 1U
        }
    }

    /// Feeds <paramref name="len"/> bytes from <paramref name="buf"/> into the incremental SHA-256 transcript.
    /// @param buf Source byte array.
    /// @param off Starting offset inside <paramref name="buf"/>.
    /// @param len Byte length to absorb.
    public func TranscriptUpdateArray(buf[]uint8, off int32, len int32) void {
        var i int32 = 0
        while i < len {
            _trBuf[int32(_trBufLen)] = buf[off + i]
            _trBufLen = _trBufLen + 1U
            _trTotalBytes = _trTotalBytes + 1UL
            if _trBufLen == 64U {
                CompressSha256Array(_trState, _trBuf, 0)
                _trBufLen = 0U
            }
            i = i + 1
        }
    }

    /// Snapshots the current incremental SHA-256 transcript digest into <paramref name="outDigest"/> without mutating the running transcript state.
    /// @param outDigest 32-byte destination array.
    public func TranscriptSnapshot(outDigest[]uint8) void {
        var i int32 = 0
        while i < 8 {
            _snapSt[i] = _trState[i]
            i = i + 1
        }
        var p int32 = 0
        while p < 64 {
            _padBlock[p] = 0U
            p = p + 1
        }
        var b int32 = 0
        while b < int32(_trBufLen) {
            _padBlock[b] = _trBuf[b]
            b = b + 1
        }
        _padBlock[int32(_trBufLen)] = 0x80U
        if _trBufLen >= 56U {
            CompressSha256Array(_snapSt, _padBlock, 0)
            p = 0
            while p < 64 {
                _padBlock[p] = 0U
                p = p + 1
            }
        }
        let bitLen = _trTotalBytes * 8UL
        WriteBe64Array(_padBlock, 56, bitLen)
        CompressSha256Array(_snapSt, _padBlock, 0)
        WriteDigest256Array(_snapSt, outDigest)
    }

    /// Computes SHA-256 over <paramref name="len"/> bytes in <paramref name="msg"/> into <paramref name="outDigest"/> (32 bytes).
    /// @param msg Source byte array.
    /// @param off Starting offset inside <paramref name="msg"/>.
    /// @param len Byte length to hash.
    /// @param outDigest 32-byte destination array.
    public func Sha256Array(msg[]uint8, off int32, len int32, outDigest[]uint8) void {
        EnsureTables()
        InitSha256State(_sha256ArrSt)
        var pos int32 = 0
        while (pos + 64) <= len {
            CompressSha256Array(_sha256ArrSt, msg, off + pos)
            pos = pos + 64
        }
        let rem = len - pos
        var i int32 = 0
        while i < 64 {
            _padBlock[i] = 0U
            i = i + 1
        }
        i = 0
        while i < rem {
            _padBlock[i] = msg[off + pos + i]
            i = i + 1
        }
        _padBlock[rem] = 0x80U
        if rem >= 56 {
            CompressSha256Array(_sha256ArrSt, _padBlock, 0)
            i = 0
            while i < 64 {
                _padBlock[i] = 0U
                i = i + 1
            }
        }
        WriteBe64Array(_padBlock, 56, uint64(len) * 8UL)
        CompressSha256Array(_sha256ArrSt, _padBlock, 0)
        WriteDigest256Array(_sha256ArrSt, outDigest)
    }

    /// Computes SHA-256 over <paramref name="len"/> bytes at mapped virtual address <paramref name="addr"/> into <paramref name="outDigest"/> (32 bytes).
    /// @param addr Mapped readable virtual address.
    /// @param len Exact byte length to hash.
    /// @param outDigest 32-byte destination array.
    public func Sha256Addr(addr uint64, len uint32, outDigest[]uint8) void {
        EnsureTables()
        InitSha256State(_sha256AddrSt)
        var pos uint32 = 0U
        while (pos + 64U) <= len {
            var j int32 = 0
            while j < 64 {
                _padBlock[j] = SipAbi.ReadU8(addr + uint64(pos) + uint64(j))
                j = j + 1
            }
            CompressSha256Array(_sha256AddrSt, _padBlock, 0)
            pos = pos + 64U
        }
        let rem = int32(len - pos)
        var i int32 = 0
        while i < 64 {
            _padBlock[i] = 0U
            i = i + 1
        }
        i = 0
        while i < rem {
            _padBlock[i] = SipAbi.ReadU8(addr + uint64(pos) + uint64(i))
            i = i + 1
        }
        _padBlock[rem] = 0x80U
        if rem >= 56 {
            CompressSha256Array(_sha256AddrSt, _padBlock, 0)
            i = 0
            while i < 64 {
                _padBlock[i] = 0U
                i = i + 1
            }
        }
        WriteBe64Array(_padBlock, 56, uint64(len) * 8UL)
        CompressSha256Array(_sha256AddrSt, _padBlock, 0)
        WriteDigest256Array(_sha256AddrSt, outDigest)
    }

    /// Computes SHA-256 over two contiguous byte arrays <paramref name="part1"/> and <paramref name="part2"/> into <paramref name="outDigest"/> (32 bytes).
    /// @param part1 First source byte array.
    /// @param len1 Byte length of <paramref name="part1"/>.
    /// @param part2 Second source byte array.
    /// @param len2 Byte length of <paramref name="part2"/>.
    /// @param outDigest 32-byte destination array.
    public func Sha256TwoParts(part1[]uint8, len1 int32, part2[]uint8, len2 int32, outDigest[]uint8) void {
        EnsureTables()
        InitSha256State(_sha256ArrSt)
        var bufLen int32 = 0
        var i int32 = 0
        while i < len1 {
            _padBlock[bufLen] = part1[i]
            bufLen = bufLen + 1
            if bufLen == 64 {
                CompressSha256Array(_sha256ArrSt, _padBlock, 0)
                bufLen = 0
            }
            i = i + 1
        }
        i = 0
        while i < len2 {
            _padBlock[bufLen] = part2[i]
            bufLen = bufLen + 1
            if bufLen == 64 {
                CompressSha256Array(_sha256ArrSt, _padBlock, 0)
                bufLen = 0
            }
            i = i + 1
        }
        var p = bufLen
        while p < 64 {
            _padBlock[p] = 0U
            p = p + 1
        }
        _padBlock[bufLen] = 0x80U
        if bufLen >= 56 {
            CompressSha256Array(_sha256ArrSt, _padBlock, 0)
            p = 0
            while p < 64 {
                _padBlock[p] = 0U
                p = p + 1
            }
        }
        WriteBe64Array(_padBlock, 56, uint64(len1 + len2) * 8UL)
        CompressSha256Array(_sha256ArrSt, _padBlock, 0)
        WriteDigest256Array(_sha256ArrSt, outDigest)
    }

    /// Computes SHA-384 over <paramref name="len"/> bytes at mapped virtual address <paramref name="addr"/> into <paramref name="outDigest"/> (48 bytes).
    /// @param addr Mapped readable virtual address.
    /// @param len Exact byte length to hash.
    /// @param outDigest 48-byte destination array.
    public func Sha384Addr(addr uint64, len uint32, outDigest[]uint8) void {
        EnsureTables()
        InitSha384State(_sha512St)
        var bufLen int32 = 0
        var pos uint32 = 0U
        while pos < len {
            _padBlock[bufLen] = SipAbi.ReadU8(addr + uint64(pos))
            bufLen = bufLen + 1
            pos = pos + 1U
            if bufLen == 128 {
                CompressSha512Array(_sha512St, _padBlock, 0)
                bufLen = 0
            }
        }
        FinalizeSha384State(_sha512St, bufLen, uint64(len), outDigest)
    }

    /// Computes SHA-384 over two byte arrays <paramref name="part1"/> and <paramref name="part2"/> into <paramref name="outDigest"/> (48 bytes).
    /// @param part1 First source byte array.
    /// @param len1 Byte length of <paramref name="part1"/>.
    /// @param part2 Second source byte array.
    /// @param len2 Byte length of <paramref name="part2"/>.
    /// @param outDigest 48-byte destination array.
    public func Sha384TwoParts(part1[]uint8, len1 int32, part2[]uint8, len2 int32, outDigest[]uint8) void {
        EnsureTables()
        InitSha384State(_sha512St)
        var bufLen int32 = 0
        var i int32 = 0
        while i < len1 {
            _padBlock[bufLen] = part1[i]
            bufLen = bufLen + 1
            if bufLen == 128 {
                CompressSha512Array(_sha512St, _padBlock, 0)
                bufLen = 0
            }
            i = i + 1
        }
        i = 0
        while i < len2 {
            _padBlock[bufLen] = part2[i]
            bufLen = bufLen + 1
            if bufLen == 128 {
                CompressSha512Array(_sha512St, _padBlock, 0)
                bufLen = 0
            }
            i = i + 1
        }
        FinalizeSha384State(_sha512St, bufLen, uint64(len1 + len2), outDigest)
    }

    /// Initializes a 64-bit state array with the FIPS 180-4 SHA-384 initial vector.
    /// @param st 8-word SHA-384 state array.
    private func InitSha384State(st[]uint64) void {
        st[0] = 0xCBBB9D5DC1059ED8UL
        st[1] = 0x629A292A367CD507UL
        st[2] = 0x9159015A3070DD17UL
        st[3] = 0x152FECD8F70E5939UL
        st[4] = 0x67332667FFC00B31UL
        st[5] = 0x8EB44A8768581511UL
        st[6] = 0xDB0C2E0D64F98FA7UL
        st[7] = 0x47B5481DBEFA4FA4UL
    }

    /// Finalizes a streaming SHA-384 state into a 48-byte big-endian digest.
    /// @param st 8-word SHA-384 state array.
    /// @param bufLen Number of buffered bytes in <see cref="_padBlock"/>.
    /// @param totalBytes Cumulative input message length in bytes.
    /// @param outDigest 48-byte destination array.
    private func FinalizeSha384State(st[]uint64, bufLen int32, totalBytes uint64, outDigest[]uint8) void {
        var p = bufLen
        while p < 128 {
            _padBlock[p] = 0U
            p = p + 1
        }
        _padBlock[bufLen] = 0x80U
        if bufLen >= 112 {
            CompressSha512Array(st, _padBlock, 0)
            p = 0
            while p < 128 {
                _padBlock[p] = 0U
                p = p + 1
            }
        }
        WriteBe64Array(_padBlock, 112, totalBytes >> 61)
        WriteBe64Array(_padBlock, 120, totalBytes << 3)
        CompressSha512Array(st, _padBlock, 0)
        var i int32 = 0
        while i < 6 {
            WriteBe64Array(outDigest, i * 8, st[i])
            i = i + 1
        }
    }

    /// Computes SHA-384 over <paramref name="len"/> bytes in <paramref name="msg"/> into <paramref name="outDigest"/> (48 bytes).
    /// @param msg Source byte array.
    /// @param off Starting offset inside <paramref name="msg"/>.
    /// @param len Byte length to hash.
    /// @param outDigest 48-byte destination array.
    public func Sha384Array(msg[]uint8, off int32, len int32, outDigest[]uint8) void {
        EnsureTables()
        _sha512St[0] = 0xCBBB9D5DC1059ED8UL
        _sha512St[1] = 0x629A292A367CD507UL
        _sha512St[2] = 0x9159015A3070DD17UL
        _sha512St[3] = 0x152FECD8F70E5939UL
        _sha512St[4] = 0x67332667FFC00B31UL
        _sha512St[5] = 0x8EB44A8768581511UL
        _sha512St[6] = 0xDB0C2E0D64F98FA7UL
        _sha512St[7] = 0x47B5481DBEFA4FA4UL
        HashSha512Core(_sha512St, msg, off, len)
        var i int32 = 0
        while i < 6 {
            WriteBe64Array(outDigest, i * 8, _sha512St[i])
            i = i + 1
        }
    }

    /// Computes SHA-512 over <paramref name="len"/> bytes in <paramref name="msg"/> into <paramref name="outDigest"/> (64 bytes).
    /// @param msg Source byte array.
    /// @param off Starting offset inside <paramref name="msg"/>.
    /// @param len Byte length to hash.
    /// @param outDigest 64-byte destination array.
    public func Sha512Array(msg[]uint8, off int32, len int32, outDigest[]uint8) void {
        EnsureTables()
        InitSha512State(_sha512St)
        HashSha512Core(_sha512St, msg, off, len)
        var i int32 = 0
        while i < 8 {
            WriteBe64Array(outDigest, i * 8, _sha512St[i])
            i = i + 1
        }
    }

    /// Computes SHA-512 over a 64-byte prefix (<paramref name="prefix"/>) followed by <paramref name="len"/> bytes at mapped virtual address <paramref name="addr"/> (used by Ed25519 verification).
    /// @param prefix64 64-byte prefix array (R || A).
    /// @param addr Mapped readable virtual address of the message bytes.
    /// @param len Exact byte length of the message at <paramref name="addr"/>.
    /// @param outDigest 64-byte destination array.
    public func Sha512Prefix64AndAddr(prefix64[]uint8, addr uint64, len uint32, outDigest[]uint8) void {
        EnsureTables()
        InitSha512State(_sha512St)
        var bufLen int32 = 64
        var i int32 = 0
        while i < 64 {
            _padBlock[i] = prefix64[i]
            i = i + 1
        }
        var pos uint32 = 0U
        while pos < len {
            _padBlock[bufLen] = SipAbi.ReadU8(addr + uint64(pos))
            bufLen = bufLen + 1
            pos = pos + 1U
            if bufLen == 128 {
                CompressSha512Array(_sha512St, _padBlock, 0)
                bufLen = 0
            }
        }
        FinalizeSha512State(_sha512St, bufLen, uint64(len) + 64UL, outDigest)
    }

    /// Computes SHA-512 over a 64-byte prefix (<paramref name="prefix64"/>), a second array (<paramref name="part1"/>), and a third array (<paramref name="part2"/>).
    /// @param prefix64 64-byte prefix array (R || A).
    /// @param part1 First message array.
    /// @param len1 Byte length of <paramref name="part1"/>.
    /// @param part2 Second message array.
    /// @param len2 Byte length of <paramref name="part2"/>.
    /// @param outDigest 64-byte destination array.
    public func Sha512ThreeParts(
        prefix64[]uint8,
        part1[]uint8,
        len1 int32,
        part2[]uint8,
        len2 int32,
        outDigest[]uint8
    ) void {
        EnsureTables()
        InitSha512State(_sha512St)
        var bufLen int32 = 0
        var i int32 = 0
        while i < 64 {
            _padBlock[bufLen] = prefix64[i]
            bufLen = bufLen + 1
            i = i + 1
        }
        i = 0
        while i < len1 {
            _padBlock[bufLen] = part1[i]
            bufLen = bufLen + 1
            if bufLen == 128 {
                CompressSha512Array(_sha512St, _padBlock, 0)
                bufLen = 0
            }
            i = i + 1
        }
        i = 0
        while i < len2 {
            _padBlock[bufLen] = part2[i]
            bufLen = bufLen + 1
            if bufLen == 128 {
                CompressSha512Array(_sha512St, _padBlock, 0)
                bufLen = 0
            }
            i = i + 1
        }
        FinalizeSha512State(_sha512St, bufLen, uint64(64 + len1 + len2), outDigest)
    }

    /// Computes RFC 2104 HMAC-SHA256 over <paramref name="data"/> using <paramref name="key"/> into <paramref name="outMac"/> (32 bytes).
    /// @param key Key byte array.
    /// @param keyLen Byte length of key.
    /// @param data Input data byte array.
    /// @param dataOff Starting offset inside <paramref name="data"/>.
    /// @param dataLen Byte length of input data.
    /// @param outMac 32-byte destination array.
    public func HmacSha256(key[]uint8, keyLen int32, data[]uint8, dataOff int32, dataLen int32, outMac[]uint8) void {
        EnsureTables()
        var i int32 = 0
        while i < 64 {
            _hmacKeyBlock[i] = 0U
            i = i + 1
        }
        if keyLen > 64 {
            Sha256Array(key, 0, keyLen, _hmacInnerHash)
            i = 0
            while i < 32 {
                _hmacKeyBlock[i] = _hmacInnerHash[i]
                i = i + 1
            }
        } else {
            i = 0
            while i < keyLen {
                _hmacKeyBlock[i] = key[i]
                i = i + 1
            }
        }
        i = 0
        while i < 64 {
            _hmacIpad[i] = uint8(uint32(_hmacKeyBlock[i]) ^ 0x36U)
            _hmacOpad[i] = uint8(uint32(_hmacKeyBlock[i]) ^ 0x5CU)
            i = i + 1
        }

        InitSha256State(_hmacStIn)
        CompressSha256Array(_hmacStIn, _hmacIpad, 0)
        var pos int32 = 0
        while (pos + 64) <= dataLen {
            CompressSha256Array(_hmacStIn, data, dataOff + pos)
            pos = pos + 64
        }
        let rem = dataLen - pos
        i = 0
        while i < 64 {
            _padBlock[i] = 0U
            i = i + 1
        }
        i = 0
        while i < rem {
            _padBlock[i] = data[dataOff + pos + i]
            i = i + 1
        }
        _padBlock[rem] = 0x80U
        if rem >= 56 {
            CompressSha256Array(_hmacStIn, _padBlock, 0)
            i = 0
            while i < 64 {
                _padBlock[i] = 0U
                i = i + 1
            }
        }
        WriteBe64Array(_padBlock, 56, uint64(64 + dataLen) * 8UL)
        CompressSha256Array(_hmacStIn, _padBlock, 0)
        WriteDigest256Array(_hmacStIn, _hmacInnerHash)

        InitSha256State(_hmacStOut)
        CompressSha256Array(_hmacStOut, _hmacOpad, 0)
        i = 0
        while i < 64 {
            _padBlock[i] = 0U
            i = i + 1
        }
        i = 0
        while i < 32 {
            _padBlock[i] = _hmacInnerHash[i]
            i = i + 1
        }
        _padBlock[32] = 0x80U
        WriteBe64Array(_padBlock, 56, 768UL)
        CompressSha256Array(_hmacStOut, _padBlock, 0)
        WriteDigest256Array(_hmacStOut, outMac)
    }

    /// Computes RFC 5869 HKDF-Extract(salt, ikm) using HMAC-SHA256.
    /// @param salt Salt byte array (ignored when <paramref name="saltLen"/> == 0).
    /// @param saltLen Salt byte length (0 uses 32 zero bytes).
    /// @param ikm Input keying material array.
    /// @param ikmLen Input keying material byte length.
    /// @param outPrk 32-byte pseudorandom key output array.
    public func HkdfExtractSha256(salt[]uint8, saltLen int32, ikm[]uint8, ikmLen int32, outPrk[]uint8) void {
        EnsureTables()
        if saltLen == 0 {
            HmacSha256(_zeroSalt, 32, ikm, 0, ikmLen, outPrk)
        } else {
            HmacSha256(salt, saltLen, ikm, 0, ikmLen, outPrk)
        }
    }

    /// Computes RFC 5869 HKDF-Expand(prk, info, outLen) using HMAC-SHA256 for outputs up to 64 bytes.
    /// @param prk 32-byte pseudorandom key.
    /// @param info Context info array.
    /// @param infoLen Byte length of <paramref name="info"/> (0..128).
    /// @param outBuf Destination output keying material array.
    /// @param outLen Required output byte length (1..64).
    public func HkdfExpandSha256(prk[]uint8, info[]uint8, infoLen int32, outBuf[]uint8, outLen int32) void {
        EnsureTables()
        var produced int32 = 0
        var counter uint8 = 1U
        while produced < outLen {
            var stepLen int32 = 0
            if counter > 1U {
                var p int32 = 0
                while p < 32 {
                    _hkdfStep[stepLen] = _hkdfPrev[p]
                    stepLen = stepLen + 1
                    p = p + 1
                }
            }
            var k int32 = 0
            while k < infoLen {
                _hkdfStep[stepLen] = info[k]
                stepLen = stepLen + 1
                k = k + 1
            }
            _hkdfStep[stepLen] = counter
            stepLen = stepLen + 1
            HmacSha256(prk, 32, _hkdfStep, 0, stepLen, _hkdfPrev)
            var c int32 = 0
            while c < 32 && produced < outLen {
                outBuf[produced] = _hkdfPrev[c]
                produced = produced + 1
                c = c + 1
            }
            counter = uint8(uint32(counter) + 1U)
        }
    }

    /// Computes RFC 8446 Section 7.1 HKDF-Expand-Label(Secret, Label, Context, Length) using SHA-256.
    /// @param secret 32-byte TLS 1.3 secret.
    /// @param label ASCII label bytes without the "tls13 " prefix.
    /// @param labelLen Exact byte length of <paramref name="label"/>.
    /// @param context Transcript hash or empty context array.
    /// @param contextLen Byte length of <paramref name="context"/> (0 or 32).
    /// @param outBuf Destination output array.
    /// @param outLen Required output byte length (1..64).
    public func HkdfExpandLabelSha256(
        secret[]uint8,
        label[]uint8,
        labelLen int32,
        context[]uint8,
        contextLen int32,
        outBuf[]uint8,
        outLen int32
    ) void {
        _hkdfInfo[0] = uint8((outLen >> 8) & 0xFF)
        _hkdfInfo[1] = uint8(outLen & 0xFF)
        _hkdfInfo[2] = uint8(6 + labelLen)
        _hkdfInfo[3] = 0x74U
        _hkdfInfo[4] = 0x6CU
        _hkdfInfo[5] = 0x73U
        _hkdfInfo[6] = 0x31U
        _hkdfInfo[7] = 0x33U
        _hkdfInfo[8] = 0x20U
        var pos int32 = 9
        var i int32 = 0
        while i < labelLen {
            _hkdfInfo[pos] = label[i]
            pos = pos + 1
            i = i + 1
        }
        _hkdfInfo[pos] = uint8(contextLen)
        pos = pos + 1
        i = 0
        while i < contextLen {
            _hkdfInfo[pos] = context[i]
            pos = pos + 1
            i = i + 1
        }
        HkdfExpandSha256(secret, _hkdfInfo, pos, outBuf, outLen)
    }

    /// Performs a constant-time byte equality comparison over <paramref name="len"/> bytes of two arrays.
    /// @param a First byte array.
    /// @param b Second byte array.
    /// @param len Number of bytes to compare.
    /// @returns True when every byte matches.
    public func ConstantTimeEquals(a[]uint8, b[]uint8, len int32) bool {
        var diff uint32 = 0U
        var i int32 = 0
        while i < len {
            diff = diff | (uint32(a[i]) ^ uint32(b[i]))
            i = i + 1
        }
        return diff == 0U
    }

    /// Initializes an 8-word SHA-256 state array to the FIPS 180-4 IV.
    /// @param st 8-word state array.
    private func InitSha256State(st[]uint32) void {
        st[0] = 0x6A09E667U
        st[1] = 0xBB67AE85U
        st[2] = 0x3C6EF372U
        st[3] = 0xA54FF53AU
        st[4] = 0x510E527FU
        st[5] = 0x9B05688CU
        st[6] = 0x1F83D9ABU
        st[7] = 0x5BE0CD19U
    }

    /// Initializes an 8-word SHA-512 state array to the FIPS 180-4 IV.
    /// @param st 8-word state array.
    private func InitSha512State(st[]uint64) void {
        st[0] = 0x6A09E667F3BCC908UL
        st[1] = 0xBB67AE8584CAA73BUL
        st[2] = 0x3C6EF372FE94F82BUL
        st[3] = 0xA54FF53A5F1D36F1UL
        st[4] = 0x510E527FADE682D1UL
        st[5] = 0x9B05688C2B3E6C1FUL
        st[6] = 0x1F83D9ABFB41BD6BUL
        st[7] = 0x5BE0CD19137E2179UL
    }

    /// Compresses one 64-byte block into SHA-256 state <paramref name="st"/>.
    /// @param st 8-word SHA-256 state array.
    /// @param block Source byte array.
    /// @param off Starting offset of the 64-byte block.
    private func CompressSha256Array(st[]uint32, block[]uint8, off int32) void {
        var i int32 = 0
        while i < 16 {
            let p = off + (i * 4)
            _w256[i] = (uint32(block[p]) << 24) |
            (uint32(block[p + 1]) << 16) |
            (uint32(block[p + 2]) << 8) |
            uint32(block[p + 3])
            i = i + 1
        }
        while i < 64 {
            let w15 = _w256[i - 15]
            let w2 = _w256[i - 2]
            let s0 = Rotr32(w15, 7) ^ Rotr32(w15, 18) ^ (w15 >> 3)
            let s1 = Rotr32(w2, 17) ^ Rotr32(w2, 19) ^ (w2 >> 10)
            _w256[i] = _w256[i - 16] + s0 + _w256[i - 7] + s1
            i = i + 1
        }
        var a = st[0]
        var b = st[1]
        var c = st[2]
        var d = st[3]
        var e = st[4]
        var f = st[5]
        var g = st[6]
        var h = st[7]
        i = 0
        while i < 64 {
            let S1 = Rotr32(e, 6) ^ Rotr32(e, 11) ^ Rotr32(e, 25)
            let ch = (e & f) ^ ((~e) & g)
            let t1 = h + S1 + ch + _k256[i] + _w256[i]
            let S0 = Rotr32(a, 2) ^ Rotr32(a, 13) ^ Rotr32(a, 22)
            let maj = (a & b) ^ (a & c) ^ (b & c)
            let t2 = S0 + maj
            h = g
            g = f
            f = e
            e = d + t1
            d = c
            c = b
            b = a
            a = t1 + t2
            i = i + 1
        }
        st[0] = st[0] + a
        st[1] = st[1] + b
        st[2] = st[2] + c
        st[3] = st[3] + d
        st[4] = st[4] + e
        st[5] = st[5] + f
        st[6] = st[6] + g
        st[7] = st[7] + h
    }

    /// Absorbs and pads a byte slice into a SHA-512/SHA-384 state array.
    /// @param st 8-word 64-bit hash state.
    /// @param msg Source byte array.
    /// @param off Starting offset inside <paramref name="msg"/>.
    /// @param len Byte length to hash.
    private func HashSha512Core(st[]uint64, msg[]uint8, off int32, len int32) void {
        var pos int32 = 0
        while (pos + 128) <= len {
            CompressSha512Array(st, msg, off + pos)
            pos = pos + 128
        }
        let rem = len - pos
        var i int32 = 0
        while i < 128 {
            _padBlock[i] = 0U
            i = i + 1
        }
        i = 0
        while i < rem {
            _padBlock[i] = msg[off + pos + i]
            i = i + 1
        }
        _padBlock[rem] = 0x80U
        if rem >= 112 {
            CompressSha512Array(st, _padBlock, 0)
            i = 0
            while i < 128 {
                _padBlock[i] = 0U
                i = i + 1
            }
        }
        WriteBe64Array(_padBlock, 112, 0UL)
        WriteBe64Array(_padBlock, 120, uint64(len) * 8UL)
        CompressSha512Array(st, _padBlock, 0)
    }

    /// Pads and finalizes a streaming SHA-512 block buffered in <see cref="_padBlock"/> and writes the 64-byte digest.
    /// @param st 8-word SHA-512 state.
    /// @param bufLen Number of valid tail bytes in <see cref="_padBlock"/> (0..127).
    /// @param totalBytes Total message byte length absorbed.
    /// @param outDigest 64-byte destination array.
    private func FinalizeSha512State(st[]uint64, bufLen int32, totalBytes uint64, outDigest[]uint8) void {
        var i = bufLen
        while i < 128 {
            _padBlock[i] = 0U
            i = i + 1
        }
        _padBlock[bufLen] = 0x80U
        if bufLen >= 112 {
            CompressSha512Array(st, _padBlock, 0)
            i = 0
            while i < 128 {
                _padBlock[i] = 0U
                i = i + 1
            }
        }
        WriteBe64Array(_padBlock, 112, 0UL)
        WriteBe64Array(_padBlock, 120, totalBytes * 8UL)
        CompressSha512Array(st, _padBlock, 0)
        i = 0
        while i < 8 {
            WriteBe64Array(outDigest, i * 8, st[i])
            i = i + 1
        }
    }

    /// Compresses one 128-byte block into SHA-512/SHA-384 state <paramref name="st"/>.
    /// @param st 8-word 64-bit hash state.
    /// @param block Source byte array.
    /// @param off Starting offset of the 128-byte block.
    private func CompressSha512Array(st[]uint64, block[]uint8, off int32) void {
        var i int32 = 0
        while i < 16 {
            let p = off + (i * 8)
            _w512[i] = (uint64(block[p]) << 56) |
            (uint64(block[p + 1]) << 48) |
            (uint64(block[p + 2]) << 40) |
            (uint64(block[p + 3]) << 32) |
            (uint64(block[p + 4]) << 24) |
            (uint64(block[p + 5]) << 16) |
            (uint64(block[p + 6]) << 8) |
            uint64(block[p + 7])
            i = i + 1
        }
        while i < 80 {
            let w15 = _w512[i - 15]
            let w2 = _w512[i - 2]
            let s0 = Rotr64(w15, 1) ^ Rotr64(w15, 8) ^ (w15 >> 7)
            let s1 = Rotr64(w2, 19) ^ Rotr64(w2, 61) ^ (w2 >> 6)
            _w512[i] = _w512[i - 16] + s0 + _w512[i - 7] + s1
            i = i + 1
        }
        var a = st[0]
        var b = st[1]
        var c = st[2]
        var d = st[3]
        var e = st[4]
        var f = st[5]
        var g = st[6]
        var h = st[7]
        i = 0
        while i < 80 {
            let S1 = Rotr64(e, 14) ^ Rotr64(e, 18) ^ Rotr64(e, 41)
            let ch = (e & f) ^ ((~e) & g)
            let t1 = h + S1 + ch + _k512[i] + _w512[i]
            let S0 = Rotr64(a, 28) ^ Rotr64(a, 34) ^ Rotr64(a, 39)
            let maj = (a & b) ^ (a & c) ^ (b & c)
            let t2 = S0 + maj
            h = g
            g = f
            f = e
            e = d + t1
            d = c
            c = b
            b = a
            a = t1 + t2
            i = i + 1
        }
        st[0] = st[0] + a
        st[1] = st[1] + b
        st[2] = st[2] + c
        st[3] = st[3] + d
        st[4] = st[4] + e
        st[5] = st[5] + f
        st[6] = st[6] + g
        st[7] = st[7] + h
    }

    /// Serializes an 8-word SHA-256 state in big-endian order into <paramref name="dst"/>.
    /// @param st 8-word SHA-256 state.
    /// @param dst 32-byte output array.
    private func WriteDigest256Array(st[]uint32, dst[]uint8) void {
        var i int32 = 0
        while i < 8 {
            let v = st[i]
            dst[i * 4 + 0] = uint8((v >> 24) & 0xFFU)
            dst[i * 4 + 1] = uint8((v >> 16) & 0xFFU)
            dst[i * 4 + 2] = uint8((v >> 8) & 0xFFU)
            dst[i * 4 + 3] = uint8(v & 0xFFU)
            i = i + 1
        }
    }

    /// Writes a 64-bit big-endian integer into <paramref name="dst"/> at <paramref name="off"/>.
    /// @param dst Destination byte array.
    /// @param off Byte offset inside <paramref name="dst"/>.
    /// @param val 64-bit integer value.
    private func WriteBe64Array(dst[]uint8, off int32, val uint64) void {
        dst[off + 0] = uint8((val >> 56) & 0xFFUL)
        dst[off + 1] = uint8((val >> 48) & 0xFFUL)
        dst[off + 2] = uint8((val >> 40) & 0xFFUL)
        dst[off + 3] = uint8((val >> 32) & 0xFFUL)
        dst[off + 4] = uint8((val >> 24) & 0xFFUL)
        dst[off + 5] = uint8((val >> 16) & 0xFFUL)
        dst[off + 6] = uint8((val >> 8) & 0xFFUL)
        dst[off + 7] = uint8(val & 0xFFUL)
    }

    /// Rotates a 32-bit unsigned integer right by <paramref name="bits"/> bits.
    /// @param v Input 32-bit value.
    /// @param bits Rotation amount (1..31).
    /// @returns Rotated 32-bit value.
    private func Rotr32(v uint32, bits int32) uint32 ->
    (v >> bits) | (v << (32 - bits))

    /// Rotates a 64-bit unsigned integer right by <paramref name="bits"/> bits.
    /// @param v Input 64-bit value.
    /// @param bits Rotation amount (1..63).
    /// @returns Rotated 64-bit value.
    private func Rotr64(v uint64, bits int32) uint64 ->
    (v >> bits) | (v << (64 - bits))
}
