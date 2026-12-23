package Basalt.Sip.Common

/// FIPS 180-4 SHA-256, SHA-512, and RFC 8032 Ed25519 key generation, signing, and strict verification for `.bpkg` bundles.
/// Ed25519 arithmetic follows TweetNaCl (public domain). See THIRD-PARTY-NOTICES.txt.
public shared class BpkgShaAndEd25519 {
    /// FIPS 180-4 SHA-256 round constants K[0..63].
    private var _k256[]uint32 = [64]uint32{}

    /// FIPS 180-4 SHA-512 round constants K[0..79].
    private var _k512[]uint64 = [80]uint64{}

    /// Reusable 64-word SHA-256 message schedule.
    private var _w256[]uint32 = [64]uint32{}

    /// Reusable 80-word SHA-512 message schedule.
    private var _w512[]uint64 = [80]uint64{}

    /// Reusable 128-byte final padding block for SHA-256 and SHA-512.
    private var _padBlock[]uint8 = [128]uint8{}

    /// Streaming SHA-256 8-word state.
    private var _s256[]uint32 = [8]uint32{}

    /// Streaming SHA-256 64-byte partial block buffer.
    private var _s256Buf[]uint8 = [64]uint8{}

    /// Streaming SHA-256 buffered byte count.
    private var _s256BufLen uint32 = 0U

    /// Streaming SHA-256 cumulative byte count.
    private var _s256Total uint64 = 0UL

    /// Constant d = -121665/121666 mod (2^255 - 19) in 16-limb radix-2^16 form.
    private var _feD[]int64 = [16]int64{}

    /// Constant 2*d mod (2^255 - 19) in 16-limb radix-2^16 form.
    private var _feD2[]int64 = [16]int64{}

    /// Ed25519 base point X coordinate in 16-limb form.
    private var _feBx[]int64 = [16]int64{}

    /// Ed25519 base point Y coordinate (4/5 mod p) in 16-limb form.
    private var _feBy[]int64 = [16]int64{}

    /// Constant sqrt(-1) = 2^((p-1)/4) mod p in 16-limb form.
    private var _feI[]int64 = [16]int64{}

    /// Constant 1 in 16-limb form.
    private var _feOne[]int64 = [16]int64{}

    /// Ed25519 group order L bytes in little-endian order.
    private var _orderL[]uint8 = [32]uint8{}

    /// Reusable 64-limb signed accumulator for Ed25519 modulo-L scalar reduction.
    private var _modX[]int64 = [64]int64{}

    /// Reusable 64-byte SHA-512 scratch digest buffer.
    private var _edHash[]uint8 = [64]uint8{}

    /// Reusable 64-byte SHA-512 seed expansion buffer.
    private var _edAz[]uint8 = [64]uint8{}

    /// Reusable 32-byte clamped secret scalar buffer.
    private var _edScalarA[]uint8 = [32]uint8{}

    /// Reusable 32-byte nonce scalar r buffer.
    private var _edScalarR[]uint8 = [32]uint8{}

    /// Reusable 32-byte challenge scalar k buffer.
    private var _edScalarK[]uint8 = [32]uint8{}

    /// Reusable 32-byte encoded public key buffer.
    private var _edPubTmp[]uint8 = [32]uint8{}

    /// Reusable 32-byte encoded R point buffer.
    private var _edRTmp[]uint8 = [32]uint8{}

    /// Reusable 32-byte encoded check point buffer.
    private var _edCheck[]uint8 = [32]uint8{}

    /// Reusable 2,176-byte staging buffer for Ed25519 SHA-512 hash inputs (prefix/R/A + message).
    private var _edMsgBuf[]uint8 = [2176]uint8{}

    /// Reusable extended point coordinates for scalar multiplication and point addition.
    private var _ptPx[]int64 = [16]int64{}

    /// Reusable extended point Y coordinate P.
    private var _ptPy[]int64 = [16]int64{}

    /// Reusable extended point Z coordinate P.
    private var _ptPz[]int64 = [16]int64{}

    /// Reusable extended point T coordinate P.
    private var _ptPt[]int64 = [16]int64{}

    /// Reusable extended point X coordinate Q.
    private var _ptQx[]int64 = [16]int64{}

    /// Reusable extended point Y coordinate Q.
    private var _ptQy[]int64 = [16]int64{}

    /// Reusable extended point Z coordinate Q.
    private var _ptQz[]int64 = [16]int64{}

    /// Reusable extended point T coordinate Q.
    private var _ptQt[]int64 = [16]int64{}

    /// Reusable extended point X coordinate R.
    private var _ptRx[]int64 = [16]int64{}

    /// Reusable extended point Y coordinate R.
    private var _ptRy[]int64 = [16]int64{}

    /// Reusable extended point Z coordinate R.
    private var _ptRz[]int64 = [16]int64{}

    /// Reusable extended point T coordinate R.
    private var _ptRt[]int64 = [16]int64{}

    /// Reusable field scratch register A.
    private var _fA[]int64 = [16]int64{}

    /// Reusable field scratch register B.
    private var _fB[]int64 = [16]int64{}

    /// Reusable field scratch register C.
    private var _fC[]int64 = [16]int64{}

    /// Reusable field scratch register D.
    private var _fD[]int64 = [16]int64{}

    /// Reusable field scratch register E.
    private var _fE[]int64 = [16]int64{}

    /// Reusable field scratch register F.
    private var _fF[]int64 = [16]int64{}

    /// Reusable field scratch register G.
    private var _fG[]int64 = [16]int64{}

    /// Reusable field scratch register H.
    private var _fH[]int64 = [16]int64{}

    /// Reusable field scratch register T.
    private var _fT[]int64 = [16]int64{}

    /// Reusable 31-limb multiplication workspace.
    private var _mulTmp[]int64 = [31]int64{}

    /// Reusable pack field workspace M.
    private var _packM[]int64 = [16]int64{}

    /// Reusable pack field workspace T.
    private var _packT[]int64 = [16]int64{}

    /// Reusable inversion workspace.
    private var _invC[]int64 = [16]int64{}

    /// Reusable 32-byte field comparison workspace A.
    private var _cmpA[]uint8 = [32]uint8{}

    /// Reusable 32-byte field comparison workspace B.
    private var _cmpB[]uint8 = [32]uint8{}

    /// True once SHA and Ed25519 constant tables are initialized.
    private var _ready bool = false

    /// Initializes all SHA-256, SHA-512, and Ed25519 constant tables and static workspaces before baseline audits.
    public func Prewarm() void {
        if _ready {
            return
        }
        InitShaTables()
        InitEdConstants()
        _ready = true
    }

    /// Compares two byte slices in constant time.
    /// @param a First byte array.
    /// @param aOff Starting offset in <paramref name="a"/>.
    /// @param b Second byte array.
    /// @param bOff Starting offset in <paramref name="b"/>.
    /// @param len Byte length to compare.
    /// @returns True when all <paramref name="len"/> bytes match.
    public func ConstantTimeEquals(a[]uint8, aOff int32, b[]uint8, bOff int32, len int32) bool {
        var diff uint32 = 0U
        var i int32 = 0
        while i < len {
            diff = diff | uint32(a[aOff + i] ^ b[bOff + i])
            i = i + 1
        }
        return diff == 0U
    }

    /// Resets the streaming SHA-256 context to the FIPS 180-4 initial hash vector.
    public func Sha256Reset() void {
        Prewarm()
        _s256[0] = 0x6A09E667U
        _s256[1] = 0xBB67AE85U
        _s256[2] = 0x3C6EF372U
        _s256[3] = 0xA54FF53AU
        _s256[4] = 0x510E527FU
        _s256[5] = 0x9B05688CU
        _s256[6] = 0x1F83D9ABU
        _s256[7] = 0x5BE0CD19U
        _s256BufLen = 0U
        _s256Total = 0UL
    }

    /// Feeds bytes from a managed array slice into the streaming SHA-256 context.
    /// @param src Source byte array.
    /// @param off Starting byte offset.
    /// @param len Number of bytes to absorb.
    public func Sha256UpdateArray(src[]uint8, off int32, len int32) void {
        var pos int32 = 0
        while pos < len {
            _s256Buf[int32(_s256BufLen)] = src[off + pos]
            _s256BufLen = _s256BufLen + 1U
            _s256Total = _s256Total + 1UL
            pos = pos + 1
            if _s256BufLen == 64U {
                Compress256Array(_s256, _s256Buf, 0)
                _s256BufLen = 0U
            }
        }
    }

    /// Feeds bytes from mapped Ring-3 virtual memory into the streaming SHA-256 context.
    /// @param baseAddr Mapped readable virtual base address.
    /// @param len Number of bytes to absorb.
    public func Sha256UpdateMem(baseAddr uint64, len uint64) void {
        var pos uint64 = 0UL
        if _s256BufLen > 0U {
            while pos < len && _s256BufLen < 64U {
                _s256Buf[int32(_s256BufLen)] = SipAbi.ReadU8(baseAddr + pos)
                _s256BufLen = _s256BufLen + 1U
                _s256Total = _s256Total + 1UL
                pos = pos + 1UL
            }
            if _s256BufLen == 64U {
                Compress256Array(_s256, _s256Buf, 0)
                _s256BufLen = 0U
            }
        }
        while (pos + 64UL) <= len {
            Compress256Mem(_s256, baseAddr + pos)
            _s256Total = _s256Total + 64UL
            pos = pos + 64UL
        }
        while pos < len {
            _s256Buf[int32(_s256BufLen)] = SipAbi.ReadU8(baseAddr + pos)
            _s256BufLen = _s256BufLen + 1U
            _s256Total = _s256Total + 1UL
            pos = pos + 1UL
        }
    }

    /// Finalizes the streaming SHA-256 context and writes the 32-byte digest into <paramref name="dst"/>.
    /// @param dst Destination byte array.
    /// @param dstOff Starting byte offset in <paramref name="dst"/>.
    public func Sha256Final(dst[]uint8, dstOff int32) void {
        var i int32 = 0
        while i < 128 {
            _padBlock[i] = 0U
            i = i + 1
        }
        let rem = int32(_s256BufLen)
        i = 0
        while i < rem {
            _padBlock[i] = _s256Buf[i]
            i = i + 1
        }
        _padBlock[rem] = 0x80U
        let totalBlocks = if rem < 56 {
            1
        } else {
            2
        }
        let bitLen = _s256Total << 3
        let lenOff = (totalBlocks * 64) - 8
        WriteBeU64(_padBlock, lenOff, bitLen)
        Compress256Array(_s256, _padBlock, 0)
        if totalBlocks == 2 {
            Compress256Array(_s256, _padBlock, 64)
        }
        i = 0
        while i < 8 {
            WriteBeU32(dst, dstOff + (i * 4), _s256[i])
            i = i + 1
        }
    }

    /// Computes SHA-256 over a byte array slice in one call.
    /// @param src Source byte array.
    /// @param off Starting offset in <paramref name="src"/>.
    /// @param len Byte length to hash.
    /// @param dst Destination byte array.
    /// @param dstOff Starting offset in <paramref name="dst"/>.
    public func Sha256Array(src[]uint8, off int32, len int32, dst[]uint8, dstOff int32) void {
        Sha256Reset()
        Sha256UpdateArray(src, off, len)
        Sha256Final(dst, dstOff)
    }

    /// Computes SHA-256 over a mapped virtual memory range in one call.
    /// @param baseAddr Mapped readable virtual base address.
    /// @param len Byte length to hash.
    /// @param dst Destination byte array.
    /// @param dstOff Starting offset in <paramref name="dst"/>.
    public func Sha256Mem(baseAddr uint64, len uint64, dst[]uint8, dstOff int32) void {
        Sha256Reset()
        Sha256UpdateMem(baseAddr, len)
        Sha256Final(dst, dstOff)
    }

    /// Computes FIPS 180-4 SHA-512 over a byte array slice into a 64-byte destination buffer.
    /// @param src Source byte array.
    /// @param off Starting offset in <paramref name="src"/>.
    /// @param len Byte length to hash.
    /// @param dst Destination byte array with at least 64 bytes from <paramref name="dstOff"/>.
    /// @param dstOff Starting offset in <paramref name="dst"/>.
    public func Sha512Array(src[]uint8, off int32, len int32, dst[]uint8, dstOff int32) void {
        Prewarm()
        var h0 uint64 = 0x6A09E667F3BCC908UL
        var h1 uint64 = 0xBB67AE8584CAA73BUL
        var h2 uint64 = 0x3C6EF372FE94F82BUL
        var h3 uint64 = 0xA54FF53A5F1D36F1UL
        var h4 uint64 = 0x510E527FADE682D1UL
        var h5 uint64 = 0x9B05688C2B3E6C1FUL
        var h6 uint64 = 0x1F83D9ABFB41BD6BUL
        var h7 uint64 = 0x5BE0CD19137E2179UL

        var pos int32 = 0
        while (pos + 128) <= len {
            Compress512Block(ref h0, ref h1, ref h2, ref h3, ref h4, ref h5, ref h6, ref h7, src, off + pos)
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
            _padBlock[i] = src[off + pos + i]
            i = i + 1
        }
        _padBlock[rem] = 0x80U
        if rem < 112 {
            WriteBeU64(_padBlock, 120, uint64(len) << 3)
            Compress512Block(ref h0, ref h1, ref h2, ref h3, ref h4, ref h5, ref h6, ref h7, _padBlock, 0)
        } else {
            Compress512Block(ref h0, ref h1, ref h2, ref h3, ref h4, ref h5, ref h6, ref h7, _padBlock, 0)
            i = 0
            while i < 128 {
                _padBlock[i] = 0U
                i = i + 1
            }
            WriteBeU64(_padBlock, 120, uint64(len) << 3)
            Compress512Block(ref h0, ref h1, ref h2, ref h3, ref h4, ref h5, ref h6, ref h7, _padBlock, 0)
        }

        WriteBeU64(dst, dstOff + 0, h0)
        WriteBeU64(dst, dstOff + 8, h1)
        WriteBeU64(dst, dstOff + 16, h2)
        WriteBeU64(dst, dstOff + 24, h3)
        WriteBeU64(dst, dstOff + 32, h4)
        WriteBeU64(dst, dstOff + 40, h5)
        WriteBeU64(dst, dstOff + 48, h6)
        WriteBeU64(dst, dstOff + 56, h7)
    }

    /// Derives the 32-byte RFC 8032 Ed25519 public key from a 32-byte private seed.
    /// @param seed Source 32-byte private seed array.
    /// @param seedOff Starting offset in <paramref name="seed"/>.
    /// @param outPub Destination 32-byte public key array.
    /// @param pubOff Starting offset in <paramref name="outPub"/>.
    public func Ed25519PublicFromSeed(seed[]uint8, seedOff int32, outPub[]uint8, pubOff int32) void {
        Prewarm()
        Sha512Array(seed, seedOff, 32, _edAz, 0)
        var i int32 = 0
        while i < 32 {
            _edScalarA[i] = _edAz[i]
            i = i + 1
        }
        _edScalarA[0] = _edScalarA[0] & 248U
        _edScalarA[31] = (_edScalarA[31] & 127U) | 64U
        ScalarMultBase(_ptPx, _ptPy, _ptPz, _ptPt, _edScalarA)
        PackPoint(_edPubTmp, _ptPx, _ptPy, _ptPz)
        i = 0
        while i < 32 {
            outPub[pubOff + i] = _edPubTmp[i]
            i = i + 1
        }
    }

    /// Signs a message of up to 2,112 bytes with a 32-byte RFC 8032 Ed25519 private seed.
    /// @param seed Source 32-byte private seed array.
    /// @param seedOff Starting offset in <paramref name="seed"/>.
    /// @param msg Message byte array.
    /// @param msgOff Starting offset in <paramref name="msg"/>.
    /// @param msgLen Message byte length (0..2112).
    /// @param outSig Destination 64-byte signature array.
    /// @param sigOff Starting offset in <paramref name="outSig"/>.
    /// @returns True when the signature was generated cleanly.
    public func Ed25519SignWithSeed(
        seed[]uint8,
        seedOff int32,
        msg[]uint8,
        msgOff int32,
        msgLen int32,
        outSig[]uint8,
        sigOff int32
    ) bool {
        Prewarm()
        if msgLen < 0 || msgLen > 2112 {
            return false
        }
        Sha512Array(seed, seedOff, 32, _edAz, 0)
        var i int32 = 0
        while i < 32 {
            _edScalarA[i] = _edAz[i]
            i = i + 1
        }
        _edScalarA[0] = _edScalarA[0] & 248U
        _edScalarA[31] = (_edScalarA[31] & 127U) | 64U

        ScalarMultBase(_ptPx, _ptPy, _ptPz, _ptPt, _edScalarA)
        PackPoint(_edPubTmp, _ptPx, _ptPy, _ptPz)

        i = 0
        while i < 32 {
            _edMsgBuf[i] = _edAz[32 + i]
            i = i + 1
        }
        i = 0
        while i < msgLen {
            _edMsgBuf[32 + i] = msg[msgOff + i]
            i = i + 1
        }
        Sha512Array(_edMsgBuf, 0, 32 + msgLen, _edHash, 0)
        ReduceModL64(_edScalarR, _edHash)

        ScalarMultBase(_ptPx, _ptPy, _ptPz, _ptPt, _edScalarR)
        PackPoint(_edRTmp, _ptPx, _ptPy, _ptPz)

        i = 0
        while i < 32 {
            _edMsgBuf[i] = _edRTmp[i]
            _edMsgBuf[32 + i] = _edPubTmp[i]
            i = i + 1
        }
        i = 0
        while i < msgLen {
            _edMsgBuf[64 + i] = msg[msgOff + i]
            i = i + 1
        }
        Sha512Array(_edMsgBuf, 0, 64 + msgLen, _edHash, 0)
        ReduceModL64(_edScalarK, _edHash)

        i = 0
        while i < 64 {
            _modX[i] = 0L
            i = i + 1
        }
        i = 0
        while i < 32 {
            _modX[i] = int64(_edScalarR[i])
            i = i + 1
        }
        i = 0
        while i < 32 {
            var j int32 = 0
            while j < 32 {
                _modX[i + j] = _modX[i + j] + (int64(_edScalarK[i]) * int64(_edScalarA[j]))
                j = j + 1
            }
            i = i + 1
        }
        ModLFromWork(_edCheck)

        i = 0
        while i < 32 {
            outSig[sigOff + i] = _edRTmp[i]
            outSig[sigOff + 32 + i] = _edCheck[i]
            i = i + 1
        }
        return true
    }

    /// Verifies an RFC 8032 Ed25519 signature over a message slice (0..2112 bytes) with strict S < L canonicality.
    /// @param pub32 Public key byte array.
    /// @param pubOff Starting offset of 32-byte public key.
    /// @param msg Message byte array.
    /// @param msgOff Starting offset in <paramref name="msg"/>.
    /// @param msgLen Message byte length (0..2112).
    /// @param sig64 Signature byte array.
    /// @param sigOff Starting offset of 64-byte signature.
    /// @returns True when the signature is valid under RFC 8032.
    public func Ed25519Verify(
        pub32[]uint8,
        pubOff int32,
        msg[]uint8,
        msgOff int32,
        msgLen int32,
        sig64[]uint8,
        sigOff int32
    ) bool {
        Prewarm()
        if msgLen < 0 || msgLen > 2112 {
            return false
        }
        if !IsCanonicalScalar(sig64, sigOff + 32) {
            return false
        }

        var i int32 = 0
        while i < 32 {
            _edPubTmp[i] = pub32[pubOff + i]
            _edRTmp[i] = sig64[sigOff + i]
            _edScalarR[i] = sig64[sigOff + 32 + i]
            i = i + 1
        }

        if !UnpackNegPoint(_ptQx, _ptQy, _ptQz, _ptQt, _edPubTmp) {
            return false
        }

        i = 0
        while i < 32 {
            _edMsgBuf[i] = _edRTmp[i]
            _edMsgBuf[32 + i] = _edPubTmp[i]
            i = i + 1
        }
        i = 0
        while i < msgLen {
            _edMsgBuf[64 + i] = msg[msgOff + i]
            i = i + 1
        }
        Sha512Array(_edMsgBuf, 0, 64 + msgLen, _edHash, 0)
        ReduceModL64(_edScalarK, _edHash)

        ScalarMult(_ptPx, _ptPy, _ptPz, _ptPt, _ptQx, _ptQy, _ptQz, _ptQt, _edScalarK)
        ScalarMultBase(_ptRx, _ptRy, _ptRz, _ptRt, _edScalarR)
        PointAdd(_ptPx, _ptPy, _ptPz, _ptPt, _ptRx, _ptRy, _ptRz, _ptRt)
        PackPoint(_edCheck, _ptPx, _ptPy, _ptPz)
        return ConstantTimeEquals(_edCheck, 0, _edRTmp, 0, 32)
    }

    /// Runs deterministic SHA-256 and RFC 8032 Ed25519 keygen, sign, verify, and tamper-rejection self-tests.
    /// @returns True when all self-tests pass.
    public func RunSelfTest() bool {
        Prewarm()
        let seed = [32]uint8{}
        seed[0] = 0x9DU
        seed[1] = 0x61U
        seed[2] = 0xB1U
        seed[3] = 0x9DU
        seed[4] = 0xEFU
        seed[5] = 0xFDU
        seed[6] = 0x5AU
        seed[7] = 0x60U
        seed[8] = 0xBAU
        seed[9] = 0x84U
        seed[10] = 0x4AU
        seed[11] = 0xF4U
        seed[12] = 0x92U
        seed[13] = 0xECU
        seed[14] = 0x2CU
        seed[15] = 0xC4U
        seed[16] = 0x44U
        seed[17] = 0x49U
        seed[18] = 0xC5U
        seed[19] = 0x69U
        seed[20] = 0x7BU
        seed[21] = 0x32U
        seed[22] = 0x69U
        seed[23] = 0x19U
        seed[24] = 0x70U
        seed[25] = 0x3BU
        seed[26] = 0xACU
        seed[27] = 0x03U
        seed[28] = 0x1CU
        seed[29] = 0xAEU
        seed[30] = 0x7FU
        seed[31] = 0x60U

        let pub = [32]uint8{}
        let sig = [64]uint8{}
        let empty = [4]uint8{}
        Ed25519PublicFromSeed(seed, 0, pub, 0)
        if pub[0] != 0xD7U ||
            pub[1] != 0x5AU ||
            pub[2] != 0x98U ||
            pub[3] != 0x01U ||
            pub[30] != 0x51U ||
            pub[31] != 0x1AU {
            return false
        }
        if !Ed25519SignWithSeed(seed, 0, empty, 0, 0, sig, 0) {
            return false
        }
        if sig[0] != 0xE5U ||
            sig[1] != 0x56U ||
            sig[2] != 0x43U ||
            sig[3] != 0x00U ||
            sig[62] != 0x10U ||
            sig[63] != 0x0BU {
            return false
        }
        if !Ed25519Verify(pub, 0, empty, 0, 0, sig, 0) {
            return false
        }
        sig[0] = sig[0] ^ 1U
        if Ed25519Verify(pub, 0, empty, 0, 0, sig, 0) {
            return false
        }
        return true
    }

    /// Compresses one 64-byte SHA-256 block from a byte array into <paramref name="st"/>.
    /// @param st 8-word SHA-256 state.
    /// @param src Source byte array.
    /// @param off Starting offset of the 64-byte block.
    private func Compress256Array(st[]uint32, src[]uint8, off int32) void {
        var i int32 = 0
        while i < 16 {
            let p = off + (i * 4)
            _w256[i] = (uint32(src[p]) << 24) | (uint32(src[p + 1]) << 16) |
            (uint32(src[p + 2]) << 8) | uint32(src[p + 3])
            i = i + 1
        }
        Compress256Loaded(st)
    }

    /// Compresses one 64-byte SHA-256 block from mapped virtual memory into <paramref name="st"/>.
    /// @param st 8-word SHA-256 state.
    /// @param addr Mapped readable virtual address of the 64-byte block.
    private func Compress256Mem(st[]uint32, addr uint64) void {
        var i int32 = 0
        while i < 16 {
            let p = addr + uint64(i * 4)
            _w256[i] = (uint32(SipAbi.ReadU8(p)) << 24) | (uint32(SipAbi.ReadU8(p + 1UL)) << 16) |
            (uint32(SipAbi.ReadU8(p + 2UL)) << 8) | uint32(SipAbi.ReadU8(p + 3UL))
            i = i + 1
        }
        Compress256Loaded(st)
    }

    /// Runs the 64-round FIPS 180-4 SHA-256 compression over preloaded <see cref="_w256"/> words 0..15.
    /// @param st 8-word SHA-256 state updated in place.
    private func Compress256Loaded(st[]uint32) void {
        var i int32 = 16
        while i < 64 {
            let s0 = Rotr32(_w256[i - 15], 7) ^ Rotr32(_w256[i - 15], 18) ^ (_w256[i - 15] >> 3)
            let s1 = Rotr32(_w256[i - 2], 17) ^ Rotr32(_w256[i - 2], 19) ^ (_w256[i - 2] >> 10)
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
            let s1 = Rotr32(e, 6) ^ Rotr32(e, 11) ^ Rotr32(e, 25)
            let ch = (e & f) ^ ((~e) & g)
            let t1 = h + s1 + ch + _k256[i] + _w256[i]
            let s0 = Rotr32(a, 2) ^ Rotr32(a, 13) ^ Rotr32(a, 22)
            let maj = (a & b) ^ (a & c) ^ (b & c)
            let t2 = s0 + maj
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

    /// Compresses one 128-byte SHA-512 block into state words <paramref name="h0"/>..<paramref name="h7"/>.
    /// @param h0 State word 0.
    /// @param h1 State word 1.
    /// @param h2 State word 2.
    /// @param h3 State word 3.
    /// @param h4 State word 4.
    /// @param h5 State word 5.
    /// @param h6 State word 6.
    /// @param h7 State word 7.
    /// @param src Source byte array.
    /// @param off Starting byte offset of the 128-byte block.
    private func Compress512Block(
        ref h0 uint64,
        ref h1 uint64,
        ref h2 uint64,
        ref h3 uint64,
        ref h4 uint64,
        ref h5 uint64,
        ref h6 uint64,
        ref h7 uint64,
        src[]uint8,
        off int32
    ) void {
        var i int32 = 0
        while i < 16 {
            let p = off + (i * 8)
            _w512[i] = (uint64(src[p]) << 56) | (uint64(src[p + 1]) << 48) | (uint64(src[p + 2]) << 40) |
            (uint64(src[p + 3]) << 32) | (uint64(src[p + 4]) << 24) | (uint64(src[p + 5]) << 16) |
            (uint64(src[p + 6]) << 8) | uint64(src[p + 7])
            i = i + 1
        }
        while i < 80 {
            let s0 = Rotr64(_w512[i - 15], 1) ^ Rotr64(_w512[i - 15], 8) ^ (_w512[i - 15] >> 7)
            let s1 = Rotr64(_w512[i - 2], 19) ^ Rotr64(_w512[i - 2], 61) ^ (_w512[i - 2] >> 6)
            _w512[i] = _w512[i - 16] + s0 + _w512[i - 7] + s1
            i = i + 1
        }
        var a = h0
        var b = h1
        var c = h2
        var d = h3
        var e = h4
        var f = h5
        var g = h6
        var h = h7
        i = 0
        while i < 80 {
            let s1 = Rotr64(e, 14) ^ Rotr64(e, 18) ^ Rotr64(e, 41)
            let ch = (e & f) ^ ((~e) & g)
            let t1 = h + s1 + ch + _k512[i] + _w512[i]
            let s0 = Rotr64(a, 28) ^ Rotr64(a, 34) ^ Rotr64(a, 39)
            let maj = (a & b) ^ (a & c) ^ (b & c)
            let t2 = s0 + maj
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
        h0 = h0 + a
        h1 = h1 + b
        h2 = h2 + c
        h3 = h3 + d
        h4 = h4 + e
        h5 = h5 + f
        h6 = h6 + g
        h7 = h7 + h
    }

    /// Rotates a 32-bit word right by <paramref name="n"/> bits.
    /// @param v Input 32-bit word.
    /// @param n Shift amount (1..31).
    /// @returns Rotated 32-bit word.
    private func Rotr32(v uint32, n int32) uint32 -> (v >> n) | (v << (32 - n))

    /// Rotates a 64-bit word right by <paramref name="n"/> bits.
    /// @param v Input 64-bit word.
    /// @param n Shift amount (1..63).
    /// @returns Rotated 64-bit word.
    private func Rotr64(v uint64, n int32) uint64 -> (v >> n) | (v << (64 - n))

    /// Writes a 32-bit unsigned integer in big-endian byte order.
    /// @param dst Destination byte array.
    /// @param off Starting byte offset.
    /// @param v 32-bit unsigned value.
    private func WriteBeU32(dst[]uint8, off int32, v uint32) void {
        dst[off + 0] = uint8((v >> 24) & 0xFFU)
        dst[off + 1] = uint8((v >> 16) & 0xFFU)
        dst[off + 2] = uint8((v >> 8) & 0xFFU)
        dst[off + 3] = uint8(v & 0xFFU)
    }

    /// Writes a 64-bit unsigned integer in big-endian byte order.
    /// @param dst Destination byte array.
    /// @param off Starting byte offset.
    /// @param v 64-bit unsigned value.
    private func WriteBeU64(dst[]uint8, off int32, v uint64) void {
        dst[off + 0] = uint8((v >> 56) & 0xFFUL)
        dst[off + 1] = uint8((v >> 48) & 0xFFUL)
        dst[off + 2] = uint8((v >> 40) & 0xFFUL)
        dst[off + 3] = uint8((v >> 32) & 0xFFUL)
        dst[off + 4] = uint8((v >> 24) & 0xFFUL)
        dst[off + 5] = uint8((v >> 16) & 0xFFUL)
        dst[off + 6] = uint8((v >> 8) & 0xFFUL)
        dst[off + 7] = uint8(v & 0xFFUL)
    }

    /// Returns true when the 32-byte little-endian scalar at <paramref name="s"/> is strictly less than L.
    /// @param s Source byte array.
    /// @param off Starting byte offset of the 32-byte scalar.
    /// @returns True when scalar < L.
    private func IsCanonicalScalar(s[]uint8, off int32) bool {
        var i int32 = 31
        while i >= 0 {
            let a = s[off + i]
            let b = _orderL[i]
            if a < b {
                return true
            }
            if a > b {
                return false
            }
            i = i - 1
        }
        return false
    }

    /// Reduces a 64-byte little-endian hash digest modulo the Ed25519 group order L into 32 bytes.
    /// @param out32 Destination 32-byte reduced scalar.
    /// @param in64 Source 64-byte little-endian integer.
    private func ReduceModL64(out32[]uint8, in64[]uint8) void {
        var i int32 = 0
        while i < 64 {
            _modX[i] = int64(in64[i])
            i = i + 1
        }
        ModLFromWork(out32)
    }

    /// Reduces the 64-limb signed accumulator <see cref="_modX"/> modulo L into <paramref name="out32"/>.
    /// @param out32 Destination 32-byte canonical scalar.
    private func ModLFromWork(out32[]uint8) void {
        var i int32 = 63
        while i >= 32 {
            var carry int64 = 0L
            var j int32 = i - 32
            let limit = i - 12
            while j < limit {
                _modX[j] = _modX[j] + carry - (16L * _modX[i] * int64(_orderL[j - (i - 32)]))
                carry = (_modX[j] + 128L) >> 8
                _modX[j] = _modX[j] - (carry << 8)
                j = j + 1
            }
            _modX[j] = _modX[j] + carry
            _modX[i] = 0L
            i = i - 1
        }
        var carry int64 = 0L
        var j int32 = 0
        while j < 32 {
            _modX[j] = _modX[j] + carry - ((_modX[31] >> 4) * int64(_orderL[j]))
            carry = _modX[j] >> 8
            _modX[j] = _modX[j] & 255L
            j = j + 1
        }
        j = 0
        while j < 32 {
            _modX[j] = _modX[j] - (carry * int64(_orderL[j]))
            j = j + 1
        }
        i = 0
        while i < 32 {
            if i < 31 {
                _modX[i + 1] = _modX[i + 1] + (_modX[i] >> 8)
            }
            out32[i] = uint8(_modX[i] & 255L)
            i = i + 1
        }
    }

    /// Unpacks a 32-byte compressed Ed25519 point and negates its X coordinate for verification.
    /// @param rx Destination X coordinate.
    /// @param ry Destination Y coordinate.
    /// @param rz Destination Z coordinate.
    /// @param rt Destination T coordinate.
    /// @param p32 Source 32-byte compressed point.
    /// @returns True when the point is valid on the Edwards25519 curve.
    private func UnpackNegPoint(rx[]int64, ry[]int64, rz[]int64, rt[]int64, p32[]uint8) bool {
        FeCopy(rz, _feOne)
        Unpack25519(ry, p32)
        FeSqr(_fA, ry)
        FeMul(_fB, _fA, _feD)
        FeSub(_fA, _fA, rz)
        FeAdd(_fB, _fB, rz)
        FeSqr(_fC, _fB)
        FeMul(_fC, _fC, _fB)
        FeSqr(rx, _fC)
        FeMul(rx, rx, _fB)
        FeMul(rx, rx, _fA)
        FePow2523(rx, rx)
        FeMul(rx, rx, _fA)
        FeMul(rx, rx, _fC)

        FeSqr(_fD, rx)
        FeMul(_fD, _fD, _fB)
        if Neq25519(_fD, _fA) {
            FeMul(rx, rx, _feI)
        }
        FeSqr(_fD, rx)
        FeMul(_fD, _fD, _fB)
        if Neq25519(_fD, _fA) {
            return false
        }
        if Par25519(rx) == int32(p32[31] >> 7) {
            FeZero(_fE)
            FeSub(rx, _fE, rx)
        }
        FeMul(rt, rx, ry)
        return true
    }

    /// Packs an extended Edwards25519 point into its canonical 32-byte compressed representation.
    /// @param out32 Destination 32-byte buffer.
    /// @param px Point X coordinate.
    /// @param py Point Y coordinate.
    /// @param pz Point Z coordinate.
    private func PackPoint(out32[]uint8, px[]int64, py[]int64, pz[]int64) void {
        FeInv(_fA, pz)
        FeMul(_fB, px, _fA)
        FeMul(_fC, py, _fA)
        Pack25519(out32, _fC)
        out32[31] = out32[31] ^ uint8(Par25519(_fB) << 7)
    }

    /// Adds extended Edwards25519 point Q into P in place: P = P + Q.
    /// @param px Point P X coordinate.
    /// @param py Point P Y coordinate.
    /// @param pz Point P Z coordinate.
    /// @param pt Point P T coordinate.
    /// @param qx Point Q X coordinate.
    /// @param qy Point Q Y coordinate.
    /// @param qz Point Q Z coordinate.
    /// @param qt Point Q T coordinate.
    private func PointAdd(px[]int64, py[]int64, pz[]int64, pt[]int64, qx[]int64, qy[]int64, qz[]int64, qt[]int64) void {
        FeSub(_fA, py, px)
        FeSub(_fT, qy, qx)
        FeMul(_fA, _fA, _fT)
        FeAdd(_fB, px, py)
        FeAdd(_fT, qx, qy)
        FeMul(_fB, _fB, _fT)
        FeMul(_fC, pt, qt)
        FeMul(_fC, _fC, _feD2)
        FeMul(_fD, pz, qz)
        FeAdd(_fD, _fD, _fD)
        FeSub(_fE, _fB, _fA)
        FeSub(_fF, _fD, _fC)
        FeAdd(_fG, _fD, _fC)
        FeAdd(_fH, _fB, _fA)
        FeMul(px, _fE, _fF)
        FeMul(py, _fH, _fG)
        FeMul(pz, _fG, _fF)
        FeMul(pt, _fE, _fH)
    }

    /// Computes scalar multiplication P = s * Q on Edwards25519.
    /// @param px Destination X coordinate.
    /// @param py Destination Y coordinate.
    /// @param pz Destination Z coordinate.
    /// @param pt Destination T coordinate.
    /// @param qx Input base X coordinate (overwritten as working copy).
    /// @param qy Input base Y coordinate (overwritten as working copy).
    /// @param qz Input base Z coordinate (overwritten as working copy).
    /// @param qt Input base T coordinate (overwritten as working copy).
    /// @param s32 32-byte little-endian scalar.
    private func ScalarMult(
        px[]int64,
        py[]int64,
        pz[]int64,
        pt[]int64,
        qx[]int64,
        qy[]int64,
        qz[]int64,
        qt[]int64,
        s32[]uint8
    ) void {
        FeZero(px)
        FeCopy(py, _feOne)
        FeCopy(pz, _feOne)
        FeZero(pt)
        var i int32 = 255
        while i >= 0 {
            let b = int64((s32[i >> 3] >> (i & 7)) & 1U)
            CswapPoint(px, py, pz, pt, qx, qy, qz, qt, b)
            PointAdd(qx, qy, qz, qt, px, py, pz, pt)
            PointAdd(px, py, pz, pt, px, py, pz, pt)
            CswapPoint(px, py, pz, pt, qx, qy, qz, qt, b)
            i = i - 1
        }
    }

    /// Computes scalar multiplication P = s * B with the Edwards25519 base point B.
    /// @param px Destination X coordinate.
    /// @param py Destination Y coordinate.
    /// @param pz Destination Z coordinate.
    /// @param pt Destination T coordinate.
    /// @param s32 32-byte little-endian scalar.
    private func ScalarMultBase(px[]int64, py[]int64, pz[]int64, pt[]int64, s32[]uint8) void {
        FeCopy(_ptQx, _feBx)
        FeCopy(_ptQy, _feBy)
        FeCopy(_ptQz, _feOne)
        FeMul(_ptQt, _feBx, _feBy)
        ScalarMult(px, py, pz, pt, _ptQx, _ptQy, _ptQz, _ptQt, s32)
    }

    /// Conditionally swaps extended points P and Q when <paramref name="b"/> == 1.
    /// @param px Point P X coordinate.
    /// @param py Point P Y coordinate.
    /// @param pz Point P Z coordinate.
    /// @param pt Point P T coordinate.
    /// @param qx Point Q X coordinate.
    /// @param qy Point Q Y coordinate.
    /// @param qz Point Q Z coordinate.
    /// @param qt Point Q T coordinate.
    /// @param b Selector bit (0 or 1).
    private func CswapPoint(
        px[]int64,
        py[]int64,
        pz[]int64,
        pt[]int64,
        qx[]int64,
        qy[]int64,
        qz[]int64,
        qt[]int64,
        b int64
    ) void {
        Sel25519(px, qx, b)
        Sel25519(py, qy, b)
        Sel25519(pz, qz, b)
        Sel25519(pt, qt, b)
    }

    /// Sets all 16 limbs of field element <paramref name="o"/> to zero.
    /// @param o Target 16-limb field element.
    private func FeZero(o[]int64) void {
        var i int32 = 0
        while i < 16 {
            o[i] = 0L
            i = i + 1
        }
    }

    /// Copies a 16-limb field element.
    /// @param dst Destination field element.
    /// @param src Source field element.
    private func FeCopy(dst[]int64, src[]int64) void {
        var i int32 = 0
        while i < 16 {
            dst[i] = src[i]
            i = i + 1
        }
    }

    /// Adds two 16-limb field elements.
    /// @param o Destination field element.
    /// @param a First operand.
    /// @param b Second operand.
    private func FeAdd(o[]int64, a[]int64, b[]int64) void {
        var i int32 = 0
        while i < 16 {
            o[i] = a[i] + b[i]
            i = i + 1
        }
    }

    /// Subtracts two 16-limb field elements.
    /// @param o Destination field element.
    /// @param a First operand.
    /// @param b Second operand.
    private func FeSub(o[]int64, a[]int64, b[]int64) void {
        var i int32 = 0
        while i < 16 {
            o[i] = a[i] - b[i]
            i = i + 1
        }
    }

    /// Multiplies two 16-limb field elements modulo 2^255 - 19 using static workspace <see cref="_mulTmp"/>.
    /// @param o Destination field element.
    /// @param a First operand.
    /// @param b Second operand.
    private func FeMul(o[]int64, a[]int64, b[]int64) void {
        var i int32 = 0
        while i < 31 {
            _mulTmp[i] = 0L
            i = i + 1
        }
        i = 0
        while i < 16 {
            var j int32 = 0
            while j < 16 {
                _mulTmp[i + j] = _mulTmp[i + j] + (a[i] * b[j])
                j = j + 1
            }
            i = i + 1
        }
        i = 0
        while i < 15 {
            _mulTmp[i] = _mulTmp[i] + (38L * _mulTmp[i + 16])
            i = i + 1
        }
        i = 0
        while i < 16 {
            o[i] = _mulTmp[i]
            i = i + 1
        }
        Car25519(o)
        Car25519(o)
    }

    /// Squares a 16-limb field element modulo 2^255 - 19.
    /// @param o Destination field element.
    /// @param a Input operand.
    private func FeSqr(o[]int64, a[]int64) void {
        FeMul(o, a, a)
    }

    /// Computes multiplicative inverse in GF(2^255 - 19).
    /// @param o Destination field element.
    /// @param a Input operand.
    private func FeInv(o[]int64, a[]int64) void {
        FeCopy(_invC, a)
        var i int32 = 253
        while i >= 0 {
            FeSqr(_invC, _invC)
            if i != 2 && i != 4 {
                FeMul(_invC, _invC, a)
            }
            i = i - 1
        }
        FeCopy(o, _invC)
    }

    /// Raises <paramref name="a"/> to 2^252 - 3 in GF(2^255 - 19).
    /// @param o Destination field element.
    /// @param a Input operand.
    private func FePow2523(o[]int64, a[]int64) void {
        FeCopy(_invC, a)
        var i int32 = 250
        while i >= 0 {
            FeSqr(_invC, _invC)
            if i != 1 {
                FeMul(_invC, _invC, a)
            }
            i = i - 1
        }
        FeCopy(o, _invC)
    }

    /// Unpacks 32 little-endian bytes into 16 16-bit limbs masking bit 255.
    /// @param o Destination field element.
    /// @param n Source 32-byte array.
    private func Unpack25519(o[]int64, n[]uint8) void {
        var i int32 = 0
        while i < 16 {
            o[i] = int64(n[2 * i]) + (int64(n[2 * i + 1]) << 8)
            i = i + 1
        }
        o[15] = o[15] & 0x7FFFL
    }

    /// Packs a 16-limb field element canonically modulo 2^255 - 19 into 32 bytes.
    /// @param o Destination 32-byte array.
    /// @param n Source field element.
    private func Pack25519(o[]uint8, n[]int64) void {
        FeCopy(_packT, n)
        Car25519(_packT)
        Car25519(_packT)
        Car25519(_packT)
        var j int32 = 0
        while j < 2 {
            _packM[0] = _packT[0] - 0xFFEDL
            var i int32 = 1
            while i < 15 {
                _packM[i] = _packT[i] - 0xFFFFL - ((_packM[i - 1] >> 16) & 1L)
                _packM[i - 1] = _packM[i - 1] & 0xFFFFL
                i = i + 1
            }
            _packM[15] = _packT[15] - 0x7FFFL - ((_packM[14] >> 16) & 1L)
            let b = (_packM[15] >> 16) & 1L
            _packM[14] = _packM[14] & 0xFFFFL
            Sel25519(_packT, _packM, 1L - b)
            j = j + 1
        }
        var k int32 = 0
        while k < 16 {
            o[2 * k] = uint8(_packT[k] & 0xFFL)
            o[2 * k + 1] = uint8((_packT[k] >> 8) & 0xFFL)
            k = k + 1
        }
    }

    /// Propagates carries across 16 field limbs modulo 2^255 - 19.
    /// @param o Field element updated in place.
    private func Car25519(o[]int64) void {
        var i int32 = 0
        while i < 16 {
            o[i] = o[i] + 65536L
            let c = o[i] >> 16
            if i < 15 {
                o[i + 1] = o[i + 1] + (c - 1L)
            } else {
                o[0] = o[0] + (38L * (c - 1L))
            }
            o[i] = o[i] - (c << 16)
            i = i + 1
        }
    }

    /// Conditionally swaps two 16-limb field elements when <paramref name="b"/> == 1.
    /// @param p First field element.
    /// @param q Second field element.
    /// @param b Selector bit (0 or 1).
    private func Sel25519(p[]int64, q[]int64, b int64) void {
        let c = ~(b - 1L)
        var i int32 = 0
        while i < 16 {
            let t = c & (p[i] ^ q[i])
            p[i] = p[i] ^ t
            q[i] = q[i] ^ t
            i = i + 1
        }
    }

    /// Returns true when two field elements are unequal in GF(2^255 - 19).
    /// @param a First field element.
    /// @param b Second field element.
    /// @returns True when unequal.
    private func Neq25519(a[]int64, b[]int64) bool {
        Pack25519(_cmpA, a)
        Pack25519(_cmpB, b)
        return !ConstantTimeEquals(_cmpA, 0, _cmpB, 0, 32)
    }

    /// Returns the canonical parity bit of field element <paramref name="a"/>.
    /// @param a Input field element.
    /// @returns 0 or 1.
    private func Par25519(a[]int64) int32 {
        Pack25519(_cmpA, a)
        return int32(_cmpA[0] & 1U)
    }

    /// Populates FIPS 180-4 SHA-256 and SHA-512 round constant tables.
    private func InitShaTables() void {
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
    }

    /// Populates Ed25519 twisted Edwards field constants and group order L.
    private func InitEdConstants() void {
        _feD[0] = 0x78A3L
        _feD[1] = 0x1359L
        _feD[2] = 0x4DCAL
        _feD[3] = 0x75EBL
        _feD[4] = 0xD8ABL
        _feD[5] = 0x4141L
        _feD[6] = 0x0A4DL
        _feD[7] = 0x0070L
        _feD[8] = 0xE898L
        _feD[9] = 0x7779L
        _feD[10] = 0x4079L
        _feD[11] = 0x8CC7L
        _feD[12] = 0xFE73L
        _feD[13] = 0x2B6FL
        _feD[14] = 0x6CEEL
        _feD[15] = 0x5203L

        _feD2[0] = 0xF159L
        _feD2[1] = 0x26B2L
        _feD2[2] = 0x9B94L
        _feD2[3] = 0xEBD6L
        _feD2[4] = 0xB156L
        _feD2[5] = 0x8283L
        _feD2[6] = 0x149AL
        _feD2[7] = 0x00E0L
        _feD2[8] = 0xD130L
        _feD2[9] = 0xEEF3L
        _feD2[10] = 0x80F2L
        _feD2[11] = 0x198EL
        _feD2[12] = 0xFCE7L
        _feD2[13] = 0x56DFL
        _feD2[14] = 0xD9DCL
        _feD2[15] = 0x2406L

        _feBx[0] = 0xD51AL
        _feBx[1] = 0x8F25L
        _feBx[2] = 0x2D60L
        _feBx[3] = 0xC956L
        _feBx[4] = 0xA7B2L
        _feBx[5] = 0x9525L
        _feBx[6] = 0xC760L
        _feBx[7] = 0x692CL
        _feBx[8] = 0xDC5CL
        _feBx[9] = 0xFDD6L
        _feBx[10] = 0xE231L
        _feBx[11] = 0xC0A4L
        _feBx[12] = 0x53FEL
        _feBx[13] = 0xCD6EL
        _feBx[14] = 0x36D3L
        _feBx[15] = 0x2169L

        _feBy[0] = 0x6658L
        var i int32 = 1
        while i < 16 {
            _feBy[i] = 0x6666L
            i = i + 1
        }

        _feI[0] = 0xA0B0L
        _feI[1] = 0x4A0EL
        _feI[2] = 0x1B27L
        _feI[3] = 0xC4EEL
        _feI[4] = 0xE478L
        _feI[5] = 0xAD2FL
        _feI[6] = 0x1806L
        _feI[7] = 0x2F43L
        _feI[8] = 0xD7A7L
        _feI[9] = 0x3DFBL
        _feI[10] = 0x0099L
        _feI[11] = 0x2B4DL
        _feI[12] = 0xDF0BL
        _feI[13] = 0x4FC1L
        _feI[14] = 0x2480L
        _feI[15] = 0x2B83L

        _feOne[0] = 1L
        i = 1
        while i < 16 {
            _feOne[i] = 0L
            i = i + 1
        }

        _orderL[0] = 0xEDU
        _orderL[1] = 0xD3U
        _orderL[2] = 0xF5U
        _orderL[3] = 0x5CU
        _orderL[4] = 0x1AU
        _orderL[5] = 0x63U
        _orderL[6] = 0x12U
        _orderL[7] = 0x58U
        _orderL[8] = 0xD6U
        _orderL[9] = 0x9CU
        _orderL[10] = 0xF7U
        _orderL[11] = 0xA2U
        _orderL[12] = 0xDEU
        _orderL[13] = 0xF9U
        _orderL[14] = 0xDEU
        _orderL[15] = 0x14U
        i = 16
        while i < 31 {
            _orderL[i] = 0U
            i = i + 1
        }
        _orderL[31] = 0x10U
    }
}
