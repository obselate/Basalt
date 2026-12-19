package Basalt.Sip.Common

import Basalt.Sip.Heap

/// Pure-G# constant-time RFC 8032 cofactored Ed448 digital signature key generation, signing, and verification over the Goldilocks prime p = 2^448 - 2^224 - 1 and Shake256AndCrypto.
public shared class Ed448 {
    /// Ed448 private seed and compressed public key byte length (57 bytes).
    public const KeyBytes int32 = 57

    /// Ed448 signature byte length (114 bytes).
    public const SignatureBytes int32 = 114

    /// RFC 8032 pure Ed448 empty-context domain separator `"SigEd448\0\0"` (10 bytes).
    private var _dom4[]uint8 = [10]uint8{}

    /// Ed448 group order L in 8 little-endian 64-bit words.
    private var _orderL[]uint64 = [8]uint64{}

    /// Edwards448 curve parameter d = -39081 mod p in 16 x 28-bit limbs.
    private var _feD[]int64 = [16]int64{}

    /// Ed448 base point B.X in 16 x 28-bit limbs.
    private var _baseX[]int64 = [16]int64{}

    /// Ed448 base point B.Y in 16 x 28-bit limbs.
    private var _baseY[]int64 = [16]int64{}

    /// Field constant 1 in 16 x 28-bit limbs.
    private var _feOne[]int64 = [16]int64{}

    /// Reusable 32-limb schoolbook multiplication accumulator.
    private var _mulT[]int64 = [32]int64{}

    /// Reusable field temporary 0 for arithmetic and inversion.
    private var _t0[]int64 = [16]int64{}

    /// Reusable field temporary 1 for arithmetic and inversion.
    private var _t1[]int64 = [16]int64{}

    /// Reusable field temporary 2 for arithmetic and inversion.
    private var _t2[]int64 = [16]int64{}

    /// Reusable field temporary 3 for arithmetic and inversion.
    private var _t3[]int64 = [16]int64{}

    /// Reusable field temporary 4 for addition chain powers.
    private var _t4[]int64 = [16]int64{}

    /// Reusable field temporary 5 for addition chain powers.
    private var _t5[]int64 = [16]int64{}

    /// Reusable field temporary 6 for projective point formulas.
    private var _pA[]int64 = [16]int64{}

    /// Reusable field temporary 7 for projective point formulas.
    private var _pB[]int64 = [16]int64{}

    /// Reusable field temporary 8 for projective point formulas.
    private var _pC[]int64 = [16]int64{}

    /// Reusable field temporary 9 for projective point formulas.
    private var _pD[]int64 = [16]int64{}

    /// Reusable field temporary 10 for projective point formulas.
    private var _pE[]int64 = [16]int64{}

    /// Reusable field temporary 11 for projective point formulas.
    private var _pF[]int64 = [16]int64{}

    /// Reusable field temporary 12 for projective point formulas.
    private var _pG[]int64 = [16]int64{}

    /// Reusable field temporary 13 for projective point formulas.
    private var _pH[]int64 = [16]int64{}

    /// Reusable field temporary 14 for projective point formulas.
    private var _pJ[]int64 = [16]int64{}

    /// Scalar multiplication scratch point X.
    private var _smTmpX[]int64 = [16]int64{}

    /// Scalar multiplication scratch point Y.
    private var _smTmpY[]int64 = [16]int64{}

    /// Scalar multiplication scratch point Z.
    private var _smTmpZ[]int64 = [16]int64{}

    /// Primary working projective point X.
    private var _pt1X[]int64 = [16]int64{}

    /// Primary working projective point Y.
    private var _pt1Y[]int64 = [16]int64{}

    /// Primary working projective point Z.
    private var _pt1Z[]int64 = [16]int64{}

    /// Secondary working projective point X.
    private var _pt2X[]int64 = [16]int64{}

    /// Secondary working projective point Y.
    private var _pt2Y[]int64 = [16]int64{}

    /// Secondary working projective point Z.
    private var _pt2Z[]int64 = [16]int64{}

    /// Tertiary working projective point X (R or A).
    private var _pt3X[]int64 = [16]int64{}

    /// Tertiary working projective point Y (R or A).
    private var _pt3Y[]int64 = [16]int64{}

    /// Tertiary working projective point Z (R or A).
    private var _pt3Z[]int64 = [16]int64{}

    /// Quaternary working projective point X (A during verify).
    private var _pt4X[]int64 = [16]int64{}

    /// Quaternary working projective point Y (A during verify).
    private var _pt4Y[]int64 = [16]int64{}

    /// Quaternary working projective point Z (A during verify).
    private var _pt4Z[]int64 = [16]int64{}

    /// Reusable 114-byte SHAKE256 digest staging buffer.
    private var _h114[]uint8 = [114]uint8{}

    /// Reusable 57-byte scalar buffer A (clamped private scalar or S).
    private var _scA[]uint8 = [57]uint8{}

    /// Reusable 57-byte scalar buffer R (ephemeral nonce).
    private var _scR[]uint8 = [57]uint8{}

    /// Reusable 57-byte scalar buffer K (challenge scalar).
    private var _scK[]uint8 = [57]uint8{}

    /// Reusable 57-byte public key staging buffer during signing.
    private var _pubTmp[]uint8 = [57]uint8{}

    /// Reusable 8-word accumulator for constant-time modular reduction modulo L.
    private var _scAcc[]uint64 = [8]uint64{}

    /// Reusable 8-word subtraction buffer for constant-time modular reduction modulo L.
    private var _scDiff[]uint64 = [8]uint64{}

    /// Reusable 15-limb operand A for 448-bit scalar multiplication.
    private var _mulA[]uint32 = [15]uint32{}

    /// Reusable 15-limb operand B for 448-bit scalar multiplication.
    private var _mulB[]uint32 = [15]uint32{}

    /// Reusable 30-limb product buffer for `r + k * a` before reduction modulo L.
    private var _mulProd[]uint32 = [30]uint32{}

    /// Reusable 120-byte serialized product buffer for reduction modulo L.
    private var _prodBytes[]uint8 = [120]uint8{}

    /// True once Ed448 curve constants and domain separator are initialized.
    private var _ready bool = false

    /// Initializes Ed448 Goldilocks curve constants, base point limbs, group order L, and shared Keccak tables once before baseline audits.
    public func Prewarm() void {
        if _ready {
            return
        }
        Shake256AndCrypto.EnsureTables()
        _dom4[0] = 0x53U
        _dom4[1] = 0x69U
        _dom4[2] = 0x67U
        _dom4[3] = 0x45U
        _dom4[4] = 0x64U
        _dom4[5] = 0x34U
        _dom4[6] = 0x34U
        _dom4[7] = 0x38U
        _dom4[8] = 0x00U
        _dom4[9] = 0x00U

        _orderL[0] = 0x2378C292AB5844F3UL
        _orderL[1] = 0x216CC2728DC58F55UL
        _orderL[2] = 0xC44EDB49AED63690UL
        _orderL[3] = 0xFFFFFFFF7CCA23E9UL
        _orderL[4] = 0xFFFFFFFFFFFFFFFFUL
        _orderL[5] = 0xFFFFFFFFFFFFFFFFUL
        _orderL[6] = 0x3FFFFFFFFFFFFFFFUL
        _orderL[7] = 0x0000000000000000UL

        _feD[0] = 0x0FFF6756L
        _feD[1] = 0x0FFFFFFFL
        _feD[2] = 0x0FFFFFFFL
        _feD[3] = 0x0FFFFFFFL
        _feD[4] = 0x0FFFFFFFL
        _feD[5] = 0x0FFFFFFFL
        _feD[6] = 0x0FFFFFFFL
        _feD[7] = 0x0FFFFFFFL
        _feD[8] = 0x0FFFFFFEL
        _feD[9] = 0x0FFFFFFFL
        _feD[10] = 0x0FFFFFFFL
        _feD[11] = 0x0FFFFFFFL
        _feD[12] = 0x0FFFFFFFL
        _feD[13] = 0x0FFFFFFFL
        _feD[14] = 0x0FFFFFFFL
        _feD[15] = 0x0FFFFFFFL

        _baseX[0] = 0x070CC05EL
        _baseX[1] = 0x026A82BCL
        _baseX[2] = 0x00938E26L
        _baseX[3] = 0x080E18B0L
        _baseX[4] = 0x0511433BL
        _baseX[5] = 0x0F72AB66L
        _baseX[6] = 0x0412AE1AL
        _baseX[7] = 0x0A3D3A46L
        _baseX[8] = 0x0A6DE324L
        _baseX[9] = 0x00F1767EL
        _baseX[10] = 0x04657047L
        _baseX[11] = 0x036DA9E1L
        _baseX[12] = 0x05A622BFL
        _baseX[13] = 0x0ED221D1L
        _baseX[14] = 0x066BED0DL
        _baseX[15] = 0x04F1970CL

        _baseY[0] = 0x0230FA14L
        _baseY[1] = 0x008795BFL
        _baseY[2] = 0x07C8AD98L
        _baseY[3] = 0x0132C4EDL
        _baseY[4] = 0x09C4FDBDL
        _baseY[5] = 0x01CE67C3L
        _baseY[6] = 0x073AD3FFL
        _baseY[7] = 0x005A0C2DL
        _baseY[8] = 0x07789C1EL
        _baseY[9] = 0x0A398408L
        _baseY[10] = 0x0A73736CL
        _baseY[11] = 0x0C7624BEL
        _baseY[12] = 0x003756C9L
        _baseY[13] = 0x02488762L
        _baseY[14] = 0x016EB6BCL
        _baseY[15] = 0x0693F467L

        FeSetOne(_feOne)
        _ready = true
    }

    /// Derives a 57-byte RFC 8032 compressed Ed448 public key from a 57-byte private seed and wipes secret intermediates.
    /// @param seed57 Source 57-byte seed array.
    /// @param seedOff Starting offset in <paramref name="seed57"/>.
    /// @param outPub57 Destination byte array with at least 57 bytes from <paramref name="pubOff"/>.
    /// @param pubOff Starting offset in <paramref name="outPub57"/>.
    public func PublicFromSeed(seed57[]uint8, seedOff int32, outPub57[]uint8, pubOff int32) void {
        Prewarm()
        Shake256AndCrypto.Shake256Once(seed57, seedOff, KeyBytes, _h114, 0, 114)
        ClampScalar(_h114, _scA)
        ScalarMultPoint(_scA, _baseX, _baseY, _feOne, _pt1X, _pt1Y, _pt1Z)
        EncodePoint(_pt1X, _pt1Y, _pt1Z, outPub57, pubOff)
        ZeroSecretState()
    }

    /// Signs <paramref name="msg"/> using pure RFC 8032 Ed448 (empty context) with a 57-byte seed into a 114-byte signature and wipes secret intermediates.
    /// @param seed57 Source 57-byte seed array.
    /// @param seedOff Starting offset in <paramref name="seed57"/>.
    /// @param msg Message byte array.
    /// @param msgOff Starting offset in <paramref name="msg"/>.
    /// @param msgLen Message byte length.
    /// @param outSig114 Destination byte array with at least 114 bytes from <paramref name="sigOff"/>.
    /// @param sigOff Starting offset in <paramref name="outSig114"/>.
    /// @returns Always true after writing the deterministic 114-byte RFC 8032 Ed448 signature.
    public func SignWithSeed(
        seed57[]uint8,
        seedOff int32,
        msg[]uint8,
        msgOff int32,
        msgLen int32,
        outSig114[]uint8,
        sigOff int32
    ) bool {
        Prewarm()
        Shake256AndCrypto.Shake256Once(seed57, seedOff, KeyBytes, _h114, 0, 114)
        ClampScalar(_h114, _scA)

        ScalarMultPoint(_scA, _baseX, _baseY, _feOne, _pt1X, _pt1Y, _pt1Z)
        EncodePoint(_pt1X, _pt1Y, _pt1Z, _pubTmp, 0)

        Shake256AndCrypto.ShakeInit(Shake256AndCrypto.Shake256Rate)
        Shake256AndCrypto.ShakeAbsorb(_dom4, 0, 10)
        Shake256AndCrypto.ShakeAbsorb(_h114, KeyBytes, KeyBytes)
        Shake256AndCrypto.ShakeAbsorb(msg, msgOff, msgLen)
        Shake256AndCrypto.ShakeFinalize()
        Shake256AndCrypto.ShakeSqueeze(_h114, 0, 114)
        ReduceBytesModL(_h114, 114, _scR)

        ScalarMultPoint(_scR, _baseX, _baseY, _feOne, _pt1X, _pt1Y, _pt1Z)
        EncodePoint(_pt1X, _pt1Y, _pt1Z, outSig114, sigOff)

        Shake256AndCrypto.ShakeInit(Shake256AndCrypto.Shake256Rate)
        Shake256AndCrypto.ShakeAbsorb(_dom4, 0, 10)
        Shake256AndCrypto.ShakeAbsorb(outSig114, sigOff, KeyBytes)
        Shake256AndCrypto.ShakeAbsorb(_pubTmp, 0, KeyBytes)
        Shake256AndCrypto.ShakeAbsorb(msg, msgOff, msgLen)
        Shake256AndCrypto.ShakeFinalize()
        Shake256AndCrypto.ShakeSqueeze(_h114, 0, 114)
        ReduceBytesModL(_h114, 114, _scK)

        ScalarMulAddModL(_scR, _scK, _scA, outSig114, sigOff + KeyBytes)
        ZeroSecretState()
        return true
    }

    /// Verifies a 114-byte RFC 8032 pure Ed448 signature using strict canonical point/scalar decoding and cofactored verification `[4]([S]B - R - [k]A) == O`.
    /// @param pub57 Public key byte array.
    /// @param pubOff Starting offset of the 57-byte public key.
    /// @param msg Message byte array.
    /// @param msgOff Starting offset in <paramref name="msg"/>.
    /// @param msgLen Message byte length.
    /// @param sig114 Signature byte array.
    /// @param sigOff Starting offset of the 114-byte signature.
    /// @returns True when the signature satisfies strict canonical RFC 8032 cofactored Ed448 verification.
    public func Verify(
        pub57[]uint8,
        pubOff int32,
        msg[]uint8,
        msgOff int32,
        msgLen int32,
        sig114[]uint8,
        sigOff int32
    ) bool {
        Prewarm()
        if !TryDecodePoint(pub57, pubOff, _pt4X, _pt4Y, _pt4Z) {
            return false
        }
        if FeIsZero(_pt4X) || FeIsZero(_pt4Y) {
            return false
        }
        if !TryDecodePoint(sig114, sigOff, _pt3X, _pt3Y, _pt3Z) {
            return false
        }
        if FeIsZero(_pt3X) || FeIsZero(_pt3Y) {
            return false
        }
        if !IsCanonicalScalarLtL(sig114, sigOff + KeyBytes) {
            return false
        }

        var i int32 = 0
        while i < KeyBytes {
            _scA[i] = sig114[sigOff + KeyBytes + i]
            i = i + 1
        }

        Shake256AndCrypto.ShakeInit(Shake256AndCrypto.Shake256Rate)
        Shake256AndCrypto.ShakeAbsorb(_dom4, 0, 10)
        Shake256AndCrypto.ShakeAbsorb(sig114, sigOff, KeyBytes)
        Shake256AndCrypto.ShakeAbsorb(pub57, pubOff, KeyBytes)
        Shake256AndCrypto.ShakeAbsorb(msg, msgOff, msgLen)
        Shake256AndCrypto.ShakeFinalize()
        Shake256AndCrypto.ShakeSqueeze(_h114, 0, 114)
        Shake256AndCrypto.ZeroSpongeState()
        ReduceBytesModL(_h114, 114, _scK)

        ScalarMultPoint(_scA, _baseX, _baseY, _feOne, _pt1X, _pt1Y, _pt1Z)
        ScalarMultPoint(_scK, _pt4X, _pt4Y, _pt4Z, _pt2X, _pt2Y, _pt2Z)
        PointAdd(_pt2X, _pt2Y, _pt2Z, _pt3X, _pt3Y, _pt3Z, _pt2X, _pt2Y, _pt2Z)
        FeNeg(_pt2X, _pt2X)
        PointAdd(_pt1X, _pt1Y, _pt1Z, _pt1X, _pt1Y, _pt1Z, _pt2X, _pt2Y, _pt2Z)

        PointDouble(_pt1X, _pt1Y, _pt1Z, _pt1X, _pt1Y, _pt1Z)
        PointDouble(_pt1X, _pt1Y, _pt1Z, _pt1X, _pt1Y, _pt1Z)

        FeCanonicalize(_pt1X)
        FeCanonicalize(_pt1Y)
        FeCanonicalize(_pt1Z)

        return FeIsZero(_pt1X) && !FeIsZero(_pt1Z) && FeEquals(_pt1Y, _pt1Z)
    }

    /// Runs the verified RFC 8032 Section 7.4 and OpenSSL 4.1.1 Ed448 KAT vectors plus canonical and tamper rejections.
    /// @returns True when keygen, empty and `"abc"` signing, cofactored verification, and tamper rejections all pass.
    public func RunSelfTest() bool {
        Prewarm()
        let sk = [57]uint8{}
        sk[0] = 0x6CU
        sk[1] = 0x82U
        sk[2] = 0xA5U
        sk[3] = 0x62U
        sk[4] = 0xCBU
        sk[5] = 0x80U
        sk[6] = 0x8DU
        sk[7] = 0x10U
        sk[8] = 0xD6U
        sk[9] = 0x32U
        sk[10] = 0xBEU
        sk[11] = 0x89U
        sk[12] = 0xC8U
        sk[13] = 0x51U
        sk[14] = 0x3EU
        sk[15] = 0xBFU
        sk[16] = 0x6CU
        sk[17] = 0x92U
        sk[18] = 0x9FU
        sk[19] = 0x34U
        sk[20] = 0xDDU
        sk[21] = 0xFAU
        sk[22] = 0x8CU
        sk[23] = 0x9FU
        sk[24] = 0x63U
        sk[25] = 0xC9U
        sk[26] = 0x96U
        sk[27] = 0x0EU
        sk[28] = 0xF6U
        sk[29] = 0xE3U
        sk[30] = 0x48U
        sk[31] = 0xA3U
        sk[32] = 0x52U
        sk[33] = 0x8CU
        sk[34] = 0x8AU
        sk[35] = 0x3FU
        sk[36] = 0xCCU
        sk[37] = 0x2FU
        sk[38] = 0x04U
        sk[39] = 0x4EU
        sk[40] = 0x39U
        sk[41] = 0xA3U
        sk[42] = 0xFCU
        sk[43] = 0x5BU
        sk[44] = 0x94U
        sk[45] = 0x49U
        sk[46] = 0x2FU
        sk[47] = 0x8FU
        sk[48] = 0x03U
        sk[49] = 0x2EU
        sk[50] = 0x75U
        sk[51] = 0x49U
        sk[52] = 0xA2U
        sk[53] = 0x00U
        sk[54] = 0x98U
        sk[55] = 0xF9U
        sk[56] = 0x5BU

        let pk = [57]uint8{}
        let sig = [114]uint8{}
        let msg = [3]uint8{}
        msg[0] = 0x61U
        msg[1] = 0x62U
        msg[2] = 0x63U

        PublicFromSeed(sk, 0, pk, 0)
        var ok = pk[0] == 0x5FU &&
            pk[1] == 0xD7U &&
            pk[2] == 0x44U &&
            pk[3] == 0x9BU &&
            pk[53] == 0xE8U &&
            pk[54] == 0x25U &&
            pk[55] == 0x61U &&
            pk[56] == 0x80U

        if ok {
            let _ = SignWithSeed(sk, 0, msg, 0, 0, sig, 0)
            ok = sig[0] == 0x53U &&
                sig[1] == 0x3AU &&
                sig[2] == 0x37U &&
                sig[3] == 0xF6U &&
                sig[110] == 0x2EU &&
                sig[111] == 0x65U &&
                sig[112] == 0x26U &&
                sig[113] == 0x00U &&
                Verify(pk, 0, msg, 0, 0, sig, 0)
        }
        if ok {
            let _ = SignWithSeed(sk, 0, msg, 0, 3, sig, 0)
            ok = sig[0] == 0x50U &&
                sig[1] == 0xCFU &&
                sig[2] == 0x9CU &&
                sig[3] == 0x95U &&
                sig[110] == 0x8DU &&
                sig[111] == 0x54U &&
                sig[112] == 0x31U &&
                sig[113] == 0x00U &&
                Verify(pk, 0, msg, 0, 3, sig, 0)
        }
        if ok {
            sig[0] = sig[0] ^ 1U
            ok = !Verify(pk, 0, msg, 0, 3, sig, 0)
            sig[0] = sig[0] ^ 1U
        }
        if ok {
            sig[57] = sig[57] ^ 1U
            ok = !Verify(pk, 0, msg, 0, 3, sig, 0)
            sig[57] = sig[57] ^ 1U
        }
        if ok {
            sig[113] = 0x80U
            ok = !Verify(pk, 0, msg, 0, 3, sig, 0)
            sig[113] = 0x00U
        }
        if ok {
            pk[56] = pk[56] | 0x01U
            ok = !Verify(pk, 0, msg, 0, 3, sig, 0)
        }
        if ok {
            var z int32 = 0
            while z < 57 {
                pk[z] = 0U
                sig[z] = 0U
                sig[57 + z] = 0U
                z = z + 1
            }
            pk[0] = 1U
            sig[0] = 1U
            ok = !Verify(pk, 0, msg, 0, 3, sig, 0)
        }

        SipHeap.Release(msg)
        SipHeap.Release(sig)
        SipHeap.Release(pk)
        SipHeap.Release(sk)
        return ok
    }

    /// Wipes sensitive secret scalar and digest buffers plus the shared Keccak sponge state.
    private func ZeroSecretState() void {
        Shake256AndCrypto.ZeroBytes(_h114, 0, 114)
        Shake256AndCrypto.ZeroBytes(_scA, 0, KeyBytes)
        Shake256AndCrypto.ZeroBytes(_scR, 0, KeyBytes)
        Shake256AndCrypto.ZeroBytes(_scK, 0, KeyBytes)
        Shake256AndCrypto.ZeroBytes(_pubTmp, 0, KeyBytes)
        Shake256AndCrypto.ZeroBytes(_prodBytes, 0, 120)
        var i int32 = 0
        while i < 8 {
            _scAcc[i] = 0UL
            _scDiff[i] = 0UL
            i = i + 1
        }
        i = 0
        while i < 15 {
            _mulA[i] = 0U
            _mulB[i] = 0U
            i = i + 1
        }
        i = 0
        while i < 30 {
            _mulProd[i] = 0U
            i = i + 1
        }
        Shake256AndCrypto.ZeroSpongeState()
    }

    /// Clamps the first 57 bytes of a 114-byte SHAKE256 digest per RFC 8032 Section 5.2.5.
    /// @param h114 Source 114-byte digest.
    /// @param dst57 Destination 57-byte clamped scalar.
    private func ClampScalar(h114[]uint8, dst57[]uint8) void {
        var i int32 = 0
        while i < KeyBytes {
            dst57[i] = h114[i]
            i = i + 1
        }
        dst57[0] = dst57[0] & 0xFCU
        dst57[55] = dst57[55] | 0x80U
        dst57[56] = 0x00U
    }

    /// Computes constant-time projective scalar multiplication `[scalar]P` over bits 447..0.
    /// @param scalar57 57-byte little-endian scalar with top byte zero.
    /// @param px Input point X coordinate.
    /// @param py Input point Y coordinate.
    /// @param pz Input point Z coordinate.
    /// @param rx Output point X coordinate (must not alias input coordinates).
    /// @param ry Output point Y coordinate (must not alias input coordinates).
    /// @param rz Output point Z coordinate (must not alias input coordinates).
    private func ScalarMultPoint(
        scalar57[]uint8,
        px[]int64,
        py[]int64,
        pz[]int64,
        rx[]int64,
        ry[]int64,
        rz[]int64
    ) void {
        FeSetZero(rx)
        FeSetOne(ry)
        FeSetOne(rz)

        var bit int32 = 447
        while bit >= 0 {
            PointDouble(rx, ry, rz, rx, ry, rz)
            PointAdd(_smTmpX, _smTmpY, _smTmpZ, rx, ry, rz, px, py, pz)
            let b = (int64(scalar57[bit >> 3]) >> (bit & 7)) & 1L
            FeCMov(rx, _smTmpX, b)
            FeCMov(ry, _smTmpY, b)
            FeCMov(rz, _smTmpZ, b)
            bit = bit - 1
        }
    }

    /// Adds two projective Edwards448 points using RFC 8032 Section 5.2.4 complete projective addition formulas.
    /// @param ox Output X coordinate.
    /// @param oy Output Y coordinate.
    /// @param oz Output Z coordinate.
    /// @param x1 First point X coordinate.
    /// @param y1 First point Y coordinate.
    /// @param z1 First point Z coordinate.
    /// @param x2 Second point X coordinate.
    /// @param y2 Second point Y coordinate.
    /// @param z2 Second point Z coordinate.
    private func PointAdd(
        ox[]int64,
        oy[]int64,
        oz[]int64,
        x1[]int64,
        y1[]int64,
        z1[]int64,
        x2[]int64,
        y2[]int64,
        z2[]int64
    ) void {
        FeMul(_pA, z1, z2)
        FeSq(_pB, _pA)
        FeMul(_pC, x1, x2)
        FeMul(_pD, y1, y2)
        FeMul(_pE, _pC, _pD)
        FeMul(_pE, _pE, _feD)
        FeSub(_pF, _pB, _pE)
        FeAdd(_pG, _pB, _pE)
        FeAdd(_pH, x1, y1)
        FeAdd(_pJ, x2, y2)
        FeMul(_pH, _pH, _pJ)
        FeSub(_pH, _pH, _pC)
        FeSub(_pH, _pH, _pD)
        FeMul(_pJ, _pA, _pF)
        FeMul(ox, _pJ, _pH)
        FeSub(_pH, _pD, _pC)
        FeMul(_pJ, _pA, _pG)
        FeMul(oy, _pJ, _pH)
        FeMul(oz, _pF, _pG)
    }

    /// Doubles one projective Edwards448 point using RFC 8032 Section 5.2.4 projective doubling formulas.
    /// @param ox Output X coordinate.
    /// @param oy Output Y coordinate.
    /// @param oz Output Z coordinate.
    /// @param x1 Input X coordinate.
    /// @param y1 Input Y coordinate.
    /// @param z1 Input Z coordinate.
    private func PointDouble(ox[]int64, oy[]int64, oz[]int64, x1[]int64, y1[]int64, z1[]int64) void {
        FeAdd(_pB, x1, y1)
        FeSq(_pB, _pB)
        FeSq(_pC, x1)
        FeSq(_pD, y1)
        FeAdd(_pE, _pC, _pD)
        FeSq(_pH, z1)
        FeAdd(_pH, _pH, _pH)
        FeSub(_pJ, _pE, _pH)
        FeSub(_pA, _pB, _pE)
        FeMul(ox, _pA, _pJ)
        FeSub(_pA, _pC, _pD)
        FeMul(oy, _pE, _pA)
        FeMul(oz, _pE, _pJ)
    }

    /// Encodes a projective Edwards448 point into 57 compressed bytes per RFC 8032 Section 5.2.2.
    /// @param px Input projective X coordinate.
    /// @param py Input projective Y coordinate.
    /// @param pz Input projective Z coordinate.
    /// @param dst57 Destination byte array.
    /// @param dstOff Starting byte offset.
    private func EncodePoint(px[]int64, py[]int64, pz[]int64, dst57[]uint8, dstOff int32) void {
        FeInv(_pA, pz)
        FeMul(_pB, px, _pA)
        FeMul(_pC, py, _pA)
        FeCanonicalize(_pB)
        FeCanonicalize(_pC)
        FeToBytes56(_pC, dst57, dstOff)
        dst57[dstOff + 56] = if (_pB[0] & 1L) != 0L {
            0x80U
        } else {
            0x00U
        }
    }

    /// Strictly decodes a 57-byte compressed Edwards448 point into projective coordinates, rejecting non-canonical encodings, non-zero top padding bits, and negative zero.
    /// @param src57 Source byte array.
    /// @param srcOff Starting byte offset.
    /// @param ox Destination X coordinate.
    /// @param oy Destination Y coordinate.
    /// @param oz Destination Z coordinate (set to 1).
    /// @returns True when the 57-byte encoding represents a canonical Edwards448 point.
    private func TryDecodePoint(src57[]uint8, srcOff int32, ox[]int64, oy[]int64, oz[]int64) bool {
        let last = src57[srcOff + 56]
        if (last & 0x7FU) != 0U {
            return false
        }
        let xSign = (last >> 7) & 1U
        FeFromBytes56(src57, srcOff, oy)
        if !FeIsCanonicalLtP(oy) {
            return false
        }

        FeSq(_pA, oy)
        FeSub(_pB, _pA, _feOne)
        FeMul(_pC, _pA, _feD)
        FeSub(_pC, _pC, _feOne)

        FeSq(_pD, _pC)
        FeMul(_pE, _pD, _pC)
        FeMul(_pF, _pB, _pC)
        FeMul(_pG, _pB, _pE)
        FePowPMinus3Div4(_pH, _pG)
        FeMul(ox, _pF, _pH)

        FeSq(_pJ, ox)
        FeMul(_pJ, _pJ, _pC)
        FeCanonicalize(_pJ)
        FeCanonicalize(_pB)
        if !FeEquals(_pJ, _pB) {
            return false
        }

        FeCanonicalize(ox)
        if FeIsZero(ox) && xSign != 0U {
            return false
        }
        if uint8(ox[0] & 1L) != xSign {
            FeNeg(ox, ox)
            FeCanonicalize(ox)
        }
        FeSetOne(oz)
        return true
    }

    /// Checks whether a 57-byte little-endian scalar is strictly less than the Ed448 subgroup order L.
    /// @param s57 Source byte array.
    /// @param off Starting byte offset.
    /// @returns True iff `s57[56] == 0` and `s57[0..55] < L`.
    private func IsCanonicalScalarLtL(s57[]uint8, off int32) bool {
        if s57[off + 56] != 0U {
            return false
        }
        var borrow uint64 = 0UL
        var i int32 = 0
        while i < 7 {
            let w = BpkgProtocol.ReadU64Le(s57, off + (i * 8))
            let lw = _orderL[i]
            let sub1 = w - lw
            let b1 = if w < lw {
                1UL
            } else {
                0UL
            }
            let b2 = if sub1 < borrow {
                1UL
            } else {
                0UL
            }
            borrow = b1 | b2
            i = i + 1
        }
        return borrow != 0UL
    }

    /// Reduces a little-endian unsigned byte string of length <paramref name="inLen"/> modulo L in strict constant time into 57 bytes.
    /// @param src Little-endian unsigned integer bytes.
    /// @param inLen Exact byte length of <paramref name="src"/>.
    /// @param dst57 Destination 57-byte reduced scalar in [0, L).
    private func ReduceBytesModL(src[]uint8, inLen int32, dst57[]uint8) void {
        var i int32 = 0
        while i < 8 {
            _scAcc[i] = 0UL
            i = i + 1
        }
        var bit = (inLen * 8) - 1
        while bit >= 0 {
            var carry = uint64((src[bit >> 3] >> (bit & 7)) & 1U)
            i = 0
            while i < 8 {
                let nextCarry = _scAcc[i] >> 63
                _scAcc[i] = (_scAcc[i] << 1) | carry
                carry = nextCarry
                i = i + 1
            }

            var borrow uint64 = 0UL
            i = 0
            while i < 8 {
                let w = _scAcc[i]
                let lw = _orderL[i]
                let sub1 = w - lw
                let b1 = if w < lw {
                    1UL
                } else {
                    0UL
                }
                let sub2 = sub1 - borrow
                let b2 = if sub1 < borrow {
                    1UL
                } else {
                    0UL
                }
                _scDiff[i] = sub2
                borrow = b1 | b2
                i = i + 1
            }

            let mask = borrow - 1UL
            i = 0
            while i < 8 {
                _scAcc[i] = (_scAcc[i] & (~mask)) | (_scDiff[i] & mask)
                i = i + 1
            }
            bit = bit - 1
        }

        i = 0
        while i < 7 {
            BpkgProtocol.WriteU64Le(dst57, i * 8, _scAcc[i])
            i = i + 1
        }
        dst57[56] = 0U
    }

    /// Computes `S = (r + k * a) mod L` in constant time and writes the 57-byte little-endian result into <paramref name="dst"/>.
    /// @param r57 57-byte nonce scalar r.
    /// @param k57 57-byte challenge scalar k.
    /// @param a57 57-byte clamped private scalar a.
    /// @param dst Destination byte array.
    /// @param dstOff Starting byte offset for the 57-byte result S.
    private func ScalarMulAddModL(r57[]uint8, k57[]uint8, a57[]uint8, dst[]uint8, dstOff int32) void {
        var i int32 = 0
        while i < 15 {
            _mulA[i] = ReadU32Padded57(k57, i * 4)
            _mulB[i] = ReadU32Padded57(a57, i * 4)
            i = i + 1
        }
        i = 0
        while i < 30 {
            _mulProd[i] = 0U
            i = i + 1
        }
        i = 0
        while i < 15 {
            var carry uint64 = 0UL
            let ai = uint64(_mulA[i])
            var j int32 = 0
            while j < 15 {
                let sum = uint64(_mulProd[i + j]) + (ai * uint64(_mulB[j])) + carry
                _mulProd[i + j] = uint32(sum & 0xFFFFFFFFUL)
                carry = sum >> 32
                j = j + 1
            }
            _mulProd[i + 15] = uint32(carry)
            i = i + 1
        }

        var addCarry uint64 = 0UL
        i = 0
        while i < 15 {
            let sum = uint64(_mulProd[i]) + uint64(ReadU32Padded57(r57, i * 4)) + addCarry
            _mulProd[i] = uint32(sum & 0xFFFFFFFFUL)
            addCarry = sum >> 32
            i = i + 1
        }
        while i < 30 {
            let sum = uint64(_mulProd[i]) + addCarry
            _mulProd[i] = uint32(sum & 0xFFFFFFFFUL)
            addCarry = sum >> 32
            i = i + 1
        }

        i = 0
        while i < 30 {
            let v = _mulProd[i]
            _prodBytes[(i * 4) + 0] = uint8(v & 0xFFU)
            _prodBytes[(i * 4) + 1] = uint8((v >> 8) & 0xFFU)
            _prodBytes[(i * 4) + 2] = uint8((v >> 16) & 0xFFU)
            _prodBytes[(i * 4) + 3] = uint8((v >> 24) & 0xFFU)
            i = i + 1
        }

        ReduceBytesModL(_prodBytes, 120, _pubTmp)
        i = 0
        while i < KeyBytes {
            dst[dstOff + i] = _pubTmp[i]
            i = i + 1
        }
    }

    /// Reads one little-endian 32-bit word from a 57-byte scalar array, zero-padding past byte 56.
    /// @param src57 57-byte scalar array.
    /// @param off Starting byte offset.
    /// @returns Zero-padded 32-bit unsigned word.
    private func ReadU32Padded57(src57[]uint8, off int32) uint32 {
        let b0 = if off < KeyBytes {
            uint32(src57[off])
        } else {
            0U
        }
        let b1 = if (off + 1) < KeyBytes {
            uint32(src57[off + 1])
        } else {
            0U
        }
        let b2 = if (off + 2) < KeyBytes {
            uint32(src57[off + 2])
        } else {
            0U
        }
        let b3 = if (off + 3) < KeyBytes {
            uint32(src57[off + 3])
        } else {
            0U
        }
        return b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)
    }

    /// Sets field element <paramref name="dst"/> to 0.
    /// @param dst Destination 16-limb field element.
    private func FeSetZero(dst[]int64) void {
        var i int32 = 0
        while i < 16 {
            dst[i] = 0L
            i = i + 1
        }
    }

    /// Sets field element <paramref name="dst"/> to 1.
    /// @param dst Destination 16-limb field element.
    private func FeSetOne(dst[]int64) void {
        dst[0] = 1L
        var i int32 = 1
        while i < 16 {
            dst[i] = 0L
            i = i + 1
        }
    }

    /// Copies field element <paramref name="src"/> into <paramref name="dst"/>.
    /// @param dst Destination 16-limb field element.
    /// @param src Source 16-limb field element.
    private func FeCopy(dst[]int64, src[]int64) void {
        var i int32 = 0
        while i < 16 {
            dst[i] = src[i]
            i = i + 1
        }
    }

    /// Conditionally replaces <paramref name="dst"/> with <paramref name="src"/> when <paramref name="bit"/> == 1 in constant time.
    /// @param dst Destination 16-limb field element.
    /// @param src Source 16-limb field element.
    /// @param bit Selection bit (0 or 1).
    private func FeCMov(dst[]int64, src[]int64, bit int64) void {
        let mask = 0L - (bit & 1L)
        var i int32 = 0
        while i < 16 {
            dst[i] = (dst[i] & (~mask)) | (src[i] & mask)
            i = i + 1
        }
    }

    /// Propagates 28-bit carries with Goldilocks wrap `2^448 == 2^224 + 1 (mod p)` three times so every limb sits strictly in `[0, 2^28)`.
    /// @param r 16-limb non-negative field element reduced in place.
    private func FeReduceLimbs(r[]int64) void {
        var pass int32 = 0
        while pass < 3 {
            var c int64 = 0L
            var i int32 = 0
            while i < 16 {
                let v = r[i] + c
                r[i] = v & 0x0FFFFFFFL
                c = v >> 28
                i = i + 1
            }
            r[0] = r[0] + c
            r[8] = r[8] + c
            pass = pass + 1
        }
    }

    /// Computes `(a + b) mod p` into <paramref name="dst"/>.
    /// @param dst Destination 16-limb field element.
    /// @param a First operand.
    /// @param b Second operand.
    private func FeAdd(dst[]int64, a[]int64, b[]int64) void {
        var i int32 = 0
        while i < 16 {
            dst[i] = a[i] + b[i]
            i = i + 1
        }
        FeReduceLimbs(dst)
    }

    /// Computes `(a - b) mod p` into <paramref name="dst"/> by adding `2p` to guarantee non-negative limbs before carry reduction.
    /// @param dst Destination 16-limb field element.
    /// @param a Minuend.
    /// @param b Subtrahend.
    private func FeSub(dst[]int64, a[]int64, b[]int64) void {
        var i int32 = 0
        while i < 16 {
            let p2 = if i == 8 {
                0x1FFFFFFCL
            } else {
                0x1FFFFFFEL
            }
            dst[i] = (a[i] + p2) - b[i]
            i = i + 1
        }
        FeReduceLimbs(dst)
    }

    /// Computes `(-a) mod p` into <paramref name="dst"/>.
    /// @param dst Destination 16-limb field element.
    /// @param a Operand.
    private func FeNeg(dst[]int64, a[]int64) void {
        var i int32 = 0
        while i < 16 {
            let p2 = if i == 8 {
                0x1FFFFFFCL
            } else {
                0x1FFFFFFEL
            }
            dst[i] = p2 - a[i]
            i = i + 1
        }
        FeReduceLimbs(dst)
    }

    /// Multiplies two Goldilocks field elements `(a * b) mod p` using 16 x 28-bit signed 64-bit limbs with zero 128-bit arithmetic.
    /// @param dst Destination 16-limb field element (may alias operands).
    /// @param a First operand with limbs in `[0, 2^28)`.
    /// @param b Second operand with limbs in `[0, 2^28)`.
    private func FeMul(dst[]int64, a[]int64, b[]int64) void {
        var k int32 = 0
        while k < 32 {
            _mulT[k] = 0L
            k = k + 1
        }
        var i int32 = 0
        while i < 16 {
            let ai = a[i]
            var j int32 = 0
            while j < 16 {
                _mulT[i + j] = _mulT[i + j] + (ai * b[j])
                j = j + 1
            }
            i = i + 1
        }
        i = 0
        while i < 8 {
            let b0 = _mulT[i]
            let b1 = _mulT[8 + i]
            let b2 = _mulT[16 + i]
            let b3 = _mulT[24 + i]
            dst[i] = b0 + b2 + b3
            dst[8 + i] = b1 + b2 + b3 + b3
            i = i + 1
        }
        FeReduceLimbs(dst)
    }

    /// Computes `a^2 mod p` into <paramref name="dst"/>.
    /// @param dst Destination 16-limb field element.
    /// @param a Operand.
    private func FeSq(dst[]int64, a[]int64) void {
        FeMul(dst, a, a)
    }

    /// Squares <paramref name="dst"/> in place <paramref name="count"/> times modulo p.
    /// @param dst Field element updated in place.
    /// @param count Number of squarings to apply.
    private func FeSqN(dst[]int64, count int32) void {
        var i int32 = 0
        while i < count {
            FeMul(dst, dst, dst)
            i = i + 1
        }
    }

    /// Computes `x^((p - 3) / 4) mod p = x^(2^446 - 2^222 - 1) mod p` in constant time using a fixed addition chain.
    /// @param dst Destination 16-limb field element.
    /// @param x Input field element.
    private func FePowPMinus3Div4(dst[]int64, x[]int64) void {
        FeSq(_t0, x)
        FeMul(_t0, _t0, x)

        FeSq(_t1, _t0)
        FeMul(_t1, _t1, x)

        FeCopy(_t2, _t1)
        FeSqN(_t2, 3)
        FeMul(_t2, _t2, _t1)

        FeCopy(_t3, _t2)
        FeSqN(_t3, 6)
        FeMul(_t3, _t3, _t2)

        FeCopy(_t4, _t3)
        FeSqN(_t4, 12)
        FeMul(_t4, _t4, _t3)
        FeSqN(_t4, 3)
        FeMul(_t4, _t4, _t1)

        FeCopy(_t5, _t4)
        FeSqN(_t5, 27)
        FeMul(_t5, _t5, _t4)
        FeSq(_t5, _t5)
        FeMul(_t5, _t5, x)

        FeCopy(_t2, _t5)
        FeSqN(_t2, 55)
        FeMul(_t2, _t2, _t5)
        FeSq(_t2, _t2)
        FeMul(_t2, _t2, x)

        FeCopy(_t3, _t2)
        FeSqN(_t3, 111)
        FeMul(_t3, _t3, _t2)

        FeSq(_t4, _t3)
        FeMul(_t4, _t4, x)

        FeSqN(_t4, 223)
        FeMul(dst, _t4, _t3)
    }

    /// Computes the modular multiplicative inverse `x^(p - 2) mod p = (x^((p - 3)/4))^4 * x` in constant time.
    /// @param dst Destination 16-limb field element.
    /// @param x Input field element.
    private func FeInv(dst[]int64, x[]int64) void {
        FePowPMinus3Div4(_t0, x)
        FeSq(_t0, _t0)
        FeSq(_t0, _t0)
        FeMul(dst, _t0, x)
    }

    /// Canonically reduces a `[0, 2^448 - 1]` field element into `[0, p)` in constant time.
    /// @param a Field element canonicalized in place.
    private func FeCanonicalize(a[]int64) void {
        FeReduceLimbs(a)
        var borrow int64 = 0L
        var i int32 = 0
        while i < 16 {
            let pi = if i == 8 {
                0x0FFFFFFEL
            } else {
                0x0FFFFFFFL
            }
            let diff = a[i] - pi - borrow
            _t0[i] = diff & 0x0FFFFFFFL
            borrow = (diff >> 63) & 1L
            i = i + 1
        }
        let mask = borrow - 1L
        i = 0
        while i < 16 {
            a[i] = (a[i] & (~mask)) | (_t0[i] & mask)
            i = i + 1
        }
    }

    /// Returns true iff a 16-limb value with limbs in `[0, 2^28)` is strictly less than p.
    /// @param a Field element to range-check.
    /// @returns True iff `a < p`.
    private func FeIsCanonicalLtP(a[]int64) bool {
        var borrow int64 = 0L
        var i int32 = 0
        while i < 16 {
            let pi = if i == 8 {
                0x0FFFFFFEL
            } else {
                0x0FFFFFFFL
            }
            let diff = a[i] - pi - borrow
            borrow = (diff >> 63) & 1L
            i = i + 1
        }
        return borrow != 0L
    }

    /// Returns true iff canonical field element <paramref name="a"/> equals 0 in constant time.
    /// @param a Canonical field element in `[0, p)`.
    /// @returns True iff every limb is 0.
    private func FeIsZero(a[]int64) bool {
        var acc int64 = 0L
        var i int32 = 0
        while i < 16 {
            acc = acc | a[i]
            i = i + 1
        }
        return acc == 0L
    }

    /// Compares two canonical field elements in constant time.
    /// @param a First canonical field element in `[0, p)`.
    /// @param b Second canonical field element in `[0, p)`.
    /// @returns True iff all 16 limbs match.
    private func FeEquals(a[]int64, b[]int64) bool {
        var diff int64 = 0L
        var i int32 = 0
        while i < 16 {
            diff = diff | (a[i] ^ b[i])
            i = i + 1
        }
        return diff == 0L
    }

    /// Serializes a canonical 16 x 28-bit field element into 56 little-endian bytes.
    /// @param a Canonical field element in `[0, p)`.
    /// @param dst Destination byte array.
    /// @param off Starting byte offset.
    private func FeToBytes56(a[]int64, dst[]uint8, off int32) void {
        var g int32 = 0
        while g < 8 {
            let b = off + (g * 7)
            let l0 = a[2 * g]
            let l1 = a[(2 * g) + 1]
            dst[b + 0] = uint8(l0 & 0xFFL)
            dst[b + 1] = uint8((l0 >> 8) & 0xFFL)
            dst[b + 2] = uint8((l0 >> 16) & 0xFFL)
            dst[b + 3] = uint8(((l0 >> 24) & 0x0FL) | ((l1 & 0x0FL) << 4))
            dst[b + 4] = uint8((l1 >> 4) & 0xFFL)
            dst[b + 5] = uint8((l1 >> 12) & 0xFFL)
            dst[b + 6] = uint8((l1 >> 20) & 0xFFL)
            g = g + 1
        }
    }

    /// Deserializes 56 little-endian bytes into 16 x 28-bit field limbs.
    /// @param src Source byte array.
    /// @param off Starting byte offset.
    /// @param dst Destination 16-limb field element.
    private func FeFromBytes56(src[]uint8, off int32, dst[]int64) void {
        var g int32 = 0
        while g < 8 {
            let b = off + (g * 7)
            let b0 = int64(src[b + 0])
            let b1 = int64(src[b + 1])
            let b2 = int64(src[b + 2])
            let b3 = int64(src[b + 3])
            let b4 = int64(src[b + 4])
            let b5 = int64(src[b + 5])
            let b6 = int64(src[b + 6])
            dst[2 * g] = b0 | (b1 << 8) | (b2 << 16) | ((b3 & 0x0FL) << 24)
            dst[(2 * g) + 1] = (b3 >> 4) | (b4 << 4) | (b5 << 12) | (b6 << 20)
            g = g + 1
        }
    }
}
