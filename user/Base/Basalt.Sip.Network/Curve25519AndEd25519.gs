package Basalt.Sip.Network

import Basalt.Sip.Common

/// RFC 7748 X25519 key exchange and RFC 8032 Ed25519 signature verification over GF(2^255 - 19) using 16-limb signed integer arithmetic.
/// Field and curve arithmetic follows TweetNaCl (public domain). See THIRD-PARTY-NOTICES.txt.
public shared class Curve25519AndEd25519 {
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

    /// Constant 121665 (a24 = (486662 - 2)/4) in 16-limb form.
    private var _fe121665[]int64 = [16]int64{}

    /// Constant 1 in 16-limb form.
    private var _feOne[]int64 = [16]int64{}

    /// Ed25519 group order L bytes in little-endian order (32 bytes).
    private var _orderL[]uint8 = [32]uint8{}

    /// True once curve constants have been initialized.
    private var _constReady bool = false

    /// Reusable 31-limb accumulator for field multiplication.
    private var _mulT[]int64 = [31]int64{}

    /// Reusable 16-limb reduction workspace M for field packing.
    private var _packM[]int64 = [16]int64{}

    /// Reusable 16-limb reduction workspace T for field packing.
    private var _packT[]int64 = [16]int64{}

    /// Reusable 32-byte parity packing workspace.
    private var _parD[]uint8 = [32]uint8{}

    /// Reusable 32-byte first operand workspace for field inequality checks.
    private var _neqC[]uint8 = [32]uint8{}

    /// Reusable 32-byte second operand workspace for field inequality checks.
    private var _neqD[]uint8 = [32]uint8{}

    /// Reusable 16-limb accumulator for field inversion.
    private var _invC[]int64 = [16]int64{}

    /// Reusable 16-limb accumulator for 2^252 - 3 exponentiation.
    private var _powC[]int64 = [16]int64{}

    /// Reusable 16-limb point-addition scratch register A.
    private var _paA[]int64 = [16]int64{}

    /// Reusable 16-limb point-addition scratch register B.
    private var _paB[]int64 = [16]int64{}

    /// Reusable 16-limb point-addition scratch register C.
    private var _paC[]int64 = [16]int64{}

    /// Reusable 16-limb point-addition scratch register D.
    private var _paD[]int64 = [16]int64{}

    /// Reusable 16-limb point-addition scratch register E.
    private var _paE[]int64 = [16]int64{}

    /// Reusable 16-limb point-addition scratch register F.
    private var _paF[]int64 = [16]int64{}

    /// Reusable 16-limb point-addition scratch register G.
    private var _paG[]int64 = [16]int64{}

    /// Reusable 16-limb point-addition scratch register H.
    private var _paH[]int64 = [16]int64{}

    /// Reusable 16-limb point-addition scratch register T.
    private var _paT[]int64 = [16]int64{}

    /// Reusable 16-limb scalar-multiplication point X workspace.
    private var _smAx[]int64 = [16]int64{}

    /// Reusable 16-limb scalar-multiplication point Y workspace.
    private var _smAy[]int64 = [16]int64{}

    /// Reusable 16-limb scalar-multiplication point Z workspace.
    private var _smAz[]int64 = [16]int64{}

    /// Reusable 16-limb scalar-multiplication point T workspace.
    private var _smAt[]int64 = [16]int64{}

    /// Reusable 16-limb Z-inverse workspace for point encoding.
    private var _ppZi[]int64 = [16]int64{}

    /// Reusable 16-limb affine X workspace for point encoding.
    private var _ppTx[]int64 = [16]int64{}

    /// Reusable 16-limb affine Y workspace for point encoding.
    private var _ppTy[]int64 = [16]int64{}

    /// Reusable 16-limb numerator workspace for point unpacking.
    private var _unpNum[]int64 = [16]int64{}

    /// Reusable 16-limb denominator workspace for point unpacking.
    private var _unpDen[]int64 = [16]int64{}

    /// Reusable 16-limb squared denominator workspace for point unpacking.
    private var _unpDen2[]int64 = [16]int64{}

    /// Reusable 16-limb fourth-power denominator workspace for point unpacking.
    private var _unpDen4[]int64 = [16]int64{}

    /// Reusable 16-limb sixth-power denominator workspace for point unpacking.
    private var _unpDen6[]int64 = [16]int64{}

    /// Reusable 16-limb square-root check workspace for point unpacking.
    private var _unpChk[]int64 = [16]int64{}

    /// Reusable 16-limb candidate root workspace for point unpacking.
    private var _unpT[]int64 = [16]int64{}

    /// Immutable all-zero 16-limb field element used for point negation.
    private var _unpZero[]int64 = [16]int64{}

    /// Reusable 64-limb signed accumulator for Ed25519 modulo-L scalar reduction.
    private var _redX[]int64 = [64]int64{}

    /// Reusable 32-byte X25519 base point u-coordinate buffer.
    private var _xBasePt[]uint8 = [32]uint8{}

    /// Reusable 32-byte clamped X25519 scalar workspace.
    private var _xZ[]uint8 = [32]uint8{}

    /// Reusable 16-limb X25519 ladder u-coordinate workspace.
    private var _xX[]int64 = [16]int64{}

    /// Reusable 16-limb X25519 ladder register A.
    private var _xA[]int64 = [16]int64{}

    /// Reusable 16-limb X25519 ladder register B.
    private var _xB[]int64 = [16]int64{}

    /// Reusable 16-limb X25519 ladder register C.
    private var _xC[]int64 = [16]int64{}

    /// Reusable 16-limb X25519 ladder register D.
    private var _xD[]int64 = [16]int64{}

    /// Reusable 16-limb X25519 ladder register E.
    private var _xE[]int64 = [16]int64{}

    /// Reusable 16-limb X25519 ladder register F.
    private var _xF[]int64 = [16]int64{}

    /// Reusable 64-byte SHA-512 challenge digest workspace for Ed25519 verification.
    private var _edH[]uint8 = [64]uint8{}

    /// Reusable 64-byte R concatenated with A prefix workspace for Ed25519 verification.
    private var _edPrefix[]uint8 = [64]uint8{}

    /// Reusable 32-byte reduced challenge scalar workspace for Ed25519 verification.
    private var _edHRed[]uint8 = [32]uint8{}

    /// Reusable 32-byte signature scalar S workspace for Ed25519 verification.
    private var _edSBytes[]uint8 = [32]uint8{}

    /// Reusable 32-byte recomputed R encoding workspace for Ed25519 verification.
    private var _edCheckR[]uint8 = [32]uint8{}

    /// Reusable 32-byte expected R encoding workspace for Ed25519 verification.
    private var _edExpR[]uint8 = [32]uint8{}

    /// Reusable 16-limb unpacked public key X coordinate for Ed25519 verification.
    private var _edPax[]int64 = [16]int64{}

    /// Reusable 16-limb unpacked public key Y coordinate for Ed25519 verification.
    private var _edPay[]int64 = [16]int64{}

    /// Reusable 16-limb unpacked public key Z coordinate for Ed25519 verification.
    private var _edPaz[]int64 = [16]int64{}

    /// Reusable 16-limb unpacked public key T coordinate for Ed25519 verification.
    private var _edPat[]int64 = [16]int64{}

    /// Reusable 16-limb accumulated check point X coordinate for Ed25519 verification.
    private var _edPrx[]int64 = [16]int64{}

    /// Reusable 16-limb accumulated check point Y coordinate for Ed25519 verification.
    private var _edPry[]int64 = [16]int64{}

    /// Reusable 16-limb accumulated check point Z coordinate for Ed25519 verification.
    private var _edPrz[]int64 = [16]int64{}

    /// Reusable 16-limb accumulated check point T coordinate for Ed25519 verification.
    private var _edPrt[]int64 = [16]int64{}

    /// Reusable 16-limb base multiple X coordinate for Ed25519 verification.
    private var _edSbx[]int64 = [16]int64{}

    /// Reusable 16-limb base multiple Y coordinate for Ed25519 verification.
    private var _edSby[]int64 = [16]int64{}

    /// Reusable 16-limb base multiple Z coordinate for Ed25519 verification.
    private var _edSbz[]int64 = [16]int64{}

    /// Reusable 16-limb base multiple T coordinate for Ed25519 verification.
    private var _edSbt[]int64 = [16]int64{}

    /// Reusable 16-limb base point X workspace for Ed25519 verification.
    private var _edBx[]int64 = [16]int64{}

    /// Reusable 16-limb base point Y workspace for Ed25519 verification.
    private var _edBy[]int64 = [16]int64{}

    /// Reusable 16-limb base point Z workspace for Ed25519 verification.
    private var _edBz[]int64 = [16]int64{}

    /// Reusable 16-limb base point T workspace for Ed25519 verification.
    private var _edBt[]int64 = [16]int64{}

    /// Initializes Curve25519 and Ed25519 field and curve constants once.
    public func EnsureConstants() void {
        if _constReady {
            return
        }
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
        _feBy[1] = 0x6666L
        _feBy[2] = 0x6666L
        _feBy[3] = 0x6666L
        _feBy[4] = 0x6666L
        _feBy[5] = 0x6666L
        _feBy[6] = 0x6666L
        _feBy[7] = 0x6666L
        _feBy[8] = 0x6666L
        _feBy[9] = 0x6666L
        _feBy[10] = 0x6666L
        _feBy[11] = 0x6666L
        _feBy[12] = 0x6666L
        _feBy[13] = 0x6666L
        _feBy[14] = 0x6666L
        _feBy[15] = 0x6666L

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

        var i int32 = 0
        while i < 16 {
            _fe121665[i] = 0L
            _feOne[i] = 0L
            i = i + 1
        }
        _fe121665[0] = 0xDB41L
        _fe121665[1] = 1L
        _feOne[0] = 1L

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
        _constReady = true
    }

    /// Computes RFC 7748 X25519 scalar multiplication <paramref name="scalar"/> * <paramref name="uCoord"/> into <paramref name="outShared"/> and rejects all-zero low-order outputs.
    /// @param scalar 32-byte private scalar.
    /// @param uCoord 32-byte peer public u-coordinate.
    /// @param outShared 32-byte destination shared secret.
    /// @returns True when the computed shared secret is non-zero.
    public func X25519(scalar[]uint8, uCoord[]uint8, outShared[]uint8) bool {
        EnsureConstants()
        var i int32 = 0
        while i < 32 {
            _xZ[i] = scalar[i]
            i = i + 1
        }
        _xZ[0] = uint8(uint32(_xZ[0]) & 248U)
        _xZ[31] = uint8((uint32(_xZ[31]) & 127U) | 64U)

        Unpack25519(_xX, uCoord)
        i = 0
        while i < 16 {
            _xB[i] = _xX[i]
            _xA[i] = 0L
            _xC[i] = 0L
            _xD[i] = 0L
            i = i + 1
        }
        _xA[0] = 1L
        _xD[0] = 1L

        var pos int32 = 254
        while pos >= 0 {
            let bit = int64((uint32(_xZ[pos >> 3]) >> (pos & 7)) & 1U)
            Sel25519(_xA, _xB, bit)
            Sel25519(_xC, _xD, bit)
            FeAdd(_xE, _xA, _xC)
            FeSub(_xA, _xA, _xC)
            FeAdd(_xC, _xB, _xD)
            FeSub(_xB, _xB, _xD)
            FeSqr(_xD, _xE)
            FeSqr(_xF, _xA)
            FeMul(_xA, _xC, _xA)
            FeMul(_xC, _xB, _xE)
            FeAdd(_xE, _xA, _xC)
            FeSub(_xA, _xA, _xC)
            FeSqr(_xB, _xA)
            FeSub(_xC, _xD, _xF)
            FeMul(_xA, _xC, _fe121665)
            FeAdd(_xA, _xA, _xD)
            FeMul(_xC, _xC, _xA)
            FeMul(_xA, _xD, _xF)
            FeMul(_xD, _xB, _xX)
            FeSqr(_xB, _xE)
            Sel25519(_xA, _xB, bit)
            Sel25519(_xC, _xD, bit)
            pos = pos - 1
        }

        FeInv(_xC, _xC)
        FeMul(_xA, _xA, _xC)
        Pack25519(outShared, _xA)

        var nz uint32 = 0U
        i = 0
        while i < 32 {
            nz = nz | uint32(outShared[i])
            i = i + 1
        }
        return nz != 0U
    }

    /// Computes RFC 7748 X25519 public key <paramref name="scalar"/> * 9 into <paramref name="outPub"/>.
    /// @param scalar 32-byte private scalar.
    /// @param outPub 32-byte destination public key.
    /// @returns True when the computed public key is non-zero.
    public func X25519Base(scalar[]uint8, outPub[]uint8) bool {
        _xBasePt[0] = 9U
        var i int32 = 1
        while i < 32 {
            _xBasePt[i] = 0U
            i = i + 1
        }
        return X25519(scalar, _xBasePt, outPub)
    }

    /// Verifies an RFC 8032 Ed25519 signature over <paramref name="msgLen"/> bytes at mapped virtual address <paramref name="msgAddr"/>.
    /// @param pubKey 32-byte Ed25519 public key.
    /// @param msgAddr Mapped readable virtual address of the signed message.
    /// @param msgLen Exact byte length of the signed message.
    /// @param sig 64-byte Ed25519 signature (R || S).
    /// @returns True when the signature is strictly canonical (S &lt; L) and cryptographically valid.
    public func Ed25519VerifyAddr(pubKey[]uint8, msgAddr uint64, msgLen uint32, sig[]uint8) bool {
        EnsureConstants()
        if !IsCanonicalScalarS(sig) {
            return false
        }
        var i int32 = 0
        while i < 32 {
            _edPrefix[i] = sig[i]
            _edPrefix[32 + i] = pubKey[i]
            i = i + 1
        }
        Sha256And512.Sha512Prefix64AndAddr(_edPrefix, msgAddr, msgLen, _edH)
        return FinishEd25519Verify(pubKey, sig, _edH)
    }

    /// Verifies an RFC 8032 Ed25519 signature over the concatenation of two byte arrays (<paramref name="part1"/> || <paramref name="part2"/>).
    /// @param pubKey 32-byte Ed25519 public key.
    /// @param part1 First message array.
    /// @param len1 Byte length of <paramref name="part1"/>.
    /// @param part2 Second message array.
    /// @param len2 Byte length of <paramref name="part2"/>.
    /// @param sig 64-byte Ed25519 signature (R || S).
    /// @returns True when the signature is strictly canonical and cryptographically valid.
    public func Ed25519VerifyTwoParts(
        pubKey[]uint8,
        part1[]uint8,
        len1 int32,
        part2[]uint8,
        len2 int32,
        sig[]uint8
    ) bool {
        EnsureConstants()
        if !IsCanonicalScalarS(sig) {
            return false
        }
        var i int32 = 0
        while i < 32 {
            _edPrefix[i] = sig[i]
            _edPrefix[32 + i] = pubKey[i]
            i = i + 1
        }
        Sha256And512.Sha512ThreeParts(_edPrefix, part1, len1, part2, len2, _edH)
        return FinishEd25519Verify(pubKey, sig, _edH)
    }

    /// Completes Ed25519 verification [S]B - [h]A == R given the precomputed 64-byte SHA-512 challenge <paramref name="h64"/>.
    /// @param pubKey 32-byte public key A.
    /// @param sig 64-byte signature (R || S).
    /// @param h64 64-byte SHA-512(R || A || M) challenge digest.
    /// @returns True when the group equation holds and A/R are valid curve points.
    private func FinishEd25519Verify(pubKey[]uint8, sig[]uint8, h64[]uint8) bool {
        if !UnpackNegPoint(_edPax, _edPay, _edPaz, _edPat, pubKey) {
            return false
        }

        ReduceModL(_edHRed, h64)
        ScalarMultPoint(_edPrx, _edPry, _edPrz, _edPrt, _edPax, _edPay, _edPaz, _edPat, _edHRed)

        var i int32 = 0
        while i < 32 {
            _edSBytes[i] = sig[32 + i]
            i = i + 1
        }
        FeCopy(_edBx, _feBx)
        FeCopy(_edBy, _feBy)
        FeCopy(_edBz, _feOne)
        FeMul(_edBt, _edBx, _edBy)
        ScalarMultPoint(_edSbx, _edSby, _edSbz, _edSbt, _edBx, _edBy, _edBz, _edBt, _edSBytes)

        PointAdd(_edPrx, _edPry, _edPrz, _edPrt, _edSbx, _edSby, _edSbz, _edSbt)
        PackPoint(_edCheckR, _edPrx, _edPry, _edPrz)

        i = 0
        while i < 32 {
            _edExpR[i] = sig[i]
            i = i + 1
        }
        return Sha256And512.ConstantTimeEquals(_edCheckR, _edExpR, 32)
    }

    /// Checks strictly that the 32-byte little-endian scalar S in <paramref name="sig"/>[32..63] satisfies S &lt; L.
    /// @param sig 64-byte Ed25519 signature.
    /// @returns True when S &lt; L.
    private func IsCanonicalScalarS(sig[]uint8) bool {
        var i int32 = 31
        while i >= 0 {
            let sb = sig[32 + i]
            let lb = _orderL[i]
            if sb < lb {
                return true
            }
            if sb > lb {
                return false
            }
            i = i - 1
        }
        return false
    }

    /// Reduces a 64-byte little-endian integer modulo the Ed25519 group order L into <paramref name="out32"/>.
    /// @param out32 32-byte reduced scalar output.
    /// @param in64 64-byte input integer.
    private func ReduceModL(out32[]uint8, in64[]uint8) void {
        var i int32 = 0
        while i < 64 {
            _redX[i] = int64(in64[i])
            i = i + 1
        }
        i = 63
        while i >= 32 {
            var carry int64 = 0L
            var j = i - 32
            let k = i - 12
            while j < k {
                _redX[j] = _redX[j] + carry - (16L * _redX[i] * int64(_orderL[j - (i - 32)]))
                carry = (_redX[j] + 128L) >> 8
                _redX[j] = _redX[j] - (carry << 8)
                j = j + 1
            }
            _redX[j] = _redX[j] + carry
            _redX[i] = 0L
            i = i - 1
        }
        var carry2 int64 = 0L
        var j2 int32 = 0
        while j2 < 32 {
            _redX[j2] = _redX[j2] + carry2 - ((_redX[31] >> 4) * int64(_orderL[j2]))
            carry2 = _redX[j2] >> 8
            _redX[j2] = _redX[j2] & 255L
            j2 = j2 + 1
        }
        j2 = 0
        while j2 < 32 {
            _redX[j2] = _redX[j2] - (carry2 * int64(_orderL[j2]))
            j2 = j2 + 1
        }
        i = 0
        while i < 32 {
            if i < 31 {
                _redX[i + 1] = _redX[i + 1] + (_redX[i] >> 8)
            }
            out32[i] = uint8(_redX[i] & 255L)
            i = i + 1
        }
    }

    /// Unpacks a 32-byte compressed Ed25519 point into negated extended coordinates (-X, Y, Z=1, T=-X*Y).
    /// @param ox Destination X coordinate (negated).
    /// @param oy Destination Y coordinate.
    /// @param oz Destination Z coordinate.
    /// @param ot Destination T coordinate.
    /// @param enc 32-byte compressed point encoding.
    /// @returns True when the encoding is a valid point on the twisted Edwards curve.
    private func UnpackNegPoint(ox[]int64, oy[]int64, oz[]int64, ot[]int64, enc[]uint8) bool {
        FeCopy(oz, _feOne)
        Unpack25519(oy, enc)
        FeSqr(_unpNum, oy)
        FeMul(_unpDen, _unpNum, _feD)
        FeSub(_unpNum, _unpNum, oz)
        FeAdd(_unpDen, oz, _unpDen)

        FeSqr(_unpDen2, _unpDen)
        FeSqr(_unpDen4, _unpDen2)
        FeMul(_unpDen6, _unpDen4, _unpDen2)
        FeMul(_unpT, _unpDen6, _unpNum)
        FeMul(_unpT, _unpT, _unpDen)

        FePow2523(_unpT, _unpT)
        FeMul(_unpT, _unpT, _unpNum)
        FeMul(_unpT, _unpT, _unpDen)
        FeMul(_unpT, _unpT, _unpDen)
        FeMul(ox, _unpT, _unpDen)

        FeSqr(_unpChk, ox)
        FeMul(_unpChk, _unpChk, _unpDen)
        if Neq25519(_unpChk, _unpNum) {
            FeMul(ox, ox, _feI)
        }
        FeSqr(_unpChk, ox)
        FeMul(_unpChk, _unpChk, _unpDen)
        if Neq25519(_unpChk, _unpNum) {
            return false
        }

        if Par25519(ox) == int32(enc[31] >> 7) {
            FeSub(ox, _unpZero, ox)
        }
        FeMul(ot, ox, oy)
        return true
    }

    /// Encodes an extended twisted Edwards point (X, Y, Z) into its 32-byte RFC 8032 compressed form.
    /// @param out32 32-byte destination array.
    /// @param px X coordinate.
    /// @param py Y coordinate.
    /// @param pz Z coordinate.
    private func PackPoint(out32[]uint8, px[]int64, py[]int64, pz[]int64) void {
        FeInv(_ppZi, pz)
        FeMul(_ppTx, px, _ppZi)
        FeMul(_ppTy, py, _ppZi)
        Pack25519(out32, _ppTy)
        out32[31] = uint8(uint32(out32[31]) ^ (uint32(Par25519(_ppTx)) << 7))
    }

    /// Adds extended twisted Edwards point Q into P in place.
    /// @param px P.X coordinate.
    /// @param py P.Y coordinate.
    /// @param pz P.Z coordinate.
    /// @param pt P.T coordinate.
    /// @param qx Q.X coordinate.
    /// @param qy Q.Y coordinate.
    /// @param qz Q.Z coordinate.
    /// @param qt Q.T coordinate.
    private func PointAdd(px[]int64, py[]int64, pz[]int64, pt[]int64, qx[]int64, qy[]int64, qz[]int64, qt[]int64) void {
        FeSub(_paA, py, px)
        FeSub(_paT, qy, qx)
        FeMul(_paA, _paA, _paT)
        FeAdd(_paB, px, py)
        FeAdd(_paT, qx, qy)
        FeMul(_paB, _paB, _paT)
        FeMul(_paC, pt, qt)
        FeMul(_paC, _paC, _feD2)
        FeMul(_paD, pz, qz)
        FeAdd(_paD, _paD, _paD)
        FeSub(_paE, _paB, _paA)
        FeSub(_paF, _paD, _paC)
        FeAdd(_paG, _paD, _paC)
        FeAdd(_paH, _paB, _paA)
        FeMul(px, _paE, _paF)
        FeMul(py, _paH, _paG)
        FeMul(pz, _paG, _paF)
        FeMul(pt, _paE, _paH)
    }

    /// Computes scalar multiplication [s]Q in extended twisted Edwards coordinates into (ox, oy, oz, ot).
    /// @param ox Result X coordinate.
    /// @param oy Result Y coordinate.
    /// @param oz Result Z coordinate.
    /// @param ot Result T coordinate.
    /// @param qx Base point X coordinate.
    /// @param qy Base point Y coordinate.
    /// @param qz Base point Z coordinate.
    /// @param qt Base point T coordinate.
    /// @param s 32-byte little-endian scalar.
    private func ScalarMultPoint(
        ox[]int64,
        oy[]int64,
        oz[]int64,
        ot[]int64,
        qx[]int64,
        qy[]int64,
        qz[]int64,
        qt[]int64,
        s[]uint8
    ) void {
        FeCopy(_smAx, qx)
        FeCopy(_smAy, qy)
        FeCopy(_smAz, qz)
        FeCopy(_smAt, qt)

        var i int32 = 0
        while i < 16 {
            ox[i] = 0L
            oy[i] = 0L
            oz[i] = 0L
            ot[i] = 0L
            i = i + 1
        }
        oy[0] = 1L
        oz[0] = 1L

        var bit int32 = 255
        while bit >= 0 {
            let b = int64((uint32(s[bit >> 3]) >> (bit & 7)) & 1U)
            CSwapPoint(ox, oy, oz, ot, _smAx, _smAy, _smAz, _smAt, b)
            PointAdd(_smAx, _smAy, _smAz, _smAt, ox, oy, oz, ot)
            PointAdd(ox, oy, oz, ot, ox, oy, oz, ot)
            CSwapPoint(ox, oy, oz, ot, _smAx, _smAy, _smAz, _smAt, b)
            bit = bit - 1
        }
    }

    /// Conditionally swaps two extended twisted Edwards points when <paramref name="b"/> == 1.
    /// @param px First X coordinate.
    /// @param py First Y coordinate.
    /// @param pz First Z coordinate.
    /// @param pt First T coordinate.
    /// @param qx Second X coordinate.
    /// @param qy Second Y coordinate.
    /// @param qz Second Z coordinate.
    /// @param qt Second T coordinate.
    /// @param b Selector bit (0 or 1).
    private func CSwapPoint(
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

    /// Unpacks a 32-byte little-endian integer into 16 16-bit limbs (masking bit 255).
    /// @param o Destination 16-limb field element.
    /// @param n Source 32-byte array.
    private func Unpack25519(o[]int64, n[]uint8) void {
        var i int32 = 0
        while i < 16 {
            o[i] = int64(n[2 * i]) + (int64(n[2 * i + 1]) << 8)
            i = i + 1
        }
        o[15] = o[15] & 0x7FFFL
    }

    /// Reduces and packs a 16-limb field element canonically modulo 2^255 - 19 into 32 bytes.
    /// @param o Destination 32-byte array.
    /// @param n Source 16-limb field element.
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
    /// @param o 16-limb field element.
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
    /// @param b Swap selector bit (0 or 1).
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

    /// Copies a 16-limb field element from <paramref name="src"/> to <paramref name="dst"/>.
    /// @param dst Destination field element.
    /// @param src Source field element.
    private func FeCopy(dst[]int64, src[]int64) void {
        var i int32 = 0
        while i < 16 {
            dst[i] = src[i]
            i = i + 1
        }
    }

    /// Adds two 16-limb field elements: o = a + b.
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

    /// Subtracts two 16-limb field elements: o = a - b.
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

    /// Multiplies two 16-limb field elements modulo 2^255 - 19: o = a * b.
    /// @param o Destination field element.
    /// @param a First operand.
    /// @param b Second operand.
    private func FeMul(o[]int64, a[]int64, b[]int64) void {
        var i int32 = 0
        while i < 31 {
            _mulT[i] = 0L
            i = i + 1
        }
        i = 0
        while i < 16 {
            var j int32 = 0
            while j < 16 {
                _mulT[i + j] = _mulT[i + j] + (a[i] * b[j])
                j = j + 1
            }
            i = i + 1
        }
        i = 0
        while i < 15 {
            _mulT[i] = _mulT[i] + (38L * _mulT[i + 16])
            i = i + 1
        }
        i = 0
        while i < 16 {
            o[i] = _mulT[i]
            i = i + 1
        }
        Car25519(o)
        Car25519(o)
    }

    /// Squares a 16-limb field element modulo 2^255 - 19: o = a^2.
    /// @param o Destination field element.
    /// @param a Input operand.
    private func FeSqr(o[]int64, a[]int64) void {
        FeMul(o, a, a)
    }

    /// Computes the multiplicative inverse in GF(2^255 - 19): o = a^(p-2).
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

    /// Raises <paramref name="a"/> to the power (p-5)/8 = 2^252 - 3 in GF(2^255 - 19).
    /// @param o Destination field element.
    /// @param a Input operand.
    private func FePow2523(o[]int64, a[]int64) void {
        FeCopy(_powC, a)
        var i int32 = 250
        while i >= 0 {
            FeSqr(_powC, _powC)
            if i != 1 {
                FeMul(_powC, _powC, a)
            }
            i = i - 1
        }
        FeCopy(o, _powC)
    }

    /// Returns true when two field elements <paramref name="a"/> and <paramref name="b"/> are unequal in GF(2^255 - 19).
    /// @param a First field element.
    /// @param b Second field element.
    /// @returns True when <paramref name="a"/> != <paramref name="b"/>.
    private func Neq25519(a[]int64, b[]int64) bool {
        Pack25519(_neqC, a)
        Pack25519(_neqD, b)
        return !Sha256And512.ConstantTimeEquals(_neqC, _neqD, 32)
    }

    /// Returns the least-significant parity bit (0 or 1) of canonical field element <paramref name="a"/>.
    /// @param a Input field element.
    /// @returns 0 or 1.
    private func Par25519(a[]int64) int32 {
        Pack25519(_parD, a)
        return int32(_parD[0] & 1U)
    }
}
