package Basalt.Sip.Network

import Basalt.Sip.Common

/// Pure-G# RFC 7748 X25519 key exchange and RFC 8032 Ed25519 signature verification over GF(2^255 - 19) using 16-limb signed integer arithmetic.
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
        let z = [32]uint8{}
        var i int32 = 0
        while i < 32 {
            z[i] = scalar[i]
            i = i + 1
        }
        z[0] = uint8(uint32(z[0]) & 248U)
        z[31] = uint8((uint32(z[31]) & 127U) | 64U)

        let x = [16]int64{}
        let a = [16]int64{}
        let b = [16]int64{}
        let c = [16]int64{}
        let d = [16]int64{}
        let e = [16]int64{}
        let f = [16]int64{}

        Unpack25519(x, uCoord)
        i = 0
        while i < 16 {
            b[i] = x[i]
            a[i] = 0L
            c[i] = 0L
            d[i] = 0L
            i = i + 1
        }
        a[0] = 1L
        d[0] = 1L

        var pos int32 = 254
        while pos >= 0 {
            let bit = int64((uint32(z[pos >> 3]) >> (pos & 7)) & 1U)
            Sel25519(a, b, bit)
            Sel25519(c, d, bit)
            FeAdd(e, a, c)
            FeSub(a, a, c)
            FeAdd(c, b, d)
            FeSub(b, b, d)
            FeSqr(d, e)
            FeSqr(f, a)
            FeMul(a, c, a)
            FeMul(c, b, e)
            FeAdd(e, a, c)
            FeSub(a, a, c)
            FeSqr(b, a)
            FeSub(c, d, f)
            FeMul(a, c, _fe121665)
            FeAdd(a, a, d)
            FeMul(c, c, a)
            FeMul(a, d, f)
            FeMul(d, b, x)
            FeSqr(b, e)
            Sel25519(a, b, bit)
            Sel25519(c, d, bit)
            pos = pos - 1
        }

        FeInv(c, c)
        FeMul(a, a, c)
        Pack25519(outShared, a)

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
        let basePt = [32]uint8{}
        basePt[0] = 9U
        return X25519(scalar, basePt, outPub)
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
        let h = [64]uint8{}
        let prefix = [64]uint8{}
        var i int32 = 0
        while i < 32 {
            prefix[i] = sig[i]
            prefix[32 + i] = pubKey[i]
            i = i + 1
        }
        Sha256And512.Sha512Prefix64AndAddr(prefix, msgAddr, msgLen, h)
        return FinishEd25519Verify(pubKey, sig, h)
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
        let h = [64]uint8{}
        let prefix = [64]uint8{}
        var i int32 = 0
        while i < 32 {
            prefix[i] = sig[i]
            prefix[32 + i] = pubKey[i]
            i = i + 1
        }
        Sha256And512.Sha512ThreeParts(prefix, part1, len1, part2, len2, h)
        return FinishEd25519Verify(pubKey, sig, h)
    }

    /// Completes Ed25519 verification [S]B - [h]A == R given the precomputed 64-byte SHA-512 challenge <paramref name="h64"/>.
    /// @param pubKey 32-byte public key A.
    /// @param sig 64-byte signature (R || S).
    /// @param h64 64-byte SHA-512(R || A || M) challenge digest.
    /// @returns True when the group equation holds and A/R are valid curve points.
    private func FinishEd25519Verify(pubKey[]uint8, sig[]uint8, h64[]uint8) bool {
        let pAx = [16]int64{}
        let pAy = [16]int64{}
        let pAz = [16]int64{}
        let pAt = [16]int64{}
        if !UnpackNegPoint(pAx, pAy, pAz, pAt, pubKey) {
            return false
        }

        let hRed = [32]uint8{}
        ReduceModL(hRed, h64)

        let pRx = [16]int64{}
        let pRy = [16]int64{}
        let pRz = [16]int64{}
        let pRt = [16]int64{}
        ScalarMultPoint(pRx, pRy, pRz, pRt, pAx, pAy, pAz, pAt, hRed)

        let sBytes = [32]uint8{}
        var i int32 = 0
        while i < 32 {
            sBytes[i] = sig[32 + i]
            i = i + 1
        }
        let sBx = [16]int64{}
        let sBy = [16]int64{}
        let sBz = [16]int64{}
        let sBt = [16]int64{}
        let bx = [16]int64{}
        let by = [16]int64{}
        let bz = [16]int64{}
        let bt = [16]int64{}
        FeCopy(bx, _feBx)
        FeCopy(by, _feBy)
        FeCopy(bz, _feOne)
        FeMul(bt, bx, by)
        ScalarMultPoint(sBx, sBy, sBz, sBt, bx, by, bz, bt, sBytes)

        PointAdd(pRx, pRy, pRz, pRt, sBx, sBy, sBz, sBt)
        let checkR = [32]uint8{}
        PackPoint(checkR, pRx, pRy, pRz)

        let expectedR = [32]uint8{}
        i = 0
        while i < 32 {
            expectedR[i] = sig[i]
            i = i + 1
        }
        return Sha256And512.ConstantTimeEquals(checkR, expectedR, 32)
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
        let x = [64]int64{}
        var i int32 = 0
        while i < 64 {
            x[i] = int64(in64[i])
            i = i + 1
        }
        i = 63
        while i >= 32 {
            var carry int64 = 0L
            var j = i - 32
            let k = i - 12
            while j < k {
                x[j] = x[j] + carry - (16L * x[i] * int64(_orderL[j - (i - 32)]))
                carry = (x[j] + 128L) >> 8
                x[j] = x[j] - (carry << 8)
                j = j + 1
            }
            x[j] = x[j] + carry
            x[i] = 0L
            i = i - 1
        }
        var carry2 int64 = 0L
        var j2 int32 = 0
        while j2 < 32 {
            x[j2] = x[j2] + carry2 - ((x[31] >> 4) * int64(_orderL[j2]))
            carry2 = x[j2] >> 8
            x[j2] = x[j2] & 255L
            j2 = j2 + 1
        }
        j2 = 0
        while j2 < 32 {
            x[j2] = x[j2] - (carry2 * int64(_orderL[j2]))
            j2 = j2 + 1
        }
        i = 0
        while i < 32 {
            if i < 31 {
                x[i + 1] = x[i + 1] + (x[i] >> 8)
            }
            out32[i] = uint8(x[i] & 255L)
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
        let num = [16]int64{}
        let den = [16]int64{}
        let den2 = [16]int64{}
        let den4 = [16]int64{}
        let den6 = [16]int64{}
        let chk = [16]int64{}
        let t = [16]int64{}

        FeCopy(oz, _feOne)
        Unpack25519(oy, enc)
        FeSqr(num, oy)
        FeMul(den, num, _feD)
        FeSub(num, num, oz)
        FeAdd(den, oz, den)

        FeSqr(den2, den)
        FeSqr(den4, den2)
        FeMul(den6, den4, den2)
        FeMul(t, den6, num)
        FeMul(t, t, den)

        FePow2523(t, t)
        FeMul(t, t, num)
        FeMul(t, t, den)
        FeMul(t, t, den)
        FeMul(ox, t, den)

        FeSqr(chk, ox)
        FeMul(chk, chk, den)
        if Neq25519(chk, num) {
            FeMul(ox, ox, _feI)
        }
        FeSqr(chk, ox)
        FeMul(chk, chk, den)
        if Neq25519(chk, num) {
            return false
        }

        if Par25519(ox) == int32(enc[31] >> 7) {
            let zero = [16]int64{}
            FeSub(ox, zero, ox)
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
        let zi = [16]int64{}
        let tx = [16]int64{}
        let ty = [16]int64{}
        FeInv(zi, pz)
        FeMul(tx, px, zi)
        FeMul(ty, py, zi)
        Pack25519(out32, ty)
        out32[31] = uint8(uint32(out32[31]) ^ (uint32(Par25519(tx)) << 7))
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
        let a = [16]int64{}
        let b = [16]int64{}
        let c = [16]int64{}
        let d = [16]int64{}
        let e = [16]int64{}
        let f = [16]int64{}
        let g = [16]int64{}
        let h = [16]int64{}
        let t = [16]int64{}

        FeSub(a, py, px)
        FeSub(t, qy, qx)
        FeMul(a, a, t)
        FeAdd(b, px, py)
        FeAdd(t, qx, qy)
        FeMul(b, b, t)
        FeMul(c, pt, qt)
        FeMul(c, c, _feD2)
        FeMul(d, pz, qz)
        FeAdd(d, d, d)
        FeSub(e, b, a)
        FeSub(f, d, c)
        FeAdd(g, d, c)
        FeAdd(h, b, a)
        FeMul(px, e, f)
        FeMul(py, h, g)
        FeMul(pz, g, f)
        FeMul(pt, e, h)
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
        let ax = [16]int64{}
        let ay = [16]int64{}
        let az = [16]int64{}
        let at = [16]int64{}
        FeCopy(ax, qx)
        FeCopy(ay, qy)
        FeCopy(az, qz)
        FeCopy(at, qt)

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
            CSwapPoint(ox, oy, oz, ot, ax, ay, az, at, b)
            PointAdd(ax, ay, az, at, ox, oy, oz, ot)
            PointAdd(ox, oy, oz, ot, ox, oy, oz, ot)
            CSwapPoint(ox, oy, oz, ot, ax, ay, az, at, b)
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
        let m = [16]int64{}
        let t = [16]int64{}
        FeCopy(t, n)
        Car25519(t)
        Car25519(t)
        Car25519(t)
        var j int32 = 0
        while j < 2 {
            m[0] = t[0] - 0xFFEDL
            var i int32 = 1
            while i < 15 {
                m[i] = t[i] - 0xFFFFL - ((m[i - 1] >> 16) & 1L)
                m[i - 1] = m[i - 1] & 0xFFFFL
                i = i + 1
            }
            m[15] = t[15] - 0x7FFFL - ((m[14] >> 16) & 1L)
            let b = (m[15] >> 16) & 1L
            m[14] = m[14] & 0xFFFFL
            Sel25519(t, m, 1L - b)
            j = j + 1
        }
        var k int32 = 0
        while k < 16 {
            o[2 * k] = uint8(t[k] & 0xFFL)
            o[2 * k + 1] = uint8((t[k] >> 8) & 0xFFL)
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
        let t = [31]int64{}
        var i int32 = 0
        while i < 16 {
            var j int32 = 0
            while j < 16 {
                t[i + j] = t[i + j] + (a[i] * b[j])
                j = j + 1
            }
            i = i + 1
        }
        i = 0
        while i < 15 {
            t[i] = t[i] + (38L * t[i + 16])
            i = i + 1
        }
        i = 0
        while i < 16 {
            o[i] = t[i]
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
        let c = [16]int64{}
        FeCopy(c, a)
        var i int32 = 253
        while i >= 0 {
            FeSqr(c, c)
            if i != 2 && i != 4 {
                FeMul(c, c, a)
            }
            i = i - 1
        }
        FeCopy(o, c)
    }

    /// Raises <paramref name="a"/> to the power (p-5)/8 = 2^252 - 3 in GF(2^255 - 19).
    /// @param o Destination field element.
    /// @param a Input operand.
    private func FePow2523(o[]int64, a[]int64) void {
        let c = [16]int64{}
        FeCopy(c, a)
        var i int32 = 250
        while i >= 0 {
            FeSqr(c, c)
            if i != 1 {
                FeMul(c, c, a)
            }
            i = i - 1
        }
        FeCopy(o, c)
    }

    /// Returns true when two field elements <paramref name="a"/> and <paramref name="b"/> are unequal in GF(2^255 - 19).
    /// @param a First field element.
    /// @param b Second field element.
    /// @returns True when <paramref name="a"/> != <paramref name="b"/>.
    private func Neq25519(a[]int64, b[]int64) bool {
        let c = [32]uint8{}
        let d = [32]uint8{}
        Pack25519(c, a)
        Pack25519(d, b)
        return !Sha256And512.ConstantTimeEquals(c, d, 32)
    }

    /// Returns the least-significant parity bit (0 or 1) of canonical field element <paramref name="a"/>.
    /// @param a Input field element.
    /// @returns 0 or 1.
    private func Par25519(a[]int64) int32 {
        let d = [32]uint8{}
        Pack25519(d, a)
        return int32(d[0] & 1U)
    }
}
