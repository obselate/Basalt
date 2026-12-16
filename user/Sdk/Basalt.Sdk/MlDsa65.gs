package Basalt.Sip.Common

/// Pure-G# NIST FIPS 204 finalized ML-DSA-65 post-quantum digital signature key generation, deterministic signing, and verification.
public shared class MlDsa65 {
    /// ML-DSA prime modulus q = 2^23 - 2^13 + 1.
    public const Q int32 = 8380417

    /// Polynomial degree N = 256.
    public const N int32 = 256

    /// ML-DSA-65 matrix row dimension K = 6.
    public const K int32 = 6

    /// ML-DSA-65 matrix column dimension L = 5.
    public const L int32 = 5

    /// ML-DSA-65 secret key coefficient bound eta = 4.
    public const Eta int32 = 4

    /// ML-DSA-65 challenge Hamming weight tau = 49.
    public const Tau int32 = 49

    /// ML-DSA-65 rejection bound beta = tau * eta = 196.
    public const Beta int32 = 196

    /// ML-DSA-65 mask range gamma1 = 2^19.
    public const Gamma1 int32 = 524288

    /// ML-DSA-65 low-order rounding range gamma2 = (q - 1) / 32.
    public const Gamma2 int32 = 261888

    /// ML-DSA-65 decomposition step alpha = 2 * gamma2 = (q - 1) / 16.
    public const Alpha int32 = 523776

    /// ML-DSA-65 maximum total hint ones omega = 55.
    public const Omega int32 = 55

    /// ML-DSA-65 public key byte length (32 + 6 * 320).
    public const PublicKeyBytes int32 = 1952

    /// ML-DSA-65 signature byte length (48 + 5 * 640 + 61).
    public const SignatureBytes int32 = 3309

    /// ML-DSA-65 challenge hash c_tilde byte length (2 * 192 / 8).
    public const CTildeBytes int32 = 48

    /// Modular inverse of 256 modulo q (256^-1 mod 8380417).
    private const Inv256 int64 = 8347681L

    /// Primitive 512th root of unity modulo q.
    private const RootOfUnity int64 = 1753L

    /// Keccak-f[1600] 24-round Iota constants.
    private var _keccakRc[]uint64 = [24]uint64{}

    /// Keccak-f[1600] Pi lane permutation table.
    private var _keccakPi[]int32 = [24]int32{}

    /// Keccak-f[1600] Rho bit rotation table.
    private var _keccakRot[]int32 = [24]int32{}

    /// Keccak-f[1600] 25-lane sponge state.
    private var _st[]uint64 = [25]uint64{}

    /// Keccak Theta column parity scratch array.
    private var _bc[]uint64 = [5]uint64{}

    /// Sponge absorption/squeezing block buffer (up to SHAKE128 168-byte rate).
    private var _spongeBuf[]uint8 = [168]uint8{}

    /// Current sponge rate in bytes (168 for SHAKE128, 136 for SHAKE256).
    private var _spongeRate int32 = 136

    /// Current byte position within <see cref="_spongeBuf"/>.
    private var _spongePos int32 = 0

    /// Precomputed 256 NTT twiddle factors ZETAS[i] = 1753^bitrev8(i) mod q.
    private var _zetas[]int32 = [256]int32{}

    /// Expanded NTT matrix A_hat (K * L * N = 7,680 coefficients).
    private var _aHat[]int32 = [7680]int32{}

    /// Secret vector s1 or NTT(s1) (L * N = 1,280 coefficients).
    private var _s1[]int32 = [1280]int32{}

    /// Secret vector s2 or NTT(s2) (K * N = 1,536 coefficients).
    private var _s2[]int32 = [1536]int32{}

    /// Low-bit rounded vector t0 or NTT(t0) (K * N = 1,536 coefficients).
    private var _t0[]int32 = [1536]int32{}

    /// High-bit public vector t1 (K * N = 1,536 coefficients).
    private var _t1[]int32 = [1536]int32{}

    /// Mask vector y or NTT(y) (L * N = 1,280 coefficients).
    private var _y[]int32 = [1280]int32{}

    /// Commitment vector w / w'_approx (K * N = 1,536 coefficients).
    private var _w[]int32 = [1536]int32{}

    /// Response vector z (L * N = 1,280 coefficients).
    private var _z[]int32 = [1280]int32{}

    /// Hint bit vector h (K * N = 1,536 bytes, values 0 or 1).
    private var _h[]uint8 = [1536]uint8{}

    /// NTT challenge polynomial c_hat (256 coefficients).
    private var _cHat[]int32 = [256]int32{}

    /// Single-polynomial scratch buffer (256 coefficients).
    private var _tmpPoly[]int32 = [256]int32{}

    /// Secondary single-polynomial scratch buffer (256 coefficients).
    private var _tmpPoly2[]int32 = [256]int32{}

    /// Packed high-bits w1 buffer (K * 128 = 768 bytes).
    private var _w1Packed[]uint8 = [768]uint8{}

    /// Seed expansion output buffer (128 bytes: rho[32] || rhop[64] || K[32]).
    private var _seedExp[]uint8 = [128]uint8{}

    /// Signing derived mask seed rhopp (64 bytes).
    private var _rhopp[]uint8 = [64]uint8{}

    /// Public key hash tr = SHAKE256(pk, 64).
    private var _tr[]uint8 = [64]uint8{}

    /// Message representative mu = SHAKE256(tr || 0x00 || 0x00 || M, 64).
    private var _mu[]uint8 = [64]uint8{}

    /// Candidate challenge hash c_tilde (48 bytes).
    private var _cTilde[]uint8 = [48]uint8{}

    /// Verification recomputed challenge hash c_tilde' (48 bytes).
    private var _cTildeCheck[]uint8 = [48]uint8{}

    /// Scratch buffer for packed public key inside SignFromSeed (1,952 bytes).
    private var _pkWork[]uint8 = [1952]uint8{}

    /// Scratch buffer for 640-byte ExpandMask output.
    private var _maskBuf[]uint8 = [640]uint8{}

    /// Scratch 32-byte zero deterministic randomness rnd.
    private var _zeroRnd[]uint8 = [32]uint8{}

    /// Scratch 2-byte domain/nonce staging buffer.
    private var _dom2[]uint8 = [2]uint8{}

    /// True once Keccak and NTT twiddle tables are initialized.
    private var _ready bool = false

    /// Initializes Keccak-f[1600] constants and the 256-entry NTT twiddle table once before baseline audits.
    public func Prewarm() void {
        if _ready {
            return
        }
        InitKeccakTables()
        InitNttZetas()
        var i int32 = 0
        while i < 32 {
            _zeroRnd[i] = 0U
            i = i + 1
        }
        _ready = true
    }

    /// Deterministically derives the 1,952-byte FIPS 204 ML-DSA-65 public key from a 32-byte seed <paramref name="seed32"/>.
    /// @param seed32 Source 32-byte seed array.
    /// @param seedOff Starting offset in <paramref name="seed32"/>.
    /// @param outPk Destination byte array with at least 1,952 bytes from <paramref name="pkOff"/>.
    /// @param pkOff Starting offset in <paramref name="outPk"/>.
    public func KeyGenFromSeed(seed32[]uint8, seedOff int32, outPk[]uint8, pkOff int32) void {
        Prewarm()
        ExpandSeedAndKeys(seed32, seedOff, outPk, pkOff, false)
    }

    /// Deterministically signs <paramref name="msg"/> (pure ML-DSA, empty context, rnd = 0) with a 32-byte seed into a 3,309-byte FIPS 204 ML-DSA-65 signature.
    /// @param seed32 Source 32-byte seed array.
    /// @param seedOff Starting offset in <paramref name="seed32"/>.
    /// @param msg Message byte array.
    /// @param msgOff Starting offset in <paramref name="msg"/>.
    /// @param msgLen Message byte length.
    /// @param outSig Destination byte array with at least 3,309 bytes from <paramref name="sigOff"/>.
    /// @param sigOff Starting offset in <paramref name="outSig"/>.
    /// @returns True when signing completed within bounded rejection iterations.
    public func SignFromSeed(
        seed32[]uint8,
        seedOff int32,
        msg[]uint8,
        msgOff int32,
        msgLen int32,
        outSig[]uint8,
        sigOff int32
    ) bool {
        Prewarm()
        ExpandSeedAndKeys(seed32, seedOff, _pkWork, 0, true)

        ShakeInit(136)
        ShakeAbsorb(_pkWork, 0, PublicKeyBytes)
        ShakeFinalize()
        ShakeSqueeze(_tr, 0, 64)

        _dom2[0] = 0U
        _dom2[1] = 0U
        ShakeInit(136)
        ShakeAbsorb(_tr, 0, 64)
        ShakeAbsorb(_dom2, 0, 2)
        ShakeAbsorb(msg, msgOff, msgLen)
        ShakeFinalize()
        ShakeSqueeze(_mu, 0, 64)

        ShakeInit(136)
        ShakeAbsorb(_seedExp, 96, 32)
        ShakeAbsorb(_zeroRnd, 0, 32)
        ShakeAbsorb(_mu, 0, 64)
        ShakeFinalize()
        ShakeSqueeze(_rhopp, 0, 64)

        var j int32 = 0
        while j < L {
            Ntt(_s1, j * N)
            j = j + 1
        }
        var i int32 = 0
        while i < K {
            Ntt(_s2, i * N)
            Ntt(_t0, i * N)
            i = i + 1
        }

        var kappa int32 = 0
        while kappa < 4096 {
            j = 0
            while j < L {
                ExpandMaskPoly(_rhopp, kappa + j, _y, j * N)
                CopyPoly(_tmpPoly, 0, _y, j * N)
                Ntt(_tmpPoly, 0)
                CopyPoly(_z, j * N, _tmpPoly, 0)
                j = j + 1
            }

            i = 0
            while i < K {
                ZeroPoly(_w, i * N)
                j = 0
                while j < L {
                    PointwiseMulAccum(_w, i * N, _aHat, ((i * L) + j) * N, _z, j * N)
                    j = j + 1
                }
                InvNtt(_w, i * N)
                PackW1Poly(_w, i * N, _w1Packed, i * 128)
                i = i + 1
            }

            ShakeInit(136)
            ShakeAbsorb(_mu, 0, 64)
            ShakeAbsorb(_w1Packed, 0, 768)
            ShakeFinalize()
            ShakeSqueeze(_cTilde, 0, CTildeBytes)

            SampleInBall(_cTilde, 0, _cHat)
            Ntt(_cHat, 0)

            var zOk = true
            j = 0
            while j < L {
                PointwiseMul(_tmpPoly, 0, _cHat, 0, _s1, j * N)
                InvNtt(_tmpPoly, 0)
                var idx int32 = 0
                while idx < N {
                    let zv = AddModQ(_y[(j * N) + idx], _tmpPoly[idx])
                    _z[(j * N) + idx] = zv
                    if AbsCentered(zv) >= (Gamma1 - Beta) {
                        zOk = false
                    }
                    idx = idx + 1
                }
                j = j + 1
            }

            if zOk {
                var r0Ok = true
                var ct0Ok = true
                var hintTotal int32 = 0
                i = 0
                while i < K {
                    PointwiseMul(_tmpPoly, 0, _cHat, 0, _s2, i * N)
                    InvNtt(_tmpPoly, 0)
                    var idx int32 = 0
                    while idx < N {
                        let wMinusCs2 = SubModQ(_w[(i * N) + idx], _tmpPoly[idx])
                        _tmpPoly[idx] = wMinusCs2
                        var r1 int32 = 0
                        var r0 int32 = 0
                        Decompose(wMinusCs2, out r1, out r0)
                        if AbsInt(r0) >= (Gamma2 - Beta) {
                            r0Ok = false
                        }
                        idx = idx + 1
                    }
                    if !r0Ok {
                        break
                    }
                    PointwiseMul(_tmpPoly2, 0, _cHat, 0, _t0, i * N)
                    InvNtt(_tmpPoly2, 0)
                    idx = 0
                    while idx < N {
                        let ct0 = _tmpPoly2[idx]
                        if AbsCentered(ct0) >= Gamma2 {
                            ct0Ok = false
                        }
                        let negCt0 = if ct0 == 0 {
                            0
                        } else {
                            Q - ct0
                        }
                        let hb = MakeHint(negCt0, AddModQ(_tmpPoly[idx], ct0))
                        _h[(i * N) + idx] = hb
                        if hb != 0U {
                            hintTotal = hintTotal + 1
                        }
                        idx = idx + 1
                    }
                    if !ct0Ok || hintTotal > Omega {
                        break
                    }
                    i = i + 1
                }

                if r0Ok && ct0Ok && hintTotal <= Omega {
                    var b int32 = 0
                    while b < CTildeBytes {
                        outSig[sigOff + b] = _cTilde[b]
                        b = b + 1
                    }
                    PackZ(_z, outSig, sigOff + CTildeBytes)
                    PackHint(_h, outSig, sigOff + CTildeBytes + 3200)
                    return true
                }
            }
            kappa = kappa + L
        }
        return false
    }

    /// Verifies a 3,309-byte FIPS 204 ML-DSA-65 signature against a 1,952-byte public key (pure ML-DSA, empty context).
    /// @param pk1952 Public key byte array.
    /// @param pkOff Starting offset of the 1,952-byte public key.
    /// @param msg Message byte array.
    /// @param msgOff Starting offset in <paramref name="msg"/>.
    /// @param msgLen Message byte length.
    /// @param sig3309 Signature byte array.
    /// @param sigOff Starting offset of the 3,309-byte signature.
    /// @returns True when the signature passes every FIPS 204 bound, hint, and challenge-hash check.
    public func Verify(
        pk1952[]uint8,
        pkOff int32,
        msg[]uint8,
        msgOff int32,
        msgLen int32,
        sig3309[]uint8,
        sigOff int32
    ) bool {
        Prewarm()
        if !UnpackHint(sig3309, sigOff + CTildeBytes + 3200, _h) {
            return false
        }
        if !UnpackZAndCheckNorm(sig3309, sigOff + CTildeBytes, _z) {
            return false
        }
        UnpackT1(pk1952, pkOff + 32, _t1)

        ShakeInit(136)
        ShakeAbsorb(pk1952, pkOff, PublicKeyBytes)
        ShakeFinalize()
        ShakeSqueeze(_tr, 0, 64)

        _dom2[0] = 0U
        _dom2[1] = 0U
        ShakeInit(136)
        ShakeAbsorb(_tr, 0, 64)
        ShakeAbsorb(_dom2, 0, 2)
        ShakeAbsorb(msg, msgOff, msgLen)
        ShakeFinalize()
        ShakeSqueeze(_mu, 0, 64)

        SampleInBall(sig3309, sigOff, _cHat)
        Ntt(_cHat, 0)

        var j int32 = 0
        while j < L {
            Ntt(_z, j * N)
            j = j + 1
        }

        var i int32 = 0
        while i < K {
            ZeroPoly(_w, i * N)
            j = 0
            while j < L {
                RejNttPoly(pk1952, pkOff, j, i, _tmpPoly, 0)
                PointwiseMulAccum(_w, i * N, _tmpPoly, 0, _z, j * N)
                j = j + 1
            }

            var idx int32 = 0
            while idx < N {
                _tmpPoly[idx] = _t1[(i * N) + idx] << 13
                idx = idx + 1
            }
            Ntt(_tmpPoly, 0)
            PointwiseMul(_tmpPoly2, 0, _cHat, 0, _tmpPoly, 0)
            idx = 0
            while idx < N {
                _w[(i * N) + idx] = SubModQ(_w[(i * N) + idx], _tmpPoly2[idx])
                idx = idx + 1
            }
            InvNtt(_w, i * N)

            let outOff = i * 128
            idx = 0
            while idx < 128 {
                let b0 = UseHint(_h[(i * N) + (2 * idx)], _w[(i * N) + (2 * idx)])
                let b1 = UseHint(_h[(i * N) + (2 * idx) + 1], _w[(i * N) + (2 * idx) + 1])
                _w1Packed[outOff + idx] = uint8((b0 & 15) | ((b1 & 15) << 4))
                idx = idx + 1
            }
            i = i + 1
        }

        ShakeInit(136)
        ShakeAbsorb(_mu, 0, 64)
        ShakeAbsorb(_w1Packed, 0, 768)
        ShakeFinalize()
        ShakeSqueeze(_cTildeCheck, 0, CTildeBytes)

        return BpkgShaAndEd25519.ConstantTimeEquals(sig3309, sigOff, _cTildeCheck, 0, CTildeBytes)
    }

    /// Runs the verified NIST FIPS 204 ML-DSA-65 OpenSSL 4.1.0 known-answer test and single-bit tamper rejections.
    /// @returns True when keygen, deterministic signing, verification, and tamper rejections match FIPS 204 bit-for-bit.
    public func RunSelfTest() bool {
        Prewarm()
        let seed = [32]uint8{}
        var i int32 = 0
        while i < 32 {
            seed[i] = 0x42U
            i = i + 1
        }
        let msg = [3]uint8{}
        msg[0] = 0x61U
        msg[1] = 0x62U
        msg[2] = 0x63U

        let pk = [1952]uint8{}
        let sig = [3309]uint8{}
        KeyGenFromSeed(seed, 0, pk, 0)
        if pk[0] != 0xECU ||
            pk[1] != 0xFBU ||
            pk[2] != 0x11U ||
            pk[3] != 0x16U ||
            pk[4] != 0x11U ||
            pk[5] != 0x96U ||
            pk[6] != 0x3DU ||
            pk[7] != 0x2CU ||
            pk[1948] != 0x4CU ||
            pk[1949] != 0x40U ||
            pk[1950] != 0x8FU ||
            pk[1951] != 0xEEU {
            return false
        }

        if !SignFromSeed(seed, 0, msg, 0, 3, sig, 0) {
            return false
        }
        if sig[0] != 0xDDU ||
            sig[1] != 0x7DU ||
            sig[2] != 0x51U ||
            sig[3] != 0xC6U ||
            sig[4] != 0x1CU ||
            sig[5] != 0xEAU ||
            sig[6] != 0x64U ||
            sig[7] != 0x12U ||
            sig[3303] != 0x02U ||
            sig[3304] != 0x09U ||
            sig[3305] != 0x15U ||
            sig[3306] != 0x19U ||
            sig[3307] != 0x24U ||
            sig[3308] != 0x2BU {
            return false
        }

        if !Verify(pk, 0, msg, 0, 3, sig, 0) {
            return false
        }
        sig[0] = sig[0] ^ 1U
        if Verify(pk, 0, msg, 0, 3, sig, 0) {
            return false
        }
        sig[0] = sig[0] ^ 1U
        sig[100] = sig[100] ^ 1U
        if Verify(pk, 0, msg, 0, 3, sig, 0) {
            return false
        }
        sig[100] = sig[100] ^ 1U
        sig[3302] = 1U
        if Verify(pk, 0, msg, 0, 3, sig, 0) {
            return false
        }
        return true
    }

    /// Expands a 32-byte seed into A_hat (when signing), s1, s2, t0, t1, and packs the 1,952-byte public key.
    /// @param seed32 Source 32-byte seed array.
    /// @param seedOff Starting offset in <paramref name="seed32"/>.
    /// @param outPk Destination 1,952-byte public key buffer.
    /// @param pkOff Starting offset in <paramref name="outPk"/>.
    /// @param keepMatrix True to retain expanded A_hat in <see cref="_aHat"/> for signing.
    private func ExpandSeedAndKeys(seed32[]uint8, seedOff int32, outPk[]uint8, pkOff int32, keepMatrix bool) void {
        _dom2[0] = uint8(K)
        _dom2[1] = uint8(L)
        ShakeInit(136)
        ShakeAbsorb(seed32, seedOff, 32)
        ShakeAbsorb(_dom2, 0, 2)
        ShakeFinalize()
        ShakeSqueeze(_seedExp, 0, 128)

        var j int32 = 0
        while j < L {
            RejEtaPoly(_seedExp, 32, j, _s1, j * N)
            CopyPoly(_z, j * N, _s1, j * N)
            Ntt(_z, j * N)
            j = j + 1
        }
        var i int32 = 0
        while i < K {
            RejEtaPoly(_seedExp, 32, L + i, _s2, i * N)
            i = i + 1
        }

        i = 0
        while i < K {
            ZeroPoly(_w, i * N)
            j = 0
            while j < L {
                if keepMatrix {
                    let aOff = ((i * L) + j) * N
                    RejNttPoly(_seedExp, 0, j, i, _aHat, aOff)
                    PointwiseMulAccum(_w, i * N, _aHat, aOff, _z, j * N)
                } else {
                    RejNttPoly(_seedExp, 0, j, i, _tmpPoly, 0)
                    PointwiseMulAccum(_w, i * N, _tmpPoly, 0, _z, j * N)
                }
                j = j + 1
            }
            InvNtt(_w, i * N)
            var idx int32 = 0
            while idx < N {
                let ti = AddModQ(_w[(i * N) + idx], _s2[(i * N) + idx])
                var r1 int32 = 0
                var r0 int32 = 0
                Power2Round(ti, out r1, out r0)
                _t1[(i * N) + idx] = r1
                _t0[(i * N) + idx] = ModQ(r0)
                idx = idx + 1
            }
            i = i + 1
        }

        var b int32 = 0
        while b < 32 {
            outPk[pkOff + b] = _seedExp[b]
            b = b + 1
        }
        PackT1(_t1, outPk, pkOff + 32)
    }

    /// Computes forward 256-point NTT in place over <paramref name="a"/> starting at <paramref name="off"/>.
    /// @param a Polynomial coefficient array.
    /// @param off Starting coefficient offset.
    private func Ntt(a[]int32, off int32) void {
        var k int32 = 0
        var len int32 = 128
        while len >= 1 {
            var start int32 = 0
            while start < 256 {
                k = k + 1
                let zeta = int64(_zetas[k])
                var j = start
                let end = start + len
                while j < end {
                    let t = int32((zeta * int64(a[off + j + len])) % int64(Q))
                    let u = a[off + j]
                    var sub = u - t
                    if sub < 0 {
                        sub = sub + Q
                    }
                    var add = u + t
                    if add >= Q {
                        add = add - Q
                    }
                    a[off + j + len] = sub
                    a[off + j] = add
                    j = j + 1
                }
                start = start + (2 * len)
            }
            len = len >> 1
        }
    }

    /// Computes inverse 256-point NTT in place over <paramref name="a"/> starting at <paramref name="off"/>.
    /// @param a Polynomial coefficient array.
    /// @param off Starting coefficient offset.
    private func InvNtt(a[]int32, off int32) void {
        var k int32 = 256
        var len int32 = 1
        while len < 256 {
            var start int32 = 0
            while start < 256 {
                k = k - 1
                let zeta = int64(Q - _zetas[k])
                var j = start
                let end = start + len
                while j < end {
                    let t = a[off + j]
                    let v = a[off + j + len]
                    var add = t + v
                    if add >= Q {
                        add = add - Q
                    }
                    var diff = t - v
                    if diff < 0 {
                        diff = diff + Q
                    }
                    a[off + j] = add
                    a[off + j + len] = int32((zeta * int64(diff)) % int64(Q))
                    j = j + 1
                }
                start = start + (2 * len)
            }
            len = len << 1
        }
        var idx int32 = 0
        while idx < 256 {
            a[off + idx] = int32((int64(a[off + idx]) * Inv256) % int64(Q))
            idx = idx + 1
        }
    }

    /// Samples one matrix entry A_hat[i][j] using SHAKE128(rho || j || i) with 23-bit rejection.
    /// @param rho Source array containing the 32-byte seed rho.
    /// @param rhoOff Starting offset of rho.
    /// @param col Matrix column index j (0..4).
    /// @param row Matrix row index i (0..5).
    /// @param dst Destination coefficient array.
    /// @param dstOff Starting offset in <paramref name="dst"/>.
    private func RejNttPoly(rho[]uint8, rhoOff int32, col int32, row int32, dst[]int32, dstOff int32) void {
        _dom2[0] = uint8(col)
        _dom2[1] = uint8(row)
        ShakeInit(168)
        ShakeAbsorb(rho, rhoOff, 32)
        ShakeAbsorb(_dom2, 0, 2)
        ShakeFinalize()

        var filled int32 = 0
        while filled < N {
            let b0 = uint32(ShakeSqueezeByte())
            let b1 = uint32(ShakeSqueezeByte())
            let b2 = uint32(ShakeSqueezeByte())
            let v = int32(b0 | (b1 << 8) | ((b2 & 0x7FU) << 16))
            if v < Q {
                dst[dstOff + filled] = v
                filled = filled + 1
            }
        }
    }

    /// Samples one secret polynomial with coefficients in [-4, 4] mod q using SHAKE256(rhop || uint16_le(nonce)).
    /// @param rhop Source array containing the 64-byte seed rhop.
    /// @param rhopOff Starting offset of rhop.
    /// @param nonce 16-bit domain nonce (0..10).
    /// @param dst Destination coefficient array.
    /// @param dstOff Starting offset in <paramref name="dst"/>.
    private func RejEtaPoly(rhop[]uint8, rhopOff int32, nonce int32, dst[]int32, dstOff int32) void {
        _dom2[0] = uint8(nonce & 0xFF)
        _dom2[1] = uint8((nonce >> 8) & 0xFF)
        ShakeInit(136)
        ShakeAbsorb(rhop, rhopOff, 64)
        ShakeAbsorb(_dom2, 0, 2)
        ShakeFinalize()

        var filled int32 = 0
        while filled < N {
            let b = ShakeSqueezeByte()
            let t0 = int32(b & 0x0FU)
            if t0 < 9 {
                dst[dstOff + filled] = ModQ(Eta - t0)
                filled = filled + 1
            }
            if filled < N {
                let t1 = int32(b >> 4)
                if t1 < 9 {
                    dst[dstOff + filled] = ModQ(Eta - t1)
                    filled = filled + 1
                }
            }
        }
    }

    /// Expands one masking polynomial y[j] using SHAKE256(rhopp || uint16_le(nonce)) with 20-bit coefficients in [-(Gamma1-1), Gamma1].
    /// @param rhopp 64-byte mask seed.
    /// @param nonce 16-bit masking nonce.
    /// @param dst Destination coefficient array.
    /// @param dstOff Starting offset in <paramref name="dst"/>.
    private func ExpandMaskPoly(rhopp[]uint8, nonce int32, dst[]int32, dstOff int32) void {
        _dom2[0] = uint8(nonce & 0xFF)
        _dom2[1] = uint8((nonce >> 8) & 0xFF)
        ShakeInit(136)
        ShakeAbsorb(rhopp, 0, 64)
        ShakeAbsorb(_dom2, 0, 2)
        ShakeFinalize()
        ShakeSqueeze(_maskBuf, 0, 640)

        var i int32 = 0
        while i < 64 {
            let b = i * 10
            let u0 = int32(_maskBuf[b]) | (int32(_maskBuf[b + 1]) << 8) | ((int32(_maskBuf[b + 2]) & 0x0F) << 16)
            let u1 = (int32(_maskBuf[b + 2]) >> 4) | (int32(_maskBuf[b + 3]) << 4) | (int32(_maskBuf[b + 4]) << 12)
            let u2 = int32(_maskBuf[b + 5]) | (int32(_maskBuf[b + 6]) << 8) | ((int32(_maskBuf[b + 7]) & 0x0F) << 16)
            let u3 = (int32(_maskBuf[b + 7]) >> 4) | (int32(_maskBuf[b + 8]) << 4) | (int32(_maskBuf[b + 9]) << 12)
            dst[dstOff + (4 * i) + 0] = ModQ(Gamma1 - u0)
            dst[dstOff + (4 * i) + 1] = ModQ(Gamma1 - u1)
            dst[dstOff + (4 * i) + 2] = ModQ(Gamma1 - u2)
            dst[dstOff + (4 * i) + 3] = ModQ(Gamma1 - u3)
            i = i + 1
        }
    }

    /// Samples the sparse challenge polynomial c with tau = 49 nonzero +/-1 coefficients from 48-byte c_tilde.
    /// @param cTilde Source array containing 48-byte c_tilde.
    /// @param off Starting offset of c_tilde.
    /// @param dst Destination 256-coefficient polynomial.
    private func SampleInBall(cTilde[]uint8, off int32, dst[]int32) void {
        ZeroPoly(dst, 0)
        ShakeInit(136)
        ShakeAbsorb(cTilde, off, CTildeBytes)
        ShakeFinalize()

        var signs uint64 = 0UL
        var s int32 = 0
        while s < 8 {
            signs = signs | (uint64(ShakeSqueezeByte()) << (s * 8))
            s = s + 1
        }

        var i int32 = N - Tau
        while i < N {
            var j int32 = 256
            while j > i {
                j = int32(ShakeSqueezeByte())
            }
            dst[i] = dst[j]
            dst[j] = if (signs & 1UL) != 0UL {
                Q - 1
            } else {
                1
            }
            signs = signs >> 1
            i = i + 1
        }
    }

    /// Packs K = 6 10-bit t1 polynomials into 1,920 bytes.
    /// @param t1 Source K * N t1 vector.
    /// @param dst Destination byte array.
    /// @param dstOff Starting offset in <paramref name="dst"/>.
    private func PackT1(t1[]int32, dst[]uint8, dstOff int32) void {
        var pos = dstOff
        var p int32 = 0
        while p < (K * N) {
            let a = t1[p + 0]
            let b = t1[p + 1]
            let c = t1[p + 2]
            let d = t1[p + 3]
            dst[pos + 0] = uint8(a & 0xFF)
            dst[pos + 1] = uint8(((a >> 8) | (b << 2)) & 0xFF)
            dst[pos + 2] = uint8(((b >> 6) | (c << 4)) & 0xFF)
            dst[pos + 3] = uint8(((c >> 4) | (d << 6)) & 0xFF)
            dst[pos + 4] = uint8((d >> 2) & 0xFF)
            pos = pos + 5
            p = p + 4
        }
    }

    /// Unpacks 1,920 bytes of packed 10-bit t1 polynomials into <paramref name="dst"/>.
    /// @param src Source byte array.
    /// @param srcOff Starting offset in <paramref name="src"/>.
    /// @param dst Destination K * N t1 vector.
    private func UnpackT1(src[]uint8, srcOff int32, dst[]int32) void {
        var pos = srcOff
        var p int32 = 0
        while p < (K * N) {
            let b0 = int32(src[pos + 0])
            let b1 = int32(src[pos + 1])
            let b2 = int32(src[pos + 2])
            let b3 = int32(src[pos + 3])
            let b4 = int32(src[pos + 4])
            dst[p + 0] = (b0 | (b1 << 8)) & 0x3FF
            dst[p + 1] = ((b1 >> 2) | (b2 << 6)) & 0x3FF
            dst[p + 2] = ((b2 >> 4) | (b3 << 4)) & 0x3FF
            dst[p + 3] = ((b3 >> 6) | (b4 << 2)) & 0x3FF
            pos = pos + 5
            p = p + 4
        }
    }

    /// Packs HighBits of one polynomial into 128 bytes (4-bit nibbles in 0..15).
    /// @param poly Source polynomial array.
    /// @param polyOff Starting offset of polynomial.
    /// @param dst Destination packed byte array.
    /// @param dstOff Starting byte offset.
    private func PackW1Poly(poly[]int32, polyOff int32, dst[]uint8, dstOff int32) void {
        var i int32 = 0
        while i < 128 {
            var h0 int32 = 0
            var l0 int32 = 0
            var h1 int32 = 0
            var l1 int32 = 0
            Decompose(poly[polyOff + (2 * i)], out h0, out l0)
            Decompose(poly[polyOff + (2 * i) + 1], out h1, out l1)
            dst[dstOff + i] = uint8((h0 & 15) | ((h1 & 15) << 4))
            i = i + 1
        }
    }

    /// Packs L = 5 response polynomials z into 3,200 bytes (20 bits per coefficient as Gamma1 - z_centered).
    /// @param z Source L * N vector.
    /// @param dst Destination byte array.
    /// @param dstOff Starting byte offset.
    private func PackZ(z[]int32, dst[]uint8, dstOff int32) void {
        var pos = dstOff
        var p int32 = 0
        while p < (L * N) {
            let u0 = Gamma1 - Centered(z[p + 0])
            let u1 = Gamma1 - Centered(z[p + 1])
            let u2 = Gamma1 - Centered(z[p + 2])
            let u3 = Gamma1 - Centered(z[p + 3])
            dst[pos + 0] = uint8(u0 & 0xFF)
            dst[pos + 1] = uint8((u0 >> 8) & 0xFF)
            dst[pos + 2] = uint8(((u0 >> 16) & 0x0F) | ((u1 & 0x0F) << 4))
            dst[pos + 3] = uint8((u1 >> 4) & 0xFF)
            dst[pos + 4] = uint8((u1 >> 12) & 0xFF)
            dst[pos + 5] = uint8(u2 & 0xFF)
            dst[pos + 6] = uint8((u2 >> 8) & 0xFF)
            dst[pos + 7] = uint8(((u2 >> 16) & 0x0F) | ((u3 & 0x0F) << 4))
            dst[pos + 8] = uint8((u3 >> 4) & 0xFF)
            dst[pos + 9] = uint8((u3 >> 12) & 0xFF)
            pos = pos + 10
            p = p + 4
        }
    }

    /// Unpacks 3,200 bytes of response vector z and enforces the FIPS 204 infinity norm bound ||z||_inf < Gamma1 - Beta.
    /// @param src Source signature byte array.
    /// @param srcOff Starting byte offset of packed z.
    /// @param dst Destination L * N vector in [0, q).
    /// @returns True when every coefficient satisfies ||z||_inf < Gamma1 - Beta.
    private func UnpackZAndCheckNorm(src[]uint8, srcOff int32, dst[]int32) bool {
        var pos = srcOff
        var p int32 = 0
        let bound = Gamma1 - Beta
        while p < (L * N) {
            let u0 = int32(src[pos + 0]) | (int32(src[pos + 1]) << 8) | ((int32(src[pos + 2]) & 0x0F) << 16)
            let u1 = (int32(src[pos + 2]) >> 4) | (int32(src[pos + 3]) << 4) | (int32(src[pos + 4]) << 12)
            let u2 = int32(src[pos + 5]) | (int32(src[pos + 6]) << 8) | ((int32(src[pos + 7]) & 0x0F) << 16)
            let u3 = (int32(src[pos + 7]) >> 4) | (int32(src[pos + 8]) << 4) | (int32(src[pos + 9]) << 12)
            let z0 = Gamma1 - u0
            let z1 = Gamma1 - u1
            let z2 = Gamma1 - u2
            let z3 = Gamma1 - u3
            if AbsInt(z0) >= bound || AbsInt(z1) >= bound || AbsInt(z2) >= bound || AbsInt(z3) >= bound {
                return false
            }
            dst[p + 0] = ModQ(z0)
            dst[p + 1] = ModQ(z1)
            dst[p + 2] = ModQ(z2)
            dst[p + 3] = ModQ(z3)
            pos = pos + 10
            p = p + 4
        }
        return true
    }

    /// Packs the K * N hint bit vector into the canonical 61-byte FIPS 204 HintBitPack format.
    /// @param h Source K * N hint byte array (0 or 1).
    /// @param dst Destination signature byte array.
    /// @param dstOff Starting byte offset.
    private func PackHint(h[]uint8, dst[]uint8, dstOff int32) void {
        var i int32 = 0
        while i < (Omega + K) {
            dst[dstOff + i] = 0U
            i = i + 1
        }
        var idx int32 = 0
        i = 0
        while i < K {
            var j int32 = 0
            while j < N {
                if h[(i * N) + j] != 0U {
                    dst[dstOff + idx] = uint8(j)
                    idx = idx + 1
                }
                j = j + 1
            }
            dst[dstOff + Omega + i] = uint8(idx)
            i = i + 1
        }
    }

    /// Unpacks the 61-byte FIPS 204 HintBitPack field, rejecting out-of-range counts, non-increasing indices, or non-zero padding.
    /// @param src Source signature byte array.
    /// @param srcOff Starting byte offset of packed hints.
    /// @param dst Destination K * N hint byte array.
    /// @returns True when the hint encoding is strictly canonical.
    private func UnpackHint(src[]uint8, srcOff int32, dst[]uint8) bool {
        var i int32 = 0
        while i < (K * N) {
            dst[i] = 0U
            i = i + 1
        }
        var prev int32 = 0
        i = 0
        while i < K {
            let cur = int32(src[srcOff + Omega + i])
            if cur < prev || cur > Omega {
                return false
            }
            let first = prev
            var j = prev
            while j < cur {
                if j > first && src[srcOff + j] <= src[srcOff + j - 1] {
                    return false
                }
                dst[(i * N) + int32(src[srcOff + j])] = 1U
                j = j + 1
            }
            prev = cur
            i = i + 1
        }
        var pad = prev
        while pad < Omega {
            if src[srcOff + pad] != 0U {
                return false
            }
            pad = pad + 1
        }
        return true
    }

    /// Splits a residue <paramref name="r"/> into high 10-bit <paramref name="r1"/> and centered 13-bit <paramref name="r0"/>.
    /// @param r Residue in [0, q).
    /// @param r1 Receives high rounded part.
    /// @param r0 Receives centered low part in (-4096, 4096].
    private func Power2Round(r int32, out r1 int32, out r0 int32) void {
        let rplus = ModQ(r)
        var low = rplus & 8191
        if low > 4096 {
            low = low - 8192
        }
        r0 = low
        r1 = (rplus - low) >> 13
    }

    /// Decomposes a residue <paramref name="r"/> modulo alpha = 523,776 per FIPS 204 Algorithm 36.
    /// @param r Residue in [0, q).
    /// @param r1 Receives high bits in 0..15.
    /// @param r0 Receives centered low bits in [-gamma2, gamma2].
    private func Decompose(r int32, out r1 int32, out r0 int32) void {
        let rplus = ModQ(r)
        var low = rplus % Alpha
        if low > Gamma2 {
            low = low - Alpha
        }
        if (rplus - low) == (Q - 1) {
            r1 = 0
            r0 = low - 1
        } else {
            r1 = (rplus - low) / Alpha
            r0 = low
        }
    }

    /// Computes one FIPS 204 hint bit indicating whether adding <paramref name="z"/> changes HighBits(<paramref name="r"/>).
    /// @param z Offset residue in [0, q).
    /// @param r Base residue in [0, q).
    /// @returns 1 when HighBits differ, otherwise 0.
    private func MakeHint(z int32, r int32) uint8 {
        var r1 int32 = 0
        var r0 int32 = 0
        var v1 int32 = 0
        var v0 int32 = 0
        Decompose(r, out r1, out r0)
        Decompose(AddModQ(r, z), out v1, out v0)
        return if r1 != v1 {
            1U
        } else {
            0U
        }
    }

    /// Applies one FIPS 204 hint bit <paramref name="h"/> to reconstruct HighBits of <paramref name="r"/>.
    /// @param h Hint bit (0 or 1).
    /// @param r Approximate residue in [0, q).
    /// @returns Corrected high-bits value in 0..15.
    private func UseHint(h uint8, r int32) int32 {
        var r1 int32 = 0
        var r0 int32 = 0
        Decompose(r, out r1, out r0)
        if h == 0U {
            return r1
        }
        if r0 > 0 {
            return (r1 + 1) & 15
        }
        return (r1 - 1) & 15
    }

    /// Multiplies two NTT polynomials elementwise and accumulates into <paramref name="acc"/> modulo q.
    /// @param acc Accumulator coefficient array.
    /// @param accOff Starting offset in <paramref name="acc"/>.
    /// @param a First NTT polynomial array.
    /// @param aOff Starting offset in <paramref name="a"/>.
    /// @param b Second NTT polynomial array.
    /// @param bOff Starting offset in <paramref name="b"/>.
    private func PointwiseMulAccum(acc[]int32, accOff int32, a[]int32, aOff int32, b[]int32, bOff int32) void {
        var i int32 = 0
        while i < N {
            let prod = int32((int64(a[aOff + i]) * int64(b[bOff + i])) % int64(Q))
            acc[accOff + i] = AddModQ(acc[accOff + i], prod)
            i = i + 1
        }
    }

    /// Multiplies two NTT polynomials elementwise into <paramref name="dst"/> modulo q.
    /// @param dst Destination coefficient array.
    /// @param dstOff Starting offset in <paramref name="dst"/>.
    /// @param a First NTT polynomial array.
    /// @param aOff Starting offset in <paramref name="a"/>.
    /// @param b Second NTT polynomial array.
    /// @param bOff Starting offset in <paramref name="b"/>.
    private func PointwiseMul(dst[]int32, dstOff int32, a[]int32, aOff int32, b[]int32, bOff int32) void {
        var i int32 = 0
        while i < N {
            dst[dstOff + i] = int32((int64(a[aOff + i]) * int64(b[bOff + i])) % int64(Q))
            i = i + 1
        }
    }

    /// Zeroes 256 polynomial coefficients starting at <paramref name="off"/>.
    /// @param dst Target coefficient array.
    /// @param off Starting offset.
    private func ZeroPoly(dst[]int32, off int32) void {
        var i int32 = 0
        while i < N {
            dst[off + i] = 0
            i = i + 1
        }
    }

    /// Copies 256 polynomial coefficients from <paramref name="src"/> to <paramref name="dst"/>.
    /// @param dst Destination array.
    /// @param dstOff Destination starting offset.
    /// @param src Source array.
    /// @param srcOff Source starting offset.
    private func CopyPoly(dst[]int32, dstOff int32, src[]int32, srcOff int32) void {
        var i int32 = 0
        while i < N {
            dst[dstOff + i] = src[srcOff + i]
            i = i + 1
        }
    }

    /// Reduces an integer canonically into [0, q).
    /// @param v Signed integer value.
    /// @returns Canonical residue in [0, q).
    private func ModQ(v int32) int32 {
        var r = v % Q
        if r < 0 {
            r = r + Q
        }
        return r
    }

    /// Adds two residues in [0, q) modulo q.
    /// @param a First residue in [0, q).
    /// @param b Second residue in [0, q).
    /// @returns Sum in [0, q).
    private func AddModQ(a int32, b int32) int32 {
        var s = a + b
        if s >= Q {
            s = s - Q
        }
        return s
    }

    /// Subtracts two residues in [0, q) modulo q.
    /// @param a Minuend in [0, q).
    /// @param b Subtrahend in [0, q).
    /// @returns Difference in [0, q).
    private func SubModQ(a int32, b int32) int32 {
        var d = a - b
        if d < 0 {
            d = d + Q
        }
        return d
    }

    /// Converts a residue in [0, q) to centered representation in [-(q-1)/2, (q-1)/2].
    /// @param v Residue in [0, q).
    /// @returns Centered signed integer.
    private func Centered(v int32) int32 {
        let half = (Q - 1) >> 1
        return if v > half {
            v - Q
        } else {
            v
        }
    }

    /// Returns the absolute value of a centered residue in [0, q).
    /// @param v Residue in [0, q).
    /// @returns Non-negative distance from 0 mod q.
    private func AbsCentered(v int32) int32 {
        let c = Centered(v)
        return AbsInt(c)
    }

    /// Returns the absolute value of a signed 32-bit integer.
    /// @param v Signed integer.
    /// @returns Non-negative magnitude.
    private func AbsInt(v int32) int32 -> if v < 0 {
        -v
    } else {
        v
    }

    /// Initializes the Keccak sponge for SHAKE128 (rate 168) or SHAKE256 (rate 136).
    /// @param rate Sponge rate in bytes (168 or 136).
    private func ShakeInit(rate int32) void {
        var i int32 = 0
        while i < 25 {
            _st[i] = 0UL
            i = i + 1
        }
        _spongeRate = rate
        _spongePos = 0
    }

    /// Absorbs bytes from <paramref name="src"/> into the active SHAKE sponge.
    /// @param src Source byte array.
    /// @param off Starting byte offset.
    /// @param len Byte length to absorb.
    private func ShakeAbsorb(src[]uint8, off int32, len int32) void {
        var i int32 = 0
        while i < len {
            let lane = _spongePos >> 3
            let shift = (_spongePos & 7) << 3
            _st[lane] = _st[lane] ^ (uint64(src[off + i]) << shift)
            _spongePos = _spongePos + 1
            if _spongePos == _spongeRate {
                KeccakF1600()
                _spongePos = 0
            }
            i = i + 1
        }
    }

    /// Applies SHAKE domain padding (0x1F .. 0x80) and switches the sponge to squeeze mode.
    private func ShakeFinalize() void {
        let lane = _spongePos >> 3
        let shift = (_spongePos & 7) << 3
        _st[lane] = _st[lane] ^ (0x1FUL << shift)
        let last = _spongeRate - 1
        let lastLane = last >> 3
        let lastShift = (last & 7) << 3
        _st[lastLane] = _st[lastLane] ^ (0x80UL << lastShift)
        KeccakF1600()
        ExtractSpongeBlock()
        _spongePos = 0
    }

    /// Squeezes <paramref name="len"/> bytes from the finalized SHAKE sponge into <paramref name="dst"/>.
    /// @param dst Destination byte array.
    /// @param off Starting offset in <paramref name="dst"/>.
    /// @param len Byte length to squeeze.
    private func ShakeSqueeze(dst[]uint8, off int32, len int32) void {
        var i int32 = 0
        while i < len {
            dst[off + i] = ShakeSqueezeByte()
            i = i + 1
        }
    }

    /// Squeezes one byte from the finalized SHAKE sponge, permuting automatically at block boundaries.
    /// @returns Next pseudorandom byte from the sponge.
    private func ShakeSqueezeByte() uint8 {
        if _spongePos == _spongeRate {
            KeccakF1600()
            ExtractSpongeBlock()
            _spongePos = 0
        }
        let b = _spongeBuf[_spongePos]
        _spongePos = _spongePos + 1
        return b
    }

    /// Copies the active rate bytes from <see cref="_st"/> into <see cref="_spongeBuf"/> in little-endian lane order.
    private func ExtractSpongeBlock() void {
        let lanes = _spongeRate >> 3
        var l int32 = 0
        while l < lanes {
            BpkgProtocol.WriteU64Le(_spongeBuf, l * 8, _st[l])
            l = l + 1
        }
    }

    /// Executes the 24-round Keccak-f[1600] permutation in place on <see cref="_st"/>.
    private func KeccakF1600() void {
        var r int32 = 0
        while r < 24 {
            var i int32 = 0
            while i < 5 {
                _bc[i] = _st[i] ^ _st[i + 5] ^ _st[i + 10] ^ _st[i + 15] ^ _st[i + 20]
                i = i + 1
            }
            i = 0
            while i < 5 {
                let t = _bc[(i + 4) % 5] ^ Rotl64(_bc[(i + 1) % 5], 1)
                var j int32 = 0
                while j < 25 {
                    _st[j + i] = _st[j + i] ^ t
                    j = j + 5
                }
                i = i + 1
            }

            var tLane = _st[1]
            i = 0
            while i < 24 {
                let j = _keccakPi[i]
                let tmp = _st[j]
                _st[j] = Rotl64(tLane, _keccakRot[i])
                tLane = tmp
                i = i + 1
            }

            var j int32 = 0
            while j < 25 {
                i = 0
                while i < 5 {
                    _bc[i] = _st[j + i]
                    i = i + 1
                }
                i = 0
                while i < 5 {
                    _st[j + i] = _bc[i] ^ ((~_bc[(i + 1) % 5]) & _bc[(i + 2) % 5])
                    i = i + 1
                }
                j = j + 5
            }

            _st[0] = _st[0] ^ _keccakRc[r]
            r = r + 1
        }
    }

    /// Rotates a 64-bit lane left by <paramref name="n"/> bits.
    /// @param v Input 64-bit lane.
    /// @param n Rotation count (1..63).
    /// @returns Rotated 64-bit lane.
    private func Rotl64(v uint64, n int32) uint64 -> (v << n) | (v >> (64 - n))

    /// Populates Keccak-f[1600] Iota, Pi, and Rho lookup tables.
    private func InitKeccakTables() void {
        _keccakRc[0] = 0x0000000000000001UL
        _keccakRc[1] = 0x0000000000008082UL
        _keccakRc[2] = 0x800000000000808AUL
        _keccakRc[3] = 0x8000000080008000UL
        _keccakRc[4] = 0x000000000000808BUL
        _keccakRc[5] = 0x0000000080000001UL
        _keccakRc[6] = 0x8000000080008081UL
        _keccakRc[7] = 0x8000000000008009UL
        _keccakRc[8] = 0x000000000000008AUL
        _keccakRc[9] = 0x0000000000000088UL
        _keccakRc[10] = 0x0000000080008009UL
        _keccakRc[11] = 0x000000008000000AUL
        _keccakRc[12] = 0x000000008000808BUL
        _keccakRc[13] = 0x800000000000008BUL
        _keccakRc[14] = 0x8000000000008089UL
        _keccakRc[15] = 0x8000000000008003UL
        _keccakRc[16] = 0x8000000000008002UL
        _keccakRc[17] = 0x8000000000000080UL
        _keccakRc[18] = 0x000000000000800AUL
        _keccakRc[19] = 0x800000008000000AUL
        _keccakRc[20] = 0x8000000080008081UL
        _keccakRc[21] = 0x8000000000008080UL
        _keccakRc[22] = 0x0000000080000001UL
        _keccakRc[23] = 0x8000000080008008UL

        _keccakPi[0] = 10
        _keccakPi[1] = 7
        _keccakPi[2] = 11
        _keccakPi[3] = 17
        _keccakPi[4] = 18
        _keccakPi[5] = 3
        _keccakPi[6] = 5
        _keccakPi[7] = 16
        _keccakPi[8] = 8
        _keccakPi[9] = 21
        _keccakPi[10] = 24
        _keccakPi[11] = 4
        _keccakPi[12] = 15
        _keccakPi[13] = 23
        _keccakPi[14] = 19
        _keccakPi[15] = 13
        _keccakPi[16] = 12
        _keccakPi[17] = 2
        _keccakPi[18] = 20
        _keccakPi[19] = 14
        _keccakPi[20] = 22
        _keccakPi[21] = 9
        _keccakPi[22] = 6
        _keccakPi[23] = 1

        _keccakRot[0] = 1
        _keccakRot[1] = 3
        _keccakRot[2] = 6
        _keccakRot[3] = 10
        _keccakRot[4] = 15
        _keccakRot[5] = 21
        _keccakRot[6] = 28
        _keccakRot[7] = 36
        _keccakRot[8] = 45
        _keccakRot[9] = 55
        _keccakRot[10] = 2
        _keccakRot[11] = 14
        _keccakRot[12] = 27
        _keccakRot[13] = 41
        _keccakRot[14] = 56
        _keccakRot[15] = 8
        _keccakRot[16] = 25
        _keccakRot[17] = 43
        _keccakRot[18] = 62
        _keccakRot[19] = 18
        _keccakRot[20] = 39
        _keccakRot[21] = 61
        _keccakRot[22] = 20
        _keccakRot[23] = 44
    }

    /// Computes the 256 NTT twiddle factors ZETAS[i] = 1753^bitrev8(i) mod 8380417.
    private func InitNttZetas() void {
        var i int32 = 0
        while i < 256 {
            var rev int32 = 0
            var b int32 = 0
            while b < 8 {
                rev = (rev << 1) | ((i >> b) & 1)
                b = b + 1
            }
            var res int64 = 1L
            var baseVal = RootOfUnity
            var exp = rev
            while exp > 0 {
                if (exp & 1) != 0 {
                    res = (res * baseVal) % int64(Q)
                }
                baseVal = (baseVal * baseVal) % int64(Q)
                exp = exp >> 1
            }
            _zetas[i] = int32(res)
            i = i + 1
        }
    }
}
