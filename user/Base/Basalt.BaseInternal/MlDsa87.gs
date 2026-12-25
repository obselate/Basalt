package Basalt.Sip.Common

import Basalt.Sip.Heap

/// Per-call mutable working buffers for thread-safe FIPS 204 ML-DSA-87 key generation, signing, and verification.
public class MlDsa87Work {
    /// Per-call Keccak sponge state for SHAKE128 and SHAKE256 hashing.
    public var Sponge ShakeSpongeState = ShakeSpongeState()

    /// Expanded NTT matrix A_hat (K * L * N = 14,336 coefficients when allocated for signing).
    public var AHat[]int32

    /// True when <see cref="AHat"/> holds a full 14,336-element matrix allocation.
    public var HasMatrix bool

    /// Secret vector s1 or NTT(s1) (L * N = 1,792 coefficients).
    public var S1[]int32 = [1792]int32{}

    /// Secret vector s2 or NTT(s2) (K * N = 2,048 coefficients).
    public var S2[]int32 = [2048]int32{}

    /// Low-bit rounded vector t0 or NTT(t0) (K * N = 2,048 coefficients).
    public var T0[]int32 = [2048]int32{}

    /// High-bit public vector t1 (K * N = 2,048 coefficients).
    public var T1[]int32 = [2048]int32{}

    /// Mask vector y or NTT(y) (L * N = 1,792 coefficients).
    public var Y[]int32 = [1792]int32{}

    /// Commitment vector w / w'_approx (K * N = 2,048 coefficients).
    public var W[]int32 = [2048]int32{}

    /// Response vector z (L * N = 1,792 coefficients).
    public var Z[]int32 = [1792]int32{}

    /// Hint bit vector h (K * N = 2,048 bytes, values 0 or 1).
    public var H[]uint8 = [2048]uint8{}

    /// NTT challenge polynomial c_hat (256 coefficients).
    public var CHat[]int32 = [256]int32{}

    /// Single-polynomial scratch buffer (256 coefficients).
    public var TmpPoly[]int32 = [256]int32{}

    /// Secondary single-polynomial scratch buffer (256 coefficients).
    public var TmpPoly2[]int32 = [256]int32{}

    /// Packed high-bits w1 buffer (K * 128 = 1,024 bytes).
    public var W1Packed[]uint8 = [1024]uint8{}

    /// Seed expansion output buffer (128 bytes: rho[32] || rhop[64] || K[32]).
    public var SeedExp[]uint8 = [128]uint8{}

    /// Signing derived mask seed rhopp (64 bytes).
    public var Rhopp[]uint8 = [64]uint8{}

    /// Public key hash tr = SHAKE256(pk, 64).
    public var Tr[]uint8 = [64]uint8{}

    /// Message representative mu = SHAKE256(tr || 0x00 || 0x00 || M, 64).
    public var Mu[]uint8 = [64]uint8{}

    /// Candidate challenge hash c_tilde (64 bytes).
    public var CTilde[]uint8 = [64]uint8{}

    /// Verification recomputed challenge hash c_tilde' (64 bytes).
    public var CTildeCheck[]uint8 = [64]uint8{}

    /// Scratch buffer for packed public key inside SignFromSeed (2,592 bytes).
    public var PkWork[]uint8 = [2592]uint8{}

    /// Scratch buffer for 640-byte ExpandMask output.
    public var MaskBuf[]uint8 = [640]uint8{}

    /// Scratch 2-byte domain/nonce staging buffer.
    public var Dom2[]uint8 = [2]uint8{}

    /// Initializes a fresh per-call ML-DSA-87 working buffer set.
    /// @param allocateMatrix True when signing needs the full 14,336-element NTT matrix.
    public init(allocateMatrix bool) {
        HasMatrix = allocateMatrix
        AHat = if allocateMatrix {
            [14336]int32{}
        } else {
            [1]int32{}
        }
    }

    /// Wipes sensitive secret vectors, seed expansion buffers, mask buffers, and the per-call Keccak sponge state.
    public func ZeroSecretState() void {
        Shake256AndCrypto.ZeroBytes(SeedExp, 0, 128)
        Shake256AndCrypto.ZeroBytes(Rhopp, 0, 64)
        Shake256AndCrypto.ZeroBytes(MaskBuf, 0, 640)
        var i int32 = 0
        while i < (MlDsa87.L * MlDsa87.N) {
            S1[i] = 0
            Y[i] = 0
            i = i + 1
        }
        i = 0
        while i < (MlDsa87.K * MlDsa87.N) {
            S2[i] = 0
            T0[i] = 0
            i = i + 1
        }
        Shake256AndCrypto.ZeroState(Sponge)
    }

    /// Wipes secret buffers and releases all heap arrays owned by this working state.
    public func Release() void {
        ZeroSecretState()
        Sponge.Release()
        SipHeap.Release(Sponge)
        SipHeap.Release(AHat)
        SipHeap.Release(S1)
        SipHeap.Release(S2)
        SipHeap.Release(T0)
        SipHeap.Release(T1)
        SipHeap.Release(Y)
        SipHeap.Release(W)
        SipHeap.Release(Z)
        SipHeap.Release(H)
        SipHeap.Release(CHat)
        SipHeap.Release(TmpPoly)
        SipHeap.Release(TmpPoly2)
        SipHeap.Release(W1Packed)
        SipHeap.Release(SeedExp)
        SipHeap.Release(Rhopp)
        SipHeap.Release(Tr)
        SipHeap.Release(Mu)
        SipHeap.Release(CTilde)
        SipHeap.Release(CTildeCheck)
        SipHeap.Release(PkWork)
        SipHeap.Release(MaskBuf)
        SipHeap.Release(Dom2)
    }
}

/// Pure-G# NIST FIPS 204 finalized ML-DSA-87 post-quantum digital signature key generation, deterministic signing, and verification over the shared constant-time Shake256AndCrypto engine.
public shared class MlDsa87 {
    /// ML-DSA prime modulus q = 2^23 - 2^13 + 1.
    public const Q int32 = 8380417

    /// Polynomial degree N = 256.
    public const N int32 = 256

    /// ML-DSA-87 matrix row dimension K = 8.
    public const K int32 = 8

    /// ML-DSA-87 matrix column dimension L = 7.
    public const L int32 = 7

    /// ML-DSA-87 secret key coefficient bound eta = 2.
    public const Eta int32 = 2

    /// ML-DSA-87 challenge Hamming weight tau = 60.
    public const Tau int32 = 60

    /// ML-DSA-87 rejection bound beta = tau * eta = 120.
    public const Beta int32 = 120

    /// ML-DSA-87 mask range gamma1 = 2^19.
    public const Gamma1 int32 = 524288

    /// ML-DSA-87 low-order rounding range gamma2 = (q - 1) / 32.
    public const Gamma2 int32 = 261888

    /// ML-DSA-87 decomposition step alpha = 2 * gamma2 = (q - 1) / 16.
    public const Alpha int32 = 523776

    /// ML-DSA-87 maximum total hint ones omega = 75.
    public const Omega int32 = 75

    /// ML-DSA-87 public key byte length (32 + 8 * 320 = 2,592 bytes).
    public const PublicKeyBytes int32 = 2592

    /// ML-DSA-87 signature byte length (64 + 7 * 640 + 75 + 8 = 4,627 bytes).
    public const SignatureBytes int32 = 4627

    /// ML-DSA-87 challenge hash c_tilde byte length (64 bytes).
    public const CTildeBytes int32 = 64

    /// Packed response vector z byte length (L * 640 = 4,480 bytes).
    private const ZPackedBytes int32 = 4480

    /// Packed high-bits w1 byte length (K * 128 = 1,024 bytes).
    private const W1PackedBytes int32 = 1024

    /// Modular inverse of 256 modulo q (256^-1 mod 8380417).
    private const Inv256 int64 = 8347681L

    /// Primitive 512th root of unity modulo q.
    private const RootOfUnity int64 = 1753L

    /// Immutable precomputed 256 NTT twiddle factors ZETAS[i] = 1753^bitrev8(i) mod q.
    private var _zetas[]int32 = [256]int32{}

    /// Immutable 32-byte zero deterministic randomness rnd.
    private var _zeroRnd[]uint8 = [32]uint8{}

    /// True once immutable NTT twiddle tables are initialized.
    private var _ready bool = false

    /// Initializes the shared Keccak engine and the 256-entry NTT twiddle table once.
    public func Prewarm() void {
        if _ready {
            return
        }
        Shake256AndCrypto.EnsureTables()
        InitNttZetas()
        var i int32 = 0
        while i < 32 {
            _zeroRnd[i] = 0U
            i = i + 1
        }
        SipAbi.MemoryFence()
        _ready = true
    }

    /// Deterministically derives the 2,592-byte FIPS 204 ML-DSA-87 public key from a 32-byte seed <paramref name="seed32"/> using per-call state and wipes secret intermediates.
    /// @param seed32 Source 32-byte seed array.
    /// @param seedOff Starting offset in <paramref name="seed32"/>.
    /// @param outPk Destination byte array with at least 2,592 bytes from <paramref name="pkOff"/>.
    /// @param pkOff Starting offset in <paramref name="outPk"/>.
    public func KeyGenFromSeed(seed32[]uint8, seedOff int32, outPk[]uint8, pkOff int32) void {
        Prewarm()
        let w = MlDsa87Work(false)
        ExpandSeedAndKeys(w, seed32, seedOff, outPk, pkOff, false)
        w.Release()
        SipHeap.Release(w)
    }

    /// Deterministically signs <paramref name="msg"/> (pure ML-DSA, empty context, rnd = 0) with a 32-byte seed using per-call state and wipes secret intermediates.
    /// @param seed32 Source 32-byte seed array.
    /// @param seedOff Starting offset in <paramref name="seed32"/>.
    /// @param msg Message byte array.
    /// @param msgOff Starting offset in <paramref name="msg"/>.
    /// @param msgLen Message byte length.
    /// @param outSig Destination byte array with at least 4,627 bytes from <paramref name="sigOff"/>.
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
        let w = MlDsa87Work(true)
        let signed = SignFromSeedWithWork(w, seed32, seedOff, msg, msgOff, msgLen, outSig, sigOff)
        w.Release()
        SipHeap.Release(w)
        return signed
    }

    /// Performs deterministic ML-DSA-87 signing inside caller-owned working state <paramref name="w"/>.
    /// @param w Per-call ML-DSA-87 working state with allocated matrix.
    /// @param seed32 Source 32-byte seed array.
    /// @param seedOff Starting offset in <paramref name="seed32"/>.
    /// @param msg Message byte array.
    /// @param msgOff Starting offset in <paramref name="msg"/>.
    /// @param msgLen Message byte length.
    /// @param outSig Destination 4,627-byte signature buffer.
    /// @param sigOff Starting offset in <paramref name="outSig"/>.
    /// @returns True when signing completed within bounded rejection iterations.
    private func SignFromSeedWithWork(
        w MlDsa87Work,
        seed32[]uint8,
        seedOff int32,
        msg[]uint8,
        msgOff int32,
        msgLen int32,
        outSig[]uint8,
        sigOff int32
    ) bool {
        ExpandSeedAndKeys(w, seed32, seedOff, w.PkWork, 0, true)

        Shake256AndCrypto.InitState(w.Sponge, Shake256AndCrypto.Shake256Rate)
        Shake256AndCrypto.AbsorbState(w.Sponge, w.PkWork, 0, PublicKeyBytes)
        Shake256AndCrypto.FinalizeState(w.Sponge)
        Shake256AndCrypto.SqueezeState(w.Sponge, w.Tr, 0, 64)

        w.Dom2[0] = 0U
        w.Dom2[1] = 0U
        Shake256AndCrypto.InitState(w.Sponge, Shake256AndCrypto.Shake256Rate)
        Shake256AndCrypto.AbsorbState(w.Sponge, w.Tr, 0, 64)
        Shake256AndCrypto.AbsorbState(w.Sponge, w.Dom2, 0, 2)
        Shake256AndCrypto.AbsorbState(w.Sponge, msg, msgOff, msgLen)
        Shake256AndCrypto.FinalizeState(w.Sponge)
        Shake256AndCrypto.SqueezeState(w.Sponge, w.Mu, 0, 64)

        Shake256AndCrypto.InitState(w.Sponge, Shake256AndCrypto.Shake256Rate)
        Shake256AndCrypto.AbsorbState(w.Sponge, w.SeedExp, 96, 32)
        Shake256AndCrypto.AbsorbState(w.Sponge, _zeroRnd, 0, 32)
        Shake256AndCrypto.AbsorbState(w.Sponge, w.Mu, 0, 64)
        Shake256AndCrypto.FinalizeState(w.Sponge)
        Shake256AndCrypto.SqueezeState(w.Sponge, w.Rhopp, 0, 64)

        var j int32 = 0
        while j < L {
            Ntt(w.S1, j * N)
            j = j + 1
        }
        var i int32 = 0
        while i < K {
            Ntt(w.S2, i * N)
            Ntt(w.T0, i * N)
            i = i + 1
        }

        var signed = false
        var kappa int32 = 0
        while kappa < 8192 {
            j = 0
            while j < L {
                ExpandMaskPoly(w, w.Rhopp, kappa + j, w.Y, j * N)
                CopyPoly(w.TmpPoly, 0, w.Y, j * N)
                Ntt(w.TmpPoly, 0)
                CopyPoly(w.Z, j * N, w.TmpPoly, 0)
                j = j + 1
            }

            i = 0
            while i < K {
                ZeroPoly(w.W, i * N)
                j = 0
                while j < L {
                    PointwiseMulAccum(w.W, i * N, w.AHat, ((i * L) + j) * N, w.Z, j * N)
                    j = j + 1
                }
                InvNtt(w.W, i * N)
                PackW1Poly(w.W, i * N, w.W1Packed, i * 128)
                i = i + 1
            }

            Shake256AndCrypto.InitState(w.Sponge, Shake256AndCrypto.Shake256Rate)
            Shake256AndCrypto.AbsorbState(w.Sponge, w.Mu, 0, 64)
            Shake256AndCrypto.AbsorbState(w.Sponge, w.W1Packed, 0, W1PackedBytes)
            Shake256AndCrypto.FinalizeState(w.Sponge)
            Shake256AndCrypto.SqueezeState(w.Sponge, w.CTilde, 0, CTildeBytes)

            SampleInBall(w, w.CTilde, 0, w.CHat)
            Ntt(w.CHat, 0)

            var zOk = true
            j = 0
            while j < L {
                PointwiseMul(w.TmpPoly, 0, w.CHat, 0, w.S1, j * N)
                InvNtt(w.TmpPoly, 0)
                var idx int32 = 0
                while idx < N {
                    let zv = AddModQ(w.Y[(j * N) + idx], w.TmpPoly[idx])
                    w.Z[(j * N) + idx] = zv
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
                    PointwiseMul(w.TmpPoly, 0, w.CHat, 0, w.S2, i * N)
                    InvNtt(w.TmpPoly, 0)
                    var idx int32 = 0
                    while idx < N {
                        let wMinusCs2 = SubModQ(w.W[(i * N) + idx], w.TmpPoly[idx])
                        w.TmpPoly[idx] = wMinusCs2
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
                    PointwiseMul(w.TmpPoly2, 0, w.CHat, 0, w.T0, i * N)
                    InvNtt(w.TmpPoly2, 0)
                    idx = 0
                    while idx < N {
                        let ct0 = w.TmpPoly2[idx]
                        if AbsCentered(ct0) >= Gamma2 {
                            ct0Ok = false
                        }
                        let negCt0 = if ct0 == 0 {
                            0
                        } else {
                            Q - ct0
                        }
                        let hb = MakeHint(negCt0, AddModQ(w.TmpPoly[idx], ct0))
                        w.H[(i * N) + idx] = hb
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
                        outSig[sigOff + b] = w.CTilde[b]
                        b = b + 1
                    }
                    PackZ(w.Z, outSig, sigOff + CTildeBytes)
                    PackHint(w.H, outSig, sigOff + CTildeBytes + ZPackedBytes)
                    signed = true
                    break
                }
            }
            kappa = kappa + L
        }
        return signed
    }

    /// Verifies a 4,627-byte FIPS 204 ML-DSA-87 signature against a 2,592-byte public key (pure ML-DSA, empty context) using per-call working state.
    /// @param pk2592 Public key byte array.
    /// @param pkOff Starting offset of the 2,592-byte public key.
    /// @param msg Message byte array.
    /// @param msgOff Starting offset in <paramref name="msg"/>.
    /// @param msgLen Message byte length.
    /// @param sig4627 Signature byte array.
    /// @param sigOff Starting offset of the 4,627-byte signature.
    /// @returns True when the signature passes every FIPS 204 bound, hint, and challenge-hash check.
    public func Verify(
        pk2592[]uint8,
        pkOff int32,
        msg[]uint8,
        msgOff int32,
        msgLen int32,
        sig4627[]uint8,
        sigOff int32
    ) bool {
        Prewarm()
        let w = MlDsa87Work(false)
        let ok = VerifyWithWork(w, pk2592, pkOff, msg, msgOff, msgLen, sig4627, sigOff)
        w.Release()
        SipHeap.Release(w)
        return ok
    }

    /// Performs ML-DSA-87 verification inside caller-owned working state <paramref name="w"/>.
    /// @param w Per-call ML-DSA-87 working buffers.
    /// @param pk2592 Public key byte array.
    /// @param pkOff Starting offset of the 2,592-byte public key.
    /// @param msg Message byte array.
    /// @param msgOff Starting offset in <paramref name="msg"/>.
    /// @param msgLen Message byte length.
    /// @param sig4627 Signature byte array.
    /// @param sigOff Starting offset of the 4,627-byte signature.
    /// @returns True when verification succeeds.
    private func VerifyWithWork(
        w MlDsa87Work,
        pk2592[]uint8,
        pkOff int32,
        msg[]uint8,
        msgOff int32,
        msgLen int32,
        sig4627[]uint8,
        sigOff int32
    ) bool {
        if !UnpackHint(sig4627, sigOff + CTildeBytes + ZPackedBytes, w.H) {
            return false
        }
        if !UnpackZAndCheckNorm(sig4627, sigOff + CTildeBytes, w.Z) {
            return false
        }
        UnpackT1(pk2592, pkOff + 32, w.T1)

        Shake256AndCrypto.InitState(w.Sponge, Shake256AndCrypto.Shake256Rate)
        Shake256AndCrypto.AbsorbState(w.Sponge, pk2592, pkOff, PublicKeyBytes)
        Shake256AndCrypto.FinalizeState(w.Sponge)
        Shake256AndCrypto.SqueezeState(w.Sponge, w.Tr, 0, 64)

        w.Dom2[0] = 0U
        w.Dom2[1] = 0U
        Shake256AndCrypto.InitState(w.Sponge, Shake256AndCrypto.Shake256Rate)
        Shake256AndCrypto.AbsorbState(w.Sponge, w.Tr, 0, 64)
        Shake256AndCrypto.AbsorbState(w.Sponge, w.Dom2, 0, 2)
        Shake256AndCrypto.AbsorbState(w.Sponge, msg, msgOff, msgLen)
        Shake256AndCrypto.FinalizeState(w.Sponge)
        Shake256AndCrypto.SqueezeState(w.Sponge, w.Mu, 0, 64)

        SampleInBall(w, sig4627, sigOff, w.CHat)
        Ntt(w.CHat, 0)

        var j int32 = 0
        while j < L {
            Ntt(w.Z, j * N)
            j = j + 1
        }

        var i int32 = 0
        while i < K {
            ZeroPoly(w.W, i * N)
            j = 0
            while j < L {
                RejNttPoly(w, pk2592, pkOff, j, i, w.TmpPoly, 0)
                PointwiseMulAccum(w.W, i * N, w.TmpPoly, 0, w.Z, j * N)
                j = j + 1
            }

            var idx int32 = 0
            while idx < N {
                w.TmpPoly[idx] = w.T1[(i * N) + idx] << 13
                idx = idx + 1
            }
            Ntt(w.TmpPoly, 0)
            PointwiseMul(w.TmpPoly2, 0, w.CHat, 0, w.TmpPoly, 0)
            idx = 0
            while idx < N {
                w.W[(i * N) + idx] = SubModQ(w.W[(i * N) + idx], w.TmpPoly2[idx])
                idx = idx + 1
            }
            InvNtt(w.W, i * N)

            let outOff = i * 128
            idx = 0
            while idx < 128 {
                let b0 = UseHint(w.H[(i * N) + (2 * idx)], w.W[(i * N) + (2 * idx)])
                let b1 = UseHint(w.H[(i * N) + (2 * idx) + 1], w.W[(i * N) + (2 * idx) + 1])
                w.W1Packed[outOff + idx] = uint8((b0 & 15) | ((b1 & 15) << 4))
                idx = idx + 1
            }
            i = i + 1
        }

        Shake256AndCrypto.InitState(w.Sponge, Shake256AndCrypto.Shake256Rate)
        Shake256AndCrypto.AbsorbState(w.Sponge, w.Mu, 0, 64)
        Shake256AndCrypto.AbsorbState(w.Sponge, w.W1Packed, 0, W1PackedBytes)
        Shake256AndCrypto.FinalizeState(w.Sponge)
        Shake256AndCrypto.SqueezeState(w.Sponge, w.CTildeCheck, 0, CTildeBytes)
        Shake256AndCrypto.ZeroState(w.Sponge)

        return Shake256AndCrypto.ConstantTimeEquals(sig4627, sigOff, w.CTildeCheck, 0, CTildeBytes)
    }

    /// Runs the verified NIST FIPS 204 ML-DSA-87 OpenSSL 4.1.1 known-answer test and single-bit tamper rejections.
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

        let pk = [2592]uint8{}
        let sig = [4627]uint8{}
        KeyGenFromSeed(seed, 0, pk, 0)
        var ok = pk[0] == 0x8AU &&
            pk[1] == 0x9DU &&
            pk[2] == 0x3FU &&
            pk[3] == 0x21U &&
            pk[4] == 0xD2U &&
            pk[5] == 0xE9U &&
            pk[6] == 0xCBU &&
            pk[7] == 0xBDU &&
            pk[2588] == 0x6EU &&
            pk[2589] == 0xD2U &&
            pk[2590] == 0x4EU &&
            pk[2591] == 0x2AU

        if ok {
            ok = SignFromSeed(seed, 0, msg, 0, 3, sig, 0)
        }
        if ok {
            ok = sig[0] == 0x59U &&
                sig[1] == 0xD3U &&
                sig[2] == 0x79U &&
                sig[3] == 0x44U &&
                sig[4] == 0x9BU &&
                sig[5] == 0xCFU &&
                sig[6] == 0x13U &&
                sig[7] == 0x6FU &&
                sig[4619] == 0x08U &&
                sig[4620] == 0x10U &&
                sig[4621] == 0x18U &&
                sig[4622] == 0x1FU &&
                sig[4623] == 0x22U &&
                sig[4624] == 0x28U &&
                sig[4625] == 0x2BU &&
                sig[4626] == 0x35U
        }
        if ok {
            ok = Verify(pk, 0, msg, 0, 3, sig, 0)
        }
        if ok {
            sig[0] = sig[0] ^ 1U
            ok = !Verify(pk, 0, msg, 0, 3, sig, 0)
            sig[0] = sig[0] ^ 1U
        }
        if ok {
            sig[100] = sig[100] ^ 1U
            ok = !Verify(pk, 0, msg, 0, 3, sig, 0)
            sig[100] = sig[100] ^ 1U
        }
        if ok {
            sig[4618] = 1U
            ok = !Verify(pk, 0, msg, 0, 3, sig, 0)
        }

        SipHeap.Release(sig)
        SipHeap.Release(pk)
        SipHeap.Release(msg)
        SipHeap.Release(seed)
        return ok
    }

    /// Expands a 32-byte seed into A_hat (when signing), s1, s2, t0, t1, and packs the 2,592-byte public key.
    /// @param w Per-call ML-DSA-87 working buffers.
    /// @param seed32 Source 32-byte seed array.
    /// @param seedOff Starting offset in <paramref name="seed32"/>.
    /// @param outPk Destination 2,592-byte public key buffer.
    /// @param pkOff Starting offset in <paramref name="outPk"/>.
    /// @param keepMatrix True to retain expanded A_hat in <see cref="MlDsa87Work.AHat"/> for signing.
    private func ExpandSeedAndKeys(
        w MlDsa87Work,
        seed32[]uint8,
        seedOff int32,
        outPk[]uint8,
        pkOff int32,
        keepMatrix bool
    ) void {
        w.Dom2[0] = uint8(K)
        w.Dom2[1] = uint8(L)
        Shake256AndCrypto.InitState(w.Sponge, Shake256AndCrypto.Shake256Rate)
        Shake256AndCrypto.AbsorbState(w.Sponge, seed32, seedOff, 32)
        Shake256AndCrypto.AbsorbState(w.Sponge, w.Dom2, 0, 2)
        Shake256AndCrypto.FinalizeState(w.Sponge)
        Shake256AndCrypto.SqueezeState(w.Sponge, w.SeedExp, 0, 128)

        var j int32 = 0
        while j < L {
            RejEtaPoly(w, w.SeedExp, 32, j, w.S1, j * N)
            CopyPoly(w.Z, j * N, w.S1, j * N)
            Ntt(w.Z, j * N)
            j = j + 1
        }
        var i int32 = 0
        while i < K {
            RejEtaPoly(w, w.SeedExp, 32, L + i, w.S2, i * N)
            i = i + 1
        }

        i = 0
        while i < K {
            ZeroPoly(w.W, i * N)
            j = 0
            while j < L {
                if keepMatrix {
                    let aOff = ((i * L) + j) * N
                    RejNttPoly(w, w.SeedExp, 0, j, i, w.AHat, aOff)
                    PointwiseMulAccum(w.W, i * N, w.AHat, aOff, w.Z, j * N)
                } else {
                    RejNttPoly(w, w.SeedExp, 0, j, i, w.TmpPoly, 0)
                    PointwiseMulAccum(w.W, i * N, w.TmpPoly, 0, w.Z, j * N)
                }
                j = j + 1
            }
            InvNtt(w.W, i * N)
            var idx int32 = 0
            while idx < N {
                let ti = AddModQ(w.W[(i * N) + idx], w.S2[(i * N) + idx])
                var r1 int32 = 0
                var r0 int32 = 0
                Power2Round(ti, out r1, out r0)
                w.T1[(i * N) + idx] = r1
                w.T0[(i * N) + idx] = ModQ(r0)
                idx = idx + 1
            }
            i = i + 1
        }

        var b int32 = 0
        while b < 32 {
            outPk[pkOff + b] = w.SeedExp[b]
            b = b + 1
        }
        PackT1(w.T1, outPk, pkOff + 32)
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
    /// @param w Per-call ML-DSA-87 working buffers.
    /// @param rho Source array containing the 32-byte seed rho.
    /// @param rhoOff Starting offset of rho.
    /// @param col Matrix column index j (0..6).
    /// @param row Matrix row index i (0..7).
    /// @param dst Destination coefficient array.
    /// @param dstOff Starting offset in <paramref name="dst"/>.
    private func RejNttPoly(
        w MlDsa87Work,
        rho[]uint8,
        rhoOff int32,
        col int32,
        row int32,
        dst[]int32,
        dstOff int32
    ) void {
        w.Dom2[0] = uint8(col)
        w.Dom2[1] = uint8(row)
        Shake256AndCrypto.InitState(w.Sponge, Shake256AndCrypto.Shake128Rate)
        Shake256AndCrypto.AbsorbState(w.Sponge, rho, rhoOff, 32)
        Shake256AndCrypto.AbsorbState(w.Sponge, w.Dom2, 0, 2)
        Shake256AndCrypto.FinalizeState(w.Sponge)

        var filled int32 = 0
        while filled < N {
            let b0 = uint32(Shake256AndCrypto.SqueezeByteState(w.Sponge))
            let b1 = uint32(Shake256AndCrypto.SqueezeByteState(w.Sponge))
            let b2 = uint32(Shake256AndCrypto.SqueezeByteState(w.Sponge))
            let v = int32(b0 | (b1 << 8) | ((b2 & 0x7FU) << 16))
            if v < Q {
                dst[dstOff + filled] = v
                filled = filled + 1
            }
        }
    }

    /// Samples one secret polynomial with coefficients in [-2, 2] mod q (eta = 2) using SHAKE256(rhop || uint16_le(nonce)).
    /// @param w Per-call ML-DSA-87 working buffers.
    /// @param rhop Source array containing the 64-byte seed rhop.
    /// @param rhopOff Starting offset of rhop.
    /// @param nonce 16-bit domain nonce (0..14).
    /// @param dst Destination coefficient array.
    /// @param dstOff Starting offset in <paramref name="dst"/>.
    private func RejEtaPoly(w MlDsa87Work, rhop[]uint8, rhopOff int32, nonce int32, dst[]int32, dstOff int32) void {
        w.Dom2[0] = uint8(nonce & 0xFF)
        w.Dom2[1] = uint8((nonce >> 8) & 0xFF)
        Shake256AndCrypto.InitState(w.Sponge, Shake256AndCrypto.Shake256Rate)
        Shake256AndCrypto.AbsorbState(w.Sponge, rhop, rhopOff, 64)
        Shake256AndCrypto.AbsorbState(w.Sponge, w.Dom2, 0, 2)
        Shake256AndCrypto.FinalizeState(w.Sponge)

        var filled int32 = 0
        while filled < N {
            let b = Shake256AndCrypto.SqueezeByteState(w.Sponge)
            let t0 = int32(b & 0x0FU)
            if t0 < 15 {
                dst[dstOff + filled] = ModQ(Eta - (t0 % 5))
                filled = filled + 1
            }
            if filled < N {
                let t1 = int32(b >> 4)
                if t1 < 15 {
                    dst[dstOff + filled] = ModQ(Eta - (t1 % 5))
                    filled = filled + 1
                }
            }
        }
    }

    /// Expands one masking polynomial y[j] using SHAKE256(rhopp || uint16_le(nonce)) with 20-bit coefficients in [-(Gamma1-1), Gamma1].
    /// @param w Per-call ML-DSA-87 working buffers.
    /// @param rhopp 64-byte mask seed.
    /// @param nonce 16-bit masking nonce.
    /// @param dst Destination coefficient array.
    /// @param dstOff Starting offset in <paramref name="dst"/>.
    private func ExpandMaskPoly(w MlDsa87Work, rhopp[]uint8, nonce int32, dst[]int32, dstOff int32) void {
        w.Dom2[0] = uint8(nonce & 0xFF)
        w.Dom2[1] = uint8((nonce >> 8) & 0xFF)
        Shake256AndCrypto.InitState(w.Sponge, Shake256AndCrypto.Shake256Rate)
        Shake256AndCrypto.AbsorbState(w.Sponge, rhopp, 0, 64)
        Shake256AndCrypto.AbsorbState(w.Sponge, w.Dom2, 0, 2)
        Shake256AndCrypto.FinalizeState(w.Sponge)
        Shake256AndCrypto.SqueezeState(w.Sponge, w.MaskBuf, 0, 640)

        var i int32 = 0
        while i < 64 {
            let b = i * 10
            let u0 = int32(w.MaskBuf[b]) | (int32(w.MaskBuf[b + 1]) << 8) | ((int32(w.MaskBuf[b + 2]) & 0x0F) << 16)
            let u1 = (int32(w.MaskBuf[b + 2]) >> 4) | (int32(w.MaskBuf[b + 3]) << 4) | (int32(w.MaskBuf[b + 4]) << 12)
            let u2 = int32(w.MaskBuf[b + 5]) | (int32(w.MaskBuf[b + 6]) << 8) | ((int32(w.MaskBuf[b + 7]) & 0x0F) << 16)
            let u3 = (int32(w.MaskBuf[b + 7]) >> 4) | (int32(w.MaskBuf[b + 8]) << 4) | (int32(w.MaskBuf[b + 9]) << 12)
            dst[dstOff + (4 * i) + 0] = ModQ(Gamma1 - u0)
            dst[dstOff + (4 * i) + 1] = ModQ(Gamma1 - u1)
            dst[dstOff + (4 * i) + 2] = ModQ(Gamma1 - u2)
            dst[dstOff + (4 * i) + 3] = ModQ(Gamma1 - u3)
            i = i + 1
        }
    }

    /// Samples the sparse challenge polynomial c with tau = 60 nonzero +/-1 coefficients from 64-byte c_tilde.
    /// @param w Per-call ML-DSA-87 working buffers.
    /// @param cTilde Source array containing 64-byte c_tilde.
    /// @param off Starting offset of c_tilde.
    /// @param dst Destination 256-coefficient polynomial.
    private func SampleInBall(w MlDsa87Work, cTilde[]uint8, off int32, dst[]int32) void {
        ZeroPoly(dst, 0)
        Shake256AndCrypto.InitState(w.Sponge, Shake256AndCrypto.Shake256Rate)
        Shake256AndCrypto.AbsorbState(w.Sponge, cTilde, off, CTildeBytes)
        Shake256AndCrypto.FinalizeState(w.Sponge)

        var signs uint64 = 0UL
        var s int32 = 0
        while s < 8 {
            signs = signs | (uint64(Shake256AndCrypto.SqueezeByteState(w.Sponge)) << (s * 8))
            s = s + 1
        }

        var i int32 = N - Tau
        while i < N {
            var j int32 = 256
            while j > i {
                j = int32(Shake256AndCrypto.SqueezeByteState(w.Sponge))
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

    /// Packs K = 8 10-bit t1 polynomials into 2,560 bytes.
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

    /// Unpacks 2,560 bytes of packed 10-bit t1 polynomials into <paramref name="dst"/>.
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

    /// Packs HighBits of one polynomial into 128 bytes.
    /// @param poly Source polynomial array.
    /// @param polyOff Starting offset.
    /// @param dst Destination packed byte array.
    /// @param dstOff Starting byte offset.
    private func PackW1Poly(poly[]int32, polyOff int32, dst[]uint8, dstOff int32) void {
        var i int32 = 0
        while i < 128 {
            var h0 int32 = 0
            var r0 int32 = 0
            var h1 int32 = 0
            var r1 int32 = 0
            Decompose(poly[polyOff + (2 * i)], out h0, out r0)
            Decompose(poly[polyOff + (2 * i) + 1], out h1, out r1)
            dst[dstOff + i] = uint8((h0 & 15) | ((h1 & 15) << 4))
            i = i + 1
        }
    }

    /// Packs L = 7 response polynomials z into 4,480 bytes.
    /// @param z Source L * N response vector.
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

    /// Unpacks 4,480 bytes of response vector z and checks that every coefficient satisfies |z_i| less than Gamma1 - Beta.
    /// @param src Source signature byte array.
    /// @param srcOff Starting byte offset.
    /// @param dst Destination L * N vector.
    /// @returns True when all coefficients satisfy the FIPS 204 infinity norm bound.
    private func UnpackZAndCheckNorm(src[]uint8, srcOff int32, dst[]int32) bool {
        var pos = srcOff
        let bound = Gamma1 - Beta
        var p int32 = 0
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

    /// Packs the K * N hint bit vector into the canonical 83-byte FIPS 204 format (Omega + K).
    /// @param h Source K * N hint array.
    /// @param dst Destination signature byte array.
    /// @param dstOff Starting byte offset.
    private func PackHint(h[]uint8, dst[]uint8, dstOff int32) void {
        var c int32 = 0
        while c < (Omega + K) {
            dst[dstOff + c] = 0U
            c = c + 1
        }
        var idx int32 = 0
        var i int32 = 0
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

    /// Unpacks the 83-byte FIPS 204 HintBitPack field with strict canonical monotonicity and zero-padding validation.
    /// @param src Source signature byte array.
    /// @param srcOff Starting byte offset.
    /// @param dst Destination K * N hint array.
    /// @returns True when the hint encoding is strictly canonical.
    private func UnpackHint(src[]uint8, srcOff int32, dst[]uint8) bool {
        var z int32 = 0
        while z < (K * N) {
            dst[z] = 0U
            z = z + 1
        }
        var prev int32 = 0
        var i int32 = 0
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

    /// Splits residue <paramref name="r"/> into high 10-bit <paramref name="r1"/> and centered 13-bit <paramref name="r0"/>.
    /// @param r Input residue.
    /// @param r1 Receives high rounded bits.
    /// @param r0 Receives centered low bits.
    private func Power2Round(r int32, out r1 int32, out r0 int32) void {
        let rplus = ModQ(r)
        var low = rplus & 8191
        if low > 4096 {
            low = low - 8192
        }
        r0 = low
        r1 = (rplus - low) >> 13
    }

    /// Decomposes residue <paramref name="r"/> modulo alpha per FIPS 204 Algorithm 36.
    /// @param r Input residue.
    /// @param r1 Receives high bits in 0..15.
    /// @param r0 Receives centered low bits.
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

    /// Computes one FIPS 204 hint bit.
    /// @param z Offset residue in [0, q).
    /// @param r Base residue in [0, q).
    /// @returns 1 when HighBits differ, else 0.
    private func MakeHint(z int32, r int32) uint8 {
        var r1 int32 = 0
        var r0 int32 = 0
        var v1 int32 = 0
        var v0 int32 = 0
        Decompose(r, out r1, out r0)
        Decompose(AddModQ(r, z), out v1, out v0)
        if r1 != v1 {
            return 1U
        }
        return 0U
    }

    /// Applies one FIPS 204 hint bit to reconstruct HighBits of <paramref name="r"/>.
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

    /// Multiplies two NTT polynomials elementwise and accumulates modulo q.
    /// @param acc Accumulator array.
    /// @param accOff Accumulator offset.
    /// @param a First operand array.
    /// @param aOff First operand offset.
    /// @param b Second operand array.
    /// @param bOff Second operand offset.
    private func PointwiseMulAccum(acc[]int32, accOff int32, a[]int32, aOff int32, b[]int32, bOff int32) void {
        var i int32 = 0
        while i < N {
            let prod = int32((int64(a[aOff + i]) * int64(b[bOff + i])) % int64(Q))
            acc[accOff + i] = AddModQ(acc[accOff + i], prod)
            i = i + 1
        }
    }

    /// Multiplies two NTT polynomials elementwise into <paramref name="dst"/> modulo q.
    /// @param dst Destination array.
    /// @param dstOff Destination offset.
    /// @param a First operand array.
    /// @param aOff First operand offset.
    /// @param b Second operand array.
    /// @param bOff Second operand offset.
    private func PointwiseMul(dst[]int32, dstOff int32, a[]int32, aOff int32, b[]int32, bOff int32) void {
        var i int32 = 0
        while i < N {
            dst[dstOff + i] = int32((int64(a[aOff + i]) * int64(b[bOff + i])) % int64(Q))
            i = i + 1
        }
    }

    /// Copies one 256-coefficient polynomial between arrays.
    /// @param dst Destination array.
    /// @param dstOff Destination offset.
    /// @param src Source array.
    /// @param srcOff Source offset.
    private func CopyPoly(dst[]int32, dstOff int32, src[]int32, srcOff int32) void {
        var i int32 = 0
        while i < N {
            dst[dstOff + i] = src[srcOff + i]
            i = i + 1
        }
    }

    /// Zeroes one 256-coefficient polynomial slice.
    /// @param dst Destination array.
    /// @param dstOff Starting offset.
    private func ZeroPoly(dst[]int32, dstOff int32) void {
        var i int32 = 0
        while i < N {
            dst[dstOff + i] = 0
            i = i + 1
        }
    }

    /// Reduces a signed integer canonically into [0, q).
    /// @param v Signed integer.
    /// @returns Canonical residue in [0, q).
    private func ModQ(v int32) int32 {
        let r = v % Q
        if r < 0 {
            return r + Q
        }
        return r
    }

    /// Adds two residues in [0, q) modulo q.
    /// @param a First residue.
    /// @param b Second residue.
    /// @returns Sum in [0, q).
    private func AddModQ(a int32, b int32) int32 {
        let s = a + b
        if s >= Q {
            return s - Q
        }
        return s
    }

    /// Subtracts two residues in [0, q) modulo q.
    /// @param a Minuend.
    /// @param b Subtrahend.
    /// @returns Difference in [0, q).
    private func SubModQ(a int32, b int32) int32 {
        let d = a - b
        if d < 0 {
            return d + Q
        }
        return d
    }

    /// Converts a residue in [0, q) to centered representation in [-(q-1)/2, (q-1)/2].
    /// @param v Residue in [0, q).
    /// @returns Centered signed integer.
    private func Centered(v int32) int32 {
        if v > ((Q - 1) >> 1) {
            return v - Q
        }
        return v
    }

    /// Returns the absolute value of a signed 32-bit integer.
    /// @param v Signed integer.
    /// @returns Non-negative magnitude.
    private func AbsInt(v int32) int32 {
        if v < 0 {
            return 0 - v
        }
        return v
    }

    /// Returns the absolute value of a centered residue in [0, q).
    /// @param v Residue in [0, q).
    /// @returns Non-negative distance from 0 modulo q.
    private func AbsCentered(v int32) int32 -> AbsInt(Centered(v))

    /// Precomputes the 256 NTT twiddle factors ZETAS[i] = 1753^bitrev8(i) mod q.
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
