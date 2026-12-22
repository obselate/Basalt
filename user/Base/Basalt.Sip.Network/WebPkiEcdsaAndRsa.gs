package Basalt.Sip.Network

import Basalt.Sip.Common

/// Pure-G# WebPKI digital signature verifiers supporting NIST ECDSA P-256 (SHA-256), NIST ECDSA P-384 (SHA-384), RSA-PSS (SHA-256/SHA-384, 2048..4096-bit), and RSA PKCS#1 v1.5 (SHA-256/SHA-384, 2048..4096-bit).
public shared class WebPkiEcdsaAndRsa {
    /// NIST P-256 prime p (8 words).
    private var _p256P[]uint32 = [8]uint32{}

    /// NIST P-256 R^2 mod p (8 words).
    private var _p256PR2[]uint32 = [8]uint32{}

    /// NIST P-256 order n (8 words).
    private var _p256N[]uint32 = [8]uint32{}

    /// NIST P-256 R^2 mod n (8 words).
    private var _p256NR2[]uint32 = [8]uint32{}

    /// NIST P-256 curve parameter b in Montgomery form (8 words).
    private var _p256BM[]uint32 = [8]uint32{}

    /// NIST P-256 generator G.x in Montgomery form (8 words).
    private var _p256GxM[]uint32 = [8]uint32{}

    /// NIST P-256 generator G.y in Montgomery form (8 words).
    private var _p256GyM[]uint32 = [8]uint32{}

    /// NIST P-256 Fermat exponent p - 2 (8 words).
    private var _p256PMinus2[]uint32 = [8]uint32{}

    /// NIST P-256 Fermat exponent n - 2 (8 words).
    private var _p256NMinus2[]uint32 = [8]uint32{}

    /// NIST P-384 prime p (12 words).
    private var _p384P[]uint32 = [12]uint32{}

    /// NIST P-384 R^2 mod p (12 words).
    private var _p384PR2[]uint32 = [12]uint32{}

    /// NIST P-384 order n (12 words).
    private var _p384N[]uint32 = [12]uint32{}

    /// NIST P-384 R^2 mod n (12 words).
    private var _p384NR2[]uint32 = [12]uint32{}

    /// NIST P-384 curve parameter b in Montgomery form (12 words).
    private var _p384BM[]uint32 = [12]uint32{}

    /// NIST P-384 generator G.x in Montgomery form (12 words).
    private var _p384GxM[]uint32 = [12]uint32{}

    /// NIST P-384 generator G.y in Montgomery form (12 words).
    private var _p384GyM[]uint32 = [12]uint32{}

    /// NIST P-384 Fermat exponent p - 2 (12 words).
    private var _p384PMinus2[]uint32 = [12]uint32{}

    /// NIST P-384 Fermat exponent n - 2 (12 words).
    private var _p384NMinus2[]uint32 = [12]uint32{}

    /// Montgomery 1 mod p for active curve (up to 12 words).
    private var _feOneM[]uint32 = [12]uint32{}

    /// Active curve modulus p pointer scratch (12 words).
    private var _ecR[]uint32 = [12]uint32{}

    /// Active ECDSA signature scalar s (12 words).
    private var _ecS[]uint32 = [12]uint32{}

    /// Active ECDSA message hash integer z (12 words).
    private var _ecZ[]uint32 = [12]uint32{}

    /// Active ECDSA inverse scalar w = s^(-1) mod n (12 words).
    private var _ecW[]uint32 = [12]uint32{}

    /// Active ECDSA scalar u1 = z * w mod n (12 words).
    private var _ecU1[]uint32 = [12]uint32{}

    /// Active ECDSA scalar u2 = r * w mod n (12 words).
    private var _ecU2[]uint32 = [12]uint32{}

    /// Active ECDSA public key Q.x in Montgomery form (12 words).
    private var _ecQxM[]uint32 = [12]uint32{}

    /// Active ECDSA public key Q.y in Montgomery form (12 words).
    private var _ecQyM[]uint32 = [12]uint32{}

    /// Reusable Jacobian point 1 coordinates.
    private var _j1X[]uint32 = [12]uint32{}

    /// Reusable Jacobian point 1 Y coordinate.
    private var _j1Y[]uint32 = [12]uint32{}

    /// Reusable Jacobian point 1 Z coordinate.
    private var _j1Z[]uint32 = [12]uint32{}

    /// Reusable Jacobian point 2 coordinates.
    private var _j2X[]uint32 = [12]uint32{}

    /// Reusable Jacobian point 2 Y coordinate.
    private var _j2Y[]uint32 = [12]uint32{}

    /// Reusable Jacobian point 2 Z coordinate.
    private var _j2Z[]uint32 = [12]uint32{}

    /// Reusable ECC temporary 0..8 (12 words each).
    private var _e0[]uint32 = [12]uint32{}

    /// Reusable ECC temporary 1.
    private var _e1[]uint32 = [12]uint32{}

    /// Reusable ECC temporary 2.
    private var _e2[]uint32 = [12]uint32{}

    /// Reusable ECC temporary 3.
    private var _e3[]uint32 = [12]uint32{}

    /// Reusable ECC temporary 4.
    private var _e4[]uint32 = [12]uint32{}

    /// Reusable ECC temporary 5.
    private var _e5[]uint32 = [12]uint32{}

    /// Reusable ECC temporary 6.
    private var _e6[]uint32 = [12]uint32{}

    /// Reusable ECC temporary 7.
    private var _e7[]uint32 = [12]uint32{}

    /// Reusable ECC constant 1 (12 words).
    private var _ecPlainOne[]uint32 = [12]uint32{}

    /// Reusable RSA modulus n (up to 128 words = 4,096 bits).
    private var _rsaMod[]uint32 = [128]uint32{}

    /// Reusable RSA Montgomery R^2 mod n (up to 128 words).
    private var _rsaR2[]uint32 = [128]uint32{}

    /// Reusable RSA signature integer s (up to 128 words).
    private var _rsaSig[]uint32 = [128]uint32{}

    /// Reusable RSA recovered encoded message integer em (up to 128 words).
    private var _rsaEmW[]uint32 = [128]uint32{}

    /// Reusable 512-byte RSA encoded message byte buffer.
    private var _rsaEm[]uint8 = [512]uint8{}

    /// Reusable 512-byte RSA-PSS DB unmasking buffer.
    private var _pssDb[]uint8 = [512]uint8{}

    /// Reusable 64-byte MGF1 input buffer (`seed[48] || counter[4]`).
    private var _mgfIn[]uint8 = [64]uint8{}

    /// Reusable 48-byte MGF1 hash output block.
    private var _mgfOut[]uint8 = [48]uint8{}

    /// Reusable 112-byte PSS M' staging buffer (`0x00*8 || mHash[48] || salt[48]`).
    private var _pssMPrime[]uint8 = [112]uint8{}

    /// Reusable 48-byte PSS recomputed H' digest buffer.
    private var _pssHPrime[]uint8 = [48]uint8{}

    /// True once P-256 and P-384 constants have been initialized.
    private var _ready bool = false

    /// Initializes NIST P-256 and P-384 field, order, Montgomery, and generator constants once.
    public func EnsureInitialized() void {
        if _ready {
            return
        }
        _ecPlainOne[0] = 1U

        _p256P[0] = 0xFFFFFFFFU
        _p256P[1] = 0xFFFFFFFFU
        _p256P[2] = 0xFFFFFFFFU
        _p256P[3] = 0x00000000U
        _p256P[4] = 0x00000000U
        _p256P[5] = 0x00000000U
        _p256P[6] = 0x00000001U
        _p256P[7] = 0xFFFFFFFFU

        _p256PR2[0] = 0x00000003U
        _p256PR2[1] = 0x00000000U
        _p256PR2[2] = 0xFFFFFFFFU
        _p256PR2[3] = 0xFFFFFFFBU
        _p256PR2[4] = 0xFFFFFFFEU
        _p256PR2[5] = 0xFFFFFFFFU
        _p256PR2[6] = 0xFFFFFFFDU
        _p256PR2[7] = 0x00000004U

        _p256N[0] = 0xFC632551U
        _p256N[1] = 0xF3B9CAC2U
        _p256N[2] = 0xA7179E84U
        _p256N[3] = 0xBCE6FAADU
        _p256N[4] = 0xFFFFFFFFU
        _p256N[5] = 0xFFFFFFFFU
        _p256N[6] = 0x00000000U
        _p256N[7] = 0xFFFFFFFFU

        _p256NR2[0] = 0xBE79EEA2U
        _p256NR2[1] = 0x83244C95U
        _p256NR2[2] = 0x49BD6FA6U
        _p256NR2[3] = 0x4699799CU
        _p256NR2[4] = 0x2B6BEC59U
        _p256NR2[5] = 0x2845B239U
        _p256NR2[6] = 0xF3D95620U
        _p256NR2[7] = 0x66E12D94U

        WebPkiBigInt.Copy(_p256PMinus2, _p256P, 8)
        _p256PMinus2[0] = _p256PMinus2[0] - 2U
        WebPkiBigInt.Copy(_p256NMinus2, _p256N, 8)
        _p256NMinus2[0] = _p256NMinus2[0] - 2U

        _e0[0] = 0x27D2604BU
        _e0[1] = 0x3BCE3C3EU
        _e0[2] = 0xCC53B0F6U
        _e0[3] = 0x651D06B0U
        _e0[4] = 0x769886BCU
        _e0[5] = 0xB3EBBD55U
        _e0[6] = 0xAA3A93E7U
        _e0[7] = 0x5AC635D8U
        WebPkiBigInt.MontMul(_p256BM, _e0, _p256PR2, _p256P, 8, 1U)

        _e0[0] = 0xD898C296U
        _e0[1] = 0xF4A13945U
        _e0[2] = 0x2DEB33A0U
        _e0[3] = 0x77037D81U
        _e0[4] = 0x63A440F2U
        _e0[5] = 0xF8BCE6E5U
        _e0[6] = 0xE12C4247U
        _e0[7] = 0x6B17D1F2U
        WebPkiBigInt.MontMul(_p256GxM, _e0, _p256PR2, _p256P, 8, 1U)

        _e0[0] = 0x37BF51F5U
        _e0[1] = 0xCBB64068U
        _e0[2] = 0x6B315ECEU
        _e0[3] = 0x2BCE3357U
        _e0[4] = 0x7C0F9E16U
        _e0[5] = 0x8EE7EB4AU
        _e0[6] = 0xFE1A7F9BU
        _e0[7] = 0x4FE342E2U
        WebPkiBigInt.MontMul(_p256GyM, _e0, _p256PR2, _p256P, 8, 1U)

        _p384P[0] = 0xFFFFFFFFU
        _p384P[1] = 0x00000000U
        _p384P[2] = 0x00000000U
        _p384P[3] = 0xFFFFFFFFU
        _p384P[4] = 0xFFFFFFFEU
        _p384P[5] = 0xFFFFFFFFU
        _p384P[6] = 0xFFFFFFFFU
        _p384P[7] = 0xFFFFFFFFU
        _p384P[8] = 0xFFFFFFFFU
        _p384P[9] = 0xFFFFFFFFU
        _p384P[10] = 0xFFFFFFFFU
        _p384P[11] = 0xFFFFFFFFU

        _p384PR2[0] = 0x00000001U
        _p384PR2[1] = 0xFFFFFFFEU
        _p384PR2[2] = 0x00000000U
        _p384PR2[3] = 0x00000002U
        _p384PR2[4] = 0x00000000U
        _p384PR2[5] = 0xFFFFFFFEU
        _p384PR2[6] = 0x00000000U
        _p384PR2[7] = 0x00000002U
        _p384PR2[8] = 0x00000001U
        _p384PR2[9] = 0x00000000U
        _p384PR2[10] = 0x00000000U
        _p384PR2[11] = 0x00000000U

        _p384N[0] = 0xCCC52973U
        _p384N[1] = 0xECEC196AU
        _p384N[2] = 0x48B0A77AU
        _p384N[3] = 0x581A0DB2U
        _p384N[4] = 0xF4372DDFU
        _p384N[5] = 0xC7634D81U
        _p384N[6] = 0xFFFFFFFFU
        _p384N[7] = 0xFFFFFFFFU
        _p384N[8] = 0xFFFFFFFFU
        _p384N[9] = 0xFFFFFFFFU
        _p384N[10] = 0xFFFFFFFFU
        _p384N[11] = 0xFFFFFFFFU

        _p384NR2[0] = 0x19B409A9U
        _p384NR2[1] = 0x2D319B24U
        _p384NR2[2] = 0xDF1AA419U
        _p384NR2[3] = 0xFF3D81E5U
        _p384NR2[4] = 0xFCB82947U
        _p384NR2[5] = 0xBC3E483AU
        _p384NR2[6] = 0x4AAB1CC5U
        _p384NR2[7] = 0xD40D4917U
        _p384NR2[8] = 0x28266895U
        _p384NR2[9] = 0x3FB05B7AU
        _p384NR2[10] = 0x2B39BF21U
        _p384NR2[11] = 0x0C84EE01U

        WebPkiBigInt.Copy(_p384PMinus2, _p384P, 12)
        _p384PMinus2[0] = _p384PMinus2[0] - 2U
        WebPkiBigInt.Copy(_p384NMinus2, _p384N, 12)
        _p384NMinus2[0] = _p384NMinus2[0] - 2U

        _e0[0] = 0xD3EC2AEFU
        _e0[1] = 0x2A85C8EDU
        _e0[2] = 0x8A2ED19DU
        _e0[3] = 0xC656398DU
        _e0[4] = 0x5013875AU
        _e0[5] = 0x0314088FU
        _e0[6] = 0xFE814112U
        _e0[7] = 0x181D9C6EU
        _e0[8] = 0xE3F82D19U
        _e0[9] = 0x988E056BU
        _e0[10] = 0xE23EE7E4U
        _e0[11] = 0xB3312FA7U
        WebPkiBigInt.MontMul(_p384BM, _e0, _p384PR2, _p384P, 12, 1U)

        _e0[0] = 0x72760AB7U
        _e0[1] = 0x3A545E38U
        _e0[2] = 0xBF55296CU
        _e0[3] = 0x5502F25DU
        _e0[4] = 0x82542A38U
        _e0[5] = 0x59F741E0U
        _e0[6] = 0x8BA79B98U
        _e0[7] = 0x6E1D3B62U
        _e0[8] = 0xF320AD74U
        _e0[9] = 0x8EB1C71EU
        _e0[10] = 0xBE8B0537U
        _e0[11] = 0xAA87CA22U
        WebPkiBigInt.MontMul(_p384GxM, _e0, _p384PR2, _p384P, 12, 1U)

        _e0[0] = 0x90EA0E5FU
        _e0[1] = 0x7A431D7CU
        _e0[2] = 0x1D7E819DU
        _e0[3] = 0x0A60B1CEU
        _e0[4] = 0xB5F0B8C0U
        _e0[5] = 0xE9DA3113U
        _e0[6] = 0x289A147CU
        _e0[7] = 0xF8F41DBDU
        _e0[8] = 0x9292DC29U
        _e0[9] = 0x5D9E98BFU
        _e0[10] = 0x96262C6FU
        _e0[11] = 0x3617DE4AU
        WebPkiBigInt.MontMul(_p384GyM, _e0, _p384PR2, _p384P, 12, 1U)

        _ready = true
    }

    /// Verifies an ASN.1 DER ECDSA P-256 signature over 32-byte digest <paramref name="hash32"/> using uncompressed 65-byte SEC1 public key <paramref name="pub65"/>.
    /// @param pub65 65-byte uncompressed SEC1 point (`0x04 || X[32] || Y[32]`).
    /// @param pubOff Starting offset in <paramref name="pub65"/>.
    /// @param hash32 32-byte SHA-256 digest of the signed message.
    /// @param derSig ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }` signature bytes.
    /// @param sigOff Starting offset in <paramref name="derSig"/>.
    /// @param sigLen Exact byte length of <paramref name="derSig"/>.
    /// @returns True when the public key is on P-256 and the signature satisfies ECDSA verification.
    public func VerifyEcdsaP256(
        pub65[]uint8,
        pubOff int32,
        hash32[]uint8,
        derSig[]uint8,
        sigOff int32,
        sigLen int32
    ) bool {
        EnsureInitialized()
        return VerifyEcdsaCurve(
            8,
            32,
            _p256P,
            _p256PR2,
            1U,
            _p256N,
            _p256NR2,
            0xEE00BC4FU,
            _p256BM,
            _p256GxM,
            _p256GyM,
            _p256PMinus2,
            _p256NMinus2,
            pub65,
            pubOff,
            hash32,
            derSig,
            sigOff,
            sigLen
        )
    }

    /// Verifies an ASN.1 DER ECDSA P-384 signature over 48-byte digest <paramref name="hash48"/> using uncompressed 97-byte SEC1 public key <paramref name="pub97"/>.
    /// @param pub97 97-byte uncompressed SEC1 point (`0x04 || X[48] || Y[48]`).
    /// @param pubOff Starting offset in <paramref name="pub97"/>.
    /// @param hash48 48-byte SHA-384 digest of the signed message.
    /// @param derSig ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }` signature bytes.
    /// @param sigOff Starting offset in <paramref name="derSig"/>.
    /// @param sigLen Exact byte length of <paramref name="derSig"/>.
    /// @returns True when the public key is on P-384 and the signature satisfies ECDSA verification.
    public func VerifyEcdsaP384(
        pub97[]uint8,
        pubOff int32,
        hash48[]uint8,
        derSig[]uint8,
        sigOff int32,
        sigLen int32
    ) bool {
        EnsureInitialized()
        return VerifyEcdsaCurve(
            12,
            48,
            _p384P,
            _p384PR2,
            1U,
            _p384N,
            _p384NR2,
            0xE88FDC45U,
            _p384BM,
            _p384GxM,
            _p384GyM,
            _p384PMinus2,
            _p384NMinus2,
            pub97,
            pubOff,
            hash48,
            derSig,
            sigOff,
            sigLen
        )
    }

    /// Verifies an RFC 8017 RSASSA-PSS signature (SHA-256 when <paramref name="isSha384"/> is false, SHA-384 when true, saltLen == hLen) for a 2048..4096-bit RSA public key.
    /// @param modBe Big-endian RSA modulus bytes (256..512 bytes, odd, MSB non-zero).
    /// @param modOff Starting offset in <paramref name="modBe"/>.
    /// @param modLen Exact byte length of modulus.
    /// @param exp Public RSA exponent (odd >= 3, typically 65537).
    /// @param mHash 32-byte SHA-256 or 48-byte SHA-384 digest of the message.
    /// @param isSha384 True for SHA-384 / MGF1-SHA384 (hLen=48), false for SHA-256 / MGF1-SHA256 (hLen=32).
    /// @param sigBe Big-endian RSA signature bytes of length <paramref name="modLen"/>.
    /// @param sigOff Starting offset in <paramref name="sigBe"/>.
    /// @param sigLen Byte length of <paramref name="sigBe"/>.
    /// @returns True when the RSA-PSS signature is valid.
    public func VerifyRsaPss(
        modBe[]uint8,
        modOff int32,
        modLen int32,
        exp uint32,
        mHash[]uint8,
        isSha384 bool,
        sigBe[]uint8,
        sigOff int32,
        sigLen int32
    ) bool {
        if !RsaRecoverEm(modBe, modOff, modLen, exp, sigBe, sigOff, sigLen) {
            return false
        }
        let hLen = if isSha384 {
            48
        } else {
            32
        }
        let emLen = modLen
        if emLen < ((2 * hLen) + 2) || _rsaEm[emLen - 1] != 0xBCU {
            return false
        }
        let modBits = ComputeModBits(modBe, modOff, modLen)
        let emBits = modBits - 1
        let leadZeroBits = (8 * emLen) - emBits
        if leadZeroBits > 0 && leadZeroBits < 8 {
            let topMask = uint8((0xFFU << (8 - leadZeroBits)) & 0xFFU)
            if (_rsaEm[0] & topMask) != 0U {
                return false
            }
        }

        let dbLen = emLen - hLen - 1
        let hOff = dbLen
        Mgf1Xor(_rsaEm, hOff, hLen, isSha384, _rsaEm, 0, dbLen, _pssDb)
        if leadZeroBits > 0 && leadZeroBits < 8 {
            let clearMask = uint8(0xFFU >> leadZeroBits)
            _pssDb[0] = _pssDb[0] & clearMask
        }

        let psLen = dbLen - hLen - 1
        var i int32 = 0
        while i < psLen {
            if _pssDb[i] != 0U {
                return false
            }
            i = i + 1
        }
        if _pssDb[psLen] != 0x01U {
            return false
        }

        i = 0
        while i < 8 {
            _pssMPrime[i] = 0U
            i = i + 1
        }
        i = 0
        while i < hLen {
            _pssMPrime[8 + i] = mHash[i]
            _pssMPrime[8 + hLen + i] = _pssDb[psLen + 1 + i]
            i = i + 1
        }
        if isSha384 {
            Sha256And512.Sha384Array(_pssMPrime, 0, 8 + (2 * hLen), _pssHPrime)
        } else {
            Sha256And512.Sha256Array(_pssMPrime, 0, 8 + (2 * hLen), _pssHPrime)
        }
        return Shake256AndCrypto.ConstantTimeEquals(_rsaEm, hOff, _pssHPrime, 0, hLen)
    }

    /// Verifies an RFC 8017 RSASSA-PKCS1-v1_5 signature (SHA-256 or SHA-384) used by public WebPKI X.509v3 Root and Intermediate CAs.
    /// @param modBe Big-endian RSA modulus bytes (256..512 bytes).
    /// @param modOff Starting offset in <paramref name="modBe"/>.
    /// @param modLen Exact byte length of modulus.
    /// @param exp Public RSA exponent (odd >= 3).
    /// @param mHash 32-byte SHA-256 or 48-byte SHA-384 digest of the TBS certificate.
    /// @param isSha384 True for SHA-384, false for SHA-256.
    /// @param sigBe Big-endian RSA signature bytes of length <paramref name="modLen"/>.
    /// @param sigOff Starting offset in <paramref name="sigBe"/>.
    /// @param sigLen Byte length of <paramref name="sigBe"/>.
    /// @returns True when the PKCS#1 v1.5 signature and DigestInfo match exactly.
    public func VerifyRsaPkcs1v15(
        modBe[]uint8,
        modOff int32,
        modLen int32,
        exp uint32,
        mHash[]uint8,
        isSha384 bool,
        sigBe[]uint8,
        sigOff int32,
        sigLen int32
    ) bool {
        if !RsaRecoverEm(modBe, modOff, modLen, exp, sigBe, sigOff, sigLen) {
            return false
        }
        let hLen = if isSha384 {
            48
        } else {
            32
        }
        let prefixLen int32 = 19
        let tLen = prefixLen + hLen
        if modLen < (tLen + 11) || _rsaEm[0] != 0x00U || _rsaEm[1] != 0x01U {
            return false
        }
        let psEnd = modLen - tLen - 1
        var i int32 = 2
        while i < psEnd {
            if _rsaEm[i] != 0xFFU {
                return false
            }
            i = i + 1
        }
        if _rsaEm[psEnd] != 0x00U {
            return false
        }
        let p = psEnd + 1
        if !MatchesDigestInfoPrefix(_rsaEm, p, isSha384) {
            return false
        }
        return Shake256AndCrypto.ConstantTimeEquals(_rsaEm, p + prefixLen, mHash, 0, hLen)
    }

    /// Runs OpenSSL 4.1.1 known-answer verification and 1-bit tamper rejection self-tests for ECDSA P-256, ECDSA P-384, and RSA-PSS-2048.
    /// @returns True when every WebPKI KAT passes and every tampered signature is rejected.
    public func RunSelfTest() bool {
        EnsureInitialized()
        let msg = [20]uint8{}
        let lit = "Basalt-WebPKI-KAT-v1"
        var i int32 = 0
        while i < 20 {
            msg[i] = uint8(lit[i])
            i = i + 1
        }
        let h256 = [32]uint8{}
        let h384 = [48]uint8{}
        Sha256And512.Sha256Array(msg, 0, 20, h256)
        Sha256And512.Sha384Array(msg, 0, 20, h384)

        let p256Pub = [65]uint8{}
        DecodeHex(
            "04bcda94c191444788926d987c265c95cbb41c1edf4fa7614c046a07c0afa58870e32af479ea5be012e010fce59535d98e9b6d79b0edda038646081c728674e1a3",
            p256Pub
        )
        let p256Sig = [72]uint8{}
        DecodeHex(
            "3046022100cb96348a1c05fa4120410e4d9060bacc215faf8a8b841340fbf853f604608564022100eea626e51649813a258857af8462f54d42b9d4e5bc46da41d6f3753efc2fac58",
            p256Sig
        )
        if !VerifyEcdsaP256(p256Pub, 0, h256, p256Sig, 0, 72) {
            return false
        }
        p256Sig[10] = p256Sig[10] ^ 1U
        if VerifyEcdsaP256(p256Pub, 0, h256, p256Sig, 0, 72) {
            return false
        }
        let badZeroSig = [8]uint8{}
        DecodeHex("3006020100020101", badZeroSig)
        if VerifyEcdsaP256(p256Pub, 0, h256, badZeroSig, 0, 8) {
            return false
        }
        let badPadSig = [9]uint8{}
        DecodeHex("300702020001020101", badPadSig)
        if VerifyEcdsaP256(p256Pub, 0, h256, badPadSig, 0, 9) {
            return false
        }
        let badLenSig = [9]uint8{}
        DecodeHex("308106020101020101", badLenSig)
        if VerifyEcdsaP256(p256Pub, 0, h256, badLenSig, 0, 9) {
            return false
        }

        let p384Pub = [97]uint8{}
        DecodeHex(
            "040f3de17abecfacc9d2a1c375bc384e75fb02228d9c3e9869d4ffd9ffa96e31d12db8f7717b215399439a600cc0752de8d07fc543972241a5ecc607d1b38ab2d66b909f49725b9e580b81de6aac22972ae2fc7974540131b48c6288030da82cab",
            p384Pub
        )
        let p384Sig = [103]uint8{}
        DecodeHex(
            "306502300331a246412f87913bf45a0edef4c8384bcba716b0b9bb4b521da56a5659e8093de0d6c2d4915ffc4c48d86ffd14a9f3023100b7725515b1cb5d17eafec984fe97029abc3a74a1e905430cbae91c5f31b31e37504f6b6960477ec3050fda8560e64bd9",
            p384Sig
        )
        if !VerifyEcdsaP384(p384Pub, 0, h384, p384Sig, 0, 103) {
            return false
        }
        p384Sig[12] = p384Sig[12] ^ 1U
        if VerifyEcdsaP384(p384Pub, 0, h384, p384Sig, 0, 103) {
            return false
        }

        let rsaMod = [256]uint8{}
        DecodeHex(
            "ed25cced4ead748fef53f1a0e7dade88721140faea6ad69c87c1082c99498cbe4c5ec34b0df14406382c45a1ce67f74bc71070c51f0eb3037281f15ee9ac8275d4efa7ef99dabf87274786a780f3568b5b95d7062cc5e6dc5296de661e753a38e83ae0b0f8cabb49f4a8e0bc30ab7500599d97ecabcd9217323d9de04bbb81adf1e7a755a50df60f2d7dd3ad84d863e8e19d20cb40da3c80da63c593ed1187deeec7297cd3402a3d25d15890b1171cac928e3e0b67102366445ba05c12364bfccf7713e04f5d20b9b1512ac02eda61c98edfcfbd9e1ba7410216f401a1352d88180c7107fad6676cad514135a32847a39d2f21a041f456a7993b61e71e8baf45",
            rsaMod
        )
        let rsaSig = [256]uint8{}
        DecodeHex(
            "ecce24f143bf39805835ed0ccd7349b85f04ddba235d7da793c713e4181e084498a8f61143fa14ff4ba8aaa2b869fefe488cabcea77c8910f18f07db2fb31128f60e8ab2d506b1467c4ed3469819cd5da3c243bba1b23686b18e673f697b69087fb44b1f0beceff43f311e34d14923a589a6199927c33ce9eda7552aa38a3767a293b74d78cee60e1e89846935fa54cf1d70a470bf3b26009f993a512aa0dffc83b80e4b183a50d495f0c467af2e10502c7dbe6c898cf3ebaf49213927d721af3037a10615451efd70e5d8fefd790990ed74282e4d87ed486889237321f5ae9c554bb752e1eb229ebac5cc05eb42b3e1c6e200ffa4e4a521cde18f113511f832",
            rsaSig
        )
        if !VerifyRsaPss(rsaMod, 0, 256, 65537U, h256, false, rsaSig, 0, 256) {
            return false
        }
        rsaSig[10] = rsaSig[10] ^ 1U
        return !VerifyRsaPss(rsaMod, 0, 256, 65537U, h256, false, rsaSig, 0, 256)
    }

    /// Verifies an ASN.1 DER ECDSA signature over a short-Weierstrass NIST curve (`a = -3`) using Montgomery Jacobian arithmetic.
    /// @param k Limb count (8 for P-256, 12 for P-384).
    /// @param coordBytes Coordinate byte length (32 for P-256, 48 for P-384).
    /// @param p Field prime modulus.
    /// @param pR2 Precomputed `R^2 mod p`.
    /// @param pN0Inv Precomputed `-p[0]^(-1) mod 2^32`.
    /// @param n Subgroup order.
    /// @param nR2 Precomputed `R^2 mod n`.
    /// @param nN0Inv Precomputed `-n[0]^(-1) mod 2^32`.
    /// @param bM Curve parameter b in Montgomery form mod p.
    /// @param gxM Generator G.x in Montgomery form mod p.
    /// @param gyM Generator G.y in Montgomery form mod p.
    /// @param pMinus2 Field inversion exponent p - 2.
    /// @param nMinus2 Scalar inversion exponent n - 2.
    /// @param pub Uncompressed SEC1 public key buffer.
    /// @param pubOff Starting offset in <paramref name="pub"/>.
    /// @param hash Message digest bytes of length <paramref name="coordBytes"/>.
    /// @param derSig ASN.1 DER ECDSA signature bytes.
    /// @param sigOff Starting offset in <paramref name="derSig"/>.
    /// @param sigLen Byte length of <paramref name="derSig"/>.
    /// @returns True when Q is a valid on-curve point and the ECDSA equation holds.
    private func VerifyEcdsaCurve(
        k int32,
        coordBytes int32,
        p[]uint32,
        pR2[]uint32,
        pN0Inv uint32,
        n[]uint32,
        nR2[]uint32,
        nN0Inv uint32,
        bM[]uint32,
        gxM[]uint32,
        gyM[]uint32,
        pMinus2[]uint32,
        nMinus2[]uint32,
        pub[]uint8,
        pubOff int32,
        hash[]uint8,
        derSig[]uint8,
        sigOff int32,
        sigLen int32
    ) bool {
        if pub[pubOff] != 0x04U {
            return false
        }
        if !ParseDerEcdsaSig(derSig, sigOff, sigLen, coordBytes, k, _ecR, _ecS) {
            return false
        }
        if WebPkiBigInt.IsZero(_ecR, k) || WebPkiBigInt.Compare(_ecR, n, k) >= 0 {
            return false
        }
        if WebPkiBigInt.IsZero(_ecS, k) || WebPkiBigInt.Compare(_ecS, n, k) >= 0 {
            return false
        }

        WebPkiBigInt.FromBeBytes(pub, pubOff + 1, coordBytes, _e0, k)
        WebPkiBigInt.FromBeBytes(pub, pubOff + 1 + coordBytes, coordBytes, _e1, k)
        if WebPkiBigInt.Compare(_e0, p, k) >= 0 || WebPkiBigInt.Compare(_e1, p, k) >= 0 {
            return false
        }

        WebPkiBigInt.MontMul(_feOneM, _ecPlainOne, pR2, p, k, pN0Inv)
        WebPkiBigInt.MontMul(_ecQxM, _e0, pR2, p, k, pN0Inv)
        WebPkiBigInt.MontMul(_ecQyM, _e1, pR2, p, k, pN0Inv)

        WebPkiBigInt.MontMul(_e2, _ecQyM, _ecQyM, p, k, pN0Inv)
        WebPkiBigInt.MontMul(_e3, _ecQxM, _ecQxM, p, k, pN0Inv)
        WebPkiBigInt.MontMul(_e3, _e3, _ecQxM, p, k, pN0Inv)
        WebPkiBigInt.ModAdd(_e4, _ecQxM, _ecQxM, p, k)
        WebPkiBigInt.ModAdd(_e4, _e4, _ecQxM, p, k)
        WebPkiBigInt.ModSub(_e3, _e3, _e4, p, k)
        WebPkiBigInt.ModAdd(_e3, _e3, bM, p, k)
        if !WebPkiBigInt.Equals(_e2, _e3, k) {
            return false
        }

        WebPkiBigInt.FromBeBytes(hash, 0, coordBytes, _ecZ, k)
        if WebPkiBigInt.Compare(_ecZ, n, k) >= 0 {
            WebPkiBigInt.ModSub(_ecZ, _ecZ, n, n, k)
        }

        WebPkiBigInt.MontPowBigExp(_ecW, _ecS, nMinus2, n, nR2, k, nN0Inv)
        WebPkiBigInt.MontMul(_e0, _ecW, nR2, n, k, nN0Inv)
        WebPkiBigInt.MontMul(_ecU1, _ecZ, _e0, n, k, nN0Inv)
        WebPkiBigInt.MontMul(_ecU2, _ecR, _e0, n, k, nN0Inv)

        EcScalarMult(k, p, pN0Inv, _ecU1, gxM, gyM, _j1X, _j1Y, _j1Z)
        EcScalarMult(k, p, pN0Inv, _ecU2, _ecQxM, _ecQyM, _j2X, _j2Y, _j2Z)
        EcJacAdd(k, p, pN0Inv, _j1X, _j1Y, _j1Z, _j2X, _j2Y, _j2Z)

        if WebPkiBigInt.IsZero(_j1Z, k) {
            return false
        }

        WebPkiBigInt.MontMul(_e0, _j1Z, _ecPlainOne, p, k, pN0Inv)
        WebPkiBigInt.MontPowBigExp(_e1, _e0, pMinus2, p, pR2, k, pN0Inv)
        WebPkiBigInt.MontMul(_e2, _e1, pR2, p, k, pN0Inv)
        WebPkiBigInt.MontMul(_e3, _e2, _e2, p, k, pN0Inv)
        WebPkiBigInt.MontMul(_e4, _j1X, _e3, p, k, pN0Inv)
        WebPkiBigInt.MontMul(_e5, _e4, _ecPlainOne, p, k, pN0Inv)

        if WebPkiBigInt.Compare(_e5, n, k) >= 0 {
            WebPkiBigInt.ModSub(_e5, _e5, n, n, k)
        }
        return WebPkiBigInt.Equals(_e5, _ecR, k)
    }

    /// Computes `[scalar]P` on a short-Weierstrass curve (`a = -3`) in Montgomery Jacobian coordinates.
    /// @param k Limb count (8 or 12).
    /// @param p Field prime modulus.
    /// @param pN0Inv Montgomery reduction parameter for <paramref name="p"/>.
    /// @param scalar Little-endian scalar in `[0, n)`.
    /// @param pxM Affine base point X in Montgomery form.
    /// @param pyM Affine base point Y in Montgomery form.
    /// @param rx Destination Jacobian X coordinate.
    /// @param ry Destination Jacobian Y coordinate.
    /// @param rz Destination Jacobian Z coordinate.
    private func EcScalarMult(
        k int32,
        p[]uint32,
        pN0Inv uint32,
        scalar[]uint32,
        pxM[]uint32,
        pyM[]uint32,
        rx[]uint32,
        ry[]uint32,
        rz[]uint32
    ) void {
        WebPkiBigInt.Zero(rx, k)
        WebPkiBigInt.Copy(ry, _feOneM, k)
        WebPkiBigInt.Zero(rz, k)

        var bit = (32 * k) - 1
        var started = false
        while bit >= 0 {
            let b = (scalar[bit >> 5] >> (bit & 31)) & 1U
            if started {
                EcJacDouble(k, p, pN0Inv, rx, ry, rz)
                if b != 0U {
                    EcJacAddAffine(k, p, pN0Inv, rx, ry, rz, pxM, pyM)
                }
            } else if b != 0U {
                WebPkiBigInt.Copy(rx, pxM, k)
                WebPkiBigInt.Copy(ry, pyM, k)
                WebPkiBigInt.Copy(rz, _feOneM, k)
                started = true
            }
            bit = bit - 1
        }
    }

    /// Doubles Jacobian point `(x, y, z)` in place for `a = -3` (EFD `dbl-2001-b`).
    /// @param k Limb count.
    /// @param p Field prime modulus.
    /// @param pN0Inv Montgomery reduction parameter.
    /// @param x Jacobian X updated in place.
    /// @param y Jacobian Y updated in place.
    /// @param z Jacobian Z updated in place.
    private func EcJacDouble(k int32, p[]uint32, pN0Inv uint32, x[]uint32, y[]uint32, z[]uint32) void {
        if WebPkiBigInt.IsZero(z, k) || WebPkiBigInt.IsZero(y, k) {
            WebPkiBigInt.Zero(x, k)
            WebPkiBigInt.Copy(y, _feOneM, k)
            WebPkiBigInt.Zero(z, k)
            return
        }
        WebPkiBigInt.MontMul(_e0, z, z, p, k, pN0Inv)
        WebPkiBigInt.MontMul(_e1, y, y, p, k, pN0Inv)
        WebPkiBigInt.MontMul(_e2, x, _e1, p, k, pN0Inv)
        WebPkiBigInt.ModSub(_e3, x, _e0, p, k)
        WebPkiBigInt.ModAdd(_e4, x, _e0, p, k)
        WebPkiBigInt.MontMul(_e5, _e3, _e4, p, k, pN0Inv)
        WebPkiBigInt.ModAdd(_e3, _e5, _e5, p, k)
        WebPkiBigInt.ModAdd(_e3, _e3, _e5, p, k)

        WebPkiBigInt.ModAdd(_e4, _e2, _e2, p, k)
        WebPkiBigInt.ModAdd(_e4, _e4, _e4, p, k)
        WebPkiBigInt.ModAdd(_e5, _e4, _e4, p, k)

        WebPkiBigInt.MontMul(_e6, _e3, _e3, p, k, pN0Inv)
        WebPkiBigInt.ModSub(_e6, _e6, _e5, p, k)

        WebPkiBigInt.ModAdd(_e7, y, z, p, k)
        WebPkiBigInt.MontMul(_e7, _e7, _e7, p, k, pN0Inv)
        WebPkiBigInt.ModSub(_e7, _e7, _e1, p, k)
        WebPkiBigInt.ModSub(z, _e7, _e0, p, k)

        WebPkiBigInt.ModSub(_e4, _e4, _e6, p, k)
        WebPkiBigInt.MontMul(_e4, _e3, _e4, p, k, pN0Inv)
        WebPkiBigInt.MontMul(_e1, _e1, _e1, p, k, pN0Inv)
        WebPkiBigInt.ModAdd(_e1, _e1, _e1, p, k)
        WebPkiBigInt.ModAdd(_e1, _e1, _e1, p, k)
        WebPkiBigInt.ModAdd(_e1, _e1, _e1, p, k)
        WebPkiBigInt.ModSub(y, _e4, _e1, p, k)
        WebPkiBigInt.Copy(x, _e6, k)
    }

    /// Adds affine point `(qx, qy)` to Jacobian point `(x1, y1, z1)` in place.
    /// @param k Limb count.
    /// @param p Field prime modulus.
    /// @param pN0Inv Montgomery reduction parameter.
    /// @param x1 First Jacobian X updated in place.
    /// @param y1 First Jacobian Y updated in place.
    /// @param z1 First Jacobian Z updated in place.
    /// @param qx Affine X in Montgomery form.
    /// @param qy Affine Y in Montgomery form.
    private func EcJacAddAffine(
        k int32,
        p[]uint32,
        pN0Inv uint32,
        x1[]uint32,
        y1[]uint32,
        z1[]uint32,
        qx[]uint32,
        qy[]uint32
    ) void {
        if WebPkiBigInt.IsZero(z1, k) {
            WebPkiBigInt.Copy(x1, qx, k)
            WebPkiBigInt.Copy(y1, qy, k)
            WebPkiBigInt.Copy(z1, _feOneM, k)
            return
        }
        WebPkiBigInt.MontMul(_e0, z1, z1, p, k, pN0Inv)
        WebPkiBigInt.MontMul(_e1, _e0, z1, p, k, pN0Inv)
        WebPkiBigInt.MontMul(_e2, qx, _e0, p, k, pN0Inv)
        WebPkiBigInt.MontMul(_e3, qy, _e1, p, k, pN0Inv)
        WebPkiBigInt.ModSub(_e4, _e2, x1, p, k)
        WebPkiBigInt.ModSub(_e5, _e3, y1, p, k)
        if WebPkiBigInt.IsZero(_e4, k) {
            if WebPkiBigInt.IsZero(_e5, k) {
                EcJacDouble(k, p, pN0Inv, x1, y1, z1)
            } else {
                WebPkiBigInt.Zero(x1, k)
                WebPkiBigInt.Copy(y1, _feOneM, k)
                WebPkiBigInt.Zero(z1, k)
            }
            return
        }
        WebPkiBigInt.MontMul(_e6, _e4, _e4, p, k, pN0Inv)
        WebPkiBigInt.MontMul(_e7, _e6, _e4, p, k, pN0Inv)
        WebPkiBigInt.MontMul(_e2, x1, _e6, p, k, pN0Inv)

        WebPkiBigInt.MontMul(x1, _e5, _e5, p, k, pN0Inv)
        WebPkiBigInt.ModSub(x1, x1, _e7, p, k)
        WebPkiBigInt.ModSub(x1, x1, _e2, p, k)
        WebPkiBigInt.ModSub(x1, x1, _e2, p, k)

        WebPkiBigInt.ModSub(_e2, _e2, x1, p, k)
        WebPkiBigInt.MontMul(_e2, _e5, _e2, p, k, pN0Inv)
        WebPkiBigInt.MontMul(_e3, y1, _e7, p, k, pN0Inv)
        WebPkiBigInt.ModSub(y1, _e2, _e3, p, k)
        WebPkiBigInt.MontMul(z1, z1, _e4, p, k, pN0Inv)
    }

    /// Adds general Jacobian point `(x2, y2, z2)` into `(x1, y1, z1)` in place.
    /// @param k Limb count.
    /// @param p Field prime modulus.
    /// @param pN0Inv Montgomery reduction parameter.
    /// @param x1 First Jacobian X updated in place.
    /// @param y1 First Jacobian Y updated in place.
    /// @param z1 First Jacobian Z updated in place.
    /// @param x2 Second Jacobian X.
    /// @param y2 Second Jacobian Y.
    /// @param z2 Second Jacobian Z.
    private func EcJacAdd(
        k int32,
        p[]uint32,
        pN0Inv uint32,
        x1[]uint32,
        y1[]uint32,
        z1[]uint32,
        x2[]uint32,
        y2[]uint32,
        z2[]uint32
    ) void {
        if WebPkiBigInt.IsZero(z2, k) {
            return
        }
        if WebPkiBigInt.IsZero(z1, k) {
            WebPkiBigInt.Copy(x1, x2, k)
            WebPkiBigInt.Copy(y1, y2, k)
            WebPkiBigInt.Copy(z1, z2, k)
            return
        }
        WebPkiBigInt.MontMul(_e0, z1, z1, p, k, pN0Inv)
        WebPkiBigInt.MontMul(_e1, z2, z2, p, k, pN0Inv)
        WebPkiBigInt.MontMul(_e2, x1, _e1, p, k, pN0Inv)
        WebPkiBigInt.MontMul(_e3, x2, _e0, p, k, pN0Inv)
        WebPkiBigInt.MontMul(_e4, y1, z2, p, k, pN0Inv)
        WebPkiBigInt.MontMul(_e4, _e4, _e1, p, k, pN0Inv)
        WebPkiBigInt.MontMul(_e5, y2, z1, p, k, pN0Inv)
        WebPkiBigInt.MontMul(_e5, _e5, _e0, p, k, pN0Inv)

        WebPkiBigInt.ModSub(_e6, _e3, _e2, p, k)
        WebPkiBigInt.ModSub(_e7, _e5, _e4, p, k)
        if WebPkiBigInt.IsZero(_e6, k) {
            if WebPkiBigInt.IsZero(_e7, k) {
                EcJacDouble(k, p, pN0Inv, x1, y1, z1)
            } else {
                WebPkiBigInt.Zero(x1, k)
                WebPkiBigInt.Copy(y1, _feOneM, k)
                WebPkiBigInt.Zero(z1, k)
            }
            return
        }

        WebPkiBigInt.MontMul(_e0, _e6, _e6, p, k, pN0Inv)
        WebPkiBigInt.MontMul(_e1, _e0, _e6, p, k, pN0Inv)
        WebPkiBigInt.MontMul(_e3, _e2, _e0, p, k, pN0Inv)

        WebPkiBigInt.MontMul(x1, _e7, _e7, p, k, pN0Inv)
        WebPkiBigInt.ModSub(x1, x1, _e1, p, k)
        WebPkiBigInt.ModSub(x1, x1, _e3, p, k)
        WebPkiBigInt.ModSub(x1, x1, _e3, p, k)

        WebPkiBigInt.ModSub(_e3, _e3, x1, p, k)
        WebPkiBigInt.MontMul(_e3, _e7, _e3, p, k, pN0Inv)
        WebPkiBigInt.MontMul(_e4, _e4, _e1, p, k, pN0Inv)
        WebPkiBigInt.ModSub(y1, _e3, _e4, p, k)
        WebPkiBigInt.MontMul(_e5, z1, z2, p, k, pN0Inv)
        WebPkiBigInt.MontMul(z1, _e5, _e6, p, k, pN0Inv)
    }

    /// Parses an ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }` ECDSA signature into two unsigned big integers.
    /// @param der Source DER byte array.
    /// @param off Starting offset.
    /// @param len Exact DER byte length.
    /// @param maxCoordBytes Maximum coordinate byte length (32 or 48).
    /// @param k Limb count (8 or 12).
    /// @param outR Destination word array for r.
    /// @param outS Destination word array for s.
    /// @returns True when the DER structure and positive integer encodings are valid.
    private func ParseDerEcdsaSig(
        der[]uint8,
        off int32,
        len int32,
        maxCoordBytes int32,
        k int32,
        outR[]uint32,
        outS[]uint32
    ) bool {
        if len < 8 || der[off] != 0x30U {
            return false
        }
        var pos = off + 1
        let end = off + len
        var seqLen int32 = 0
        if !ReadDerLenArr(der, end, ref pos, out seqLen) || (pos + seqLen) != end {
            return false
        }
        if !ReadDerPosIntArr(der, end, ref pos, maxCoordBytes, k, outR) {
            return false
        }
        if !ReadDerPosIntArr(der, end, ref pos, maxCoordBytes, k, outS) {
            return false
        }
        return pos == end
    }

    /// Reads one ASN.1 DER length field from a byte array.
    /// @param buf Source byte array.
    /// @param end End boundary offset.
    /// @param pos Cursor advanced past length bytes.
    /// @param outLen Receives decoded length.
    /// @returns True on valid short or 1-byte long DER length.
    private func ReadDerLenArr(buf[]uint8, end int32, ref pos int32, out outLen int32) bool {
        outLen = 0
        if pos >= end {
            return false
        }
        let b0 = int32(buf[pos])
        pos = pos + 1
        if b0 < 0x80 {
            outLen = b0
            return (pos + outLen) <= end
        }
        if b0 == 0x81 && pos < end {
            outLen = int32(buf[pos])
            pos = pos + 1
            return outLen >= 0x80 && (pos + outLen) <= end
        }
        return false
    }

    /// Reads one positive ASN.1 DER INTEGER element into <paramref name="dst"/> (up to <paramref name="maxBytes"/> significant bytes).
    /// @param buf Source byte array.
    /// @param end End boundary offset.
    /// @param pos Cursor advanced past INTEGER bytes.
    /// @param maxBytes Maximum unsigned byte length.
    /// @param k Limb count.
    /// @param dst Destination word array.
    /// @returns True when a valid non-negative DER INTEGER was parsed.
    private func ReadDerPosIntArr(buf[]uint8, end int32, ref pos int32, maxBytes int32, k int32, dst[]uint32) bool {
        if pos >= end || buf[pos] != 0x02U {
            return false
        }
        pos = pos + 1
        var vLen int32 = 0
        if !ReadDerLenArr(buf, end, ref pos, out vLen) || vLen <= 0 {
            return false
        }
        let vStart = pos
        pos = pos + vLen
        if (buf[vStart] & 0x80U) != 0U {
            return false
        }
        var trimStart = vStart
        var trimLen = vLen
        if trimLen > 1 && buf[trimStart] == 0x00U {
            if (buf[trimStart + 1] & 0x80U) == 0U {
                return false
            }
            trimStart = trimStart + 1
            trimLen = trimLen - 1
        }
        if trimLen > maxBytes {
            return false
        }
        WebPkiBigInt.FromBeBytes(buf, trimStart, trimLen, dst, k)
        return true
    }

    /// Computes RSA public verification `em = sig^exp mod modBe` into <see cref="_rsaEm"/> for 2048..4096-bit odd moduli.
    /// @param modBe Big-endian RSA modulus bytes (256..512 bytes).
    /// @param modOff Starting offset in <paramref name="modBe"/>.
    /// @param modLen Modulus byte length.
    /// @param exp Public exponent (odd >= 3).
    /// @param sigBe Big-endian signature bytes.
    /// @param sigOff Starting offset in <paramref name="sigBe"/>.
    /// @param sigLen Signature byte length.
    /// @returns True when inputs are valid and `_rsaEm[0..modLen-1]` holds the recovered encoded message.
    private func RsaRecoverEm(
        modBe[]uint8,
        modOff int32,
        modLen int32,
        exp uint32,
        sigBe[]uint8,
        sigOff int32,
        sigLen int32
    ) bool {
        if modLen < 256 || modLen > 512 || (modLen & 3) != 0 || sigLen != modLen || exp < 3U || (exp & 1U) == 0U {
            return false
        }
        if modBe[modOff] == 0U || (modBe[modOff + modLen - 1] & 1U) == 0U {
            return false
        }
        let k = modLen >> 2
        WebPkiBigInt.FromBeBytes(modBe, modOff, modLen, _rsaMod, k)
        WebPkiBigInt.FromBeBytes(sigBe, sigOff, sigLen, _rsaSig, k)
        if WebPkiBigInt.Compare(_rsaSig, _rsaMod, k) >= 0 {
            return false
        }
        let n0inv = WebPkiBigInt.ComputeMontN0Inv(_rsaMod[0])
        WebPkiBigInt.ComputeMontR2(_rsaMod, k, _rsaR2)
        WebPkiBigInt.MontPowSmallExp(_rsaEmW, _rsaSig, exp, _rsaMod, _rsaR2, k, n0inv)
        WebPkiBigInt.ToBeBytes(_rsaEmW, k, _rsaEm, 0, modLen)
        return true
    }

    /// Computes exact bit length of a big-endian modulus byte slice with non-zero leading byte.
    /// @param modBe Big-endian modulus bytes.
    /// @param modOff Starting offset.
    /// @param modLen Byte length.
    /// @returns Bit length of modulus.
    private func ComputeModBits(modBe[]uint8, modOff int32, modLen int32) int32 {
        var top = uint32(modBe[modOff])
        var topBits int32 = 0
        while top > 0U {
            topBits = topBits + 1
            top = top >> 1
        }
        return ((modLen - 1) * 8) + topBits
    }

    /// Computes MGF1(seed, maskLen) using SHA-256 or SHA-384 and XORs it with <paramref name="src"/> into <paramref name="dst"/>.
    /// @param seed Seed byte array.
    /// @param seedOff Starting offset of seed.
    /// @param hLen Digest length (32 or 48).
    /// @param isSha384 True for SHA-384, false for SHA-256.
    /// @param src Masked DB byte array.
    /// @param srcOff Starting offset in <paramref name="src"/>.
    /// @param len Exact byte length to unmask.
    /// @param dst Destination unmasked DB buffer.
    private func Mgf1Xor(
        seed[]uint8,
        seedOff int32,
        hLen int32,
        isSha384 bool,
        src[]uint8,
        srcOff int32,
        len int32,
        dst[]uint8
    ) void {
        var i int32 = 0
        while i < hLen {
            _mgfIn[i] = seed[seedOff + i]
            i = i + 1
        }
        var outPos int32 = 0
        var counter uint32 = 0U
        while outPos < len {
            _mgfIn[hLen + 0] = uint8((counter >> 24) & 0xFFU)
            _mgfIn[hLen + 1] = uint8((counter >> 16) & 0xFFU)
            _mgfIn[hLen + 2] = uint8((counter >> 8) & 0xFFU)
            _mgfIn[hLen + 3] = uint8(counter & 0xFFU)
            if isSha384 {
                Sha256And512.Sha384Array(_mgfIn, 0, hLen + 4, _mgfOut)
            } else {
                Sha256And512.Sha256Array(_mgfIn, 0, hLen + 4, _mgfOut)
            }
            var j int32 = 0
            while j < hLen && outPos < len {
                dst[outPos] = src[srcOff + outPos] ^ _mgfOut[j]
                outPos = outPos + 1
                j = j + 1
            }
            counter = counter + 1U
        }
    }

    /// Checks the 19-byte RFC 8017 DER DigestInfo prefix for SHA-256 or SHA-384 at <paramref name="off"/> inside <paramref name="buf"/>.
    /// @param buf Decoded EM byte buffer.
    /// @param off Starting offset of DigestInfo.
    /// @param isSha384 True for SHA-384, false for SHA-256.
    /// @returns True when all 19 prefix bytes match.
    private func MatchesDigestInfoPrefix(buf[]uint8, off int32, isSha384 bool) bool {
        let b1 = if isSha384 {
            0x41U
        } else {
            0x31U
        }
        let b12 = if isSha384 {
            0x02U
        } else {
            0x01U
        }
        let b18 = if isSha384 {
            0x30U
        } else {
            0x20U
        }
        return buf[off + 0] == 0x30U &&
            buf[off + 1] == b1 &&
            buf[off + 2] == 0x30U &&
            buf[off + 3] == 0x0DU &&
            buf[off + 4] == 0x06U &&
            buf[off + 5] == 0x09U &&
            buf[off + 6] == 0x60U &&
            buf[off + 7] == 0x86U &&
            buf[off + 8] == 0x48U &&
            buf[off + 9] == 0x01U &&
            buf[off + 10] == 0x65U &&
            buf[off + 11] == 0x03U &&
            buf[off + 12] == 0x04U &&
            buf[off + 13] == 0x02U &&
            buf[off + 14] == b12 &&
            buf[off + 15] == 0x05U &&
            buf[off + 16] == 0x00U &&
            buf[off + 17] == 0x04U &&
            buf[off + 18] == b18
    }

    /// Decodes a lowercase hex ASCII literal string into <paramref name="dst"/> for KAT self-testing.
    /// @param hex Even-length lowercase hex string.
    /// @param dst Destination byte array.
    private func DecodeHex(hex string, dst[]uint8) void {
        let count = hex.Length >> 1
        var i int32 = 0
        while i < count {
            let hi = HexNib(uint8(hex[2 * i]))
            let lo = HexNib(uint8(hex[(2 * i) + 1]))
            dst[i] = uint8((hi << 4) | lo)
            i = i + 1
        }
    }

    /// Decodes one lowercase hex ASCII character into 0..15.
    /// @param c ASCII byte.
    /// @returns Nibble value 0..15.
    private func HexNib(c uint8) uint32 ->
    if c >= 0x30U && c <= 0x39U {
        uint32(c - 0x30U)
    } else {
        uint32(c - 0x61U) + 10U
    }
}
