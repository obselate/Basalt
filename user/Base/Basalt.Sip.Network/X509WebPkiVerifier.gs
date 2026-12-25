package Basalt.Sip.Network

import Basalt.Sip.Common

/// Pure-G# WebPKI X.509v3 certificate chain parser, `/system/keys/` Root CA trust store, and Ed25519 / ECDSA P-256 / ECDSA P-384 / RSA-2048..4096 verifier.
public shared class X509WebPkiVerifier {
    /// Public key type code for Ed25519 (32-byte key).
    public const KeyTypeEd25519 uint32 = 1U

    /// Public key type code for NIST ECDSA P-256 (65-byte uncompressed SEC1 point).
    public const KeyTypeEcdsaP256 uint32 = 2U

    /// Public key type code for NIST ECDSA P-384 (97-byte uncompressed SEC1 point).
    public const KeyTypeEcdsaP384 uint32 = 3U

    /// Public key type code for RSA-2048..4096 (big-endian modulus + public exponent).
    public const KeyTypeRsa uint32 = 4U

    /// Signature algorithm code for Ed25519.
    private const SigAlgEd25519 uint32 = 1U

    /// Signature algorithm code for ECDSA with SHA-256.
    private const SigAlgEcdsaSha256 uint32 = 2U

    /// Signature algorithm code for ECDSA with SHA-384.
    private const SigAlgEcdsaSha384 uint32 = 3U

    /// Signature algorithm code for RSASSA-PSS with SHA-256.
    private const SigAlgRsaPssSha256 uint32 = 4U

    /// Signature algorithm code for RSASSA-PSS with SHA-384.
    private const SigAlgRsaPssSha384 uint32 = 5U

    /// Signature algorithm code for RSASSA-PKCS1-v1_5 with SHA-256.
    private const SigAlgRsaPkcs1Sha256 uint32 = 6U

    /// Signature algorithm code for RSASSA-PKCS1-v1_5 with SHA-384.
    private const SigAlgRsaPkcs1Sha384 uint32 = 7U

    /// Maximum number of Root CA trust anchors cached in the WebPKI trust store.
    public const MaxRootCas int32 = 48

    /// Maximum key byte length stored per trust anchor (512 bytes for RSA-4096).
    private const RootKeyStride int32 = 512

    /// Maximum certificate chain depth verified in one TLS Certificate message.
    private const MaxChainDepth int32 = 4

    /// Verified leaf certificate public key type (`KeyType*`).
    public var LeafKeyType uint32 = 0U

    /// Verified leaf certificate public key bytes (32B Ed25519, 65B P-256, 97B P-384, or 256..512B RSA modulus).
    public var LeafKeyBytes[]uint8 = [512]uint8{}

    /// Valid byte length of <see cref="LeafKeyBytes"/>.
    public var LeafKeyLen int32 = 0

    /// Verified leaf RSA public exponent when <see cref="LeafKeyType"/> == `KeyTypeRsa`.
    public var LeafRsaExp uint32 = 0U

    /// Number of loaded Root CA trust anchors currently in the WebPKI trust store.
    public var RootCaCount int32 = 0

    /// Per-root-CA key type codes.
    private var _rootKeyTypes[]uint32 = [48]uint32{}

    /// Per-root-CA key byte lengths.
    private var _rootKeyLens[]int32 = [48]int32{}

    /// Per-root-CA RSA exponents.
    private var _rootRsaExps[]uint32 = [48]uint32{}

    /// Flattened root CA public key byte pool (48 * 512 = 24,576 bytes).
    private var _rootKeyPool[]uint8 = [24576]uint8{}

    /// Per-root-CA Subject DN SHA-256 hashes (48 * 32 = 1,536 bytes).
    private var _rootSubjHashes[]uint8 = [1536]uint8{}

    /// Per-chain-cert virtual base addresses.
    private var _chainAddrs[]uint64 = [4]uint64{}

    /// Per-chain-cert DER byte lengths.
    private var _chainLens[]uint32 = [4]uint32{}

    /// Per-chain-cert TBS start offsets.
    private var _cTbsOff[]uint32 = [4]uint32{}

    /// Per-chain-cert TBS byte lengths.
    private var _cTbsLen[]uint32 = [4]uint32{}

    /// Per-chain-cert signature algorithm codes.
    private var _cSigAlg[]uint32 = [4]uint32{}

    /// Per-chain-cert signature value byte offsets (skipping BIT STRING unused-bits byte).
    private var _cSigOff[]uint32 = [4]uint32{}

    /// Per-chain-cert signature value byte lengths.
    private var _cSigLen[]uint32 = [4]uint32{}

    /// Per-chain-cert public key types.
    private var _cKeyType[]uint32 = [4]uint32{}

    /// Per-chain-cert public key byte lengths.
    private var _cKeyLen[]int32 = [4]int32{}

    /// Per-chain-cert RSA exponents.
    private var _cRsaExp[]uint32 = [4]uint32{}

    /// Per-chain-cert BasicConstraints cA flags (1 if cA=true).
    private var _cIsCa[]uint32 = [4]uint32{}

    /// Per-chain-cert public key pool (4 * 512 = 2,048 bytes).
    private var _cKeyPool[]uint8 = [2048]uint8{}

    /// Per-chain-cert Issuer DN SHA-256 hashes (4 * 32 = 128 bytes).
    private var _cIssHash[]uint8 = [128]uint8{}

    /// Per-chain-cert Subject DN SHA-256 hashes (4 * 32 = 128 bytes).
    private var _cSubjHash[]uint8 = [128]uint8{}

    /// Reusable 512-byte certificate signature value buffer.
    private var _sigBuf[]uint8 = [512]uint8{}

    /// Reusable 512-byte issuer public key staging buffer.
    private var _issuerKey[]uint8 = [512]uint8{}

    /// Reusable 48-byte SHA-256 / SHA-384 TBS digest buffer.
    private var _tbsHash[]uint8 = [48]uint8{}

    /// Clears all dynamically loaded Root CA trust anchors from the WebPKI trust store.
    public func ResetTrustStore() void {
        RootCaCount = 0
    }

    /// Parses one or more concatenated DER X.509v3 Root CA certificates from mapped memory at <paramref name="bundleAddr"/> and adds each valid CA public key to the trust store.
    /// @param bundleAddr Mapped readable virtual base address of concatenated DER Root CA certificates.
    /// @param bundleLen Total byte length of the DER bundle.
    /// @param replaceExisting True to clear previously loaded Root CAs before loading.
    /// @returns Number of valid Root CA certificates added (or negative `RpcErrInvalid` on parse failure).
    public func LoadCaBundleFromMem(bundleAddr uint64, bundleLen uint32, replaceExisting bool) int32 {
        if replaceExisting {
            ResetTrustStore()
        }
        var pos uint32 = 0U
        var added int32 = 0
        while pos < bundleLen && RootCaCount < MaxRootCas {
            let start = pos
            var bodyOff uint32 = 0U
            var bodyLen uint32 = 0U
            if !ReadDerElement(bundleAddr, bundleLen, ref pos, 0x30U, out bodyOff, out bodyLen) {
                return if added > 0 {
                    added
                } else {
                    SipServiceProtocol.RpcErrInvalid
                }
            }
            let certLen = pos - start
            if AddRootCaDer(bundleAddr + uint64(start), certLen) {
                added = added + 1
            }
        }
        return added
    }

    /// Registers a pre-parsed Root CA trust anchor into the WebPKI trust store, deduplicating identical anchors idempotently.
    /// @param keyType Public key type code (`KeyType*`).
    /// @param rsaExp RSA public exponent (0 for non-RSA keys).
    /// @param subjHash32 32-byte SHA-256 digest of the Root CA Subject DN DER bytes.
    /// @param keyBytes Public key byte buffer.
    /// @param keyLen Valid public key byte length (1..512).
    /// @returns True when the anchor was registered or already present in the trust store.
    public func AddRootCaAnchor(keyType uint32, rsaExp uint32, subjHash32[]uint8, keyBytes[]uint8, keyLen int32) bool {
        if keyType == 0U || keyLen <= 0 || keyLen > RootKeyStride {
            return false
        }
        var existing int32 = 0
        while existing < RootCaCount {
            if _rootKeyTypes[existing] == keyType &&
                _rootKeyLens[existing] == keyLen &&
                _rootRsaExps[existing] == rsaExp &&
                Shake256AndCrypto.ConstantTimeEquals(_rootSubjHashes, existing * 32, subjHash32, 0, 32) &&
                Shake256AndCrypto.ConstantTimeEquals(_rootKeyPool, existing * RootKeyStride, keyBytes, 0, keyLen) {
                return true
            }
            existing = existing + 1
        }
        if RootCaCount >= MaxRootCas {
            return false
        }
        let slot = RootCaCount
        _rootKeyTypes[slot] = keyType
        _rootKeyLens[slot] = keyLen
        _rootRsaExps[slot] = rsaExp
        Copy32(_rootSubjHashes, slot * 32, subjHash32)
        var i int32 = 0
        while i < keyLen {
            _rootKeyPool[(slot * RootKeyStride) + i] = keyBytes[i]
            i = i + 1
        }
        RootCaCount = RootCaCount + 1
        return true
    }

    /// Extracts the Subject DN hash and public key from one DER X.509v3 Root CA certificate and registers it in the WebPKI trust store.
    /// @param certAddr Mapped readable virtual address of one DER X.509v3 Root CA certificate.
    /// @param certLen Exact byte length of the DER certificate.
    /// @returns True when the Root CA certificate was parsed and added (or already present).
    public func AddRootCaDer(certAddr uint64, certLen uint32) bool {
        if certLen < 64U || certLen > 8192U {
            return false
        }
        var tbsOff uint32 = 0U
        var tbsLen uint32 = 0U
        var sigAlg uint32 = 0U
        var sigOff uint32 = 0U
        var sigLen uint32 = 0U
        var keyType uint32 = 0U
        var keyLen int32 = 0
        var rsaExp uint32 = 0U
        var isCa uint32 = 0U
        var dummySan = false
        let st = ParseSingleCert(
            certAddr,
            certLen,
            0UL,
            0U,
            false,
            out tbsOff,
            out tbsLen,
            out sigAlg,
            out sigOff,
            out sigLen,
            out keyType,
            _issuerKey,
            0,
            out keyLen,
            out rsaExp,
            out isCa,
            _cIssHash,
            0,
            _cSubjHash,
            0,
            out dummySan
        )
        if st != SipServiceProtocol.RpcOk || isCa == 0U || keyType == 0U || keyLen <= 0 || keyLen > RootKeyStride {
            return false
        }
        return AddRootCaAnchor(keyType, rsaExp, _cSubjHash, _issuerKey, keyLen)
    }

    /// Verifies a TLS 1.3 Certificate message chain (up to 4 certificates) against the WebPKI Root CA trust store or pinned Ed25519 anchor and validates leaf SAN dNSName.
    /// @param bodyAddr Virtual address of the TLS 1.3 Certificate message body (after 4-byte handshake header).
    /// @param bodyLen Byte length of the Certificate message body.
    /// @param pinnedEd25519Pub 32-byte fallback or pinned Ed25519 Root CA public key.
    /// @param forcePinnedOnly True when the caller explicitly pinned <paramref name="pinnedEd25519Pub"/> via `NetFlagPinnedRootKey`.
    /// @param hostAddr Expected SNI hostname virtual address.
    /// @param hostLen Expected SNI hostname byte length.
    /// @returns RpcOk when the full chain, validity windows, BasicConstraints, and leaf SAN verified, or an explicit `RpcErrTls*` error.
    public func VerifyTlsCertificateList(
        bodyAddr uint64,
        bodyLen uint32,
        pinnedEd25519Pub[]uint8,
        forcePinnedOnly bool,
        hostAddr uint64,
        hostLen uint32
    ) int32 {
        LeafKeyType = 0U
        LeafKeyLen = 0
        LeafRsaExp = 0U
        if bodyLen < 10U {
            return SipServiceProtocol.RpcErrTlsUntrustedCert
        }
        let ctxLen = uint32(SipAbi.ReadU8(bodyAddr))
        var pos = 1U + ctxLen
        if (pos + 3U) > bodyLen {
            return SipServiceProtocol.RpcErrTlsUntrustedCert
        }
        let listLen = ReadBe24Addr(bodyAddr + uint64(pos))
        pos = pos + 3U
        if listLen < 5U || (pos + listLen) > bodyLen {
            return SipServiceProtocol.RpcErrTlsUntrustedCert
        }
        let listEnd = pos + listLen
        var count int32 = 0
        while pos < listEnd && count < MaxChainDepth {
            if (pos + 3U) > listEnd {
                return SipServiceProtocol.RpcErrTlsUntrustedCert
            }
            let certLen = ReadBe24Addr(bodyAddr + uint64(pos))
            pos = pos + 3U
            if certLen < 64U || (pos + certLen + 2U) > listEnd {
                return SipServiceProtocol.RpcErrTlsUntrustedCert
            }
            _chainAddrs[count] = bodyAddr + uint64(pos)
            _chainLens[count] = certLen
            pos = pos + certLen
            let extLen = uint32(IpStackState.ReadBe16(bodyAddr + uint64(pos)))
            pos = pos + 2U
            if (pos + extLen) > listEnd {
                return SipServiceProtocol.RpcErrTlsUntrustedCert
            }
            pos = pos + extLen
            count = count + 1
        }
        if count == 0 || pos != listEnd || listEnd != bodyLen {
            return SipServiceProtocol.RpcErrTlsUntrustedCert
        }

        var leafSanOk = false
        var c int32 = 0
        while c < count {
            var tbsOff uint32 = 0U
            var tbsLen uint32 = 0U
            var sigAlg uint32 = 0U
            var sigOff uint32 = 0U
            var sigLen uint32 = 0U
            var keyType uint32 = 0U
            var keyLen int32 = 0
            var rsaExp uint32 = 0U
            var isCa uint32 = 0U
            var sanMatched = false
            let st = ParseSingleCert(
                _chainAddrs[c],
                _chainLens[c],
                hostAddr,
                hostLen,
                c == 0,
                out tbsOff,
                out tbsLen,
                out sigAlg,
                out sigOff,
                out sigLen,
                out keyType,
                _cKeyPool,
                c * RootKeyStride,
                out keyLen,
                out rsaExp,
                out isCa,
                _cIssHash,
                c * 32,
                _cSubjHash,
                c * 32,
                out sanMatched
            )
            if st != SipServiceProtocol.RpcOk {
                return st
            }
            _cTbsOff[c] = tbsOff
            _cTbsLen[c] = tbsLen
            _cSigAlg[c] = sigAlg
            _cSigOff[c] = sigOff
            _cSigLen[c] = sigLen
            _cKeyType[c] = keyType
            _cKeyLen[c] = keyLen
            _cRsaExp[c] = rsaExp
            _cIsCa[c] = isCa
            if c == 0 {
                leafSanOk = sanMatched
            }
            c = c + 1
        }

        var anchored = false
        c = 0
        while c < count {
            if c > 0 && _cIsCa[c] == 0U {
                return SipServiceProtocol.RpcErrTlsUntrustedCert
            }
            if !forcePinnedOnly && VerifyCertSignedByAnyRoot(c) {
                anchored = true
                break
            }
            if c == (count - 1) {
                break
            }
            if _cIsCa[c + 1] == 0U || !Shake256AndCrypto.ConstantTimeEquals(
                _cIssHash,
                c * 32,
                _cSubjHash,
                (c + 1) * 32,
                32
            ) ||
                !VerifyCertSigWithKey(
                _chainAddrs[c],
                _cTbsOff[c],
                _cTbsLen[c],
                _cSigAlg[c],
                _cSigOff[c],
                _cSigLen[c],
                _cKeyType[c + 1],
                _cKeyPool,
                (c + 1) * RootKeyStride,
                _cKeyLen[c + 1],
                _cRsaExp[c + 1]
            ) {
                return SipServiceProtocol.RpcErrTlsUntrustedCert
            }
            c = c + 1
        }

        if forcePinnedOnly {
            let top = count - 1
            anchored = VerifyCertSigWithKey(
                _chainAddrs[top],
                _cTbsOff[top],
                _cTbsLen[top],
                _cSigAlg[top],
                _cSigOff[top],
                _cSigLen[top],
                KeyTypeEd25519,
                pinnedEd25519Pub,
                0,
                32,
                0U
            )
        }

        if !anchored {
            return SipServiceProtocol.RpcErrTlsUntrustedCert
        }
        if !leafSanOk {
            return SipServiceProtocol.RpcErrTlsHostnameMismatch
        }

        LeafKeyType = _cKeyType[0]
        LeafKeyLen = _cKeyLen[0]
        LeafRsaExp = _cRsaExp[0]
        var k int32 = 0
        while k < LeafKeyLen {
            LeafKeyBytes[k] = _cKeyPool[k]
            k = k + 1
        }
        return SipServiceProtocol.RpcOk
    }

    /// Checks whether parsed chain certificate <paramref name="certIdx"/> is directly signed by any trusted Root CA in the WebPKI trust store.
    /// @param certIdx Zero-based index into the parsed server certificate chain arrays.
    /// @returns True when a matching trusted Root CA verified the certificate signature.
    private func VerifyCertSignedByAnyRoot(certIdx int32) bool {
        var r int32 = 0
        while r < RootCaCount {
            if Shake256AndCrypto.ConstantTimeEquals(_cIssHash, certIdx * 32, _rootSubjHashes, r * 32, 32) {
                if VerifyCertSigWithKey(
                    _chainAddrs[certIdx],
                    _cTbsOff[certIdx],
                    _cTbsLen[certIdx],
                    _cSigAlg[certIdx],
                    _cSigOff[certIdx],
                    _cSigLen[certIdx],
                    _rootKeyTypes[r],
                    _rootKeyPool,
                    r * RootKeyStride,
                    _rootKeyLens[r],
                    _rootRsaExps[r]
                ) {
                    return true
                }
            }
            r = r + 1
        }
        return false
    }

    /// Verifies a TLS 1.3 `CertificateVerify` signature using the verified leaf certificate public key extracted by <see cref="VerifyTlsCertificateList"/>.
    /// @param scheme TLS 1.3 SignatureScheme code (`0x0807`, `0x0403`, `0x0503`, `0x0804`, or `0x0805`).
    /// @param prefix98 98-byte RFC 8446 Section 4.4.3 server CertificateVerify context prefix.
    /// @param thCert 32-byte SHA-256 transcript hash through Certificate.
    /// @param sigAddr Mapped readable virtual address of the signature bytes.
    /// @param sigLen Exact byte length of the signature bytes.
    /// @returns True when <paramref name="scheme"/> matches the leaf key type and the signature is cryptographically valid.
    public func VerifyLeafTlsCertificateVerify(
        scheme uint16,
        prefix98[]uint8,
        thCert[]uint8,
        sigAddr uint64,
        sigLen uint32
    ) bool {
        if sigLen == 0U || sigLen > 512U {
            return false
        }
        var i int32 = 0
        while i < int32(sigLen) {
            _sigBuf[i] = SipAbi.ReadU8(sigAddr + uint64(i))
            i = i + 1
        }

        if scheme == 0x0807U {
            if LeafKeyType != KeyTypeEd25519 || LeafKeyLen != 32 || sigLen != 64U {
                return false
            }
            return Curve25519AndEd25519.Ed25519VerifyTwoParts(LeafKeyBytes, prefix98, 98, thCert, 32, _sigBuf)
        }
        if scheme == 0x0403U {
            if LeafKeyType != KeyTypeEcdsaP256 || LeafKeyLen != 65 {
                return false
            }
            Sha256And512.Sha256TwoParts(prefix98, 98, thCert, 32, _tbsHash)
            return WebPkiEcdsaAndRsa.VerifyEcdsaP256(LeafKeyBytes, 0, _tbsHash, _sigBuf, 0, int32(sigLen))
        }
        if scheme == 0x0503U {
            if LeafKeyType != KeyTypeEcdsaP384 || LeafKeyLen != 97 {
                return false
            }
            Sha256And512.Sha384TwoParts(prefix98, 98, thCert, 32, _tbsHash)
            return WebPkiEcdsaAndRsa.VerifyEcdsaP384(LeafKeyBytes, 0, _tbsHash, _sigBuf, 0, int32(sigLen))
        }
        if scheme == 0x0804U {
            if LeafKeyType != KeyTypeRsa || int32(sigLen) != LeafKeyLen {
                return false
            }
            Sha256And512.Sha256TwoParts(prefix98, 98, thCert, 32, _tbsHash)
            return WebPkiEcdsaAndRsa.VerifyRsaPss(
                LeafKeyBytes,
                0,
                LeafKeyLen,
                LeafRsaExp,
                _tbsHash,
                false,
                _sigBuf,
                0,
                int32(sigLen)
            )
        }
        if scheme == 0x0805U {
            if LeafKeyType != KeyTypeRsa || int32(sigLen) != LeafKeyLen {
                return false
            }
            Sha256And512.Sha384TwoParts(prefix98, 98, thCert, 32, _tbsHash)
            return WebPkiEcdsaAndRsa.VerifyRsaPss(
                LeafKeyBytes,
                0,
                LeafKeyLen,
                LeafRsaExp,
                _tbsHash,
                true,
                _sigBuf,
                0,
                int32(sigLen)
            )
        }
        return false
    }

    /// Verifies one certificate's signature over its TBS bytes using the specified issuer public key.
    /// @param certAddr Mapped readable virtual base address of the signed certificate.
    /// @param tbsOff Byte offset of TBS SEQUENCE inside <paramref name="certAddr"/>.
    /// @param tbsLen Total DER byte length of TBS SEQUENCE.
    /// @param sigAlg Parsed certificate signature algorithm code (`SigAlg*`).
    /// @param sigOff Byte offset of signature bytes inside <paramref name="certAddr"/>.
    /// @param sigLen Exact byte length of signature bytes.
    /// @param issuerKeyType Issuer key type (`KeyType*`).
    /// @param keyBuf Array containing issuer public key bytes.
    /// @param keyOff Starting offset of issuer public key in <paramref name="keyBuf"/>.
    /// @param keyLen Exact byte length of issuer public key.
    /// @param rsaExp Issuer RSA public exponent when <paramref name="issuerKeyType"/> == `KeyTypeRsa`.
    /// @returns True when the issuer key verified the certificate TBS signature.
    private func VerifyCertSigWithKey(
        certAddr uint64,
        tbsOff uint32,
        tbsLen uint32,
        sigAlg uint32,
        sigOff uint32,
        sigLen uint32,
        issuerKeyType uint32,
        keyBuf[]uint8,
        keyOff int32,
        keyLen int32,
        rsaExp uint32
    ) bool {
        if sigLen == 0U || sigLen > 512U {
            return false
        }
        var i int32 = 0
        while i < int32(sigLen) {
            _sigBuf[i] = SipAbi.ReadU8(certAddr + uint64(sigOff) + uint64(i))
            i = i + 1
        }
        let tbsAddr = certAddr + uint64(tbsOff)

        if sigAlg == SigAlgEd25519 {
            if issuerKeyType != KeyTypeEd25519 || keyLen != 32 || sigLen != 64U {
                return false
            }
            i = 0
            while i < 32 {
                _issuerKey[i] = keyBuf[keyOff + i]
                i = i + 1
            }
            return Curve25519AndEd25519.Ed25519VerifyAddr(_issuerKey, tbsAddr, tbsLen, _sigBuf)
        }
        if sigAlg == SigAlgEcdsaSha256 {
            if issuerKeyType != KeyTypeEcdsaP256 || keyLen != 65 {
                return false
            }
            Sha256And512.Sha256Addr(tbsAddr, tbsLen, _tbsHash)
            return WebPkiEcdsaAndRsa.VerifyEcdsaP256(keyBuf, keyOff, _tbsHash, _sigBuf, 0, int32(sigLen))
        }
        if sigAlg == SigAlgEcdsaSha384 {
            if issuerKeyType != KeyTypeEcdsaP384 || keyLen != 97 {
                return false
            }
            Sha256And512.Sha384Addr(tbsAddr, tbsLen, _tbsHash)
            return WebPkiEcdsaAndRsa.VerifyEcdsaP384(keyBuf, keyOff, _tbsHash, _sigBuf, 0, int32(sigLen))
        }
        if sigAlg == SigAlgRsaPssSha256 {
            if issuerKeyType != KeyTypeRsa {
                return false
            }
            Sha256And512.Sha256Addr(tbsAddr, tbsLen, _tbsHash)
            return WebPkiEcdsaAndRsa.VerifyRsaPss(
                keyBuf,
                keyOff,
                keyLen,
                rsaExp,
                _tbsHash,
                false,
                _sigBuf,
                0,
                int32(sigLen)
            )
        }
        if sigAlg == SigAlgRsaPssSha384 {
            if issuerKeyType != KeyTypeRsa {
                return false
            }
            Sha256And512.Sha384Addr(tbsAddr, tbsLen, _tbsHash)
            return WebPkiEcdsaAndRsa.VerifyRsaPss(
                keyBuf,
                keyOff,
                keyLen,
                rsaExp,
                _tbsHash,
                true,
                _sigBuf,
                0,
                int32(sigLen)
            )
        }
        if sigAlg == SigAlgRsaPkcs1Sha256 {
            if issuerKeyType != KeyTypeRsa {
                return false
            }
            Sha256And512.Sha256Addr(tbsAddr, tbsLen, _tbsHash)
            return WebPkiEcdsaAndRsa.VerifyRsaPkcs1v15(
                keyBuf,
                keyOff,
                keyLen,
                rsaExp,
                _tbsHash,
                false,
                _sigBuf,
                0,
                int32(sigLen)
            )
        }
        if sigAlg == SigAlgRsaPkcs1Sha384 {
            if issuerKeyType != KeyTypeRsa {
                return false
            }
            Sha256And512.Sha384Addr(tbsAddr, tbsLen, _tbsHash)
            return WebPkiEcdsaAndRsa.VerifyRsaPkcs1v15(
                keyBuf,
                keyOff,
                keyLen,
                rsaExp,
                _tbsHash,
                true,
                _sigBuf,
                0,
                int32(sigLen)
            )
        }
        return false
    }

    /// Parses one DER X.509v3 certificate, validating its UTC validity window and extracting TBS bounds, signature algorithm, public key, DN hashes, BasicConstraints, and optional SAN match.
    /// @param certAddr Mapped readable virtual address of the DER certificate.
    /// @param certLen Exact DER byte length.
    /// @param hostAddr Expected SNI hostname virtual address (when <paramref name="checkSan"/> is true).
    /// @param hostLen Expected SNI hostname byte length.
    /// @param checkSan True for the leaf certificate to evaluate SAN dNSName matching.
    /// @param outTbsOff Receives TBS start offset.
    /// @param outTbsLen Receives TBS total DER byte length.
    /// @param outSigAlg Receives parsed `SigAlg*` code.
    /// @param outSigOff Receives signature value byte offset.
    /// @param outSigLen Receives signature value byte length.
    /// @param outKeyType Receives parsed `KeyType*` code.
    /// @param outKeyBuf Destination buffer receiving extracted public key bytes.
    /// @param outKeyOff Starting offset in <paramref name="outKeyBuf"/>.
    /// @param outKeyLen Receives extracted public key byte length.
    /// @param outRsaExp Receives extracted RSA public exponent.
    /// @param outIsCa Receives 1 if BasicConstraints marks `cA == true`, else 0.
    /// @param outIssHashBuf Destination buffer for 32-byte SHA-256 of Issuer DN.
    /// @param outIssOff Starting offset in <paramref name="outIssHashBuf"/>.
    /// @param outSubjHashBuf Destination buffer for 32-byte SHA-256 of Subject DN.
    /// @param outSubjOff Starting offset in <paramref name="outSubjHashBuf"/>.
    /// @param outSanMatched Receives true when <paramref name="checkSan"/> is true and SAN dNSName matched.
    /// @returns RpcOk, RpcErrTlsCertExpired, or RpcErrTlsUntrustedCert.
    private func ParseSingleCert(
        certAddr uint64,
        certLen uint32,
        hostAddr uint64,
        hostLen uint32,
        checkSan bool,
        out outTbsOff uint32,
        out outTbsLen uint32,
        out outSigAlg uint32,
        out outSigOff uint32,
        out outSigLen uint32,
        out outKeyType uint32,
        outKeyBuf[]uint8,
        outKeyOff int32,
        out outKeyLen int32,
        out outRsaExp uint32,
        out outIsCa uint32,
        outIssHashBuf[]uint8,
        outIssOff int32,
        outSubjHashBuf[]uint8,
        outSubjOff int32,
        out outSanMatched bool
    ) int32 {
        outTbsOff = 0U
        outTbsLen = 0U
        outSigAlg = 0U
        outSigOff = 0U
        outSigLen = 0U
        outKeyType = 0U
        outKeyLen = 0
        outRsaExp = 0U
        outIsCa = 0U
        outSanMatched = false

        var pos uint32 = 0U
        var seqOff uint32 = 0U
        var seqLen uint32 = 0U
        if !ReadDerElement(certAddr, certLen, ref pos, 0x30U, out seqOff, out seqLen) || pos != certLen {
            return SipServiceProtocol.RpcErrTlsUntrustedCert
        }
        let certEnd = seqOff + seqLen
        var cPos = seqOff

        let tbsStart = cPos
        var tbsBodyOff uint32 = 0U
        var tbsBodyLen uint32 = 0U
        if !ReadDerElement(certAddr, certEnd, ref cPos, 0x30U, out tbsBodyOff, out tbsBodyLen) {
            return SipServiceProtocol.RpcErrTlsUntrustedCert
        }
        outTbsOff = tbsStart
        outTbsLen = cPos - tbsStart

        var algOff uint32 = 0U
        var algLen uint32 = 0U
        if !ReadDerElement(certAddr, certEnd, ref cPos, 0x30U, out algOff, out algLen) {
            return SipServiceProtocol.RpcErrTlsUntrustedCert
        }
        outSigAlg = ParseSigAlgId(certAddr, algOff, algLen)
        if outSigAlg == 0U {
            return SipServiceProtocol.RpcErrTlsUntrustedCert
        }

        var sigBitOff uint32 = 0U
        var sigBitLen uint32 = 0U
        if !ReadDerElement(certAddr, certEnd, ref cPos, 0x03U, out sigBitOff, out sigBitLen) ||
            cPos != certEnd ||
            sigBitLen < 2U ||
            SipAbi.ReadU8(certAddr + uint64(sigBitOff)) != 0U {
            return SipServiceProtocol.RpcErrTlsUntrustedCert
        }
        outSigOff = sigBitOff + 1U
        outSigLen = sigBitLen - 1U

        let tbsEnd = tbsBodyOff + tbsBodyLen
        var tPos = tbsBodyOff
        var elemOff uint32 = 0U
        var elemLen uint32 = 0U
        if tPos < tbsEnd && SipAbi.ReadU8(certAddr + uint64(tPos)) == 0xA0U {
            if !ReadDerElement(certAddr, tbsEnd, ref tPos, 0xA0U, out elemOff, out elemLen) {
                return SipServiceProtocol.RpcErrTlsUntrustedCert
            }
        }

        var validityOff uint32 = 0U
        var validityLen uint32 = 0U
        if !ReadDerElement(certAddr, tbsEnd, ref tPos, 0x02U, out elemOff, out elemLen) ||
            !ReadDerElement(certAddr, tbsEnd, ref tPos, 0x30U, out elemOff, out elemLen) ||
            ParseSigAlgId(certAddr, elemOff, elemLen) != outSigAlg {
            return SipServiceProtocol.RpcErrTlsUntrustedCert
        }
        let issStart = tPos
        if !ReadDerElement(certAddr, tbsEnd, ref tPos, 0x30U, out elemOff, out elemLen) {
            return SipServiceProtocol.RpcErrTlsUntrustedCert
        }
        let issTotalLen = tPos - issStart
        Sha256And512.Sha256Addr(certAddr + uint64(issStart), issTotalLen, _tbsHash)
        Copy32(outIssHashBuf, outIssOff, _tbsHash)

        if !ReadDerElement(certAddr, tbsEnd, ref tPos, 0x30U, out validityOff, out validityLen) {
            return SipServiceProtocol.RpcErrTlsUntrustedCert
        }
        let subjStart = tPos
        if !ReadDerElement(certAddr, tbsEnd, ref tPos, 0x30U, out elemOff, out elemLen) {
            return SipServiceProtocol.RpcErrTlsUntrustedCert
        }
        let subjTotalLen = tPos - subjStart
        Sha256And512.Sha256Addr(certAddr + uint64(subjStart), subjTotalLen, _tbsHash)
        Copy32(outSubjHashBuf, outSubjOff, _tbsHash)

        var notBeforeUtc uint64 = 0UL
        var notAfterUtc uint64 = 0UL
        if !ParseValidityWindow(certAddr, validityOff, validityLen, out notBeforeUtc, out notAfterUtc) {
            return SipServiceProtocol.RpcErrTlsUntrustedCert
        }
        let nowUtc = UtcWallClock.NowUnixSeconds()
        if nowUtc > 0UL && (nowUtc < notBeforeUtc || nowUtc > notAfterUtc) {
            return SipServiceProtocol.RpcErrTlsCertExpired
        }

        var spkiOff uint32 = 0U
        var spkiLen uint32 = 0U
        if !ReadDerElement(certAddr, tbsEnd, ref tPos, 0x30U, out spkiOff, out spkiLen) {
            return SipServiceProtocol.RpcErrTlsUntrustedCert
        }
        if !ExtractSpki(
            certAddr,
            spkiOff,
            spkiLen,
            out outKeyType,
            outKeyBuf,
            outKeyOff,
            out outKeyLen,
            out outRsaExp
        ) {
            return SipServiceProtocol.RpcErrTlsUntrustedCert
        }

        while tPos < tbsEnd {
            let tag = SipAbi.ReadU8(certAddr + uint64(tPos))
            if !ReadDerElement(certAddr, tbsEnd, ref tPos, tag, out elemOff, out elemLen) {
                return SipServiceProtocol.RpcErrTlsUntrustedCert
            }
            if tag == 0xA3U {
                if !ParseExtensions(
                    certAddr,
                    elemOff,
                    elemOff + elemLen,
                    hostAddr,
                    hostLen,
                    checkSan,
                    out outIsCa,
                    out outSanMatched
                ) {
                    return SipServiceProtocol.RpcErrTlsUntrustedCert
                }
                break
            }
        }
        return SipServiceProtocol.RpcOk
    }

    /// Parses an X.509v3 `SubjectPublicKeyInfo` SEQUENCE for Ed25519, ECDSA P-256, ECDSA P-384, or RSA-2048..4096.
    /// @param baseAddr Certificate DER base address.
    /// @param off Body offset of SPKI SEQUENCE.
    /// @param len Body byte length of SPKI SEQUENCE.
    /// @param outKeyType Receives `KeyType*`.
    /// @param dst Destination public key byte buffer.
    /// @param dstOff Starting offset in <paramref name="dst"/>.
    /// @param outKeyLen Receives public key byte length.
    /// @param outRsaExp Receives RSA public exponent (0 for non-RSA).
    /// @returns True when a supported WebPKI public key was extracted.
    private func ExtractSpki(
        baseAddr uint64,
        off uint32,
        len uint32,
        out outKeyType uint32,
        dst[]uint8,
        dstOff int32,
        out outKeyLen int32,
        out outRsaExp uint32
    ) bool {
        outKeyType = 0U
        outKeyLen = 0
        outRsaExp = 0U
        let end = off + len
        var pos = off
        var algOff uint32 = 0U
        var algLen uint32 = 0U
        if !ReadDerElement(baseAddr, end, ref pos, 0x30U, out algOff, out algLen) {
            return false
        }
        var keyBitOff uint32 = 0U
        var keyBitLen uint32 = 0U
        if !ReadDerElement(baseAddr, end, ref pos, 0x03U, out keyBitOff, out keyBitLen) ||
            keyBitLen < 2U ||
            SipAbi.ReadU8(baseAddr + uint64(keyBitOff)) != 0U {
            return false
        }
        let kOff = keyBitOff + 1U
        let kLen = keyBitLen - 1U

        let algEnd = algOff + algLen
        var aPos = algOff
        var oidOff uint32 = 0U
        var oidLen uint32 = 0U
        if !ReadDerElement(baseAddr, algEnd, ref aPos, 0x06U, out oidOff, out oidLen) {
            return false
        }

        if MatchesOid3(baseAddr, oidOff, oidLen, 0x2BU, 0x65U, 0x70U) {
            if kLen != 32U {
                return false
            }
            outKeyType = KeyTypeEd25519
            outKeyLen = 32
            CopyAddrToArr(baseAddr + uint64(kOff), dst, dstOff, 32)
            return true
        }

        if MatchesOid7(baseAddr, oidOff, oidLen, 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x02U, 0x01U) {
            var pOidOff uint32 = 0U
            var pOidLen uint32 = 0U
            if !ReadDerElement(baseAddr, algEnd, ref aPos, 0x06U, out pOidOff, out pOidLen) {
                return false
            }
            if MatchesOid8(baseAddr, pOidOff, pOidLen, 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x03U, 0x01U, 0x07U) {
                if kLen != 65U || SipAbi.ReadU8(baseAddr + uint64(kOff)) != 0x04U {
                    return false
                }
                outKeyType = KeyTypeEcdsaP256
                outKeyLen = 65
                CopyAddrToArr(baseAddr + uint64(kOff), dst, dstOff, 65)
                return true
            }
            if MatchesOid5(baseAddr, pOidOff, pOidLen, 0x2BU, 0x81U, 0x04U, 0x00U, 0x22U) {
                if kLen != 97U || SipAbi.ReadU8(baseAddr + uint64(kOff)) != 0x04U {
                    return false
                }
                outKeyType = KeyTypeEcdsaP384
                outKeyLen = 97
                CopyAddrToArr(baseAddr + uint64(kOff), dst, dstOff, 97)
                return true
            }
            return false
        }

        if MatchesOid9(baseAddr, oidOff, oidLen, 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x01U) {
            var rPos = kOff
            let rEnd = kOff + kLen
            var rSeqOff uint32 = 0U
            var rSeqLen uint32 = 0U
            if !ReadDerElement(baseAddr, rEnd, ref rPos, 0x30U, out rSeqOff, out rSeqLen) {
                return false
            }
            var mPos = rSeqOff
            let mEnd = rSeqOff + rSeqLen
            var modOff uint32 = 0U
            var modLen uint32 = 0U
            if !ReadDerElement(baseAddr, mEnd, ref mPos, 0x02U, out modOff, out modLen) || modLen < 256U {
                return false
            }
            if SipAbi.ReadU8(baseAddr + uint64(modOff)) == 0U {
                modOff = modOff + 1U
                modLen = modLen - 1U
            }
            if modLen < 256U || modLen > 512U || (modLen & 3U) != 0U {
                return false
            }
            var expOff uint32 = 0U
            var expLen uint32 = 0U
            if !ReadDerElement(baseAddr, mEnd, ref mPos, 0x02U, out expOff, out expLen) || expLen == 0U || expLen > 4U {
                return false
            }
            var exp uint32 = 0U
            var ei uint32 = 0U
            while ei < expLen {
                exp = (exp << 8) | uint32(SipAbi.ReadU8(baseAddr + uint64(expOff + ei)))
                ei = ei + 1U
            }
            if exp < 3U || (exp & 1U) == 0U {
                return false
            }
            outKeyType = KeyTypeRsa
            outKeyLen = int32(modLen)
            outRsaExp = exp
            CopyAddrToArr(baseAddr + uint64(modOff), dst, dstOff, int32(modLen))
            return true
        }
        return false
    }

    /// Identifies an X.509v3 signature AlgorithmIdentifier (Ed25519, ECDSA-SHA256/384, RSASSA-PSS SHA256/384, or RSA-PKCS1-SHA256/384).
    /// @param baseAddr Certificate DER base address.
    /// @param off Body offset of AlgorithmIdentifier SEQUENCE.
    /// @param len Body byte length.
    /// @returns Recognized `SigAlg*` constant, or 0 if unsupported.
    private func ParseSigAlgId(baseAddr uint64, off uint32, len uint32) uint32 {
        let end = off + len
        var pos = off
        var oidOff uint32 = 0U
        var oidLen uint32 = 0U
        if !ReadDerElement(baseAddr, end, ref pos, 0x06U, out oidOff, out oidLen) {
            return 0U
        }
        if MatchesOid3(baseAddr, oidOff, oidLen, 0x2BU, 0x65U, 0x70U) {
            return SigAlgEd25519
        }
        if MatchesOid8(baseAddr, oidOff, oidLen, 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x04U, 0x03U, 0x02U) {
            return SigAlgEcdsaSha256
        }
        if MatchesOid8(baseAddr, oidOff, oidLen, 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x04U, 0x03U, 0x03U) {
            return SigAlgEcdsaSha384
        }
        if MatchesOid9(baseAddr, oidOff, oidLen, 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x0BU) {
            return SigAlgRsaPkcs1Sha256
        }
        if MatchesOid9(baseAddr, oidOff, oidLen, 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x0CU) {
            return SigAlgRsaPkcs1Sha384
        }
        if MatchesOid9(baseAddr, oidOff, oidLen, 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x0AU) {
            if pos < end {
                var pSeqOff uint32 = 0U
                var pSeqLen uint32 = 0U
                if ReadDerElement(baseAddr, end, ref pos, 0x30U, out pSeqOff, out pSeqLen) {
                    var pPos = pSeqOff
                    let pEnd = pSeqOff + pSeqLen
                    if pPos < pEnd && SipAbi.ReadU8(baseAddr + uint64(pPos)) == 0xA0U {
                        var hCtxOff uint32 = 0U
                        var hCtxLen uint32 = 0U
                        if ReadDerElement(baseAddr, pEnd, ref pPos, 0xA0U, out hCtxOff, out hCtxLen) {
                            var hSeqOff uint32 = 0U
                            var hSeqLen uint32 = 0U
                            var hPos = hCtxOff
                            if ReadDerElement(baseAddr, hCtxOff + hCtxLen, ref hPos, 0x30U, out hSeqOff, out hSeqLen) {
                                var hoOff uint32 = 0U
                                var hoLen uint32 = 0U
                                var hoPos = hSeqOff
                                if ReadDerElement(baseAddr, hSeqOff + hSeqLen, ref hoPos, 0x06U, out hoOff, out hoLen) {
                                    if MatchesOid9(
                                        baseAddr,
                                        hoOff,
                                        hoLen,
                                        0x60U,
                                        0x86U,
                                        0x48U,
                                        0x01U,
                                        0x65U,
                                        0x03U,
                                        0x04U,
                                        0x02U,
                                        0x01U
                                    ) {
                                        return SigAlgRsaPssSha256
                                    }
                                    if MatchesOid9(
                                        baseAddr,
                                        hoOff,
                                        hoLen,
                                        0x60U,
                                        0x86U,
                                        0x48U,
                                        0x01U,
                                        0x65U,
                                        0x03U,
                                        0x04U,
                                        0x02U,
                                        0x02U
                                    ) {
                                        return SigAlgRsaPssSha384
                                    }
                                }
                            }
                        }
                    }
                }
            }
            return 0U
        }
        return 0U
    }

    /// Walks X.509v3 extensions inside `[3] EXPLICIT`, reading BasicConstraints (`2.5.29.19`), KeyUsage (`2.5.29.15`), and optionally matching subjectAltName (`2.5.29.17`), rejecting any unrecognized critical extension per RFC 5280 Section 4.2.
    /// @param baseAddr Certificate DER base address.
    /// @param off Body offset inside `[3] EXPLICIT`.
    /// @param end End offset of `[3] EXPLICIT`.
    /// @param hostAddr Expected hostname virtual address.
    /// @param hostLen Expected hostname byte length.
    /// @param checkSan True to evaluate SAN dNSName matching.
    /// @param outIsCa Receives 1 if BasicConstraints `cA == true`, else 0.
    /// @param outSanMatched Receives true when SAN matched <paramref name="hostAddr"/>.
    /// @returns True when all extensions parsed cleanly and no unrecognized critical extension was present.
    private func ParseExtensions(
        baseAddr uint64,
        off uint32,
        end uint32,
        hostAddr uint64,
        hostLen uint32,
        checkSan bool,
        out outIsCa uint32,
        out outSanMatched bool
    ) bool {
        outIsCa = 0U
        outSanMatched = false
        var hasKeyUsage = false
        var kuByte0 uint8 = 0U
        var pos = off
        var seqOff uint32 = 0U
        var seqLen uint32 = 0U
        if !ReadDerElement(baseAddr, end, ref pos, 0x30U, out seqOff, out seqLen) {
            return false
        }
        let seqEnd = seqOff + seqLen
        var ePos = seqOff
        while ePos < seqEnd {
            var extOff uint32 = 0U
            var extLen uint32 = 0U
            if !ReadDerElement(baseAddr, seqEnd, ref ePos, 0x30U, out extOff, out extLen) {
                return false
            }
            let extEnd = extOff + extLen
            var fPos = extOff
            var oidOff uint32 = 0U
            var oidLen uint32 = 0U
            if !ReadDerElement(baseAddr, extEnd, ref fPos, 0x06U, out oidOff, out oidLen) {
                return false
            }
            var isCritical = false
            if fPos < extEnd && SipAbi.ReadU8(baseAddr + uint64(fPos)) == 0x01U {
                var critOff uint32 = 0U
                var critLen uint32 = 0U
                if !ReadDerElement(baseAddr, extEnd, ref fPos, 0x01U, out critOff, out critLen) || critLen != 1U {
                    return false
                }
                isCritical = SipAbi.ReadU8(baseAddr + uint64(critOff)) != 0U
            }
            var valOff uint32 = 0U
            var valLen uint32 = 0U
            if !ReadDerElement(baseAddr, extEnd, ref fPos, 0x04U, out valOff, out valLen) {
                return false
            }
            var recognized = false
            if MatchesOid3(baseAddr, oidOff, oidLen, 0x55U, 0x1DU, 0x11U) {
                recognized = true
                if checkSan && MatchSanGeneralNames(baseAddr, valOff, valOff + valLen, hostAddr, hostLen) {
                    outSanMatched = true
                }
            } else if MatchesOid3(baseAddr, oidOff, oidLen, 0x55U, 0x1DU, 0x13U) {
                recognized = true
                var bcPos = valOff
                var bcSeqOff uint32 = 0U
                var bcSeqLen uint32 = 0U
                if ReadDerElement(baseAddr, valOff + valLen, ref bcPos, 0x30U, out bcSeqOff, out bcSeqLen) &&
                    bcSeqLen >= 3U {
                    var bPos = bcSeqOff
                    var boolOff uint32 = 0U
                    var boolLen uint32 = 0U
                    if ReadDerElement(baseAddr, bcSeqOff + bcSeqLen, ref bPos, 0x01U, out boolOff, out boolLen) &&
                        boolLen == 1U &&
                        SipAbi.ReadU8(baseAddr + uint64(boolOff)) != 0U {
                        outIsCa = 1U
                    }
                }
            } else if MatchesOid3(baseAddr, oidOff, oidLen, 0x55U, 0x1DU, 0x0FU) {
                recognized = true
                var kuPos = valOff
                var bsOff uint32 = 0U
                var bsLen uint32 = 0U
                if !ReadDerElement(baseAddr, valOff + valLen, ref kuPos, 0x03U, out bsOff, out bsLen) || bsLen < 2U {
                    return false
                }
                hasKeyUsage = true
                kuByte0 = SipAbi.ReadU8(baseAddr + uint64(bsOff + 1U))
            }
            if isCritical && !recognized {
                return false
            }
        }
        if hasKeyUsage {
            if outIsCa != 0U {
                if (kuByte0 & 0x04U) == 0U {
                    return false
                }
            } else if checkSan && (kuByte0 & 0xA0U) == 0U {
                return false
            }
        }
        return true
    }

    /// Parses a subjectAltName GeneralNames SEQUENCE and checks each dNSName (tag 0x82) against <paramref name="hostAddr"/>.
    /// @param baseAddr Certificate DER base address.
    /// @param off Offset of GeneralNames SEQUENCE.
    /// @param end End offset of OCTET STRING value.
    /// @param hostAddr Expected hostname virtual address.
    /// @param hostLen Expected hostname byte length.
    /// @returns True when a dNSName matches <paramref name="hostAddr"/>.
    private func MatchSanGeneralNames(baseAddr uint64, off uint32, end uint32, hostAddr uint64, hostLen uint32) bool {
        var pos = off
        var gnOff uint32 = 0U
        var gnLen uint32 = 0U
        if !ReadDerElement(baseAddr, end, ref pos, 0x30U, out gnOff, out gnLen) {
            return false
        }
        let gnEnd = gnOff + gnLen
        var gPos = gnOff
        while gPos < gnEnd {
            let tag = SipAbi.ReadU8(baseAddr + uint64(gPos))
            var itemOff uint32 = 0U
            var itemLen uint32 = 0U
            if !ReadDerElement(baseAddr, gnEnd, ref gPos, tag, out itemOff, out itemLen) {
                return false
            }
            if tag == 0x82U && X509Ed25519Verifier.MatchDnsPattern(
                baseAddr + uint64(itemOff),
                itemLen,
                hostAddr,
                hostLen
            ) {
                return true
            }
        }
        return false
    }

    /// Parses X.509 Validity SEQUENCE `{ notBefore Time, notAfter Time }` into Unix UTC seconds.
    /// @param baseAddr Certificate DER base address.
    /// @param off Body offset of the Validity SEQUENCE.
    /// @param len Body byte length of the Validity SEQUENCE.
    /// @param outNotBefore Receives notBefore Unix UTC timestamp.
    /// @param outNotAfter Receives notAfter Unix UTC timestamp.
    /// @returns True when both timestamps are valid and `notBefore <= notAfter`.
    private func ParseValidityWindow(
        baseAddr uint64,
        off uint32,
        len uint32,
        out outNotBefore uint64,
        out outNotAfter uint64
    ) bool {
        outNotBefore = 0UL
        outNotAfter = 0UL
        let end = off + len
        var pos = off
        if !ParseAsn1Time(baseAddr, end, ref pos, out outNotBefore) ||
            !ParseAsn1Time(baseAddr, end, ref pos, out outNotAfter) {
            return false
        }
        return outNotBefore <= outNotAfter
    }

    /// Parses one ASN.1 UTCTime (0x17) or GeneralizedTime (0x18) into Unix UTC seconds.
    /// @param baseAddr Certificate DER base address.
    /// @param limit End offset inside <paramref name="baseAddr"/>.
    /// @param pos Cursor advanced past the element.
    /// @param outUnixSec Receives parsed Unix UTC seconds.
    /// @returns True on valid ASN.1 time element.
    private func ParseAsn1Time(baseAddr uint64, limit uint32, ref pos uint32, out outUnixSec uint64) bool {
        outUnixSec = 0UL
        if pos >= limit {
            return false
        }
        let tag = SipAbi.ReadU8(baseAddr + uint64(pos))
        var valOff uint32 = 0U
        var valLen uint32 = 0U
        if tag != 0x17U && tag != 0x18U {
            return false
        }
        if !ReadDerElement(baseAddr, limit, ref pos, tag, out valOff, out valLen) {
            return false
        }
        let vAddr = baseAddr + uint64(valOff)
        var year uint32 = 0U
        var dOff uint64 = 0UL
        if tag == 0x17U {
            if valLen != 13U || SipAbi.ReadU8(vAddr + 12UL) != 0x5AU {
                return false
            }
            var yy uint32 = 0U
            if !ReadTwoDigits(vAddr, out yy) {
                return false
            }
            year = if yy >= 50U {
                1900U + yy
            } else {
                2000U + yy
            }
            dOff = 2UL
        } else {
            if valLen != 15U || SipAbi.ReadU8(vAddr + 14UL) != 0x5AU {
                return false
            }
            var cc uint32 = 0U
            var yy uint32 = 0U
            if !ReadTwoDigits(vAddr, out cc) || !ReadTwoDigits(vAddr + 2UL, out yy) {
                return false
            }
            year = (cc * 100U) + yy
            dOff = 4UL
        }
        var month uint32 = 0U
        var day uint32 = 0U
        var hour uint32 = 0U
        var minute uint32 = 0U
        var second uint32 = 0U
        if !ReadTwoDigits(vAddr + dOff + 0UL, out month) ||
            !ReadTwoDigits(vAddr + dOff + 2UL, out day) ||
            !ReadTwoDigits(vAddr + dOff + 4UL, out hour) ||
            !ReadTwoDigits(vAddr + dOff + 6UL, out minute) ||
            !ReadTwoDigits(vAddr + dOff + 8UL, out second) {
            return false
        }
        return UtcWallClock.TryCalendarToUnixSeconds(year, month, day, hour, minute, second, out outUnixSec)
    }

    /// Reads two ASCII decimal digits from <paramref name="addr"/> into <paramref name="outVal"/>.
    /// @param addr Readable virtual address.
    /// @param outVal Receives decimal 0..99.
    /// @returns True when both bytes are ASCII digits.
    private func ReadTwoDigits(addr uint64, out outVal uint32) bool {
        outVal = 0U
        let d0 = SipAbi.ReadU8(addr + 0UL)
        let d1 = SipAbi.ReadU8(addr + 1UL)
        if d0 < 0x30U || d0 > 0x39U || d1 < 0x30U || d1 > 0x39U {
            return false
        }
        outVal = (uint32(d0 - 0x30U) * 10U) + uint32(d1 - 0x30U)
        return true
    }

    /// Parses one DER TLV element expecting <paramref name="expectedTag"/>, advancing <paramref name="pos"/> past the value bytes.
    /// @param baseAddr DER buffer base address.
    /// @param limit End boundary offset.
    /// @param pos Cursor advanced past the element.
    /// @param expectedTag Expected ASN.1 tag byte.
    /// @param outValOff Receives value start offset.
    /// @param outValLen Receives value byte length.
    /// @returns True when a well-formed DER TLV matched <paramref name="expectedTag"/>.
    private func ReadDerElement(
        baseAddr uint64,
        limit uint32,
        ref pos uint32,
        expectedTag uint8,
        out outValOff uint32,
        out outValLen uint32
    ) bool {
        outValOff = 0U
        outValLen = 0U
        if (pos + 2U) > limit || SipAbi.ReadU8(baseAddr + uint64(pos)) != expectedTag {
            return false
        }
        let lenByte = uint32(SipAbi.ReadU8(baseAddr + uint64(pos + 1U)))
        var cur = pos + 2U
        var valLen uint32 = 0U
        if lenByte < 0x80U {
            valLen = lenByte
        } else if lenByte == 0x81U {
            if cur >= limit {
                return false
            }
            valLen = uint32(SipAbi.ReadU8(baseAddr + uint64(cur)))
            if valLen < 0x80U {
                return false
            }
            cur = cur + 1U
        } else if lenByte == 0x82U {
            if (cur + 1U) >= limit {
                return false
            }
            valLen = (uint32(SipAbi.ReadU8(baseAddr + uint64(cur))) << 8) |
            uint32(SipAbi.ReadU8(baseAddr + uint64(cur + 1U)))
            if valLen < 0x100U {
                return false
            }
            cur = cur + 2U
        } else {
            return false
        }
        if (cur + valLen) > limit {
            return false
        }
        outValOff = cur
        outValLen = valLen
        pos = cur + valLen
        return true
    }

    /// Reads an unsigned 24-bit big-endian integer from mapped virtual memory.
    /// @param addr Mapped readable address.
    /// @returns Decoded 24-bit integer.
    private func ReadBe24Addr(addr uint64) uint32 ->
    (uint32(SipAbi.ReadU8(addr + 0UL)) << 16) | (uint32(SipAbi.ReadU8(addr + 1UL)) << 8) |
    uint32(SipAbi.ReadU8(addr + 2UL))

    /// Copies 32 bytes from <paramref name="src"/> into <paramref name="dst"/> at <paramref name="dstOff"/>.
    /// @param dst Destination byte array.
    /// @param dstOff Starting offset.
    /// @param src Source 32-byte array.
    private func Copy32(dst[]uint8, dstOff int32, src[]uint8) void {
        var i int32 = 0
        while i < 32 {
            dst[dstOff + i] = src[i]
            i = i + 1
        }
    }

    /// Copies <paramref name="len"/> bytes from mapped memory into a byte array.
    /// @param srcAddr Mapped readable virtual address.
    /// @param dst Destination byte array.
    /// @param dstOff Starting offset.
    /// @param len Byte count.
    private func CopyAddrToArr(srcAddr uint64, dst[]uint8, dstOff int32, len int32) void {
        var i int32 = 0
        while i < len {
            dst[dstOff + i] = SipAbi.ReadU8(srcAddr + uint64(i))
            i = i + 1
        }
    }

    /// Matches a 3-byte DER OID value.
    /// @param baseAddr Base virtual address.
    /// @param off OID value offset.
    /// @param len OID value length.
    /// @param b0 Byte 0.
    /// @param b1 Byte 1.
    /// @param b2 Byte 2.
    /// @returns True on exact match.
    private func MatchesOid3(baseAddr uint64, off uint32, len uint32, b0 uint8, b1 uint8, b2 uint8) bool ->
    len == 3U && SipAbi.ReadU8(baseAddr + uint64(off + 0U)) == b0 && SipAbi.ReadU8(baseAddr + uint64(off + 1U)) == b1 &&
        SipAbi.ReadU8(baseAddr + uint64(off + 2U)) == b2

    /// Matches a 5-byte DER OID value.
    /// @param baseAddr Base virtual address.
    /// @param off OID value offset.
    /// @param len OID value length.
    /// @param b0 Byte 0.
    /// @param b1 Byte 1.
    /// @param b2 Byte 2.
    /// @param b3 Byte 3.
    /// @param b4 Byte 4.
    /// @returns True on exact match.
    private func MatchesOid5(
        baseAddr uint64,
        off uint32,
        len uint32,
        b0 uint8,
        b1 uint8,
        b2 uint8,
        b3 uint8,
        b4 uint8
    ) bool ->
    len == 5U && SipAbi.ReadU8(baseAddr + uint64(off + 0U)) == b0 && SipAbi.ReadU8(baseAddr + uint64(off + 1U)) == b1 &&
        SipAbi.ReadU8(baseAddr + uint64(off + 2U)) == b2 && SipAbi.ReadU8(baseAddr + uint64(off + 3U)) == b3 &&
        SipAbi.ReadU8(baseAddr + uint64(off + 4U)) == b4

    /// Matches a 7-byte DER OID value.
    /// @param baseAddr Base virtual address.
    /// @param off OID value offset.
    /// @param len OID value length.
    /// @param b0 Byte 0.
    /// @param b1 Byte 1.
    /// @param b2 Byte 2.
    /// @param b3 Byte 3.
    /// @param b4 Byte 4.
    /// @param b5 Byte 5.
    /// @param b6 Byte 6.
    /// @returns True on exact match.
    private func MatchesOid7(
        baseAddr uint64,
        off uint32,
        len uint32,
        b0 uint8,
        b1 uint8,
        b2 uint8,
        b3 uint8,
        b4 uint8,
        b5 uint8,
        b6 uint8
    ) bool ->
    len == 7U && SipAbi.ReadU8(baseAddr + uint64(off + 0U)) == b0 && SipAbi.ReadU8(baseAddr + uint64(off + 1U)) == b1 &&
        SipAbi.ReadU8(baseAddr + uint64(off + 2U)) == b2 && SipAbi.ReadU8(baseAddr + uint64(off + 3U)) == b3 &&
        SipAbi.ReadU8(baseAddr + uint64(off + 4U)) == b4 && SipAbi.ReadU8(baseAddr + uint64(off + 5U)) == b5 &&
        SipAbi.ReadU8(baseAddr + uint64(off + 6U)) == b6

    /// Matches an 8-byte DER OID value.
    /// @param baseAddr Base virtual address.
    /// @param off OID value offset.
    /// @param len OID value length.
    /// @param b0 Byte 0.
    /// @param b1 Byte 1.
    /// @param b2 Byte 2.
    /// @param b3 Byte 3.
    /// @param b4 Byte 4.
    /// @param b5 Byte 5.
    /// @param b6 Byte 6.
    /// @param b7 Byte 7.
    /// @returns True on exact match.
    private func MatchesOid8(
        baseAddr uint64,
        off uint32,
        len uint32,
        b0 uint8,
        b1 uint8,
        b2 uint8,
        b3 uint8,
        b4 uint8,
        b5 uint8,
        b6 uint8,
        b7 uint8
    ) bool ->
    len == 8U && SipAbi.ReadU8(baseAddr + uint64(off + 0U)) == b0 && SipAbi.ReadU8(baseAddr + uint64(off + 1U)) == b1 &&
        SipAbi.ReadU8(baseAddr + uint64(off + 2U)) == b2 && SipAbi.ReadU8(baseAddr + uint64(off + 3U)) == b3 &&
        SipAbi.ReadU8(baseAddr + uint64(off + 4U)) == b4 && SipAbi.ReadU8(baseAddr + uint64(off + 5U)) == b5 &&
        SipAbi.ReadU8(baseAddr + uint64(off + 6U)) == b6 && SipAbi.ReadU8(baseAddr + uint64(off + 7U)) == b7

    /// Matches a 9-byte DER OID value.
    /// @param baseAddr Base virtual address.
    /// @param off OID value offset.
    /// @param len OID value length.
    /// @param b0 Byte 0.
    /// @param b1 Byte 1.
    /// @param b2 Byte 2.
    /// @param b3 Byte 3.
    /// @param b4 Byte 4.
    /// @param b5 Byte 5.
    /// @param b6 Byte 6.
    /// @param b7 Byte 7.
    /// @param b8 Byte 8.
    /// @returns True on exact match.
    private func MatchesOid9(
        baseAddr uint64,
        off uint32,
        len uint32,
        b0 uint8,
        b1 uint8,
        b2 uint8,
        b3 uint8,
        b4 uint8,
        b5 uint8,
        b6 uint8,
        b7 uint8,
        b8 uint8
    ) bool ->
    len == 9U && SipAbi.ReadU8(baseAddr + uint64(off + 0U)) == b0 && SipAbi.ReadU8(baseAddr + uint64(off + 1U)) == b1 &&
        SipAbi.ReadU8(baseAddr + uint64(off + 2U)) == b2 && SipAbi.ReadU8(baseAddr + uint64(off + 3U)) == b3 &&
        SipAbi.ReadU8(baseAddr + uint64(off + 4U)) == b4 && SipAbi.ReadU8(baseAddr + uint64(off + 5U)) == b5 &&
        SipAbi.ReadU8(baseAddr + uint64(off + 6U)) == b6 && SipAbi.ReadU8(baseAddr + uint64(off + 7U)) == b7 &&
        SipAbi.ReadU8(baseAddr + uint64(off + 8U)) == b8
}
