package Basalt.Sip.Common

/// Pure Ring-3 G# Microsoft PE32+ Authenticode SHA-256 and RSA-2048 PKCS#1 v1.5 verifier pinned to the Basalt OS Release DB 2026 key.
public shared class PeAuthenticodeVerifier {
    /// Number of 32-bit limbs in a 2048-bit RSA integer (64 * 32 = 2048 bits).
    private const Limbs int32 = 64

    /// Maximum COFF section headers handled during PE32+ Authenticode hashing.
    private const MaxSections int32 = 32

    /// Static 256-byte big-endian RSA-2048 modulus N for Basalt OS Release DB 2026.
    private var _dbModBytes[]uint8 = [256]uint8{}

    /// Static 64-limb little-endian RSA-2048 modulus N.
    private var _modN[]uint32 = [64]uint32{}

    /// Static 64-limb Montgomery R^2 mod N precomputation for fast modular multiplication.
    private var _montR2[]uint32 = [64]uint32{}

    /// Static 32-bit Montgomery inverse `-N[0]^(-1) mod 2^32`.
    private var _n0Inv uint32 = 0U

    /// Static work buffer for sorted section raw file offsets.
    private var _secRawPtr[]uint64 = [32]uint64{}

    /// Static work buffer for sorted section raw byte sizes.
    private var _secRawSize[]uint64 = [32]uint64{}

    /// Static 32-byte computed PE Authenticode SHA-256 digest.
    private var _peDigest[]uint8 = [32]uint8{}

    /// Static 32-byte SHA-256 digest of SpcIndirectDataContent value octets.
    private var _spcHash[]uint8 = [32]uint8{}

    /// Static 32-byte SHA-256 digest of DER SET-tagged authenticatedAttributes.
    private var _attrHash[]uint8 = [32]uint8{}

    /// Static 256-byte DER tag-rewritten staging buffer for authenticatedAttributes hashing.
    private var _attrTagBuf[]uint8 = [1]uint8{}

    /// Static 256-byte signature byte staging buffer.
    private var _sigBytes[]uint8 = [256]uint8{}

    /// Static 256-byte decrypted RSA PKCS#1 v1.5 block output buffer.
    private var _emBytes[]uint8 = [256]uint8{}

    /// Static 64-limb base value for RSA exponentiation.
    private var _rsaBase[]uint32 = [64]uint32{}

    /// Static 64-limb accumulator for RSA exponentiation.
    private var _rsaAcc[]uint32 = [64]uint32{}

    /// Static 64-limb temporary buffer for RSA exponentiation.
    private var _rsaTmp[]uint32 = [64]uint32{}

    /// Static 64-limb constant 1 in little-endian limb form.
    private var _limbOne[]uint32 = [64]uint32{}

    /// Static 130-limb CIOS product accumulator for Montgomery multiplication.
    private var _montT[]uint32 = [130]uint32{}

    /// Static 19-byte ASN.1 DER DigestInfo prefix for SHA-256 PKCS#1 v1.5 signatures.
    private var _sha256Prefix[]uint8 = [19]uint8{}

    /// True once modulus limbs and Montgomery constants have been initialized.
    private var _initialized bool = false

    /// Initializes pinned DB RSA-2048 modulus limbs and Montgomery precomputation tables.
    public func Prewarm() void {
        if _initialized {
            return
        }
        BpkgShaAndEd25519.Prewarm()
        PopulateDbModulusBytes()
        LoadBigEndianToLimbs(_dbModBytes, _modN)
        _n0Inv = ComputeMontInv32(_modN[0])
        ComputeMontR2(_modN, _montR2)
        var i int32 = 0
        while i < Limbs {
            _limbOne[i] = 0U
            i = i + 1
        }
        _limbOne[0] = 1U
        PopulateSha256Prefix()
        _initialized = true
    }

    /// Verifies a mapped PE32+ executable's Microsoft Authenticode SHA-256 digest and RSA-2048 PKCS#7 signature against the pinned Basalt OS Release DB 2026 key.
    /// @param baseAddr Mapped readable virtual base address of the PE32+ binary.
    /// @param byteLen Exact file byte length of the PE32+ binary.
    /// @returns True when headers, Authenticode PE SHA-256 digest, and RSA-2048 PKCS#7 signature all verify cleanly.
    public func VerifyMappedPe(baseAddr uint64, byteLen uint64) bool {
        Prewarm()
        if baseAddr == 0UL || byteLen < 256UL || SipAbi.ReadU16(baseAddr) != 0x5A4DU {
            return false
        }
        let peOff = uint64(SipAbi.ReadU32(baseAddr + 0x3CUL))
        if peOff + 264UL > byteLen || SipAbi.ReadU32(baseAddr + peOff) != 0x00004550U {
            return false
        }
        let sectionCount = int32(SipAbi.ReadU16(baseAddr + peOff + 6UL))
        let optSize = uint64(SipAbi.ReadU16(baseAddr + peOff + 20UL))
        let optOff = peOff + 24UL
        if SipAbi.ReadU16(baseAddr + optOff) != 0x020BU ||
            optSize < 152UL ||
            sectionCount <= 0 ||
            sectionCount > MaxSections {
            return false
        }
        let numDirs = SipAbi.ReadU32(baseAddr + optOff + 108UL)
        if numDirs <= 4U {
            return false
        }
        let certOff = uint64(SipAbi.ReadU32(baseAddr + optOff + 144UL))
        let certSize = uint64(SipAbi.ReadU32(baseAddr + optOff + 148UL))
        if certOff < optOff + 152UL || certSize < 16UL || certOff + certSize > byteLen {
            return false
        }
        let winLen = uint64(SipAbi.ReadU32(baseAddr + certOff))
        let winRev = SipAbi.ReadU16(baseAddr + certOff + 4UL)
        let winType = SipAbi.ReadU16(baseAddr + certOff + 6UL)
        if winRev != 0x0200U || winType != 0x0002U || winLen < 16UL || winLen > certSize {
            return false
        }

        if !ComputeAuthenticodeSha256(baseAddr, optOff, optSize, sectionCount, certOff) {
            return false
        }

        let pkcs7Base = baseAddr + certOff + 8UL
        let pkcs7Len = winLen - 8UL
        return VerifyPkcs7SignedData(pkcs7Base, pkcs7Len)
    }

    /// Computes the Microsoft PE32+ Authenticode SHA-256 digest into <see cref="_peDigest"/>.
    /// @param baseAddr Mapped PE32+ virtual base address.
    /// @param optOff Byte offset of OptionalHeader.
    /// @param optSize Byte size of OptionalHeader.
    /// @param sectionCount Number of COFF section headers.
    /// @param unsignedLen Unsigned PE byte length excluding trailing Certificate Table.
    /// @returns True when all sections are in bounds and the digest was computed.
    private func ComputeAuthenticodeSha256(
        baseAddr uint64,
        optOff uint64,
        optSize uint64,
        sectionCount int32,
        unsignedLen uint64
    ) bool {
        let checksumOff = optOff + 64UL
        let sizeOfHeaders = uint64(SipAbi.ReadU32(baseAddr + optOff + 60UL))
        let secDirOff = optOff + 144UL
        let secTableOff = optOff + optSize
        if sizeOfHeaders < secTableOff + (uint64(sectionCount) * 40UL) || sizeOfHeaders > unsignedLen {
            return false
        }

        BpkgShaAndEd25519.Sha256Reset()
        BpkgShaAndEd25519.Sha256UpdateMem(baseAddr, checksumOff)
        BpkgShaAndEd25519.Sha256UpdateMem(baseAddr + checksumOff + 4UL, secDirOff - (checksumOff + 4UL))
        BpkgShaAndEd25519.Sha256UpdateMem(baseAddr + secDirOff + 8UL, sizeOfHeaders - (secDirOff + 8UL))

        var activeSecs int32 = 0
        var i int32 = 0
        while i < sectionCount {
            let sh = baseAddr + secTableOff + (uint64(i) * 40UL)
            let rawSize = uint64(SipAbi.ReadU32(sh + 16UL))
            let rawPtr = uint64(SipAbi.ReadU32(sh + 20UL))
            if rawSize > 0UL {
                if rawPtr + rawSize > unsignedLen {
                    return false
                }
                _secRawPtr[activeSecs] = rawPtr
                _secRawSize[activeSecs] = rawSize
                activeSecs = activeSecs + 1
            }
            i = i + 1
        }

        i = 1
        while i < activeSecs {
            let keyPtr = _secRawPtr[i]
            let keySz = _secRawSize[i]
            var j = i - 1
            while j >= 0 && _secRawPtr[j] > keyPtr {
                _secRawPtr[j + 1] = _secRawPtr[j]
                _secRawSize[j + 1] = _secRawSize[j]
                j = j - 1
            }
            _secRawPtr[j + 1] = keyPtr
            _secRawSize[j + 1] = keySz
            i = i + 1
        }

        var sumHashed = sizeOfHeaders
        i = 0
        while i < activeSecs {
            BpkgShaAndEd25519.Sha256UpdateMem(baseAddr + _secRawPtr[i], _secRawSize[i])
            sumHashed = sumHashed + _secRawSize[i]
            i = i + 1
        }
        if unsignedLen > sumHashed {
            BpkgShaAndEd25519.Sha256UpdateMem(baseAddr + sumHashed, unsignedLen - sumHashed)
        }
        BpkgShaAndEd25519.Sha256Final(_peDigest, 0)
        return true
    }

    /// Parses DER PKCS#7 Authenticode SignedData and verifies embedded PE digest, messageDigest attribute, and RSA-2048 signature.
    /// @param baseAddr Virtual address of the DER ContentInfo structure.
    /// @param len Available byte length inside WIN_CERTIFICATE.
    /// @returns True when the full Authenticode cryptographic chain verifies.
    private func VerifyPkcs7SignedData(baseAddr uint64, len uint64) bool {
        var pos uint64 = 0UL
        var end = len
        var tag uint8 = 0U
        var vOff uint64 = 0UL
        var vLen uint64 = 0UL
        var nextPos uint64 = 0UL

        if !ReadDerTlv(baseAddr, pos, end, out tag, out vOff, out vLen, out nextPos) || tag != 0x30U {
            return false
        }
        pos = vOff
        end = vOff + vLen

        if !ReadDerTlv(baseAddr, pos, end, out tag, out vOff, out vLen, out nextPos) || tag != 0x06U {
            return false
        }
        if !MatchesOidSignedData(baseAddr + vOff, vLen) {
            return false
        }
        pos = nextPos

        if !ReadDerTlv(baseAddr, pos, end, out tag, out vOff, out vLen, out nextPos) || tag != 0xA0U {
            return false
        }
        if !ReadDerTlv(baseAddr, vOff, vOff + vLen, out tag, out vOff, out vLen, out nextPos) || tag != 0x30U {
            return false
        }
        var sdPos = vOff
        let sdEnd = vOff + vLen

        if !ReadDerTlv(baseAddr, sdPos, sdEnd, out tag, out vOff, out vLen, out nextPos) || tag != 0x02U {
            return false
        }
        sdPos = nextPos
        if !ReadDerTlv(baseAddr, sdPos, sdEnd, out tag, out vOff, out vLen, out nextPos) || tag != 0x31U {
            return false
        }
        sdPos = nextPos

        if !ReadDerTlv(baseAddr, sdPos, sdEnd, out tag, out vOff, out vLen, out nextPos) || tag != 0x30U {
            return false
        }
        let encapOff = vOff
        let encapEnd = vOff + vLen
        sdPos = nextPos

        if !VerifySpcIndirectData(baseAddr, encapOff, encapEnd) {
            return false
        }

        if sdPos < sdEnd {
            let peek = SipAbi.ReadU8(baseAddr + sdPos)
            if peek == 0xA0U {
                if !ReadDerTlv(baseAddr, sdPos, sdEnd, out tag, out vOff, out vLen, out nextPos) {
                    return false
                }
                sdPos = nextPos
            }
        }
        if sdPos < sdEnd {
            let peek = SipAbi.ReadU8(baseAddr + sdPos)
            if peek == 0xA1U {
                if !ReadDerTlv(baseAddr, sdPos, sdEnd, out tag, out vOff, out vLen, out nextPos) {
                    return false
                }
                sdPos = nextPos
            }
        }

        if !ReadDerTlv(baseAddr, sdPos, sdEnd, out tag, out vOff, out vLen, out nextPos) || tag != 0x31U {
            return false
        }
        if !ReadDerTlv(baseAddr, vOff, vOff + vLen, out tag, out vOff, out vLen, out nextPos) || tag != 0x30U {
            return false
        }
        var siPos = vOff
        let siEnd = vOff + vLen

        if !ReadDerTlv(baseAddr, siPos, siEnd, out tag, out vOff, out vLen, out nextPos) || tag != 0x02U {
            return false
        }
        siPos = nextPos
        if !ReadDerTlv(baseAddr, siPos, siEnd, out tag, out vOff, out vLen, out nextPos) || tag != 0x30U {
            return false
        }
        siPos = nextPos
        if !ReadDerTlv(baseAddr, siPos, siEnd, out tag, out vOff, out vLen, out nextPos) || tag != 0x30U {
            return false
        }
        siPos = nextPos

        let attrStart = siPos
        if !ReadDerTlv(baseAddr, siPos, siEnd, out tag, out vOff, out vLen, out nextPos) || tag != 0xA0U {
            return false
        }
        let attrTotalLen = nextPos - attrStart
        if !VerifyAuthenticatedAttributes(baseAddr, vOff, vOff + vLen) {
            return false
        }
        BpkgShaAndEd25519.Sha256Reset()
        _attrTagBuf[0] = 0x31U
        BpkgShaAndEd25519.Sha256UpdateArray(_attrTagBuf, 0, 1)
        BpkgShaAndEd25519.Sha256UpdateMem(baseAddr + attrStart + 1UL, attrTotalLen - 1UL)
        BpkgShaAndEd25519.Sha256Final(_attrHash, 0)
        siPos = nextPos

        if !ReadDerTlv(baseAddr, siPos, siEnd, out tag, out vOff, out vLen, out nextPos) || tag != 0x30U {
            return false
        }
        siPos = nextPos

        if !ReadDerTlv(baseAddr, siPos, siEnd, out tag, out vOff, out vLen, out nextPos) ||
            tag != 0x04U ||
            vLen != 256UL {
            return false
        }
        var b int32 = 0
        while b < 256 {
            _sigBytes[b] = SipAbi.ReadU8(baseAddr + vOff + uint64(b))
            b = b + 1
        }
        return VerifyRsa2048Pkcs1Sha256(_attrHash, _sigBytes)
    }

    /// Parses EncapsulatedContentInfo (SPC_INDIRECT_DATA_CONTENT), checks embedded SHA-256 against <see cref="_peDigest"/>, and hashes SpcIndirectDataContent value octets into <see cref="_spcHash"/>.
    /// @param baseAddr PKCS#7 base address.
    /// @param start Start offset inside PKCS#7 buffer.
    /// @param end Exclusive end offset.
    /// @returns True when the embedded Authenticode digest matches <see cref="_peDigest"/>.
    private func VerifySpcIndirectData(baseAddr uint64, start uint64, end uint64) bool {
        var tag uint8 = 0U
        var vOff uint64 = 0UL
        var vLen uint64 = 0UL
        var nextPos uint64 = 0UL

        if !ReadDerTlv(baseAddr, start, end, out tag, out vOff, out vLen, out nextPos) || tag != 0x06U {
            return false
        }
        if !MatchesOidSpcIndirectData(baseAddr + vOff, vLen) {
            return false
        }
        if !ReadDerTlv(baseAddr, nextPos, end, out tag, out vOff, out vLen, out nextPos) || tag != 0xA0U {
            return false
        }
        if !ReadDerTlv(baseAddr, vOff, vOff + vLen, out tag, out vOff, out vLen, out nextPos) || tag != 0x30U {
            return false
        }

        BpkgShaAndEd25519.Sha256Mem(baseAddr + vOff, vLen, _spcHash, 0)

        var spcPos = vOff
        let spcEnd = vOff + vLen
        if !ReadDerTlv(baseAddr, spcPos, spcEnd, out tag, out vOff, out vLen, out nextPos) || tag != 0x30U {
            return false
        }
        spcPos = nextPos

        if !ReadDerTlv(baseAddr, spcPos, spcEnd, out tag, out vOff, out vLen, out nextPos) || tag != 0x30U {
            return false
        }
        var diPos = vOff
        let diEnd = vOff + vLen
        if !ReadDerTlv(baseAddr, diPos, diEnd, out tag, out vOff, out vLen, out nextPos) || tag != 0x30U {
            return false
        }
        diPos = nextPos
        if !ReadDerTlv(baseAddr, diPos, diEnd, out tag, out vOff, out vLen, out nextPos) ||
            tag != 0x04U ||
            vLen != 32UL {
            return false
        }

        var i int32 = 0
        while i < 32 {
            if SipAbi.ReadU8(baseAddr + vOff + uint64(i)) != _peDigest[i] {
                return false
            }
            i = i + 1
        }
        return true
    }

    /// Scans SignerInfo authenticatedAttributes and verifies the messageDigest attribute matches <see cref="_spcHash"/>.
    /// @param baseAddr PKCS#7 base address.
    /// @param start Start offset of attributes inside `[0] IMPLICIT`.
    /// @param end Exclusive end offset.
    /// @returns True when a valid messageDigest attribute matches <see cref="_spcHash"/>.
    private func VerifyAuthenticatedAttributes(baseAddr uint64, start uint64, end uint64) bool {
        var pos = start
        var matched = false
        while pos < end {
            var tag uint8 = 0U
            var vOff uint64 = 0UL
            var vLen uint64 = 0UL
            var nextPos uint64 = 0UL
            if !ReadDerTlv(baseAddr, pos, end, out tag, out vOff, out vLen, out nextPos) || tag != 0x30U {
                return false
            }
            let aEnd = vOff + vLen
            let aPos = vOff
            var oTag uint8 = 0U
            var oOff uint64 = 0UL
            var oLen uint64 = 0UL
            var oNext uint64 = 0UL
            if !ReadDerTlv(baseAddr, aPos, aEnd, out oTag, out oOff, out oLen, out oNext) || oTag != 0x06U {
                return false
            }
            if MatchesOidMessageDigest(baseAddr + oOff, oLen) {
                var sTag uint8 = 0U
                var sOff uint64 = 0UL
                var sLen uint64 = 0UL
                var sNext uint64 = 0UL
                if !ReadDerTlv(baseAddr, oNext, aEnd, out sTag, out sOff, out sLen, out sNext) || sTag != 0x31U {
                    return false
                }
                var dTag uint8 = 0U
                var dOff uint64 = 0UL
                var dLen uint64 = 0UL
                var dNext uint64 = 0UL
                if !ReadDerTlv(baseAddr, sOff, sOff + sLen, out dTag, out dOff, out dLen, out dNext) ||
                    dTag != 0x04U ||
                    dLen != 32UL {
                    return false
                }
                var i int32 = 0
                while i < 32 {
                    if SipAbi.ReadU8(baseAddr + dOff + uint64(i)) != _spcHash[i] {
                        return false
                    }
                    i = i + 1
                }
                matched = true
            }
            pos = nextPos
        }
        return matched
    }

    /// Verifies a 256-byte RSA-2048 PKCS#1 v1.5 SHA-256 signature with public exponent e = 65537 against <see cref="_modN"/>.
    /// @param hash32 Expected 32-byte SHA-256 digest.
    /// @param sig256 256-byte big-endian RSA signature bytes.
    /// @returns True when `sig^65537 mod N` matches the exact PKCS#1 v1.5 SHA-256 DigestInfo block.
    private func VerifyRsa2048Pkcs1Sha256(hash32[]uint8, sig256[]uint8) bool {
        LoadBigEndianToLimbs(sig256, _rsaBase)
        if CompareLimbs(_rsaBase, _modN) >= 0 {
            return false
        }
        MontMul(_rsaBase, _montR2, _rsaBase)
        CopyLimbs(_rsaBase, _rsaAcc)
        var sq int32 = 0
        while sq < 16 {
            MontMul(_rsaAcc, _rsaAcc, _rsaTmp)
            CopyLimbs(_rsaTmp, _rsaAcc)
            sq = sq + 1
        }
        MontMul(_rsaAcc, _rsaBase, _rsaTmp)
        MontMul(_rsaTmp, _limbOne, _rsaAcc)
        StoreLimbsToBigEndian(_rsaAcc, _emBytes)

        if _emBytes[0] != 0x00U || _emBytes[1] != 0x01U {
            return false
        }
        let psEnd = 256 - 1 - 19 - 32
        var i int32 = 2
        while i < psEnd {
            if _emBytes[i] != 0xFFU {
                return false
            }
            i = i + 1
        }
        if _emBytes[psEnd] != 0x00U {
            return false
        }
        i = 0
        while i < 19 {
            if _emBytes[psEnd + 1 + i] != _sha256Prefix[i] {
                return false
            }
            i = i + 1
        }
        i = 0
        while i < 32 {
            if _emBytes[psEnd + 20 + i] != hash32[i] {
                return false
            }
            i = i + 1
        }
        return true
    }

    /// Computes CIOS Montgomery multiplication `dst = (a * b * R^(-1)) mod N` on 64-limb 2048-bit integers.
    /// @param a First 64-limb Montgomery-domain operand.
    /// @param b Second 64-limb Montgomery-domain operand.
    /// @param dst Output 64-limb result buffer.
    private func MontMul(a[]uint32, b[]uint32, dst[]uint32) void {
        var i int32 = 0
        while i < 130 {
            _montT[i] = 0U
            i = i + 1
        }

        i = 0
        while i < Limbs {
            var carry uint64 = 0UL
            let ai = uint64(a[i])
            var j int32 = 0
            while j < Limbs {
                let prod = uint64(_montT[j]) + (ai * uint64(b[j])) + carry
                _montT[j] = uint32(prod & 0xFFFFFFFFUL)
                carry = prod >> 32
                j = j + 1
            }
            let hi = uint64(_montT[Limbs]) + carry
            _montT[Limbs] = uint32(hi & 0xFFFFFFFFUL)
            _montT[Limbs + 1] = uint32(hi >> 32)

            let m = uint64(uint32(_montT[0] * _n0Inv))
            carry = (uint64(_montT[0]) + (m * uint64(_modN[0]))) >> 32
            j = 1
            while j < Limbs {
                let prod = uint64(_montT[j]) + (m * uint64(_modN[j])) + carry
                _montT[j - 1] = uint32(prod & 0xFFFFFFFFUL)
                carry = prod >> 32
                j = j + 1
            }
            let sum = uint64(_montT[Limbs]) + carry
            _montT[Limbs - 1] = uint32(sum & 0xFFFFFFFFUL)
            _montT[Limbs] = uint32(uint64(_montT[Limbs + 1]) + (sum >> 32))
            _montT[Limbs + 1] = 0U
            i = i + 1
        }

        var ge = _montT[Limbs] != 0U
        if !ge {
            i = Limbs - 1
            while i >= 0 {
                if _montT[i] != _modN[i] {
                    ge = _montT[i] > _modN[i]
                    break
                }
                if i == 0 {
                    ge = true
                }
                i = i - 1
            }
        }
        if ge {
            var borrow uint64 = 0UL
            i = 0
            while i < Limbs {
                let diff = uint64(_montT[i]) - uint64(_modN[i]) - borrow
                dst[i] = uint32(diff & 0xFFFFFFFFUL)
                borrow = (diff >> 63) & 1UL
                i = i + 1
            }
        } else {
            i = 0
            while i < Limbs {
                dst[i] = _montT[i]
                i = i + 1
            }
        }
    }

    /// Computes `-n0^(-1) mod 2^32` using Newton-Raphson iteration for Montgomery reduction.
    /// @param n0 Least-significant odd 32-bit limb of modulus N.
    /// @returns 32-bit Montgomery inverse constant.
    private func ComputeMontInv32(n0 uint32) uint32 {
        var inv uint32 = 1U
        var step int32 = 0
        while step < 5 {
            inv = inv * (2U - (n0 * inv))
            step = step + 1
        }
        return 0U - inv
    }

    /// Computes `R^2 mod N` where `R = 2^2048` via repeated modular doubling from `1`.
    /// @param modN 64-limb little-endian modulus N.
    /// @param outR2 Receives 64-limb `R^2 mod N`.
    private func ComputeMontR2(modN[]uint32, outR2[]uint32) void {
        var i int32 = 0
        while i < Limbs {
            outR2[i] = 0U
            i = i + 1
        }
        outR2[0] = 1U
        var bit int32 = 0
        while bit < 4096 {
            var carry uint32 = 0U
            i = 0
            while i < Limbs {
                let nextCarry = outR2[i] >> 31
                outR2[i] = (outR2[i] << 1) | carry
                carry = nextCarry
                i = i + 1
            }
            if carry != 0U || CompareLimbs(outR2, modN) >= 0 {
                var borrow uint64 = 0UL
                i = 0
                while i < Limbs {
                    let diff = uint64(outR2[i]) - uint64(modN[i]) - borrow
                    outR2[i] = uint32(diff & 0xFFFFFFFFUL)
                    borrow = (diff >> 63) & 1UL
                    i = i + 1
                }
            }
            bit = bit + 1
        }
    }

    /// Compares two 64-limb little-endian unsigned integers.
    /// @param a First operand.
    /// @param b Second operand.
    /// @returns -1 if a < b, 0 if equal, 1 if a > b.
    private func CompareLimbs(a[]uint32, b[]uint32) int32 {
        var i = Limbs - 1
        while i >= 0 {
            if a[i] != b[i] {
                return if a[i] < b[i] {
                    -1
                } else {
                    1
                }
            }
            i = i - 1
        }
        return 0
    }

    /// Copies 64 limbs from <paramref name="src"/> to <paramref name="dst"/>.
    /// @param src Source 64-limb array.
    /// @param dst Destination 64-limb array.
    private func CopyLimbs(src[]uint32, dst[]uint32) void {
        var i int32 = 0
        while i < Limbs {
            dst[i] = src[i]
            i = i + 1
        }
    }

    /// Converts a 256-byte big-endian unsigned integer into 64 little-endian 32-bit limbs.
    /// @param src256 Source 256-byte big-endian buffer.
    /// @param dst64 Destination 64-limb array.
    private func LoadBigEndianToLimbs(src256[]uint8, dst64[]uint32) void {
        var i int32 = 0
        while i < Limbs {
            let bOff = (Limbs - 1 - i) * 4
            dst64[i] = (uint32(src256[bOff]) << 24) |
            (uint32(src256[bOff + 1]) << 16) |
            (uint32(src256[bOff + 2]) << 8) | uint32(src256[bOff + 3])
            i = i + 1
        }
    }

    /// Converts 64 little-endian 32-bit limbs into a 256-byte big-endian unsigned integer.
    /// @param src64 Source 64-limb array.
    /// @param dst256 Destination 256-byte big-endian buffer.
    private func StoreLimbsToBigEndian(src64[]uint32, dst256[]uint8) void {
        var i int32 = 0
        while i < Limbs {
            let bOff = (Limbs - 1 - i) * 4
            let w = src64[i]
            dst256[bOff] = uint8((w >> 24) & 0xFFU)
            dst256[bOff + 1] = uint8((w >> 16) & 0xFFU)
            dst256[bOff + 2] = uint8((w >> 8) & 0xFFU)
            dst256[bOff + 3] = uint8(w & 0xFFU)
            i = i + 1
        }
    }

    /// Reads one ASN.1 DER Tag-Length-Value element within `[pos, end)`.
    /// @param baseAddr Buffer base address.
    /// @param pos Starting offset.
    /// @param end Exclusive buffer end offset.
    /// @param outTag Receives DER tag byte.
    /// @param outValOff Receives starting offset of content octets.
    /// @param outValLen Receives byte length of content octets.
    /// @param outNextPos Receives offset immediately following this TLV.
    /// @returns True when the TLV fits cleanly inside `[pos, end)`.
    private func ReadDerTlv(
        baseAddr uint64,
        pos uint64,
        end uint64,
        out outTag uint8,
        out outValOff uint64,
        out outValLen uint64,
        out outNextPos uint64
    ) bool {
        outTag = 0U
        outValOff = 0UL
        outValLen = 0UL
        outNextPos = 0UL
        if pos + 2UL > end {
            return false
        }
        outTag = SipAbi.ReadU8(baseAddr + pos)
        let lb = SipAbi.ReadU8(baseAddr + pos + 1UL)
        var vOff = pos + 2UL
        var vLen uint64 = 0UL
        if (lb & 0x80U) == 0U {
            vLen = uint64(lb)
        } else {
            let nBytes = uint64(lb & 0x7FU)
            if nBytes == 0UL || nBytes > 4UL || vOff + nBytes > end {
                return false
            }
            var k uint64 = 0UL
            while k < nBytes {
                vLen = (vLen << 8) | uint64(SipAbi.ReadU8(baseAddr + vOff + k))
                k = k + 1UL
            }
            vOff = vOff + nBytes
        }
        if vOff + vLen > end {
            return false
        }
        outValOff = vOff
        outValLen = vLen
        outNextPos = vOff + vLen
        return true
    }

    /// Checks whether mapped OID value bytes match PKCS#7 SignedData (`1.2.840.113549.1.7.2`).
    /// @param addr Mapped OID value address.
    /// @param len OID byte length.
    /// @returns True on exact match.
    private func MatchesOidSignedData(addr uint64, len uint64) bool -> len == 9UL && SipAbi.ReadU8(
        addr + 0UL
    ) == 0x2AU &&
        SipAbi.ReadU8(addr + 1UL) == 0x86U && SipAbi.ReadU8(addr + 2UL) == 0x48U && SipAbi.ReadU8(
        addr + 3UL
    ) == 0x86U &&
        SipAbi.ReadU8(addr + 4UL) == 0xF7U && SipAbi.ReadU8(addr + 5UL) == 0x0DU && SipAbi.ReadU8(
        addr + 6UL
    ) == 0x01U &&
        SipAbi.ReadU8(addr + 7UL) == 0x07U && SipAbi.ReadU8(addr + 8UL) == 0x02U

    /// Checks whether mapped OID value bytes match SPC_INDIRECT_DATA_CONTENT (`1.3.6.1.4.1.311.2.1.4`).
    /// @param addr Mapped OID value address.
    /// @param len OID byte length.
    /// @returns True on exact match.
    private func MatchesOidSpcIndirectData(addr uint64, len uint64) bool -> len == 10UL && SipAbi.ReadU8(
        addr + 0UL
    ) == 0x2BU &&
        SipAbi.ReadU8(addr + 1UL) == 0x06U && SipAbi.ReadU8(addr + 2UL) == 0x01U && SipAbi.ReadU8(
        addr + 3UL
    ) == 0x04U &&
        SipAbi.ReadU8(addr + 4UL) == 0x01U && SipAbi.ReadU8(addr + 5UL) == 0x82U && SipAbi.ReadU8(
        addr + 6UL
    ) == 0x37U &&
        SipAbi.ReadU8(addr + 7UL) == 0x02U && SipAbi.ReadU8(addr + 8UL) == 0x01U && SipAbi.ReadU8(addr + 9UL) == 0x04U

    /// Checks whether mapped OID value bytes match PKCS#9 messageDigest (`1.2.840.113549.1.9.4`).
    /// @param addr Mapped OID value address.
    /// @param len OID byte length.
    /// @returns True on exact match.
    private func MatchesOidMessageDigest(addr uint64, len uint64) bool -> len == 9UL && SipAbi.ReadU8(
        addr + 0UL
    ) == 0x2AU &&
        SipAbi.ReadU8(addr + 1UL) == 0x86U && SipAbi.ReadU8(addr + 2UL) == 0x48U && SipAbi.ReadU8(
        addr + 3UL
    ) == 0x86U &&
        SipAbi.ReadU8(addr + 4UL) == 0xF7U && SipAbi.ReadU8(addr + 5UL) == 0x0DU && SipAbi.ReadU8(
        addr + 6UL
    ) == 0x01U &&
        SipAbi.ReadU8(addr + 7UL) == 0x09U && SipAbi.ReadU8(addr + 8UL) == 0x04U

    /// Populates the 19-byte ASN.1 DER DigestInfo prefix for SHA-256 PKCS#1 v1.5 verification.
    private func PopulateSha256Prefix() void {
        _sha256Prefix[0] = 0x30U
        _sha256Prefix[1] = 0x31U
        _sha256Prefix[2] = 0x30U
        _sha256Prefix[3] = 0x0DU
        _sha256Prefix[4] = 0x06U
        _sha256Prefix[5] = 0x09U
        _sha256Prefix[6] = 0x60U
        _sha256Prefix[7] = 0x86U
        _sha256Prefix[8] = 0x48U
        _sha256Prefix[9] = 0x01U
        _sha256Prefix[10] = 0x65U
        _sha256Prefix[11] = 0x03U
        _sha256Prefix[12] = 0x04U
        _sha256Prefix[13] = 0x02U
        _sha256Prefix[14] = 0x01U
        _sha256Prefix[15] = 0x05U
        _sha256Prefix[16] = 0x00U
        _sha256Prefix[17] = 0x04U
        _sha256Prefix[18] = 0x20U
    }

    /// Populates the 256-byte big-endian RSA-2048 modulus N pinned to Basalt OS Release DB 2026.
    private func PopulateDbModulusBytes() void {
        WriteMod16(0, 0xC9EFEA73AC405F39UL, 0x5B91B69CCC3EDE96UL)
        WriteMod16(16, 0x5B02EE509E089F83UL, 0x7041D060D5ED5D2DUL)
        WriteMod16(32, 0xA6A07557AF9D71F3UL, 0x1D2BF977C6DE76A9UL)
        WriteMod16(48, 0x2429C8F2D240988DUL, 0xFE5174C6A36B17C0UL)
        WriteMod16(64, 0x6EAF9485783F1EE4UL, 0xD31C606E20C18B41UL)
        WriteMod16(80, 0xC90D45858534A0A9UL, 0xF2E748C3C26EC5D0UL)
        WriteMod16(96, 0x50202D92AAD1B687UL, 0x4F596C3AFC8394A4UL)
        WriteMod16(112, 0x62DB2C0762795A3FUL, 0x63CC07AB8EA35625UL)
        WriteMod16(128, 0xB9DC4170708E0A86UL, 0x5AB5E69196C0853CUL)
        WriteMod16(144, 0xEBBEEE8E9B4A4798UL, 0x8291635BA617D2BBUL)
        WriteMod16(160, 0x9969BA54E58EADDDUL, 0xE5233228A7866938UL)
        WriteMod16(176, 0x7F7CE9EE1FC829DFUL, 0x2C875D33CB5D5D8BUL)
        WriteMod16(192, 0x7866BF01676611AAUL, 0x0EB7E004C61DF42AUL)
        WriteMod16(208, 0xBB8F93E8FB638F1CUL, 0x9C4502600C63A865UL)
        WriteMod16(224, 0xD410DF20466A258CUL, 0xAF4180850217A1DAUL)
        WriteMod16(240, 0xEA87116F8CEE8E16UL, 0x562F7C77A7F145DBUL)
    }

    /// Writes 16 big-endian bytes into <see cref="_dbModBytes"/> starting at <paramref name="off"/>.
    /// @param off Starting byte index (0..240, multiple of 16).
    /// @param hi First 8 big-endian bytes packed as a 64-bit word.
    /// @param lo Next 8 big-endian bytes packed as a 64-bit word.
    private func WriteMod16(off int32, hi uint64, lo uint64) void {
        var i int32 = 0
        while i < 8 {
            let shift = (7 - i) * 8
            _dbModBytes[off + i] = uint8((hi >> shift) & 0xFFUL)
            _dbModBytes[off + 8 + i] = uint8((lo >> shift) & 0xFFUL)
            i = i + 1
        }
    }
}
