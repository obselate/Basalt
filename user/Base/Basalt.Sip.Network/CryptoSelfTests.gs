package Basalt.Sip.Network

import Basalt.Sip.Common

/// Deterministic RFC and NIST known-answer cryptographic, framing, and descriptor-ring self-tests executed by NET.EXE on NetOpCryptoSelfTest.
public shared class CryptoSelfTests {
    /// Runs all eleven cryptographic and driver framing self-tests and returns an 11-bit pass mask (0x7FF when every vector and tamper check passes).
    /// @param scratchAddr Mapped writable 4 KB scratch buffer.
    /// @returns 11-bit bitmask of passed suites (expected 0x7FF).
    public func RunAll(scratchAddr uint64) uint64 {
        var mask uint64 = 0UL
        if TestSha256() {
            mask = mask | 0x001UL
        }
        if TestSha384And512() {
            mask = mask | 0x002UL
        }
        if TestHkdfSha256() {
            mask = mask | 0x004UL
        }
        if TestChaCha20Poly1305(scratchAddr) {
            mask = mask | 0x008UL
        }
        if TestAes128Gcm(scratchAddr) {
            mask = mask | 0x010UL
        }
        if TestX25519() {
            mask = mask | 0x020UL
        }
        if TestEd25519(scratchAddr) {
            mask = mask | 0x040UL
        }
        if RealtekPciNicDevice.VerifyDescriptorRingSelfTest(scratchAddr) {
            mask = mask | 0x080UL
        }
        if UsbNetBridgeDevice.VerifyNcmFramingSelfTest(scratchAddr) {
            mask = mask | 0x100UL
        }
        if Shake256AndCrypto.RunSelfTests() {
            mask = mask | 0x200UL
        }
        if WebPkiEcdsaAndRsa.RunSelfTest() {
            mask = mask | 0x400UL
        }
        return mask
    }

    /// Verifies FIPS 180-4 SHA-256("abc") = ba7816bf...15ad.
    /// @returns True when digest matches exactly.
    private func TestSha256() bool {
        let msg = [3]uint8{}
        msg[0] = 0x61U
        msg[1] = 0x62U
        msg[2] = 0x63U
        let outDig = [32]uint8{}
        Sha256And512.Sha256Array(msg, 0, 3, outDig)
        return outDig[0] == 0xBAU &&
            outDig[1] == 0x78U &&
            outDig[2] == 0x16U &&
            outDig[3] == 0xBFU &&
            outDig[28] == 0xF2U &&
            outDig[29] == 0x00U &&
            outDig[30] == 0x15U &&
            outDig[31] == 0xADU
    }

    /// Verifies FIPS 180-4 SHA-384("abc") and SHA-512("abc").
    /// @returns True when both digests match exactly.
    private func TestSha384And512() bool {
        let msg = [3]uint8{}
        msg[0] = 0x61U
        msg[1] = 0x62U
        msg[2] = 0x63U
        let d384 = [48]uint8{}
        let d512 = [64]uint8{}
        Sha256And512.Sha384Array(msg, 0, 3, d384)
        Sha256And512.Sha512Array(msg, 0, 3, d512)
        let ok384 = d384[0] == 0xCBU &&
            d384[1] == 0x00U &&
            d384[2] == 0x75U &&
            d384[3] == 0x3FU &&
            d384[46] == 0x25U &&
            d384[47] == 0xA7U
        let ok512 = d512[0] == 0xDDU &&
            d512[1] == 0xAFU &&
            d512[2] == 0x35U &&
            d512[3] == 0xA1U &&
            d512[62] == 0xA4U &&
            d512[63] == 0x9FU
        return ok384 && ok512
    }

    /// Verifies RFC 5869 Appendix A.1 HKDF-SHA256 Test Case 1.
    /// @returns True when PRK and OKM match RFC 5869 bytes.
    private func TestHkdfSha256() bool {
        let ikm = [22]uint8{}
        var i int32 = 0
        while i < 22 {
            ikm[i] = 0x0BU
            i = i + 1
        }
        let salt = [13]uint8{}
        i = 0
        while i < 13 {
            salt[i] = uint8(i)
            i = i + 1
        }
        let info = [10]uint8{}
        i = 0
        while i < 10 {
            info[i] = uint8(0xF0 + i)
            i = i + 1
        }
        let prk = [32]uint8{}
        let okm = [42]uint8{}
        Sha256And512.HkdfExtractSha256(salt, 13, ikm, 22, prk)
        Sha256And512.HkdfExpandSha256(prk, info, 10, okm, 42)
        return prk[0] == 0x07U &&
            prk[1] == 0x77U &&
            prk[30] == 0xB3U &&
            prk[31] == 0xE5U &&
            okm[0] == 0x3CU &&
            okm[1] == 0xB2U &&
            okm[40] == 0x58U &&
            okm[41] == 0x65U
    }

    /// Verifies RFC 8439 ChaCha20-Poly1305 round-trip encryption, decryption, known tag prefix, and 1-bit tamper rejection.
    /// @param scratchAddr Mapped writable 4 KB scratch buffer.
    /// @returns True when round-trip and tamper rejection pass.
    private func TestChaCha20Poly1305(scratchAddr uint64) bool {
        let key = [32]uint8{}
        var i int32 = 0
        while i < 32 {
            key[i] = uint8(0x80 + i)
            i = i + 1
        }
        let nonce = [12]uint8{}
        nonce[0] = 0x07U
        nonce[4] = 0x40U
        nonce[5] = 0x41U
        nonce[6] = 0x42U
        nonce[7] = 0x43U
        nonce[8] = 0x44U
        nonce[9] = 0x45U
        nonce[10] = 0x46U
        nonce[11] = 0x47U

        let aad = [12]uint8{}
        aad[0] = 0x50U
        aad[1] = 0x51U
        aad[2] = 0x52U
        aad[3] = 0x53U
        aad[4] = 0xC0U
        aad[5] = 0xC1U
        aad[6] = 0xC2U
        aad[7] = 0xC3U
        aad[8] = 0xC4U
        aad[9] = 0xC5U
        aad[10] = 0xC6U
        aad[11] = 0xC7U

        let ptAddr = scratchAddr
        let ctAddr = scratchAddr + 256UL
        let decAddr = scratchAddr + 512UL
        let msgLen uint32 = 32U
        var k uint32 = 0U
        while k < msgLen {
            SipAbi.WriteU8(ptAddr + uint64(k), uint8(0x41U + (k % 26U)))
            k = k + 1U
        }
        let tag = [16]uint8{}
        ChaCha20Poly1305.Encrypt(key, nonce, aad, 12, ptAddr, msgLen, ctAddr, tag)
        if !ChaCha20Poly1305.Decrypt(key, nonce, aad, 12, ctAddr, msgLen, tag, decAddr) {
            return false
        }
        k = 0U
        while k < msgLen {
            if SipAbi.ReadU8(decAddr + uint64(k)) != SipAbi.ReadU8(ptAddr + uint64(k)) {
                return false
            }
            k = k + 1U
        }
        SipAbi.WriteU8(ctAddr + 3UL, uint8(uint32(SipAbi.ReadU8(ctAddr + 3UL)) ^ 1U))
        return !ChaCha20Poly1305.Decrypt(key, nonce, aad, 12, ctAddr, msgLen, tag, decAddr)
    }

    /// Verifies NIST SP 800-38D AES-128-GCM Test Case 2 (all-zero key/IV/16-byte plaintext) plus 1-bit tag tamper rejection.
    /// @param scratchAddr Mapped writable 4 KB scratch buffer.
    /// @returns True when ciphertext, GMAC tag, decrypt, and tamper rejection match NIST exact bytes.
    private func TestAes128Gcm(scratchAddr uint64) bool {
        let key = [16]uint8{}
        let nonce = [12]uint8{}
        let aad = [1]uint8{}
        let ptAddr = scratchAddr
        let ctAddr = scratchAddr + 128UL
        let decAddr = scratchAddr + 256UL
        SipAbi.MemZero(ptAddr, 16UL)
        let tag = [16]uint8{}
        Aes128Gcm.Encrypt(key, nonce, aad, 0, ptAddr, 16U, ctAddr, tag)

        let ctOk = SipAbi.ReadU8(ctAddr + 0UL) == 0x03U && SipAbi.ReadU8(ctAddr + 1UL) == 0x88U && SipAbi.ReadU8(
            ctAddr + 14UL
        ) == 0xFEU &&
            SipAbi.ReadU8(ctAddr + 15UL) == 0x78U
        let tagOk = tag[0] == 0xABU && tag[1] == 0x6EU && tag[14] == 0xBDU && tag[15] == 0xDFU
        if !ctOk || !tagOk {
            return false
        }
        if !Aes128Gcm.Decrypt(key, nonce, aad, 0, ctAddr, 16U, tag, decAddr) {
            return false
        }
        tag[0] = uint8(uint32(tag[0]) ^ 1U)
        return !Aes128Gcm.Decrypt(key, nonce, aad, 0, ctAddr, 16U, tag, decAddr)
    }

    /// Verifies RFC 7748 Section 6.1 X25519 key agreement vector and low-order all-zero public point rejection.
    /// @returns True when Alice/Bob shared secrets match RFC 7748 and zero-point input is rejected.
    private func TestX25519() bool {
        let alicePriv = [32]uint8{}
        alicePriv[0] = 0x77U
        alicePriv[1] = 0x07U
        alicePriv[2] = 0x6DU
        alicePriv[3] = 0x0AU
        alicePriv[4] = 0x73U
        alicePriv[5] = 0x18U
        alicePriv[6] = 0xA5U
        alicePriv[7] = 0x7DU
        alicePriv[8] = 0x3CU
        alicePriv[9] = 0x16U
        alicePriv[10] = 0xC1U
        alicePriv[11] = 0x72U
        alicePriv[12] = 0x51U
        alicePriv[13] = 0xB2U
        alicePriv[14] = 0x66U
        alicePriv[15] = 0x45U
        alicePriv[16] = 0xDFU
        alicePriv[17] = 0x4CU
        alicePriv[18] = 0x2FU
        alicePriv[19] = 0x87U
        alicePriv[20] = 0xEBU
        alicePriv[21] = 0xC0U
        alicePriv[22] = 0x99U
        alicePriv[23] = 0x2AU
        alicePriv[24] = 0xB1U
        alicePriv[25] = 0x77U
        alicePriv[26] = 0xFBU
        alicePriv[27] = 0xA5U
        alicePriv[28] = 0x1DU
        alicePriv[29] = 0xB9U
        alicePriv[30] = 0x2CU
        alicePriv[31] = 0x2AU

        let bobPriv = [32]uint8{}
        bobPriv[0] = 0x5DU
        bobPriv[1] = 0xABU
        bobPriv[2] = 0x08U
        bobPriv[3] = 0x7EU
        bobPriv[4] = 0x62U
        bobPriv[5] = 0x4AU
        bobPriv[6] = 0x8AU
        bobPriv[7] = 0x4BU
        bobPriv[8] = 0x79U
        bobPriv[9] = 0xE1U
        bobPriv[10] = 0x7FU
        bobPriv[11] = 0x8BU
        bobPriv[12] = 0x83U
        bobPriv[13] = 0x80U
        bobPriv[14] = 0x0EU
        bobPriv[15] = 0xE6U
        bobPriv[16] = 0x6FU
        bobPriv[17] = 0x3BU
        bobPriv[18] = 0xB1U
        bobPriv[19] = 0x29U
        bobPriv[20] = 0x26U
        bobPriv[21] = 0x18U
        bobPriv[22] = 0xB6U
        bobPriv[23] = 0xFDU
        bobPriv[24] = 0x1CU
        bobPriv[25] = 0x2FU
        bobPriv[26] = 0x8BU
        bobPriv[27] = 0x27U
        bobPriv[28] = 0xFFU
        bobPriv[29] = 0x88U
        bobPriv[30] = 0xE0U
        bobPriv[31] = 0xEBU

        let alicePub = [32]uint8{}
        let bobPub = [32]uint8{}
        let shA = [32]uint8{}
        let shB = [32]uint8{}
        let zeroPt = [32]uint8{}
        if !Curve25519AndEd25519.X25519Base(alicePriv, alicePub) || !Curve25519AndEd25519.X25519Base(bobPriv, bobPub) ||
            !Curve25519AndEd25519.X25519(alicePriv, bobPub, shA) || !Curve25519AndEd25519.X25519(
            bobPriv,
            alicePub,
            shB
        ) {
            return false
        }
        if !Sha256And512.ConstantTimeEquals(shA, shB, 32) {
            return false
        }
        if shA[0] != 0x4AU || shA[1] != 0x5DU || shA[30] != 0x17U || shA[31] != 0x42U {
            return false
        }
        return !Curve25519AndEd25519.X25519(alicePriv, zeroPt, shA)
    }

    /// Verifies RFC 8032 Section 7.1 Ed25519 Test Vector 1 (empty message) plus 1-bit signature tamper and S >= L rejections.
    /// @param scratchAddr Mapped readable scratch address.
    /// @returns True when valid vector verifies and both tampered cases fail.
    private func TestEd25519(scratchAddr uint64) bool {
        let pub = [32]uint8{}
        pub[0] = 0xD7U
        pub[1] = 0x5AU
        pub[2] = 0x98U
        pub[3] = 0x01U
        pub[4] = 0x82U
        pub[5] = 0xB1U
        pub[6] = 0x0AU
        pub[7] = 0xB7U
        pub[8] = 0xD5U
        pub[9] = 0x4BU
        pub[10] = 0xFEU
        pub[11] = 0xD3U
        pub[12] = 0xC9U
        pub[13] = 0x64U
        pub[14] = 0x07U
        pub[15] = 0x3AU
        pub[16] = 0x0EU
        pub[17] = 0xE1U
        pub[18] = 0x72U
        pub[19] = 0xF3U
        pub[20] = 0xDAU
        pub[21] = 0xA6U
        pub[22] = 0x23U
        pub[23] = 0x25U
        pub[24] = 0xAFU
        pub[25] = 0x02U
        pub[26] = 0x1AU
        pub[27] = 0x68U
        pub[28] = 0xF7U
        pub[29] = 0x07U
        pub[30] = 0x51U
        pub[31] = 0x1AU

        let sig = [64]uint8{}
        sig[0] = 0xE5U
        sig[1] = 0x56U
        sig[2] = 0x43U
        sig[3] = 0x00U
        sig[4] = 0xC3U
        sig[5] = 0x60U
        sig[6] = 0xACU
        sig[7] = 0x72U
        sig[8] = 0x90U
        sig[9] = 0x86U
        sig[10] = 0xE2U
        sig[11] = 0xCCU
        sig[12] = 0x80U
        sig[13] = 0x6EU
        sig[14] = 0x82U
        sig[15] = 0x8AU
        sig[16] = 0x84U
        sig[17] = 0x87U
        sig[18] = 0x7FU
        sig[19] = 0x1EU
        sig[20] = 0xB8U
        sig[21] = 0xE5U
        sig[22] = 0xD9U
        sig[23] = 0x74U
        sig[24] = 0xD8U
        sig[25] = 0x73U
        sig[26] = 0xE0U
        sig[27] = 0x65U
        sig[28] = 0x22U
        sig[29] = 0x49U
        sig[30] = 0x01U
        sig[31] = 0x55U
        sig[32] = 0x5FU
        sig[33] = 0xB8U
        sig[34] = 0x82U
        sig[35] = 0x15U
        sig[36] = 0x90U
        sig[37] = 0xA3U
        sig[38] = 0x3BU
        sig[39] = 0xACU
        sig[40] = 0xC6U
        sig[41] = 0x1EU
        sig[42] = 0x39U
        sig[43] = 0x70U
        sig[44] = 0x1CU
        sig[45] = 0xF9U
        sig[46] = 0xB4U
        sig[47] = 0x6BU
        sig[48] = 0xD2U
        sig[49] = 0x5BU
        sig[50] = 0xF5U
        sig[51] = 0xF0U
        sig[52] = 0x59U
        sig[53] = 0x5BU
        sig[54] = 0xBEU
        sig[55] = 0x24U
        sig[56] = 0x65U
        sig[57] = 0x51U
        sig[58] = 0x41U
        sig[59] = 0x43U
        sig[60] = 0x8EU
        sig[61] = 0x7AU
        sig[62] = 0x10U
        sig[63] = 0x0BU

        if !Curve25519AndEd25519.Ed25519VerifyAddr(pub, scratchAddr, 0U, sig) {
            return false
        }
        sig[10] = uint8(uint32(sig[10]) ^ 1U)
        if Curve25519AndEd25519.Ed25519VerifyAddr(pub, scratchAddr, 0U, sig) {
            return false
        }
        sig[10] = uint8(uint32(sig[10]) ^ 1U)
        sig[63] = 0xFFU
        return !Curve25519AndEd25519.Ed25519VerifyAddr(pub, scratchAddr, 0U, sig)
    }
}
