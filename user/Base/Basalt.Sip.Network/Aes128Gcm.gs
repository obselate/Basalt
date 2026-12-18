package Basalt.Sip.Network

import Basalt.Sip.Common

/// Constant-time FIPS 197 AES-128 and NIST SP 800-38D AES-128-GCM AEAD implementation with read-only CPU feature dispatch and immediate state zeroization for TLS_AES_128_GCM_SHA256 (0x1301).
public shared class Aes128Gcm {
    /// Expanded AES-128 round keys (11 rounds x 16 bytes = 176 bytes).
    private var _rk[]uint8 = [176]uint8{}

    /// Reusable 16-byte GHASH subkey H = AES(K, 0^128).
    private var _ghashH[]uint8 = [16]uint8{}

    /// Reusable 16-byte J0 initial counter block.
    private var _j0[]uint8 = [16]uint8{}

    /// Reusable 16-byte GCTR counter block.
    private var _ctr[]uint8 = [16]uint8{}

    /// Reusable 16-byte GCTR keystream output block.
    private var _ks[]uint8 = [16]uint8{}

    /// Reusable 16-byte E(K, J0) mask block.
    private var _ej0[]uint8 = [16]uint8{}

    /// Reusable 16-byte GHASH accumulator Y.
    private var _ghashY[]uint8 = [16]uint8{}

    /// Reusable 16-byte GHASH block staging buffer.
    private var _ghashBlk[]uint8 = [16]uint8{}

    /// Reusable 16-byte computed authentication tag.
    private var _calcTag[]uint8 = [16]uint8{}

    /// Ensures shared constant-time crypto tables are initialized without creating secret-indexed AES lookup tables.
    public func EnsureTables() void {
        Shake256AndCrypto.EnsureTables()
    }

    /// Immediately zeroes all AES-128-GCM round keys, GHASH subkeys, keystream blocks, and volatile vector registers.
    private func ZeroWorkingState() void {
        Shake256AndCrypto.ZeroBytes(_rk, 0, 176)
        Shake256AndCrypto.ZeroBytes(_ghashH, 0, 16)
        Shake256AndCrypto.ZeroBytes(_j0, 0, 16)
        Shake256AndCrypto.ZeroBytes(_ctr, 0, 16)
        Shake256AndCrypto.ZeroBytes(_ks, 0, 16)
        Shake256AndCrypto.ZeroBytes(_ej0, 0, 16)
        Shake256AndCrypto.ZeroBytes(_ghashY, 0, 16)
        Shake256AndCrypto.ZeroBytes(_ghashBlk, 0, 16)
        Shake256AndCrypto.ZeroBytes(_calcTag, 0, 16)
        SipAbi.ZeroVectorRegs(HardwareCsprng.CpuFeatureFlags)
    }

    /// Encrypts <paramref name="ptLen"/> bytes at <paramref name="ptAddr"/> using AES-128-GCM and writes the 16-byte GMAC tag to <paramref name="tagOut"/>.
    /// @param key 16-byte AES-128 key.
    /// @param nonce 12-byte GCM IV/nonce.
    /// @param aad Additional authenticated data array.
    /// @param aadLen Exact byte length of <paramref name="aad"/>.
    /// @param ptAddr Mapped readable virtual address of plaintext bytes.
    /// @param ptLen Exact byte length of plaintext.
    /// @param ctAddr Mapped writable virtual address for ciphertext.
    /// @param tagOut 16-byte destination array for authentication tag.
    public func Encrypt(
        key[]uint8,
        nonce[]uint8,
        aad[]uint8,
        aadLen int32,
        ptAddr uint64,
        ptLen uint32,
        ctAddr uint64,
        tagOut[]uint8
    ) void {
        EnsureTables()
        Shake256AndCrypto.ExpandAes128KeyCt(key, _rk)
        InitGcmContext(nonce)
        RunGctr(ptAddr, ctAddr, ptLen)
        ComputeGcmTag(aad, aadLen, ctAddr, ptLen, tagOut)
        ZeroWorkingState()
    }

    /// Authenticates and decrypts <paramref name="ctLen"/> ciphertext bytes at <paramref name="ctAddr"/> using AES-128-GCM, zeroing <paramref name="ptAddr"/> on tag failure.
    /// @param key 16-byte AES-128 key.
    /// @param nonce 12-byte GCM IV/nonce.
    /// @param aad Additional authenticated data array.
    /// @param aadLen Exact byte length of <paramref name="aad"/>.
    /// @param ctAddr Mapped readable virtual address of ciphertext bytes.
    /// @param ctLen Exact byte length of ciphertext.
    /// @param expectedTag 16-byte received authentication tag.
    /// @param ptAddr Mapped writable virtual address for decrypted plaintext.
    /// @returns True when the GCM authentication tag verified in constant time.
    public func Decrypt(
        key[]uint8,
        nonce[]uint8,
        aad[]uint8,
        aadLen int32,
        ctAddr uint64,
        ctLen uint32,
        expectedTag[]uint8,
        ptAddr uint64
    ) bool {
        EnsureTables()
        Shake256AndCrypto.ExpandAes128KeyCt(key, _rk)
        InitGcmContext(nonce)
        ComputeGcmTag(aad, aadLen, ctAddr, ctLen, _calcTag)
        if !Sha256And512.ConstantTimeEquals(_calcTag, expectedTag, 16) {
            if ctLen > 0U {
                SipAbi.MemZero(ptAddr, uint64(ctLen))
            }
            ZeroWorkingState()
            return false
        }
        RunGctr(ctAddr, ptAddr, ctLen)
        ZeroWorkingState()
        return true
    }

    /// Computes H = E(K, 0), J0 = nonce || 1, and E(K, J0) for the active AES-128 key and 12-byte nonce.
    /// @param nonce 12-byte GCM nonce.
    private func InitGcmContext(nonce[]uint8) void {
        var i int32 = 0
        while i < 16 {
            _ghashH[i] = 0U
            i = i + 1
        }
        EncryptBlock(_ghashH, _ghashH)

        i = 0
        while i < 12 {
            _j0[i] = nonce[i]
            _ctr[i] = nonce[i]
            i = i + 1
        }
        _j0[12] = 0U
        _j0[13] = 0U
        _j0[14] = 0U
        _j0[15] = 1U
        EncryptBlock(_j0, _ej0)

        _ctr[12] = 0U
        _ctr[13] = 0U
        _ctr[14] = 0U
        _ctr[15] = 2U
    }

    /// Runs NIST SP 800-38D GCTR mode XORing <paramref name="len"/> bytes from <paramref name="srcAddr"/> into <paramref name="dstAddr"/>.
    /// @param srcAddr Source mapped virtual address.
    /// @param dstAddr Destination mapped virtual address.
    /// @param len Exact byte length.
    private func RunGctr(srcAddr uint64, dstAddr uint64, len uint32) void {
        var off uint32 = 0U
        while off < len {
            EncryptBlock(_ctr, _ks)
            IncrementCtr32(_ctr)
            let chunk = if (len - off) < 16U {
                len - off
            } else {
                16U
            }
            var j uint32 = 0U
            while j < chunk {
                let b = SipAbi.ReadU8(srcAddr + uint64(off + j))
                SipAbi.WriteU8(dstAddr + uint64(off + j), uint8(uint32(b) ^ uint32(_ks[int32(j)])))
                j = j + 1U
            }
            off = off + chunk
        }
    }

    /// Computes the 16-byte AES-GCM authentication tag over AAD and ciphertext bytes.
    /// @param aad Additional authenticated data array.
    /// @param aadLen Exact AAD byte length.
    /// @param ctAddr Mapped virtual address of ciphertext bytes.
    /// @param ctLen Exact ciphertext byte length.
    /// @param tagOut 16-byte output array.
    private func ComputeGcmTag(aad[]uint8, aadLen int32, ctAddr uint64, ctLen uint32, tagOut[]uint8) void {
        var i int32 = 0
        while i < 16 {
            _ghashY[i] = 0U
            i = i + 1
        }

        var aPos int32 = 0
        while aPos < aadLen {
            let chunk = if (aadLen - aPos) < 16 {
                aadLen - aPos
            } else {
                16
            }
            i = 0
            while i < 16 {
                _ghashBlk[i] = if i < chunk {
                    aad[aPos + i]
                } else {
                    0U
                }
                i = i + 1
            }
            GhashUpdate(_ghashBlk)
            aPos = aPos + chunk
        }

        var cPos uint32 = 0U
        while cPos < ctLen {
            let chunk = if (ctLen - cPos) < 16U {
                ctLen - cPos
            } else {
                16U
            }
            var j uint32 = 0U
            while j < 16U {
                _ghashBlk[int32(j)] = if j < chunk {
                    SipAbi.ReadU8(ctAddr + uint64(cPos + j))
                } else {
                    0U
                }
                j = j + 1U
            }
            GhashUpdate(_ghashBlk)
            cPos = cPos + chunk
        }

        let aadBits = uint64(aadLen) * 8UL
        let ctBits = uint64(ctLen) * 8UL
        WriteBe64Array(_ghashBlk, 0, aadBits)
        WriteBe64Array(_ghashBlk, 8, ctBits)
        GhashUpdate(_ghashBlk)

        i = 0
        while i < 16 {
            tagOut[i] = uint8(uint32(_ghashY[i]) ^ uint32(_ej0[i]))
            i = i + 1
        }
    }

    /// XORs one 16-byte block into <see cref="_ghashY"/> and multiplies by H in GF(2^128).
    /// @param blk 16-byte block to fold into GHASH.
    private func GhashUpdate(blk[]uint8) void {
        var i int32 = 0
        while i < 16 {
            _ghashY[i] = uint8(uint32(_ghashY[i]) ^ uint32(blk[i]))
            i = i + 1
        }
        var zHi uint64 = 0UL
        var zLo uint64 = 0UL
        var vHi = LoadBe64Array(_ghashH, 0)
        var vLo = LoadBe64Array(_ghashH, 8)
        let xHi = LoadBe64Array(_ghashY, 0)
        let xLo = LoadBe64Array(_ghashY, 8)

        var bit int32 = 0
        while bit < 128 {
            let xBit = if bit < 64 {
                (xHi >> (63 - bit)) & 1UL
            } else {
                (xLo >> (127 - bit)) & 1UL
            }
            let zMask = 0UL - xBit
            zHi = zHi ^ (vHi & zMask)
            zLo = zLo ^ (vLo & zMask)

            let lsb = vLo & 1UL
            vLo = (vLo >> 1) | (vHi << 63)
            vHi = vHi >> 1
            let rMask = 0UL - lsb
            vHi = vHi ^ (0xE100000000000000UL & rMask)
            bit = bit + 1
        }

        WriteBe64Array(_ghashY, 0, zHi)
        WriteBe64Array(_ghashY, 8, zLo)
    }

    /// Encrypts one 16-byte block <paramref name="inBlk"/> into <paramref name="outBlk"/> via read-only CPU-feature-dispatched hardware AES or constant-time software AES.
    /// @param inBlk 16-byte input block.
    /// @param outBlk 16-byte output block (may alias <paramref name="inBlk"/>).
    private func EncryptBlock(inBlk[]uint8, outBlk[]uint8) void {
        Shake256AndCrypto.Aes128EncryptBlock(HardwareCsprng.CpuFeatureFlags, _rk, inBlk, outBlk)
    }

    /// Increments the 32-bit big-endian counter in bytes 12..15 of a 16-byte GCM counter block.
    /// @param ctr 16-byte counter block.
    private func IncrementCtr32(ctr[]uint8) void {
        let v = ((uint32(ctr[12]) << 24) | (uint32(ctr[13]) << 16) | (uint32(ctr[14]) << 8) | uint32(ctr[15])) + 1U
        ctr[12] = uint8((v >> 24) & 0xFFU)
        ctr[13] = uint8((v >> 16) & 0xFFU)
        ctr[14] = uint8((v >> 8) & 0xFFU)
        ctr[15] = uint8(v & 0xFFU)
    }

    /// Reads a 64-bit big-endian integer from <paramref name="buf"/> at <paramref name="off"/>.
    /// @param buf Source byte array.
    /// @param off Byte offset.
    /// @returns 64-bit integer value.
    private func LoadBe64Array(buf[]uint8, off int32) uint64 ->
    (uint64(buf[off + 0]) << 56) |
    (uint64(buf[off + 1]) << 48) |
    (uint64(buf[off + 2]) << 40) |
    (uint64(buf[off + 3]) << 32) |
    (uint64(buf[off + 4]) << 24) |
    (uint64(buf[off + 5]) << 16) |
    (uint64(buf[off + 6]) << 8) |
    uint64(buf[off + 7])

    /// Writes a 64-bit big-endian integer into <paramref name="buf"/> at <paramref name="off"/>.
    /// @param buf Destination byte array.
    /// @param off Byte offset.
    /// @param val 64-bit integer value.
    private func WriteBe64Array(buf[]uint8, off int32, val uint64) void {
        buf[off + 0] = uint8((val >> 56) & 0xFFUL)
        buf[off + 1] = uint8((val >> 48) & 0xFFUL)
        buf[off + 2] = uint8((val >> 40) & 0xFFUL)
        buf[off + 3] = uint8((val >> 32) & 0xFFUL)
        buf[off + 4] = uint8((val >> 24) & 0xFFUL)
        buf[off + 5] = uint8((val >> 16) & 0xFFUL)
        buf[off + 6] = uint8((val >> 8) & 0xFFUL)
        buf[off + 7] = uint8(val & 0xFFUL)
    }
}
