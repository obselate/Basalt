package Basalt.Sip.Network

import Basalt.Sip.Common

/// Pure-G# FIPS 197 AES-128 and NIST SP 800-38D AES-128-GCM AEAD implementation for TLS_AES_128_GCM_SHA256 (0x1301).
public shared class Aes128Gcm {
    /// FIPS 197 AES S-box lookup table generated algebraically over GF(2^8).
    private var _sbox[]uint8 = [256]uint8{}

    /// True once <see cref="_sbox"/> has been computed.
    private var _sboxReady bool = false

    /// Expanded AES-128 round keys (11 rounds x 16 bytes = 176 bytes).
    private var _rk[]uint8 = [176]uint8{}

    /// Reusable 16-byte AES block state buffer.
    private var _st[]uint8 = [16]uint8{}

    /// Reusable 16-byte MixColumns temporary column buffer.
    private var _tmp[]uint8 = [16]uint8{}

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

    /// Computes the exact FIPS 197 AES S-box over GF(2^8) with irreducible polynomial x^8 + x^4 + x^3 + x + 1.
    public func EnsureTables() void {
        if _sboxReady {
            return
        }
        _sbox[0] = 0x63U
        var p uint32 = 1U
        var q uint32 = 1U
        var step int32 = 0
        while step < 255 {
            p = p ^ (p << 1) ^ (
                if (p & 0x80U) != 0U {
                    0x1BU
                } else {
                    0U
                }
            )
            p = p & 0xFFU
            q = q ^ (q << 1)
            q = q ^ (q << 2)
            q = q ^ (q << 4)
            q = q ^ (
                if (q & 0x80U) != 0U {
                    0x09U
                } else {
                    0U
                }
            )
            q = q & 0xFFU
            let xformed = q ^ Rotl8(q, 1) ^ Rotl8(q, 2) ^ Rotl8(q, 3) ^ Rotl8(q, 4) ^ 0x63U
            _sbox[int32(p)] = uint8(xformed & 0xFFU)
            step = step + 1
        }
        _sboxReady = true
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
        ExpandKey128(key)
        InitGcmContext(nonce)
        RunGctr(ptAddr, ctAddr, ptLen)
        ComputeGcmTag(aad, aadLen, ctAddr, ptLen, tagOut)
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
        ExpandKey128(key)
        InitGcmContext(nonce)
        ComputeGcmTag(aad, aadLen, ctAddr, ctLen, _calcTag)
        if !Sha256And512.ConstantTimeEquals(_calcTag, expectedTag, 16) {
            if ctLen > 0U {
                SipAbi.MemZero(ptAddr, uint64(ctLen))
            }
            return false
        }
        RunGctr(ctAddr, ptAddr, ctLen)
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

    /// Expands a 16-byte AES-128 key into 176 bytes of round keys in <see cref="_rk"/>.
    /// @param key 16-byte AES-128 key.
    private func ExpandKey128(key[]uint8) void {
        var i int32 = 0
        while i < 16 {
            _rk[i] = key[i]
            i = i + 1
        }
        var rcon uint32 = 1U
        var bytes int32 = 16
        while bytes < 176 {
            var t0 = _rk[bytes - 4]
            var t1 = _rk[bytes - 3]
            var t2 = _rk[bytes - 2]
            var t3 = _rk[bytes - 1]
            if (bytes % 16) == 0 {
                let s0 = _sbox[int32(t1)]
                let s1 = _sbox[int32(t2)]
                let s2 = _sbox[int32(t3)]
                let s3 = _sbox[int32(t0)]
                t0 = uint8(uint32(s0) ^ rcon)
                t1 = s1
                t2 = s2
                t3 = s3
                rcon = Xtime(rcon)
            }
            _rk[bytes + 0] = uint8(uint32(_rk[bytes - 16]) ^ uint32(t0))
            _rk[bytes + 1] = uint8(uint32(_rk[bytes - 15]) ^ uint32(t1))
            _rk[bytes + 2] = uint8(uint32(_rk[bytes - 14]) ^ uint32(t2))
            _rk[bytes + 3] = uint8(uint32(_rk[bytes - 13]) ^ uint32(t3))
            bytes = bytes + 4
        }
    }

    /// Encrypts one 16-byte block <paramref name="inBlk"/> into <paramref name="outBlk"/> using the expanded AES-128 round keys.
    /// @param inBlk 16-byte input block.
    /// @param outBlk 16-byte output block (may alias <paramref name="inBlk"/>).
    private func EncryptBlock(inBlk[]uint8, outBlk[]uint8) void {
        var i int32 = 0
        while i < 16 {
            _st[i] = uint8(uint32(inBlk[i]) ^ uint32(_rk[i]))
            i = i + 1
        }

        var round int32 = 1
        while round <= 10 {
            i = 0
            while i < 16 {
                _st[i] = _sbox[int32(_st[i])]
                i = i + 1
            }

            let t1 = _st[1]
            _st[1] = _st[5]
            _st[5] = _st[9]
            _st[9] = _st[13]
            _st[13] = t1

            let t2 = _st[2]
            let t6 = _st[6]
            _st[2] = _st[10]
            _st[6] = _st[14]
            _st[10] = t2
            _st[14] = t6

            let t15 = _st[15]
            _st[15] = _st[11]
            _st[11] = _st[7]
            _st[7] = _st[3]
            _st[3] = t15

            if round < 10 {
                var c int32 = 0
                while c < 4 {
                    let p = c * 4
                    let a0 = uint32(_st[p + 0])
                    let a1 = uint32(_st[p + 1])
                    let a2 = uint32(_st[p + 2])
                    let a3 = uint32(_st[p + 3])
                    let all = a0 ^ a1 ^ a2 ^ a3
                    _tmp[p + 0] = uint8(a0 ^ all ^ Xtime(a0 ^ a1))
                    _tmp[p + 1] = uint8(a1 ^ all ^ Xtime(a1 ^ a2))
                    _tmp[p + 2] = uint8(a2 ^ all ^ Xtime(a2 ^ a3))
                    _tmp[p + 3] = uint8(a3 ^ all ^ Xtime(a3 ^ a0))
                    c = c + 1
                }
                i = 0
                while i < 16 {
                    _st[i] = _tmp[i]
                    i = i + 1
                }
            }

            let rkOff = round * 16
            i = 0
            while i < 16 {
                _st[i] = uint8(uint32(_st[i]) ^ uint32(_rk[rkOff + i]))
                i = i + 1
            }
            round = round + 1
        }

        i = 0
        while i < 16 {
            outBlk[i] = _st[i]
            i = i + 1
        }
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

    /// Multiplies an 8-bit element by x in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1.
    /// @param b Byte value in 0..255.
    /// @returns Product byte in 0..255.
    private func Xtime(b uint32) uint32 ->
    (
        (b << 1) ^ (
            if (b & 0x80U) != 0U {
                0x1BU
            } else {
                0U
            }
        )
    ) & 0xFFU

    /// Rotates an 8-bit value left by <paramref name="n"/> bits.
    /// @param v Byte value.
    /// @param n Shift count (1..7).
    /// @returns Rotated byte value.
    private func Rotl8(v uint32, n int32) uint32 ->
    ((v << n) | (v >> (8 - n))) & 0xFFU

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
