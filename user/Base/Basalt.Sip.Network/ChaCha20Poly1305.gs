package Basalt.Sip.Network

import Basalt.Sip.Common

/// RFC 8439 ChaCha20-Poly1305 AEAD implementation using constant-time 26-bit radix Poly1305 arithmetic.
/// Poly1305 follows poly1305-donna (public domain). See THIRD-PARTY-NOTICES.txt.
public shared class ChaCha20Poly1305 {
    /// Reusable 16-word ChaCha20 working state.
    private var _state[]uint32 = [16]uint32{}

    /// Reusable 16-word ChaCha20 initial state.
    private var _init[]uint32 = [16]uint32{}

    /// Reusable 64-byte ChaCha20 keystream block.
    private var _block[]uint8 = [64]uint8{}

    /// Reusable 32-byte Poly1305 one-time key.
    private var _polyKey[]uint8 = [32]uint8{}

    /// Reusable 16-byte computed Poly1305 authentication tag.
    private var _calcTag[]uint8 = [16]uint8{}

    /// Reusable 16-byte Poly1305 block staging buffer.
    private var _polyBuf[]uint8 = [16]uint8{}

    /// Encrypts <paramref name="ptLen"/> bytes at <paramref name="ptAddr"/> into <paramref name="ctAddr"/> and writes the 16-byte Poly1305 tag to <paramref name="tagOut"/>.
    /// @param key 32-byte symmetric key.
    /// @param nonce 12-byte RFC 8439 nonce.
    /// @param aad Additional authenticated data byte array.
    /// @param aadLen Exact byte length of <paramref name="aad"/>.
    /// @param ptAddr Mapped readable virtual address of plaintext bytes.
    /// @param ptLen Exact byte length of plaintext.
    /// @param ctAddr Mapped writable virtual address for ciphertext (may alias <paramref name="ptAddr"/>).
    /// @param tagOut 16-byte destination array for the authentication tag.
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
        ChaChaBlock(key, 0U, nonce)
        var i int32 = 0
        while i < 32 {
            _polyKey[i] = _block[i]
            i = i + 1
        }
        XorKeystream(key, 1U, nonce, ptAddr, ctAddr, ptLen)
        ComputeAeadTag(_polyKey, aad, aadLen, ctAddr, ptLen, tagOut)
    }

    /// Authenticates and decrypts <paramref name="ctLen"/> ciphertext bytes at <paramref name="ctAddr"/> into <paramref name="ptAddr"/>, zeroing <paramref name="ptAddr"/> on tag mismatch.
    /// @param key 32-byte symmetric key.
    /// @param nonce 12-byte RFC 8439 nonce.
    /// @param aad Additional authenticated data byte array.
    /// @param aadLen Exact byte length of <paramref name="aad"/>.
    /// @param ctAddr Mapped readable virtual address of ciphertext bytes.
    /// @param ctLen Exact byte length of ciphertext.
    /// @param expectedTag 16-byte received authentication tag.
    /// @param ptAddr Mapped writable virtual address for decrypted plaintext.
    /// @returns True when the Poly1305 authentication tag verified in constant time.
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
        ChaChaBlock(key, 0U, nonce)
        var i int32 = 0
        while i < 32 {
            _polyKey[i] = _block[i]
            i = i + 1
        }
        ComputeAeadTag(_polyKey, aad, aadLen, ctAddr, ctLen, _calcTag)
        if !Sha256And512.ConstantTimeEquals(_calcTag, expectedTag, 16) {
            if ctLen > 0U {
                SipAbi.MemZero(ptAddr, uint64(ctLen))
            }
            return false
        }
        XorKeystream(key, 1U, nonce, ctAddr, ptAddr, ctLen)
        return true
    }

    /// XORs <paramref name="len"/> bytes from <paramref name="srcAddr"/> into <paramref name="dstAddr"/> with the ChaCha20 keystream starting at <paramref name="initCounter"/>.
    /// @param key 32-byte symmetric key.
    /// @param initCounter Initial 32-bit block counter (1 for RFC 8439 AEAD).
    /// @param nonce 12-byte nonce.
    /// @param srcAddr Source mapped virtual address.
    /// @param dstAddr Destination mapped virtual address.
    /// @param len Exact byte length.
    private func XorKeystream(
        key[]uint8,
        initCounter uint32,
        nonce[]uint8,
        srcAddr uint64,
        dstAddr uint64,
        len uint32
    ) void {
        var ctr = initCounter
        var off uint32 = 0U
        while off < len {
            ChaChaBlock(key, ctr, nonce)
            ctr = ctr + 1U
            let chunk = if (len - off) < 64U {
                len - off
            } else {
                64U
            }
            var j uint32 = 0U
            while j < chunk {
                let b = SipAbi.ReadU8(srcAddr + uint64(off + j))
                SipAbi.WriteU8(dstAddr + uint64(off + j), uint8(uint32(b) ^ uint32(_block[int32(j)])))
                j = j + 1U
            }
            off = off + chunk
        }
    }

    /// Generates one 64-byte ChaCha20 block into <see cref="_block"/>.
    /// @param key 32-byte key.
    /// @param counter 32-bit block counter.
    /// @param nonce 12-byte nonce.
    private func ChaChaBlock(key[]uint8, counter uint32, nonce[]uint8) void {
        _init[0] = 0x61707865U
        _init[1] = 0x3320646EU
        _init[2] = 0x79622D32U
        _init[3] = 0x6B206574U
        var i int32 = 0
        while i < 8 {
            _init[4 + i] = LoadLe32Array(key, i * 4)
            i = i + 1
        }
        _init[12] = counter
        _init[13] = LoadLe32Array(nonce, 0)
        _init[14] = LoadLe32Array(nonce, 4)
        _init[15] = LoadLe32Array(nonce, 8)

        i = 0
        while i < 16 {
            _state[i] = _init[i]
            i = i + 1
        }

        var round int32 = 0
        while round < 10 {
            QuarterRound(0, 4, 8, 12)
            QuarterRound(1, 5, 9, 13)
            QuarterRound(2, 6, 10, 14)
            QuarterRound(3, 7, 11, 15)
            QuarterRound(0, 5, 10, 15)
            QuarterRound(1, 6, 11, 12)
            QuarterRound(2, 7, 8, 13)
            QuarterRound(3, 4, 9, 14)
            round = round + 1
        }

        i = 0
        while i < 16 {
            let v = _state[i] + _init[i]
            _block[i * 4 + 0] = uint8(v & 0xFFU)
            _block[i * 4 + 1] = uint8((v >> 8) & 0xFFU)
            _block[i * 4 + 2] = uint8((v >> 16) & 0xFFU)
            _block[i * 4 + 3] = uint8((v >> 24) & 0xFFU)
            i = i + 1
        }
    }

    /// Executes one RFC 8439 ChaCha20 quarter round on four state indices.
    /// @param a First state index.
    /// @param b Second state index.
    /// @param c Third state index.
    /// @param d Fourth state index.
    private func QuarterRound(a int32, b int32, c int32, d int32) void {
        var sa = _state[a]
        var sb = _state[b]
        var sc = _state[c]
        var sd = _state[d]
        sa = sa + sb
        sd = Rotl32(sd ^ sa, 16)
        sc = sc + sd
        sb = Rotl32(sb ^ sc, 12)
        sa = sa + sb
        sd = Rotl32(sd ^ sa, 8)
        sc = sc + sd
        sb = Rotl32(sb ^ sc, 7)
        _state[a] = sa
        _state[b] = sb
        _state[c] = sc
        _state[d] = sd
    }

    /// Computes the RFC 8439 Section 2.8 Poly1305 AEAD tag over AAD || pad16 || ciphertext || pad16 || le64(aadLen) || le64(ctLen).
    /// @param key32 32-byte one-time Poly1305 key (r || s).
    /// @param aad Additional authenticated data byte array.
    /// @param aadLen Exact byte length of AAD.
    /// @param ctAddr Mapped readable virtual address of ciphertext bytes.
    /// @param ctLen Exact byte length of ciphertext.
    /// @param tagOut 16-byte destination array.
    private func ComputeAeadTag(
        key32[]uint8,
        aad[]uint8,
        aadLen int32,
        ctAddr uint64,
        ctLen uint32,
        tagOut[]uint8
    ) void {
        let r0 = uint64(LoadLe32Array(key32, 0)) & 0x03FFFFFFUL
        let r1 = (uint64(LoadLe32Array(key32, 3)) >> 2) & 0x03FFFF03UL
        let r2 = (uint64(LoadLe32Array(key32, 6)) >> 4) & 0x03FFC0FFUL
        let r3 = (uint64(LoadLe32Array(key32, 9)) >> 6) & 0x03F03FFFUL
        let r4 = (uint64(LoadLe32Array(key32, 12)) >> 8) & 0x000FFFFFUL

        let s1 = r1 * 5UL
        let s2 = r2 * 5UL
        let s3 = r3 * 5UL
        let s4 = r4 * 5UL

        var h0 uint64 = 0UL
        var h1 uint64 = 0UL
        var h2 uint64 = 0UL
        var h3 uint64 = 0UL
        var h4 uint64 = 0UL

        var aPos int32 = 0
        while aPos < aadLen {
            let chunk = if (aadLen - aPos) < 16 {
                aadLen - aPos
            } else {
                16
            }
            var j int32 = 0
            while j < 16 {
                _polyBuf[j] = if j < chunk {
                    aad[aPos + j]
                } else {
                    0U
                }
                j = j + 1
            }
            Poly1305Block(_polyBuf, r0, r1, r2, r3, r4, s1, s2, s3, s4, ref h0, ref h1, ref h2, ref h3, ref h4)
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
                _polyBuf[int32(j)] = if j < chunk {
                    SipAbi.ReadU8(ctAddr + uint64(cPos + j))
                } else {
                    0U
                }
                j = j + 1U
            }
            Poly1305Block(_polyBuf, r0, r1, r2, r3, r4, s1, s2, s3, s4, ref h0, ref h1, ref h2, ref h3, ref h4)
            cPos = cPos + chunk
        }

        WriteLe64Array(_polyBuf, 0, uint64(aadLen))
        WriteLe64Array(_polyBuf, 8, uint64(ctLen))
        Poly1305Block(_polyBuf, r0, r1, r2, r3, r4, s1, s2, s3, s4, ref h0, ref h1, ref h2, ref h3, ref h4)

        var c = h1 >> 26
        h1 = h1 & 0x03FFFFFFUL
        h2 = h2 + c
        c = h2 >> 26
        h2 = h2 & 0x03FFFFFFUL
        h3 = h3 + c
        c = h3 >> 26
        h3 = h3 & 0x03FFFFFFUL
        h4 = h4 + c
        c = h4 >> 26
        h4 = h4 & 0x03FFFFFFUL
        h0 = h0 + (c * 5UL)
        c = h0 >> 26
        h0 = h0 & 0x03FFFFFFUL
        h1 = h1 + c

        var g0 = h0 + 5UL
        c = g0 >> 26
        g0 = g0 & 0x03FFFFFFUL
        var g1 = h1 + c
        c = g1 >> 26
        g1 = g1 & 0x03FFFFFFUL
        var g2 = h2 + c
        c = g2 >> 26
        g2 = g2 & 0x03FFFFFFUL
        var g3 = h3 + c
        c = g3 >> 26
        g3 = g3 & 0x03FFFFFFUL
        let g4 = (h4 + c) - (1UL << 26)

        var mask = (g4 >> 63) - 1UL
        g0 = g0 & mask
        g1 = g1 & mask
        g2 = g2 & mask
        g3 = g3 & mask
        let g4Masked = g4 & mask
        mask = ~mask
        h0 = (h0 & mask) | g0
        h1 = (h1 & mask) | g1
        h2 = (h2 & mask) | g2
        h3 = (h3 & mask) | g3
        h4 = (h4 & mask) | g4Masked

        let f0 = ((h0) | (h1 << 26)) & 0xFFFFFFFFUL
        let f1 = ((h1 >> 6) | (h2 << 20)) & 0xFFFFFFFFUL
        let f2 = ((h2 >> 12) | (h3 << 14)) & 0xFFFFFFFFUL
        let f3 = ((h3 >> 18) | (h4 << 8)) & 0xFFFFFFFFUL

        let t0 = f0 + uint64(LoadLe32Array(key32, 16))
        let t1 = f1 + uint64(LoadLe32Array(key32, 20)) + (t0 >> 32)
        let t2 = f2 + uint64(LoadLe32Array(key32, 24)) + (t1 >> 32)
        let t3 = f3 + uint64(LoadLe32Array(key32, 28)) + (t2 >> 32)

        WriteLe32Array(tagOut, 0, uint32(t0 & 0xFFFFFFFFUL))
        WriteLe32Array(tagOut, 4, uint32(t1 & 0xFFFFFFFFUL))
        WriteLe32Array(tagOut, 8, uint32(t2 & 0xFFFFFFFFUL))
        WriteLe32Array(tagOut, 12, uint32(t3 & 0xFFFFFFFFUL))
    }

    /// Processes one 16-byte padded Poly1305 message block with hibit = 2^128 in 5x26-bit limbs.
    /// @param blk 16-byte block buffer.
    /// @param r0 Clamped key limb 0.
    /// @param r1 Clamped key limb 1.
    /// @param r2 Clamped key limb 2.
    /// @param r3 Clamped key limb 3.
    /// @param r4 Clamped key limb 4.
    /// @param s1 Pre-multiplied 5*r1.
    /// @param s2 Pre-multiplied 5*r2.
    /// @param s3 Pre-multiplied 5*r3.
    /// @param s4 Pre-multiplied 5*r4.
    /// @param h0 Accumulator limb 0.
    /// @param h1 Accumulator limb 1.
    /// @param h2 Accumulator limb 2.
    /// @param h3 Accumulator limb 3.
    /// @param h4 Accumulator limb 4.
    private func Poly1305Block(
        blk[]uint8,
        r0 uint64,
        r1 uint64,
        r2 uint64,
        r3 uint64,
        r4 uint64,
        s1 uint64,
        s2 uint64,
        s3 uint64,
        s4 uint64,
        ref h0 uint64,
        ref h1 uint64,
        ref h2 uint64,
        ref h3 uint64,
        ref h4 uint64
    ) void {
        h0 = h0 + (uint64(LoadLe32Array(blk, 0)) & 0x03FFFFFFUL)
        h1 = h1 + ((uint64(LoadLe32Array(blk, 3)) >> 2) & 0x03FFFFFFUL)
        h2 = h2 + ((uint64(LoadLe32Array(blk, 6)) >> 4) & 0x03FFFFFFUL)
        h3 = h3 + ((uint64(LoadLe32Array(blk, 9)) >> 6) & 0x03FFFFFFUL)
        h4 = h4 + ((uint64(LoadLe32Array(blk, 12)) >> 8) | (1UL << 24))

        let d0 = (h0 * r0) + (h1 * s4) + (h2 * s3) + (h3 * s2) + (h4 * s1)
        var d1 = (h0 * r1) + (h1 * r0) + (h2 * s4) + (h3 * s3) + (h4 * s2)
        var d2 = (h0 * r2) + (h1 * r1) + (h2 * r0) + (h3 * s4) + (h4 * s3)
        var d3 = (h0 * r3) + (h1 * r2) + (h2 * r1) + (h3 * r0) + (h4 * s4)
        var d4 = (h0 * r4) + (h1 * r3) + (h2 * r2) + (h3 * r1) + (h4 * r0)

        var c = d0 >> 26
        h0 = d0 & 0x03FFFFFFUL
        d1 = d1 + c
        c = d1 >> 26
        h1 = d1 & 0x03FFFFFFUL
        d2 = d2 + c
        c = d2 >> 26
        h2 = d2 & 0x03FFFFFFUL
        d3 = d3 + c
        c = d3 >> 26
        h3 = d3 & 0x03FFFFFFUL
        d4 = d4 + c
        c = d4 >> 26
        h4 = d4 & 0x03FFFFFFUL
        h0 = h0 + (c * 5UL)
        c = h0 >> 26
        h0 = h0 & 0x03FFFFFFUL
        h1 = h1 + c
    }

    /// Rotates a 32-bit unsigned integer left by <paramref name="bits"/> bits.
    /// @param v Input 32-bit value.
    /// @param bits Rotation count (1..31).
    /// @returns Rotated 32-bit value.
    private func Rotl32(v uint32, bits int32) uint32 ->
    (v << bits) | (v >> (32 - bits))

    /// Reads a little-endian 32-bit unsigned integer from <paramref name="buf"/> at <paramref name="off"/>.
    /// @param buf Source byte array.
    /// @param off Byte offset.
    /// @returns 32-bit integer value.
    private func LoadLe32Array(buf[]uint8, off int32) uint32 ->
    uint32(buf[off]) | (uint32(buf[off + 1]) << 8) | (uint32(buf[off + 2]) << 16) | (uint32(buf[off + 3]) << 24)

    /// Writes a little-endian 32-bit unsigned integer into <paramref name="buf"/> at <paramref name="off"/>.
    /// @param buf Destination byte array.
    /// @param off Byte offset.
    /// @param val 32-bit integer value.
    private func WriteLe32Array(buf[]uint8, off int32, val uint32) void {
        buf[off + 0] = uint8(val & 0xFFU)
        buf[off + 1] = uint8((val >> 8) & 0xFFU)
        buf[off + 2] = uint8((val >> 16) & 0xFFU)
        buf[off + 3] = uint8((val >> 24) & 0xFFU)
    }

    /// Writes a little-endian 64-bit unsigned integer into <paramref name="buf"/> at <paramref name="off"/>.
    /// @param buf Destination byte array.
    /// @param off Byte offset.
    /// @param val 64-bit integer value.
    private func WriteLe64Array(buf[]uint8, off int32, val uint64) void {
        WriteLe32Array(buf, off, uint32(val & 0xFFFFFFFFUL))
        WriteLe32Array(buf, off + 4, uint32(val >> 32))
    }
}
