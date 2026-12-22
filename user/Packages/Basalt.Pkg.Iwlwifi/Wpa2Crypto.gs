package Basalt.Pkg.Iwlwifi

import Basalt.Sdk
import Basalt.Sip.Common

/// Pure-G# IEEE 802.11i WPA2-Personal cryptographic primitives providing SHA-1, HMAC-SHA1, PBKDF2-HMAC-SHA1, PRF-384, RFC 3394 AES-128 Key Wrap/Unwrap, and AES-128-CCMP MPDU encryption and decryption.
public shared class Wpa2Crypto {
    /// True after AES S-box and inverse S-box lookup tables have been initialized.
    private var _tablesReady bool = false

    /// AES-128 forward substitution box (256 entries).
    private var _sbox[]uint8 = [256]uint8{}

    /// AES-128 inverse substitution box (256 entries).
    private var _invSbox[]uint8 = [256]uint8{}

    /// AES-128 round constants for rounds 1 through 10.
    private var _rcon[]uint8 = [11]uint8{}

    /// Reusable 80-word SHA-1 message schedule scratch buffer.
    private var _shaW[]uint32 = [80]uint32{}

    /// Reusable 64-byte SHA-1 single-block staging buffer.
    private var _shaBlk[]uint8 = [64]uint8{}

    /// Reusable 64-byte HMAC key block buffer.
    private var _hmacKeyBlk[]uint8 = [64]uint8{}

    /// Reusable 64-byte HMAC inner padded key block.
    private var _hmacIpad[]uint8 = [64]uint8{}

    /// Reusable 64-byte HMAC outer padded key block.
    private var _hmacOpad[]uint8 = [64]uint8{}

    /// Reusable 5-word SHA-1 inner digest state for PBKDF2 optimization.
    private var _pbkdfIState[]uint32 = [5]uint32{}

    /// Reusable 5-word SHA-1 outer digest state for PBKDF2 optimization.
    private var _pbkdfOState[]uint32 = [5]uint32{}

    /// Reusable 20-byte PBKDF2 iteration vector U.
    private var _pbkdfU[]uint8 = [20]uint8{}

    /// Reusable 20-byte PBKDF2 XOR accumulator T.
    private var _pbkdfT[]uint8 = [20]uint8{}

    /// Reusable 40-byte PBKDF2 salt plus big-endian block index buffer.
    private var _pbkdfSaltBlk[]uint8 = [40]uint8{}

    /// Reusable 100-byte PRF-384 label, separator, address/nonce data, and counter buffer.
    private var _prfBuf[]uint8 = [100]uint8{}

    /// Reusable 20-byte temporary SHA-1 / HMAC-SHA1 output buffer.
    private var _hmacTmp[]uint8 = [20]uint8{}

    /// Reusable 176-byte expanded AES-128 round key schedule (11 round keys).
    private var _aesRk[]uint8 = [176]uint8{}

    /// Reusable 16-byte AES block state buffer.
    private var _aesSt[]uint8 = [16]uint8{}

    /// Reusable 16-byte AES temporary column buffer.
    private var _aesCol[]uint8 = [16]uint8{}

    /// Reusable 16-byte RFC 3394 block buffer.
    private var _kwBlk[]uint8 = [16]uint8{}

    /// Reusable 16-byte RFC 3394 cipher output buffer.
    private var _kwOut[]uint8 = [16]uint8{}

    /// Reusable 13-byte IEEE 802.11i CCMP nonce buffer.
    private var _ccmpNonce[]uint8 = [13]uint8{}

    /// Reusable 32-byte IEEE 802.11i CCMP Additional Authenticated Data buffer.
    private var _ccmpAad[]uint8 = [32]uint8{}

    /// Reusable 16-byte CCMP CBC-MAC chaining block X.
    private var _ccmpX[]uint8 = [16]uint8{}

    /// Reusable 16-byte CCMP input block B.
    private var _ccmpB[]uint8 = [16]uint8{}

    /// Reusable 16-byte CCMP CTR counter block A.
    private var _ccmpCtr[]uint8 = [16]uint8{}

    /// Reusable 16-byte CCMP keystream block S.
    private var _ccmpS[]uint8 = [16]uint8{}

    /// Reusable 8-byte CCMP expected MIC buffer.
    private var _ccmpMic[]uint8 = [8]uint8{}

    /// Reusable 32-byte self-test PMK buffer.
    private var _stPmk[]uint8 = [32]uint8{}

    /// Reusable 24-byte self-test RFC 3394 key-wrap buffer.
    private var _stWrap[]uint8 = [24]uint8{}

    /// Reusable 16-byte self-test RFC 3394 unwrapped key buffer.
    private var _stUnwrap[]uint8 = [16]uint8{}

    /// Reusable 128-byte self-test CCMP ciphertext buffer.
    private var _stMpdu[]uint8 = [128]uint8{}

    /// Reusable 96-byte self-test CCMP decrypted plaintext buffer.
    private var _stPlain[]uint8 = [96]uint8{}

    /// Initializes the AES-128 forward and inverse S-box tables over GF(2^8) deterministically on first use.
    public func EnsureTables() void {
        if _tablesReady {
            return
        }
        var p uint8 = 1U
        var q uint8 = 1U
        _sbox[0] = 0x63U
        _invSbox[0x63] = 0U
        var step int32 = 0
        while step < 255 {
            let pShift = uint32(p) << 1
            let pRed = if (p & 0x80U) != 0U {
                pShift ^ 0x1BU
            } else {
                pShift
            }
            p = uint8((uint32(p) ^ pRed) & 0xFFU)

            q = uint8((uint32(q) ^ (uint32(q) << 1)) & 0xFFU)
            q = uint8((uint32(q) ^ (uint32(q) << 2)) & 0xFFU)
            q = uint8((uint32(q) ^ (uint32(q) << 4)) & 0xFFU)
            if (q & 0x80U) != 0U {
                q = uint8((uint32(q) ^ 0x09U) & 0xFFU)
            }

            let x = uint32(q)
            let x1 = ((x << 1) | (x >> 7)) & 0xFFU
            let x2 = ((x << 2) | (x >> 6)) & 0xFFU
            let x3 = ((x << 3) | (x >> 5)) & 0xFFU
            let x4 = ((x << 4) | (x >> 4)) & 0xFFU
            let sub = uint8((x ^ x1 ^ x2 ^ x3 ^ x4 ^ 0x63U) & 0xFFU)
            _sbox[int32(p)] = sub
            _invSbox[int32(sub)] = p
            step = step + 1
        }
        _rcon[0] = 0x00U
        _rcon[1] = 0x01U
        _rcon[2] = 0x02U
        _rcon[3] = 0x04U
        _rcon[4] = 0x08U
        _rcon[5] = 0x10U
        _rcon[6] = 0x20U
        _rcon[7] = 0x40U
        _rcon[8] = 0x80U
        _rcon[9] = 0x1BU
        _rcon[10] = 0x36U
        _tablesReady = true
    }

    /// Computes a 20-byte FIPS 180-4 SHA-1 digest over one byte slice.
    /// @param data Input byte array.
    /// @param off Starting byte offset in <paramref name="data"/>.
    /// @param len Number of bytes to hash.
    /// @param out20 Destination buffer receiving the 20-byte SHA-1 digest.
    /// @param outOff Starting byte offset in <paramref name="out20"/>.
    public func Sha1Hash(data[]uint8, off int32, len int32, out20[]uint8, outOff int32) void {
        let st = [5]uint32{}
        Sha1InitState(st)
        var pos int32 = 0
        while (pos + 64) <= len {
            Sha1CompressBlock(st, data, off + pos)
            pos = pos + 64
        }
        let rem = len - pos
        var i int32 = 0
        while i < rem {
            _shaBlk[i] = data[off + pos + i]
            i = i + 1
        }
        Sha1FinalizeFromPartial(st, _shaBlk, rem, uint64(len), out20, outOff)
    }

    /// Computes a 20-byte RFC 2104 HMAC-SHA1 over the concatenation of two byte slices.
    /// @param key HMAC key byte array.
    /// @param keyOff Starting offset in <paramref name="key"/>.
    /// @param keyLen Byte length of the HMAC key.
    /// @param d1 First message slice byte array.
    /// @param off1 Starting offset in <paramref name="d1"/>.
    /// @param len1 Byte length of the first slice.
    /// @param d2 Second message slice byte array (ignored when <paramref name="len2"/> is 0).
    /// @param off2 Starting offset in <paramref name="d2"/>.
    /// @param len2 Byte length of the second slice.
    /// @param out20 Destination buffer receiving the 20-byte HMAC-SHA1 tag.
    /// @param outOff Starting byte offset in <paramref name="out20"/>.
    public func HmacSha1TwoSlice(
        key[]uint8,
        keyOff int32,
        keyLen int32,
        d1[]uint8,
        off1 int32,
        len1 int32,
        d2[]uint8,
        off2 int32,
        len2 int32,
        out20[]uint8,
        outOff int32
    ) void {
        PrepareHmacPads(key, keyOff, keyLen)
        let innerSt = [5]uint32{}
        Sha1InitState(innerSt)
        Sha1CompressBlock(innerSt, _hmacIpad, 0)

        var bufLen int32 = 0
        var p int32 = 0
        while p < len1 {
            _shaBlk[bufLen] = d1[off1 + p]
            bufLen = bufLen + 1
            if bufLen == 64 {
                Sha1CompressBlock(innerSt, _shaBlk, 0)
                bufLen = 0
            }
            p = p + 1
        }
        p = 0
        while p < len2 {
            _shaBlk[bufLen] = d2[off2 + p]
            bufLen = bufLen + 1
            if bufLen == 64 {
                Sha1CompressBlock(innerSt, _shaBlk, 0)
                bufLen = 0
            }
            p = p + 1
        }
        let innerDigest = [20]uint8{}
        Sha1FinalizeFromPartial(innerSt, _shaBlk, bufLen, uint64(64 + len1 + len2), innerDigest, 0)

        let outerSt = [5]uint32{}
        Sha1InitState(outerSt)
        Sha1CompressBlock(outerSt, _hmacOpad, 0)
        var k int32 = 0
        while k < 20 {
            _shaBlk[k] = innerDigest[k]
            k = k + 1
        }
        Sha1FinalizeFromPartial(outerSt, _shaBlk, 20, 84UL, out20, outOff)
    }

    /// Derives the 32-byte IEEE 802.11i WPA2-Personal Pairwise Master Key using 4,096 rounds of PBKDF2-HMAC-SHA1.
    /// @param passphrase ASCII WPA2-Personal passphrase bytes (8..63 bytes).
    /// @param passOff Starting byte offset in <paramref name="passphrase"/>.
    /// @param passLen Byte length of <paramref name="passphrase"/>.
    /// @param ssid Target Wi-Fi SSID bytes (1..32 bytes).
    /// @param ssidOff Starting byte offset in <paramref name="ssid"/>.
    /// @param ssidLen Byte length of <paramref name="ssid"/>.
    /// @param outPmk32 Destination buffer receiving the 32-byte derived PMK.
    public func DerivePmkPbkdf2(
        passphrase[]uint8,
        passOff int32,
        passLen int32,
        ssid[]uint8,
        ssidOff int32,
        ssidLen int32,
        outPmk32[]uint8
    ) void {
        PrepareHmacPads(passphrase, passOff, passLen)
        Sha1InitState(_pbkdfIState)
        Sha1CompressBlock(_pbkdfIState, _hmacIpad, 0)
        Sha1InitState(_pbkdfOState)
        Sha1CompressBlock(_pbkdfOState, _hmacOpad, 0)

        var s int32 = 0
        while s < ssidLen {
            _pbkdfSaltBlk[s] = ssid[ssidOff + s]
            s = s + 1
        }

        let workSt = [5]uint32{}
        var blkIdx uint32 = 1U
        while blkIdx <= 2U {
            _pbkdfSaltBlk[ssidLen + 0] = 0U
            _pbkdfSaltBlk[ssidLen + 1] = 0U
            _pbkdfSaltBlk[ssidLen + 2] = 0U
            _pbkdfSaltBlk[ssidLen + 3] = uint8(blkIdx)

            CopySha1State(_pbkdfIState, workSt)
            var i int32 = 0
            while i < (ssidLen + 4) {
                _shaBlk[i] = _pbkdfSaltBlk[i]
                i = i + 1
            }
            Sha1FinalizeFromPartial(workSt, _shaBlk, ssidLen + 4, uint64(64 + ssidLen + 4), _pbkdfU, 0)

            CopySha1State(_pbkdfOState, workSt)
            i = 0
            while i < 20 {
                _shaBlk[i] = _pbkdfU[i]
                i = i + 1
            }
            Sha1FinalizeFromPartial(workSt, _shaBlk, 20, 84UL, _pbkdfU, 0)

            i = 0
            while i < 20 {
                _pbkdfT[i] = _pbkdfU[i]
                i = i + 1
            }

            var iter int32 = 1
            while iter < 4096 {
                CopySha1State(_pbkdfIState, workSt)
                i = 0
                while i < 20 {
                    _shaBlk[i] = _pbkdfU[i]
                    i = i + 1
                }
                Sha1FinalizeFromPartial(workSt, _shaBlk, 20, 84UL, _pbkdfU, 0)

                CopySha1State(_pbkdfOState, workSt)
                i = 0
                while i < 20 {
                    _shaBlk[i] = _pbkdfU[i]
                    i = i + 1
                }
                Sha1FinalizeFromPartial(workSt, _shaBlk, 20, 84UL, _pbkdfU, 0)

                i = 0
                while i < 20 {
                    _pbkdfT[i] = _pbkdfT[i] ^ _pbkdfU[i]
                    i = i + 1
                }
                iter = iter + 1
            }

            if blkIdx == 1U {
                i = 0
                while i < 20 {
                    outPmk32[i] = _pbkdfT[i]
                    i = i + 1
                }
            } else {
                i = 0
                while i < 12 {
                    outPmk32[20 + i] = _pbkdfT[i]
                    i = i + 1
                }
            }
            blkIdx = blkIdx + 1U
        }
    }

    /// Derives the 48-byte IEEE 802.11i Pairwise Transient Key (KCK, KEK, TK) using PRF-384 over HMAC-SHA1.
    /// @param pmk32 32-byte Pairwise Master Key.
    /// @param apMac6 6-byte Authenticator MAC address (BSSID).
    /// @param staMac6 6-byte Supplicant station MAC address.
    /// @param aNonce32 32-byte Authenticator nonce from EAPOL Message 1.
    /// @param sNonce32 32-byte Supplicant nonce generated for EAPOL Message 2.
    /// @param outKck16 Receives the 16-byte Key Confirmation Key.
    /// @param outKek16 Receives the 16-byte Key Encryption Key.
    /// @param outTk16 Receives the 16-byte Temporal Key for AES-CCMP-128.
    public func DerivePtkPrf384(
        pmk32[]uint8,
        apMac6[]uint8,
        staMac6[]uint8,
        aNonce32[]uint8,
        sNonce32[]uint8,
        outKck16[]uint8,
        outKek16[]uint8,
        outTk16[]uint8
    ) void {
        let label = "Pairwise key expansion"
        var p int32 = 0
        while p < 22 {
            _prfBuf[p] = uint8(label[p])
            p = p + 1
        }
        _prfBuf[22] = 0U

        let apMacFirst = CompareSlices(apMac6, 0, staMac6, 0, 6) < 0
        var i int32 = 0
        while i < 6 {
            if apMacFirst {
                _prfBuf[23 + i] = apMac6[i]
                _prfBuf[29 + i] = staMac6[i]
            } else {
                _prfBuf[23 + i] = staMac6[i]
                _prfBuf[29 + i] = apMac6[i]
            }
            i = i + 1
        }

        let aNonceFirst = CompareSlices(aNonce32, 0, sNonce32, 0, 32) < 0
        i = 0
        while i < 32 {
            if aNonceFirst {
                _prfBuf[35 + i] = aNonce32[i]
                _prfBuf[67 + i] = sNonce32[i]
            } else {
                _prfBuf[35 + i] = sNonce32[i]
                _prfBuf[67 + i] = aNonce32[i]
            }
            i = i + 1
        }

        let ptk = [60]uint8{}
        var ctr uint8 = 0U
        while ctr < 3U {
            _prfBuf[99] = ctr
            HmacSha1TwoSlice(pmk32, 0, 32, _prfBuf, 0, 100, _prfBuf, 0, 0, ptk, int32(ctr) * 20)
            ctr = ctr + 1U
        }

        i = 0
        while i < 16 {
            outKck16[i] = ptk[i]
            outKek16[i] = ptk[16 + i]
            outTk16[i] = ptk[32 + i]
            i = i + 1
        }
    }

    /// Computes the 16-byte WPA2 EAPOL-Key HMAC-SHA1-128 MIC over an EAPOL frame with the 16-byte MIC field treated as zero.
    /// @param kck16 16-byte Key Confirmation Key.
    /// @param eapolBuf EAPOL frame byte array starting at the 4-byte EAPOL header.
    /// @param eapolOff Starting offset of the EAPOL frame inside <paramref name="eapolBuf"/>.
    /// @param eapolLen Total byte length of the EAPOL frame.
    /// @param outMic16 Destination buffer receiving the 16-byte truncated HMAC-SHA1-128 MIC.
    /// @param outOff Starting byte offset in <paramref name="outMic16"/>.
    public func ComputeEapolMicHmacSha1(
        kck16[]uint8,
        eapolBuf[]uint8,
        eapolOff int32,
        eapolLen int32,
        outMic16[]uint8,
        outOff int32
    ) void {
        PrepareHmacPads(kck16, 0, 16)
        let innerSt = [5]uint32{}
        Sha1InitState(innerSt)
        Sha1CompressBlock(innerSt, _hmacIpad, 0)

        var bufLen int32 = 0
        var p int32 = 0
        while p < eapolLen {
            let b = if p >= 81 && p < 97 {
                0U
            } else {
                eapolBuf[eapolOff + p]
            }
            _shaBlk[bufLen] = b
            bufLen = bufLen + 1
            if bufLen == 64 {
                Sha1CompressBlock(innerSt, _shaBlk, 0)
                bufLen = 0
            }
            p = p + 1
        }
        let innerDigest = [20]uint8{}
        Sha1FinalizeFromPartial(innerSt, _shaBlk, bufLen, uint64(64 + eapolLen), innerDigest, 0)

        let outerSt = [5]uint32{}
        Sha1InitState(outerSt)
        Sha1CompressBlock(outerSt, _hmacOpad, 0)
        var k int32 = 0
        while k < 20 {
            _shaBlk[k] = innerDigest[k]
            k = k + 1
        }
        Sha1FinalizeFromPartial(outerSt, _shaBlk, 20, 84UL, _hmacTmp, 0)

        k = 0
        while k < 16 {
            outMic16[outOff + k] = _hmacTmp[k]
            k = k + 1
        }
    }

    /// Expands a 16-byte AES-128 key into the internal 176-byte round key schedule.
    /// @param key16 16-byte AES-128 cipher key.
    /// @param keyOff Starting byte offset in <paramref name="key16"/>.
    public func ExpandAes128Key(key16[]uint8, keyOff int32) void {
        EnsureTables()
        var i int32 = 0
        while i < 16 {
            _aesRk[i] = key16[keyOff + i]
            i = i + 1
        }
        var round int32 = 1
        var bytesGen int32 = 16
        while bytesGen < 176 {
            var t0 = _aesRk[bytesGen - 4]
            var t1 = _aesRk[bytesGen - 3]
            var t2 = _aesRk[bytesGen - 2]
            var t3 = _aesRk[bytesGen - 1]
            if (bytesGen & 15) == 0 {
                let tmp = t0
                t0 = _sbox[int32(t1)] ^ _rcon[round]
                t1 = _sbox[int32(t2)]
                t2 = _sbox[int32(t3)]
                t3 = _sbox[int32(tmp)]
                round = round + 1
            }
            _aesRk[bytesGen + 0] = _aesRk[bytesGen - 16] ^ t0
            _aesRk[bytesGen + 1] = _aesRk[bytesGen - 15] ^ t1
            _aesRk[bytesGen + 2] = _aesRk[bytesGen - 14] ^ t2
            _aesRk[bytesGen + 3] = _aesRk[bytesGen - 13] ^ t3
            bytesGen = bytesGen + 4
        }
    }

    /// Encrypts one 16-byte block using the currently expanded AES-128 round keys.
    /// @param inp Input 16-byte plaintext block array.
    /// @param inOff Starting byte offset in <paramref name="inp"/>.
    /// @param outp Output 16-byte ciphertext block array.
    /// @param outOff Starting byte offset in <paramref name="outp"/>.
    public func Aes128EncryptBlock(inp[]uint8, inOff int32, outp[]uint8, outOff int32) void {
        var i int32 = 0
        while i < 16 {
            _aesSt[i] = inp[inOff + i] ^ _aesRk[i]
            i = i + 1
        }

        var round int32 = 1
        while round <= 9 {
            i = 0
            while i < 16 {
                _aesSt[i] = _sbox[int32(_aesSt[i])]
                i = i + 1
            }
            let r1 = _aesSt[1]
            _aesSt[1] = _aesSt[5]
            _aesSt[5] = _aesSt[9]
            _aesSt[9] = _aesSt[13]
            _aesSt[13] = r1

            let r2a = _aesSt[2]
            let r2b = _aesSt[6]
            _aesSt[2] = _aesSt[10]
            _aesSt[6] = _aesSt[14]
            _aesSt[10] = r2a
            _aesSt[14] = r2b

            let r3 = _aesSt[15]
            _aesSt[15] = _aesSt[11]
            _aesSt[11] = _aesSt[7]
            _aesSt[7] = _aesSt[3]
            _aesSt[3] = r3

            var c int32 = 0
            while c < 16 {
                let s0 = _aesSt[c + 0]
                let s1 = _aesSt[c + 1]
                let s2 = _aesSt[c + 2]
                let s3 = _aesSt[c + 3]
                let all = s0 ^ s1 ^ s2 ^ s3
                _aesCol[c + 0] = s0 ^ all ^ XTime(s0 ^ s1)
                _aesCol[c + 1] = s1 ^ all ^ XTime(s1 ^ s2)
                _aesCol[c + 2] = s2 ^ all ^ XTime(s2 ^ s3)
                _aesCol[c + 3] = s3 ^ all ^ XTime(s3 ^ s0)
                c = c + 4
            }

            let rkOff = round * 16
            i = 0
            while i < 16 {
                _aesSt[i] = _aesCol[i] ^ _aesRk[rkOff + i]
                i = i + 1
            }
            round = round + 1
        }

        i = 0
        while i < 16 {
            _aesSt[i] = _sbox[int32(_aesSt[i])]
            i = i + 1
        }
        let f1 = _aesSt[1]
        _aesSt[1] = _aesSt[5]
        _aesSt[5] = _aesSt[9]
        _aesSt[9] = _aesSt[13]
        _aesSt[13] = f1

        let f2a = _aesSt[2]
        let f2b = _aesSt[6]
        _aesSt[2] = _aesSt[10]
        _aesSt[6] = _aesSt[14]
        _aesSt[10] = f2a
        _aesSt[14] = f2b

        let f3 = _aesSt[15]
        _aesSt[15] = _aesSt[11]
        _aesSt[11] = _aesSt[7]
        _aesSt[7] = _aesSt[3]
        _aesSt[3] = f3

        i = 0
        while i < 16 {
            outp[outOff + i] = _aesSt[i] ^ _aesRk[160 + i]
            i = i + 1
        }
    }

    /// Decrypts one 16-byte block using the currently expanded AES-128 round keys.
    /// @param inp Input 16-byte ciphertext block array.
    /// @param inOff Starting byte offset in <paramref name="inp"/>.
    /// @param outp Output 16-byte plaintext block array.
    /// @param outOff Starting byte offset in <paramref name="outp"/>.
    public func Aes128DecryptBlock(inp[]uint8, inOff int32, outp[]uint8, outOff int32) void {
        var i int32 = 0
        while i < 16 {
            _aesSt[i] = inp[inOff + i] ^ _aesRk[160 + i]
            i = i + 1
        }

        var round int32 = 9
        while round >= 1 {
            let r1 = _aesSt[13]
            _aesSt[13] = _aesSt[9]
            _aesSt[9] = _aesSt[5]
            _aesSt[5] = _aesSt[1]
            _aesSt[1] = r1

            let r2a = _aesSt[2]
            let r2b = _aesSt[6]
            _aesSt[2] = _aesSt[10]
            _aesSt[6] = _aesSt[14]
            _aesSt[10] = r2a
            _aesSt[14] = r2b

            let r3 = _aesSt[3]
            _aesSt[3] = _aesSt[7]
            _aesSt[7] = _aesSt[11]
            _aesSt[11] = _aesSt[15]
            _aesSt[15] = r3

            i = 0
            while i < 16 {
                _aesSt[i] = _invSbox[int32(_aesSt[i])]
                i = i + 1
            }

            let rkOff = round * 16
            i = 0
            while i < 16 {
                _aesSt[i] = _aesSt[i] ^ _aesRk[rkOff + i]
                i = i + 1
            }

            var c int32 = 0
            while c < 16 {
                let s0 = _aesSt[c + 0]
                let s1 = _aesSt[c + 1]
                let s2 = _aesSt[c + 2]
                let s3 = _aesSt[c + 3]
                _aesCol[c + 0] = GfMul(s0, 14U) ^ GfMul(s1, 11U) ^ GfMul(s2, 13U) ^ GfMul(s3, 9U)
                _aesCol[c + 1] = GfMul(s0, 9U) ^ GfMul(s1, 14U) ^ GfMul(s2, 11U) ^ GfMul(s3, 13U)
                _aesCol[c + 2] = GfMul(s0, 13U) ^ GfMul(s1, 9U) ^ GfMul(s2, 14U) ^ GfMul(s3, 11U)
                _aesCol[c + 3] = GfMul(s0, 11U) ^ GfMul(s1, 13U) ^ GfMul(s2, 9U) ^ GfMul(s3, 14U)
                c = c + 4
            }
            i = 0
            while i < 16 {
                _aesSt[i] = _aesCol[i]
                i = i + 1
            }
            round = round - 1
        }

        let f1 = _aesSt[13]
        _aesSt[13] = _aesSt[9]
        _aesSt[9] = _aesSt[5]
        _aesSt[5] = _aesSt[1]
        _aesSt[1] = f1

        let f2a = _aesSt[2]
        let f2b = _aesSt[6]
        _aesSt[2] = _aesSt[10]
        _aesSt[6] = _aesSt[14]
        _aesSt[10] = f2a
        _aesSt[14] = f2b

        let f3 = _aesSt[3]
        _aesSt[3] = _aesSt[7]
        _aesSt[7] = _aesSt[11]
        _aesSt[11] = _aesSt[15]
        _aesSt[15] = f3

        i = 0
        while i < 16 {
            outp[outOff + i] = _invSbox[int32(_aesSt[i])] ^ _aesRk[i]
            i = i + 1
        }
    }

    /// Wraps key data of length `8 * n` (`n >= 2`) using RFC 3394 AES-128 Key Wrap.
    /// @param kek16 16-byte Key Encryption Key.
    /// @param plain Plaintext key material byte array.
    /// @param plainOff Starting offset in <paramref name="plain"/>.
    /// @param plainLen Byte length of <paramref name="plain"/> (multiple of 8, at least 16).
    /// @param outWrapped Destination buffer receiving `plainLen + 8` wrapped bytes.
    /// @param outOff Starting offset in <paramref name="outWrapped"/>.
    /// @returns True when wrapping succeeded cleanly.
    public func AesKeyWrap128(
        kek16[]uint8,
        plain[]uint8,
        plainOff int32,
        plainLen int32,
        outWrapped[]uint8,
        outOff int32
    ) bool {
        if plainLen < 16 || (plainLen & 7) != 0 {
            return false
        }
        ExpandAes128Key(kek16, 0)
        let n = plainLen / 8
        var a uint64 = 0xA6A6A6A6A6A6A6A6UL
        var i int32 = 0
        while i < plainLen {
            outWrapped[outOff + 8 + i] = plain[plainOff + i]
            i = i + 1
        }

        var j int32 = 0
        while j < 6 {
            var k int32 = 1
            while k <= n {
                WriteBe64(_kwBlk, 0, a)
                let rOff = outOff + (k * 8)
                var b int32 = 0
                while b < 8 {
                    _kwBlk[8 + b] = outWrapped[rOff + b]
                    b = b + 1
                }
                Aes128EncryptBlock(_kwBlk, 0, _kwOut, 0)
                let t = uint64((n * j) + k)
                a = ReadBe64(_kwOut, 0) ^ t
                b = 0
                while b < 8 {
                    outWrapped[rOff + b] = _kwOut[8 + b]
                    b = b + 1
                }
                k = k + 1
            }
            j = j + 1
        }
        WriteBe64(outWrapped, outOff, a)
        return true
    }

    /// Unwraps and integrity-verifies RFC 3394 AES-128 wrapped key data from WPA2 EAPOL Message 3.
    /// @param kek16 16-byte Key Encryption Key.
    /// @param wrapped Wrapped ciphertext byte array.
    /// @param wrappedOff Starting offset in <paramref name="wrapped"/>.
    /// @param wrappedLen Byte length of <paramref name="wrapped"/> (multiple of 8, at least 24).
    /// @param outPlain Destination buffer receiving `wrappedLen - 8` unwrapped bytes.
    /// @param outOff Starting offset in <paramref name="outPlain"/>.
    /// @returns True when the 64-bit `0xA6A6A6A6A6A6A6A6` integrity check value matches.
    public func AesKeyUnwrap128(
        kek16[]uint8,
        wrapped[]uint8,
        wrappedOff int32,
        wrappedLen int32,
        outPlain[]uint8,
        outOff int32
    ) bool {
        if wrappedLen < 24 || (wrappedLen & 7) != 0 {
            return false
        }
        ExpandAes128Key(kek16, 0)
        let n = (wrappedLen / 8) - 1
        var a = ReadBe64(wrapped, wrappedOff)
        var i int32 = 0
        while i < (n * 8) {
            outPlain[outOff + i] = wrapped[wrappedOff + 8 + i]
            i = i + 1
        }

        var j int32 = 5
        while j >= 0 {
            var k int32 = n
            while k >= 1 {
                let t = uint64((n * j) + k)
                WriteBe64(_kwBlk, 0, a ^ t)
                let rOff = outOff + ((k - 1) * 8)
                var b int32 = 0
                while b < 8 {
                    _kwBlk[8 + b] = outPlain[rOff + b]
                    b = b + 1
                }
                Aes128DecryptBlock(_kwBlk, 0, _kwOut, 0)
                a = ReadBe64(_kwOut, 0)
                b = 0
                while b < 8 {
                    outPlain[rOff + b] = _kwOut[8 + b]
                    b = b + 1
                }
                k = k - 1
            }
            j = j - 1
        }
        return a == 0xA6A6A6A6A6A6A6A6UL
    }

    /// Encrypts one IEEE 802.11 Data or QoS Data MPDU using AES-128-CCMP (8-byte CCMP header, 8-byte MIC).
    /// @param tk16 16-byte CCMP Temporal Key.
    /// @param keyId 2-bit CCMP Key ID (0 for pairwise TK, 1..3 for GTK).
    /// @param pn48 Strictly monotonic 48-bit CCMP Packet Number.
    /// @param macHdr Plaintext 802.11 MAC header bytes with Protected bit set.
    /// @param hdrOff Starting offset in <paramref name="macHdr"/>.
    /// @param hdrLen 802.11 MAC header byte length (24 or 26).
    /// @param plain Plaintext LLC/SNAP payload bytes.
    /// @param plainOff Starting offset in <paramref name="plain"/>.
    /// @param plainLen Byte length of <paramref name="plain"/>.
    /// @param outMpdu Destination buffer receiving `hdrLen + 8 + plainLen + 8` encrypted MPDU bytes.
    /// @param outOff Starting offset in <paramref name="outMpdu"/>.
    /// @returns Total encrypted MPDU byte length, or 0 on invalid parameters.
    public func CcmpEncryptMpdu(
        tk16[]uint8,
        keyId uint8,
        pn48 uint64,
        macHdr[]uint8,
        hdrOff int32,
        hdrLen int32,
        plain[]uint8,
        plainOff int32,
        plainLen int32,
        outMpdu[]uint8,
        outOff int32
    ) int32 {
        if (hdrLen != 24 && hdrLen != 26) || plainLen <= 0 || plainLen > 1800 {
            return 0
        }
        ExpandAes128Key(tk16, 0)
        var i int32 = 0
        while i < hdrLen {
            outMpdu[outOff + i] = macHdr[hdrOff + i]
            i = i + 1
        }
        outMpdu[outOff + 1] = outMpdu[outOff + 1] | 0x40U

        let ccmpOff = outOff + hdrLen
        outMpdu[ccmpOff + 0] = uint8(pn48 & 0xFFUL)
        outMpdu[ccmpOff + 1] = uint8((pn48 >> 8) & 0xFFUL)
        outMpdu[ccmpOff + 2] = 0U
        outMpdu[ccmpOff + 3] = uint8(((uint32(keyId) & 3U) << 6) | 0x20U)
        outMpdu[ccmpOff + 4] = uint8((pn48 >> 16) & 0xFFUL)
        outMpdu[ccmpOff + 5] = uint8((pn48 >> 24) & 0xFFUL)
        outMpdu[ccmpOff + 6] = uint8((pn48 >> 32) & 0xFFUL)
        outMpdu[ccmpOff + 7] = uint8((pn48 >> 40) & 0xFFUL)

        let aadLen = BuildCcmpNonceAndAad(outMpdu, outOff, hdrLen, pn48)
        ComputeCcmpCbcMac(aadLen, plain, plainOff, plainLen)

        BuildCcmpCtrBlock(0U)
        Aes128EncryptBlock(_ccmpCtr, 0, _ccmpS, 0)
        var m int32 = 0
        while m < 8 {
            _ccmpMic[m] = _ccmpX[m] ^ _ccmpS[m]
            m = m + 1
        }

        let payOutOff = ccmpOff + 8
        var blkIdx uint32 = 1U
        var pos int32 = 0
        while pos < plainLen {
            BuildCcmpCtrBlock(blkIdx)
            Aes128EncryptBlock(_ccmpCtr, 0, _ccmpS, 0)
            var b int32 = 0
            while b < 16 && (pos + b) < plainLen {
                outMpdu[payOutOff + pos + b] = plain[plainOff + pos + b] ^ _ccmpS[b]
                b = b + 1
            }
            pos = pos + 16
            blkIdx = blkIdx + 1U
        }

        m = 0
        while m < 8 {
            outMpdu[payOutOff + plainLen + m] = _ccmpMic[m]
            m = m + 1
        }
        return hdrLen + 8 + plainLen + 8
    }

    /// Decrypts and authenticates one IEEE 802.11 AES-128-CCMP MPDU while enforcing strict 48-bit PN replay rejection.
    /// @param tk16 16-byte CCMP Temporal Key (TK or GTK).
    /// @param mpdu Received encrypted 802.11 MPDU byte array.
    /// @param mpduOff Starting offset in <paramref name="mpdu"/>.
    /// @param mpduLen Total received MPDU byte length.
    /// @param hdrLen 802.11 MAC header byte length (24 or 26).
    /// @param lastRxPn Previously accepted 48-bit packet number for this key.
    /// @param outPlain Destination buffer receiving decrypted LLC/SNAP payload bytes.
    /// @param outOff Starting offset in <paramref name="outPlain"/>.
    /// @param outPn Receives the decoded 48-bit packet number on success.
    /// @param outKeyId Receives the 2-bit CCMP Key ID on success.
    /// @param outReplayRejected Set true when the frame failed strictly due to `pn <= lastRxPn`.
    /// @returns Decrypted payload byte length on success, or 0 on replay or MIC failure.
    public func CcmpDecryptMpdu(
        tk16[]uint8,
        mpdu[]uint8,
        mpduOff int32,
        mpduLen int32,
        hdrLen int32,
        lastRxPn uint64,
        outPlain[]uint8,
        outOff int32,
        out outPn uint64,
        out outKeyId uint8,
        out outReplayRejected bool
    ) int32 {
        outPn = 0UL
        outKeyId = 0U
        outReplayRejected = false
        if (hdrLen != 24 && hdrLen != 26) || mpduLen < (hdrLen + 17) {
            return 0
        }
        let ccmpOff = mpduOff + hdrLen
        let keyByte = mpdu[ccmpOff + 3]
        if (keyByte & 0x20U) == 0U {
            return 0
        }
        let pn = uint64(mpdu[ccmpOff + 0]) |
        (uint64(mpdu[ccmpOff + 1]) << 8) |
        (uint64(mpdu[ccmpOff + 4]) << 16) |
        (uint64(mpdu[ccmpOff + 5]) << 24) |
        (uint64(mpdu[ccmpOff + 6]) << 32) |
        (uint64(mpdu[ccmpOff + 7]) << 40)
        if pn <= lastRxPn {
            outReplayRejected = true
            return 0
        }

        let plainLen = mpduLen - hdrLen - 16
        if plainLen <= 0 || plainLen > 1800 {
            return 0
        }

        ExpandAes128Key(tk16, 0)
        let aadLen = BuildCcmpNonceAndAad(mpdu, mpduOff, hdrLen, pn)

        let cipherOff = ccmpOff + 8
        var blkIdx uint32 = 1U
        var pos int32 = 0
        while pos < plainLen {
            BuildCcmpCtrBlock(blkIdx)
            Aes128EncryptBlock(_ccmpCtr, 0, _ccmpS, 0)
            var b int32 = 0
            while b < 16 && (pos + b) < plainLen {
                outPlain[outOff + pos + b] = mpdu[cipherOff + pos + b] ^ _ccmpS[b]
                b = b + 1
            }
            pos = pos + 16
            blkIdx = blkIdx + 1U
        }

        ComputeCcmpCbcMac(aadLen, outPlain, outOff, plainLen)
        BuildCcmpCtrBlock(0U)
        Aes128EncryptBlock(_ccmpCtr, 0, _ccmpS, 0)
        var m int32 = 0
        while m < 8 {
            _ccmpMic[m] = _ccmpX[m] ^ _ccmpS[m]
            m = m + 1
        }
        if !BasaltCrypto.ConstantTimeEquals(_ccmpMic, 0, mpdu, cipherOff + plainLen, 8) {
            return 0
        }

        outPn = pn
        outKeyId = uint8((keyByte >> 6) & 3U)
        return plainLen
    }

    /// Runs deterministic RFC 6070 PBKDF2-HMAC-SHA1, RFC 3394 AES-128 Key Wrap/Unwrap, and IEEE 802.11i CCMP-128 round-trip, tamper, and replay self-tests.
    /// @returns True when every cryptographic test vector passes.
    public func RunSelfTest() bool {
        EnsureTables()
        let pass = [8]uint8{}
        pass[0] = 0x70U
        pass[1] = 0x61U
        pass[2] = 0x73U
        pass[3] = 0x73U
        pass[4] = 0x77U
        pass[5] = 0x6FU
        pass[6] = 0x72U
        pass[7] = 0x64U
        let ssid = [4]uint8{}
        ssid[0] = 0x49U
        ssid[1] = 0x45U
        ssid[2] = 0x45U
        ssid[3] = 0x45U
        DerivePmkPbkdf2(pass, 0, 8, ssid, 0, 4, _stPmk)
        if _stPmk[0] != 0xF4U ||
            _stPmk[1] != 0x2CU ||
            _stPmk[2] != 0x6FU ||
            _stPmk[3] != 0xC5U ||
            _stPmk[28] != 0x97U ||
            _stPmk[29] != 0x10U ||
            _stPmk[30] != 0xA1U ||
            _stPmk[31] != 0x2EU {
            return false
        }

        let kek = [16]uint8{}
        let keyData = [16]uint8{}
        var i int32 = 0
        while i < 16 {
            kek[i] = uint8(i)
            keyData[i] = uint8((i << 4) | i)
            i = i + 1
        }
        if !AesKeyWrap128(kek, keyData, 0, 16, _stWrap, 0) {
            return false
        }
        if _stWrap[0] != 0x1FU ||
            _stWrap[1] != 0xA6U ||
            _stWrap[2] != 0x8BU ||
            _stWrap[3] != 0x0AU ||
            _stWrap[20] != 0x71U ||
            _stWrap[21] != 0xD2U ||
            _stWrap[22] != 0xCFU ||
            _stWrap[23] != 0xE5U {
            return false
        }
        if !AesKeyUnwrap128(kek, _stWrap, 0, 24, _stUnwrap, 0) || !BasaltCrypto.ConstantTimeEquals(
            _stUnwrap,
            0,
            keyData,
            0,
            16
        ) {
            return false
        }
        _stWrap[5] = _stWrap[5] ^ 0x01U
        if AesKeyUnwrap128(kek, _stWrap, 0, 24, _stUnwrap, 0) {
            return false
        }

        let hdr = [26]uint8{}
        hdr[0] = 0x88U
        hdr[1] = 0x41U
        hdr[4] = 0x02U
        hdr[5] = 0x47U
        hdr[6] = 0x4FU
        hdr[7] = 0x4FU
        hdr[8] = 0x2CU
        hdr[9] = 0x01U
        hdr[10] = 0xD4U
        hdr[11] = 0xE9U
        hdr[12] = 0x8AU
        hdr[13] = 0xB5U
        hdr[14] = 0x32U
        hdr[15] = 0x27U
        hdr[16] = 0xFFU
        hdr[17] = 0xFFU
        hdr[18] = 0xFFU
        hdr[19] = 0xFFU
        hdr[20] = 0xFFU
        hdr[21] = 0xFFU
        hdr[22] = 0x10U
        hdr[23] = 0x00U
        hdr[24] = 0x00U
        hdr[25] = 0x00U

        let msg = [24]uint8{}
        msg[0] = 0xAAU
        msg[1] = 0xAAU
        msg[2] = 0x03U
        msg[3] = 0x00U
        msg[4] = 0x00U
        msg[5] = 0x00U
        msg[6] = 0x08U
        msg[7] = 0x06U
        i = 8
        while i < 24 {
            msg[i] = uint8(0x30 + i)
            i = i + 1
        }
        let mpduLen = CcmpEncryptMpdu(kek, 0U, 1UL, hdr, 0, 26, msg, 0, 24, _stMpdu, 0)
        if mpduLen != 66 {
            return false
        }
        var decPn uint64 = 0UL
        var decKeyId uint8 = 0U
        var replayRej = false
        let decLen = CcmpDecryptMpdu(
            kek,
            _stMpdu,
            0,
            mpduLen,
            26,
            0UL,
            _stPlain,
            0,
            out decPn,
            out decKeyId,
            out replayRej
        )
        if decLen != 24 || decPn != 1UL || decKeyId != 0U || replayRej || !BasaltCrypto.ConstantTimeEquals(
            _stPlain,
            0,
            msg,
            0,
            24
        ) {
            return false
        }
        let replayLen = CcmpDecryptMpdu(
            kek,
            _stMpdu,
            0,
            mpduLen,
            26,
            1UL,
            _stPlain,
            0,
            out decPn,
            out decKeyId,
            out replayRej
        )
        if replayLen != 0 || !replayRej {
            return false
        }
        _stMpdu[40] = _stMpdu[40] ^ 0x80U
        let tamperLen = CcmpDecryptMpdu(
            kek,
            _stMpdu,
            0,
            mpduLen,
            26,
            0UL,
            _stPlain,
            0,
            out decPn,
            out decKeyId,
            out replayRej
        )
        return tamperLen == 0 && !replayRej
    }

    /// Populates the 13-byte CCM nonce and masked 22-byte or 24-byte 802.11 AAD for CCMP-128.
    /// @param hdr 802.11 MPDU header array.
    /// @param hdrOff Starting offset in <paramref name="hdr"/>.
    /// @param hdrLen 802.11 MAC header length (24 or 26).
    /// @param pn48 48-bit packet number.
    /// @returns Masked AAD byte length (22 for non-QoS, 24 for QoS Data).
    private func BuildCcmpNonceAndAad(hdr[]uint8, hdrOff int32, hdrLen int32, pn48 uint64) int32 {
        let isQos = hdrLen == 26
        let prio = if isQos {
            hdr[hdrOff + 24] & 0x0FU
        } else {
            0U
        }
        _ccmpNonce[0] = prio
        var i int32 = 0
        while i < 6 {
            _ccmpNonce[1 + i] = hdr[hdrOff + 10 + i]
            i = i + 1
        }
        _ccmpNonce[7] = uint8((pn48 >> 40) & 0xFFUL)
        _ccmpNonce[8] = uint8((pn48 >> 32) & 0xFFUL)
        _ccmpNonce[9] = uint8((pn48 >> 24) & 0xFFUL)
        _ccmpNonce[10] = uint8((pn48 >> 16) & 0xFFUL)
        _ccmpNonce[11] = uint8((pn48 >> 8) & 0xFFUL)
        _ccmpNonce[12] = uint8(pn48 & 0xFFUL)

        _ccmpAad[0] = hdr[hdrOff + 0] & 0x8FU
        _ccmpAad[1] = if isQos {
            (hdr[hdrOff + 1] & 0x47U) | 0x40U
        } else {
            (hdr[hdrOff + 1] & 0xC7U) | 0x40U
        }
        i = 0
        while i < 18 {
            _ccmpAad[2 + i] = hdr[hdrOff + 4 + i]
            i = i + 1
        }
        _ccmpAad[20] = hdr[hdrOff + 22] & 0x0FU
        _ccmpAad[21] = 0U
        if isQos {
            _ccmpAad[22] = hdr[hdrOff + 24] & 0x0FU
            _ccmpAad[23] = 0U
            return 24
        }
        return 22
    }

    /// Computes the unencrypted 16-byte CCM CBC-MAC tag in <see cref="_ccmpX"/> over AAD and plaintext.
    /// @param aadLen Masked AAD byte length (22 or 24).
    /// @param plain Plaintext payload array.
    /// @param plainOff Starting offset in <paramref name="plain"/>.
    /// @param plainLen Plaintext payload byte length.
    private func ComputeCcmpCbcMac(aadLen int32, plain[]uint8, plainOff int32, plainLen int32) void {
        _ccmpB[0] = 0x59U
        var i int32 = 0
        while i < 13 {
            _ccmpB[1 + i] = _ccmpNonce[i]
            i = i + 1
        }
        _ccmpB[14] = uint8((plainLen >> 8) & 0xFF)
        _ccmpB[15] = uint8(plainLen & 0xFF)
        Aes128EncryptBlock(_ccmpB, 0, _ccmpX, 0)

        _ccmpB[0] = 0U
        _ccmpB[1] = uint8(aadLen)
        i = 0
        while i < 14 {
            _ccmpB[2 + i] = _ccmpAad[i]
            i = i + 1
        }
        XorAndEncryptCbcMac()

        i = 0
        while i < 16 {
            let aIdx = 14 + i
            _ccmpB[i] = if aIdx < aadLen {
                _ccmpAad[aIdx]
            } else {
                0U
            }
            i = i + 1
        }
        XorAndEncryptCbcMac()

        var pos int32 = 0
        while pos < plainLen {
            i = 0
            while i < 16 {
                _ccmpB[i] = if (pos + i) < plainLen {
                    plain[plainOff + pos + i]
                } else {
                    0U
                }
                i = i + 1
            }
            XorAndEncryptCbcMac()
            pos = pos + 16
        }
    }

    /// XORs <see cref="_ccmpB"/> into <see cref="_ccmpX"/> and applies one AES-128 block encryption step.
    private func XorAndEncryptCbcMac() void {
        var i int32 = 0
        while i < 16 {
            _ccmpB[i] = _ccmpB[i] ^ _ccmpX[i]
            i = i + 1
        }
        Aes128EncryptBlock(_ccmpB, 0, _ccmpX, 0)
    }

    /// Populates the 16-byte CCM CTR block <see cref="_ccmpCtr"/> for counter index <paramref name="ctr"/>.
    /// @param ctr 16-bit counter block index (0 for MIC mask, 1..N for payload encryption).
    private func BuildCcmpCtrBlock(ctr uint32) void {
        _ccmpCtr[0] = 0x01U
        var i int32 = 0
        while i < 13 {
            _ccmpCtr[1 + i] = _ccmpNonce[i]
            i = i + 1
        }
        _ccmpCtr[14] = uint8((ctr >> 8) & 0xFFU)
        _ccmpCtr[15] = uint8(ctr & 0xFFU)
    }

    /// Prepares the 64-byte HMAC-SHA1 inner (`0x36`) and outer (`0x5C`) padded key blocks.
    /// @param key Raw key byte array.
    /// @param keyOff Starting offset in <paramref name="key"/>.
    /// @param keyLen Key byte length.
    private func PrepareHmacPads(key[]uint8, keyOff int32, keyLen int32) void {
        var i int32 = 0
        while i < 64 {
            _hmacKeyBlk[i] = 0U
            i = i + 1
        }
        if keyLen > 64 {
            Sha1Hash(key, keyOff, keyLen, _hmacKeyBlk, 0)
        } else {
            i = 0
            while i < keyLen {
                _hmacKeyBlk[i] = key[keyOff + i]
                i = i + 1
            }
        }
        i = 0
        while i < 64 {
            _hmacIpad[i] = _hmacKeyBlk[i] ^ 0x36U
            _hmacOpad[i] = _hmacKeyBlk[i] ^ 0x5CU
            i = i + 1
        }
    }

    /// Initializes a 5-word FIPS 180-4 SHA-1 chaining state vector.
    /// @param st 5-element SHA-1 state array.
    private func Sha1InitState(st[]uint32) void {
        st[0] = 0x67452301U
        st[1] = 0xEFCDAB89U
        st[2] = 0x98BADCFEU
        st[3] = 0x10325476U
        st[4] = 0xC3D2E1F0U
    }

    /// Copies a 5-word SHA-1 chaining state vector from <paramref name="src"/> to <paramref name="dst"/>.
    /// @param src Source 5-element SHA-1 state array.
    /// @param dst Destination 5-element SHA-1 state array.
    private func CopySha1State(src[]uint32, dst[]uint32) void {
        dst[0] = src[0]
        dst[1] = src[1]
        dst[2] = src[2]
        dst[3] = src[3]
        dst[4] = src[4]
    }

    /// Applies SHA-1 padding and big-endian bit-length footer to a partial 64-byte block and writes the 20-byte digest.
    /// @param st Active 5-word SHA-1 state.
    /// @param blk Working 64-byte block containing <paramref name="rem"/> buffered trailing bytes.
    /// @param rem Number of valid bytes currently stored in <paramref name="blk"/> (`0..63`).
    /// @param totalBytes Total hashed message byte count.
    /// @param out20 Destination buffer receiving the 20-byte digest.
    /// @param outOff Starting byte offset in <paramref name="out20"/>.
    private func Sha1FinalizeFromPartial(
        st[]uint32,
        blk[]uint8,
        rem int32,
        totalBytes uint64,
        out20[]uint8,
        outOff int32
    ) void {
        blk[rem] = 0x80U
        var i = rem + 1
        if i > 56 {
            while i < 64 {
                blk[i] = 0U
                i = i + 1
            }
            Sha1CompressBlock(st, blk, 0)
            i = 0
        }
        while i < 56 {
            blk[i] = 0U
            i = i + 1
        }
        let totalBits = totalBytes * 8UL
        WriteBe64(blk, 56, totalBits)
        Sha1CompressBlock(st, blk, 0)

        var w int32 = 0
        while w < 5 {
            let v = st[w]
            out20[outOff + (w * 4) + 0] = uint8((v >> 24) & 0xFFU)
            out20[outOff + (w * 4) + 1] = uint8((v >> 16) & 0xFFU)
            out20[outOff + (w * 4) + 2] = uint8((v >> 8) & 0xFFU)
            out20[outOff + (w * 4) + 3] = uint8(v & 0xFFU)
            w = w + 1
        }
    }

    /// Executes one 80-round FIPS 180-4 SHA-1 compression step on a 64-byte block.
    /// @param st Active 5-word SHA-1 chaining state.
    /// @param data Source byte array.
    /// @param off Starting byte offset of the 64-byte block in <paramref name="data"/>.
    private func Sha1CompressBlock(st[]uint32, data[]uint8, off int32) void {
        var i int32 = 0
        while i < 16 {
            let p = off + (i * 4)
            _shaW[i] = (uint32(data[p + 0]) << 24) |
            (uint32(data[p + 1]) << 16) |
            (uint32(data[p + 2]) << 8) |
            uint32(data[p + 3])
            i = i + 1
        }
        while i < 80 {
            let x = _shaW[i - 3] ^ _shaW[i - 8] ^ _shaW[i - 14] ^ _shaW[i - 16]
            _shaW[i] = (x << 1) | (x >> 31)
            i = i + 1
        }

        var a = st[0]
        var b = st[1]
        var c = st[2]
        var d = st[3]
        var e = st[4]

        i = 0
        while i < 80 {
            var f uint32 = 0U
            var k uint32 = 0U
            if i < 20 {
                f = (b & c) | ((~b) & d)
                k = 0x5A827999U
            } else if i < 40 {
                f = b ^ c ^ d
                k = 0x6ED9EBA1U
            } else if i < 60 {
                f = (b & c) | (b & d) | (c & d)
                k = 0x8F1BBCDCU
            } else {
                f = b ^ c ^ d
                k = 0xCA62C1D6U
            }
            let rotA = (a << 5) | (a >> 27)
            let temp = rotA + f + e + k + _shaW[i]
            e = d
            d = c
            c = (b << 30) | (b >> 2)
            b = a
            a = temp
            i = i + 1
        }

        st[0] = st[0] + a
        st[1] = st[1] + b
        st[2] = st[2] + c
        st[3] = st[3] + d
        st[4] = st[4] + e
    }

    /// Performs GF(2^8) multiplication by x modulo the AES polynomial `0x11B`.
    /// @param b Input field element byte.
    /// @returns Product `2 * b` in GF(2^8).
    private func XTime(b uint8) uint8 -> if (b & 0x80U) != 0U {
        uint8(((uint32(b) << 1) ^ 0x1BU) & 0xFFU)
    } else {
        uint8((uint32(b) << 1) & 0xFFU)
    }

    /// Performs GF(2^8) multiplication modulo `0x11B` for AES InvMixColumns.
    /// @param a First field byte.
    /// @param b Second field byte.
    /// @returns Product `a * b` in GF(2^8).
    private func GfMul(a uint8, b uint8) uint8 {
        var res uint8 = 0U
        var curA = a
        var curB = b
        var bit int32 = 0
        while bit < 8 {
            if (curB & 1U) != 0U {
                res = res ^ curA
            }
            curA = XTime(curA)
            curB = uint8(curB >> 1)
            bit = bit + 1
        }
        return res
    }

    /// Compares two byte slices lexicographically as unsigned bytes.
    /// @param a First byte array.
    /// @param aOff Starting offset in <paramref name="a"/>.
    /// @param b Second byte array.
    /// @param bOff Starting offset in <paramref name="b"/>.
    /// @param len Number of bytes to compare.
    /// @returns Negative when a is less than b, 0 when equal, or positive when a is greater than b.
    private func CompareSlices(a[]uint8, aOff int32, b[]uint8, bOff int32, len int32) int32 {
        var i int32 = 0
        while i < len {
            let av = int32(a[aOff + i])
            let bv = int32(b[bOff + i])
            if av != bv {
                return av - bv
            }
            i = i + 1
        }
        return 0
    }

    /// Reads an unsigned 64-bit integer in big-endian byte order.
    /// @param buf Source byte array.
    /// @param off Starting byte offset.
    /// @returns Decoded 64-bit integer.
    private func ReadBe64(buf[]uint8, off int32) uint64 -> (uint64(buf[off + 0]) << 56) |
    (uint64(buf[off + 1]) << 48) |
    (uint64(buf[off + 2]) << 40) |
    (uint64(buf[off + 3]) << 32) |
    (uint64(buf[off + 4]) << 24) |
    (uint64(buf[off + 5]) << 16) |
    (uint64(buf[off + 6]) << 8) |
    uint64(buf[off + 7])

    /// Writes an unsigned 64-bit integer in big-endian byte order.
    /// @param buf Destination byte array.
    /// @param off Starting byte offset.
    /// @param val 64-bit value to write.
    private func WriteBe64(buf[]uint8, off int32, val uint64) void {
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
