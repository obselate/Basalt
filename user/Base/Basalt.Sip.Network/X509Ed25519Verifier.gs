package Basalt.Sip.Network

import Basalt.Sip.Common

/// Pure-G# ASN.1 DER X.509v3 certificate parser and Ed25519 trust-anchor and SAN dNSName verifier.
public shared class X509Ed25519Verifier {
    /// Reusable 64-byte X.509 certificate Ed25519 signature buffer.
    private var _sigBytes[]uint8 = [64]uint8{}

    /// Verifies a DER-encoded X.509v3 leaf certificate against <paramref name="rootCaPub"/> and <paramref name="hostAddr"/>, extracting the leaf Ed25519 public key.
    /// @param certAddr Mapped readable virtual address of the DER leaf certificate.
    /// @param certLen Exact byte length of the DER leaf certificate.
    /// @param rootCaPub 32-byte trusted Ed25519 Root CA public key.
    /// @param hostAddr Mapped readable virtual address of the expected UTF-8 hostname (SNI).
    /// @param hostLen Exact byte length of the expected hostname.
    /// @param outLeafPub 32-byte destination array receiving the verified leaf Ed25519 public key.
    /// @returns RpcOk on valid chain and SAN match, RpcErrTlsUntrustedCert on signature/format failure, or RpcErrTlsHostnameMismatch on SAN mismatch.
    public func VerifyLeafCert(
        certAddr uint64,
        certLen uint32,
        rootCaPub[]uint8,
        hostAddr uint64,
        hostLen uint32,
        outLeafPub[]uint8
    ) int32 {
        if certLen < 64U || certLen > 16384U || hostLen == 0U || hostLen > 253U {
            return SipServiceProtocol.RpcErrTlsUntrustedCert
        }

        var pos uint32 = 0U
        var seqOff uint32 = 0U
        var seqLen uint32 = 0U
        if !ReadDerElement(certAddr, certLen, ref pos, 0x30U, out seqOff, out seqLen) {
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
        let tbsTotalLen = cPos - tbsStart

        var algOff uint32 = 0U
        var algLen uint32 = 0U
        if !ReadDerElement(certAddr, certEnd, ref cPos, 0x30U, out algOff, out algLen) {
            return SipServiceProtocol.RpcErrTlsUntrustedCert
        }
        if !IsEd25519AlgId(certAddr, algOff, algLen) {
            return SipServiceProtocol.RpcErrTlsUntrustedCert
        }

        var sigOff uint32 = 0U
        var sigLen uint32 = 0U
        if !ReadDerElement(certAddr, certEnd, ref cPos, 0x03U, out sigOff, out sigLen) {
            return SipServiceProtocol.RpcErrTlsUntrustedCert
        }
        if sigLen != 65U || SipAbi.ReadU8(certAddr + uint64(sigOff)) != 0U {
            return SipServiceProtocol.RpcErrTlsUntrustedCert
        }
        var i int32 = 0
        while i < 64 {
            _sigBytes[i] = SipAbi.ReadU8(certAddr + uint64(sigOff + 1U) + uint64(i))
            i = i + 1
        }

        if !Curve25519AndEd25519.Ed25519VerifyAddr(rootCaPub, certAddr + uint64(tbsStart), tbsTotalLen, _sigBytes) {
            return SipServiceProtocol.RpcErrTlsUntrustedCert
        }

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
            !ReadDerElement(certAddr, tbsEnd, ref tPos, 0x30U, out elemOff, out elemLen) ||
            !ReadDerElement(certAddr, tbsEnd, ref tPos, 0x30U, out validityOff, out validityLen) ||
            !ReadDerElement(certAddr, tbsEnd, ref tPos, 0x30U, out elemOff, out elemLen) {
            return SipServiceProtocol.RpcErrTlsUntrustedCert
        }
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
        if !ExtractEd25519Spki(certAddr, spkiOff, spkiLen, outLeafPub) {
            return SipServiceProtocol.RpcErrTlsUntrustedCert
        }

        var sanMatched = false
        while tPos < tbsEnd {
            let tag = SipAbi.ReadU8(certAddr + uint64(tPos))
            if !ReadDerElement(certAddr, tbsEnd, ref tPos, tag, out elemOff, out elemLen) {
                return SipServiceProtocol.RpcErrTlsUntrustedCert
            }
            if tag == 0xA3U {
                sanMatched = CheckExtensionsForSan(certAddr, elemOff, elemOff + elemLen, hostAddr, hostLen)
                break
            }
        }

        return if sanMatched {
            SipServiceProtocol.RpcOk
        } else {
            SipServiceProtocol.RpcErrTlsHostnameMismatch
        }
    }

    /// Parses X.509 Validity SEQUENCE { notBefore Time, notAfter Time } into Unix UTC seconds.
    /// @param baseAddr Certificate DER base address.
    /// @param off Body offset of the Validity SEQUENCE.
    /// @param len Body byte length of the Validity SEQUENCE.
    /// @param outNotBefore Receives the notBefore Unix UTC timestamp.
    /// @param outNotAfter Receives the notAfter Unix UTC timestamp.
    /// @returns True when both timestamps are valid UTCTime or GeneralizedTime values and notBefore <= notAfter.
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

    /// Parses one ASN.1 UTCTime (tag 0x17, YYMMDDHHMMSSZ) or GeneralizedTime (tag 0x18, YYYYMMDDHHMMSSZ) element into Unix UTC seconds.
    /// @param baseAddr Certificate DER base address.
    /// @param limit End offset inside <paramref name="baseAddr"/>.
    /// @param pos In/out cursor offset advanced past the element.
    /// @param outUnixSec Receives parsed Unix UTC seconds.
    /// @returns True when the time element was valid.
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
            if !ReadTwoDigits(vAddr + 0UL, out yy) {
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
            if !ReadTwoDigits(vAddr + 0UL, out cc) || !ReadTwoDigits(vAddr + 2UL, out yy) {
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
    /// @param addr Readable virtual address of two ASCII bytes.
    /// @param outVal Receives decimal value 0..99.
    /// @returns True when both bytes are ASCII digits '0'..'9'.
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

    /// Parses SubjectPublicKeyInfo and extracts a 32-byte Ed25519 public key into <paramref name="outPub"/>.
    /// @param baseAddr Certificate DER base address.
    /// @param off Body offset of SubjectPublicKeyInfo SEQUENCE.
    /// @param len Body byte length of SubjectPublicKeyInfo SEQUENCE.
    /// @param outPub 32-byte destination array.
    /// @returns True when the SPKI contains an Ed25519 OID and a 32-byte BIT STRING public key.
    private func ExtractEd25519Spki(baseAddr uint64, off uint32, len uint32, outPub[]uint8) bool {
        let end = off + len
        var pos = off
        var algOff uint32 = 0U
        var algLen uint32 = 0U
        if !ReadDerElement(baseAddr, end, ref pos, 0x30U, out algOff, out algLen) {
            return false
        }
        if !IsEd25519AlgId(baseAddr, algOff, algLen) {
            return false
        }
        var keyOff uint32 = 0U
        var keyLen uint32 = 0U
        if !ReadDerElement(baseAddr, end, ref pos, 0x03U, out keyOff, out keyLen) {
            return false
        }
        if keyLen != 33U || SipAbi.ReadU8(baseAddr + uint64(keyOff)) != 0U {
            return false
        }
        var i int32 = 0
        while i < 32 {
            outPub[i] = SipAbi.ReadU8(baseAddr + uint64(keyOff + 1U) + uint64(i))
            i = i + 1
        }
        return true
    }

    /// Checks whether an AlgorithmIdentifier body contains OID 1.3.101.112 (Ed25519: 06 03 2B 65 70).
    /// @param baseAddr Certificate DER base address.
    /// @param off Body offset of AlgorithmIdentifier SEQUENCE.
    /// @param len Body byte length.
    /// @returns True when the OID is Ed25519.
    private func IsEd25519AlgId(baseAddr uint64, off uint32, len uint32) bool {
        let end = off + len
        var pos = off
        var oidOff uint32 = 0U
        var oidLen uint32 = 0U
        if !ReadDerElement(baseAddr, end, ref pos, 0x06U, out oidOff, out oidLen) {
            return false
        }
        return oidLen == 3U && SipAbi.ReadU8(baseAddr + uint64(oidOff)) == 0x2BU && SipAbi.ReadU8(
            baseAddr + uint64(oidOff + 1U)
        ) == 0x65U &&
            SipAbi.ReadU8(baseAddr + uint64(oidOff + 2U)) == 0x70U
    }

    /// Walks an X.509v3 [3] EXPLICIT extensions container to locate OID 2.5.29.17 (subjectAltName) and match any dNSName entry against <paramref name="hostAddr"/>.
    /// @param baseAddr Certificate DER base address.
    /// @param off Body offset inside [3] EXPLICIT.
    /// @param end End offset of [3] EXPLICIT.
    /// @param hostAddr Expected hostname virtual address.
    /// @param hostLen Expected hostname byte length.
    /// @returns True when at least one SAN dNSName matched <paramref name="hostAddr"/>.
    private func CheckExtensionsForSan(baseAddr uint64, off uint32, end uint32, hostAddr uint64, hostLen uint32) bool {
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
            if fPos < extEnd && SipAbi.ReadU8(baseAddr + uint64(fPos)) == 0x01U {
                var critOff uint32 = 0U
                var critLen uint32 = 0U
                if !ReadDerElement(baseAddr, extEnd, ref fPos, 0x01U, out critOff, out critLen) {
                    return false
                }
            }
            var valOff uint32 = 0U
            var valLen uint32 = 0U
            if !ReadDerElement(baseAddr, extEnd, ref fPos, 0x04U, out valOff, out valLen) {
                return false
            }
            if oidLen == 3U && SipAbi.ReadU8(baseAddr + uint64(oidOff)) == 0x55U && SipAbi.ReadU8(
                baseAddr + uint64(oidOff + 1U)
            ) == 0x1DU &&
                SipAbi.ReadU8(baseAddr + uint64(oidOff + 2U)) == 0x11U {
                return MatchSanGeneralNames(baseAddr, valOff, valOff + valLen, hostAddr, hostLen)
            }
        }
        return false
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
            if tag == 0x82U && MatchDnsPattern(baseAddr + uint64(itemOff), itemLen, hostAddr, hostLen) {
                return true
            }
        }
        return false
    }

    /// Performs RFC 6125 case-insensitive exact or single-label left-most wildcard DNS matching.
    /// @param patAddr Certificate SAN dNSName virtual address.
    /// @param patLen Certificate SAN dNSName byte length.
    /// @param hostAddr Expected hostname virtual address.
    /// @param hostLen Expected hostname byte length.
    /// @returns True when <paramref name="hostAddr"/> matches <paramref name="patAddr"/>.
    public func MatchDnsPattern(patAddr uint64, patLen uint32, hostAddr uint64, hostLen uint32) bool {
        if patLen == 0U || hostLen == 0U || patLen > 253U || hostLen > 253U {
            return false
        }
        var chk uint32 = 0U
        while chk < patLen {
            let pb = SipAbi.ReadU8(patAddr + uint64(chk))
            if pb <= 0x20U || pb >= 0x7FU {
                return false
            }
            chk = chk + 1U
        }
        chk = 0U
        while chk < hostLen {
            let hb = SipAbi.ReadU8(hostAddr + uint64(chk))
            if hb <= 0x20U || hb >= 0x7FU {
                return false
            }
            chk = chk + 1U
        }
        if patLen >= 3U && SipAbi.ReadU8(patAddr) == 0x2AU && SipAbi.ReadU8(patAddr + 1UL) == 0x2EU {
            var suffixHasDot = false
            var pIdx uint32 = 2U
            var prevDot = true
            while pIdx < patLen {
                let pc = SipAbi.ReadU8(patAddr + uint64(pIdx))
                if pc == 0x2AU {
                    return false
                }
                if pc == 0x2EU {
                    if prevDot || (pIdx + 1U) >= patLen {
                        return false
                    }
                    suffixHasDot = true
                    prevDot = true
                } else {
                    prevDot = false
                }
                pIdx = pIdx + 1U
            }
            if !suffixHasDot {
                return false
            }
            var dotPos uint32 = 0U
            var foundDot = false
            while dotPos < hostLen {
                let hc = SipAbi.ReadU8(hostAddr + uint64(dotPos))
                if hc == 0x2AU {
                    return false
                }
                if hc == 0x2EU {
                    foundDot = true
                    break
                }
                dotPos = dotPos + 1U
            }
            if !foundDot || dotPos == 0U {
                return false
            }
            let suffixLen = hostLen - dotPos
            if suffixLen != (patLen - 1U) {
                return false
            }
            var k uint32 = 0U
            while k < suffixLen {
                if ToLowerAscii(SipAbi.ReadU8(patAddr + 1UL + uint64(k))) !=
                ToLowerAscii(SipAbi.ReadU8(hostAddr + uint64(dotPos + k))) {
                    return false
                }
                k = k + 1U
            }
            return true
        }
        if patLen != hostLen {
            return false
        }
        var i uint32 = 0U
        while i < patLen {
            let pb = SipAbi.ReadU8(patAddr + uint64(i))
            if pb == 0x2AU || ToLowerAscii(pb) != ToLowerAscii(SipAbi.ReadU8(hostAddr + uint64(i))) {
                return false
            }
            i = i + 1U
        }
        return true
    }

    /// Parses one DER TLV element expecting <paramref name="expectedTag"/>, advancing <paramref name="pos"/> past the value bytes.
    /// @param baseAddr DER buffer base address.
    /// @param limit End boundary offset inside <paramref name="baseAddr"/>.
    /// @param pos In/out offset cursor.
    /// @param expectedTag Expected ASN.1 tag byte.
    /// @param outValOff Receives value start offset inside <paramref name="baseAddr"/>.
    /// @param outValLen Receives value byte length.
    /// @returns True when a well-formed DER TLV matched <paramref name="expectedTag"/> within bounds.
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
        if (pos + 2U) > limit {
            return false
        }
        if SipAbi.ReadU8(baseAddr + uint64(pos)) != expectedTag {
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

    /// Converts an ASCII uppercase letter to lowercase.
    /// @param ch Input byte.
    /// @returns Lowercased byte.
    private func ToLowerAscii(ch uint8) uint8 ->
    if ch >= 0x41U && ch <= 0x5AU {
        uint8(uint32(ch) + 32U)
    } else {
        ch
    }
}
