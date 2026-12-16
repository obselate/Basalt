package Basalt.Sip.Network

import Basalt.Sip.Common

/// HTTP/1.1 over TLS 1.3 client supporting Content-Length and chunked transfer-encoding responses streamed directly into caller VMO memory.
public shared class HttpsClient {
    /// Virtual base address inside Tls13Client's working window reserved for HTTP request and header assembly.
    private const HttpScratchVaddr uint64 = 0x000000800106E000UL

    /// Maximum HTTP response header bytes parsed before rejecting a malformed response.
    private const MaxHeaderBytes uint32 = 4096U

    /// Executes an authenticated HTTPS GET request over TLS 1.3 and writes the decoded response body directly into <paramref name="outVaddr"/>.
    /// @param dstIp Resolved server IPv4 address (or 0 to resolve <paramref name="hostAddr"/> via DNS).
    /// @param dstPort Destination HTTPS TCP port (defaults to 443 when 0).
    /// @param hostAddr Mapped readable virtual address of UTF-8 hostname / SNI.
    /// @param hostLen Exact byte length of hostname (1..253).
    /// @param pathAddr Mapped readable virtual address of UTF-8 HTTP request path (e.g. "/v1/index.json").
    /// @param pathLen Exact byte length of HTTP request path (1..512).
    /// @param rootCaPub 32-byte trusted Ed25519 Root CA public key.
    /// @param flags Request flags (NetFlagForceAes128Gcm, NetFlagForceChaCha20).
    /// @param outVaddr Mapped writable caller output VMO base address.
    /// @param maxOutBytes Maximum response body bytes writable into <paramref name="outVaddr"/>.
    /// @param outHttpStatus Receives the parsed HTTP status code (e.g. 200).
    /// @param outBodyLen Receives the exact number of decoded response body bytes written.
    /// @param outBodyFnv Receives the 64-bit FNV-1a digest of the response body.
    /// @param outCipher Receives the negotiated TLS 1.3 cipher suite (0x1303 or 0x1301).
    /// @returns RpcOk on verified HTTPS transfer, or an explicit negative RPC error code.
    public func Get(
        dstIp uint32,
        dstPort uint16,
        hostAddr uint64,
        hostLen uint32,
        pathAddr uint64,
        pathLen uint32,
        rootCaPub[]uint8,
        flags uint32,
        outVaddr uint64,
        maxOutBytes uint32,
        out outHttpStatus uint32,
        out outBodyLen uint32,
        out outBodyFnv uint64,
        out outCipher uint16
    ) int32 {
        outHttpStatus = 0U
        outBodyLen = 0U
        outBodyFnv = 0UL
        outCipher = 0U
        if hostLen == 0U || hostLen > 253U || pathLen == 0U || pathLen > InputNetworkProtocol.UrlPathMaxBytes {
            return SipServiceProtocol.RpcErrInvalid
        }

        var targetIp = dstIp
        if targetIp == 0U {
            var res0 uint64 = 0UL
            var res1 uint64 = 0UL
            var fromCache uint64 = 0UL
            let dSt = DnsResolver.Resolve(hostAddr, hostLen, false, out res0, out res1, out fromCache)
            if dSt != SipServiceProtocol.RpcOk {
                return dSt
            }
            targetIp = uint32(res0 & 0xFFFFFFFFUL)
        }
        let port = if dstPort == 0U {
            443U
        } else {
            dstPort
        }

        let hsSt = Tls13Client.ConnectHandshake(targetIp, port, hostAddr, hostLen, rootCaPub, flags)
        if hsSt != SipServiceProtocol.RpcOk {
            return hsSt
        }
        outCipher = Tls13Client.NegotiatedCipher

        let reqBuf = HttpScratchVaddr
        var reqPos uint32 = 0U
        AppendAscii(reqBuf, ref reqPos, "GET ")
        SipAbi.MemCopy(reqBuf + uint64(reqPos), pathAddr, uint64(pathLen))
        reqPos = reqPos + pathLen
        AppendAscii(reqBuf, ref reqPos, " HTTP/1.1\r\nHost: ")
        SipAbi.MemCopy(reqBuf + uint64(reqPos), hostAddr, uint64(hostLen))
        reqPos = reqPos + hostLen
        AppendAscii(reqBuf, ref reqPos, "\r\nUser-Agent: BasaltOS/1.0\r\nConnection: close\r\n\r\n")

        if !Tls13Client.SendApplicationData(reqBuf, reqPos) {
            Tls13Client.Close()
            return SipServiceProtocol.RpcErrIo
        }

        let hdrBuf = HttpScratchVaddr
        var hdrLen uint32 = 0U
        var headerDone = false
        var bodyWritten uint32 = 0U
        var expectedBodyLen uint32 = 0xFFFFFFFFU
        var isChunked = false

        while true {
            var got uint32 = 0U
            let dst = if !headerDone {
                hdrBuf + uint64(hdrLen)
            } else {
                outVaddr + uint64(bodyWritten)
            }
            let cap = if !headerDone {
                MaxHeaderBytes - hdrLen
            } else if maxOutBytes > bodyWritten {
                maxOutBytes - bodyWritten
            } else {
                0U
            }
            if cap == 0U {
                break
            }
            let rxSt = Tls13Client.RecvApplicationData(dst, cap, out got)
            if rxSt != SipServiceProtocol.RpcOk {
                Tls13Client.Close()
                return rxSt
            }
            if got == 0U {
                break
            }
            if !headerDone {
                hdrLen = hdrLen + got
                let sepPos = FindCrlfCrlf(hdrBuf, hdrLen)
                if sepPos >= 0 {
                    let bodyStart = uint32(sepPos) + 4U
                    outHttpStatus = ParseHttpStatus(hdrBuf, uint32(sepPos))
                    ParseHeaders(hdrBuf, uint32(sepPos), out expectedBodyLen, out isChunked)
                    let rem = hdrLen - bodyStart
                    if rem > 0U {
                        let take = if rem <= maxOutBytes {
                            rem
                        } else {
                            maxOutBytes
                        }
                        SipAbi.MemCopy(outVaddr, hdrBuf + uint64(bodyStart), uint64(take))
                        bodyWritten = take
                    }
                    headerDone = true
                    if !isChunked && expectedBodyLen != 0xFFFFFFFFU && bodyWritten >= expectedBodyLen {
                        bodyWritten = expectedBodyLen
                        break
                    }
                }
            } else {
                bodyWritten = bodyWritten + got
                if !isChunked && expectedBodyLen != 0xFFFFFFFFU && bodyWritten >= expectedBodyLen {
                    bodyWritten = expectedBodyLen
                    break
                }
            }
        }

        Tls13Client.Close()
        if !headerDone || outHttpStatus == 0U {
            return SipServiceProtocol.RpcErrIo
        }
        if isChunked {
            bodyWritten = DecodeChunkedInPlace(outVaddr, bodyWritten)
        }
        outBodyLen = bodyWritten
        outBodyFnv = SipServiceProtocol.ComputeFnv1a64(outVaddr, uint64(bodyWritten))
        return SipServiceProtocol.RpcOk
    }

    /// Searches for the "\r\n\r\n" HTTP header terminator inside <paramref name="buf"/>.
    /// @param buf Mapped buffer virtual address.
    /// @param len Current valid byte length.
    /// @returns Byte offset of the first '\r' of "\r\n\r\n", or -1 if not yet present.
    private func FindCrlfCrlf(buf uint64, len uint32) int32 {
        if len < 4U {
            return -1
        }
        var i uint32 = 0U
        while (i + 3U) < len {
            if SipAbi.ReadU8(buf + uint64(i)) == 0x0DU && SipAbi.ReadU8(buf + uint64(i + 1U)) == 0x0AU && SipAbi.ReadU8(
                buf + uint64(i + 2U)
            ) == 0x0DU &&
                SipAbi.ReadU8(buf + uint64(i + 3U)) == 0x0AU {
                return int32(i)
            }
            i = i + 1U
        }
        return -1
    }

    /// Parses the 3-digit HTTP status code from the "HTTP/1.x NNN" status line.
    /// @param buf Mapped header buffer virtual address.
    /// @param len Header byte length.
    /// @returns Parsed numeric status code (e.g. 200), or 0 if malformed.
    private func ParseHttpStatus(buf uint64, len uint32) uint32 {
        var sp uint32 = 0U
        while sp < len && SipAbi.ReadU8(buf + uint64(sp)) != 0x20U {
            sp = sp + 1U
        }
        if (sp + 3U) >= len {
            return 0U
        }
        let d0 = SipAbi.ReadU8(buf + uint64(sp + 1U))
        let d1 = SipAbi.ReadU8(buf + uint64(sp + 2U))
        let d2 = SipAbi.ReadU8(buf + uint64(sp + 3U))
        if d0 < 0x30U || d0 > 0x39U || d1 < 0x30U || d1 > 0x39U || d2 < 0x30U || d2 > 0x39U {
            return 0U
        }
        return (uint32(d0 - 0x30U) * 100U) + (uint32(d1 - 0x30U) * 10U) + uint32(d2 - 0x30U)
    }

    /// Scans HTTP/1.1 header lines for Content-Length and Transfer-Encoding: chunked.
    /// @param buf Mapped header buffer virtual address.
    /// @param len Header byte length (excluding final CRLFCRLF).
    /// @param outContentLength Receives parsed Content-Length or 0xFFFFFFFF if absent.
    /// @param outChunked Receives true when Transfer-Encoding includes "chunked".
    private func ParseHeaders(buf uint64, len uint32, out outContentLength uint32, out outChunked bool) void {
        outContentLength = 0xFFFFFFFFU
        outChunked = false
        var pos uint32 = 0U
        while pos < len {
            var lineEnd = pos
            while lineEnd < len && SipAbi.ReadU8(buf + uint64(lineEnd)) != 0x0AU {
                lineEnd = lineEnd + 1U
            }
            let lineLen = lineEnd - pos
            if StartsWithIgnoreCase(buf + uint64(pos), lineLen, "content-length:") {
                var vPos = pos + 15U
                while vPos < lineEnd && SipAbi.ReadU8(buf + uint64(vPos)) == 0x20U {
                    vPos = vPos + 1U
                }
                var val uint32 = 0U
                var anyDigit = false
                while vPos < lineEnd {
                    let ch = SipAbi.ReadU8(buf + uint64(vPos))
                    if ch >= 0x30U && ch <= 0x39U {
                        val = (val * 10U) + uint32(ch - 0x30U)
                        anyDigit = true
                    } else {
                        break
                    }
                    vPos = vPos + 1U
                }
                if anyDigit {
                    outContentLength = val
                }
            } else if StartsWithIgnoreCase(buf + uint64(pos), lineLen, "transfer-encoding:") {
                if ContainsIgnoreCase(buf + uint64(pos + 18U), lineLen - 18U, "chunked") {
                    outChunked = true
                }
            }
            pos = lineEnd + 1U
        }
    }

    /// Decodes an HTTP/1.1 chunked transfer-encoded body in place at <paramref name="buf"/>.
    /// @param buf Mapped response body buffer.
    /// @param rawLen Raw encoded byte length.
    /// @returns Decoded contiguous body byte length.
    private func DecodeChunkedInPlace(buf uint64, rawLen uint32) uint32 {
        var rd uint32 = 0U
        var wr uint32 = 0U
        while rd < rawLen {
            var chunkSize uint32 = 0U
            var sawHex = false
            while rd < rawLen {
                let ch = SipAbi.ReadU8(buf + uint64(rd))
                if ch == 0x0DU || ch == 0x0AU || ch == 0x3BU {
                    break
                }
                let nib = DecodeHex(ch)
                if nib > 15U {
                    return wr
                }
                chunkSize = (chunkSize << 4) | nib
                sawHex = true
                rd = rd + 1U
            }
            while rd < rawLen && SipAbi.ReadU8(buf + uint64(rd)) != 0x0AU {
                rd = rd + 1U
            }
            if rd < rawLen {
                rd = rd + 1U
            }
            if !sawHex || chunkSize == 0U || (rd + chunkSize) > rawLen {
                break
            }
            var k uint32 = 0U
            while k < chunkSize {
                SipAbi.WriteU8(buf + uint64(wr + k), SipAbi.ReadU8(buf + uint64(rd + k)))
                k = k + 1U
            }
            wr = wr + chunkSize
            rd = rd + chunkSize
            if (rd + 1U) < rawLen && SipAbi.ReadU8(buf + uint64(rd)) == 0x0DU {
                rd = rd + 2U
            }
        }
        return wr
    }

    /// Appends ASCII string <paramref name="text"/> into mapped memory at <paramref name="dst"/> + <paramref name="pos"/>.
    /// @param dst Destination virtual base address.
    /// @param pos In/out byte cursor.
    /// @param text ASCII string literal to write.
    private func AppendAscii(dst uint64, ref pos uint32, text string) void {
        var i int32 = 0
        while i < text.Length {
            SipAbi.WriteU8(dst + uint64(pos), uint8(text[i]))
            pos = pos + 1U
            i = i + 1
        }
    }

    /// Case-insensitively checks whether bytes at <paramref name="addr"/> begin with ASCII literal <paramref name="prefix"/>.
    /// @param addr Mapped source buffer virtual address.
    /// @param len Available byte length at <paramref name="addr"/>.
    /// @param prefix Lowercase ASCII prefix literal.
    /// @returns True when the prefix matches.
    private func StartsWithIgnoreCase(addr uint64, len uint32, prefix string) bool {
        if len < uint32(prefix.Length) {
            return false
        }
        var i int32 = 0
        while i < prefix.Length {
            var c = SipAbi.ReadU8(addr + uint64(i))
            if c >= 0x41U && c <= 0x5AU {
                c = uint8(uint32(c) + 32U)
            }
            if c != uint8(prefix[i]) {
                return false
            }
            i = i + 1
        }
        return true
    }

    /// Case-insensitively searches for ASCII literal <paramref name="needle"/> inside <paramref name="addr"/>.
    /// @param addr Mapped source buffer virtual address.
    /// @param len Available byte length.
    /// @param needle Lowercase ASCII substring literal.
    /// @returns True when found.
    private func ContainsIgnoreCase(addr uint64, len uint32, needle string) bool {
        let nLen = uint32(needle.Length)
        if nLen == 0U || len < nLen {
            return false
        }
        var off uint32 = 0U
        while (off + nLen) <= len {
            if StartsWithIgnoreCase(addr + uint64(off), len - off, needle) {
                return true
            }
            off = off + 1U
        }
        return false
    }

    /// Decodes one ASCII hex digit into 0..15, or 255 if invalid.
    /// @param ch ASCII byte.
    /// @returns Nibble value 0..15 or 255.
    private func DecodeHex(ch uint8) uint32 {
        if ch >= 0x30U && ch <= 0x39U {
            return uint32(ch - 0x30U)
        }
        if ch >= 0x41U && ch <= 0x46U {
            return uint32(ch - 0x41U) + 10U
        }
        if ch >= 0x61U && ch <= 0x66U {
            return uint32(ch - 0x61U) + 10U
        }
        return 255U
    }
}
