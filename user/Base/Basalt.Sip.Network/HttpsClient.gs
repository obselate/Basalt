package Basalt.Sip.Network

import Basalt.Sip.Common

/// HTTP/1.1 over TLS 1.3 client supporting dual-stack IPv4/IPv6, bounded HTTPS redirect following with downgrade protection, Content-Length and incremental chunked transfer-encoding, and unlimited streaming downloads.
public shared class HttpsClient {
    /// Virtual base address inside Tls13Client's working window reserved for post-handshake HTTP request, header, and prefetch staging (32 KB).
    private const HttpScratchVaddr uint64 = 0x000000800106E000UL

    /// Maximum HTTP response header bytes parsed before rejecting a malformed response (16 KB).
    private const MaxHeaderBytes uint32 = 16384U

    /// Offset inside <see cref="HttpScratchVaddr"/> for prefetched response body bytes (16 KB).
    private const OffPrefetch uint64 = 16384UL

    /// Byte capacity of the prefetched response body staging buffer (matches MaxHeaderBytes so zero body bytes are truncated).
    private const PrefetchCap uint32 = 16384U

    /// Maximum HTTP redirect request-target path length in bytes (8 KB, meeting RFC 9110 Section 4.1 8,000-octet recommendation).
    private const MaxRedirectPathBytes uint32 = 8192U

    /// Maximum HTTP Location header value length in bytes (scheme, host, port, and 8 KB path).
    private const MaxLocationBytes uint32 = 8448U

    /// Maximum number of HTTP 301/302/307/308 redirects followed per request before returning RpcErrTooManyRedirects.
    private const MaxRedirects uint32 = 5U

    /// Sentinel indicating unknown HTTP Content-Length (chunked or close-delimited response).
    public const UnknownContentLength uint64 = 0xFFFFFFFFFFFFFFFFUL

    /// True while a streaming HTTPS response session is open.
    private var _streamActive bool = false

    /// Owning client session slot index (-1 for internal callers).
    private var _streamOwner int32 = -1

    /// Monotonic active HTTPS stream identifier.
    private var _streamId uint64 = 0UL

    /// Monotonic stream identifier generator.
    private var _nextStreamId uint64 = 1UL

    /// True when the active stream uses HTTP/1.1 Transfer-Encoding: chunked.
    private var _streamChunked bool = false

    /// Expected Content-Length for non-chunked streams, or <see cref="UnknownContentLength"/>.
    private var _streamContentLen uint64 = UnknownContentLength

    /// Total decoded body bytes already delivered to the caller for the active stream.
    private var _streamDelivered uint64 = 0UL

    /// True once the active stream reached logical end-of-body.
    private var _streamEof bool = false

    /// Current unread byte offset inside the prefetch buffer at <see cref="OffPrefetch"/>.
    private var _prefetchOff uint32 = 0U

    /// Current unread byte count inside the prefetch buffer at <see cref="OffPrefetch"/>.
    private var _prefetchLen uint32 = 0U

    /// Remaining data bytes in the current HTTP chunked block.
    private var _chunkRem uint32 = 0U

    /// True when a chunk's trailing CRLF must be consumed before reading the next chunk header.
    private var _chunkNeedCrlf bool = false

    /// Active host staging array (preserved across redirect handshakes).
    private var _curHost[]uint8 = [256]uint8{}

    /// Active path staging array (preserved across redirect handshakes, 8 KB per RFC 9110 Section 4.1).
    private var _curPath[]uint8 = [8192]uint8{}

    /// Parsed Location header value staging array grown dynamically up to MaxLocationBytes.
    private var _locBuf[]uint8 = [640]uint8{}

    /// Executes a one-shot authenticated HTTPS GET request over TLS 1.3 (IPv4 or IPv6) with bounded redirect following and writes the decoded response body directly into <paramref name="outVaddr"/>.
    /// @param dstIp Resolved server IPv4 address (or 0 to resolve via DNS).
    /// @param dstHi Resolved server IPv6 upper 64 bits when `NetFlagUseIpv6` is set (or 0 to resolve AAAA).
    /// @param dstLo Resolved server IPv6 lower 64 bits when `NetFlagUseIpv6` is set.
    /// @param dstPort Destination HTTPS TCP port (defaults to 443 when 0).
    /// @param hostAddr Mapped readable virtual address of UTF-8 hostname / SNI.
    /// @param hostLen Exact byte length of hostname (1..253).
    /// @param pathAddr Mapped readable virtual address of UTF-8 HTTP request path.
    /// @param pathLen Exact byte length of HTTP request path (1..512).
    /// @param rootCaPub 32-byte fallback or pinned Ed25519 Root CA public key.
    /// @param flags Request flags (`NetFlagForce*`, `NetFlagPinnedRootKey`, `NetFlagUseIpv6`, `NetFlagNoRedirects`).
    /// @param outVaddr Mapped writable caller output VMO base address.
    /// @param maxOutBytes Maximum response body bytes writable into <paramref name="outVaddr"/>.
    /// @param outHttpStatus Receives the final parsed HTTP status code.
    /// @param outBodyLen Receives the exact number of decoded response body bytes written.
    /// @param outBodyFnv Receives the 64-bit FNV-1a digest of the response body.
    /// @param outCipher Receives the negotiated TLS 1.3 cipher suite.
    /// @returns RpcOk on verified HTTPS transfer, or an explicit negative RPC error code.
    public func Get(
        dstIp uint32,
        dstHi uint64,
        dstLo uint64,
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

        var contentLen uint64 = 0UL
        var streamId uint64 = 0UL
        let openSt = OpenStream(
            -1,
            dstIp,
            dstHi,
            dstLo,
            dstPort,
            hostAddr,
            hostLen,
            pathAddr,
            pathLen,
            rootCaPub,
            flags,
            out outHttpStatus,
            out contentLen,
            out outCipher,
            out streamId
        )
        if openSt != SipServiceProtocol.RpcOk {
            return openSt
        }

        var written uint32 = 0U
        var eof = false
        while !eof && written < maxOutBytes {
            var got uint32 = 0U
            let rSt = ReadStreamChunk(streamId, -1, outVaddr + uint64(written), maxOutBytes - written, out got, out eof)
            if rSt != SipServiceProtocol.RpcOk {
                CloseStream(streamId, -1)
                return rSt
            }
            written = written + got
            if got == 0U && eof {
                break
            }
        }
        CloseStream(streamId, -1)
        outBodyLen = written
        outBodyFnv = SipServiceProtocol.ComputeFnv1a64(outVaddr, uint64(written))
        return SipServiceProtocol.RpcOk
    }

    /// Opens a streaming authenticated HTTPS GET request over TLS 1.3, following up to 5 HTTPS redirects while strictly rejecting `http://` downgrades and redirect loops.
    /// @param ownerClient Owning client session slot index (-1 for internal callers).
    /// @param dstIp Optional pre-resolved IPv4 address (0 triggers DNS A lookup).
    /// @param dstHi Optional pre-resolved IPv6 upper 64 bits when `NetFlagUseIpv6` is set (0 triggers DNS AAAA lookup).
    /// @param dstLo Optional pre-resolved IPv6 lower 64 bits.
    /// @param dstPort Destination HTTPS TCP port (0 defaults to 443).
    /// @param hostAddr Mapped readable virtual address of UTF-8 hostname / SNI.
    /// @param hostLen Exact byte length of hostname (1..253).
    /// @param pathAddr Mapped readable virtual address of UTF-8 HTTP request path.
    /// @param pathLen Exact byte length of HTTP request path (1..512).
    /// @param rootCaPub 32-byte fallback or pinned Ed25519 Root CA public key.
    /// @param flags Request flags bitmask.
    /// @param outHttpStatus Receives the final HTTP status code.
    /// @param outContentLen Receives the parsed Content-Length or <see cref="UnknownContentLength"/>.
    /// @param outCipher Receives the negotiated TLS 1.3 cipher suite.
    /// @param outStreamId Receives the non-zero stream handle identifier.
    /// @returns RpcOk when headers are parsed and the stream is ready for <see cref="ReadStreamChunk"/>, or an explicit negative RPC error code.
    public func OpenStream(
        ownerClient int32,
        dstIp uint32,
        dstHi uint64,
        dstLo uint64,
        dstPort uint16,
        hostAddr uint64,
        hostLen uint32,
        pathAddr uint64,
        pathLen uint32,
        rootCaPub[]uint8,
        flags uint32,
        out outHttpStatus uint32,
        out outContentLen uint64,
        out outCipher uint16,
        out outStreamId uint64
    ) int32 {
        outHttpStatus = 0U
        outContentLen = UnknownContentLength
        outCipher = 0U
        outStreamId = 0UL
        if _streamActive {
            return SipServiceProtocol.RpcErrNoSpace
        }
        if hostLen == 0U || hostLen > 253U || pathLen == 0U || pathLen > InputNetworkProtocol.UrlPathMaxBytes {
            return SipServiceProtocol.RpcErrInvalid
        }
        if !Tls13Client.EnsureInitialized() {
            return SipServiceProtocol.RpcErrNoSpace
        }

        CopyFromMem(hostAddr, _curHost, hostLen)
        var curHostLen = hostLen
        CopyFromMem(pathAddr, _curPath, pathLen)
        var curPathLen = pathLen
        if !IsSafeHttpTokenBytes(_curHost, curHostLen) ||
            !IsSafeHttpTokenBytes(_curPath, curPathLen) ||
            _curPath[0] != 0x2FU {
            return SipServiceProtocol.RpcErrInvalid
        }
        var curIp4 = dstIp
        var curIp6Hi = dstHi
        var curIp6Lo = dstLo
        var curPort = if dstPort == 0U {
            443U
        } else {
            dstPort
        }
        let useIpv6 = (flags & InputNetworkProtocol.NetFlagUseIpv6) != 0U
        let allowRedirects = (flags & InputNetworkProtocol.NetFlagNoRedirects) == 0U

        var hop uint32 = 0U
        while true {
            var hsSt int32 = SipServiceProtocol.RpcOk
            let tmpHostAddr = HttpScratchVaddr
            CopyToMem(_curHost, curHostLen, tmpHostAddr)
            if useIpv6 {
                var tHi = curIp6Hi
                var tLo = curIp6Lo
                if tHi == 0UL && tLo == 0UL {
                    var fromCache uint64 = 0UL
                    let dSt = DnsResolver.Resolve(tmpHostAddr, curHostLen, true, out tHi, out tLo, out fromCache)
                    if dSt != SipServiceProtocol.RpcOk {
                        return dSt
                    }
                }
                CopyToMem(_curHost, curHostLen, tmpHostAddr)
                hsSt = Tls13Client.ConnectHandshakeIpv6(tHi, tLo, curPort, tmpHostAddr, curHostLen, rootCaPub, flags)
            } else {
                var tIp = curIp4
                if tIp == 0U {
                    var res0 uint64 = 0UL
                    var res1 uint64 = 0UL
                    var fromCache uint64 = 0UL
                    let dSt = DnsResolver.Resolve(tmpHostAddr, curHostLen, false, out res0, out res1, out fromCache)
                    if dSt != SipServiceProtocol.RpcOk {
                        return dSt
                    }
                    tIp = uint32(res0 & 0xFFFFFFFFUL)
                }
                CopyToMem(_curHost, curHostLen, tmpHostAddr)
                hsSt = Tls13Client.ConnectHandshake(tIp, curPort, tmpHostAddr, curHostLen, rootCaPub, flags)
            }
            if hsSt != SipServiceProtocol.RpcOk {
                return hsSt
            }
            let cipher = Tls13Client.NegotiatedCipher

            let reqBuf = HttpScratchVaddr
            var reqPos uint32 = 0U
            AppendAscii(reqBuf, ref reqPos, "GET ")
            CopyToMem(_curPath, curPathLen, reqBuf + uint64(reqPos))
            reqPos = reqPos + curPathLen
            AppendAscii(reqBuf, ref reqPos, " HTTP/1.1\r\nHost: ")
            CopyToMem(_curHost, curHostLen, reqBuf + uint64(reqPos))
            reqPos = reqPos + curHostLen
            AppendAscii(reqBuf, ref reqPos, "\r\nUser-Agent: BasaltOS/1.0\r\nConnection: close\r\n\r\n")

            if !Tls13Client.SendApplicationData(reqBuf, reqPos) {
                Tls13Client.Close()
                return SipServiceProtocol.RpcErrIo
            }

            let hdrBuf = HttpScratchVaddr
            var hdrLen uint32 = 0U
            var sepPos int32 = -1
            while sepPos < 0 {
                if hdrLen >= MaxHeaderBytes {
                    Tls13Client.Close()
                    return SipServiceProtocol.RpcErrIo
                }
                var got uint32 = 0U
                let rxSt = Tls13Client.RecvApplicationData(hdrBuf + uint64(hdrLen), MaxHeaderBytes - hdrLen, out got)
                if rxSt != SipServiceProtocol.RpcOk {
                    Tls13Client.Close()
                    return rxSt
                }
                if got == 0U {
                    break
                }
                hdrLen = hdrLen + got
                sepPos = FindCrlfCrlf(hdrBuf, hdrLen)
            }
            if sepPos < 0 {
                Tls13Client.Close()
                return SipServiceProtocol.RpcErrIo
            }

            let httpStatus = ParseHttpStatus(hdrBuf, uint32(sepPos))
            if httpStatus == 0U {
                Tls13Client.Close()
                return SipServiceProtocol.RpcErrIo
            }
            var contentLen uint64 = UnknownContentLength
            var isChunked = false
            var locLen uint32 = 0U
            if !ParseHeaders(hdrBuf, uint32(sepPos), out contentLen, out isChunked, out locLen) {
                Tls13Client.Close()
                return SipServiceProtocol.RpcErrIo
            }

            let isRedirect = httpStatus == 301U || httpStatus == 302U || httpStatus == 307U || httpStatus == 308U
            if isRedirect && allowRedirects && locLen > 0U {
                Tls13Client.Close()
                if hop >= MaxRedirects {
                    return SipServiceProtocol.RpcErrTooManyRedirects
                }
                var hostChanged = false
                let redirSt = ApplyRedirectLocation(
                    _locBuf,
                    locLen,
                    ref curHostLen,
                    ref curPathLen,
                    ref curPort,
                    out hostChanged
                )
                if redirSt != SipServiceProtocol.RpcOk {
                    return redirSt
                }
                if hostChanged {
                    curIp4 = 0U
                    curIp6Hi = 0UL
                    curIp6Lo = 0UL
                }
                hop = hop + 1U
                continue
            }

            let bodyStart = uint32(sepPos) + 4U
            let rem = hdrLen - bodyStart
            _prefetchOff = 0U
            _prefetchLen = 0U
            if rem > 0U {
                let take = if rem <= PrefetchCap {
                    rem
                } else {
                    PrefetchCap
                }
                SipAbi.MemCopy(HttpScratchVaddr + OffPrefetch, hdrBuf + uint64(bodyStart), uint64(take))
                _prefetchLen = take
            }

            _streamActive = true
            _streamOwner = ownerClient
            _streamId = _nextStreamId
            _nextStreamId = _nextStreamId + 1UL
            _streamChunked = isChunked
            _streamContentLen = contentLen
            _streamDelivered = 0UL
            _streamEof = !isChunked && contentLen == 0UL
            _chunkRem = 0U
            _chunkNeedCrlf = false

            outHttpStatus = httpStatus
            outContentLen = contentLen
            outCipher = cipher
            outStreamId = _streamId
            return SipServiceProtocol.RpcOk
        }
        return SipServiceProtocol.RpcErrIo
    }

    /// Reads the next decoded response body chunk (up to <paramref name="maxBytes"/>) from an open HTTPS stream into <paramref name="dstAddr"/>.
    /// @param streamId Stream identifier returned by <see cref="OpenStream"/>.
    /// @param ownerClient Caller client session index (-1 for internal callers).
    /// @param dstAddr Mapped writable destination buffer virtual address.
    /// @param maxBytes Maximum number of decoded bytes to copy.
    /// @param outRead Receives the exact number of decoded bytes written (0 on EOF).
    /// @param outEof Receives true when the end of the HTTP response body has been reached.
    /// @returns RpcOk on data or EOF, or an explicit negative RPC error code.
    public func ReadStreamChunk(
        streamId uint64,
        ownerClient int32,
        dstAddr uint64,
        maxBytes uint32,
        out outRead uint32,
        out outEof bool
    ) int32 {
        outRead = 0U
        outEof = false
        if !_streamActive || _streamId != streamId || _streamOwner != ownerClient {
            return SipServiceProtocol.RpcErrInvalid
        }
        if _streamEof {
            outEof = true
            return SipServiceProtocol.RpcOk
        }
        if maxBytes == 0U {
            return SipServiceProtocol.RpcOk
        }

        if _streamChunked {
            return ReadChunkedDecoded(dstAddr, maxBytes, out outRead, out outEof)
        }

        var limit = maxBytes
        if _streamContentLen != UnknownContentLength {
            let rem64 = _streamContentLen - _streamDelivered
            if rem64 == 0UL {
                _streamEof = true
                outEof = true
                return SipServiceProtocol.RpcOk
            }
            if rem64 < uint64(limit) {
                limit = uint32(rem64)
            }
        }

        var written uint32 = 0U
        if _prefetchLen > 0U {
            let take = if _prefetchLen <= limit {
                _prefetchLen
            } else {
                limit
            }
            SipAbi.MemCopy(dstAddr, HttpScratchVaddr + OffPrefetch + uint64(_prefetchOff), uint64(take))
            _prefetchOff = _prefetchOff + take
            _prefetchLen = _prefetchLen - take
            written = written + take
            _streamDelivered = _streamDelivered + uint64(take)
        }

        while written < limit {
            var got uint32 = 0U
            let rSt = Tls13Client.RecvApplicationData(dstAddr + uint64(written), limit - written, out got)
            if rSt != SipServiceProtocol.RpcOk {
                return rSt
            }
            if got == 0U {
                _streamEof = true
                break
            }
            written = written + got
            _streamDelivered = _streamDelivered + uint64(got)
            if _streamContentLen != UnknownContentLength && _streamDelivered >= _streamContentLen {
                _streamEof = true
                break
            }
            if written >= limit {
                break
            }
        }

        if _streamContentLen != UnknownContentLength && _streamDelivered >= _streamContentLen {
            _streamEof = true
        }
        outRead = written
        outEof = _streamEof
        return SipServiceProtocol.RpcOk
    }

    /// Closes an active streaming HTTPS session and tears down its underlying TLS 1.3 and TCP connection.
    /// @param streamId Stream identifier returned by <see cref="OpenStream"/>.
    /// @param ownerClient Caller client session index (-1 for internal callers).
    public func CloseStream(streamId uint64, ownerClient int32) void {
        if !_streamActive || _streamId != streamId || _streamOwner != ownerClient {
            return
        }
        Tls13Client.Close()
        _streamActive = false
        _streamOwner = -1
        _streamId = 0UL
        _prefetchOff = 0U
        _prefetchLen = 0U
        _chunkRem = 0U
        _streamEof = true
    }

    /// Releases any open HTTPS stream owned by <paramref name="ownerClient"/> upon client disconnect.
    /// @param ownerClient Disconnecting client session index.
    public func CloseStreamForClient(ownerClient int32) void {
        if _streamActive && _streamOwner == ownerClient {
            CloseStream(_streamId, ownerClient)
        }
    }

    /// Incrementally decodes an HTTP/1.1 `Transfer-Encoding: chunked` body into <paramref name="dstAddr"/>.
    /// @param dstAddr Writable destination virtual address.
    /// @param maxBytes Maximum decoded bytes to produce in this call.
    /// @param outRead Receives decoded byte count written.
    /// @param outEof Receives true once the terminating 0-byte chunk is reached.
    /// @returns RpcOk or an explicit negative RPC error code.
    private func ReadChunkedDecoded(dstAddr uint64, maxBytes uint32, out outRead uint32, out outEof bool) int32 {
        outRead = 0U
        outEof = false
        var written uint32 = 0U
        while written < maxBytes && !_streamEof {
            if _chunkRem == 0U {
                if _chunkNeedCrlf {
                    var cr uint8 = 0U
                    var lf uint8 = 0U
                    if !ReadRawStreamByte(out cr) || cr != 0x0DU || !ReadRawStreamByte(out lf) || lf != 0x0AU {
                        _streamEof = true
                        return SipServiceProtocol.RpcErrIo
                    }
                    _chunkNeedCrlf = false
                }
                var cSize uint32 = 0U
                var sawHex = false
                var hexDigits uint32 = 0U
                var hdrBytes uint32 = 0U
                var inExt = false
                var sawCr = false
                var sawLf = false
                while true {
                    var ch uint8 = 0U
                    if !ReadRawStreamByte(out ch) {
                        _streamEof = true
                        return SipServiceProtocol.RpcErrIo
                    }
                    hdrBytes = hdrBytes + 1U
                    if hdrBytes > 64U {
                        _streamEof = true
                        return SipServiceProtocol.RpcErrIo
                    }
                    if ch == 0x0AU {
                        sawLf = true
                        break
                    }
                    if ch == 0x0DU {
                        sawCr = true
                        continue
                    }
                    if sawCr {
                        _streamEof = true
                        return SipServiceProtocol.RpcErrIo
                    }
                    if ch == 0x3BU {
                        inExt = true
                        continue
                    }
                    if !inExt {
                        let nib = DecodeHex(ch)
                        if nib > 15U || hexDigits >= 8U {
                            _streamEof = true
                            return SipServiceProtocol.RpcErrIo
                        }
                        cSize = (cSize << 4) | nib
                        hexDigits = hexDigits + 1U
                        sawHex = true
                    }
                }
                if !sawLf || !sawHex {
                    _streamEof = true
                    return SipServiceProtocol.RpcErrIo
                }
                if cSize == 0U {
                    _streamEof = true
                    break
                }
                _chunkRem = cSize
                _chunkNeedCrlf = true
            }

            let want = if (maxBytes - written) < _chunkRem {
                maxBytes - written
            } else {
                _chunkRem
            }
            if _prefetchLen > 0U {
                let take = if _prefetchLen <= want {
                    _prefetchLen
                } else {
                    want
                }
                SipAbi.MemCopy(
                    dstAddr + uint64(written),
                    HttpScratchVaddr + OffPrefetch + uint64(_prefetchOff),
                    uint64(take)
                )
                _prefetchOff = _prefetchOff + take
                _prefetchLen = _prefetchLen - take
                written = written + take
                _chunkRem = _chunkRem - take
                _streamDelivered = _streamDelivered + uint64(take)
            } else {
                var got uint32 = 0U
                let rSt = Tls13Client.RecvApplicationData(dstAddr + uint64(written), want, out got)
                if rSt != SipServiceProtocol.RpcOk {
                    return rSt
                }
                if got == 0U {
                    _streamEof = true
                    break
                }
                written = written + got
                _chunkRem = _chunkRem - got
                _streamDelivered = _streamDelivered + uint64(got)
            }
        }
        outRead = written
        outEof = _streamEof
        return SipServiceProtocol.RpcOk
    }

    /// Reads one raw decrypted HTTP stream byte using the 4 KB prefetch staging buffer.
    /// @param outByte Receives the next raw byte.
    /// @returns True when a byte was read, false on EOF or TLS error.
    private func ReadRawStreamByte(out outByte uint8) bool {
        outByte = 0U
        if _prefetchLen == 0U {
            var got uint32 = 0U
            if Tls13Client.RecvApplicationData(
                HttpScratchVaddr + OffPrefetch,
                PrefetchCap,
                out got
            ) != SipServiceProtocol.RpcOk ||
                got == 0U {
                return false
            }
            _prefetchOff = 0U
            _prefetchLen = got
        }
        outByte = SipAbi.ReadU8(HttpScratchVaddr + OffPrefetch + uint64(_prefetchOff))
        _prefetchOff = _prefetchOff + 1U
        _prefetchLen = _prefetchLen - 1U
        return true
    }

    /// Applies an HTTP `Location:` header target to the active host, port, and path, strictly rejecting `http://` or non-HTTPS scheme downgrades.
    /// @param loc Location header byte array.
    /// @param locLen Byte length of <paramref name="loc"/>.
    /// @param curHostLen In/out length of <see cref="_curHost"/>.
    /// @param curPathLen In/out length of <see cref="_curPath"/>.
    /// @param curPort In/out target HTTPS port.
    /// @param outHostChanged Receives true when the hostname changed and requires re-resolution.
    /// @returns RpcOk on valid HTTPS or relative target, or RpcErrTlsDowngrade on plaintext or invalid scheme.
    private func ApplyRedirectLocation(
        loc[]uint8,
        locLen uint32,
        ref curHostLen uint32,
        ref curPathLen uint32,
        ref curPort uint16,
        out outHostChanged bool
    ) int32 {
        outHostChanged = false
        if locLen == 0U {
            return SipServiceProtocol.RpcErrIo
        }
        if !IsSafeHttpTokenBytes(loc, locLen) {
            return SipServiceProtocol.RpcErrInvalid
        }
        if loc[0] == 0x2FU {
            if locLen >= 2U && loc[1] == 0x2FU {
                return SipServiceProtocol.RpcErrTlsDowngrade
            }
            if locLen > MaxRedirectPathBytes {
                return SipServiceProtocol.RpcErrInvalid
            }
            var i uint32 = 0U
            while i < locLen {
                _curPath[int32(i)] = loc[int32(i)]
                i = i + 1U
            }
            curPathLen = locLen
            return SipServiceProtocol.RpcOk
        }
        if ArrayStartsWithIgnoreCase(loc, locLen, "http://") {
            return SipServiceProtocol.RpcErrTlsDowngrade
        }
        if !ArrayStartsWithIgnoreCase(loc, locLen, "https://") {
            return SipServiceProtocol.RpcErrTlsDowngrade
        }

        var pos uint32 = 8U
        let hostStart = pos
        if pos < locLen && loc[int32(pos)] == 0x5BU {
            pos = pos + 1U
            let innerStart = pos
            while pos < locLen && loc[int32(pos)] != 0x5DU {
                pos = pos + 1U
            }
            if pos >= locLen || pos == innerStart {
                return SipServiceProtocol.RpcErrInvalid
            }
            pos = pos + 1U
        } else {
            while pos < locLen && loc[int32(pos)] != 0x2FU && loc[int32(pos)] != 0x3AU {
                pos = pos + 1U
            }
        }
        let newHostLen = pos - hostStart
        if newHostLen == 0U || newHostLen > 253U {
            return SipServiceProtocol.RpcErrInvalid
        }

        var newPort uint16 = 443U
        if pos < locLen && loc[int32(pos)] == 0x3AU {
            pos = pos + 1U
            var pVal uint32 = 0U
            var anyDigit = false
            while pos < locLen && loc[int32(pos)] != 0x2FU {
                let d = loc[int32(pos)]
                if d < 0x30U || d > 0x39U {
                    return SipServiceProtocol.RpcErrInvalid
                }
                pVal = (pVal * 10U) + uint32(d - 0x30U)
                if pVal > 65535U {
                    return SipServiceProtocol.RpcErrInvalid
                }
                anyDigit = true
                pos = pos + 1U
            }
            if !anyDigit || pVal == 0U {
                return SipServiceProtocol.RpcErrInvalid
            }
            newPort = uint16(pVal)
        }

        var sameHost = newHostLen == curHostLen
        var hi uint32 = 0U
        while sameHost && hi < newHostLen {
            if ToLowerAscii(_curHost[int32(hi)]) != ToLowerAscii(loc[int32(hostStart + hi)]) {
                sameHost = false
            }
            hi = hi + 1U
        }
        outHostChanged = !sameHost

        hi = 0U
        while hi < newHostLen {
            _curHost[int32(hi)] = loc[int32(hostStart + hi)]
            hi = hi + 1U
        }
        curHostLen = newHostLen
        curPort = newPort

        if pos < locLen {
            let newPathLen = locLen - pos
            if newPathLen > MaxRedirectPathBytes {
                return SipServiceProtocol.RpcErrInvalid
            }
            var pi uint32 = 0U
            while pi < newPathLen {
                _curPath[int32(pi)] = loc[int32(pos + pi)]
                pi = pi + 1U
            }
            curPathLen = newPathLen
        } else {
            _curPath[0] = 0x2FU
            curPathLen = 1U
        }
        return SipServiceProtocol.RpcOk
    }

    /// Copies <paramref name="len"/> bytes from mapped memory into a managed byte array.
    /// @param srcAddr Source mapped virtual address.
    /// @param dst Destination byte array.
    /// @param len Byte length to copy.
    private func CopyFromMem(srcAddr uint64, dst[]uint8, len uint32) void {
        var i uint32 = 0U
        while i < len {
            dst[int32(i)] = SipAbi.ReadU8(srcAddr + uint64(i))
            i = i + 1U
        }
    }

    /// Copies <paramref name="len"/> bytes from a managed byte array into mapped memory.
    /// @param src Source byte array.
    /// @param len Byte length to copy.
    /// @param dstAddr Destination mapped virtual address.
    private func CopyToMem(src[]uint8, len uint32, dstAddr uint64) void {
        var i uint32 = 0U
        while i < len {
            SipAbi.WriteU8(dstAddr + uint64(i), src[int32(i)])
            i = i + 1U
        }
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
        if len < 12U || !StartsWithIgnoreCase(buf, len, "http/1.") {
            return 0U
        }
        var sp uint32 = 0U
        while sp < len {
            let b = SipAbi.ReadU8(buf + uint64(sp))
            if b == 0x20U {
                break
            }
            if b == 0x0DU || b == 0x0AU {
                return 0U
            }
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

    /// Scans HTTP/1.1 header lines for `Content-Length`, `Transfer-Encoding: chunked`, and `Location`, rejecting conflicting or malformed framing headers and oversized Location values.
    /// @param buf Mapped header buffer virtual address.
    /// @param len Header byte length (excluding final CRLFCRLF).
    /// @param outContentLength Receives parsed 64-bit Content-Length or <see cref="UnknownContentLength"/>.
    /// @param outChunked Receives true when Transfer-Encoding includes an exact "chunked" token.
    /// @param outLocLen Receives byte length written to <see cref="_locBuf"/>.
    /// @returns True when header framing is unambiguous and well-formed, false on smuggling, overflow, or oversized Location anomalies.
    private func ParseHeaders(
        buf uint64,
        len uint32,
        out outContentLength uint64,
        out outChunked bool,
        out outLocLen uint32
    ) bool {
        outContentLength = UnknownContentLength
        outChunked = false
        outLocLen = 0U
        var sawContentLength = false
        var pos uint32 = 0U
        while pos < len {
            var lineEnd = pos
            while lineEnd < len && SipAbi.ReadU8(buf + uint64(lineEnd)) != 0x0AU {
                lineEnd = lineEnd + 1U
            }
            var trimEnd = lineEnd
            if trimEnd > pos && SipAbi.ReadU8(buf + uint64(trimEnd - 1U)) == 0x0DU {
                trimEnd = trimEnd - 1U
            }
            let lineLen = trimEnd - pos
            if StartsWithIgnoreCase(buf + uint64(pos), lineLen, "content-length:") {
                if sawContentLength {
                    return false
                }
                var vPos = pos + 15U
                while vPos < trimEnd &&
                    (SipAbi.ReadU8(buf + uint64(vPos)) == 0x20U || SipAbi.ReadU8(buf + uint64(vPos)) == 0x09U) {
                    vPos = vPos + 1U
                }
                var vEnd = trimEnd
                while vEnd > vPos &&
                    (
                    SipAbi.ReadU8(buf + uint64(vEnd - 1U)) == 0x20U || SipAbi.ReadU8(buf + uint64(vEnd - 1U)) == 0x09U
                ) {
                    vEnd = vEnd - 1U
                }
                var val uint64 = 0UL
                var anyDigit = false
                while vPos < vEnd {
                    let ch = SipAbi.ReadU8(buf + uint64(vPos))
                    if ch < 0x30U || ch > 0x39U || val > 0x00FFFFFFFFFFFFFFUL {
                        return false
                    }
                    val = (val * 10UL) + uint64(ch - 0x30U)
                    anyDigit = true
                    vPos = vPos + 1U
                }
                if !anyDigit {
                    return false
                }
                outContentLength = val
                sawContentLength = true
            } else if StartsWithIgnoreCase(buf + uint64(pos), lineLen, "transfer-encoding:") {
                if HasTransferEncodingToken(buf + uint64(pos + 18U), lineLen - 18U, "chunked") {
                    outChunked = true
                }
            } else if StartsWithIgnoreCase(buf + uint64(pos), lineLen, "location:") {
                var vPos = pos + 9U
                while vPos < trimEnd &&
                    (SipAbi.ReadU8(buf + uint64(vPos)) == 0x20U || SipAbi.ReadU8(buf + uint64(vPos)) == 0x09U) {
                    vPos = vPos + 1U
                }
                var vEnd = trimEnd
                while vEnd > vPos &&
                    (
                    SipAbi.ReadU8(buf + uint64(vEnd - 1U)) == 0x20U || SipAbi.ReadU8(buf + uint64(vEnd - 1U)) == 0x09U
                ) {
                    vEnd = vEnd - 1U
                }
                let rawLen = vEnd - vPos
                if rawLen > MaxLocationBytes {
                    return false
                }
                if rawLen > 0U {
                    if rawLen > uint32(_locBuf.Length) {
                        var newCap = uint32(_locBuf.Length)
                        while newCap < rawLen && newCap < MaxLocationBytes {
                            let doubled = newCap * 2U
                            newCap = if doubled > MaxLocationBytes {
                                MaxLocationBytes
                            } else {
                                doubled
                            }
                        }
                        let grown = [int32(newCap)]uint8{}
                        SipHeap.Release(_locBuf)
                        _locBuf = grown
                    }
                    var li uint32 = 0U
                    while li < rawLen {
                        _locBuf[int32(li)] = SipAbi.ReadU8(buf + uint64(vPos + li))
                        li = li + 1U
                    }
                    outLocLen = rawLen
                }
            }
            pos = lineEnd + 1U
        }
        return !(outChunked && sawContentLength)
    }

    /// Checks whether a comma-separated HTTP Transfer-Encoding header value contains an exact trimmed case-insensitive token match.
    /// @param addr Starting virtual address of the header value slice.
    /// @param len Byte length of the header value slice.
    /// @param token Lowercase ASCII token literal to match.
    /// @returns True when an exact comma-delimited token matches <paramref name="token"/>.
    private func HasTransferEncodingToken(addr uint64, len uint32, token string) bool {
        var pos uint32 = 0U
        while pos <= len {
            var tokEnd = pos
            while tokEnd < len && SipAbi.ReadU8(addr + uint64(tokEnd)) != 0x2CU {
                tokEnd = tokEnd + 1U
            }
            var tStart = pos
            var tEnd = tokEnd
            while tStart < tEnd &&
                (SipAbi.ReadU8(addr + uint64(tStart)) == 0x20U || SipAbi.ReadU8(addr + uint64(tStart)) == 0x09U) {
                tStart = tStart + 1U
            }
            while tEnd > tStart &&
                (SipAbi.ReadU8(addr + uint64(tEnd - 1U)) == 0x20U || SipAbi.ReadU8(addr + uint64(tEnd - 1U)) == 0x09U) {
                tEnd = tEnd - 1U
            }
            if (tEnd - tStart) == uint32(token.Length) &&
                StartsWithIgnoreCase(addr + uint64(tStart), tEnd - tStart, token) {
                return true
            }
            pos = tokEnd + 1U
        }
        return false
    }

    /// Checks that every byte in <paramref name="buf"/> is printable non-whitespace ASCII (0x21..0x7E) to block HTTP CRLF and header injection.
    /// @param buf Byte array to validate.
    /// @param len Active byte length to inspect.
    /// @returns True when every byte is safe visible ASCII.
    private func IsSafeHttpTokenBytes(buf[]uint8, len uint32) bool {
        var i uint32 = 0U
        while i < len {
            let b = buf[int32(i)]
            if b < 0x21U || b >= 0x7FU {
                return false
            }
            i = i + 1U
        }
        return true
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

    /// Converts an uppercase ASCII letter byte to lowercase.
    /// @param c Input byte.
    /// @returns Lowercase byte if ASCII A..Z, otherwise unchanged.
    private func ToLowerAscii(c uint8) uint8 {
        if c >= 0x41U && c <= 0x5AU {
            return uint8(uint32(c) + 32U)
        }
        return c
    }

    /// Case-insensitively checks whether byte array <paramref name="arr"/> starts with lowercase ASCII literal <paramref name="prefix"/>.
    /// @param arr Byte array.
    /// @param len Valid byte length.
    /// @param prefix Lowercase ASCII prefix literal.
    /// @returns True when matched.
    private func ArrayStartsWithIgnoreCase(arr[]uint8, len uint32, prefix string) bool {
        if len < uint32(prefix.Length) {
            return false
        }
        var i int32 = 0
        while i < prefix.Length {
            if ToLowerAscii(arr[i]) != uint8(prefix[i]) {
                return false
            }
            i = i + 1
        }
        return true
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
            if ToLowerAscii(SipAbi.ReadU8(addr + uint64(i))) != uint8(prefix[i]) {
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
