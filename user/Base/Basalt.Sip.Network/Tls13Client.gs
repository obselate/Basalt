package Basalt.Sip.Network

import Basalt.Sip.Common

/// Pure-G# RFC 8446 TLS 1.3 client supporting X25519 key exchange, WebPKI X.509v3 certificate chain verification (Ed25519, ECDSA P-256, ECDSA P-384, RSA-PSS), TLS_CHACHA20_POLY1305_SHA256 (0x1303), and TLS_AES_128_GCM_SHA256 (0x1301).
public shared class Tls13Client {
    /// Virtual mapping base for the 88 KB TLS record, handshake, and HTTP staging VMO.
    private const WorkVaddr uint64 = 0x0000008001060000UL

    /// Total byte length of the TLS working VMO (88 KB, reserving 32 KB at +0xE000 for HttpsClient).
    private const WorkVmoBytes uint64 = 90112UL

    /// Offset inside WorkVaddr for inbound encrypted/plaintext TLS record staging (20 KB).
    private const OffRecBuf uint64 = 0x0000UL

    /// Offset inside WorkVaddr for outbound TLS record assembly (20 KB).
    private const OffTxBuf uint64 = 0x5000UL

    /// Virtual mapping base for the dynamically grown handshake reassembly VMO (disjoint from all static windows).
    private const HsBufVaddr uint64 = 0x0000008004000000UL

    /// Initial capacity of the dynamic handshake reassembly VMO in bytes (32 KB).
    private const HsBufInitialCap uint32 = 32768U

    /// Maximum RFC 8446 handshake message buffer capacity in bytes (24-bit payload length plus 4-byte header).
    private const HsBufMax uint32 = 16777220U

    /// Backing VMO handle for the temporary handshake reassembly buffer (released after handshake completes).
    private var _hsBufVmo uint64 = 0UL

    /// Mapped byte size of the temporary handshake reassembly VMO.
    private var _hsBufMappedBytes uint64 = 0UL

    /// Active byte capacity of the temporary handshake reassembly buffer.
    private var _hsBufCap uint32 = 0U

    /// Negotiated TLS 1.3 cipher suite (0x1303 = ChaCha20-Poly1305, 0x1301 = AES-128-GCM).
    public var NegotiatedCipher uint16 = 0U

    /// Backing 64 KB TLS working VMO handle.
    private var _workVmo uint64 = 0UL

    /// Active server read traffic key (16 or 32 bytes).
    private var _readKey[]uint8 = [32]uint8{}

    /// Active server read traffic IV (12 bytes).
    private var _readIv[]uint8 = [12]uint8{}

    /// Active server read record sequence counter.
    private var _readSeq uint64 = 0UL

    /// Active client write traffic key (16 or 32 bytes).
    private var _writeKey[]uint8 = [32]uint8{}

    /// Active client write traffic IV (12 bytes).
    private var _writeIv[]uint8 = [12]uint8{}

    /// Active client write record sequence counter.
    private var _writeSeq uint64 = 0UL

    /// Active symmetric key byte length (32 for 0x1303, 16 for 0x1301).
    private var _keyLen int32 = 32

    /// True once read traffic decryption is active.
    private var _readEncrypted bool = false

    /// True once write traffic encryption is active.
    private var _writeEncrypted bool = false

    /// True once the TLS 1.3 handshake has completed and application traffic keys are active.
    private var _handshakeDone bool = false

    /// True once close_notify or clean TCP EOF has been observed.
    private var _eof bool = false

    /// Byte offset of unread decrypted application data remaining in OffRecBuf.
    private var _appUnreadOff uint32 = 0U

    /// Remaining unread decrypted application data bytes in OffRecBuf.
    private var _appUnreadLen uint32 = 0U

    /// Reusable 5-byte inbound TLS record AAD buffer.
    private var _rxAad[]uint8 = [5]uint8{}

    /// Reusable 16-byte inbound TLS record authentication tag buffer.
    private var _rxTag[]uint8 = [16]uint8{}

    /// Reusable 12-byte inbound TLS record AEAD nonce buffer.
    private var _rxNonce[]uint8 = [12]uint8{}

    /// Reusable 5-byte outbound TLS record AAD buffer.
    private var _txAad[]uint8 = [5]uint8{}

    /// Reusable 16-byte outbound TLS record authentication tag buffer.
    private var _txTag[]uint8 = [16]uint8{}

    /// Reusable 12-byte outbound TLS record AEAD nonce buffer.
    private var _txNonce[]uint8 = [12]uint8{}

    /// Reusable 16-byte HKDF secret label buffer.
    private var _hkdfLbl[]uint8 = [16]uint8{}

    /// Immutable 1-byte empty context buffer for HKDF-Expand-Label calls.
    private var _hkdfEmpty[]uint8 = [1]uint8{}

    /// Reusable 3-byte HKDF key label buffer.
    private var _hkdfKeyLbl[]uint8 = [3]uint8{}

    /// Reusable 2-byte HKDF IV label buffer.
    private var _hkdfIvLbl[]uint8 = [2]uint8{}

    /// Reusable 8-byte HKDF finished label buffer.
    private var _hkdfFinLbl[]uint8 = [8]uint8{}

    /// Reusable 98-byte CertificateVerify signed context prefix buffer.
    private var _cvPrefix[]uint8 = [98]uint8{}

    /// Reusable 32-byte ephemeral client X25519 private key buffer.
    private var _clientPriv[]uint8 = [32]uint8{}

    /// Reusable 32-byte ephemeral client X25519 public key buffer.
    private var _clientPub[]uint8 = [32]uint8{}

    /// Reusable 32-byte ClientHello random buffer.
    private var _clientRandom[]uint8 = [32]uint8{}

    /// Reusable 32-byte ClientHello legacy session ID buffer.
    private var _sessionId[]uint8 = [32]uint8{}

    /// Reusable 32-byte ServerHello X25519 public key share buffer.
    private var _serverPub[]uint8 = [32]uint8{}

    /// Reusable 32-byte X25519 shared secret buffer.
    private var _sharedSecret[]uint8 = [32]uint8{}

    /// Reusable 32-byte SHA-256 transcript hash through ServerHello.
    private var _thSh[]uint8 = [32]uint8{}

    /// Immutable all-zero 32-byte secret buffer for TLS 1.3 key schedule derivation.
    private var _zero32[]uint8 = [32]uint8{}

    /// Reusable 32-byte SHA-256 digest of the empty byte sequence.
    private var _emptyHash[]uint8 = [32]uint8{}

    /// Reusable 32-byte TLS 1.3 early secret buffer.
    private var _earlySecret[]uint8 = [32]uint8{}

    /// Reusable 32-byte TLS 1.3 first derived secret buffer.
    private var _derived1[]uint8 = [32]uint8{}

    /// Reusable 32-byte TLS 1.3 handshake secret buffer.
    private var _hsSecret[]uint8 = [32]uint8{}

    /// Reusable 32-byte TLS 1.3 second derived secret buffer.
    private var _derived2[]uint8 = [32]uint8{}

    /// Reusable 32-byte TLS 1.3 master secret buffer.
    private var _masterSecret[]uint8 = [32]uint8{}

    /// Reusable 32-byte client handshake traffic secret buffer.
    private var _cHsTraffic[]uint8 = [32]uint8{}

    /// Reusable 32-byte server handshake traffic secret buffer.
    private var _sHsTraffic[]uint8 = [32]uint8{}

    /// Reusable 32-byte SHA-256 transcript hash through Certificate.
    private var _thCert[]uint8 = [32]uint8{}

    /// Reusable 32-byte SHA-256 transcript hash through CertificateVerify.
    private var _thCv[]uint8 = [32]uint8{}

    /// Reusable 32-byte server finished MAC key buffer.
    private var _finKey[]uint8 = [32]uint8{}

    /// Reusable 32-byte expected server Finished verify data buffer.
    private var _expFin[]uint8 = [32]uint8{}

    /// Reusable 32-byte received server Finished verify data buffer.
    private var _gotFinBytes[]uint8 = [32]uint8{}

    /// Reusable 32-byte SHA-256 transcript hash through server Finished.
    private var _thSfin[]uint8 = [32]uint8{}

    /// Reusable 32-byte client finished MAC key buffer.
    private var _cFinKey[]uint8 = [32]uint8{}

    /// Reusable 32-byte client Finished verify data buffer.
    private var _cFinMac[]uint8 = [32]uint8{}

    /// Reusable 32-byte client application traffic secret buffer.
    private var _cAppTraffic[]uint8 = [32]uint8{}

    /// Reusable 32-byte server application traffic secret buffer.
    private var _sAppTraffic[]uint8 = [32]uint8{}

    /// Ensures the 64 KB TLS working VMO is created and mapped.
    /// @returns True when mapped cleanly.
    public func EnsureInitialized() bool {
        if _workVmo != 0UL {
            return true
        }
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(WorkVmoBytes, out _workVmo) != 0L || SipAbi.VmoMap(
            0UL,
            _workVmo,
            WorkVaddr,
            0UL,
            WorkVmoBytes,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if _workVmo != 0UL {
                let _ = SipAbi.CapRevoke(_workVmo, 1UL)
                _workVmo = 0UL
            }
            return false
        }
        return true
    }

    /// Releases the 64 KB TLS working VMO and any temporary handshake VMO during NET.EXE shutdown.
    public func Shutdown() void {
        ReleaseHsBuf()
        if _workVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _workVmo, WorkVaddr, 0UL, WorkVmoBytes)
            let _ = SipAbi.CapRevoke(_workVmo, 1UL)
            _workVmo = 0UL
        }
    }

    /// Ensures the temporary handshake reassembly VMO holds at least <paramref name="needed"/> bytes, growing up to RFC 8446's 24-bit message limit.
    /// @param needed Required total capacity in bytes.
    /// @param preserveBytes Existing prefix length to preserve when growing.
    /// @returns True when the mapped handshake buffer has at least <paramref name="needed"/> bytes.
    private func EnsureHsBufCapacity(needed uint32, preserveBytes uint32) bool {
        if needed > HsBufMax {
            return false
        }
        if _hsBufVmo != 0UL && needed <= _hsBufCap {
            return true
        }
        var targetCap = if _hsBufCap == 0U {
            HsBufInitialCap
        } else {
            _hsBufCap
        }
        while targetCap < needed {
            if targetCap >= HsBufMax {
                targetCap = HsBufMax
                break
            }
            let doubled = uint64(targetCap) * 2UL
            targetCap = if doubled > uint64(HsBufMax) {
                HsBufMax
            } else {
                uint32(doubled)
            }
        }
        let pageBytes = (uint64(targetCap) + 4095UL) & 0xFFFFFFFFFFFFF000UL
        var newVmo uint64 = 0UL
        if SipAbi.VmoCreate(pageBytes, out newVmo) != 0L {
            return false
        }
        let stageVaddr = HsBufVaddr + pageBytes
        var mapped uint64 = 0UL
        if _hsBufVmo != 0UL {
            if SipAbi.VmoMap(0UL, newVmo, stageVaddr, 0UL, pageBytes, SipAbi.ProtReadWrite, out mapped) != 0L {
                let _ = SipAbi.CapRevoke(newVmo, 1UL)
                return false
            }
            if preserveBytes > 0U {
                SipAbi.MemCopy(stageVaddr, HsBufVaddr, uint64(preserveBytes))
            }
            let _ = SipAbi.VmoUnmap(0UL, newVmo, stageVaddr, 0UL, pageBytes)
            let _ = SipAbi.VmoUnmap(0UL, _hsBufVmo, HsBufVaddr, 0UL, _hsBufMappedBytes)
            let _ = SipAbi.CapRevoke(_hsBufVmo, 1UL)
            _hsBufVmo = 0UL
            _hsBufMappedBytes = 0UL
            _hsBufCap = 0U
        }
        if SipAbi.VmoMap(0UL, newVmo, HsBufVaddr, 0UL, pageBytes, SipAbi.ProtReadWrite, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(newVmo, 1UL)
            return false
        }
        _hsBufVmo = newVmo
        _hsBufMappedBytes = pageBytes
        _hsBufCap = uint32(pageBytes)
        return true
    }

    /// Unmaps and revokes the temporary handshake reassembly VMO after handshake completion or failure.
    private func ReleaseHsBuf() void {
        if _hsBufVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _hsBufVmo, HsBufVaddr, 0UL, _hsBufMappedBytes)
            let _ = SipAbi.CapRevoke(_hsBufVmo, 1UL)
            _hsBufVmo = 0UL
            _hsBufMappedBytes = 0UL
            _hsBufCap = 0U
        }
    }

    /// Connects IPv4 TCP and performs a full authenticated RFC 8446 TLS 1.3 handshake with WebPKI X.509v3 chain and SAN verification.
    /// @param dstIp Destination IPv4 address.
    /// @param dstPort Destination TCP port (e.g. 443).
    /// @param sniAddr Mapped readable virtual address of the UTF-8 SNI hostname.
    /// @param sniLen Exact byte length of the SNI hostname (1..253).
    /// @param rootCaPub 32-byte trusted Ed25519 Root CA public key (fallback or explicit pin).
    /// @param flags Optional InputNetworkProtocol.NetFlag* selection flags.
    /// @returns RpcOk on verified handshake, or RpcErrTlsUntrustedCert / RpcErrTlsHostnameMismatch / RpcErrTlsHandshakeFailed / RpcErrIo.
    public func ConnectHandshake(
        dstIp uint32,
        dstPort uint16,
        sniAddr uint64,
        sniLen uint32,
        rootCaPub[]uint8,
        flags uint32
    ) int32 {
        if !EnsureInitialized() || sniLen == 0U || sniLen > 253U {
            return SipServiceProtocol.RpcErrInvalid
        }
        if !TcpConnection.Connect(dstIp, IpStackState.AllocEphemeralPort(), dstPort) {
            return SipServiceProtocol.RpcErrIo
        }
        return RunConnectedHandshake(sniAddr, sniLen, rootCaPub, flags)
    }

    /// Connects IPv6 TCP and performs a full authenticated RFC 8446 TLS 1.3 handshake with WebPKI X.509v3 chain and SAN verification.
    /// @param dstHi Upper 64 bits of destination IPv6 address.
    /// @param dstLo Lower 64 bits of destination IPv6 address.
    /// @param dstPort Destination TCP port (e.g. 443).
    /// @param sniAddr Mapped readable virtual address of the UTF-8 SNI hostname.
    /// @param sniLen Exact byte length of the SNI hostname (1..253).
    /// @param rootCaPub 32-byte trusted Ed25519 Root CA public key (fallback or explicit pin).
    /// @param flags Optional InputNetworkProtocol.NetFlag* selection flags.
    /// @returns RpcOk on verified handshake, or an explicit negative RPC error code.
    public func ConnectHandshakeIpv6(
        dstHi uint64,
        dstLo uint64,
        dstPort uint16,
        sniAddr uint64,
        sniLen uint32,
        rootCaPub[]uint8,
        flags uint32
    ) int32 {
        if !EnsureInitialized() || sniLen == 0U || sniLen > 253U {
            return SipServiceProtocol.RpcErrInvalid
        }
        if !TcpConnection.ConnectIpv6(dstHi, dstLo, IpStackState.AllocEphemeralPort(), dstPort) {
            return SipServiceProtocol.RpcErrIo
        }
        return RunConnectedHandshake(sniAddr, sniLen, rootCaPub, flags)
    }

    /// Executes the RFC 8446 TLS 1.3 handshake over an already-connected slot-0 TCP stream.
    /// @param sniAddr Mapped readable virtual address of the UTF-8 SNI hostname.
    /// @param sniLen Exact byte length of the SNI hostname.
    /// @param rootCaPub 32-byte fallback or pinned Ed25519 Root CA public key.
    /// @param flags Request flags controlling cipher suite selection and Root CA pinning.
    /// @returns RpcOk on verified handshake, or an explicit negative RPC error code.
    /// Executes the TLS 1.3 handshake over an already-connected TCP session and always releases the temporary handshake reassembly VMO on exit.
    /// @param sniAddr SNI hostname virtual address.
    /// @param sniLen SNI hostname byte length.
    /// @param rootCaPub 32-byte fallback or pinned Ed25519 Root CA public key.
    /// @param flags Request flags controlling cipher suite selection and Root CA pinning.
    /// @returns RpcOk on verified handshake, or an explicit negative RPC error code.
    private func RunConnectedHandshake(sniAddr uint64, sniLen uint32, rootCaPub[]uint8, flags uint32) int32 {
        let st = RunConnectedHandshakeInner(sniAddr, sniLen, rootCaPub, flags)
        ReleaseHsBuf()
        return st
    }

    /// Inner TLS 1.3 handshake driver operating over the dynamically grown handshake reassembly VMO.
    /// @param sniAddr SNI hostname virtual address.
    /// @param sniLen SNI hostname byte length.
    /// @param rootCaPub 32-byte fallback or pinned Ed25519 Root CA public key.
    /// @param flags Request flags controlling cipher suite selection and Root CA pinning.
    /// @returns RpcOk on verified handshake, or an explicit negative RPC error code.
    private func RunConnectedHandshakeInner(sniAddr uint64, sniLen uint32, rootCaPub[]uint8, flags uint32) int32 {
        NegotiatedCipher = 0U
        _readSeq = 0UL
        _writeSeq = 0UL
        _readEncrypted = false
        _writeEncrypted = false
        _handshakeDone = false
        _eof = false
        _appUnreadOff = 0U
        _appUnreadLen = 0U
        if !EnsureHsBufCapacity(HsBufInitialCap, 0U) {
            TcpConnection.Close()
            return SipServiceProtocol.RpcErrNoSpace
        }

        if !GenerateEntropy32(0x4B455931UL, _clientPriv) ||
            !GenerateEntropy32(0x524E4431UL, _clientRandom) ||
            !GenerateEntropy32(0x53494431UL, _sessionId) {
            TcpConnection.Close()
            return SipServiceProtocol.RpcErrNoEntropy
        }
        if !Curve25519AndEd25519.X25519Base(_clientPriv, _clientPub) {
            TcpConnection.Close()
            return SipServiceProtocol.RpcErrTlsHandshakeFailed
        }

        Sha256And512.TranscriptInit()
        let chAddr = WorkVaddr + OffTxBuf + 5UL
        let chLen = BuildClientHello(chAddr, _clientRandom, _sessionId, _clientPub, sniAddr, sniLen, flags)
        Sha256And512.TranscriptUpdateAddr(chAddr, chLen)
        if !SendPlainRecord(22U, chAddr, chLen) {
            TcpConnection.Close()
            return SipServiceProtocol.RpcErrIo
        }

        var hsLen uint32 = 0U
        var recType uint8 = 0U
        var recLen uint32 = 0U
        var ccsCount uint32 = 0U
        var shRecCount uint32 = 0U
        while true {
            shRecCount = shRecCount + 1U
            if shRecCount > 16U {
                TcpConnection.Close()
                return SipServiceProtocol.RpcErrTlsHandshakeFailed
            }
            let rSt = ReadNextRecord(out recType, out recLen)
            if rSt != SipServiceProtocol.RpcOk {
                TcpConnection.Close()
                return rSt
            }
            if recType == 20U {
                ccsCount = ccsCount + 1U
                if ccsCount > 8U {
                    TcpConnection.Close()
                    return SipServiceProtocol.RpcErrTlsHandshakeFailed
                }
                continue
            }
            if recType != 22U || recLen < 4U {
                TcpConnection.Close()
                return SipServiceProtocol.RpcErrTlsHandshakeFailed
            }
            if (hsLen + recLen) > HsBufMax || !EnsureHsBufCapacity(hsLen + recLen, hsLen) {
                TcpConnection.Close()
                return SipServiceProtocol.RpcErrTlsHandshakeFailed
            }
            SipAbi.MemCopy(HsBufVaddr + uint64(hsLen), WorkVaddr + OffRecBuf, uint64(recLen))
            hsLen = hsLen + recLen
            if hsLen >= 4U {
                let shBodyLen = ReadBe24Addr(HsBufVaddr + 1UL)
                if hsLen >= (4U + shBodyLen) {
                    break
                }
            }
        }

        let shAddr = HsBufVaddr
        if SipAbi.ReadU8(shAddr) != 2U {
            TcpConnection.Close()
            return SipServiceProtocol.RpcErrTlsHandshakeFailed
        }
        let shMsgLen = 4U + ReadBe24Addr(shAddr + 1UL)
        if hsLen != shMsgLen {
            TcpConnection.Close()
            return SipServiceProtocol.RpcErrTlsHandshakeFailed
        }
        var cipherSuite uint16 = 0U
        if !ParseServerHello(shAddr, shMsgLen, flags, out cipherSuite, _serverPub) {
            TcpConnection.Close()
            return SipServiceProtocol.RpcErrTlsHandshakeFailed
        }
        NegotiatedCipher = cipherSuite
        _keyLen = if cipherSuite == 0x1301U {
            16
        } else {
            32
        }
        Sha256And512.TranscriptUpdateAddr(shAddr, shMsgLen)

        if !Curve25519AndEd25519.X25519(_clientPriv, _serverPub, _sharedSecret) {
            TcpConnection.Close()
            return SipServiceProtocol.RpcErrTlsHandshakeFailed
        }

        Sha256And512.TranscriptSnapshot(_thSh)
        Sha256And512.Sha256Array(_hkdfEmpty, 0, 0, _emptyHash)

        Sha256And512.HkdfExtractSha256(_zero32, 32, _zero32, 32, _earlySecret)
        DeriveSecretLabel(_earlySecret, 1U, _emptyHash, _derived1)
        Sha256And512.HkdfExtractSha256(_derived1, 32, _sharedSecret, 32, _hsSecret)
        DeriveSecretLabel(_hsSecret, 2U, _thSh, _cHsTraffic)
        DeriveSecretLabel(_hsSecret, 3U, _thSh, _sHsTraffic)
        DeriveSecretLabel(_hsSecret, 1U, _emptyHash, _derived2)
        Sha256And512.HkdfExtractSha256(_derived2, 32, _zero32, 32, _masterSecret)

        DeriveTrafficKeyIv(_sHsTraffic, _readKey, _readIv, _keyLen)
        DeriveTrafficKeyIv(_cHsTraffic, _writeKey, _writeIv, _keyLen)
        _readSeq = 0UL
        _writeSeq = 0UL
        _readEncrypted = true
        _writeEncrypted = true

        var gotEe = false
        var gotCert = false
        var gotCv = false
        var gotFin = false
        var bufOff uint32 = 0U
        var bufLen uint32 = 0U

        while !gotFin {
            while (bufLen - bufOff) < 4U {
                if !AppendHandshakeRecord(ref bufOff, ref bufLen) {
                    TcpConnection.Close()
                    return SipServiceProtocol.RpcErrTlsHandshakeFailed
                }
            }
            let msgType = SipAbi.ReadU8(HsBufVaddr + uint64(bufOff))
            let bodyLen = ReadBe24Addr(HsBufVaddr + uint64(bufOff + 1U))
            let totalMsg = 4U + bodyLen
            if totalMsg > HsBufMax {
                TcpConnection.Close()
                return SipServiceProtocol.RpcErrTlsHandshakeFailed
            }
            while (bufLen - bufOff) < totalMsg {
                if !AppendHandshakeRecord(ref bufOff, ref bufLen) {
                    TcpConnection.Close()
                    return SipServiceProtocol.RpcErrTlsHandshakeFailed
                }
            }

            let msgAddr = HsBufVaddr + uint64(bufOff)
            if msgType == 8U {
                if gotEe {
                    TcpConnection.Close()
                    return SipServiceProtocol.RpcErrTlsHandshakeFailed
                }
                gotEe = true
                Sha256And512.TranscriptUpdateAddr(msgAddr, totalMsg)
            } else if msgType == 11U {
                if !gotEe || gotCert {
                    TcpConnection.Close()
                    return SipServiceProtocol.RpcErrTlsHandshakeFailed
                }
                let forcePinned = (flags & InputNetworkProtocol.NetFlagPinnedRootKey) != 0U
                let certSt = X509WebPkiVerifier.VerifyTlsCertificateList(
                    msgAddr + 4UL,
                    bodyLen,
                    rootCaPub,
                    forcePinned,
                    sniAddr,
                    sniLen
                )
                if certSt != SipServiceProtocol.RpcOk {
                    TcpConnection.Close()
                    return certSt
                }
                gotCert = true
                Sha256And512.TranscriptUpdateAddr(msgAddr, totalMsg)
            } else if msgType == 15U {
                if !gotCert || gotCv {
                    TcpConnection.Close()
                    return SipServiceProtocol.RpcErrTlsHandshakeFailed
                }
                Sha256And512.TranscriptSnapshot(_thCert)
                if !VerifyCertificateVerify(msgAddr + 4UL, bodyLen, _thCert) {
                    TcpConnection.Close()
                    return SipServiceProtocol.RpcErrTlsHandshakeFailed
                }
                gotCv = true
                Sha256And512.TranscriptUpdateAddr(msgAddr, totalMsg)
            } else if msgType == 20U {
                if !gotCv || bodyLen != 32U {
                    TcpConnection.Close()
                    return SipServiceProtocol.RpcErrTlsHandshakeFailed
                }
                Sha256And512.TranscriptSnapshot(_thCv)
                DeriveFinishedKey(_sHsTraffic, _finKey)
                Sha256And512.HmacSha256(_finKey, 32, _thCv, 0, 32, _expFin)
                var fi int32 = 0
                while fi < 32 {
                    _gotFinBytes[fi] = SipAbi.ReadU8(msgAddr + 4UL + uint64(fi))
                    fi = fi + 1
                }
                if !Sha256And512.ConstantTimeEquals(_expFin, _gotFinBytes, 32) {
                    TcpConnection.Close()
                    return SipServiceProtocol.RpcErrTlsHandshakeFailed
                }
                Sha256And512.TranscriptUpdateAddr(msgAddr, totalMsg)
                gotFin = true
            } else {
                TcpConnection.Close()
                return SipServiceProtocol.RpcErrTlsHandshakeFailed
            }
            bufOff = bufOff + totalMsg
        }
        if bufOff != bufLen {
            TcpConnection.Close()
            return SipServiceProtocol.RpcErrTlsHandshakeFailed
        }

        Sha256And512.TranscriptSnapshot(_thSfin)

        DeriveFinishedKey(_cHsTraffic, _cFinKey)
        Sha256And512.HmacSha256(_cFinKey, 32, _thSfin, 0, 32, _cFinMac)
        let cFinMsg = WorkVaddr + OffTxBuf + 1024UL
        SipAbi.WriteU8(cFinMsg + 0UL, 20U)
        SipAbi.WriteU8(cFinMsg + 1UL, 0U)
        SipAbi.WriteU8(cFinMsg + 2UL, 0U)
        SipAbi.WriteU8(cFinMsg + 3UL, 32U)
        var cf int32 = 0
        while cf < 32 {
            SipAbi.WriteU8(cFinMsg + 4UL + uint64(cf), _cFinMac[cf])
            cf = cf + 1
        }
        if !SendEncryptedRecord(22U, cFinMsg, 36U) {
            TcpConnection.Close()
            return SipServiceProtocol.RpcErrIo
        }

        DeriveSecretLabel(_masterSecret, 4U, _thSfin, _cAppTraffic)
        DeriveSecretLabel(_masterSecret, 5U, _thSfin, _sAppTraffic)
        DeriveTrafficKeyIv(_sAppTraffic, _readKey, _readIv, _keyLen)
        DeriveTrafficKeyIv(_cAppTraffic, _writeKey, _writeIv, _keyLen)
        _readSeq = 0UL
        _writeSeq = 0UL
        _handshakeDone = true
        return SipServiceProtocol.RpcOk
    }

    /// Encrypts and transmits <paramref name="len"/> application-data bytes over the active TLS 1.3 session.
    /// @param srcAddr Mapped readable virtual address of application plaintext.
    /// @param len Exact byte length to transmit.
    /// @returns True when all TLS records transmitted cleanly.
    public func SendApplicationData(srcAddr uint64, len uint32) bool {
        var sent uint32 = 0U
        while sent < len {
            let chunk = if (len - sent) > 16000U {
                16000U
            } else {
                len - sent
            }
            if !SendEncryptedRecord(23U, srcAddr + uint64(sent), chunk) {
                return false
            }
            sent = sent + chunk
        }
        return true
    }

    /// Reads the next decrypted TLS 1.3 application-data record into <paramref name="dstAddr"/>, transparently ignoring NewSessionTicket (22) and ChangeCipherSpec (20).
    /// @param dstAddr Mapped writable destination buffer.
    /// @param maxLen Maximum capacity of <paramref name="dstAddr"/>.
    /// @param outLen Receives the exact number of decrypted bytes written (0 on clean close_notify or EOF).
    /// @returns RpcOk on data or clean EOF, or RpcErrTlsHandshakeFailed on AEAD/alert failure.
    public func RecvApplicationData(dstAddr uint64, maxLen uint32, out outLen uint32) int32 {
        outLen = 0U
        if _appUnreadLen > 0U {
            let take = if _appUnreadLen <= maxLen {
                _appUnreadLen
            } else {
                maxLen
            }
            SipAbi.MemCopy(dstAddr, WorkVaddr + OffRecBuf + uint64(_appUnreadOff), uint64(take))
            _appUnreadOff = _appUnreadOff + take
            _appUnreadLen = _appUnreadLen - take
            outLen = take
            return SipServiceProtocol.RpcOk
        }
        if _eof {
            return SipServiceProtocol.RpcOk
        }
        var skipCount uint32 = 0U
        while true {
            var recType uint8 = 0U
            var recLen uint32 = 0U
            let st = ReadNextRecord(out recType, out recLen)
            if st != SipServiceProtocol.RpcOk {
                if _eof {
                    return SipServiceProtocol.RpcOk
                }
                return st
            }
            if recType == 20U || recType == 22U {
                skipCount = skipCount + 1U
                if skipCount > 16U {
                    return SipServiceProtocol.RpcErrTlsHandshakeFailed
                }
                continue
            }
            if recType == 21U {
                if recLen >= 2U && SipAbi.ReadU8(WorkVaddr + OffRecBuf + 1UL) == 0U {
                    _eof = true
                    return SipServiceProtocol.RpcOk
                }
                return SipServiceProtocol.RpcErrTlsHandshakeFailed
            }
            if recType == 23U {
                if recLen == 0U {
                    skipCount = skipCount + 1U
                    if skipCount > 16U {
                        return SipServiceProtocol.RpcErrTlsHandshakeFailed
                    }
                    continue
                }
                let take = if recLen <= maxLen {
                    recLen
                } else {
                    maxLen
                }
                SipAbi.MemCopy(dstAddr, WorkVaddr + OffRecBuf, uint64(take))
                if recLen > take {
                    _appUnreadOff = take
                    _appUnreadLen = recLen - take
                }
                outLen = take
                return SipServiceProtocol.RpcOk
            }
            return SipServiceProtocol.RpcErrTlsHandshakeFailed
        }
    }

    /// Sends an encrypted TLS 1.3 close_notify alert and closes the underlying TCP connection.
    public func Close() void {
        if _writeEncrypted && TcpConnection.IsConnected {
            let alertBuf = WorkVaddr + OffTxBuf + 2048UL
            SipAbi.WriteU8(alertBuf + 0UL, 1U)
            SipAbi.WriteU8(alertBuf + 1UL, 0U)
            let _ = SendEncryptedRecord(21U, alertBuf, 2U)
        }
        _handshakeDone = false
        TcpConnection.Close()
    }

    /// Reads one encrypted handshake record and appends it to <see cref="HsBufVaddr"/>, growing dynamically up to HsBufMax and skipping ChangeCipherSpec records.
    /// @param bufOff Current read offset inside HsBufVaddr.
    /// @param bufLen Current valid length inside HsBufVaddr.
    /// @returns True when handshake bytes were appended cleanly.
    private func AppendHandshakeRecord(ref bufOff uint32, ref bufLen uint32) bool {
        if bufOff > 0U && bufOff < bufLen {
            let rem = bufLen - bufOff
            SipAbi.MemCopy(HsBufVaddr, HsBufVaddr + uint64(bufOff), uint64(rem))
            bufOff = 0U
            bufLen = rem
        } else if bufOff == bufLen {
            bufOff = 0U
            bufLen = 0U
        }
        var ccsCount uint32 = 0U
        while true {
            var recType uint8 = 0U
            var recLen uint32 = 0U
            if ReadNextRecord(out recType, out recLen) != SipServiceProtocol.RpcOk {
                return false
            }
            if recType == 20U {
                ccsCount = ccsCount + 1U
                if ccsCount > 8U {
                    return false
                }
                continue
            }
            if recType != 22U || (bufLen + recLen) > HsBufMax || !EnsureHsBufCapacity(bufLen + recLen, bufLen) {
                return false
            }
            SipAbi.MemCopy(HsBufVaddr + uint64(bufLen), WorkVaddr + OffRecBuf, uint64(recLen))
            bufLen = bufLen + recLen
            return true
        }
    }

    /// Builds a standards-compliant RFC 8446 ClientHello handshake message at <paramref name="dst"/>.
    /// @param dst Writable destination virtual address.
    /// @param random32 32-byte client random.
    /// @param sessionId32 32-byte legacy session ID.
    /// @param x25519Pub32 32-byte X25519 public key share.
    /// @param sniAddr SNI hostname virtual address.
    /// @param sniLen SNI hostname byte length.
    /// @param flags Optional cipher suite forcing flags.
    /// @returns Exact byte length of the ClientHello handshake message (including 4-byte header).
    private func BuildClientHello(
        dst uint64,
        random32[]uint8,
        sessionId32[]uint8,
        x25519Pub32[]uint8,
        sniAddr uint64,
        sniLen uint32,
        flags uint32
    ) uint32 {
        var pos uint32 = 4U
        SipAbi.WriteU8(dst + uint64(pos), 0x03U)
        SipAbi.WriteU8(dst + uint64(pos + 1U), 0x03U)
        pos = pos + 2U

        var i int32 = 0
        while i < 32 {
            SipAbi.WriteU8(dst + uint64(pos), random32[i])
            pos = pos + 1U
            i = i + 1
        }
        SipAbi.WriteU8(dst + uint64(pos), 32U)
        pos = pos + 1U
        i = 0
        while i < 32 {
            SipAbi.WriteU8(dst + uint64(pos), sessionId32[i])
            pos = pos + 1U
            i = i + 1
        }

        let forceAes = (flags & InputNetworkProtocol.NetFlagForceAes128Gcm) != 0U
        let forceCha = (flags & InputNetworkProtocol.NetFlagForceChaCha20) != 0U
        if forceAes && !forceCha {
            IpStackState.WriteBe16(dst + uint64(pos), 2U)
            IpStackState.WriteBe16(dst + uint64(pos + 2U), 0x1301U)
            pos = pos + 4U
        } else if forceCha && !forceAes {
            IpStackState.WriteBe16(dst + uint64(pos), 2U)
            IpStackState.WriteBe16(dst + uint64(pos + 2U), 0x1303U)
            pos = pos + 4U
        } else {
            IpStackState.WriteBe16(dst + uint64(pos), 4U)
            IpStackState.WriteBe16(dst + uint64(pos + 2U), 0x1303U)
            IpStackState.WriteBe16(dst + uint64(pos + 4U), 0x1301U)
            pos = pos + 6U
        }

        SipAbi.WriteU8(dst + uint64(pos), 1U)
        SipAbi.WriteU8(dst + uint64(pos + 1U), 0U)
        pos = pos + 2U

        let extLenPos = pos
        pos = pos + 2U

        IpStackState.WriteBe16(dst + uint64(pos), 0x0000U)
        IpStackState.WriteBe16(dst + uint64(pos + 2U), uint16(sniLen + 5U))
        IpStackState.WriteBe16(dst + uint64(pos + 4U), uint16(sniLen + 3U))
        SipAbi.WriteU8(dst + uint64(pos + 6U), 0U)
        IpStackState.WriteBe16(dst + uint64(pos + 7U), uint16(sniLen))
        pos = pos + 9U
        SipAbi.MemCopy(dst + uint64(pos), sniAddr, uint64(sniLen))
        pos = pos + sniLen

        IpStackState.WriteBe16(dst + uint64(pos), 0x000AU)
        IpStackState.WriteBe16(dst + uint64(pos + 2U), 4U)
        IpStackState.WriteBe16(dst + uint64(pos + 4U), 2U)
        IpStackState.WriteBe16(dst + uint64(pos + 6U), 0x001DU)
        pos = pos + 8U

        IpStackState.WriteBe16(dst + uint64(pos), 0x000DU)
        IpStackState.WriteBe16(dst + uint64(pos + 2U), 12U)
        IpStackState.WriteBe16(dst + uint64(pos + 4U), 10U)
        IpStackState.WriteBe16(dst + uint64(pos + 6U), 0x0807U)
        IpStackState.WriteBe16(dst + uint64(pos + 8U), 0x0403U)
        IpStackState.WriteBe16(dst + uint64(pos + 10U), 0x0503U)
        IpStackState.WriteBe16(dst + uint64(pos + 12U), 0x0804U)
        IpStackState.WriteBe16(dst + uint64(pos + 14U), 0x0805U)
        pos = pos + 16U

        IpStackState.WriteBe16(dst + uint64(pos), 0x002BU)
        IpStackState.WriteBe16(dst + uint64(pos + 2U), 3U)
        SipAbi.WriteU8(dst + uint64(pos + 4U), 2U)
        IpStackState.WriteBe16(dst + uint64(pos + 5U), 0x0304U)
        pos = pos + 7U

        IpStackState.WriteBe16(dst + uint64(pos), 0x0033U)
        IpStackState.WriteBe16(dst + uint64(pos + 2U), 38U)
        IpStackState.WriteBe16(dst + uint64(pos + 4U), 36U)
        IpStackState.WriteBe16(dst + uint64(pos + 6U), 0x001DU)
        IpStackState.WriteBe16(dst + uint64(pos + 8U), 32U)
        pos = pos + 10U
        i = 0
        while i < 32 {
            SipAbi.WriteU8(dst + uint64(pos), x25519Pub32[i])
            pos = pos + 1U
            i = i + 1
        }

        let extTotal = pos - extLenPos - 2U
        IpStackState.WriteBe16(dst + uint64(extLenPos), uint16(extTotal))

        let bodyLen = pos - 4U
        SipAbi.WriteU8(dst + 0UL, 1U)
        SipAbi.WriteU8(dst + 1UL, uint8((bodyLen >> 16) & 0xFFU))
        SipAbi.WriteU8(dst + 2UL, uint8((bodyLen >> 8) & 0xFFU))
        SipAbi.WriteU8(dst + 3UL, uint8(bodyLen & 0xFFU))
        return pos
    }

    /// Parses ServerHello, validating TLS 1.3 supported_versions (0x0304), cipher suite compatibility, and extracting the 32-byte X25519 server key_share.
    /// @param shAddr ServerHello handshake message virtual address (starting at type byte 0x02).
    /// @param shLen Exact ServerHello message byte length.
    /// @param flags Requested cipher forcing flags.
    /// @param outCipher Receives the negotiated cipher suite (0x1303 or 0x1301).
    /// @param outServerPub 32-byte destination array for the server X25519 key share.
    /// @returns True when ServerHello is valid TLS 1.3 with an X25519 key share.
    private func ParseServerHello(
        shAddr uint64,
        shLen uint32,
        flags uint32,
        out outCipher uint16,
        outServerPub[]uint8
    ) bool {
        outCipher = 0U
        if shLen < 44U {
            return false
        }
        var pos uint32 = 4U
        if IpStackState.ReadBe16(shAddr + uint64(pos)) != 0x0303U {
            return false
        }
        pos = pos + 2U
        let rand0 = IpStackState.ReadBe64(shAddr + uint64(pos))
        let rand1 = IpStackState.ReadBe64(shAddr + uint64(pos + 8U))
        let rand3 = IpStackState.ReadBe64(shAddr + uint64(pos + 24U))
        if rand0 == 0xCF21AD74E59A6111UL && rand1 == 0xBE1D8C021E65B891UL {
            return false
        }
        if rand3 == 0x444F574E47524401UL || rand3 == 0x444F574E47524400UL {
            return false
        }
        pos = pos + 32U
        let sidLen = uint32(SipAbi.ReadU8(shAddr + uint64(pos)))
        if sidLen > 32U {
            return false
        }
        pos = pos + 1U + sidLen
        if (pos + 5U) > shLen {
            return false
        }
        let cs = IpStackState.ReadBe16(shAddr + uint64(pos))
        let compMethod = SipAbi.ReadU8(shAddr + uint64(pos + 2U))
        pos = pos + 3U
        if compMethod != 0U || (cs != 0x1303U && cs != 0x1301U) {
            return false
        }
        let forceAes = (flags & InputNetworkProtocol.NetFlagForceAes128Gcm) != 0U
        let forceCha = (flags & InputNetworkProtocol.NetFlagForceChaCha20) != 0U
        if forceAes && !forceCha && cs != 0x1301U {
            return false
        }
        if forceCha && !forceAes && cs != 0x1303U {
            return false
        }

        let extTotal = uint32(IpStackState.ReadBe16(shAddr + uint64(pos)))
        pos = pos + 2U
        if (pos + extTotal) != shLen {
            return false
        }
        let extEnd = pos + extTotal
        var sawTls13 = false
        var sawKeyShare = false

        while (pos + 4U) <= extEnd {
            let eType = IpStackState.ReadBe16(shAddr + uint64(pos))
            let eLen = uint32(IpStackState.ReadBe16(shAddr + uint64(pos + 2U)))
            pos = pos + 4U
            if (pos + eLen) > extEnd {
                return false
            }
            if eType == 0x002BU {
                if sawTls13 || eLen != 2U || IpStackState.ReadBe16(shAddr + uint64(pos)) != 0x0304U {
                    return false
                }
                sawTls13 = true
            } else if eType == 0x0033U {
                if sawKeyShare || eLen != 36U {
                    return false
                }
                let grp = IpStackState.ReadBe16(shAddr + uint64(pos))
                let kLen = uint32(IpStackState.ReadBe16(shAddr + uint64(pos + 2U)))
                if grp != 0x001DU || kLen != 32U {
                    return false
                }
                var i int32 = 0
                while i < 32 {
                    outServerPub[i] = SipAbi.ReadU8(shAddr + uint64(pos + 4U) + uint64(i))
                    i = i + 1
                }
                sawKeyShare = true
            }
            pos = pos + eLen
        }
        if pos != extEnd {
            return false
        }
        outCipher = cs
        return sawTls13 && sawKeyShare
    }

    /// Verifies the RFC 8446 Section 4.4.3 CertificateVerify signature (Ed25519, ECDSA P-256/P-384, or RSA-PSS) over the handshake transcript hash <paramref name="thCert"/>.
    /// @param bodyAddr Virtual address of CertificateVerify body (after 4-byte handshake header).
    /// @param bodyLen Byte length of CertificateVerify body.
    /// @param thCert 32-byte SHA-256 transcript hash through Certificate.
    /// @returns True when the CertificateVerify signature matches the verified leaf certificate key.
    private func VerifyCertificateVerify(bodyAddr uint64, bodyLen uint32, thCert[]uint8) bool {
        if bodyLen < 6U {
            return false
        }
        let scheme = IpStackState.ReadBe16(bodyAddr + 0UL)
        let sigLen = uint32(IpStackState.ReadBe16(bodyAddr + 2UL))
        if sigLen == 0U || (4U + sigLen) != bodyLen {
            return false
        }
        var i int32 = 0
        while i < 64 {
            _cvPrefix[i] = 0x20U
            i = i + 1
        }
        _cvPrefix[64] = 0x54U
        _cvPrefix[65] = 0x4CU
        _cvPrefix[66] = 0x53U
        _cvPrefix[67] = 0x20U
        _cvPrefix[68] = 0x31U
        _cvPrefix[69] = 0x2EU
        _cvPrefix[70] = 0x33U
        _cvPrefix[71] = 0x2CU
        _cvPrefix[72] = 0x20U
        _cvPrefix[73] = 0x73U
        _cvPrefix[74] = 0x65U
        _cvPrefix[75] = 0x72U
        _cvPrefix[76] = 0x76U
        _cvPrefix[77] = 0x65U
        _cvPrefix[78] = 0x72U
        _cvPrefix[79] = 0x20U
        _cvPrefix[80] = 0x43U
        _cvPrefix[81] = 0x65U
        _cvPrefix[82] = 0x72U
        _cvPrefix[83] = 0x74U
        _cvPrefix[84] = 0x69U
        _cvPrefix[85] = 0x66U
        _cvPrefix[86] = 0x69U
        _cvPrefix[87] = 0x63U
        _cvPrefix[88] = 0x61U
        _cvPrefix[89] = 0x74U
        _cvPrefix[90] = 0x65U
        _cvPrefix[91] = 0x56U
        _cvPrefix[92] = 0x65U
        _cvPrefix[93] = 0x72U
        _cvPrefix[94] = 0x69U
        _cvPrefix[95] = 0x66U
        _cvPrefix[96] = 0x79U
        _cvPrefix[97] = 0x00U
        return X509WebPkiVerifier.VerifyLeafTlsCertificateVerify(scheme, _cvPrefix, thCert, bodyAddr + 4UL, sigLen)
    }

    /// Reads one TLS record from TCP into <see cref="OffRecBuf"/>, decrypting AEAD ciphertext and stripping inner padding when encryption is active.
    /// @param outType Receives the outer (or decrypted inner) TLS content type.
    /// @param outLen Receives the exact plaintext payload byte length at WorkVaddr + OffRecBuf.
    /// @returns RpcOk on valid record, or RpcErrTlsHandshakeFailed / RpcErrIo.
    private func ReadNextRecord(out outType uint8, out outLen uint32) int32 {
        outType = 0U
        outLen = 0U
        let hdrAddr = WorkVaddr + OffRecBuf + 18432UL
        if !TcpConnection.ReadExact(hdrAddr, 5U, 3000UL) {
            if TcpConnection.PeerClosed && !TcpConnection.PeerReset && TcpConnection.BufferedRxBytes() == 0U {
                _eof = true
                return SipServiceProtocol.RpcErrPeerClosed
            }
            return SipServiceProtocol.RpcErrIo
        }
        let recType = SipAbi.ReadU8(hdrAddr + 0UL)
        let recLen = uint32(IpStackState.ReadBe16(hdrAddr + 3UL))
        let maxRecLen uint32 = if !_readEncrypted || recType == 20U {
            16384U
        } else {
            16640U
        }
        if recLen == 0U || recLen > maxRecLen {
            return SipServiceProtocol.RpcErrTlsHandshakeFailed
        }
        if !TcpConnection.ReadExact(WorkVaddr + OffRecBuf, recLen, 3000UL) {
            return SipServiceProtocol.RpcErrIo
        }

        if !_readEncrypted || recType == 20U {
            if recType == 20U && (_handshakeDone || recLen != 1U || SipAbi.ReadU8(WorkVaddr + OffRecBuf) != 1U) {
                return SipServiceProtocol.RpcErrTlsHandshakeFailed
            }
            outType = recType
            outLen = recLen
            return SipServiceProtocol.RpcOk
        }
        if recType != 23U || recLen < 17U || _readSeq >= 0xFFFFFFFFFFFFFFFEUL {
            return SipServiceProtocol.RpcErrTlsHandshakeFailed
        }

        var i int32 = 0
        while i < 5 {
            _rxAad[i] = SipAbi.ReadU8(hdrAddr + uint64(i))
            i = i + 1
        }
        let ctLen = recLen - 16U
        i = 0
        while i < 16 {
            _rxTag[i] = SipAbi.ReadU8(WorkVaddr + OffRecBuf + uint64(ctLen) + uint64(i))
            i = i + 1
        }
        BuildRecordNonce(_readIv, _readSeq, _rxNonce)
        _readSeq = _readSeq + 1UL

        let decOk = if NegotiatedCipher == 0x1301U {
            Aes128Gcm.Decrypt(
                _readKey,
                _rxNonce,
                _rxAad,
                5,
                WorkVaddr + OffRecBuf,
                ctLen,
                _rxTag,
                WorkVaddr + OffRecBuf
            )
        } else {
            ChaCha20Poly1305.Decrypt(
                _readKey,
                _rxNonce,
                _rxAad,
                5,
                WorkVaddr + OffRecBuf,
                ctLen,
                _rxTag,
                WorkVaddr + OffRecBuf
            )
        }
        if !decOk {
            return SipServiceProtocol.RpcErrTlsHandshakeFailed
        }

        var end = ctLen
        while end > 0U && SipAbi.ReadU8(WorkVaddr + OffRecBuf + uint64(end - 1U)) == 0U {
            end = end - 1U
        }
        if end == 0U || (end - 1U) > 16384U {
            return SipServiceProtocol.RpcErrTlsHandshakeFailed
        }
        outType = SipAbi.ReadU8(WorkVaddr + OffRecBuf + uint64(end - 1U))
        outLen = end - 1U
        if outType == 22U && outLen == 0U {
            return SipServiceProtocol.RpcErrTlsHandshakeFailed
        }
        return SipServiceProtocol.RpcOk
    }

    /// Sends one plaintext TLS record (used only for ClientHello).
    /// @param recType TLS record content type (22).
    /// @param bodyAddr Payload virtual address (must have 5 bytes available immediately before or copies into OffTxBuf).
    /// @param bodyLen Payload byte length.
    /// @returns True when transmitted cleanly.
    private func SendPlainRecord(recType uint8, bodyAddr uint64, bodyLen uint32) bool {
        let recBase = WorkVaddr + OffTxBuf
        if bodyAddr != (recBase + 5UL) {
            SipAbi.MemCopy(recBase + 5UL, bodyAddr, uint64(bodyLen))
        }
        SipAbi.WriteU8(recBase + 0UL, recType)
        SipAbi.WriteU8(recBase + 1UL, 0x03U)
        SipAbi.WriteU8(recBase + 2UL, 0x01U)
        IpStackState.WriteBe16(recBase + 3UL, uint16(bodyLen))
        return TcpConnection.SendAll(recBase, 5U + bodyLen)
    }

    /// Wraps <paramref name="innerLen"/> bytes with <paramref name="innerType"/>, encrypts with active client AEAD key, and transmits one TLS 1.3 TLSCiphertext record.
    /// @param innerType Inner TLS content type (22=handshake, 23=app data, 21=alert).
    /// @param innerAddr Source plaintext virtual address.
    /// @param innerLen Plaintext byte length (1..16384).
    /// @returns True when transmitted cleanly.
    private func SendEncryptedRecord(innerType uint8, innerAddr uint64, innerLen uint32) bool {
        if innerLen > 16384U || _writeSeq >= 0xFFFFFFFFFFFFFFFEUL {
            return false
        }
        let recBase = WorkVaddr + OffTxBuf
        let ptBase = recBase + 5UL
        if innerLen > 0U {
            SipAbi.MemCopy(ptBase, innerAddr, uint64(innerLen))
        }
        SipAbi.WriteU8(ptBase + uint64(innerLen), innerType)
        let plainLen = innerLen + 1U
        let wireLen = plainLen + 16U

        SipAbi.WriteU8(recBase + 0UL, 23U)
        SipAbi.WriteU8(recBase + 1UL, 0x03U)
        SipAbi.WriteU8(recBase + 2UL, 0x03U)
        IpStackState.WriteBe16(recBase + 3UL, uint16(wireLen))

        _txAad[0] = 23U
        _txAad[1] = 0x03U
        _txAad[2] = 0x03U
        _txAad[3] = uint8((wireLen >> 8) & 0xFFU)
        _txAad[4] = uint8(wireLen & 0xFFU)

        BuildRecordNonce(_writeIv, _writeSeq, _txNonce)
        _writeSeq = _writeSeq + 1UL

        if NegotiatedCipher == 0x1301U {
            Aes128Gcm.Encrypt(_writeKey, _txNonce, _txAad, 5, ptBase, plainLen, ptBase, _txTag)
        } else {
            ChaCha20Poly1305.Encrypt(_writeKey, _txNonce, _txAad, 5, ptBase, plainLen, ptBase, _txTag)
        }
        var i int32 = 0
        while i < 16 {
            SipAbi.WriteU8(ptBase + uint64(plainLen) + uint64(i), _txTag[i])
            i = i + 1
        }
        return TcpConnection.SendAll(recBase, 5U + wireLen)
    }

    /// Computes per-record TLS 1.3 AEAD nonce = IV XOR zero-padded 64-bit big-endian sequence number.
    /// @param iv 12-byte base traffic IV.
    /// @param seq 64-bit record sequence number.
    /// @param outNonce 12-byte output nonce array.
    private func BuildRecordNonce(iv[]uint8, seq uint64, outNonce[]uint8) void {
        var i int32 = 0
        while i < 12 {
            outNonce[i] = iv[i]
            i = i + 1
        }
        outNonce[4] = uint8(uint32(outNonce[4]) ^ uint32((seq >> 56) & 0xFFUL))
        outNonce[5] = uint8(uint32(outNonce[5]) ^ uint32((seq >> 48) & 0xFFUL))
        outNonce[6] = uint8(uint32(outNonce[6]) ^ uint32((seq >> 40) & 0xFFUL))
        outNonce[7] = uint8(uint32(outNonce[7]) ^ uint32((seq >> 32) & 0xFFUL))
        outNonce[8] = uint8(uint32(outNonce[8]) ^ uint32((seq >> 24) & 0xFFUL))
        outNonce[9] = uint8(uint32(outNonce[9]) ^ uint32((seq >> 16) & 0xFFUL))
        outNonce[10] = uint8(uint32(outNonce[10]) ^ uint32((seq >> 8) & 0xFFUL))
        outNonce[11] = uint8(uint32(outNonce[11]) ^ uint32(seq & 0xFFUL))
    }

    /// Computes HKDF-Expand-Label(secret, namedLabel, hash32, 32) for TLS 1.3 schedule labels (1=derived, 2=c hs traffic, 3=s hs traffic, 4=c ap traffic, 5=s ap traffic).
    /// @param secret 32-byte input secret.
    /// @param labelKind Label selector 1..5.
    /// @param hash32 32-byte context hash.
    /// @param out32 32-byte output secret.
    private func DeriveSecretLabel(secret[]uint8, labelKind uint32, hash32[]uint8, out32[]uint8) void {
        var len int32 = 0
        if labelKind == 1U {
            _hkdfLbl[0] = 0x64U
            _hkdfLbl[1] = 0x65U
            _hkdfLbl[2] = 0x72U
            _hkdfLbl[3] = 0x69U
            _hkdfLbl[4] = 0x76U
            _hkdfLbl[5] = 0x65U
            _hkdfLbl[6] = 0x64U
            len = 7
        } else {
            _hkdfLbl[0] = if labelKind == 2U || labelKind == 4U {
                0x63U
            } else {
                0x73U
            }
            _hkdfLbl[1] = 0x20U
            _hkdfLbl[2] = if labelKind == 2U || labelKind == 3U {
                0x68U
            } else {
                0x61U
            }
            _hkdfLbl[3] = if labelKind == 2U || labelKind == 3U {
                0x73U
            } else {
                0x70U
            }
            _hkdfLbl[4] = 0x20U
            _hkdfLbl[5] = 0x74U
            _hkdfLbl[6] = 0x72U
            _hkdfLbl[7] = 0x61U
            _hkdfLbl[8] = 0x66U
            _hkdfLbl[9] = 0x66U
            _hkdfLbl[10] = 0x69U
            _hkdfLbl[11] = 0x63U
            len = 12
        }
        Sha256And512.HkdfExpandLabelSha256(secret, _hkdfLbl, len, hash32, 32, out32, 32)
    }

    /// Derives TLS 1.3 traffic key (16 or 32 bytes) and 12-byte IV from <paramref name="trafficSecret"/>.
    /// @param trafficSecret 32-byte TLS 1.3 traffic secret.
    /// @param outKey Destination key array.
    /// @param outIv Destination 12-byte IV array.
    /// @param keyLen Symmetric key byte length (16 or 32).
    private func DeriveTrafficKeyIv(trafficSecret[]uint8, outKey[]uint8, outIv[]uint8, keyLen int32) void {
        _hkdfKeyLbl[0] = 0x6BU
        _hkdfKeyLbl[1] = 0x65U
        _hkdfKeyLbl[2] = 0x79U
        _hkdfIvLbl[0] = 0x69U
        _hkdfIvLbl[1] = 0x76U
        Sha256And512.HkdfExpandLabelSha256(trafficSecret, _hkdfKeyLbl, 3, _hkdfEmpty, 0, outKey, keyLen)
        Sha256And512.HkdfExpandLabelSha256(trafficSecret, _hkdfIvLbl, 2, _hkdfEmpty, 0, outIv, 12)
    }

    /// Derives TLS 1.3 finished_key = HKDF-Expand-Label(baseSecret, "finished", "", 32).
    /// @param baseSecret 32-byte handshake traffic secret.
    /// @param outKey 32-byte finished MAC key.
    private func DeriveFinishedKey(baseSecret[]uint8, outKey[]uint8) void {
        _hkdfFinLbl[0] = 0x66U
        _hkdfFinLbl[1] = 0x69U
        _hkdfFinLbl[2] = 0x6EU
        _hkdfFinLbl[3] = 0x69U
        _hkdfFinLbl[4] = 0x73U
        _hkdfFinLbl[5] = 0x68U
        _hkdfFinLbl[6] = 0x65U
        _hkdfFinLbl[7] = 0x64U
        Sha256And512.HkdfExpandLabelSha256(baseSecret, _hkdfFinLbl, 8, _hkdfEmpty, 0, outKey, 32)
    }

    /// Generates 32 cryptographically strong bytes from the hardware-seeded fast-key-erasure ChaCha20 CSPRNG.
    /// @param domainTag 64-bit domain separation constant.
    /// @param out32 32-byte output array.
    /// @returns True when 32 random bytes were generated from seeded hardware entropy.
    private func GenerateEntropy32(domainTag uint64, out32[]uint8) bool ->
    HardwareCsprng.TryFillBytes32(domainTag, out32)

    /// Reads a 24-bit big-endian integer from mapped memory at <paramref name="addr"/>.
    /// @param addr Source virtual address.
    /// @returns 24-bit unsigned integer value.
    private func ReadBe24Addr(addr uint64) uint32 ->
    (uint32(SipAbi.ReadU8(addr + 0UL)) << 16) |
    (uint32(SipAbi.ReadU8(addr + 1UL)) << 8) |
    uint32(SipAbi.ReadU8(addr + 2UL))
}
