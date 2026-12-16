package Basalt.Sip.Network

import Basalt.Sip.Common

/// Pure-G# RFC 8446 TLS 1.3 client supporting X25519 key exchange, Ed25519 X.509v3 certificate verification, TLS_CHACHA20_POLY1305_SHA256 (0x1303), and TLS_AES_128_GCM_SHA256 (0x1301).
public shared class Tls13Client {
    /// Virtual mapping base for the 64 KiB TLS record and handshake staging VMO.
    private const WorkVaddr uint64 = 0x0000008001060000UL

    /// Total byte length of the TLS working VMO (64 KiB).
    private const WorkVmoBytes uint64 = 65536UL

    /// Offset inside WorkVaddr for inbound encrypted/plaintext TLS record staging (20 KiB).
    private const OffRecBuf uint64 = 0x0000UL

    /// Offset inside WorkVaddr for outbound TLS record assembly (20 KiB).
    private const OffTxBuf uint64 = 0x5000UL

    /// Offset inside WorkVaddr for reassembled server handshake messages (24 KiB).
    private const OffHsBuf uint64 = 0xA000UL

    /// Maximum reassembled server handshake buffer capacity in bytes.
    private const HsBufMax uint32 = 24576U

    /// Negotiated TLS 1.3 cipher suite (0x1303 = ChaCha20-Poly1305, 0x1301 = AES-128-GCM).
    public var NegotiatedCipher uint16 = 0U

    /// Backing 64 KiB TLS working VMO handle.
    private var _workVmo uint64 = 0UL

    /// Monotonic entropy counter mixed into ClientHello random and X25519 ephemeral key generation.
    private var _rngCounter uint64 = 1UL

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

    /// True once close_notify or clean TCP EOF has been observed.
    private var _eof bool = false

    /// Byte offset of unread decrypted application data remaining in OffRecBuf.
    private var _appUnreadOff uint32 = 0U

    /// Remaining unread decrypted application data bytes in OffRecBuf.
    private var _appUnreadLen uint32 = 0U

    /// Ensures the 64 KiB TLS working VMO is created and mapped.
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

    /// Releases the 64 KiB TLS working VMO during NET.EXE shutdown.
    public func Shutdown() void {
        if _workVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _workVmo, WorkVaddr, 0UL, WorkVmoBytes)
            let _ = SipAbi.CapRevoke(_workVmo, 1UL)
            _workVmo = 0UL
        }
    }

    /// Connects TCP and performs a full authenticated RFC 8446 TLS 1.3 handshake with X.509v3 Ed25519 chain and SAN verification.
    /// @param dstIp Destination IPv4 address.
    /// @param dstPort Destination TCP port (e.g. 443).
    /// @param sniAddr Mapped readable virtual address of the UTF-8 SNI hostname.
    /// @param sniLen Exact byte length of the SNI hostname (1..253).
    /// @param rootCaPub 32-byte trusted Ed25519 Root CA public key.
    /// @param flags Optional InputNetworkProtocol.NetFlagForce* cipher selection flags.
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
        NegotiatedCipher = 0U
        _readSeq = 0UL
        _writeSeq = 0UL
        _readEncrypted = false
        _writeEncrypted = false
        _eof = false
        _appUnreadOff = 0U
        _appUnreadLen = 0U

        if !TcpConnection.Connect(dstIp, IpStackState.AllocEphemeralPort(), dstPort) {
            return SipServiceProtocol.RpcErrIo
        }

        let clientPriv = [32]uint8{}
        let clientPub = [32]uint8{}
        let clientRandom = [32]uint8{}
        let sessionId = [32]uint8{}
        GenerateEntropy32(0x4B455931UL, clientPriv)
        GenerateEntropy32(0x524E4431UL, clientRandom)
        GenerateEntropy32(0x53494431UL, sessionId)
        if !Curve25519AndEd25519.X25519Base(clientPriv, clientPub) {
            TcpConnection.Close()
            return SipServiceProtocol.RpcErrTlsHandshakeFailed
        }

        Sha256And512.TranscriptInit()
        let chAddr = WorkVaddr + OffTxBuf + 5UL
        let chLen = BuildClientHello(chAddr, clientRandom, sessionId, clientPub, sniAddr, sniLen, flags)
        Sha256And512.TranscriptUpdateAddr(chAddr, chLen)
        if !SendPlainRecord(22U, chAddr, chLen) {
            TcpConnection.Close()
            return SipServiceProtocol.RpcErrIo
        }

        var hsLen uint32 = 0U
        var recType uint8 = 0U
        var recLen uint32 = 0U
        while true {
            let rSt = ReadNextRecord(out recType, out recLen)
            if rSt != SipServiceProtocol.RpcOk {
                TcpConnection.Close()
                return rSt
            }
            if recType == 20U {
                continue
            }
            if recType != 22U || recLen < 4U {
                TcpConnection.Close()
                return SipServiceProtocol.RpcErrTlsHandshakeFailed
            }
            if (hsLen + recLen) > HsBufMax {
                TcpConnection.Close()
                return SipServiceProtocol.RpcErrTlsHandshakeFailed
            }
            SipAbi.MemCopy(WorkVaddr + OffHsBuf + uint64(hsLen), WorkVaddr + OffRecBuf, uint64(recLen))
            hsLen = hsLen + recLen
            if hsLen >= 4U {
                let shBodyLen = ReadBe24Addr(WorkVaddr + OffHsBuf + 1UL)
                if hsLen >= (4U + shBodyLen) {
                    break
                }
            }
        }

        let shAddr = WorkVaddr + OffHsBuf
        if SipAbi.ReadU8(shAddr) != 2U {
            TcpConnection.Close()
            return SipServiceProtocol.RpcErrTlsHandshakeFailed
        }
        let shMsgLen = 4U + ReadBe24Addr(shAddr + 1UL)
        let serverPub = [32]uint8{}
        var cipherSuite uint16 = 0U
        if !ParseServerHello(shAddr, shMsgLen, flags, out cipherSuite, serverPub) {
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

        let sharedSecret = [32]uint8{}
        if !Curve25519AndEd25519.X25519(clientPriv, serverPub, sharedSecret) {
            TcpConnection.Close()
            return SipServiceProtocol.RpcErrTlsHandshakeFailed
        }

        let thSh = [32]uint8{}
        Sha256And512.TranscriptSnapshot(thSh)
        let zero32 = [32]uint8{}
        let emptyHash = [32]uint8{}
        let emptyArr = [1]uint8{}
        Sha256And512.Sha256Array(emptyArr, 0, 0, emptyHash)

        let earlySecret = [32]uint8{}
        let derived1 = [32]uint8{}
        let hsSecret = [32]uint8{}
        let derived2 = [32]uint8{}
        let masterSecret = [32]uint8{}
        let cHsTraffic = [32]uint8{}
        let sHsTraffic = [32]uint8{}

        Sha256And512.HkdfExtractSha256(zero32, 32, zero32, 32, earlySecret)
        DeriveSecretLabel(earlySecret, 1U, emptyHash, derived1)
        Sha256And512.HkdfExtractSha256(derived1, 32, sharedSecret, 32, hsSecret)
        DeriveSecretLabel(hsSecret, 2U, thSh, cHsTraffic)
        DeriveSecretLabel(hsSecret, 3U, thSh, sHsTraffic)
        DeriveSecretLabel(hsSecret, 1U, emptyHash, derived2)
        Sha256And512.HkdfExtractSha256(derived2, 32, zero32, 32, masterSecret)

        DeriveTrafficKeyIv(sHsTraffic, _readKey, _readIv, _keyLen)
        DeriveTrafficKeyIv(cHsTraffic, _writeKey, _writeIv, _keyLen)
        _readSeq = 0UL
        _writeSeq = 0UL
        _readEncrypted = true
        _writeEncrypted = true

        var gotEe = false
        var gotCert = false
        var gotCv = false
        var gotFin = false
        let leafPub = [32]uint8{}
        var bufOff uint32 = 0U
        var bufLen uint32 = 0U

        while !gotFin {
            while (bufLen - bufOff) < 4U {
                if !AppendHandshakeRecord(ref bufOff, ref bufLen) {
                    TcpConnection.Close()
                    return SipServiceProtocol.RpcErrTlsHandshakeFailed
                }
            }
            let msgType = SipAbi.ReadU8(WorkVaddr + OffHsBuf + uint64(bufOff))
            let bodyLen = ReadBe24Addr(WorkVaddr + OffHsBuf + uint64(bufOff + 1U))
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

            let msgAddr = WorkVaddr + OffHsBuf + uint64(bufOff)
            if msgType == 8U {
                gotEe = true
                Sha256And512.TranscriptUpdateAddr(msgAddr, totalMsg)
            } else if msgType == 11U {
                if !gotEe {
                    TcpConnection.Close()
                    return SipServiceProtocol.RpcErrTlsHandshakeFailed
                }
                let certSt = ProcessCertificateMsg(msgAddr + 4UL, bodyLen, rootCaPub, sniAddr, sniLen, leafPub)
                if certSt != SipServiceProtocol.RpcOk {
                    TcpConnection.Close()
                    return certSt
                }
                gotCert = true
                Sha256And512.TranscriptUpdateAddr(msgAddr, totalMsg)
            } else if msgType == 15U {
                if !gotCert {
                    TcpConnection.Close()
                    return SipServiceProtocol.RpcErrTlsHandshakeFailed
                }
                let thCert = [32]uint8{}
                Sha256And512.TranscriptSnapshot(thCert)
                if !VerifyCertificateVerify(msgAddr + 4UL, bodyLen, leafPub, thCert) {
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
                let thCv = [32]uint8{}
                Sha256And512.TranscriptSnapshot(thCv)
                let finKey = [32]uint8{}
                let expFin = [32]uint8{}
                let gotFinBytes = [32]uint8{}
                DeriveFinishedKey(sHsTraffic, finKey)
                Sha256And512.HmacSha256(finKey, 32, thCv, 0, 32, expFin)
                var fi int32 = 0
                while fi < 32 {
                    gotFinBytes[fi] = SipAbi.ReadU8(msgAddr + 4UL + uint64(fi))
                    fi = fi + 1
                }
                if !Sha256And512.ConstantTimeEquals(expFin, gotFinBytes, 32) {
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

        let thSfin = [32]uint8{}
        Sha256And512.TranscriptSnapshot(thSfin)

        let cFinKey = [32]uint8{}
        let cFinMac = [32]uint8{}
        DeriveFinishedKey(cHsTraffic, cFinKey)
        Sha256And512.HmacSha256(cFinKey, 32, thSfin, 0, 32, cFinMac)
        let cFinMsg = WorkVaddr + OffTxBuf + 1024UL
        SipAbi.WriteU8(cFinMsg + 0UL, 20U)
        SipAbi.WriteU8(cFinMsg + 1UL, 0U)
        SipAbi.WriteU8(cFinMsg + 2UL, 0U)
        SipAbi.WriteU8(cFinMsg + 3UL, 32U)
        var cf int32 = 0
        while cf < 32 {
            SipAbi.WriteU8(cFinMsg + 4UL + uint64(cf), cFinMac[cf])
            cf = cf + 1
        }
        if !SendEncryptedRecord(22U, cFinMsg, 36U) {
            TcpConnection.Close()
            return SipServiceProtocol.RpcErrIo
        }

        let cAppTraffic = [32]uint8{}
        let sAppTraffic = [32]uint8{}
        DeriveSecretLabel(masterSecret, 4U, thSfin, cAppTraffic)
        DeriveSecretLabel(masterSecret, 5U, thSfin, sAppTraffic)
        DeriveTrafficKeyIv(sAppTraffic, _readKey, _readIv, _keyLen)
        DeriveTrafficKeyIv(cAppTraffic, _writeKey, _writeIv, _keyLen)
        _readSeq = 0UL
        _writeSeq = 0UL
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
        TcpConnection.Close()
    }

    /// Reads one encrypted handshake record and appends it to <see cref="OffHsBuf"/>, skipping ChangeCipherSpec records.
    /// @param bufOff Current read offset inside OffHsBuf.
    /// @param bufLen Current valid length inside OffHsBuf.
    /// @returns True when handshake bytes were appended cleanly.
    private func AppendHandshakeRecord(ref bufOff uint32, ref bufLen uint32) bool {
        if bufOff > 0U && bufOff < bufLen {
            let rem = bufLen - bufOff
            SipAbi.MemCopy(WorkVaddr + OffHsBuf, WorkVaddr + OffHsBuf + uint64(bufOff), uint64(rem))
            bufOff = 0U
            bufLen = rem
        } else if bufOff == bufLen {
            bufOff = 0U
            bufLen = 0U
        }
        while true {
            var recType uint8 = 0U
            var recLen uint32 = 0U
            if ReadNextRecord(out recType, out recLen) != SipServiceProtocol.RpcOk {
                return false
            }
            if recType == 20U {
                continue
            }
            if recType != 22U || (bufLen + recLen) > HsBufMax {
                return false
            }
            SipAbi.MemCopy(WorkVaddr + OffHsBuf + uint64(bufLen), WorkVaddr + OffRecBuf, uint64(recLen))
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
        IpStackState.WriteBe16(dst + uint64(pos + 2U), 4U)
        IpStackState.WriteBe16(dst + uint64(pos + 4U), 2U)
        IpStackState.WriteBe16(dst + uint64(pos + 6U), 0x0807U)
        pos = pos + 8U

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
        pos = pos + 2U
        pos = pos + 32U
        let sidLen = uint32(SipAbi.ReadU8(shAddr + uint64(pos)))
        pos = pos + 1U + sidLen
        if (pos + 5U) > shLen {
            return false
        }
        let cs = IpStackState.ReadBe16(shAddr + uint64(pos))
        pos = pos + 3U
        if cs != 0x1303U && cs != 0x1301U {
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
        if (pos + extTotal) > shLen {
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
            if eType == 0x002BU && eLen == 2U {
                if IpStackState.ReadBe16(shAddr + uint64(pos)) == 0x0304U {
                    sawTls13 = true
                }
            } else if eType == 0x0033U && eLen == 36U {
                let grp = IpStackState.ReadBe16(shAddr + uint64(pos))
                let kLen = uint32(IpStackState.ReadBe16(shAddr + uint64(pos + 2U)))
                if grp == 0x001DU && kLen == 32U {
                    var i int32 = 0
                    while i < 32 {
                        outServerPub[i] = SipAbi.ReadU8(shAddr + uint64(pos + 4U) + uint64(i))
                        i = i + 1
                    }
                    sawKeyShare = true
                }
            }
            pos = pos + eLen
        }
        outCipher = cs
        return sawTls13 && sawKeyShare
    }

    /// Parses the TLS 1.3 Certificate message body and verifies the leaf X.509v3 certificate against <paramref name="rootCaPub"/> and <paramref name="sniAddr"/>.
    /// @param bodyAddr Virtual address of the Certificate message body (after 4-byte handshake header).
    /// @param bodyLen Byte length of the Certificate message body.
    /// @param rootCaPub 32-byte trusted Ed25519 Root CA public key.
    /// @param sniAddr Expected SNI hostname address.
    /// @param sniLen Expected SNI hostname length.
    /// @param outLeafPub 32-byte destination array for the verified leaf public key.
    /// @returns RpcOk, RpcErrTlsUntrustedCert, or RpcErrTlsHostnameMismatch.
    private func ProcessCertificateMsg(
        bodyAddr uint64,
        bodyLen uint32,
        rootCaPub[]uint8,
        sniAddr uint64,
        sniLen uint32,
        outLeafPub[]uint8
    ) int32 {
        if bodyLen < 10U {
            return SipServiceProtocol.RpcErrTlsUntrustedCert
        }
        let ctxLen = uint32(SipAbi.ReadU8(bodyAddr))
        var pos = 1U + ctxLen
        if (pos + 3U) > bodyLen {
            return SipServiceProtocol.RpcErrTlsUntrustedCert
        }
        let listLen = ReadBe24Addr(bodyAddr + uint64(pos))
        pos = pos + 3U
        if listLen < 5U || (pos + listLen) > bodyLen {
            return SipServiceProtocol.RpcErrTlsUntrustedCert
        }
        let certLen = ReadBe24Addr(bodyAddr + uint64(pos))
        pos = pos + 3U
        if certLen < 64U || (pos + certLen + 2U) > bodyLen {
            return SipServiceProtocol.RpcErrTlsUntrustedCert
        }
        return X509Ed25519Verifier.VerifyLeafCert(
            bodyAddr + uint64(pos),
            certLen,
            rootCaPub,
            sniAddr,
            sniLen,
            outLeafPub
        )
    }

    /// Verifies the RFC 8446 Section 4.4.3 Ed25519 CertificateVerify signature over the handshake transcript hash <paramref name="thCert"/>.
    /// @param bodyAddr Virtual address of CertificateVerify body (after 4-byte handshake header).
    /// @param bodyLen Byte length of CertificateVerify body.
    /// @param leafPub 32-byte verified leaf Ed25519 public key.
    /// @param thCert 32-byte SHA-256 transcript hash through Certificate.
    /// @returns True when the Ed25519 CertificateVerify signature is valid.
    private func VerifyCertificateVerify(bodyAddr uint64, bodyLen uint32, leafPub[]uint8, thCert[]uint8) bool {
        if bodyLen != 68U {
            return false
        }
        let scheme = IpStackState.ReadBe16(bodyAddr + 0UL)
        let sigLen = IpStackState.ReadBe16(bodyAddr + 2UL)
        if scheme != 0x0807U || sigLen != 64U {
            return false
        }
        let sig = [64]uint8{}
        var i int32 = 0
        while i < 64 {
            sig[i] = SipAbi.ReadU8(bodyAddr + 4UL + uint64(i))
            i = i + 1
        }
        let prefix = [98]uint8{}
        i = 0
        while i < 64 {
            prefix[i] = 0x20U
            i = i + 1
        }
        let ctxBytes = [34]uint8{}
        ctxBytes[0] = 0x54U
        ctxBytes[1] = 0x4CU
        ctxBytes[2] = 0x53U
        ctxBytes[3] = 0x20U
        ctxBytes[4] = 0x31U
        ctxBytes[5] = 0x2EU
        ctxBytes[6] = 0x33U
        ctxBytes[7] = 0x2CU
        ctxBytes[8] = 0x20U
        ctxBytes[9] = 0x73U
        ctxBytes[10] = 0x65U
        ctxBytes[11] = 0x72U
        ctxBytes[12] = 0x76U
        ctxBytes[13] = 0x65U
        ctxBytes[14] = 0x72U
        ctxBytes[15] = 0x20U
        ctxBytes[16] = 0x43U
        ctxBytes[17] = 0x65U
        ctxBytes[18] = 0x72U
        ctxBytes[19] = 0x74U
        ctxBytes[20] = 0x69U
        ctxBytes[21] = 0x66U
        ctxBytes[22] = 0x69U
        ctxBytes[23] = 0x63U
        ctxBytes[24] = 0x61U
        ctxBytes[25] = 0x74U
        ctxBytes[26] = 0x65U
        ctxBytes[27] = 0x56U
        ctxBytes[28] = 0x65U
        ctxBytes[29] = 0x72U
        ctxBytes[30] = 0x69U
        ctxBytes[31] = 0x66U
        ctxBytes[32] = 0x79U
        ctxBytes[33] = 0x00U
        i = 0
        while i < 34 {
            prefix[64 + i] = ctxBytes[i]
            i = i + 1
        }
        return Curve25519AndEd25519.Ed25519VerifyTwoParts(leafPub, prefix, 98, thCert, 32, sig)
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
        if recLen == 0U || recLen > 18000U {
            return SipServiceProtocol.RpcErrTlsHandshakeFailed
        }
        if !TcpConnection.ReadExact(WorkVaddr + OffRecBuf, recLen, 3000UL) {
            return SipServiceProtocol.RpcErrIo
        }

        if !_readEncrypted || recType == 20U {
            outType = recType
            outLen = recLen
            return SipServiceProtocol.RpcOk
        }
        if recType != 23U || recLen < 17U {
            return SipServiceProtocol.RpcErrTlsHandshakeFailed
        }

        let aad = [5]uint8{}
        var i int32 = 0
        while i < 5 {
            aad[i] = SipAbi.ReadU8(hdrAddr + uint64(i))
            i = i + 1
        }
        let ctLen = recLen - 16U
        let tag = [16]uint8{}
        i = 0
        while i < 16 {
            tag[i] = SipAbi.ReadU8(WorkVaddr + OffRecBuf + uint64(ctLen) + uint64(i))
            i = i + 1
        }
        let nonce = [12]uint8{}
        BuildRecordNonce(_readIv, _readSeq, nonce)
        _readSeq = _readSeq + 1UL

        let decOk = if NegotiatedCipher == 0x1301U {
            Aes128Gcm.Decrypt(_readKey, nonce, aad, 5, WorkVaddr + OffRecBuf, ctLen, tag, WorkVaddr + OffRecBuf)
        } else {
            ChaCha20Poly1305.Decrypt(_readKey, nonce, aad, 5, WorkVaddr + OffRecBuf, ctLen, tag, WorkVaddr + OffRecBuf)
        }
        if !decOk {
            return SipServiceProtocol.RpcErrTlsHandshakeFailed
        }

        var end = ctLen
        while end > 0U && SipAbi.ReadU8(WorkVaddr + OffRecBuf + uint64(end - 1U)) == 0U {
            end = end - 1U
        }
        if end == 0U {
            return SipServiceProtocol.RpcErrTlsHandshakeFailed
        }
        outType = SipAbi.ReadU8(WorkVaddr + OffRecBuf + uint64(end - 1U))
        outLen = end - 1U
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

        let aad = [5]uint8{}
        aad[0] = 23U
        aad[1] = 0x03U
        aad[2] = 0x03U
        aad[3] = uint8((wireLen >> 8) & 0xFFU)
        aad[4] = uint8(wireLen & 0xFFU)

        let nonce = [12]uint8{}
        BuildRecordNonce(_writeIv, _writeSeq, nonce)
        _writeSeq = _writeSeq + 1UL

        let tag = [16]uint8{}
        if NegotiatedCipher == 0x1301U {
            Aes128Gcm.Encrypt(_writeKey, nonce, aad, 5, ptBase, plainLen, ptBase, tag)
        } else {
            ChaCha20Poly1305.Encrypt(_writeKey, nonce, aad, 5, ptBase, plainLen, ptBase, tag)
        }
        var i int32 = 0
        while i < 16 {
            SipAbi.WriteU8(ptBase + uint64(plainLen) + uint64(i), tag[i])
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
        let lbl = [16]uint8{}
        var len int32 = 0
        if labelKind == 1U {
            lbl[0] = 0x64U
            lbl[1] = 0x65U
            lbl[2] = 0x72U
            lbl[3] = 0x69U
            lbl[4] = 0x76U
            lbl[5] = 0x65U
            lbl[6] = 0x64U
            len = 7
        } else {
            lbl[0] = if labelKind == 2U || labelKind == 4U {
                0x63U
            } else {
                0x73U
            }
            lbl[1] = 0x20U
            lbl[2] = if labelKind == 2U || labelKind == 3U {
                0x68U
            } else {
                0x61U
            }
            lbl[3] = if labelKind == 2U || labelKind == 3U {
                0x73U
            } else {
                0x70U
            }
            lbl[4] = 0x20U
            lbl[5] = 0x74U
            lbl[6] = 0x72U
            lbl[7] = 0x61U
            lbl[8] = 0x66U
            lbl[9] = 0x66U
            lbl[10] = 0x69U
            lbl[11] = 0x63U
            len = 12
        }
        Sha256And512.HkdfExpandLabelSha256(secret, lbl, len, hash32, 32, out32, 32)
    }

    /// Derives TLS 1.3 traffic key (16 or 32 bytes) and 12-byte IV from <paramref name="trafficSecret"/>.
    /// @param trafficSecret 32-byte TLS 1.3 traffic secret.
    /// @param outKey Destination key array.
    /// @param outIv Destination 12-byte IV array.
    /// @param keyLen Symmetric key byte length (16 or 32).
    private func DeriveTrafficKeyIv(trafficSecret[]uint8, outKey[]uint8, outIv[]uint8, keyLen int32) void {
        let empty = [1]uint8{}
        let kLbl = [3]uint8{}
        kLbl[0] = 0x6BU
        kLbl[1] = 0x65U
        kLbl[2] = 0x79U
        let ivLbl = [2]uint8{}
        ivLbl[0] = 0x69U
        ivLbl[1] = 0x76U
        Sha256And512.HkdfExpandLabelSha256(trafficSecret, kLbl, 3, empty, 0, outKey, keyLen)
        Sha256And512.HkdfExpandLabelSha256(trafficSecret, ivLbl, 2, empty, 0, outIv, 12)
    }

    /// Derives TLS 1.3 finished_key = HKDF-Expand-Label(baseSecret, "finished", "", 32).
    /// @param baseSecret 32-byte handshake traffic secret.
    /// @param outKey 32-byte finished MAC key.
    private func DeriveFinishedKey(baseSecret[]uint8, outKey[]uint8) void {
        let empty = [1]uint8{}
        let fLbl = [8]uint8{}
        fLbl[0] = 0x66U
        fLbl[1] = 0x69U
        fLbl[2] = 0x6EU
        fLbl[3] = 0x69U
        fLbl[4] = 0x73U
        fLbl[5] = 0x68U
        fLbl[6] = 0x65U
        fLbl[7] = 0x64U
        Sha256And512.HkdfExpandLabelSha256(baseSecret, fLbl, 8, empty, 0, outKey, 32)
    }

    /// Generates 32 bytes of per-handshake entropy via SHA-256 over TSC, NIC MAC, local IP, domain tag, and monotonic counter.
    /// @param domainTag 64-bit domain separation constant.
    /// @param out32 32-byte output array.
    private func GenerateEntropy32(domainTag uint64, out32[]uint8) void {
        let seed = [32]uint8{}
        let t = SipAbi.ReadTsc()
        let c = _rngCounter
        _rngCounter = _rngCounter + 1UL
        let m = NetLinkManager.Mac48 ^ (uint64(IpStackState.LocalIpv4) << 16)
        WriteU64Arr(seed, 0, t)
        WriteU64Arr(seed, 8, domainTag)
        WriteU64Arr(seed, 16, m)
        WriteU64Arr(seed, 24, c)
        Sha256And512.Sha256Array(seed, 0, 32, out32)
    }

    /// Writes a 64-bit little-endian integer into <paramref name="arr"/> at <paramref name="off"/>.
    /// @param arr Destination byte array.
    /// @param off Byte offset.
    /// @param val 64-bit integer value.
    private func WriteU64Arr(arr[]uint8, off int32, val uint64) void {
        var i int32 = 0
        while i < 8 {
            arr[off + i] = uint8((val >> (i * 8)) & 0xFFUL)
            i = i + 1
        }
    }

    /// Reads a 24-bit big-endian integer from mapped memory at <paramref name="addr"/>.
    /// @param addr Source virtual address.
    /// @returns 24-bit unsigned integer value.
    private func ReadBe24Addr(addr uint64) uint32 ->
    (uint32(SipAbi.ReadU8(addr + 0UL)) << 16) |
    (uint32(SipAbi.ReadU8(addr + 1UL)) << 8) |
    uint32(SipAbi.ReadU8(addr + 2UL))
}
