package Basalt.Pkg.Iwlwifi

import Basalt.Sip.Common

/// IEEE 802.11 managed station state machine implementing active scan, Open System Authentication, Association with RSN IE, WPA2-PSK EAPOL-Key 4-Way Handshake, and Ethernet II to AES-CCMP-128 802.11 QoS Data translation.
public shared class Ieee80211Station {
    /// Station state: unconfigured and idle.
    public const StateIdle uint32 = 0U

    /// Station state: scanning or probing for the configured target SSID.
    public const StateScanning uint32 = 1U

    /// Station state: Open System Authentication request transmitted, awaiting sequence 2 response.
    public const StateAuthSent uint32 = 2U

    /// Station state: Association Request transmitted, awaiting Association Response.
    public const StateAssocSent uint32 = 3U

    /// Station state: associated and awaiting WPA2 EAPOL-Key Message 1.
    public const StateEapolWaitM1 uint32 = 4U

    /// Station state: EAPOL-Key Message 2 sent, awaiting authenticated Message 3 with wrapped GTK.
    public const StateEapolWaitM3 uint32 = 5U

    /// Station state: WPA2-Personal 4-Way Handshake complete and AES-CCMP-128 data plane active.
    public const StateConnected uint32 = 6U

    /// Maximum queued outbound 802.11 MPDUs waiting for hardware or simulated transmission.
    private const TxQueueCap int32 = 8

    /// Byte stride of each queued outbound 802.11 MPDU slot.
    private const TxSlotStride int32 = 2048

    /// Maximum queued inbound decoded Ethernet II frames waiting for NET.EXE or test drain.
    private const EthRxQueueCap int32 = 8

    /// Byte stride of each queued inbound Ethernet II slot.
    private const EthRxSlotStride int32 = 1600

    /// Current station state (`StateIdle`..`StateConnected`).
    public var State uint32 = 0U

    /// True after a target SSID and 32-byte PMK have been configured.
    public var TargetConfigured bool = false

    /// Active or target Wi-Fi channel number (for example 44 for 5,220 MHz).
    public var ActiveChannel uint16 = 44U

    /// Associated 14-bit station Association Identifier assigned by the access point.
    public var AssocId uint16 = 0U

    /// Cumulative encrypted 802.11 data frames transmitted.
    public var TxDataFrames uint64 = 0UL

    /// Cumulative decrypted 802.11 data frames received and translated to Ethernet II.
    public var RxDataFrames uint64 = 0UL

    /// Cumulative WPA2 EAPOL-Key Message 3 MIC verification failures rejected.
    public var EapolMicFailures uint64 = 0UL

    /// Cumulative AES-CCMP-128 frames rejected for packet-number replay (`pn <= lastRxPn`).
    public var CcmpReplayDrops uint64 = 0UL

    /// Cumulative completed WPA2-Personal 4-Way Handshakes.
    public var EapolCompletions uint64 = 0UL

    /// True when the access point BSSID has been latched from a matching Beacon or Probe Response.
    public var HasBssid bool = false

    /// Target Wi-Fi SSID bytes (up to 32 bytes).
    private var _targetSsid[]uint8 = [32]uint8{}

    /// Byte length of <see cref="_targetSsid"/>.
    private var _targetSsidLen int32 = 0

    /// Pre-derived 32-byte Pairwise Master Key (PMK).
    private var _pmk[]uint8 = [32]uint8{}

    /// 6-byte local station Ethernet and 802.11 MAC address.
    private var _staMac[]uint8 = [6]uint8{}

    /// 6-byte latched access point BSSID.
    private var _apBssid[]uint8 = [6]uint8{}

    /// Canonical 22-byte station RSN IE included in Association Request and EAPOL Message 2.
    private var _staRsnIe[]uint8 = [22]uint8{}

    /// 32-byte Authenticator nonce captured from EAPOL Message 1.
    private var _aNonce[]uint8 = [32]uint8{}

    /// 32-byte Supplicant nonce generated for EAPOL Message 2.
    private var _sNonce[]uint8 = [32]uint8{}

    /// Pending 16-byte Key Confirmation Key derived on Message 1.
    private var _pendingKck[]uint8 = [16]uint8{}

    /// Pending 16-byte Key Encryption Key derived on Message 1.
    private var _pendingKek[]uint8 = [16]uint8{}

    /// Pending 16-byte Temporal Key derived on Message 1.
    private var _pendingTk[]uint8 = [16]uint8{}

    /// Installed 16-byte pairwise CCMP-128 Temporal Key.
    private var _tk[]uint8 = [16]uint8{}

    /// Installed 16-byte group CCMP-128 Temporal Key unwrapped from EAPOL Message 3.
    private var _gtk[]uint8 = [16]uint8{}

    /// Installed 2-bit Group Temporal Key index (1..3).
    private var _gtkKeyId uint8 = 1U

    /// Highest accepted EAPOL-Key replay counter value.
    private var _lastEapolReplay uint64 = 0UL

    /// True after at least one EAPOL-Key Message 3 replay counter has been accepted.
    private var _hasAcceptedEapolReplay bool = false

    /// Replay counter captured from EAPOL Message 1.
    private var _m1Replay uint64 = 0UL

    /// Monotonic 12-bit 802.11 MAC sequence counter.
    private var _txSeq uint16 = 1U

    /// Count of consecutive Auth or Assoc retransmission attempts in the current handshake phase.
    private var _handshakeRetries uint32 = 0U

    /// Strictly increasing 48-bit pairwise CCMP TX packet number.
    private var _txPn uint64 = 0UL

    /// Highest accepted 48-bit pairwise CCMP RX packet number.
    private var _tkRxPn uint64 = 0UL

    /// Highest accepted 48-bit group CCMP RX packet number.
    private var _gtkRxPn uint64 = 0UL

    /// Monotonic counter mixed into Supplicant SNonce derivation.
    private var _nonceSeq uint64 = 1UL

    /// Outbound 802.11 MPDU queue storage (`8 * 2048` bytes).
    private var _txRing[]uint8 = [16384]uint8{}

    /// Byte lengths of queued outbound 802.11 MPDUs.
    private var _txLens[]int32 = [8]int32{}

    /// Read head index into <see cref="_txRing"/>.
    private var _txHead int32 = 0

    /// Write tail index into <see cref="_txRing"/>.
    private var _txTail int32 = 0

    /// Current number of queued outbound 802.11 MPDUs.
    private var _txCount int32 = 0

    /// Inbound decoded Ethernet II queue storage (`8 * 1600` bytes).
    private var _ethRxRing[]uint8 = [12800]uint8{}

    /// Byte lengths of queued inbound Ethernet II frames.
    private var _ethRxLens[]int32 = [8]int32{}

    /// Read head index into <see cref="_ethRxRing"/>.
    private var _ethRxHead int32 = 0

    /// Write tail index into <see cref="_ethRxRing"/>.
    private var _ethRxTail int32 = 0

    /// Current number of queued inbound Ethernet II frames.
    private var _ethRxCount int32 = 0

    /// Reusable 2048-byte scratch buffer for constructing outbound management, EAPOL, and CCMP frames.
    private var _buildBuf[]uint8 = [2048]uint8{}

    /// Reusable 1800-byte scratch buffer for LLC/SNAP plaintext encapsulation and CCMP decryption.
    private var _plainBuf[]uint8 = [1800]uint8{}

    /// Reusable 256-byte scratch buffer for unwrapped EAPOL Key Data KDE parsing.
    private var _unwrapBuf[]uint8 = [256]uint8{}

    /// Reusable 16-byte EAPOL MIC comparison scratch buffer.
    private var _micTmp[]uint8 = [16]uint8{}

    /// Reusable 64-byte SNonce entropy seed scratch buffer.
    private var _nonceSeed[]uint8 = [64]uint8{}

    /// Reusable 1600-byte Ethernet reconstruction scratch buffer.
    private var _ethTmp[]uint8 = [1600]uint8{}

    /// Reusable 26-byte 802.11 QoS Data header scratch buffer for outbound Ethernet encapsulation.
    private var _txHdr[]uint8 = [26]uint8{}

    /// Resets all station state, keys, sequence counters, and pending TX/RX queues.
    public func Reset() void {
        State = StateIdle
        TargetConfigured = false
        ActiveChannel = 44U
        AssocId = 0U
        TxDataFrames = 0UL
        RxDataFrames = 0UL
        EapolMicFailures = 0UL
        CcmpReplayDrops = 0UL
        EapolCompletions = 0UL
        HasBssid = false
        _targetSsidLen = 0
        _lastEapolReplay = 0UL
        _hasAcceptedEapolReplay = false
        _m1Replay = 0UL
        _txSeq = 1U
        _handshakeRetries = 0U
        _txPn = 0UL
        _tkRxPn = 0UL
        _gtkRxPn = 0UL
        _txHead = 0
        _txTail = 0
        _txCount = 0
        _ethRxHead = 0
        _ethRxTail = 0
        _ethRxCount = 0
        InitStationRsnIe()
    }

    /// Converts an IEEE 802.11 2.4 GHz or 5 GHz channel number to its center frequency in MHz.
    /// @param channel IEEE 802.11 channel number (1..14 for 2.4 GHz, 36..177 for 5 GHz).
    /// @returns Center frequency in MHz, or 5220 for unsupported channel values.
    public func ChannelToFrequencyMhz(channel uint16) uint32 {
        if channel >= 1U && channel <= 13U {
            return 2407U + (uint32(channel) * 5U)
        }
        if channel == 14U {
            return 2484U
        }
        if channel >= 36U && channel <= 177U {
            return 5000U + (uint32(channel) * 5U)
        }
        return 5220U
    }

    /// Returns true when <paramref name="channel"/> belongs to the 5 GHz band.
    /// @param channel IEEE 802.11 channel number.
    /// @returns True for 5 GHz channels (`>= 36`).
    public func Is5GhzChannel(channel uint16) bool -> channel >= 36U

    /// Returns the number of outbound 802.11 MPDUs currently queued for transmission.
    /// @returns Queued outbound MPDU count.
    public func PendingTxCount() int32 -> _txCount

    /// Returns the number of decoded inbound Ethernet II frames currently queued for delivery.
    /// @returns Queued inbound Ethernet frame count.
    public func PendingEthRxCount() int32 -> _ethRxCount

    /// Copies the latched 6-byte access point BSSID into <paramref name="dst"/>.
    /// @param dst Destination byte array with at least 6 bytes.
    public func CopyApBssid(dst[]uint8) void {
        var i int32 = 0
        while i < 6 {
            dst[i] = _apBssid[i]
            i = i + 1
        }
    }

    /// Configures target SSID, 32-byte PMK, preferred channel, and station MAC address, transitioning into active scan mode.
    /// @param ssid Target Wi-Fi SSID bytes.
    /// @param ssidOff Starting offset in <paramref name="ssid"/>.
    /// @param ssidLen Target SSID byte length (1..32).
    /// @param pmk32 Pre-derived 32-byte WPA2-Personal PMK.
    /// @param channelHint Preferred channel number (0 defaults to 44 for 5 GHz).
    /// @param staMac48 48-bit station Ethernet MAC packed little-endian.
    /// @returns True when configuration succeeded.
    public func ConfigureTarget(
        ssid[]uint8,
        ssidOff int32,
        ssidLen int32,
        pmk32[]uint8,
        channelHint uint16,
        staMac48 uint64
    ) bool {
        if ssidLen <= 0 || ssidLen > 32 {
            return false
        }
        InitStationRsnIe()
        _targetSsidLen = ssidLen
        var i int32 = 0
        while i < ssidLen {
            _targetSsid[i] = ssid[ssidOff + i]
            i = i + 1
        }
        i = 0
        while i < 32 {
            _pmk[i] = pmk32[i]
            i = i + 1
        }
        UnpackMac48(staMac48, _staMac)
        ActiveChannel = if channelHint != 0U {
            channelHint
        } else {
            44U
        }
        TargetConfigured = true
        HasBssid = false
        AssocId = 0U
        _handshakeRetries = 0U
        _lastEapolReplay = 0UL
        _hasAcceptedEapolReplay = false
        _m1Replay = 0UL
        _txPn = 0UL
        _tkRxPn = 0UL
        _gtkRxPn = 0UL
        _txHead = 0
        _txTail = 0
        _txCount = 0
        _ethRxHead = 0
        _ethRxTail = 0
        _ethRxCount = 0
        State = StateScanning
        QueueScanRequest()
        return true
    }

    /// Re-queues an active 802.11 Probe Request while in scanning state if no outbound MPDU is currently pending.
    public func RequeueActiveProbe() void {
        if TargetConfigured && State == StateScanning && _txCount == 0 {
            QueueScanRequest()
        }
    }

    /// Retries a stalled Authentication or Association frame up to 3 times before resetting back to active scanning.
    /// @returns True when a handshake retry frame was queued, or false when the station fell back to scanning.
    public func RetryOrResetHandshake() bool {
        if !TargetConfigured {
            return false
        }
        if State == StateAuthSent && HasBssid && _handshakeRetries < 3U {
            _handshakeRetries = _handshakeRetries + 1U
            QueueOpenAuthRequest()
            return true
        }
        if State == StateAssocSent && HasBssid && _handshakeRetries < 3U {
            _handshakeRetries = _handshakeRetries + 1U
            QueueAssocRequest()
            return true
        }
        HasBssid = false
        AssocId = 0U
        _handshakeRetries = 0U
        State = StateScanning
        QueueScanRequest()
        return false
    }

    /// Pops the oldest queued outbound 802.11 MPDU into <paramref name="dst"/>.
    /// @param dst Destination byte array.
    /// @param maxLen Maximum byte capacity of <paramref name="dst"/>.
    /// @returns Popped MPDU byte length, or 0 when the TX queue is empty.
    public func PopTxMpdu(dst[]uint8, maxLen int32) int32 {
        if _txCount == 0 {
            return 0
        }
        let len = _txLens[_txHead]
        let copyLen = if len > maxLen {
            maxLen
        } else {
            len
        }
        let baseOff = _txHead * TxSlotStride
        var i int32 = 0
        while i < copyLen {
            dst[i] = _txRing[baseOff + i]
            i = i + 1
        }
        _txHead = (_txHead + 1) & (TxQueueCap - 1)
        _txCount = _txCount - 1
        return copyLen
    }

    /// Pops the oldest decoded inbound Ethernet II frame into <paramref name="dst"/>.
    /// @param dst Destination byte array.
    /// @param maxLen Maximum byte capacity of <paramref name="dst"/>.
    /// @returns Popped Ethernet II frame byte length, or 0 when the RX queue is empty.
    public func PopEthRxFrame(dst[]uint8, maxLen int32) int32 {
        if _ethRxCount == 0 {
            return 0
        }
        let len = _ethRxLens[_ethRxHead]
        let copyLen = if len > maxLen {
            maxLen
        } else {
            len
        }
        let baseOff = _ethRxHead * EthRxSlotStride
        var i int32 = 0
        while i < copyLen {
            dst[i] = _ethRxRing[baseOff + i]
            i = i + 1
        }
        _ethRxHead = (_ethRxHead + 1) & (EthRxQueueCap - 1)
        _ethRxCount = _ethRxCount - 1
        return copyLen
    }

    /// Encapsulates one outbound Ethernet II frame from NET.EXE into a CCMP-128 encrypted 802.11 QoS Data MPDU.
    /// @param ethBuf Source Ethernet II frame byte array.
    /// @param ethOff Starting byte offset in <paramref name="ethBuf"/>.
    /// @param ethLen Exact Ethernet II frame byte length (14..1522).
    /// @returns True when the encrypted MPDU was enqueued cleanly.
    public func EncapsulateEthernetTx(ethBuf[]uint8, ethOff int32, ethLen int32) bool {
        if State != StateConnected || ethLen < 14 || ethLen > 1522 {
            return false
        }
        _txHdr[0] = 0x88U
        _txHdr[1] = 0x41U
        _txHdr[2] = 0U
        _txHdr[3] = 0U
        var i int32 = 0
        while i < 6 {
            _txHdr[4 + i] = _apBssid[i]
            _txHdr[10 + i] = _staMac[i]
            _txHdr[16 + i] = ethBuf[ethOff + i]
            i = i + 1
        }
        let seq = AllocTxSeq()
        _txHdr[22] = uint8((seq << 4) & 0xF0U)
        _txHdr[23] = uint8((seq >> 4) & 0xFFU)
        _txHdr[24] = 0U
        _txHdr[25] = 0U

        _plainBuf[0] = 0xAAU
        _plainBuf[1] = 0xAAU
        _plainBuf[2] = 0x03U
        _plainBuf[3] = 0x00U
        _plainBuf[4] = 0x00U
        _plainBuf[5] = 0x00U
        _plainBuf[6] = ethBuf[ethOff + 12]
        _plainBuf[7] = ethBuf[ethOff + 13]
        let payLen = ethLen - 14
        i = 0
        while i < payLen {
            _plainBuf[8 + i] = ethBuf[ethOff + 14 + i]
            i = i + 1
        }

        _txPn = _txPn + 1UL
        let mpduLen = Wpa2Crypto.CcmpEncryptMpdu(_tk, 0U, _txPn, _txHdr, 0, 26, _plainBuf, 0, 8 + payLen, _buildBuf, 0)
        if mpduLen <= 0 {
            return false
        }
        if !EnqueueTxMpdu(_buildBuf, 0, mpduLen) {
            return false
        }
        TxDataFrames = TxDataFrames + 1UL
        return true
    }

    /// Processes one received 802.11 management or data MPDU and advances the association, EAPOL, or CCMP data state machine.
    /// @param mpdu Received 802.11 MPDU byte array.
    /// @param off Starting offset in <paramref name="mpdu"/>.
    /// @param len Byte length of the received MPDU.
    /// @param rxChannel Channel on which the frame was received (0 to keep current channel).
    public func Process80211Rx(mpdu[]uint8, off int32, len int32, rxChannel uint16) void {
        if !TargetConfigured || len < 24 {
            return
        }
        let fc0 = mpdu[off + 0]
        let fType = (fc0 >> 2) & 0x03U
        let fSub = (fc0 >> 4) & 0x0FU
        if fType == 0U {
            if fSub == 8U || fSub == 5U {
                HandleBeaconOrScanResp(mpdu, off, len, rxChannel)
            } else if fSub == 11U {
                HandleAuthResponse(mpdu, off, len)
            } else if fSub == 1U || fSub == 3U {
                HandleAssocResponse(mpdu, off, len)
            } else if fSub == 12U || fSub == 10U {
                HandleDeauthOrDisassoc(mpdu, off)
            }
            return
        }
        if fType == 2U {
            HandleDataFrame(mpdu, off, len)
        }
    }

    /// Runs an isolated in-memory self-test exercising Beacon discovery, Auth, Assoc, WPA2 4-Way Handshake, and unicast plus broadcast CCMP-128 round-trip.
    /// @returns True when every station transition and encrypted frame verification passes.
    public func RunSelfTest() bool {
        Reset()
        let ssid = [3]uint8{}
        ssid[0] = 0x47U
        ssid[1] = 0x6FU
        ssid[2] = 0x6FU
        let pass = [12]uint8{}
        pass[0] = 0x62U
        pass[1] = 0x61U
        pass[2] = 0x73U
        pass[3] = 0x61U
        pass[4] = 0x6CU
        pass[5] = 0x74U
        pass[6] = 0x31U
        pass[7] = 0x32U
        pass[8] = 0x33U
        pass[9] = 0x34U
        pass[10] = 0x35U
        pass[11] = 0x36U
        let pmk = [32]uint8{}
        Wpa2Crypto.DerivePmkPbkdf2(pass, 0, 12, ssid, 0, 3, pmk)

        let staMac48 uint64 = 0x2732B58AE9D4UL
        if !ConfigureTarget(ssid, 0, 3, pmk, 44U, staMac48) || State != StateScanning {
            Reset()
            return false
        }

        let txTmp = [512]uint8{}
        if PopTxMpdu(txTmp, 512) < 28 || txTmp[0] != 0x40U {
            Reset()
            return false
        }

        let apMac = [6]uint8{}
        apMac[0] = 0x02U
        apMac[1] = 0x47U
        apMac[2] = 0x4FU
        apMac[3] = 0x4FU
        apMac[4] = 0x2CU
        apMac[5] = 0x01U
        let staMac = [6]uint8{}
        UnpackMac48(staMac48, staMac)

        let frame = [256]uint8{}
        let bLen = BuildSelfTestBeacon(apMac, ssid, 3, 44U, frame)
        Process80211Rx(frame, 0, bLen, 44U)
        if State != StateAuthSent || PopTxMpdu(txTmp, 512) != 30 || txTmp[0] != 0xB0U {
            Reset()
            return false
        }

        let aLen = BuildSelfTestAuthResp(apMac, staMac, frame)
        Process80211Rx(frame, 0, aLen, 44U)
        if State != StateAssocSent || PopTxMpdu(txTmp, 512) < 50 || txTmp[0] != 0x00U {
            Reset()
            return false
        }

        let asLen = BuildSelfTestAssocResp(apMac, staMac, frame)
        Process80211Rx(frame, 0, asLen, 44U)
        if State != StateEapolWaitM1 {
            Reset()
            return false
        }

        let aNonce = [32]uint8{}
        var i int32 = 0
        while i < 32 {
            aNonce[i] = uint8(0xA0 + i)
            i = i + 1
        }
        let m1Len = BuildSelfTestEapolM1(apMac, staMac, aNonce, 1UL, frame)
        Process80211Rx(frame, 0, m1Len, 44U)
        let m2Len = PopTxMpdu(txTmp, 512)
        if State != StateEapolWaitM3 || m2Len < (24 + 8 + 99) {
            Reset()
            return false
        }

        let sNonce = [32]uint8{}
        i = 0
        while i < 32 {
            sNonce[i] = txTmp[24 + 8 + 17 + i]
            i = i + 1
        }
        let apKck = [16]uint8{}
        let apKek = [16]uint8{}
        let apTk = [16]uint8{}
        Wpa2Crypto.DerivePtkPrf384(pmk, apMac, staMac, aNonce, sNonce, apKck, apKek, apTk)
        let m2EapolLen = m2Len - 32
        let expM2Mic = [16]uint8{}
        Wpa2Crypto.ComputeEapolMicHmacSha1(apKck, txTmp, 32, m2EapolLen, expM2Mic, 0)
        if !BpkgShaAndEd25519.ConstantTimeEquals(expM2Mic, 0, txTmp, 32 + 81, 16) {
            Reset()
            return false
        }

        let gtk = [16]uint8{}
        i = 0
        while i < 16 {
            gtk[i] = uint8(0x51 + i)
            i = i + 1
        }
        let m3Len = BuildSelfTestEapolM3(apMac, staMac, aNonce, 2UL, apKck, apKek, gtk, 1U, frame)
        Process80211Rx(frame, 0, m3Len, 44U)
        let m4Len = PopTxMpdu(txTmp, 512)
        if State != StateConnected || m4Len < (24 + 8 + 99) || EapolCompletions != 1UL {
            Reset()
            return false
        }

        let ethTx = [42]uint8{}
        i = 0
        while i < 6 {
            ethTx[i] = 0xFFU
            ethTx[6 + i] = staMac[i]
            i = i + 1
        }
        ethTx[12] = 0x08U
        ethTx[13] = 0x06U
        i = 14
        while i < 42 {
            ethTx[i] = uint8(0x20 + i)
            i = i + 1
        }
        if !EncapsulateEthernetTx(ethTx, 0, 42) {
            Reset()
            return false
        }
        let encLen = PopTxMpdu(txTmp, 512)
        var pnOut uint64 = 0UL
        var kidOut uint8 = 0U
        var repOut = false
        let decBuf = [128]uint8{}
        let decLen = Wpa2Crypto.CcmpDecryptMpdu(
            apTk,
            txTmp,
            0,
            encLen,
            26,
            0UL,
            decBuf,
            0,
            out pnOut,
            out kidOut,
            out repOut
        )
        let ok = decLen == (8 + 28) && decBuf[6] == 0x08U && decBuf[7] == 0x06U && decBuf[8] == ethTx[14]
        Reset()
        return ok
    }

    /// Parses a Beacon or Probe Response frame and initiates Open System Authentication if SSID and WPA2-CCMP RSN match.
    /// @param mpdu Received management MPDU buffer.
    /// @param off Starting offset in <paramref name="mpdu"/>.
    /// @param len MPDU byte length.
    /// @param rxChannel Channel reported by the radio or test harness.
    private func HandleBeaconOrScanResp(mpdu[]uint8, off int32, len int32, rxChannel uint16) void {
        if State != StateScanning || len < 38 {
            return
        }
        var pos = off + 36
        let end = off + len
        var ssidMatched = false
        var rsnOk = false
        var parsedCh uint16 = rxChannel
        while (pos + 2) <= end {
            let ieId = mpdu[pos + 0]
            let ieLen = int32(mpdu[pos + 1])
            pos = pos + 2
            if (pos + ieLen) > end {
                break
            }
            if ieId == 0U {
                if ieLen == _targetSsidLen && BpkgShaAndEd25519.ConstantTimeEquals(
                    mpdu,
                    pos,
                    _targetSsid,
                    0,
                    _targetSsidLen
                ) {
                    ssidMatched = true
                }
            } else if ieId == 3U && ieLen == 1 {
                parsedCh = uint16(mpdu[pos])
            } else if ieId == 61U && ieLen >= 1 {
                parsedCh = uint16(mpdu[pos])
            } else if ieId == 48U {
                if ValidateApRsnIe(mpdu, pos, ieLen) {
                    rsnOk = true
                }
            }
            pos = pos + ieLen
        }
        if !ssidMatched || !rsnOk {
            return
        }
        var i int32 = 0
        while i < 6 {
            _apBssid[i] = mpdu[off + 16 + i]
            i = i + 1
        }
        HasBssid = true
        if parsedCh != 0U {
            ActiveChannel = parsedCh
        }
        QueueOpenAuthRequest()
        State = StateAuthSent
    }

    /// Validates that an access point RSN IE (`0x30`) advertises Version 1, CCMP-128 pairwise cipher, and WPA2-PSK AKM.
    /// @param buf Frame buffer containing the RSN IE body.
    /// @param off Starting offset of the RSN IE body.
    /// @param len Byte length of the RSN IE body.
    /// @returns True when compatible with WPA2-Personal CCMP-128.
    private func ValidateApRsnIe(buf[]uint8, off int32, len int32) bool {
        if len < 18 {
            return false
        }
        let ver = uint16(buf[off + 0]) | (uint16(buf[off + 1]) << 8)
        if ver != 1U {
            return false
        }
        let pwCount = int32(uint16(buf[off + 6]) | (uint16(buf[off + 7]) << 8))
        var pos = off + 8
        if pwCount <= 0 || (pos + (pwCount * 4) + 2) > (off + len) {
            return false
        }
        var hasCcmp = false
        var i int32 = 0
        while i < pwCount {
            if buf[pos + 0] == 0x00U && buf[pos + 1] == 0x0FU && buf[pos + 2] == 0xACU && buf[pos + 3] == 0x04U {
                hasCcmp = true
            }
            pos = pos + 4
            i = i + 1
        }
        if !hasCcmp {
            return false
        }
        let akmCount = int32(uint16(buf[pos + 0]) | (uint16(buf[pos + 1]) << 8))
        pos = pos + 2
        if akmCount <= 0 || (pos + (akmCount * 4)) > (off + len) {
            return false
        }
        var hasPsk = false
        i = 0
        while i < akmCount {
            if buf[pos + 0] == 0x00U &&
                buf[pos + 1] == 0x0FU &&
                buf[pos + 2] == 0xACU &&
                (buf[pos + 3] == 0x02U || buf[pos + 3] == 0x06U) {
                hasPsk = true
            }
            pos = pos + 4
            i = i + 1
        }
        return hasPsk
    }

    /// Processes an Open System Authentication Response (sequence 2, status 0) and queues an Association Request.
    /// @param mpdu Received 802.11 management frame.
    /// @param off Starting offset in <paramref name="mpdu"/>.
    /// @param len Frame byte length.
    private func HandleAuthResponse(mpdu[]uint8, off int32, len int32) void {
        if State != StateAuthSent || len < 30 || !HasBssid {
            return
        }
        if !BpkgShaAndEd25519.ConstantTimeEquals(mpdu, off + 4, _staMac, 0, 6) || !BpkgShaAndEd25519.ConstantTimeEquals(
            mpdu,
            off + 16,
            _apBssid,
            0,
            6
        ) {
            return
        }
        let alg = uint16(mpdu[off + 24]) | (uint16(mpdu[off + 25]) << 8)
        let seq = uint16(mpdu[off + 26]) | (uint16(mpdu[off + 27]) << 8)
        let status = uint16(mpdu[off + 28]) | (uint16(mpdu[off + 29]) << 8)
        if alg != 0U || seq != 2U || status != 0U {
            return
        }
        _handshakeRetries = 0U
        QueueAssocRequest()
        State = StateAssocSent
    }

    /// Processes an Association Response (status 0), latches the assigned AID, and enters EAPOL Message 1 wait.
    /// @param mpdu Received 802.11 management frame.
    /// @param off Starting offset in <paramref name="mpdu"/>.
    /// @param len Frame byte length.
    private func HandleAssocResponse(mpdu[]uint8, off int32, len int32) void {
        if State != StateAssocSent || len < 30 || !HasBssid {
            return
        }
        if !BpkgShaAndEd25519.ConstantTimeEquals(mpdu, off + 4, _staMac, 0, 6) || !BpkgShaAndEd25519.ConstantTimeEquals(
            mpdu,
            off + 16,
            _apBssid,
            0,
            6
        ) {
            return
        }
        let status = uint16(mpdu[off + 26]) | (uint16(mpdu[off + 27]) << 8)
        if status != 0U {
            return
        }
        let aid = uint16(mpdu[off + 28]) | (uint16(mpdu[off + 29]) << 8)
        AssocId = aid & 0x3FFFU
        State = StateEapolWaitM1
    }

    /// Handles Deauthentication or Disassociation from the associated BSSID by returning to active scan state.
    /// @param mpdu Received 802.11 management frame.
    /// @param off Starting offset in <paramref name="mpdu"/>.
    private func HandleDeauthOrDisassoc(mpdu[]uint8, off int32) void {
        if !HasBssid {
            return
        }
        if !BpkgShaAndEd25519.ConstantTimeEquals(mpdu, off + 16, _apBssid, 0, 6) {
            return
        }
        State = StateScanning
        AssocId = 0U
        QueueScanRequest()
    }

    /// Dispatches received 802.11 Data or QoS Data MPDUs to EAPOL-Key processing or CCMP-128 decryption.
    /// @param mpdu Received 802.11 data MPDU.
    /// @param off Starting offset in <paramref name="mpdu"/>.
    /// @param len Frame byte length.
    private func HandleDataFrame(mpdu[]uint8, off int32, len int32) void {
        if !HasBssid || len < 32 {
            return
        }
        let fc0 = mpdu[off + 0]
        let fc1 = mpdu[off + 1]
        let toDs = (fc1 & 0x01U) != 0U
        let fromDs = (fc1 & 0x02U) != 0U
        if toDs || !fromDs {
            return
        }
        if !BpkgShaAndEd25519.ConstantTimeEquals(mpdu, off + 10, _apBssid, 0, 6) {
            return
        }
        let isUnicast = BpkgShaAndEd25519.ConstantTimeEquals(mpdu, off + 4, _staMac, 0, 6)
        let isGroup = (mpdu[off + 4] & 0x01U) != 0U
        if !isUnicast && !isGroup {
            return
        }

        let isQos = (fc0 & 0x80U) != 0U
        let hdrLen = if isQos {
            26
        } else {
            24
        }
        let isProtected = (fc1 & 0x40U) != 0U
        if !isProtected {
            if isUnicast && len >= (hdrLen + 8 + 99) {
                let llcOff = off + hdrLen
                if IsEapolSnap(mpdu, llcOff) {
                    HandleEapolKeyFrame(mpdu, llcOff + 8, len - hdrLen - 8)
                }
            }
            return
        }

        if State != StateConnected {
            return
        }
        var decPn uint64 = 0UL
        var decKeyId uint8 = 0U
        var replayRej = false
        let decLen = if isUnicast {
            Wpa2Crypto.CcmpDecryptMpdu(
                _tk,
                mpdu,
                off,
                len,
                hdrLen,
                _tkRxPn,
                _plainBuf,
                0,
                out decPn,
                out decKeyId,
                out replayRej
            )
        } else {
            Wpa2Crypto.CcmpDecryptMpdu(
                _gtk,
                mpdu,
                off,
                len,
                hdrLen,
                _gtkRxPn,
                _plainBuf,
                0,
                out decPn,
                out decKeyId,
                out replayRej
            )
        }
        if decLen <= 0 {
            if replayRej {
                CcmpReplayDrops = CcmpReplayDrops + 1UL
            }
            return
        }
        if isUnicast {
            _tkRxPn = decPn
        } else {
            _gtkRxPn = decPn
        }
        if decLen < 9 || !IsDataSnap(_plainBuf, 0) {
            return
        }
        let ethTypeHi = _plainBuf[6]
        let ethTypeLo = _plainBuf[7]
        if ethTypeHi == 0x88U && ethTypeLo == 0x8EU {
            if isUnicast {
                HandleEapolKeyFrame(_plainBuf, 8, decLen - 8)
            }
            return
        }

        let ethPayLen = decLen - 8
        if (14 + ethPayLen) > EthRxSlotStride {
            return
        }
        var i int32 = 0
        while i < 6 {
            _ethTmp[i] = mpdu[off + 4 + i]
            _ethTmp[6 + i] = mpdu[off + 16 + i]
            i = i + 1
        }
        _ethTmp[12] = ethTypeHi
        _ethTmp[13] = ethTypeLo
        i = 0
        while i < ethPayLen {
            _ethTmp[14 + i] = _plainBuf[8 + i]
            i = i + 1
        }
        if EnqueueEthRxFrame(_ethTmp, 0, 14 + ethPayLen) {
            RxDataFrames = RxDataFrames + 1UL
        }
    }

    /// Processes WPA2 EAPOL-Key Messages 1 and 3 and emits authenticated Messages 2 and 4.
    /// @param buf Buffer containing the EAPOL frame starting at the 4-byte EAPOL header.
    /// @param off Starting offset of the EAPOL frame.
    /// @param len Available byte length of the EAPOL frame.
    private func HandleEapolKeyFrame(buf[]uint8, off int32, len int32) void {
        if len < 99 {
            return
        }
        let eapolType = buf[off + 1]
        let bodyLen = int32((uint16(buf[off + 2]) << 8) | uint16(buf[off + 3]))
        let totalEapol = 4 + bodyLen
        if eapolType != 3U || bodyLen < 95 || totalEapol > len {
            return
        }
        if buf[off + 4] != 2U {
            return
        }
        let keyInfo = (uint16(buf[off + 5]) << 8) | uint16(buf[off + 6])
        let replay = ReadBe64(buf, off + 9)
        let keyDataLen = int32((uint16(buf[off + 97]) << 8) | uint16(buf[off + 98]))
        if (99 + keyDataLen) > totalEapol {
            return
        }

        let isPairwise = (keyInfo & 0x0008U) != 0U
        let isInstall = (keyInfo & 0x0040U) != 0U
        let isAck = (keyInfo & 0x0080U) != 0U
        let isMic = (keyInfo & 0x0100U) != 0U
        let isSecure = (keyInfo & 0x0200U) != 0U
        let isEncKeyData = (keyInfo & 0x1000U) != 0U

        if isPairwise && isAck && !isMic && !isInstall {
            if _hasAcceptedEapolReplay && replay <= _lastEapolReplay {
                return
            }
            var i int32 = 0
            while i < 32 {
                _aNonce[i] = buf[off + 17 + i]
                i = i + 1
            }
            _m1Replay = replay
            GenerateSNonce()
            Wpa2Crypto.DerivePtkPrf384(_pmk, _apBssid, _staMac, _aNonce, _sNonce, _pendingKck, _pendingKek, _pendingTk)
            QueueEapolMessage2(replay)
            State = StateEapolWaitM3
            return
        }

        if isPairwise && isAck && isMic && isInstall && isSecure && isEncKeyData && State == StateEapolWaitM3 {
            if replay < _m1Replay || (_hasAcceptedEapolReplay && replay <= _lastEapolReplay) {
                return
            }
            Wpa2Crypto.ComputeEapolMicHmacSha1(_pendingKck, buf, off, totalEapol, _micTmp, 0)
            if !BpkgShaAndEd25519.ConstantTimeEquals(_micTmp, 0, buf, off + 81, 16) {
                EapolMicFailures = EapolMicFailures + 1UL
                return
            }
            if keyDataLen < 24 || keyDataLen > 248 || (keyDataLen & 7) != 0 {
                return
            }
            if !Wpa2Crypto.AesKeyUnwrap128(_pendingKek, buf, off + 99, keyDataLen, _unwrapBuf, 0) {
                EapolMicFailures = EapolMicFailures + 1UL
                return
            }
            if !ExtractGtkFromKeyData(_unwrapBuf, keyDataLen - 8) {
                return
            }

            var i int32 = 0
            while i < 16 {
                _tk[i] = _pendingTk[i]
                i = i + 1
            }
            _txPn = 0UL
            _tkRxPn = 0UL
            _gtkRxPn = uint64(buf[off + 65]) |
            (uint64(buf[off + 66]) << 8) |
            (uint64(buf[off + 67]) << 16) |
            (uint64(buf[off + 68]) << 24) |
            (uint64(buf[off + 69]) << 32) |
            (uint64(buf[off + 70]) << 40)
            _lastEapolReplay = replay
            _hasAcceptedEapolReplay = true

            QueueEapolMessage4(replay)
            EapolCompletions = EapolCompletions + 1UL
            State = StateConnected
        }
    }

    /// Scans unwrapped EAPOL Message 3 Key Data for the IEEE 802.11i GTK KDE (`DD <len> 00 0F AC 01 <keyIdx> 00 <gtk[16]>`).
    /// @param data Unwrapped Key Data buffer.
    /// @param len Unwrapped Key Data byte length.
    /// @returns True when a 16-byte CCMP-128 GTK KDE was extracted and installed.
    private func ExtractGtkFromKeyData(data[]uint8, len int32) bool {
        var pos int32 = 0
        while (pos + 2) <= len {
            let tag = data[pos + 0]
            let elLen = int32(data[pos + 1])
            pos = pos + 2
            if tag == 0xDDU && elLen == 0 {
                break
            }
            if (pos + elLen) > len {
                break
            }
            if tag == 0xDDU &&
                elLen >= 22 &&
                data[pos + 0] == 0x00U &&
                data[pos + 1] == 0x0FU &&
                data[pos + 2] == 0xACU &&
                data[pos + 3] == 0x01U {
                _gtkKeyId = data[pos + 4] & 0x03U
                var i int32 = 0
                while i < 16 {
                    _gtk[i] = data[pos + 6 + i]
                    i = i + 1
                }
                return true
            }
            pos = pos + elLen
        }
        return false
    }

    /// Queues an active 802.11 Probe Request frame targeting <see cref="_targetSsid"/>.
    private func QueueScanRequest() void {
        var p int32 = 0
        _buildBuf[0] = 0x40U
        _buildBuf[1] = 0x00U
        _buildBuf[2] = 0x00U
        _buildBuf[3] = 0x00U
        var i int32 = 0
        while i < 6 {
            _buildBuf[4 + i] = 0xFFU
            _buildBuf[10 + i] = _staMac[i]
            _buildBuf[16 + i] = 0xFFU
            i = i + 1
        }
        let seq = AllocTxSeq()
        _buildBuf[22] = uint8((seq << 4) & 0xF0U)
        _buildBuf[23] = uint8((seq >> 4) & 0xFFU)
        p = 24
        _buildBuf[p + 0] = 0U
        _buildBuf[p + 1] = uint8(_targetSsidLen)
        p = p + 2
        i = 0
        while i < _targetSsidLen {
            _buildBuf[p + i] = _targetSsid[i]
            i = i + 1
        }
        p = p + _targetSsidLen
        p = AppendSupportedRatesIe(_buildBuf, p)
        let _ = EnqueueTxMpdu(_buildBuf, 0, p)
    }

    /// Queues an 802.11 Open System Authentication Request (`alg=0, seq=1, status=0`).
    private func QueueOpenAuthRequest() void {
        _buildBuf[0] = 0xB0U
        _buildBuf[1] = 0x00U
        _buildBuf[2] = 0x00U
        _buildBuf[3] = 0x00U
        var i int32 = 0
        while i < 6 {
            _buildBuf[4 + i] = _apBssid[i]
            _buildBuf[10 + i] = _staMac[i]
            _buildBuf[16 + i] = _apBssid[i]
            i = i + 1
        }
        let seq = AllocTxSeq()
        _buildBuf[22] = uint8((seq << 4) & 0xF0U)
        _buildBuf[23] = uint8((seq >> 4) & 0xFFU)
        _buildBuf[24] = 0U
        _buildBuf[25] = 0U
        _buildBuf[26] = 1U
        _buildBuf[27] = 0U
        _buildBuf[28] = 0U
        _buildBuf[29] = 0U
        let _ = EnqueueTxMpdu(_buildBuf, 0, 30)
    }

    /// Queues an 802.11 Association Request carrying target SSID, Supported Rates, and canonical WPA2-PSK CCMP-128 RSN IE.
    private func QueueAssocRequest() void {
        _buildBuf[0] = 0x00U
        _buildBuf[1] = 0x00U
        _buildBuf[2] = 0x00U
        _buildBuf[3] = 0x00U
        var i int32 = 0
        while i < 6 {
            _buildBuf[4 + i] = _apBssid[i]
            _buildBuf[10 + i] = _staMac[i]
            _buildBuf[16 + i] = _apBssid[i]
            i = i + 1
        }
        let seq = AllocTxSeq()
        _buildBuf[22] = uint8((seq << 4) & 0xF0U)
        _buildBuf[23] = uint8((seq >> 4) & 0xFFU)
        _buildBuf[24] = 0x31U
        _buildBuf[25] = 0x04U
        _buildBuf[26] = 0x0AU
        _buildBuf[27] = 0x00U
        var p int32 = 28
        _buildBuf[p + 0] = 0U
        _buildBuf[p + 1] = uint8(_targetSsidLen)
        p = p + 2
        i = 0
        while i < _targetSsidLen {
            _buildBuf[p + i] = _targetSsid[i]
            i = i + 1
        }
        p = p + _targetSsidLen
        p = AppendSupportedRatesIe(_buildBuf, p)
        i = 0
        while i < 22 {
            _buildBuf[p + i] = _staRsnIe[i]
            i = i + 1
        }
        p = p + 22
        _buildBuf[p + 0] = 0xDDU
        _buildBuf[p + 1] = 0x07U
        _buildBuf[p + 2] = 0x00U
        _buildBuf[p + 3] = 0x50U
        _buildBuf[p + 4] = 0xF2U
        _buildBuf[p + 5] = 0x02U
        _buildBuf[p + 6] = 0x00U
        _buildBuf[p + 7] = 0x01U
        _buildBuf[p + 8] = 0x00U
        p = p + 9
        let _ = EnqueueTxMpdu(_buildBuf, 0, p)
    }

    /// Builds and queues an unencrypted 802.11 Data MPDU carrying signed WPA2 EAPOL-Key Message 2.
    /// @param replay Replay counter echoed verbatim from Message 1.
    private func QueueEapolMessage2(replay uint64) void {
        let eapolOff = WriteUnencryptedEapolDataHeader(_buildBuf)
        let keyDataLen int32 = 22
        let bodyLen = 95 + keyDataLen
        var i int32 = 0
        while i < (4 + bodyLen) {
            _buildBuf[eapolOff + i] = 0U
            i = i + 1
        }
        _buildBuf[eapolOff + 0] = 0x01U
        _buildBuf[eapolOff + 1] = 0x03U
        _buildBuf[eapolOff + 2] = uint8((bodyLen >> 8) & 0xFF)
        _buildBuf[eapolOff + 3] = uint8(bodyLen & 0xFF)
        _buildBuf[eapolOff + 4] = 0x02U
        _buildBuf[eapolOff + 5] = 0x01U
        _buildBuf[eapolOff + 6] = 0x0AU
        WriteBe64(_buildBuf, eapolOff + 9, replay)
        i = 0
        while i < 32 {
            _buildBuf[eapolOff + 17 + i] = _sNonce[i]
            i = i + 1
        }
        _buildBuf[eapolOff + 97] = 0U
        _buildBuf[eapolOff + 98] = uint8(keyDataLen)
        i = 0
        while i < keyDataLen {
            _buildBuf[eapolOff + 99 + i] = _staRsnIe[i]
            i = i + 1
        }
        Wpa2Crypto.ComputeEapolMicHmacSha1(_pendingKck, _buildBuf, eapolOff, 4 + bodyLen, _buildBuf, eapolOff + 81)
        let _ = EnqueueTxMpdu(_buildBuf, 0, eapolOff + 4 + bodyLen)
    }

    /// Builds and queues an unencrypted 802.11 Data MPDU carrying signed WPA2 EAPOL-Key Message 4.
    /// @param replay Replay counter echoed verbatim from Message 3.
    private func QueueEapolMessage4(replay uint64) void {
        let eapolOff = WriteUnencryptedEapolDataHeader(_buildBuf)
        let bodyLen int32 = 95
        var i int32 = 0
        while i < (4 + bodyLen) {
            _buildBuf[eapolOff + i] = 0U
            i = i + 1
        }
        _buildBuf[eapolOff + 0] = 0x01U
        _buildBuf[eapolOff + 1] = 0x03U
        _buildBuf[eapolOff + 2] = 0x00U
        _buildBuf[eapolOff + 3] = uint8(bodyLen)
        _buildBuf[eapolOff + 4] = 0x02U
        _buildBuf[eapolOff + 5] = 0x03U
        _buildBuf[eapolOff + 6] = 0x0AU
        WriteBe64(_buildBuf, eapolOff + 9, replay)
        Wpa2Crypto.ComputeEapolMicHmacSha1(_pendingKck, _buildBuf, eapolOff, 4 + bodyLen, _buildBuf, eapolOff + 81)
        let _ = EnqueueTxMpdu(_buildBuf, 0, eapolOff + 4 + bodyLen)
    }

    /// Writes a 24-byte `ToDS=1` unencrypted 802.11 Data header plus 8-byte `0x888E` LLC/SNAP header into <paramref name="dst"/>.
    /// @param dst Output frame buffer.
    /// @returns Byte offset (32) where the EAPOL header starts.
    private func WriteUnencryptedEapolDataHeader(dst[]uint8) int32 {
        dst[0] = 0x08U
        dst[1] = 0x01U
        dst[2] = 0x00U
        dst[3] = 0x00U
        var i int32 = 0
        while i < 6 {
            dst[4 + i] = _apBssid[i]
            dst[10 + i] = _staMac[i]
            dst[16 + i] = _apBssid[i]
            i = i + 1
        }
        let seq = AllocTxSeq()
        dst[22] = uint8((seq << 4) & 0xF0U)
        dst[23] = uint8((seq >> 4) & 0xFFU)
        dst[24] = 0xAAU
        dst[25] = 0xAAU
        dst[26] = 0x03U
        dst[27] = 0x00U
        dst[28] = 0x00U
        dst[29] = 0x00U
        dst[30] = 0x88U
        dst[31] = 0x8EU
        return 32
    }

    /// Appends the 802.11 Supported Rates (and 2.4 GHz Extended Supported Rates) Information Elements matching the active band.
    /// @param dst Destination management frame buffer.
    /// @param off Starting write offset.
    /// @returns Updated byte offset after writing the rate elements.
    private func AppendSupportedRatesIe(dst[]uint8, off int32) int32 {
        dst[off + 0] = 1U
        dst[off + 1] = 8U
        if Is5GhzChannel(ActiveChannel) {
            dst[off + 2] = 0x8CU
            dst[off + 3] = 0x12U
            dst[off + 4] = 0x98U
            dst[off + 5] = 0x24U
            dst[off + 6] = 0xB0U
            dst[off + 7] = 0x48U
            dst[off + 8] = 0x60U
            dst[off + 9] = 0x6CU
            return off + 10
        }
        dst[off + 2] = 0x82U
        dst[off + 3] = 0x84U
        dst[off + 4] = 0x8BU
        dst[off + 5] = 0x96U
        dst[off + 6] = 0x0CU
        dst[off + 7] = 0x12U
        dst[off + 8] = 0x18U
        dst[off + 9] = 0x24U
        dst[off + 10] = 50U
        dst[off + 11] = 4U
        dst[off + 12] = 0x30U
        dst[off + 13] = 0x48U
        dst[off + 14] = 0x60U
        dst[off + 15] = 0x6CU
        return off + 16
    }

    /// Populates the canonical 22-byte station RSN IE advertising WPA2-PSK and AES-CCMP-128.
    private func InitStationRsnIe() void {
        _staRsnIe[0] = 0x30U
        _staRsnIe[1] = 0x14U
        _staRsnIe[2] = 0x01U
        _staRsnIe[3] = 0x00U
        _staRsnIe[4] = 0x00U
        _staRsnIe[5] = 0x0FU
        _staRsnIe[6] = 0xACU
        _staRsnIe[7] = 0x04U
        _staRsnIe[8] = 0x01U
        _staRsnIe[9] = 0x00U
        _staRsnIe[10] = 0x00U
        _staRsnIe[11] = 0x0FU
        _staRsnIe[12] = 0xACU
        _staRsnIe[13] = 0x04U
        _staRsnIe[14] = 0x01U
        _staRsnIe[15] = 0x00U
        _staRsnIe[16] = 0x00U
        _staRsnIe[17] = 0x0FU
        _staRsnIe[18] = 0xACU
        _staRsnIe[19] = 0x02U
        _staRsnIe[20] = 0x00U
        _staRsnIe[21] = 0x00U
    }

    /// Generates a fresh 32-byte Supplicant SNonce by hashing TSC, station MAC, ANonce, and a monotonic counter with SHA-256.
    private func GenerateSNonce() void {
        let tsc = SipAbi.ReadTsc()
        let seq = _nonceSeq
        _nonceSeq = _nonceSeq + 1UL
        WriteBe64(_nonceSeed, 0, tsc)
        WriteBe64(_nonceSeed, 8, seq)
        var i int32 = 0
        while i < 6 {
            _nonceSeed[16 + i] = _staMac[i]
            _nonceSeed[22 + i] = _apBssid[i]
            i = i + 1
        }
        i = 0
        while i < 32 {
            _nonceSeed[28 + i] = _aNonce[i]
            i = i + 1
        }
        BpkgShaAndEd25519.Sha256Reset()
        BpkgShaAndEd25519.Sha256UpdateArray(_nonceSeed, 0, 60)
        BpkgShaAndEd25519.Sha256Final(_sNonce, 0)
    }

    /// Enqueues one outbound 802.11 MPDU into <see cref="_txRing"/>.
    /// @param src Source MPDU byte array.
    /// @param off Starting offset in <paramref name="src"/>.
    /// @param len MPDU byte length.
    /// @returns True when enqueued cleanly.
    private func EnqueueTxMpdu(src[]uint8, off int32, len int32) bool {
        if _txCount >= TxQueueCap || len <= 0 || len > TxSlotStride {
            return false
        }
        let dstOff = _txTail * TxSlotStride
        var i int32 = 0
        while i < len {
            _txRing[dstOff + i] = src[off + i]
            i = i + 1
        }
        _txLens[_txTail] = len
        _txTail = (_txTail + 1) & (TxQueueCap - 1)
        _txCount = _txCount + 1
        return true
    }

    /// Enqueues one decoded inbound Ethernet II frame into <see cref="_ethRxRing"/>.
    /// @param src Source Ethernet II byte array.
    /// @param off Starting offset in <paramref name="src"/>.
    /// @param len Frame byte length.
    /// @returns True when enqueued cleanly.
    private func EnqueueEthRxFrame(src[]uint8, off int32, len int32) bool {
        if _ethRxCount >= EthRxQueueCap || len < 14 || len > EthRxSlotStride {
            return false
        }
        let dstOff = _ethRxTail * EthRxSlotStride
        var i int32 = 0
        while i < len {
            _ethRxRing[dstOff + i] = src[off + i]
            i = i + 1
        }
        _ethRxLens[_ethRxTail] = len
        _ethRxTail = (_ethRxTail + 1) & (EthRxQueueCap - 1)
        _ethRxCount = _ethRxCount + 1
        return true
    }

    /// Allocates the next 12-bit 802.11 sequence number.
    /// @returns Sequence number in `0..4095`.
    private func AllocTxSeq() uint16 {
        let s = _txSeq
        _txSeq = (_txSeq + 1U) & 0x0FFFU
        return s
    }

    /// Returns true when bytes at <paramref name="off"/> match the 8-byte RFC 1042 LLC/SNAP header for EAPOL (`0x888E`).
    /// @param buf Frame byte array.
    /// @param off Starting byte offset of the LLC/SNAP header.
    /// @returns True when EAPOL LLC/SNAP header matches.
    private func IsEapolSnap(buf[]uint8, off int32) bool -> buf[off + 0] == 0xAAU &&
        buf[off + 1] == 0xAAU &&
        buf[off + 2] == 0x03U &&
        buf[off + 3] == 0x00U &&
        buf[off + 4] == 0x00U &&
        buf[off + 5] == 0x00U &&
        buf[off + 6] == 0x88U &&
        buf[off + 7] == 0x8EU

    /// Returns true when bytes at <paramref name="off"/> match an RFC 1042 or bridge-tunnel 6-byte LLC/SNAP prefix.
    /// @param buf Decrypted payload buffer.
    /// @param off Starting byte offset.
    /// @returns True when valid LLC/SNAP header prefix matches.
    private func IsDataSnap(buf[]uint8, off int32) bool -> buf[off + 0] == 0xAAU &&
        buf[off + 1] == 0xAAU &&
        buf[off + 2] == 0x03U &&
        buf[off + 3] == 0x00U &&
        buf[off + 4] == 0x00U &&
        (buf[off + 5] == 0x00U || buf[off + 5] == 0xF8U)

    /// Unpacks a little-endian 48-bit MAC address integer into a 6-byte array.
    /// @param mac48 Packed 48-bit MAC address.
    /// @param dst Destination 6-byte array.
    private func UnpackMac48(mac48 uint64, dst[]uint8) void {
        dst[0] = uint8(mac48 & 0xFFUL)
        dst[1] = uint8((mac48 >> 8) & 0xFFUL)
        dst[2] = uint8((mac48 >> 16) & 0xFFUL)
        dst[3] = uint8((mac48 >> 24) & 0xFFUL)
        dst[4] = uint8((mac48 >> 32) & 0xFFUL)
        dst[5] = uint8((mac48 >> 40) & 0xFFUL)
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
    /// @param val 64-bit unsigned value.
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

    /// Builds a self-test Beacon frame advertising SSID, DS channel, and WPA2-PSK CCMP-128 RSN IE.
    /// @param apMac 6-byte access point BSSID.
    /// @param ssid SSID byte array.
    /// @param ssidLen SSID byte length.
    /// @param ch Channel number.
    /// @param dst Output frame buffer.
    /// @returns Exact Beacon frame byte length.
    private func BuildSelfTestBeacon(apMac[]uint8, ssid[]uint8, ssidLen int32, ch uint16, dst[]uint8) int32 {
        var i int32 = 0
        while i < 36 {
            dst[i] = 0U
            i = i + 1
        }
        dst[0] = 0x80U
        i = 0
        while i < 6 {
            dst[4 + i] = 0xFFU
            dst[10 + i] = apMac[i]
            dst[16 + i] = apMac[i]
            i = i + 1
        }
        dst[32] = 0x64U
        dst[34] = 0x31U
        dst[35] = 0x04U
        var p int32 = 36
        dst[p + 0] = 0U
        dst[p + 1] = uint8(ssidLen)
        p = p + 2
        i = 0
        while i < ssidLen {
            dst[p + i] = ssid[i]
            i = i + 1
        }
        p = p + ssidLen
        dst[p + 0] = 3U
        dst[p + 1] = 1U
        dst[p + 2] = uint8(ch)
        p = p + 3
        i = 0
        while i < 22 {
            dst[p + i] = _staRsnIe[i]
            i = i + 1
        }
        return p + 22
    }

    /// Builds a self-test Open System Authentication Response (`seq=2, status=0`).
    /// @param apMac 6-byte access point BSSID.
    /// @param staMac 6-byte station MAC.
    /// @param dst Output frame buffer.
    /// @returns Exact frame byte length (30).
    private func BuildSelfTestAuthResp(apMac[]uint8, staMac[]uint8, dst[]uint8) int32 {
        var i int32 = 0
        while i < 30 {
            dst[i] = 0U
            i = i + 1
        }
        dst[0] = 0xB0U
        i = 0
        while i < 6 {
            dst[4 + i] = staMac[i]
            dst[10 + i] = apMac[i]
            dst[16 + i] = apMac[i]
            i = i + 1
        }
        dst[26] = 2U
        return 30
    }

    /// Builds a self-test Association Response (`status=0, AID=1`).
    /// @param apMac 6-byte access point BSSID.
    /// @param staMac 6-byte station MAC.
    /// @param dst Output frame buffer.
    /// @returns Exact frame byte length (30).
    private func BuildSelfTestAssocResp(apMac[]uint8, staMac[]uint8, dst[]uint8) int32 {
        var i int32 = 0
        while i < 30 {
            dst[i] = 0U
            i = i + 1
        }
        dst[0] = 0x10U
        i = 0
        while i < 6 {
            dst[4 + i] = staMac[i]
            dst[10 + i] = apMac[i]
            dst[16 + i] = apMac[i]
            i = i + 1
        }
        dst[28] = 0x01U
        dst[29] = 0xC0U
        return 30
    }

    /// Builds a self-test unencrypted 802.11 Data frame carrying EAPOL-Key Message 1.
    /// @param apMac 6-byte access point BSSID.
    /// @param staMac 6-byte station MAC.
    /// @param aNonce 32-byte Authenticator nonce.
    /// @param replay 64-bit replay counter.
    /// @param dst Output frame buffer.
    /// @returns Exact frame byte length.
    private func BuildSelfTestEapolM1(apMac[]uint8, staMac[]uint8, aNonce[]uint8, replay uint64, dst[]uint8) int32 {
        var i int32 = 0
        while i < 131 {
            dst[i] = 0U
            i = i + 1
        }
        dst[0] = 0x08U
        dst[1] = 0x02U
        i = 0
        while i < 6 {
            dst[4 + i] = staMac[i]
            dst[10 + i] = apMac[i]
            dst[16 + i] = apMac[i]
            i = i + 1
        }
        dst[24] = 0xAAU
        dst[25] = 0xAAU
        dst[26] = 0x03U
        dst[30] = 0x88U
        dst[31] = 0x8EU
        dst[32] = 0x02U
        dst[33] = 0x03U
        dst[35] = 95U
        dst[36] = 0x02U
        dst[37] = 0x00U
        dst[38] = 0x8AU
        dst[40] = 16U
        WriteBe64(dst, 41, replay)
        i = 0
        while i < 32 {
            dst[49 + i] = aNonce[i]
            i = i + 1
        }
        return 131
    }

    /// Builds a self-test unencrypted 802.11 Data frame carrying authenticated EAPOL-Key Message 3 with RFC 3394 wrapped GTK KDE.
    /// @param apMac 6-byte access point BSSID.
    /// @param staMac 6-byte station MAC.
    /// @param aNonce 32-byte Authenticator nonce.
    /// @param replay 64-bit replay counter.
    /// @param kck 16-byte Key Confirmation Key.
    /// @param kek 16-byte Key Encryption Key.
    /// @param gtk 16-byte Group Temporal Key to wrap.
    /// @param gtkId 2-bit GTK index (`1..3`).
    /// @param dst Output frame buffer.
    /// @returns Exact frame byte length.
    private func BuildSelfTestEapolM3(
        apMac[]uint8,
        staMac[]uint8,
        aNonce[]uint8,
        replay uint64,
        kck[]uint8,
        kek[]uint8,
        gtk[]uint8,
        gtkId uint8,
        dst[]uint8
    ) int32 {
        let plainKd = [24]uint8{}
        plainKd[0] = 0xDDU
        plainKd[1] = 22U
        plainKd[2] = 0x00U
        plainKd[3] = 0x0FU
        plainKd[4] = 0xACU
        plainKd[5] = 0x01U
        plainKd[6] = gtkId
        plainKd[7] = 0x00U
        var i int32 = 0
        while i < 16 {
            plainKd[8 + i] = gtk[i]
            i = i + 1
        }
        let wrappedKd = [32]uint8{}
        let _ = Wpa2Crypto.AesKeyWrap128(kek, plainKd, 0, 24, wrappedKd, 0)

        let total = 32 + 99 + 32
        i = 0
        while i < total {
            dst[i] = 0U
            i = i + 1
        }
        dst[0] = 0x08U
        dst[1] = 0x02U
        i = 0
        while i < 6 {
            dst[4 + i] = staMac[i]
            dst[10 + i] = apMac[i]
            dst[16 + i] = apMac[i]
            i = i + 1
        }
        dst[24] = 0xAAU
        dst[25] = 0xAAU
        dst[26] = 0x03U
        dst[30] = 0x88U
        dst[31] = 0x8EU
        dst[32] = 0x02U
        dst[33] = 0x03U
        dst[35] = uint8(95 + 32)
        dst[36] = 0x02U
        dst[37] = 0x13U
        dst[38] = 0xCAU
        dst[40] = 16U
        WriteBe64(dst, 41, replay)
        i = 0
        while i < 32 {
            dst[49 + i] = aNonce[i]
            i = i + 1
        }
        dst[130] = 32U
        i = 0
        while i < 32 {
            dst[131 + i] = wrappedKd[i]
            i = i + 1
        }
        Wpa2Crypto.ComputeEapolMicHmacSha1(kck, dst, 32, 99 + 32, dst, 32 + 81)
        return total
    }
}
