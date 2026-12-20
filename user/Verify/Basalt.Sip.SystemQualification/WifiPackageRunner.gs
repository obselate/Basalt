package Basalt.Sip.SystemQualification

import Basalt.Sip.Common
import Basalt.Sip.Shell

/// End-to-end Ring-3 qualification runner and simulated WPA2-Personal access point verifying the `basalt.iwlwifi` (`SVC.WIFI`) package over HTTPS install, 802.11 Beacon/Auth/Assoc, EAPOL 4-Way Handshake, tamper rejection, CCMP-128 unicast/broadcast data path, replay rejection, and clean removal.
public shared class WifiPackageRunner {
    /// Disjoint 4 KB client session ring base used to talk to `SVC.WIFI`.
    private const WifiClientRingBase uint64 = 0x0000008020870000UL

    /// 8-byte little-endian ASCII service tag for the optional Intel Wi-Fi package ("SVC.WIFI").
    private const ServiceTagSvcWifi uint64 = 0x494649572E435653UL

    /// `SVC.WIFI` RPC opcode querying status flags, MAC, and counters.
    private const WifiOpQueryStatus uint32 = 1U

    /// `SVC.WIFI` RPC opcode configuring SSID, passphrase, channel, and simulated MAC.
    private const WifiOpConfigureNetwork uint32 = 2U

    /// `SVC.WIFI` RPC opcode injecting one simulated 802.11 RX MPDU.
    private const WifiOpInjectSim80211Rx uint32 = 3U

    /// `SVC.WIFI` RPC opcode popping one queued outbound 802.11 TX MPDU.
    private const WifiOpPopSim80211Tx uint32 = 4U

    /// `SVC.WIFI` RPC opcode pushing simulated Ethernet TX (`fl=0`), popping RX (`fl=1`), or testing `DirOpAttachNetLink` (`fl=2`).
    private const WifiOpSimEthIo uint32 = 5U

    /// True after AES S-box tables for the simulated AP have been initialized.
    private var _aesReady bool = false

    /// AES-128 forward S-box table.
    private var _sbox[]uint8 = [256]uint8{}

    /// AES-128 round constants.
    private var _rcon[]uint8 = [11]uint8{}

    /// Expanded 176-byte AES-128 round key schedule.
    private var _rk[]uint8 = [176]uint8{}

    /// 16-byte AES block state buffer.
    private var _aesSt[]uint8 = [16]uint8{}

    /// 16-byte AES MixColumns scratch buffer.
    private var _aesCol[]uint8 = [16]uint8{}

    /// 80-word SHA-1 schedule buffer.
    private var _shaW[]uint32 = [80]uint32{}

    /// 64-byte SHA-1 block buffer.
    private var _shaBlk[]uint8 = [64]uint8{}

    /// 64-byte HMAC key scratch buffer.
    private var _hmacKey[]uint8 = [64]uint8{}

    /// 64-byte HMAC inner padded key buffer.
    private var _hmacIpad[]uint8 = [64]uint8{}

    /// 64-byte HMAC outer padded key buffer.
    private var _hmacOpad[]uint8 = [64]uint8{}

    /// 13-byte CCM nonce buffer.
    private var _ccmNonce[]uint8 = [13]uint8{}

    /// 32-byte CCM AAD buffer.
    private var _ccmAad[]uint8 = [32]uint8{}

    /// 16-byte CCM CBC-MAC chaining block.
    private var _ccmX[]uint8 = [16]uint8{}

    /// 16-byte CCM input block.
    private var _ccmB[]uint8 = [16]uint8{}

    /// 16-byte CCM counter block.
    private var _ccmCtr[]uint8 = [16]uint8{}

    /// 16-byte CCM keystream block.
    private var _ccmS[]uint8 = [16]uint8{}

    /// Reusable 512-byte wire frame buffer for simulated AP frames.
    private var _apBuf[]uint8 = [512]uint8{}

    /// Reusable 512-byte buffer for popped station TX MPDUs.
    private var _staTxBuf[]uint8 = [512]uint8{}

    /// Reusable 256-byte buffer for CCMP decrypted payloads and Ethernet checks.
    private var _decBuf[]uint8 = [256]uint8{}

    /// Runs the full `basalt.iwlwifi` Tier-1 HTTPS install, WPA2-Personal 4-Way Handshake, tamper/replay rejection, CCMP-128 data plane, single-link guard, and clean removal test.
    /// @param ctx Active shell IPC context.
    /// @param netEp Connected NET.IP client endpoint.
    /// @param dlVmo Reusable 2 MB HTTPS download VMO.
    /// @returns 0 on pass, or a `0xDEAD926x` / `0xDEAD927x` diagnostic error code.
    public func VerifyIwlwifiDriverPackage(ctx ShellContext, netEp uint64, dlVmo uint64) uint64 {
        EnsureAesTables()
        var bpkgBytes uint64 = 0UL
        if !PackageSecurityRunner.HttpsFetchBundle(
            ctx,
            netEp,
            dlVmo,
            "/pkgs/basalt.iwlwifi-1.0.0.bpkg",
            out bpkgBytes
        ) {
            return 0xDEAD9260UL
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let expectedCaps = uint64(BpkgProtocol.CapPciNetwork | BpkgProtocol.CapStorageApp)
        let instSt = PackageSecurityRunner.CallPkgInstall(ctx, dlVmo, bpkgBytes, 0U, out r0, out r1, out r2, out r3)
        if instSt != SipServiceProtocol.RpcOk ||
            r0 != uint64(BpkgProtocol.TierOfficialRelease) ||
            r1 != uint64(BpkgProtocol.KindService) ||
            r2 != ServiceTagSvcWifi ||
            r3 != expectedCaps {
            let _ = PackageSecurityRunner.CallPkgRemove(ctx, "basalt.iwlwifi", BpkgProtocol.PkgFlagPurgeAppData)
            return 0xDEAD9261UL
        }

        var wifiEp uint64 = 0UL
        var wifiRingVmo uint64 = 0UL
        if !ShellServiceConnector.ConnectService(
            ctx.DirEp,
            ctx.DirRingVaddr,
            ServiceTagSvcWifi,
            WifiClientRingBase,
            ctx.AllocReqId(),
            out wifiEp,
            out wifiRingVmo
        ) {
            let _ = PackageSecurityRunner.CallPkgRemove(ctx, "basalt.iwlwifi", BpkgProtocol.PkgFlagPurgeAppData)
            return 0xDEAD9262UL
        }

        let err = ExecuteWifiProtocolChecks(ctx, wifiEp)
        CloseWifi(wifiEp, wifiRingVmo)

        let rmSt = PackageSecurityRunner.CallPkgRemove(ctx, "basalt.iwlwifi", BpkgProtocol.PkgFlagPurgeAppData)
        if err != 0UL {
            return err
        }
        if rmSt != SipServiceProtocol.RpcOk {
            return 0xDEAD927EUL
        }
        var dummyHealthy uint32 = 0U
        var dummyRestarts uint32 = 0U
        if PackageSecurityRunner.FindServiceStatus(ctx, ServiceTagSvcWifi, out dummyHealthy, out dummyRestarts) {
            return 0xDEAD927FUL
        }
        return 0UL
    }

    /// Executes the live `SVC.WIFI` status, WPA2-PSK 4-Way Handshake, tamper/replay rejection, CCMP-128 unicast/broadcast round-trip, and external bridge guard checks.
    /// @param ctx Active shell IPC context.
    /// @param wifiEp Connected `SVC.WIFI` client endpoint handle.
    /// @returns 0 on pass, or a `0xDEAD926x` / `0xDEAD927x` diagnostic error code.
    private func ExecuteWifiProtocolChecks(ctx ShellContext, wifiEp uint64) uint64 {
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL

        if SipServiceProtocol.CallSessionBlocking(
            wifiEp,
            WifiClientRingBase,
            WifiOpQueryStatus,
            0U,
            ctx.AllocReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        ) != SipServiceProtocol.RpcOk ||
            (r0 & 3UL) != 3UL {
            return 0xDEAD9263UL
        }

        let ssid = [3]uint8{}
        ssid[0] = 0x47U
        ssid[1] = 0x6FU
        ssid[2] = 0x6FU
        let passLit = "basalt-wifi-wpa2-2026"
        let pass = [21]uint8{}
        var i int32 = 0
        while i < 21 {
            pass[i] = uint8(passLit[i])
            i = i + 1
        }
        let apPmk = [32]uint8{}
        DeriveApPmk(pass, 21, ssid, 3, apPmk)
        let expPmk0 = BpkgProtocol.ReadU64Le(apPmk, 0)

        let staMac48 uint64 = 0x2732B58AE9D4UL
        let staMac = [6]uint8{}
        staMac[0] = 0xD4U
        staMac[1] = 0xE9U
        staMac[2] = 0x8AU
        staMac[3] = 0xB5U
        staMac[4] = 0x32U
        staMac[5] = 0x27U

        let apMac = [6]uint8{}
        apMac[0] = 0x02U
        apMac[1] = 0x47U
        apMac[2] = 0x4FU
        apMac[3] = 0x4FU
        apMac[4] = 0x2CU
        apMac[5] = 0x01U

        SipAbi.WriteU8(WifiClientRingBase + SipServiceProtocol.RingPathOffset + 0UL, 3U)
        SipAbi.WriteU8(WifiClientRingBase + SipServiceProtocol.RingPathOffset + 1UL, 21U)
        i = 0
        while i < 3 {
            SipAbi.WriteU8(WifiClientRingBase + SipServiceProtocol.RingPathOffset + 2UL + uint64(i), ssid[i])
            i = i + 1
        }
        i = 0
        while i < 21 {
            SipAbi.WriteU8(WifiClientRingBase + SipServiceProtocol.RingPathOffset + 5UL + uint64(i), pass[i])
            i = i + 1
        }
        SipAbi.MemoryFence()

        if SipServiceProtocol.CallSessionBlocking(
            wifiEp,
            WifiClientRingBase,
            WifiOpConfigureNetwork,
            0U,
            ctx.AllocReqId(),
            44UL,
            staMac48,
            1UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        ) != SipServiceProtocol.RpcOk ||
            r0 != expPmk0 ||
            r1 != 1UL {
            return 0xDEAD9264UL
        }

        let probeLen = PopStaTxMpdu(ctx, wifiEp)
        if probeLen < 28 || _staTxBuf[0] != 0x40U {
            return 0xDEAD9265UL
        }

        let bLen = BuildBeaconGoo(apMac, ssid, 3, 44U, _apBuf)
        if !InjectApRxMpdu(ctx, wifiEp, _apBuf, bLen, 44UL, out r0, out r1, out r2, out r3) || r0 != 2UL {
            return 0xDEAD9266UL
        }
        let authTxLen = PopStaTxMpdu(ctx, wifiEp)
        if authTxLen != 30 || _staTxBuf[0] != 0xB0U || _staTxBuf[26] != 1U {
            return 0xDEAD9267UL
        }

        let arLen = BuildAuthResp(apMac, staMac, _apBuf)
        if !InjectApRxMpdu(ctx, wifiEp, _apBuf, arLen, 44UL, out r0, out r1, out r2, out r3) || r0 != 3UL {
            return 0xDEAD9268UL
        }
        let assocTxLen = PopStaTxMpdu(ctx, wifiEp)
        if assocTxLen < 50 || _staTxBuf[0] != 0x00U {
            return 0xDEAD9269UL
        }

        let asLen = BuildAssocResp(apMac, staMac, _apBuf)
        if !InjectApRxMpdu(ctx, wifiEp, _apBuf, asLen, 44UL, out r0, out r1, out r2, out r3) || r0 != 4UL {
            return 0xDEAD926AUL
        }

        let aNonce = [32]uint8{}
        i = 0
        while i < 32 {
            aNonce[i] = uint8(0x90 + i)
            i = i + 1
        }
        let m1Len = BuildEapolM1(apMac, staMac, aNonce, 1UL, _apBuf)
        if !InjectApRxMpdu(ctx, wifiEp, _apBuf, m1Len, 44UL, out r0, out r1, out r2, out r3) || r0 != 5UL {
            return 0xDEAD926BUL
        }
        let m2Len = PopStaTxMpdu(ctx, wifiEp)
        if m2Len < (32 + 99 + 22) {
            return 0xDEAD926CUL
        }

        let sNonce = [32]uint8{}
        i = 0
        while i < 32 {
            sNonce[i] = _staTxBuf[32 + 17 + i]
            i = i + 1
        }
        let apKck = [16]uint8{}
        let apKek = [16]uint8{}
        let apTk = [16]uint8{}
        DeriveApPtk(apPmk, apMac, staMac, aNonce, sNonce, apKck, apKek, apTk)

        let expM2Mic = [16]uint8{}
        ComputeApEapolMic(apKck, _staTxBuf, 32, m2Len - 32, expM2Mic)
        if !BpkgShaAndEd25519.ConstantTimeEquals(expM2Mic, 0, _staTxBuf, 32 + 81, 16) {
            return 0xDEAD926DUL
        }

        let gtk = [16]uint8{}
        i = 0
        while i < 16 {
            gtk[i] = uint8(0x61 + i)
            i = i + 1
        }
        let m3Len = BuildEapolM3(apMac, staMac, aNonce, 2UL, apKck, apKek, gtk, 1U, _apBuf)
        _apBuf[32 + 85] = _apBuf[32 + 85] ^ 0x01U
        if !InjectApRxMpdu(ctx, wifiEp, _apBuf, m3Len, 44UL, out r0, out r1, out r2, out r3) ||
            r0 != 5UL ||
            (r3 & 0xFFFFFFFFUL) != 1UL {
            return 0xDEAD926EUL
        }

        _apBuf[32 + 85] = _apBuf[32 + 85] ^ 0x01U
        if !InjectApRxMpdu(ctx, wifiEp, _apBuf, m3Len, 44UL, out r0, out r1, out r2, out r3) || r0 != 6UL {
            return 0xDEAD926FUL
        }
        let m4Len = PopStaTxMpdu(ctx, wifiEp)
        if m4Len != (32 + 99) {
            return 0xDEAD9270UL
        }
        let expM4Mic = [16]uint8{}
        ComputeApEapolMic(apKck, _staTxBuf, 32, 99, expM4Mic)
        if !BpkgShaAndEd25519.ConstantTimeEquals(expM4Mic, 0, _staTxBuf, 32 + 81, 16) {
            return 0xDEAD9271UL
        }

        let ethOut = [46]uint8{}
        i = 0
        while i < 6 {
            ethOut[i] = apMac[i]
            ethOut[6 + i] = staMac[i]
            i = i + 1
        }
        ethOut[12] = 0x08U
        ethOut[13] = 0x00U
        i = 14
        while i < 46 {
            ethOut[i] = uint8(0x40 + i)
            i = i + 1
        }
        i = 0
        while i < 46 {
            SipAbi.WriteU8(WifiClientRingBase + SipServiceProtocol.RingPathOffset + uint64(i), ethOut[i])
            i = i + 1
        }
        SipAbi.MemoryFence()
        if SipServiceProtocol.CallSessionBlocking(
            wifiEp,
            WifiClientRingBase,
            WifiOpSimEthIo,
            0U,
            ctx.AllocReqId(),
            46UL,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        ) != SipServiceProtocol.RpcOk ||
            r0 != 1UL {
            return 0xDEAD9272UL
        }
        let encTxLen = PopStaTxMpdu(ctx, wifiEp)
        if encTxLen != (26 + 8 + 40 + 8) {
            return 0xDEAD9273UL
        }
        if !ApCcmpDecryptAndVerify(apTk, _staTxBuf, encTxLen, 26, _decBuf) ||
            _decBuf[6] != 0x08U ||
            _decBuf[7] != 0x00U ||
            _decBuf[8] != ethOut[14] ||
            _decBuf[39] != ethOut[45] {
            return 0xDEAD9274UL
        }

        let uniHdr = [26]uint8{}
        uniHdr[0] = 0x88U
        uniHdr[1] = 0x42U
        i = 0
        while i < 6 {
            uniHdr[4 + i] = staMac[i]
            uniHdr[10 + i] = apMac[i]
            uniHdr[16 + i] = apMac[i]
            i = i + 1
        }
        let uniPlain = [24]uint8{}
        uniPlain[0] = 0xAAU
        uniPlain[1] = 0xAAU
        uniPlain[2] = 0x03U
        uniPlain[6] = 0x08U
        uniPlain[7] = 0x00U
        i = 8
        while i < 24 {
            uniPlain[i] = uint8(0x70 + i)
            i = i + 1
        }
        let uniEncLen = ApCcmpEncrypt(apTk, 0U, 1UL, uniHdr, 26, uniPlain, 24, _apBuf)
        if !InjectApRxMpdu(ctx, wifiEp, _apBuf, uniEncLen, 44UL, out r0, out r1, out r2, out r3) || r2 != 1UL {
            return 0xDEAD9275UL
        }
        if SipServiceProtocol.CallSessionBlocking(
            wifiEp,
            WifiClientRingBase,
            WifiOpSimEthIo,
            1U,
            ctx.AllocReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        ) != SipServiceProtocol.RpcOk ||
            r0 != 30UL {
            return 0xDEAD9276UL
        }
        if SipAbi.ReadU8(WifiClientRingBase + SipServiceProtocol.RingPathOffset + 12UL) != 0x08U || SipAbi.ReadU8(
            WifiClientRingBase + SipServiceProtocol.RingPathOffset + 13UL
        ) != 0x00U ||
            SipAbi.ReadU8(WifiClientRingBase + SipServiceProtocol.RingPathOffset + 14UL) != uniPlain[8] {
            return 0xDEAD9277UL
        }

        if !InjectApRxMpdu(ctx, wifiEp, _apBuf, uniEncLen, 44UL, out r0, out r1, out r2, out r3) ||
            r2 != 0UL ||
            (r3 >> 32) != 1UL {
            return 0xDEAD9278UL
        }

        let bcastHdr = [24]uint8{}
        bcastHdr[0] = 0x08U
        bcastHdr[1] = 0x42U
        i = 0
        while i < 6 {
            bcastHdr[4 + i] = 0xFFU
            bcastHdr[10 + i] = apMac[i]
            bcastHdr[16 + i] = apMac[i]
            i = i + 1
        }
        let bcastPlain = [20]uint8{}
        bcastPlain[0] = 0xAAU
        bcastPlain[1] = 0xAAU
        bcastPlain[2] = 0x03U
        bcastPlain[6] = 0x08U
        bcastPlain[7] = 0x06U
        i = 8
        while i < 20 {
            bcastPlain[i] = uint8(0xB0 + i)
            i = i + 1
        }
        let bcastEncLen = ApCcmpEncrypt(gtk, 1U, 2UL, bcastHdr, 24, bcastPlain, 20, _apBuf)
        if !InjectApRxMpdu(ctx, wifiEp, _apBuf, bcastEncLen, 44UL, out r0, out r1, out r2, out r3) || r2 != 1UL {
            return 0xDEAD9279UL
        }
        if SipServiceProtocol.CallSessionBlocking(
            wifiEp,
            WifiClientRingBase,
            WifiOpSimEthIo,
            1U,
            ctx.AllocReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        ) != SipServiceProtocol.RpcOk ||
            r0 != 26UL ||
            SipAbi.ReadU8(WifiClientRingBase + SipServiceProtocol.RingPathOffset + 0UL) != 0xFFU || SipAbi.ReadU8(
            WifiClientRingBase + SipServiceProtocol.RingPathOffset + 13UL
        ) != 0x06U ||
            SipAbi.ReadU8(WifiClientRingBase + SipServiceProtocol.RingPathOffset + 14UL) != bcastPlain[8] {
            return 0xDEAD927AUL
        }

        let bridgeSt = SipServiceProtocol.CallSessionBlocking(
            wifiEp,
            WifiClientRingBase,
            WifiOpSimEthIo,
            2U,
            ctx.AllocReqId(),
            staMac48,
            0x51F08086UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if bridgeSt != SipServiceProtocol.RpcErrExists {
            return 0xDEAD927BUL
        }
        return 0UL
    }

    /// Injects one simulated 802.11 RX MPDU into `SVC.WIFI` via `WifiOpInjectSim80211Rx`.
    /// @param ctx Active shell IPC context.
    /// @param wifiEp Connected `SVC.WIFI` client endpoint handle.
    /// @param frame Source MPDU byte array.
    /// @param frameLen MPDU byte length.
    /// @param rxCh Channel number.
    /// @param r0 Receives response word 0 (station state).
    /// @param r1 Receives response word 1 (pending TX count).
    /// @param r2 Receives response word 2 (pending Eth RX count).
    /// @param r3 Receives response word 3 (MIC/replay drop counters).
    /// @returns True on RpcOk.
    private func InjectApRxMpdu(
        ctx ShellContext,
        wifiEp uint64,
        frame[]uint8,
        frameLen int32,
        rxCh uint64,
        out r0 uint64,
        out r1 uint64,
        out r2 uint64,
        out r3 uint64
    ) bool {
        var i int32 = 0
        while i < frameLen {
            SipAbi.WriteU8(WifiClientRingBase + SipServiceProtocol.RingPathOffset + uint64(i), frame[i])
            i = i + 1
        }
        SipAbi.MemoryFence()
        return SipServiceProtocol.CallSessionBlocking(
            wifiEp,
            WifiClientRingBase,
            WifiOpInjectSim80211Rx,
            0U,
            ctx.AllocReqId(),
            uint64(frameLen),
            rxCh,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        ) == SipServiceProtocol.RpcOk
    }

    /// Pops one outbound 802.11 MPDU from `SVC.WIFI` into <see cref="_staTxBuf"/>.
    /// @param ctx Active shell IPC context.
    /// @param wifiEp Connected `SVC.WIFI` client endpoint handle.
    /// @returns Popped MPDU byte length, or 0.
    private func PopStaTxMpdu(ctx ShellContext, wifiEp uint64) int32 {
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        if SipServiceProtocol.CallSessionBlocking(
            wifiEp,
            WifiClientRingBase,
            WifiOpPopSim80211Tx,
            0U,
            ctx.AllocReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        ) != SipServiceProtocol.RpcOk ||
            r0 == 0UL ||
            r0 > 512UL {
            return 0
        }
        let len = int32(r0)
        var i int32 = 0
        while i < len {
            _staTxBuf[i] = SipAbi.ReadU8(WifiClientRingBase + SipServiceProtocol.RingPathOffset + uint64(i))
            i = i + 1
        }
        return len
    }

    /// Closes the ephemeral `SVC.WIFI` test session endpoint and unmaps its 4 KB ring VMO.
    /// @param wifiEp `SVC.WIFI` client endpoint handle.
    /// @param wifiRingVmo `SVC.WIFI` client ring VMO handle.
    private func CloseWifi(wifiEp uint64, wifiRingVmo uint64) void {
        let _ = SipAbi.CapRevoke(wifiEp, 0UL)
        let _ = SipAbi.VmoUnmap(0UL, wifiRingVmo, WifiClientRingBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(wifiRingVmo, 1UL)
    }

    /// Builds a simulated 5 GHz Channel 44 Beacon for SSID `"Goo"` carrying WPA2-PSK CCMP-128 RSN IE.
    /// @param apMac 6-byte access point BSSID.
    /// @param ssid SSID byte array.
    /// @param ssidLen SSID byte length.
    /// @param ch Channel number.
    /// @param dst Output frame buffer.
    /// @returns Exact Beacon byte length.
    private func BuildBeaconGoo(apMac[]uint8, ssid[]uint8, ssidLen int32, ch uint16, dst[]uint8) int32 {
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
        dst[p + 0] = 0x30U
        dst[p + 1] = 0x14U
        dst[p + 2] = 0x01U
        dst[p + 3] = 0x00U
        dst[p + 4] = 0x00U
        dst[p + 5] = 0x0FU
        dst[p + 6] = 0xACU
        dst[p + 7] = 0x04U
        dst[p + 8] = 0x01U
        dst[p + 9] = 0x00U
        dst[p + 10] = 0x00U
        dst[p + 11] = 0x0FU
        dst[p + 12] = 0xACU
        dst[p + 13] = 0x04U
        dst[p + 14] = 0x01U
        dst[p + 15] = 0x00U
        dst[p + 16] = 0x00U
        dst[p + 17] = 0x0FU
        dst[p + 18] = 0xACU
        dst[p + 19] = 0x02U
        dst[p + 20] = 0x00U
        dst[p + 21] = 0x00U
        return p + 22
    }

    /// Builds a simulated Open System Authentication Response (`seq=2, status=0`).
    /// @param apMac 6-byte access point BSSID.
    /// @param staMac 6-byte station MAC.
    /// @param dst Output frame buffer.
    /// @returns Exact byte length (30).
    private func BuildAuthResp(apMac[]uint8, staMac[]uint8, dst[]uint8) int32 {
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

    /// Builds a simulated Association Response (`status=0, AID=1`).
    /// @param apMac 6-byte access point BSSID.
    /// @param staMac 6-byte station MAC.
    /// @param dst Output frame buffer.
    /// @returns Exact byte length (30).
    private func BuildAssocResp(apMac[]uint8, staMac[]uint8, dst[]uint8) int32 {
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

    /// Builds a simulated EAPOL-Key Message 1 inside an unencrypted 802.11 Data frame.
    /// @param apMac 6-byte access point BSSID.
    /// @param staMac 6-byte station MAC.
    /// @param aNonce 32-byte Authenticator nonce.
    /// @param replay 64-bit replay counter.
    /// @param dst Output frame buffer.
    /// @returns Exact byte length (131).
    private func BuildEapolM1(apMac[]uint8, staMac[]uint8, aNonce[]uint8, replay uint64, dst[]uint8) int32 {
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

    /// Builds a simulated authenticated EAPOL-Key Message 3 carrying an RFC 3394 AES-wrapped GTK KDE.
    /// @param apMac 6-byte access point BSSID.
    /// @param staMac 6-byte station MAC.
    /// @param aNonce 32-byte Authenticator nonce.
    /// @param replay 64-bit replay counter.
    /// @param kck 16-byte Key Confirmation Key.
    /// @param kek 16-byte Key Encryption Key.
    /// @param gtk 16-byte Group Temporal Key.
    /// @param gtkId 2-bit GTK index.
    /// @param dst Output frame buffer.
    /// @returns Exact byte length (163).
    private func BuildEapolM3(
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
        ApAesKeyWrap128(kek, plainKd, 24, wrappedKd)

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
        let mic = [16]uint8{}
        ComputeApEapolMic(kck, dst, 32, 99 + 32, mic)
        i = 0
        while i < 16 {
            dst[32 + 81 + i] = mic[i]
            i = i + 1
        }
        return total
    }

    /// Computes independent AP-side 4,096-round PBKDF2-HMAC-SHA1 PMK for verification against `SVC.WIFI`.
    /// @param pass Passphrase byte array.
    /// @param passLen Passphrase byte length.
    /// @param ssid SSID byte array.
    /// @param ssidLen SSID byte length.
    /// @param outPmk32 Receives the 32-byte derived PMK.
    private func DeriveApPmk(pass[]uint8, passLen int32, ssid[]uint8, ssidLen int32, outPmk32[]uint8) void {
        PrepareHmac(pass, passLen)
        let iSt = [5]uint32{}
        let oSt = [5]uint32{}
        Sha1Init(iSt)
        Sha1Compress(iSt, _hmacIpad, 0)
        Sha1Init(oSt)
        Sha1Compress(oSt, _hmacOpad, 0)
        let u = [20]uint8{}
        let t = [20]uint8{}
        let w = [5]uint32{}
        var blk uint32 = 1U
        while blk <= 2U {
            var i int32 = 0
            while i < ssidLen {
                _shaBlk[i] = ssid[i]
                i = i + 1
            }
            _shaBlk[ssidLen + 0] = 0U
            _shaBlk[ssidLen + 1] = 0U
            _shaBlk[ssidLen + 2] = 0U
            _shaBlk[ssidLen + 3] = uint8(blk)
            CopyState(iSt, w)
            Sha1Finish(w, _shaBlk, ssidLen + 4, uint64(64 + ssidLen + 4), u, 0)
            CopyState(oSt, w)
            i = 0
            while i < 20 {
                _shaBlk[i] = u[i]
                i = i + 1
            }
            Sha1Finish(w, _shaBlk, 20, 84UL, u, 0)
            i = 0
            while i < 20 {
                t[i] = u[i]
                i = i + 1
            }
            var it int32 = 1
            while it < 4096 {
                CopyState(iSt, w)
                i = 0
                while i < 20 {
                    _shaBlk[i] = u[i]
                    i = i + 1
                }
                Sha1Finish(w, _shaBlk, 20, 84UL, u, 0)
                CopyState(oSt, w)
                i = 0
                while i < 20 {
                    _shaBlk[i] = u[i]
                    i = i + 1
                }
                Sha1Finish(w, _shaBlk, 20, 84UL, u, 0)
                i = 0
                while i < 20 {
                    t[i] = t[i] ^ u[i]
                    i = i + 1
                }
                it = it + 1
            }
            if blk == 1U {
                i = 0
                while i < 20 {
                    outPmk32[i] = t[i]
                    i = i + 1
                }
            } else {
                i = 0
                while i < 12 {
                    outPmk32[20 + i] = t[i]
                    i = i + 1
                }
            }
            blk = blk + 1U
        }
    }

    /// Derives independent AP-side PTK (`KCK || KEK || TK`) using IEEE 802.11i PRF-384.
    /// @param pmk 32-byte PMK.
    /// @param apMac 6-byte AP MAC.
    /// @param staMac 6-byte station MAC.
    /// @param aNonce 32-byte ANonce.
    /// @param sNonce 32-byte SNonce.
    /// @param outKck 16-byte KCK output.
    /// @param outKek 16-byte KEK output.
    /// @param outTk 16-byte TK output.
    private func DeriveApPtk(
        pmk[]uint8,
        apMac[]uint8,
        staMac[]uint8,
        aNonce[]uint8,
        sNonce[]uint8,
        outKck[]uint8,
        outKek[]uint8,
        outTk[]uint8
    ) void {
        let buf = [100]uint8{}
        let lbl = "Pairwise key expansion"
        var i int32 = 0
        while i < 22 {
            buf[i] = uint8(lbl[i])
            i = i + 1
        }
        buf[22] = 0U
        let apFirst = CmpBytes(apMac, staMac, 6) < 0
        i = 0
        while i < 6 {
            buf[23 + i] = if apFirst {
                apMac[i]
            } else {
                staMac[i]
            }
            buf[29 + i] = if apFirst {
                staMac[i]
            } else {
                apMac[i]
            }
            i = i + 1
        }
        let aFirst = CmpBytes(aNonce, sNonce, 32) < 0
        i = 0
        while i < 32 {
            buf[35 + i] = if aFirst {
                aNonce[i]
            } else {
                sNonce[i]
            }
            buf[67 + i] = if aFirst {
                sNonce[i]
            } else {
                aNonce[i]
            }
            i = i + 1
        }
        let ptk = [60]uint8{}
        var ctr uint8 = 0U
        while ctr < 3U {
            buf[99] = ctr
            HmacSha1(pmk, 32, buf, 0, 100, ptk, int32(ctr) * 20)
            ctr = ctr + 1U
        }
        i = 0
        while i < 16 {
            outKck[i] = ptk[i]
            outKek[i] = ptk[16 + i]
            outTk[i] = ptk[32 + i]
            i = i + 1
        }
    }

    /// Computes a 16-byte WPA2 EAPOL-Key HMAC-SHA1-128 MIC with the MIC field zeroed.
    /// @param kck 16-byte Key Confirmation Key.
    /// @param frame EAPOL frame buffer.
    /// @param off Starting offset of the EAPOL header.
    /// @param len EAPOL frame byte length.
    /// @param outMic16 Destination 16-byte MIC buffer.
    private func ComputeApEapolMic(kck[]uint8, frame[]uint8, off int32, len int32, outMic16[]uint8) void {
        let tmp = [256]uint8{}
        var i int32 = 0
        while i < len {
            tmp[i] = if i >= 81 && i < 97 {
                0U
            } else {
                frame[off + i]
            }
            i = i + 1
        }
        let d20 = [20]uint8{}
        HmacSha1(kck, 16, tmp, 0, len, d20, 0)
        i = 0
        while i < 16 {
            outMic16[i] = d20[i]
            i = i + 1
        }
    }

    /// Wraps key data using RFC 3394 AES-128 Key Wrap for simulated AP EAPOL Message 3.
    /// @param kek 16-byte KEK.
    /// @param plain Plaintext key data (multiple of 8 bytes).
    /// @param plainLen Byte length of <paramref name="plain"/>.
    /// @param outWrapped Destination buffer receiving `plainLen + 8` bytes.
    private func ApAesKeyWrap128(kek[]uint8, plain[]uint8, plainLen int32, outWrapped[]uint8) void {
        ExpandAes(kek)
        let n = plainLen / 8
        var a uint64 = 0xA6A6A6A6A6A6A6A6UL
        var i int32 = 0
        while i < plainLen {
            outWrapped[8 + i] = plain[i]
            i = i + 1
        }
        let blk = [16]uint8{}
        let res = [16]uint8{}
        var j int32 = 0
        while j < 6 {
            var k int32 = 1
            while k <= n {
                WriteBe64(blk, 0, a)
                let rOff = k * 8
                var b int32 = 0
                while b < 8 {
                    blk[8 + b] = outWrapped[rOff + b]
                    b = b + 1
                }
                AesEncrypt(blk, res)
                a = ReadBe64(res, 0) ^ uint64((n * j) + k)
                b = 0
                while b < 8 {
                    outWrapped[rOff + b] = res[8 + b]
                    b = b + 1
                }
                k = k + 1
            }
            j = j + 1
        }
        WriteBe64(outWrapped, 0, a)
    }

    /// Encrypts one simulated AP 802.11 MPDU with AES-128-CCMP.
    /// @param key16 16-byte TK or GTK.
    /// @param keyId 2-bit CCMP Key ID.
    /// @param pn48 48-bit CCMP Packet Number.
    /// @param hdr 802.11 MAC header bytes.
    /// @param hdrLen 24 or 26.
    /// @param plain Plaintext LLC/SNAP payload.
    /// @param plainLen Plaintext payload length.
    /// @param outMpdu Destination buffer.
    /// @returns Encrypted MPDU byte length.
    private func ApCcmpEncrypt(
        key16[]uint8,
        keyId uint8,
        pn48 uint64,
        hdr[]uint8,
        hdrLen int32,
        plain[]uint8,
        plainLen int32,
        outMpdu[]uint8
    ) int32 {
        ExpandAes(key16)
        var i int32 = 0
        while i < hdrLen {
            outMpdu[i] = hdr[i]
            i = i + 1
        }
        outMpdu[1] = outMpdu[1] | 0x40U
        outMpdu[hdrLen + 0] = uint8(pn48 & 0xFFUL)
        outMpdu[hdrLen + 1] = uint8((pn48 >> 8) & 0xFFUL)
        outMpdu[hdrLen + 2] = 0U
        outMpdu[hdrLen + 3] = uint8(((uint32(keyId) & 3U) << 6) | 0x20U)
        outMpdu[hdrLen + 4] = uint8((pn48 >> 16) & 0xFFUL)
        outMpdu[hdrLen + 5] = uint8((pn48 >> 24) & 0xFFUL)
        outMpdu[hdrLen + 6] = uint8((pn48 >> 32) & 0xFFUL)
        outMpdu[hdrLen + 7] = uint8((pn48 >> 40) & 0xFFUL)

        let aadLen = BuildCcmNonceAad(outMpdu, hdrLen, pn48)
        ComputeCcmMac(aadLen, plain, plainLen)
        BuildCcmCtr(0U)
        AesEncrypt(_ccmCtr, _ccmS)
        let mic = [8]uint8{}
        var m int32 = 0
        while m < 8 {
            mic[m] = _ccmX[m] ^ _ccmS[m]
            m = m + 1
        }
        var blk uint32 = 1U
        var pos int32 = 0
        while pos < plainLen {
            BuildCcmCtr(blk)
            AesEncrypt(_ccmCtr, _ccmS)
            var b int32 = 0
            while b < 16 && (pos + b) < plainLen {
                outMpdu[hdrLen + 8 + pos + b] = plain[pos + b] ^ _ccmS[b]
                b = b + 1
            }
            pos = pos + 16
            blk = blk + 1U
        }
        m = 0
        while m < 8 {
            outMpdu[hdrLen + 8 + plainLen + m] = mic[m]
            m = m + 1
        }
        return hdrLen + 8 + plainLen + 8
    }

    /// Decrypts and verifies MIC on one CCMP-128 MPDU transmitted by `SVC.WIFI`.
    /// @param key16 16-byte TK.
    /// @param mpdu Encrypted 802.11 MPDU.
    /// @param mpduLen Total MPDU byte length.
    /// @param hdrLen 24 or 26.
    /// @param outPlain Destination plaintext buffer.
    /// @returns True when MIC verification succeeds.
    private func ApCcmpDecryptAndVerify(key16[]uint8, mpdu[]uint8, mpduLen int32, hdrLen int32, outPlain[]uint8) bool {
        let plainLen = mpduLen - hdrLen - 16
        if plainLen <= 0 {
            return false
        }
        let pn = uint64(mpdu[hdrLen + 0]) |
        (uint64(mpdu[hdrLen + 1]) << 8) |
        (uint64(mpdu[hdrLen + 4]) << 16) |
        (uint64(mpdu[hdrLen + 5]) << 24) |
        (uint64(mpdu[hdrLen + 6]) << 32) |
        (uint64(mpdu[hdrLen + 7]) << 40)
        ExpandAes(key16)
        let aadLen = BuildCcmNonceAad(mpdu, hdrLen, pn)
        var blk uint32 = 1U
        var pos int32 = 0
        while pos < plainLen {
            BuildCcmCtr(blk)
            AesEncrypt(_ccmCtr, _ccmS)
            var b int32 = 0
            while b < 16 && (pos + b) < plainLen {
                outPlain[pos + b] = mpdu[hdrLen + 8 + pos + b] ^ _ccmS[b]
                b = b + 1
            }
            pos = pos + 16
            blk = blk + 1U
        }
        ComputeCcmMac(aadLen, outPlain, plainLen)
        BuildCcmCtr(0U)
        AesEncrypt(_ccmCtr, _ccmS)
        let expMic = [8]uint8{}
        var m int32 = 0
        while m < 8 {
            expMic[m] = _ccmX[m] ^ _ccmS[m]
            m = m + 1
        }
        return BpkgShaAndEd25519.ConstantTimeEquals(expMic, 0, mpdu, hdrLen + 8 + plainLen, 8)
    }

    /// Initializes the AES-128 S-box table for the simulated AP.
    private func EnsureAesTables() void {
        if _aesReady {
            return
        }
        var p uint8 = 1U
        var q uint8 = 1U
        _sbox[0] = 0x63U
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
            _sbox[int32(p)] = uint8((x ^ x1 ^ x2 ^ x3 ^ x4 ^ 0x63U) & 0xFFU)
            step = step + 1
        }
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
        _aesReady = true
    }

    /// Expands a 16-byte AES-128 key into <see cref="_rk"/>.
    /// @param key16 16-byte AES key.
    private func ExpandAes(key16[]uint8) void {
        var i int32 = 0
        while i < 16 {
            _rk[i] = key16[i]
            i = i + 1
        }
        var round int32 = 1
        var gen int32 = 16
        while gen < 176 {
            var t0 = _rk[gen - 4]
            var t1 = _rk[gen - 3]
            var t2 = _rk[gen - 2]
            var t3 = _rk[gen - 1]
            if (gen & 15) == 0 {
                let tmp = t0
                t0 = _sbox[int32(t1)] ^ _rcon[round]
                t1 = _sbox[int32(t2)]
                t2 = _sbox[int32(t3)]
                t3 = _sbox[int32(tmp)]
                round = round + 1
            }
            _rk[gen + 0] = _rk[gen - 16] ^ t0
            _rk[gen + 1] = _rk[gen - 15] ^ t1
            _rk[gen + 2] = _rk[gen - 14] ^ t2
            _rk[gen + 3] = _rk[gen - 13] ^ t3
            gen = gen + 4
        }
    }

    /// Encrypts one 16-byte block with AES-128 using <see cref="_rk"/>.
    /// @param inp Input 16-byte block.
    /// @param outp Output 16-byte block.
    private func AesEncrypt(inp[]uint8, outp[]uint8) void {
        var i int32 = 0
        while i < 16 {
            _aesSt[i] = inp[i] ^ _rk[i]
            i = i + 1
        }
        var r int32 = 1
        while r <= 9 {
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
            let off = r * 16
            i = 0
            while i < 16 {
                _aesSt[i] = _aesCol[i] ^ _rk[off + i]
                i = i + 1
            }
            r = r + 1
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
            outp[i] = _aesSt[i] ^ _rk[160 + i]
            i = i + 1
        }
    }

    /// Populates CCM nonce and masked 802.11 AAD for the simulated AP.
    /// @param hdr 802.11 header bytes.
    /// @param hdrLen 24 or 26.
    /// @param pn48 48-bit packet number.
    /// @returns AAD byte length (22 or 24).
    private func BuildCcmNonceAad(hdr[]uint8, hdrLen int32, pn48 uint64) int32 {
        let isQos = hdrLen == 26
        _ccmNonce[0] = if isQos {
            hdr[24] & 0x0FU
        } else {
            0U
        }
        var i int32 = 0
        while i < 6 {
            _ccmNonce[1 + i] = hdr[10 + i]
            i = i + 1
        }
        _ccmNonce[7] = uint8((pn48 >> 40) & 0xFFUL)
        _ccmNonce[8] = uint8((pn48 >> 32) & 0xFFUL)
        _ccmNonce[9] = uint8((pn48 >> 24) & 0xFFUL)
        _ccmNonce[10] = uint8((pn48 >> 16) & 0xFFUL)
        _ccmNonce[11] = uint8((pn48 >> 8) & 0xFFUL)
        _ccmNonce[12] = uint8(pn48 & 0xFFUL)
        _ccmAad[0] = hdr[0] & 0x8FU
        _ccmAad[1] = if isQos {
            (hdr[1] & 0x47U) | 0x40U
        } else {
            (hdr[1] & 0xC7U) | 0x40U
        }
        i = 0
        while i < 18 {
            _ccmAad[2 + i] = hdr[4 + i]
            i = i + 1
        }
        _ccmAad[20] = hdr[22] & 0x0FU
        _ccmAad[21] = 0U
        if isQos {
            _ccmAad[22] = hdr[24] & 0x0FU
            _ccmAad[23] = 0U
            return 24
        }
        return 22
    }

    /// Computes unencrypted CCM CBC-MAC tag in <see cref="_ccmX"/>.
    /// @param aadLen AAD byte length.
    /// @param plain Plaintext payload bytes.
    /// @param plainLen Plaintext payload byte length.
    private func ComputeCcmMac(aadLen int32, plain[]uint8, plainLen int32) void {
        _ccmB[0] = 0x59U
        var i int32 = 0
        while i < 13 {
            _ccmB[1 + i] = _ccmNonce[i]
            i = i + 1
        }
        _ccmB[14] = uint8((plainLen >> 8) & 0xFF)
        _ccmB[15] = uint8(plainLen & 0xFF)
        AesEncrypt(_ccmB, _ccmX)

        _ccmB[0] = 0U
        _ccmB[1] = uint8(aadLen)
        i = 0
        while i < 14 {
            _ccmB[2 + i] = _ccmAad[i]
            i = i + 1
        }
        CcmStep()
        i = 0
        while i < 16 {
            _ccmB[i] = if (14 + i) < aadLen {
                _ccmAad[14 + i]
            } else {
                0U
            }
            i = i + 1
        }
        CcmStep()
        var pos int32 = 0
        while pos < plainLen {
            i = 0
            while i < 16 {
                _ccmB[i] = if (pos + i) < plainLen {
                    plain[pos + i]
                } else {
                    0U
                }
                i = i + 1
            }
            CcmStep()
            pos = pos + 16
        }
    }

    /// XORs <see cref="_ccmB"/> with <see cref="_ccmX"/> and encrypts into <see cref="_ccmX"/>.
    private func CcmStep() void {
        var i int32 = 0
        while i < 16 {
            _ccmB[i] = _ccmB[i] ^ _ccmX[i]
            i = i + 1
        }
        AesEncrypt(_ccmB, _ccmX)
    }

    /// Populates the CCM CTR counter block <see cref="_ccmCtr"/>.
    /// @param ctr Counter index.
    private func BuildCcmCtr(ctr uint32) void {
        _ccmCtr[0] = 0x01U
        var i int32 = 0
        while i < 13 {
            _ccmCtr[1 + i] = _ccmNonce[i]
            i = i + 1
        }
        _ccmCtr[14] = uint8((ctr >> 8) & 0xFFU)
        _ccmCtr[15] = uint8(ctr & 0xFFU)
    }

    /// Computes RFC 2104 HMAC-SHA1 over a single byte slice.
    /// @param key Key bytes.
    /// @param keyLen Key length (`<= 64`).
    /// @param msg Message bytes.
    /// @param msgOff Message start offset.
    /// @param msgLen Message length.
    /// @param out20 Output buffer for 20-byte tag.
    /// @param outOff Output start offset.
    private func HmacSha1(
        key[]uint8,
        keyLen int32,
        msg[]uint8,
        msgOff int32,
        msgLen int32,
        out20[]uint8,
        outOff int32
    ) void {
        PrepareHmac(key, keyLen)
        let st = [5]uint32{}
        Sha1Init(st)
        Sha1Compress(st, _hmacIpad, 0)
        var bLen int32 = 0
        var p int32 = 0
        while p < msgLen {
            _shaBlk[bLen] = msg[msgOff + p]
            bLen = bLen + 1
            if bLen == 64 {
                Sha1Compress(st, _shaBlk, 0)
                bLen = 0
            }
            p = p + 1
        }
        let inner = [20]uint8{}
        Sha1Finish(st, _shaBlk, bLen, uint64(64 + msgLen), inner, 0)
        Sha1Init(st)
        Sha1Compress(st, _hmacOpad, 0)
        var k int32 = 0
        while k < 20 {
            _shaBlk[k] = inner[k]
            k = k + 1
        }
        Sha1Finish(st, _shaBlk, 20, 84UL, out20, outOff)
    }

    /// Prepares 64-byte HMAC-SHA1 ipad and opad key blocks.
    /// @param key Key bytes.
    /// @param keyLen Key byte length (`<= 64`).
    private func PrepareHmac(key[]uint8, keyLen int32) void {
        var i int32 = 0
        while i < 64 {
            _hmacKey[i] = if i < keyLen {
                key[i]
            } else {
                0U
            }
            _hmacIpad[i] = _hmacKey[i] ^ 0x36U
            _hmacOpad[i] = _hmacKey[i] ^ 0x5CU
            i = i + 1
        }
    }

    /// Initializes a 5-word SHA-1 state vector.
    /// @param st 5-word state array.
    private func Sha1Init(st[]uint32) void {
        st[0] = 0x67452301U
        st[1] = 0xEFCDAB89U
        st[2] = 0x98BADCFEU
        st[3] = 0x10325476U
        st[4] = 0xC3D2E1F0U
    }

    /// Copies a 5-word SHA-1 state vector.
    /// @param src Source state.
    /// @param dst Destination state.
    private func CopyState(src[]uint32, dst[]uint32) void {
        dst[0] = src[0]
        dst[1] = src[1]
        dst[2] = src[2]
        dst[3] = src[3]
        dst[4] = src[4]
    }

    /// Finalizes SHA-1 padding and writes a 20-byte digest.
    /// @param st Active state.
    /// @param blk Partial 64-byte block.
    /// @param rem Valid bytes in <paramref name="blk"/>.
    /// @param totalBytes Total hashed message bytes.
    /// @param out20 Output buffer.
    /// @param outOff Output offset.
    private func Sha1Finish(st[]uint32, blk[]uint8, rem int32, totalBytes uint64, out20[]uint8, outOff int32) void {
        blk[rem] = 0x80U
        var i = rem + 1
        if i > 56 {
            while i < 64 {
                blk[i] = 0U
                i = i + 1
            }
            Sha1Compress(st, blk, 0)
            i = 0
        }
        while i < 56 {
            blk[i] = 0U
            i = i + 1
        }
        WriteBe64(blk, 56, totalBytes * 8UL)
        Sha1Compress(st, blk, 0)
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

    /// Executes one 80-round SHA-1 block compression.
    /// @param st Active 5-word state.
    /// @param data Source buffer.
    /// @param off Block start offset.
    private func Sha1Compress(st[]uint32, data[]uint8, off int32) void {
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
            let temp = ((a << 5) | (a >> 27)) + f + e + k + _shaW[i]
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

    /// Multiplies <paramref name="b"/> by x in GF(2^8) modulo `0x11B`.
    /// @param b Input byte.
    /// @returns Product `2 * b`.
    private func XTime(b uint8) uint8 -> if (b & 0x80U) != 0U {
        uint8(((uint32(b) << 1) ^ 0x1BU) & 0xFFU)
    } else {
        uint8((uint32(b) << 1) & 0xFFU)
    }

    /// Lexicographically compares two equal-length byte arrays.
    /// @param a First byte array.
    /// @param b Second byte array.
    /// @param len Byte count.
    /// @returns Negative, zero, or positive ordering.
    private func CmpBytes(a[]uint8, b[]uint8, len int32) int32 {
        var i int32 = 0
        while i < len {
            let av = int32(a[i])
            let bv = int32(b[i])
            if av != bv {
                return av - bv
            }
            i = i + 1
        }
        return 0
    }

    /// Reads a big-endian 64-bit unsigned integer.
    /// @param buf Source buffer.
    /// @param off Starting offset.
    /// @returns Decoded 64-bit integer.
    private func ReadBe64(buf[]uint8, off int32) uint64 -> (uint64(buf[off + 0]) << 56) |
    (uint64(buf[off + 1]) << 48) |
    (uint64(buf[off + 2]) << 40) |
    (uint64(buf[off + 3]) << 32) |
    (uint64(buf[off + 4]) << 24) |
    (uint64(buf[off + 5]) << 16) |
    (uint64(buf[off + 6]) << 8) |
    uint64(buf[off + 7])

    /// Writes a big-endian 64-bit unsigned integer.
    /// @param buf Destination buffer.
    /// @param off Starting offset.
    /// @param val Value to write.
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
