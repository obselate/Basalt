package Basalt.Pkg.KeyValueService

import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Sample dual-architecture Ring-3 G# NativeAOT `.bpkg` service (`SVC.KV`) demonstrating scoped `/apps/<id>` storage, Supervisor capability filtering, and live crash respawn from BasaltFS v2.
public shared class KeyValueServiceProgram {
    /// Virtual base address for the 4 KB Supervisor control session ring.
    private const CtrlRingBase uint64 = 0x0000008003000000UL

    /// Virtual base address for the 4 KB filtered SUP.DIR session ring.
    private const DirRingBase uint64 = 0x0000008003010000UL

    /// Virtual base address for the 4 KB scoped `/apps/<id>` FS.ROOT session ring.
    private const AppFsRingBase uint64 = 0x0000008003020000UL

    /// Virtual base address for the 4 KB WaitSetWait handle-array VMO.
    private const WaitArrayBase uint64 = 0x0000008003030000UL

    /// Virtual base address for temporary 4 KB file read/write scratch VMO mappings.
    private const ScratchVaddr uint64 = 0x0000008003040000UL

    /// Virtual base address for temporary ephemeral NET.IP connection check ring.
    private const NetCheckRingBase uint64 = 0x0000008003050000UL

    /// Virtual base address for temporary 4 KB read-only `/pkgs/<id>/` FS.ROOT session ring.
    private const PkgFsRingBase uint64 = 0x0000008003060000UL

    /// Virtual base address for the 128 KB external L2 packet-ring bridge VMO.
    private const ExtNetPacketRingBase uint64 = 0x0000008003200000UL

    /// Virtual base address for up to 4 concurrent client session rings (4 KB each).
    private const ClientRingsBase uint64 = 0x0000008003100000UL

    /// Maximum concurrent `SVC.KV` client sessions.
    private const MaxClients int32 = 4

    /// Active client endpoint handles.
    private var _clientEp[]uint64 = [4]uint64{}

    /// Active client ring VMO handles.
    private var _clientRingVmo[]uint64 = [4]uint64{}

    /// Filtered SUP.DIR channel endpoint handle received from Supervisor.
    private var _dirEp uint64 = 0UL

    /// Scoped `/apps/<id>` FS.ROOT channel endpoint handle (0 if `storage.app` not granted).
    private var _appFsEp uint64 = 0UL

    /// Resolved inode of `/apps/<id>/data` inside the scoped session.
    private var _dataDirIno uint32 = 0U

    /// Granted capability bitmask reported by Supervisor in the control ring header.
    private var _grantedCaps uint64 = 0UL

    /// Monotonic client RPC request ID counter for outbound FS and SUP.DIR calls.
    private var _reqId uint64 = 1UL

    /// Cumulative `KvOpPutRecord` write count since service startup.
    private var _putCount uint64 = 0UL

    /// Retained PCIe DeviceCap lease handle acquired via `DirOpAcquirePciDevice`, or 0.
    private var _leasedDevCap uint64 = 0UL

    /// Driver-side notification channel endpoint for an attached external L2 network bridge, or 0.
    private var _extNetDrvEp uint64 = 0UL

    /// Backing 4 KB channel VMO for an attached external L2 network bridge, or 0.
    private var _extNetChanVmo uint64 = 0UL

    /// Mapped 128 KB packet-ring VMO for an attached external L2 network bridge, or 0.
    private var _extNetRingVmo uint64 = 0UL

    /// Primary SIP entry point invoked by SipStart with the Supervisor bootstrap control channel in slot 0.
    /// @param ctrlEp Packed Supervisor control channel endpoint handle.
    /// @param reserved Unused secondary entry argument.
    @UnmanagedCallersOnly(EntryPoint: "SipMain")
    public func Main(ctrlEp uint64, reserved uint64) void {
        let _ = reserved
        var ctrlRingVmo uint64 = 0UL
        var dirRingVmo uint64 = 0UL
        var appFsRingVmo uint64 = 0UL
        if !SipServiceProtocol.RecvHandleBlocking(ctrlEp, out ctrlRingVmo) || !SipServiceProtocol.RecvHandleBlocking(
            ctrlEp,
            out _dirEp
        ) ||
            !SipServiceProtocol.RecvHandleBlocking(ctrlEp, out dirRingVmo) {
            return
        }

        var mapped uint64 = 0UL
        var waitVmo uint64 = 0UL
        if SipAbi.VmoMap(0UL, ctrlRingVmo, CtrlRingBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
            SipAbi.VmoMap(0UL, dirRingVmo, DirRingBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
            SipAbi.VmoCreate(4096UL, out waitVmo) != 0L || SipAbi.VmoMap(
            0UL,
            waitVmo,
            WaitArrayBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            CleanupAndExit(ctrlRingVmo, dirRingVmo, appFsRingVmo, waitVmo)
            return
        }

        _grantedCaps = SipAbi.ReadU64(CtrlRingBase + 0x10UL)
        if (_grantedCaps & uint64(BpkgProtocol.CapStorageApp)) != 0UL {
            if !SipServiceProtocol.RecvHandleBlocking(ctrlEp, out _appFsEp) || !SipServiceProtocol.RecvHandleBlocking(
                ctrlEp,
                out appFsRingVmo
            ) ||
                SipAbi.VmoMap(0UL, appFsRingVmo, AppFsRingBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
                CleanupAndExit(ctrlRingVmo, dirRingVmo, appFsRingVmo, waitVmo)
                return
            }
            _dataDirIno = ResolveDataDirInode()
        }

        SipServiceProtocol.InitSessionRing(CtrlRingBase, 1U)
        SipAbi.WriteU64(CtrlRingBase + 0x20UL, 1UL)
        SipAbi.MemoryFence()
        let _ = SipAbi.RingSignal(ctrlEp)

        if (_grantedCaps & uint64(BpkgProtocol.CapPciComms | BpkgProtocol.CapPciNetwork)) != 0UL {
            AutoBootstrapDriverHooks()
        }

        var running = true
        while running {
            var didWork = false
            var op uint32 = 0U
            var fl uint32 = 0U
            var reqId uint64 = 0UL
            var a0 uint64 = 0UL
            var a1 uint64 = 0UL
            var a2 uint64 = 0UL
            var a3 uint64 = 0UL
            var n0 uint64 = 0UL
            var n1 uint64 = 0UL

            while SipServiceProtocol.TryPopRequest(
                CtrlRingBase,
                out op,
                out fl,
                out reqId,
                out a0,
                out a1,
                out a2,
                out a3,
                out n0,
                out n1
            ) {
                didWork = true
                if op == SipServiceProtocol.CtrlOpAcceptClient {
                    let st = AcceptClient(ctrlEp)
                    let _ = SipServiceProtocol.PushResponseAndSignal(
                        ctrlEp,
                        CtrlRingBase,
                        st,
                        reqId,
                        0UL,
                        0UL,
                        0UL,
                        0UL
                    )
                } else if op == SipServiceProtocol.CtrlOpShutdown {
                    let _ = SipServiceProtocol.PushResponseAndSignal(
                        ctrlEp,
                        CtrlRingBase,
                        SipServiceProtocol.RpcOk,
                        reqId,
                        0UL,
                        0UL,
                        0UL,
                        0UL
                    )
                    running = false
                    break
                } else {
                    let _ = SipServiceProtocol.PushResponseAndSignal(
                        ctrlEp,
                        CtrlRingBase,
                        SipServiceProtocol.RpcErrInvalid,
                        reqId,
                        0UL,
                        0UL,
                        0UL,
                        0UL
                    )
                }
            }
            if !running {
                break
            }

            var c int32 = 0
            while c < MaxClients {
                if _clientEp[c] != 0UL {
                    if DrainClient(c) {
                        didWork = true
                    }
                    if _clientEp[c] != 0UL && SipAbi.FastChannelPoll(_clientEp[c]) == -10L {
                        CloseClientSlot(c)
                        didWork = true
                    }
                }
                c = c + 1
            }

            if !didWork {
                var wCount uint64 = 0UL
                SipAbi.WriteU64(WaitArrayBase + (wCount * 8UL), ctrlEp)
                wCount = wCount + 1UL
                c = 0
                while c < MaxClients {
                    if _clientEp[c] != 0UL {
                        SipAbi.WriteU64(WaitArrayBase + (wCount * 8UL), _clientEp[c])
                        wCount = wCount + 1UL
                    }
                    c = c + 1
                }
                SipAbi.MemoryFence()
                var waitIdx uint64 = 0UL
                let wSt = SipAbi.WaitSetWait(waitVmo, 0UL, wCount, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx)
                if wSt == -10L {
                    if SipAbi.FastChannelPoll(ctrlEp) == -10L {
                        break
                    }
                    c = 0
                    while c < MaxClients {
                        if _clientEp[c] != 0UL && SipAbi.FastChannelPoll(_clientEp[c]) == -10L {
                            CloseClientSlot(c)
                        }
                        c = c + 1
                    }
                } else if wSt != 0L {
                    break
                }
            }
        }

        CleanupAndExit(ctrlRingVmo, dirRingVmo, appFsRingVmo, waitVmo)
    }

    /// Accepts one brokered client session endpoint and 4 KB ring VMO grant from Supervisor.
    /// @param ctrlEp Supervisor control channel endpoint handle.
    /// @returns RpcOk on success, or an explicit negative RPC error code.
    private func AcceptClient(ctrlEp uint64) int32 {
        var ep uint64 = 0UL
        var ringVmo uint64 = 0UL
        if !SipServiceProtocol.RecvHandleBlocking(ctrlEp, out ep) || !SipServiceProtocol.RecvHandleBlocking(
            ctrlEp,
            out ringVmo
        ) {
            if ep != 0UL {
                let _ = SipAbi.CapRevoke(ep, 0UL)
            }
            if ringVmo != 0UL {
                let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            }
            return SipServiceProtocol.RpcErrInvalid
        }
        var slot int32 = -1
        var i int32 = 0
        while i < MaxClients {
            if _clientEp[i] == 0UL {
                slot = i
                break
            }
            i = i + 1
        }
        if slot < 0 {
            let _ = SipAbi.CapRevoke(ep, 0UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return SipServiceProtocol.RpcErrNoSpace
        }
        let ringAddr = ClientRingVaddr(slot)
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, ringVmo, ringAddr, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(ep, 0UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }
        _clientEp[slot] = ep
        _clientRingVmo[slot] = ringVmo
        return SipServiceProtocol.RpcOk
    }

    /// Drains all pending `SVC.KV` requests on client <paramref name="slot"/>.
    /// @param slot Active client slot index (0..3).
    /// @returns True when at least one request was processed.
    private func DrainClient(slot int32) bool {
        let ep = _clientEp[slot]
        let ringAddr = ClientRingVaddr(slot)
        var processed = false
        var op uint32 = 0U
        var fl uint32 = 0U
        var reqId uint64 = 0UL
        var a0 uint64 = 0UL
        var a1 uint64 = 0UL
        var a2 uint64 = 0UL
        var a3 uint64 = 0UL
        var n0 uint64 = 0UL
        var n1 uint64 = 0UL

        while SipServiceProtocol.TryPopRequest(
            ringAddr,
            out op,
            out fl,
            out reqId,
            out a0,
            out a1,
            out a2,
            out a3,
            out n0,
            out n1
        ) {
            processed = true
            var r0 uint64 = 0UL
            var r1 uint64 = 0UL
            var r2 uint64 = 0UL
            var r3 uint64 = 0UL
            var st int32 = SipServiceProtocol.RpcOk

            if op == BpkgProtocol.KvOpQueryInfo {
                r0 = 0x00010000UL
                r1 = if _appFsEp != 0UL && _dataDirIno != 0U {
                    1UL
                } else {
                    0UL
                }
                r2 = _putCount
                r3 = _grantedCaps
            } else if op == BpkgProtocol.KvOpPutRecord {
                st = PersistKvRecord(a0, a1)
                if st == SipServiceProtocol.RpcOk {
                    _putCount = _putCount + 1UL
                    r0 = _putCount
                }
            } else if op == BpkgProtocol.KvOpGetRecord {
                st = ReadKvRecord(out r0, out r1)
            } else if op == BpkgProtocol.KvOpCheckNetConnect {
                st = CheckNetConnectCapability(out r0)
            } else if op == BpkgProtocol.KvOpCheckPkgRootRead {
                st = CheckPkgRootReadOnly(out r0)
            } else if op == BpkgProtocol.KvOpCheckPciLease {
                st = CheckPciDeviceLease(fl, a0, a1, a2, out r0, out r1, out r2, out r3)
            } else if op == BpkgProtocol.KvOpCheckNetLinkAttach {
                st = CheckNetLinkAttach(a0, a1)
            } else if op == BpkgProtocol.KvOpInjectFault && a0 == BpkgProtocol.KvFaultGuardMagic {
                SipAbi.WriteU64(0UL, 0xDEAD564BUL)
            } else {
                st = SipServiceProtocol.RpcErrInvalid
            }

            let _ = SipServiceProtocol.PushResponseAndSignal(ep, ringAddr, st, reqId, r0, r1, r2, r3)
        }
        return processed
    }

    /// Writes a 16-byte key-value pair into `data/kv.bin` inside the service's scoped `/apps/<id>` FS session.
    /// @param key64 64-bit key value.
    /// @param val64 64-bit payload value.
    /// @returns RpcOk on persistence success, or an explicit negative RPC error code.
    private func PersistKvRecord(key64 uint64, val64 uint64) int32 {
        if _appFsEp == 0UL || _dataDirIno == 0U {
            return SipServiceProtocol.RpcErrDenied
        }
        var vmo uint64 = 0UL
        var roGrant uint64 = 0UL
        var mapped uint64 = 0UL
        let roRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(4096UL, out vmo) != 0L || SipAbi.VmoMap(
            0UL,
            vmo,
            ScratchVaddr,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if vmo != 0UL {
                let _ = SipAbi.CapRevoke(vmo, 1UL)
            }
            return SipServiceProtocol.RpcErrNoSpace
        }
        SipAbi.WriteU64(ScratchVaddr + 0x00UL, key64)
        SipAbi.WriteU64(ScratchVaddr + 0x08UL, val64)
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, vmo, ScratchVaddr, 0UL, 4096UL)
        if SipAbi.VmoGrant(vmo, roRights, out roGrant) != 0L ||
            !WriteRingLiteral(AppFsRingBase, "kv.bin") ||
            !SipServiceProtocol.SendHandleBlocking(_appFsEp, roGrant) {
            let _ = SipAbi.CapRevoke(vmo, 1UL)
            return SipServiceProtocol.RpcErrIo
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _appFsEp,
            AppFsRingBase,
            SipServiceProtocol.FsOpWriteFile,
            SipServiceProtocol.FsFlagRingPath,
            NextReqId(),
            uint64(_dataDirIno),
            16UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            6UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        let _ = SipAbi.CapRevoke(vmo, 1UL)
        return st
    }

    /// Reads the 16-byte key-value pair back from `data/kv.bin` inside the service's scoped `/apps/<id>` FS session.
    /// @param outKey Receives persisted 64-bit key.
    /// @param outVal Receives persisted 64-bit value.
    /// @returns RpcOk when read back cleanly, or an explicit negative RPC error code.
    private func ReadKvRecord(out outKey uint64, out outVal uint64) int32 {
        outKey = 0UL
        outVal = 0UL
        if _appFsEp == 0UL || _dataDirIno == 0U {
            return SipServiceProtocol.RpcErrDenied
        }
        if !WriteRingLiteral(AppFsRingBase, "kv.bin") {
            return SipServiceProtocol.RpcErrInvalid
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _appFsEp,
            AppFsRingBase,
            SipServiceProtocol.FsOpReadFileRoVmo,
            SipServiceProtocol.FsFlagRingPath,
            NextReqId(),
            uint64(_dataDirIno),
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            6UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if st != SipServiceProtocol.RpcOk {
            return st
        }
        var roVmo uint64 = 0UL
        if !SipServiceProtocol.RecvHandleBlocking(_appFsEp, out roVmo) || roVmo == 0UL {
            return SipServiceProtocol.RpcErrIo
        }
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, roVmo, ScratchVaddr, 0UL, 4096UL, SipAbi.ProtRead, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(roVmo, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }
        outKey = SipAbi.ReadU64(ScratchVaddr + 0x00UL)
        outVal = SipAbi.ReadU64(ScratchVaddr + 0x08UL)
        let _ = SipAbi.VmoUnmap(0UL, roVmo, ScratchVaddr, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(roVmo, 1UL)
        return SipServiceProtocol.RpcOk
    }

    /// Attempts a brokered `NET.IP` connection through Supervisor's filtered SUP.DIR endpoint to verify capability gating.
    /// @param outAllowed Receives 1UL when Supervisor granted `NET.IP`, or 0UL when denied.
    /// @returns RpcOk when permitted, or `RpcErrDenied` when blocked by Supervisor capability policy.
    private func CheckNetConnectCapability(out outAllowed uint64) int32 {
        outAllowed = 0UL
        var ringVmo uint64 = 0UL
        var serverEp uint64 = 0UL
        var clientEp uint64 = 0UL
        var serverGrant uint64 = 0UL
        var mapped uint64 = 0UL
        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(4096UL, out ringVmo) != 0L || SipAbi.VmoMap(
            0UL,
            ringVmo,
            NetCheckRingBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.ChannelCreate(ringVmo, 16UL, out serverEp, out clientEp) != 0L || SipAbi.VmoGrant(
            ringVmo,
            rwGrant,
            out serverGrant
        ) != 0L {
            if serverEp != 0UL {
                let _ = SipAbi.CapRevoke(serverEp, 0UL)
            }
            if clientEp != 0UL {
                let _ = SipAbi.CapRevoke(clientEp, 0UL)
            }
            if serverGrant != 0UL {
                let _ = SipAbi.CapRevoke(serverGrant, 1UL)
            }
            if ringVmo != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, ringVmo, NetCheckRingBase, 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            }
            return SipServiceProtocol.RpcErrNoSpace
        }
        SipServiceProtocol.InitSessionRing(NetCheckRingBase, 1U)
        if !SipServiceProtocol.SendHandleBlocking(_dirEp, serverEp) || !SipServiceProtocol.SendHandleBlocking(
            _dirEp,
            serverGrant
        ) {
            let _ = SipAbi.CapRevoke(clientEp, 0UL)
            let _ = SipAbi.VmoUnmap(0UL, ringVmo, NetCheckRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _dirEp,
            DirRingBase,
            SipServiceProtocol.DirOpConnect,
            0U,
            NextReqId(),
            InputNetworkProtocol.ServiceTagNetIp,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        let _ = SipAbi.CapRevoke(clientEp, 0UL)
        let _ = SipAbi.VmoUnmap(0UL, ringVmo, NetCheckRingBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(ringVmo, 1UL)
        if st == SipServiceProtocol.RpcOk {
            outAllowed = 1UL
        }
        return st
    }

    /// Opens this package's read-only `/pkgs/<id>/` FS.ROOT session via `DirOpOpenPkgRoot`, verifies `assets/kv-asset.txt` content, and verifies writes are denied.
    /// @param outAllowed Receives 1UL when read-only asset read succeeded and unlink was rejected, or 0UL otherwise.
    /// @returns RpcOk on full verification, or an explicit negative RPC error code.
    private func CheckPkgRootReadOnly(out outAllowed uint64) int32 {
        outAllowed = 0UL
        var ringVmo uint64 = 0UL
        var srvEp uint64 = 0UL
        var cliEp uint64 = 0UL
        var srvGrant uint64 = 0UL
        var mapped uint64 = 0UL
        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(4096UL, out ringVmo) != 0L || SipAbi.VmoMap(
            0UL,
            ringVmo,
            PkgFsRingBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.ChannelCreate(ringVmo, 16UL, out srvEp, out cliEp) != 0L || SipAbi.VmoGrant(
            ringVmo,
            rwGrant,
            out srvGrant
        ) != 0L {
            if srvEp != 0UL {
                let _ = SipAbi.CapRevoke(srvEp, 0UL)
            }
            if cliEp != 0UL {
                let _ = SipAbi.CapRevoke(cliEp, 0UL)
            }
            if srvGrant != 0UL {
                let _ = SipAbi.CapRevoke(srvGrant, 1UL)
            }
            if ringVmo != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, ringVmo, PkgFsRingBase, 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            }
            return SipServiceProtocol.RpcErrNoSpace
        }

        SipServiceProtocol.InitSessionRing(PkgFsRingBase, 1U)
        if !SipServiceProtocol.SendHandleBlocking(_dirEp, srvEp) {
            let _ = SipAbi.CapRevoke(srvEp, 0UL)
            let _ = SipAbi.CapRevoke(srvGrant, 1UL)
            let _ = SipAbi.CapRevoke(cliEp, 0UL)
            let _ = SipAbi.VmoUnmap(0UL, ringVmo, PkgFsRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }
        if !SipServiceProtocol.SendHandleBlocking(_dirEp, srvGrant) {
            let _ = SipAbi.CapRevoke(srvGrant, 1UL)
            let _ = SipAbi.CapRevoke(cliEp, 0UL)
            let _ = SipAbi.VmoUnmap(0UL, ringVmo, PkgFsRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let openSt = SipServiceProtocol.CallSessionBlocking(
            _dirEp,
            DirRingBase,
            BpkgProtocol.DirOpOpenPkgRoot,
            0U,
            NextReqId(),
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
        )
        if openSt != SipServiceProtocol.RpcOk {
            let _ = SipAbi.CapRevoke(cliEp, 0UL)
            let _ = SipAbi.VmoUnmap(0UL, ringVmo, PkgFsRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return openSt
        }

        var finalSt int32 = SipServiceProtocol.RpcErrIo
        if WriteRingLiteral(PkgFsRingBase, "/assets") {
            let luSt = SipServiceProtocol.CallSessionBlocking(
                cliEp,
                PkgFsRingBase,
                SipServiceProtocol.FsOpLookupPath,
                SipServiceProtocol.FsFlagRingPath,
                NextReqId(),
                0UL,
                0UL,
                0UL,
                0UL,
                SipServiceProtocol.RingPathOffset,
                7UL,
                out r0,
                out r1,
                out r2,
                out r3
            )
            if luSt == SipServiceProtocol.RpcOk && r0 != 0UL && WriteRingLiteral(PkgFsRingBase, "kv-asset.txt") {
                let assetsIno = r0
                let rdSt = SipServiceProtocol.CallSessionBlocking(
                    cliEp,
                    PkgFsRingBase,
                    SipServiceProtocol.FsOpReadFileRoVmo,
                    SipServiceProtocol.FsFlagRingPath,
                    NextReqId(),
                    assetsIno,
                    0UL,
                    0UL,
                    0UL,
                    SipServiceProtocol.RingPathOffset,
                    12UL,
                    out r0,
                    out r1,
                    out r2,
                    out r3
                )
                if rdSt == SipServiceProtocol.RpcOk {
                    var roVmo uint64 = 0UL
                    if SipServiceProtocol.RecvHandleBlocking(cliEp, out roVmo) && roVmo != 0UL {
                        var roMapped uint64 = 0UL
                        var headerOk = false
                        if SipAbi.VmoMap(0UL, roVmo, ScratchVaddr, 0UL, 4096UL, SipAbi.ProtRead, out roMapped) == 0L {
                            headerOk = SipAbi.ReadU64(ScratchVaddr) == 0x4B2D746C61736142UL
                            let _ = SipAbi.VmoUnmap(0UL, roVmo, ScratchVaddr, 0UL, 4096UL)
                        }
                        let _ = SipAbi.CapRevoke(roVmo, 1UL)
                        if headerOk && WriteRingLiteral(PkgFsRingBase, "kv-asset.txt") {
                            let ulSt = SipServiceProtocol.CallSessionBlocking(
                                cliEp,
                                PkgFsRingBase,
                                SipServiceProtocol.FsOpUnlink,
                                SipServiceProtocol.FsFlagRingPath,
                                NextReqId(),
                                assetsIno,
                                0UL,
                                0UL,
                                0UL,
                                SipServiceProtocol.RingPathOffset,
                                12UL,
                                out r0,
                                out r1,
                                out r2,
                                out r3
                            )
                            if ulSt == SipServiceProtocol.RpcErrDenied {
                                outAllowed = 1UL
                                finalSt = SipServiceProtocol.RpcOk
                            }
                        }
                    }
                }
            }
        }

        let _ = SipAbi.CapRevoke(cliEp, 0UL)
        let _ = SipAbi.VmoUnmap(0UL, ringVmo, PkgFsRingBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(ringVmo, 1UL)
        return finalSt
    }

    /// Requests a PCIe DeviceCap lease through Supervisor's filtered SUP.DIR endpoint.
    /// @param matchFlags Class matching granularity (`0`=24-bit, `1`=16-bit, `2`=8-bit base class).
    /// @param vidDidFilter Optional packed `(deviceId << 16) | vendorId` filter, or 0.
    /// @param classFilter 24-bit PCI Class/SubClass/ProgIf filter value.
    /// @param retainFlag Non-zero to retain the leased DeviceCap handle until service exit, or 0 to close immediately.
    /// @param outR0 Receives packed `(bdf << 32) | (deviceId << 16) | vendorId`.
    /// @param outR1 Receives packed `(msixCount << 32) | cls24`.
    /// @param outR2 Receives BAR 0 byte length.
    /// @param outR3 Receives BAR 2 byte length.
    /// @returns RpcOk when leased, or an explicit negative RPC error code.
    private func CheckPciDeviceLease(
        matchFlags uint32,
        vidDidFilter uint64,
        classFilter uint64,
        retainFlag uint64,
        out outR0 uint64,
        out outR1 uint64,
        out outR2 uint64,
        out outR3 uint64
    ) int32 {
        outR0 = 0UL
        outR1 = 0UL
        outR2 = 0UL
        outR3 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _dirEp,
            DirRingBase,
            BpkgProtocol.DirOpAcquirePciDevice,
            matchFlags,
            NextReqId(),
            vidDidFilter,
            classFilter,
            0UL,
            0UL,
            0UL,
            0UL,
            out outR0,
            out outR1,
            out outR2,
            out outR3
        )
        if st != SipServiceProtocol.RpcOk {
            return st
        }
        var devCap uint64 = 0UL
        if !SipServiceProtocol.RecvHandleBlocking(_dirEp, out devCap) || devCap == 0UL {
            return SipServiceProtocol.RpcErrIo
        }
        if retainFlag == 0UL {
            let _ = SipAbi.CapRevoke(devCap, 0UL)
        } else {
            if _leasedDevCap != 0UL {
                let _ = SipAbi.CapRevoke(_leasedDevCap, 0UL)
            }
            _leasedDevCap = devCap
        }
        return SipServiceProtocol.RpcOk
    }

    /// Allocates a 128 KB UsbNetRingMagic packet ring and requests external L2 bridge attachment via `DirOpAttachNetLink`.
    /// @param mac48 48-bit Ethernet MAC address packed little-endian.
    /// @param vidDid Packed vendor and device identifier for status reporting.
    /// @returns RpcOk when attached cleanly, or an explicit negative RPC error code.
    private func CheckNetLinkAttach(mac48 uint64, vidDid uint64) int32 {
        CloseExternalNetBridge()
        var ringVmo uint64 = 0UL
        var chanVmo uint64 = 0UL
        var netSideEp uint64 = 0UL
        var drvSideEp uint64 = 0UL
        var netRingGrant uint64 = 0UL
        var mapped uint64 = 0UL
        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(InputNetworkProtocol.UsbNetRingVmoBytes, out ringVmo) != 0L || SipAbi.VmoMap(
            0UL,
            ringVmo,
            ExtNetPacketRingBase,
            0UL,
            InputNetworkProtocol.UsbNetRingVmoBytes,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.VmoCreate(4096UL, out chanVmo) != 0L || SipAbi.ChannelCreate(
            chanVmo,
            16UL,
            out netSideEp,
            out drvSideEp
        ) != 0L ||
            SipAbi.VmoGrant(ringVmo, rwGrant, out netRingGrant) != 0L {
            if netSideEp != 0UL {
                let _ = SipAbi.CapRevoke(netSideEp, 0UL)
            }
            if drvSideEp != 0UL {
                let _ = SipAbi.CapRevoke(drvSideEp, 0UL)
            }
            if netRingGrant != 0UL {
                let _ = SipAbi.CapRevoke(netRingGrant, 1UL)
            }
            if chanVmo != 0UL {
                let _ = SipAbi.CapRevoke(chanVmo, 1UL)
            }
            if ringVmo != 0UL {
                let _ = SipAbi.VmoUnmap(
                    0UL,
                    ringVmo,
                    ExtNetPacketRingBase,
                    0UL,
                    InputNetworkProtocol.UsbNetRingVmoBytes
                )
                let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            }
            return SipServiceProtocol.RpcErrNoSpace
        }

        SipAbi.MemZero(ExtNetPacketRingBase, 4096UL)
        SipAbi.WriteU64(ExtNetPacketRingBase + 0x00UL, InputNetworkProtocol.UsbNetRingMagic)
        SipAbi.MemoryFence()

        if !SipServiceProtocol.SendHandleBlocking(_dirEp, netSideEp) {
            let _ = SipAbi.CapRevoke(netSideEp, 0UL)
            let _ = SipAbi.CapRevoke(netRingGrant, 1UL)
            let _ = SipAbi.CapRevoke(drvSideEp, 0UL)
            let _ = SipAbi.CapRevoke(chanVmo, 1UL)
            let _ = SipAbi.VmoUnmap(0UL, ringVmo, ExtNetPacketRingBase, 0UL, InputNetworkProtocol.UsbNetRingVmoBytes)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }
        if !SipServiceProtocol.SendHandleBlocking(_dirEp, netRingGrant) {
            let _ = SipAbi.CapRevoke(netRingGrant, 1UL)
            let _ = SipAbi.CapRevoke(drvSideEp, 0UL)
            let _ = SipAbi.CapRevoke(chanVmo, 1UL)
            let _ = SipAbi.VmoUnmap(0UL, ringVmo, ExtNetPacketRingBase, 0UL, InputNetworkProtocol.UsbNetRingVmoBytes)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _dirEp,
            DirRingBase,
            BpkgProtocol.DirOpAttachNetLink,
            0U,
            NextReqId(),
            mac48,
            vidDid,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if st != SipServiceProtocol.RpcOk {
            let _ = SipAbi.CapRevoke(drvSideEp, 0UL)
            let _ = SipAbi.CapRevoke(chanVmo, 1UL)
            let _ = SipAbi.VmoUnmap(0UL, ringVmo, ExtNetPacketRingBase, 0UL, InputNetworkProtocol.UsbNetRingVmoBytes)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return st
        }

        _extNetDrvEp = drvSideEp
        _extNetChanVmo = chanVmo
        _extNetRingVmo = ringVmo
        return SipServiceProtocol.RpcOk
    }

    /// Automatically exercises package-root read, PCIe DeviceCap leasing, and external L2 net-bridge attachment after signaling ready when granted driver capabilities.
    private func AutoBootstrapDriverHooks() void {
        var pkgOk uint64 = 0UL
        let pkgSt = CheckPkgRootReadOnly(out pkgOk)

        var pciSt int32 = SipServiceProtocol.RpcErrDenied
        var d0 uint64 = 0UL
        var d1 uint64 = 0UL
        var d2 uint64 = 0UL
        var d3 uint64 = 0UL
        if (_grantedCaps & uint64(BpkgProtocol.CapPciComms)) != 0UL {
            pciSt = CheckPciDeviceLease(0U, 0UL, 0x078000UL, 1UL, out d0, out d1, out d2, out d3)
        }

        var netSt int32 = SipServiceProtocol.RpcErrDenied
        if (_grantedCaps & uint64(BpkgProtocol.CapPciNetwork)) != 0UL {
            netSt = CheckNetLinkAttach(0x175ABA005452UL, 0x10431AF4UL)
        }

        if pkgSt == SipServiceProtocol.RpcOk &&
            pkgOk == 1UL &&
            pciSt == SipServiceProtocol.RpcOk &&
            (d0 & 0xFFFFUL) == 0x1AF4UL &&
            netSt == SipServiceProtocol.RpcOk {
            let _ = PersistHookProofFile()
        }
    }

    /// Writes a deterministic ASCII marker into `data/hooks.txt` inside the scoped `/apps/<id>` session once all three driver hooks succeed live.
    /// @returns RpcOk on persistence success, or an explicit negative RPC error code.
    private func PersistHookProofFile() int32 {
        if _appFsEp == 0UL || _dataDirIno == 0U {
            return SipServiceProtocol.RpcErrDenied
        }
        let proof = "DRVHOOKS_OK_0780_EXTBRIDGE\n"
        var vmo uint64 = 0UL
        var roGrant uint64 = 0UL
        var mapped uint64 = 0UL
        let roRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(4096UL, out vmo) != 0L || SipAbi.VmoMap(
            0UL,
            vmo,
            ScratchVaddr,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if vmo != 0UL {
                let _ = SipAbi.CapRevoke(vmo, 1UL)
            }
            return SipServiceProtocol.RpcErrNoSpace
        }
        var i int32 = 0
        while i < proof.Length {
            SipAbi.WriteU8(ScratchVaddr + uint64(i), uint8(proof[i]))
            i = i + 1
        }
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, vmo, ScratchVaddr, 0UL, 4096UL)
        if SipAbi.VmoGrant(vmo, roRights, out roGrant) != 0L ||
            !WriteRingLiteral(AppFsRingBase, "hooks.txt") ||
            !SipServiceProtocol
            .SendHandleBlocking(_appFsEp, roGrant) {
            if roGrant != 0UL {
                let _ = SipAbi.CapRevoke(roGrant, 1UL)
            }
            let _ = SipAbi.CapRevoke(vmo, 1UL)
            return SipServiceProtocol.RpcErrIo
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _appFsEp,
            AppFsRingBase,
            SipServiceProtocol.FsOpWriteFile,
            SipServiceProtocol.FsFlagRingPath,
            NextReqId(),
            uint64(_dataDirIno),
            uint64(proof.Length),
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            9UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        let _ = SipAbi.CapRevoke(vmo, 1UL)
        return st
    }

    /// Releases any retained external L2 network bridge channel endpoint and mapped 128 KB packet-ring VMO.
    private func CloseExternalNetBridge() void {
        if _extNetDrvEp != 0UL {
            let _ = SipAbi.CapRevoke(_extNetDrvEp, 0UL)
            _extNetDrvEp = 0UL
        }
        if _extNetChanVmo != 0UL {
            let _ = SipAbi.CapRevoke(_extNetChanVmo, 1UL)
            _extNetChanVmo = 0UL
        }
        if _extNetRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(
                0UL,
                _extNetRingVmo,
                ExtNetPacketRingBase,
                0UL,
                InputNetworkProtocol.UsbNetRingVmoBytes
            )
            let _ = SipAbi.CapRevoke(_extNetRingVmo, 1UL)
            _extNetRingVmo = 0UL
        }
    }

    /// Resolves `/data` inside the service's scoped `/apps/<id>` FS.ROOT session.
    /// @returns Inode of `/apps/<id>/data`, or 0 on error.
    private func ResolveDataDirInode() uint32 {
        if !WriteRingLiteral(AppFsRingBase, "/data") {
            return 0U
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _appFsEp,
            AppFsRingBase,
            SipServiceProtocol.FsOpLookupPath,
            SipServiceProtocol.FsFlagRingPath,
            NextReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            5UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if st != SipServiceProtocol.RpcOk {
            return 0U
        }
        return uint32(r0)
    }

    /// Writes an ASCII literal into a session ring's upper path slot (`+0x840`).
    /// @param ringAddr Mapped 4 KB session ring base address.
    /// @param lit ASCII string literal.
    /// @returns True when written cleanly.
    private func WriteRingLiteral(ringAddr uint64, lit string) bool {
        var i int32 = 0
        while i < lit.Length {
            SipAbi.WriteU8(ringAddr + SipServiceProtocol.RingPathOffset + uint64(i), uint8(lit[i]))
            i = i + 1
        }
        SipAbi.MemoryFence()
        return true
    }

    /// Closes one client slot's channel endpoint and unmaps its 4 KB session ring VMO.
    /// @param slot Client slot index (0..3).
    private func CloseClientSlot(slot int32) void {
        if _clientEp[slot] != 0UL {
            let _ = SipAbi.CapRevoke(_clientEp[slot], 0UL)
            _clientEp[slot] = 0UL
        }
        if _clientRingVmo[slot] != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _clientRingVmo[slot], ClientRingVaddr(slot), 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_clientRingVmo[slot], 1UL)
            _clientRingVmo[slot] = 0UL
        }
    }

    /// Releases all client sessions, FS/DIR handles, and mapped ring VMOs before clean service exit.
    /// @param ctrlRingVmo Supervisor control ring VMO handle.
    /// @param dirRingVmo Filtered SUP.DIR ring VMO handle.
    /// @param appFsRingVmo Scoped app FS ring VMO handle, or 0.
    /// @param waitVmo WaitSet handle-array VMO handle, or 0.
    private func CleanupAndExit(ctrlRingVmo uint64, dirRingVmo uint64, appFsRingVmo uint64, waitVmo uint64) void {
        CloseExternalNetBridge()
        if _leasedDevCap != 0UL {
            let _ = SipAbi.CapRevoke(_leasedDevCap, 0UL)
            _leasedDevCap = 0UL
        }
        var c int32 = 0
        while c < MaxClients {
            CloseClientSlot(c)
            c = c + 1
        }
        if _appFsEp != 0UL {
            let _ = SipAbi.CapRevoke(_appFsEp, 0UL)
            _appFsEp = 0UL
        }
        if appFsRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, appFsRingVmo, AppFsRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(appFsRingVmo, 1UL)
        }
        if _dirEp != 0UL {
            let _ = SipAbi.CapRevoke(_dirEp, 0UL)
            _dirEp = 0UL
        }
        if dirRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, dirRingVmo, DirRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(dirRingVmo, 1UL)
        }
        if waitVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, waitVmo, WaitArrayBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(waitVmo, 1UL)
        }
        if ctrlRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, ctrlRingVmo, CtrlRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(ctrlRingVmo, 1UL)
        }
    }

    /// Returns the mapped virtual base address for client session ring <paramref name="slot"/>.
    /// @param slot Client slot index (0..3).
    /// @returns 4 KB-aligned virtual base address.
    private func ClientRingVaddr(slot int32) uint64 -> ClientRingsBase + (uint64(slot) * 4096UL)

    /// Allocates the next monotonic outbound RPC request identifier.
    /// @returns Non-zero 64-bit request ID.
    private func NextReqId() uint64 {
        let id = _reqId
        _reqId = _reqId + 1UL
        return id
    }
}
