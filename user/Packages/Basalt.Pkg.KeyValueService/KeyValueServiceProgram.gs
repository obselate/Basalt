package Basalt.Pkg.KeyValueService

import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Sample dual-architecture Ring-3 G# NativeAOT `.bpkg` service (`SVC.KV`) demonstrating scoped `/apps/<id>` storage, Supervisor capability filtering, and live crash respawn from BasaltFS v2.
public shared class KeyValueServiceProgram {
    /// Virtual base address for the 4 KiB Supervisor control session ring.
    private const CtrlRingBase uint64 = 0x0000008003000000UL

    /// Virtual base address for the 4 KiB filtered SUP.DIR session ring.
    private const DirRingBase uint64 = 0x0000008003010000UL

    /// Virtual base address for the 4 KiB scoped `/apps/<id>` FS.ROOT session ring.
    private const AppFsRingBase uint64 = 0x0000008003020000UL

    /// Virtual base address for the 4 KiB WaitSetWait handle-array VMO.
    private const WaitArrayBase uint64 = 0x0000008003030000UL

    /// Virtual base address for temporary 4 KiB file read/write scratch VMO mappings.
    private const ScratchVaddr uint64 = 0x0000008003040000UL

    /// Virtual base address for temporary ephemeral NET.IP connection check ring.
    private const NetCheckRingBase uint64 = 0x0000008003050000UL

    /// Virtual base address for up to 4 concurrent client session rings (4 KiB each).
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

    /// Accepts one brokered client session endpoint and 4 KiB ring VMO grant from Supervisor.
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
    /// @param ringAddr Mapped 4 KiB session ring base address.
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

    /// Closes one client slot's channel endpoint and unmaps its 4 KiB session ring VMO.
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
    /// @returns 4 KiB-aligned virtual base address.
    private func ClientRingVaddr(slot int32) uint64 -> ClientRingsBase + (uint64(slot) * 4096UL)

    /// Allocates the next monotonic outbound RPC request identifier.
    /// @returns Non-zero 64-bit request ID.
    private func NextReqId() uint64 {
        let id = _reqId
        _reqId = _reqId + 1UL
        return id
    }
}
