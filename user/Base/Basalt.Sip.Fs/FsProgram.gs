package Basalt.Sip.Fs

import Basalt.Sip.Common
import Basalt.Sip.Heap
import System.Runtime.InteropServices

/// Ring-3 G# BasaltFS v1 filesystem service multiplexing up to 15 client sessions over zero-copy VMO rings and BLK.NVME.
public shared class FsProgram {
    /// Virtual base address for the 4 KiB Supervisor control session ring.
    private const CtrlRingBase uint64 = 0x0000008003000000UL

    /// Virtual base address for the 4 KiB Supervisor capability directory ring.
    private const DirRingBase uint64 = 0x0000008003010000UL

    /// Virtual base address for the 4 KiB WaitSetWait handle-array VMO.
    private const WaitArrayVaddr uint64 = 0x0000008003020000UL

    /// Virtual base address for mapped client 4 KiB filesystem session rings.
    private const ClientRingBase uint64 = 0x0000008003200000UL

    /// Maximum concurrent filesystem client sessions supported.
    private const MaxClients int32 = 15

    /// Primary SIP entry point invoked by SipStart with the Supervisor bootstrap control channel in slot 0.
    /// @param childBootEp Packed Supervisor control channel endpoint handle.
    /// @param reserved Unused secondary entry argument.
    @UnmanagedCallersOnly(EntryPoint: "SipMain")
    public func Main(childBootEp uint64, reserved uint64) void {
        let _ = reserved
        var ctrlRingVmo uint64 = 0UL
        var dirEp uint64 = 0UL
        var dirRingVmo uint64 = 0UL
        if !SipServiceProtocol.RecvHandleBlocking(childBootEp, out ctrlRingVmo) ||
            !SipServiceProtocol.RecvHandleBlocking(childBootEp, out dirEp) || !SipServiceProtocol.RecvHandleBlocking(
            childBootEp,
            out dirRingVmo
        ) {
            let _ = SipAbi.RingSignal(childBootEp)
            return
        }

        var mapped uint64 = 0UL
        var waitVmo uint64 = 0UL
        if SipAbi.VmoMap(0UL, ctrlRingVmo, CtrlRingBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
            SipAbi.VmoMap(0UL, dirRingVmo, DirRingBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
            SipAbi.VmoCreate(4096UL, out waitVmo) != 0L || SipAbi.VmoMap(
            0UL,
            waitVmo,
            WaitArrayVaddr,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            CleanupBootstrap(childBootEp, ctrlRingVmo, dirEp, dirRingVmo, waitVmo, 0xDEAD3F01UL)
            return
        }

        SipAbi.MemoryFence()
        let preferredBackendTag = SipAbi.ReadU64(CtrlRingBase + 0x38UL)
        let volume = BasaltFsVolume(dirEp, DirRingBase, preferredBackendTag)
        if !volume.InitializeAndMount() {
            volume.Shutdown()
            SipHeap.Release(volume)
            CleanupBootstrap(childBootEp, ctrlRingVmo, dirEp, dirRingVmo, waitVmo, 0xDEAD3F02UL)
            return
        }

        var totalBlks uint64 = 0UL
        var usedBlks uint64 = 0UL
        var liveInodes uint64 = 0UL
        var gen uint64 = 0UL
        volume.StatVolume(out totalBlks, out usedBlks, out liveInodes, out gen)

        SipServiceProtocol.InitSessionRing(CtrlRingBase, 1U)
        SipAbi.WriteU64(CtrlRingBase + 0x20UL, 1UL)
        SipAbi.WriteU64(CtrlRingBase + 0x28UL, totalBlks)
        SipAbi.WriteU64(CtrlRingBase + 0x30UL, gen)
        SipAbi.MemoryFence()
        let _ = SipAbi.RingSignal(childBootEp)

        let clientEp = [15]uint64{}
        let clientRingVmo = [15]uint64{}

        var running = true
        while running {
            var didWork = false
            var opCode uint32 = 0U
            var flags uint32 = 0U
            var reqId uint64 = 0UL
            var arg0 uint64 = 0UL
            var arg1 uint64 = 0UL
            var arg2 uint64 = 0UL
            var arg3 uint64 = 0UL
            var name0 uint64 = 0UL
            var name1 uint64 = 0UL

            while SipServiceProtocol.TryPopRequest(
                CtrlRingBase,
                out opCode,
                out flags,
                out reqId,
                out arg0,
                out arg1,
                out arg2,
                out arg3,
                out name0,
                out name1
            ) {
                didWork = true
                if opCode == SipServiceProtocol.CtrlOpAcceptClient {
                    let st = AcceptClient(childBootEp, clientEp, clientRingVmo)
                    let _ = SipServiceProtocol.PushResponseAndSignal(
                        childBootEp,
                        CtrlRingBase,
                        st,
                        reqId,
                        0UL,
                        0UL,
                        0UL,
                        0UL
                    )
                } else if opCode == SipServiceProtocol.CtrlOpShutdown {
                    let _ = SipServiceProtocol.PushResponseAndSignal(
                        childBootEp,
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
                        childBootEp,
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

            var s int32 = 0
            while s < MaxClients {
                if clientEp[s] != 0UL {
                    if SipAbi.FastChannelPoll(clientEp[s]) == -10L {
                        CloseClient(s, clientEp, clientRingVmo)
                        didWork = true
                    } else {
                        let ringAddr = ClientRingBase + (uint64(s) * 4096UL)
                        while SipServiceProtocol.TryPopRequest(
                            ringAddr,
                            out opCode,
                            out flags,
                            out reqId,
                            out arg0,
                            out arg1,
                            out arg2,
                            out arg3,
                            out name0,
                            out name1
                        ) {
                            didWork = true
                            var r0 uint64 = 0UL
                            var r1 uint64 = 0UL
                            var r2 uint64 = 0UL
                            var r3 uint64 = 0UL
                            let st = DispatchFsOp(
                                volume,
                                clientEp[s],
                                opCode,
                                arg0,
                                arg1,
                                name0,
                                name1,
                                out r0,
                                out r1,
                                out r2,
                                out r3
                            )
                            let _ = SipServiceProtocol.PushResponseAndSignal(
                                clientEp[s],
                                ringAddr,
                                st,
                                reqId,
                                r0,
                                r1,
                                r2,
                                r3
                            )
                        }
                    }
                }
                s = s + 1
            }

            if !didWork {
                if SipAbi.FastChannelPoll(childBootEp) == -10L {
                    break
                }
                var waitCount uint64 = 0UL
                SipAbi.WriteU64(WaitArrayVaddr + (waitCount * 8UL), childBootEp)
                waitCount = waitCount + 1UL
                s = 0
                while s < MaxClients {
                    if clientEp[s] != 0UL {
                        SipAbi.WriteU64(WaitArrayVaddr + (waitCount * 8UL), clientEp[s])
                        waitCount = waitCount + 1UL
                    }
                    s = s + 1
                }
                SipAbi.MemoryFence()
                var waitIdx uint64 = 0UL
                let wSt = SipAbi.WaitSetWait(waitVmo, 0UL, waitCount, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx)
                if wSt == -10L {
                    if SipAbi.FastChannelPoll(childBootEp) == -10L {
                        break
                    }
                    s = 0
                    while s < MaxClients {
                        if clientEp[s] != 0UL && SipAbi.FastChannelPoll(clientEp[s]) == -10L {
                            CloseClient(s, clientEp, clientRingVmo)
                        }
                        s = s + 1
                    }
                } else if wSt != 0L {
                    break
                }
            }
        }

        var c int32 = 0
        while c < MaxClients {
            if clientEp[c] != 0UL {
                CloseClient(c, clientEp, clientRingVmo)
            }
            c = c + 1
        }
        volume.Shutdown()
        SipHeap.Release(volume)
        CleanupBootstrap(0UL, ctrlRingVmo, dirEp, dirRingVmo, waitVmo, 0UL)
    }

    /// Dispatches one BasaltFS v1 client RPC against <paramref name="volume"/>.
    /// @param volume Mounted BasaltFS v1 volume manager instance.
    /// @param ep Client session channel endpoint handle for handle transfers.
    /// @param opCode Filesystem operation code.
    /// @param arg0 First request argument word.
    /// @param arg1 Second request argument word.
    /// @param name0 First 8-byte inline ASCII name chunk.
    /// @param name1 Second 8-byte inline ASCII name chunk.
    /// @param outR0 Receives response Res0.
    /// @param outR1 Receives response Res1.
    /// @param outR2 Receives response Res2.
    /// @param outR3 Receives response Res3.
    /// @returns Signed RPC status code.
    private func DispatchFsOp(
        volume BasaltFsVolume,
        ep uint64,
        opCode uint32,
        arg0 uint64,
        arg1 uint64,
        name0 uint64,
        name1 uint64,
        out outR0 uint64,
        out outR1 uint64,
        out outR2 uint64,
        out outR3 uint64
    ) int32 {
        outR0 = 0UL
        outR1 = 0UL
        outR2 = 0UL
        outR3 = 0UL

        if opCode == SipServiceProtocol.FsOpStatVolume {
            volume.StatVolume(out outR0, out outR1, out outR2, out outR3)
            return SipServiceProtocol.RpcOk
        }
        if opCode == SipServiceProtocol.FsOpMkdir {
            return volume.MakeDirectory(uint32(arg0), name0, name1, out outR0, out outR1)
        }
        if opCode == SipServiceProtocol.FsOpWriteFile {
            var srcGrant uint64 = 0UL
            if !SipServiceProtocol.RecvHandleBlocking(ep, out srcGrant) {
                return SipServiceProtocol.RpcErrInvalid
            }
            return volume.WriteFileFromVmo(uint32(arg0), arg1, name0, name1, srcGrant, out outR0, out outR1, out outR2)
        }
        if opCode == SipServiceProtocol.FsOpReadFileRoVmo {
            var roGrant uint64 = 0UL
            let st = volume.OpenFileReadOnlyVmo(
                uint32(arg0),
                name0,
                name1,
                out roGrant,
                out outR0,
                out outR1,
                out outR2
            )
            if st != SipServiceProtocol.RpcOk {
                return st
            }
            if !SipServiceProtocol.SendHandleBlocking(ep, roGrant) {
                let _ = SipAbi.CapRevoke(roGrant, 1UL)
                return SipServiceProtocol.RpcErrIo
            }
            return SipServiceProtocol.RpcOk
        }
        if opCode == SipServiceProtocol.FsOpListDir {
            var outGrant uint64 = 0UL
            if !SipServiceProtocol.RecvHandleBlocking(ep, out outGrant) {
                return SipServiceProtocol.RpcErrInvalid
            }
            return volume.ListDirectory(uint32(arg0), outGrant, out outR0)
        }
        if opCode == SipServiceProtocol.FsOpRemountFromDisk {
            let st = volume.RemountFromDisk()
            if st == SipServiceProtocol.RpcOk {
                volume.StatVolume(out outR0, out outR1, out outR2, out outR3)
            }
            return st
        }
        if opCode == SipServiceProtocol.FsOpUnlink {
            return volume.UnlinkFile(uint32(arg0), name0, name1, out outR0, out outR1)
        }
        if opCode == SipServiceProtocol.FsOpRmdir {
            return volume.RemoveDirectory(uint32(arg0), name0, name1, out outR0, out outR1)
        }
        if opCode == SipServiceProtocol.FsOpRename {
            return volume.RenameEntry(uint32(arg0), uint32(arg1), name0, name1, out outR0)
        }
        if opCode == SipServiceProtocol.FsOpFormatVolume {
            let st = volume.FormatVolume(arg0)
            if st == SipServiceProtocol.RpcOk {
                volume.StatVolume(out outR0, out outR1, out outR2, out outR3)
            }
            return st
        }
        if opCode == SipServiceProtocol.FsOpQueryBackend {
            volume.QueryBackend(out outR0, out outR1, out outR2, out outR3)
            return SipServiceProtocol.RpcOk
        }
        return SipServiceProtocol.RpcErrInvalid
    }

    /// Receives a linearly transferred client FS session endpoint and ring VMO grant into a free slot.
    /// @param ctrlEp Supervisor control channel endpoint handle.
    /// @param clientEp Active client endpoint table.
    /// @param clientRingVmo Active client ring VMO grant table.
    /// @returns RpcOk on success, or an explicit negative RPC error code.
    private func AcceptClient(ctrlEp uint64, clientEp[]uint64, clientRingVmo[]uint64) int32 {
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
            if clientEp[i] == 0UL {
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

        let targetAddr = ClientRingBase + (uint64(slot) * 4096UL)
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, ringVmo, targetAddr, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(ep, 0UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return SipServiceProtocol.RpcErrIo
        }

        clientEp[slot] = ep
        clientRingVmo[slot] = ringVmo
        return SipServiceProtocol.RpcOk
    }

    /// Unmaps and closes one disconnected client session slot.
    /// @param slot Zero-based client session slot index.
    /// @param clientEp Active client endpoint table.
    /// @param clientRingVmo Active client ring VMO grant table.
    private func CloseClient(slot int32, clientEp[]uint64, clientRingVmo[]uint64) void {
        let ringAddr = ClientRingBase + (uint64(slot) * 4096UL)
        if clientRingVmo[slot] != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, clientRingVmo[slot], ringAddr, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(clientRingVmo[slot], 1UL)
            clientRingVmo[slot] = 0UL
        }
        if clientEp[slot] != 0UL {
            let _ = SipAbi.CapRevoke(clientEp[slot], 0UL)
            clientEp[slot] = 0UL
        }
    }

    /// Releases bootstrap mappings and handles cleanly, optionally reporting a startup error code.
    /// @param failEp Non-zero control endpoint to signal on startup failure, or 0 on orderly shutdown.
    /// @param ctrlRingVmo Derived control ring VMO handle.
    /// @param dirEp Supervisor directory channel endpoint handle.
    /// @param dirRingVmo Derived directory ring VMO handle.
    /// @param waitVmo 4 KiB WaitSetWait handle-array VMO handle.
    /// @param failCode Failure code written to CtrlRingBase + 0x20 when <paramref name="failEp"/> is non-zero.
    private func CleanupBootstrap(
        failEp uint64,
        ctrlRingVmo uint64,
        dirEp uint64,
        dirRingVmo uint64,
        waitVmo uint64,
        failCode uint64
    ) void {
        if failEp != 0UL {
            SipAbi.WriteU64(CtrlRingBase + 0x20UL, failCode)
            SipAbi.MemoryFence()
            let _ = SipAbi.RingSignal(failEp)
        }
        if waitVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, waitVmo, WaitArrayVaddr, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(waitVmo, 1UL)
        }
        if dirRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, dirRingVmo, DirRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(dirRingVmo, 1UL)
        }
        if dirEp != 0UL {
            let _ = SipAbi.CapRevoke(dirEp, 0UL)
        }
        if ctrlRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, ctrlRingVmo, CtrlRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(ctrlRingVmo, 1UL)
        }
    }
}
