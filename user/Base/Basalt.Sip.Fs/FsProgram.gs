package Basalt.Sip.Fs

import Basalt.Sip.Common
import Basalt.Sip.Heap
import System.Runtime.InteropServices

/// Ring-3 G# BasaltFS v2 filesystem service multiplexing up to 32 capability-scoped client sessions over zero-copy VMO rings and BLK.*.
public shared class FsProgram {
    /// Virtual base address for the 4 KB Supervisor control session ring.
    private const CtrlRingBase uint64 = 0x0000008003000000UL

    /// Virtual base address for the 4 KB Supervisor capability directory ring.
    private const DirRingBase uint64 = 0x0000008003010000UL

    /// Virtual base address for the 4 KB WaitSetWait handle-array VMO.
    private const WaitArrayVaddr uint64 = 0x0000008003020000UL

    /// Virtual base address for mapped client 4 KB filesystem session rings (32 slots = 128 KB).
    private const ClientRingBase uint64 = 0x0000008003200000UL

    /// Maximum concurrent filesystem client sessions supported (including capability-scoped subtree sessions).
    private const MaxClients int32 = 32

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
        let tscHz = SipAbi.ReadU64(CtrlRingBase + 0x40UL)
        UtcWallClock.InitializeFromPlatformExt(CtrlRingBase + SipServiceProtocol.PlatformExtCtrlRingOffset, tscHz)
        let volume = BasaltFsVolume(dirEp, DirRingBase, preferredBackendTag)
        let mounts = VolumeMountTable(dirEp, DirRingBase)
        if !volume.InitializeAndMount() || !mounts.Initialize() {
            mounts.ShutdownAll()
            SipHeap.Release(mounts)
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

        let clientEp = [32]uint64{}
        let clientRingVmo = [32]uint64{}
        let clientRootInode = [32]uint32{}
        let clientRights = [32]uint32{}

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
                    let st = AcceptClient(
                        childBootEp,
                        BasaltFsVolume.InodeRoot,
                        SipServiceProtocol.FsSessionRightsAll,
                        clientEp,
                        clientRingVmo,
                        clientRootInode,
                        clientRights
                    )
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
                    if IsClientClosed(clientEp[s]) {
                        volume.OnClientDisconnected(s)
                        mounts.OnClientDisconnected(s)
                        CloseClient(s, clientEp, clientRingVmo, clientRootInode, clientRights)
                        didWork = true
                    } else {
                        let ringAddr = ClientRingBase + (uint64(s) * 4096UL)
                        var reqCount uint32 = 0U
                        while reqCount < 64U && SipServiceProtocol.TryPopRequest(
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
                            reqCount = reqCount + 1U
                            didWork = true
                            var r0 uint64 = 0UL
                            var r1 uint64 = 0UL
                            var r2 uint64 = 0UL
                            var r3 uint64 = 0UL
                            let st = DispatchFsOp(
                                volume,
                                mounts,
                                s,
                                clientEp,
                                clientRingVmo,
                                clientRootInode,
                                clientRights,
                                ringAddr,
                                opCode,
                                flags,
                                arg0,
                                arg1,
                                arg2,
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
                        if clientEp[s] != 0UL && IsClientClosed(clientEp[s]) {
                            volume.OnClientDisconnected(s)
                            mounts.OnClientDisconnected(s)
                            CloseClient(s, clientEp, clientRingVmo, clientRootInode, clientRights)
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
                CloseClient(c, clientEp, clientRingVmo, clientRootInode, clientRights)
            }
            c = c + 1
        }
        SipHeap.Release(clientEp)
        SipHeap.Release(clientRingVmo)
        SipHeap.Release(clientRootInode)
        SipHeap.Release(clientRights)
        mounts.ShutdownAll()
        SipHeap.Release(mounts)
        volume.Shutdown()
        SipHeap.Release(volume)
        CleanupBootstrap(0UL, ctrlRingVmo, dirEp, dirRingVmo, waitVmo, 0UL)
    }

    /// Dispatches one BasaltFS v2 client RPC while strictly enforcing the caller session's subtree root inode, multi-volume routing, and capability rights mask.
    /// @param volume Mounted root BasaltFS v2 volume manager.
    /// @param mounts Active multi-volume mount table for `/volumes/<label>`.
    /// @param slot Caller client session slot index (0..31).
    /// @param clientEp Active client endpoint handle table.
    /// @param clientRingVmo Active client ring VMO table.
    /// @param clientRootInode Per-session locked subtree root directory inode table.
    /// @param clientRights Per-session capability rights bitmask table.
    /// @param ringAddr Mapped 4 KB virtual base address of the caller's session ring.
    /// @param opCode Filesystem operation code.
    /// @param flags Request flags bitmask.
    /// @param arg0 First request argument word.
    /// @param arg1 Second request argument word.
    /// @param arg2 Third request argument word.
    /// @param name0 Inline chunk 0 or ring path byte offset.
    /// @param name1 Inline chunk 1 or ring path byte length.
    /// @param outR0 Receives response Res0.
    /// @param outR1 Receives response Res1.
    /// @param outR2 Receives response Res2.
    /// @param outR3 Receives response Res3.
    /// @returns Signed RPC status code.
    private func DispatchFsOp(
        volume BasaltFsVolume,
        mounts VolumeMountTable,
        slot int32,
        clientEp[]uint64,
        clientRingVmo[]uint64,
        clientRootInode[]uint32,
        clientRights[]uint32,
        ringAddr uint64,
        opCode uint32,
        flags uint32,
        arg0 uint64,
        arg1 uint64,
        arg2 uint64,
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

        let ep = clientEp[slot]
        let rootIno = clientRootInode[slot]
        let rights = clientRights[slot]
        let canRead = (rights & SipServiceProtocol.FsSessionRightRead) != 0U
        let canWrite = (rights & SipServiceProtocol.FsSessionRightWrite) != 0U
        let isAdmin = (rights & SipServiceProtocol.FsSessionRightAdmin) != 0U
        let isAdminRoot = isAdmin && rootIno == BasaltFsVolume.InodeRoot

        if opCode == SipServiceProtocol.FsOpMountVolume {
            return mounts.HandleMountVolume(
                ep,
                ringAddr,
                isAdminRoot,
                flags,
                arg0,
                arg1,
                arg2,
                name0,
                name1,
                out outR0,
                out outR1
            )
        }
        if opCode == SipServiceProtocol.FsOpUnmountVolume {
            ReapClosedClients(volume, mounts, slot, clientEp, clientRingVmo, clientRootInode, clientRights)
            return mounts.HandleUnmountVolume(
                ringAddr,
                isAdminRoot,
                flags,
                name0,
                name1,
                clientEp,
                clientRootInode,
                MaxClients
            )
        }
        if opCode == SipServiceProtocol.FsOpListMounts {
            var outGrant uint64 = 0UL
            if !SipServiceProtocol.TryRecvHandleNonBlocking(ep, out outGrant) {
                return SipServiceProtocol.RpcErrInvalid
            }
            if !canRead {
                let _ = SipAbi.CapRevoke(outGrant, 1UL)
                return SipServiceProtocol.RpcErrDenied
            }
            return mounts.HandleListMounts(outGrant, out outR0)
        }

        if opCode == SipServiceProtocol.FsOpStatVolume {
            if !canRead {
                return SipServiceProtocol.RpcErrDenied
            }
            volume.StatVolume(out outR0, out outR1, out outR2, out outR3)
            return SipServiceProtocol.RpcOk
        }
        if opCode == SipServiceProtocol.FsOpQueryBackend {
            if !canRead {
                return SipServiceProtocol.RpcErrDenied
            }
            volume.QueryBackend(out outR0, out outR1, out outR2, out outR3)
            return SipServiceProtocol.RpcOk
        }
        if opCode == SipServiceProtocol.FsOpOpenScopedSession {
            let targetDir = uint32(arg0)
            let reqRights = uint32(arg1)
            var newEp uint64 = 0UL
            var newRing uint64 = 0UL
            if !SipServiceProtocol.TryRecvHandleNonBlocking(ep, out newEp) ||
                !SipServiceProtocol
                .TryRecvHandleNonBlocking(ep, out newRing) {
                if newEp != 0UL {
                    let _ = SipAbi.CapRevoke(newEp, 0UL)
                }
                if newRing != 0UL {
                    let _ = SipAbi.CapRevoke(newRing, 1UL)
                }
                return SipServiceProtocol.RpcErrInvalid
            }
            let validTarget = if SipServiceProtocol.IsMountedInode(targetDir) {
                mounts.IsLiveMountedDirectoryInSubtree(targetDir, rootIno)
            } else {
                !SipServiceProtocol.IsMountedInode(rootIno) && volume.IsLiveDirectoryInSubtree(targetDir, rootIno)
            }
            if reqRights == 0U || (reqRights & (rights ^ 0xFFFFFFFFU)) != 0U || !validTarget {
                let _ = SipAbi.CapRevoke(newEp, 0UL)
                let _ = SipAbi.CapRevoke(newRing, 1UL)
                return SipServiceProtocol.RpcErrDenied
            }
            return InstallAcceptedClient(
                newEp,
                newRing,
                targetDir,
                reqRights,
                clientEp,
                clientRingVmo,
                clientRootInode,
                clientRights
            )
        }
        if opCode == SipServiceProtocol.FsOpLookupPath {
            if !canRead {
                return SipServiceProtocol.RpcErrDenied
            }
            var handled = false
            var mountSt int32 = SipServiceProtocol.RpcOk
            mounts.TryRouteLookupPath(
                rootIno,
                uint32(arg0),
                flags,
                ringAddr,
                name0,
                name1,
                out handled,
                out mountSt,
                out outR0,
                out outR1,
                out outR2,
                out outR3
            )
            if handled {
                return mountSt
            }
            return volume.LookupPath(
                rootIno,
                uint32(arg0),
                flags,
                ringAddr,
                name0,
                name1,
                out outR0,
                out outR1,
                out outR2,
                out outR3
            )
        }

        if (opCode == SipServiceProtocol.FsOpWriteStreamChunk || opCode == SipServiceProtocol.FsOpCommitWriteStream) &&
            (arg0 >> 16) != 0UL {
            return mounts.DispatchMountedStreamOp(
                slot,
                ep,
                canWrite,
                opCode,
                arg0,
                arg1,
                out outR0,
                out outR1,
                out outR2
            )
        }

        let isListOp = opCode == SipServiceProtocol.FsOpListDir || opCode == SipServiceProtocol.FsOpListDirUtf8
        let targetIno0 = if isListOp && arg0 == 0UL {
            rootIno
        } else {
            uint32(arg0)
        }
        if opCode == SipServiceProtocol.FsOpRename {
            let srcMnt = SipServiceProtocol.IsMountedInode(uint32(arg0))
            let dstMnt = SipServiceProtocol.IsMountedInode(uint32(arg1))
            if srcMnt != dstMnt {
                return SipServiceProtocol.RpcErrInvalid
            }
        }
        if IsInodeAddressedOp(opCode) && SipServiceProtocol.IsMountedInode(targetIno0) {
            return mounts.DispatchMountedInodeOp(
                slot,
                ep,
                rootIno,
                canRead,
                canWrite,
                ringAddr,
                opCode,
                flags,
                uint64(targetIno0),
                arg1,
                arg2,
                name0,
                name1,
                out outR0,
                out outR1,
                out outR2,
                out outR3
            )
        }

        if isListOp && targetIno0 == BasaltFsVolume.InodeVolumes {
            var outGrant uint64 = 0UL
            if !SipServiceProtocol.TryRecvHandleNonBlocking(ep, out outGrant) {
                return SipServiceProtocol.RpcErrInvalid
            }
            if !canRead || !volume.IsLiveDirectoryInSubtree(BasaltFsVolume.InodeVolumes, rootIno) {
                let _ = SipAbi.CapRevoke(outGrant, 1UL)
                return SipServiceProtocol.RpcErrDenied
            }
            return mounts.ListVolumesDirectory(
                outGrant,
                opCode == SipServiceProtocol.FsOpListDirUtf8,
                arg1,
                arg2,
                out outR0,
                out outR1
            )
        }
        if opCode == SipServiceProtocol.FsOpStatEntry {
            if !canRead {
                return SipServiceProtocol.RpcErrDenied
            }
            return volume.StatEntry(rootIno, uint32(arg0), out outR0, out outR1, out outR2, out outR3)
        }
        if opCode == SipServiceProtocol.FsOpQueryTimestamps {
            if !canRead {
                return SipServiceProtocol.RpcErrDenied
            }
            return volume.QueryTimestamps(rootIno, uint32(arg0), out outR0, out outR1, out outR2, out outR3)
        }
        if opCode == SipServiceProtocol.FsOpSetUtcClock {
            if !isAdmin {
                return SipServiceProtocol.RpcErrDenied
            }
            if arg0 == 0UL {
                return SipServiceProtocol.RpcErrInvalid
            }
            UtcWallClock.UpdateFromSntp(arg0, SipAbi.ReadTsc())
            outR0 = UtcWallClock.NowUnixSeconds()
            outR1 = uint64(UtcWallClock.SourceFlags)
            return SipServiceProtocol.RpcOk
        }
        if opCode == SipServiceProtocol.FsOpMkdir {
            if !canWrite || !volume.IsInSubtree(uint32(arg0), rootIno) {
                return SipServiceProtocol.RpcErrDenied
            }
            return volume.MakeDirectory(uint32(arg0), flags, ringAddr, name0, name1, out outR0, out outR1)
        }
        if opCode == SipServiceProtocol.FsOpWriteFile {
            var srcGrant uint64 = 0UL
            if !SipServiceProtocol.TryRecvHandleNonBlocking(ep, out srcGrant) {
                return SipServiceProtocol.RpcErrInvalid
            }
            if !canWrite || !volume.IsInSubtree(uint32(arg0), rootIno) {
                let _ = SipAbi.CapRevoke(srcGrant, 1UL)
                return SipServiceProtocol.RpcErrDenied
            }
            return volume.WriteFileFromVmo(
                uint32(arg0),
                arg1,
                flags,
                ringAddr,
                name0,
                name1,
                srcGrant,
                out outR0,
                out outR1,
                out outR2
            )
        }
        if opCode == SipServiceProtocol.FsOpReadFileRoVmo {
            if !canRead {
                return SipServiceProtocol.RpcErrDenied
            }
            var roGrant uint64 = 0UL
            let st = volume.OpenFileReadOnlyVmo(
                rootIno,
                uint32(arg0),
                flags,
                ringAddr,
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
            if !SipServiceProtocol.TryRecvHandleNonBlocking(ep, out outGrant) {
                return SipServiceProtocol.RpcErrInvalid
            }
            if !canRead {
                let _ = SipAbi.CapRevoke(outGrant, 1UL)
                return SipServiceProtocol.RpcErrDenied
            }
            return volume.ListDirectoryLegacy(rootIno, uint32(arg0), outGrant, out outR0)
        }
        if opCode == SipServiceProtocol.FsOpListDirUtf8 {
            var outGrant uint64 = 0UL
            if !SipServiceProtocol.TryRecvHandleNonBlocking(ep, out outGrant) {
                return SipServiceProtocol.RpcErrInvalid
            }
            if !canRead {
                let _ = SipAbi.CapRevoke(outGrant, 1UL)
                return SipServiceProtocol.RpcErrDenied
            }
            return volume.ListDirectoryUtf8(rootIno, uint32(arg0), arg1, arg2, outGrant, out outR0, out outR1)
        }
        if opCode == SipServiceProtocol.FsOpOpenWriteStream {
            if !canWrite || !volume.IsInSubtree(uint32(arg0), rootIno) {
                return SipServiceProtocol.RpcErrDenied
            }
            return volume.OpenWriteStream(slot, uint32(arg0), flags, ringAddr, name0, name1, out outR0)
        }
        if opCode == SipServiceProtocol.FsOpWriteStreamChunk {
            var chunkGrant uint64 = 0UL
            if !SipServiceProtocol.TryRecvHandleNonBlocking(ep, out chunkGrant) {
                return SipServiceProtocol.RpcErrInvalid
            }
            if !canWrite {
                let _ = SipAbi.CapRevoke(chunkGrant, 1UL)
                return SipServiceProtocol.RpcErrDenied
            }
            return volume.WriteStreamChunk(slot, arg0, arg1, chunkGrant, out outR0)
        }
        if opCode == SipServiceProtocol.FsOpCommitWriteStream {
            if !canWrite {
                return SipServiceProtocol.RpcErrDenied
            }
            return volume.CommitWriteStream(slot, arg0, out outR0, out outR1, out outR2)
        }
        if opCode == SipServiceProtocol.FsOpReadRange {
            var outGrant uint64 = 0UL
            if !SipServiceProtocol.TryRecvHandleNonBlocking(ep, out outGrant) {
                return SipServiceProtocol.RpcErrInvalid
            }
            if !canRead {
                let _ = SipAbi.CapRevoke(outGrant, 1UL)
                return SipServiceProtocol.RpcErrDenied
            }
            return volume.ReadFileRange(rootIno, uint32(arg0), arg1, arg2, outGrant, out outR0, out outR1, out outR2)
        }
        if opCode == SipServiceProtocol.FsOpSyncVolume {
            if !canWrite && !isAdmin {
                return SipServiceProtocol.RpcErrDenied
            }
            mounts.SyncAll()
            let st = volume.SyncVolume()
            if st == SipServiceProtocol.RpcOk {
                volume.StatVolume(out outR0, out outR1, out outR2, out outR3)
            }
            return st
        }
        if opCode == SipServiceProtocol.FsOpRemountFromDisk {
            if !isAdmin {
                return SipServiceProtocol.RpcErrDenied
            }
            let st = volume.RemountFromDisk()
            if st == SipServiceProtocol.RpcOk {
                volume.StatVolume(out outR0, out outR1, out outR2, out outR3)
            }
            return st
        }
        if opCode == SipServiceProtocol.FsOpUnlink {
            if !canWrite || !volume.IsInSubtree(uint32(arg0), rootIno) {
                return SipServiceProtocol.RpcErrDenied
            }
            return volume.UnlinkFile(uint32(arg0), flags, ringAddr, name0, name1, out outR0, out outR1)
        }
        if opCode == SipServiceProtocol.FsOpRmdir {
            if !canWrite || !volume.IsInSubtree(uint32(arg0), rootIno) {
                return SipServiceProtocol.RpcErrDenied
            }
            return volume.RemoveDirectory(uint32(arg0), flags, ringAddr, name0, name1, out outR0, out outR1)
        }
        if opCode == SipServiceProtocol.FsOpRename {
            if !canWrite || !volume.IsInSubtree(uint32(arg0), rootIno) || !volume.IsInSubtree(uint32(arg1), rootIno) {
                return SipServiceProtocol.RpcErrDenied
            }
            return volume.RenameEntry(uint32(arg0), uint32(arg1), flags, ringAddr, name0, name1, out outR0)
        }
        if opCode == SipServiceProtocol.FsOpFormatVolume {
            if !isAdmin {
                return SipServiceProtocol.RpcErrDenied
            }
            let st = volume.FormatVolume(arg0)
            if st == SipServiceProtocol.RpcOk {
                volume.StatVolume(out outR0, out outR1, out outR2, out outR3)
            }
            return st
        }
        if opCode == SipServiceProtocol.FsOpSimulatePowerLoss {
            if !isAdmin {
                return SipServiceProtocol.RpcErrDenied
            }
            return volume.SimulatePowerLossAndRecover(arg0, arg1, uint32(arg2), out outR0, out outR1, out outR2)
        }
        if opCode == SipServiceProtocol.FsOpSetAllocGroupHint {
            if !isAdmin {
                return SipServiceProtocol.RpcErrDenied
            }
            volume.SetAllocGroupHint(arg0, out outR0)
            return SipServiceProtocol.RpcOk
        }
        return SipServiceProtocol.RpcErrInvalid
    }

    /// Receives a linearly transferred client FS session endpoint and ring VMO grant from Supervisor and installs it into a free slot.
    /// @param ctrlEp Supervisor control channel endpoint handle.
    /// @param scopedRoot Locked subtree root directory inode for the new session.
    /// @param sessionRights Capability rights bitmask for the new session.
    /// @param clientEp Active client endpoint table.
    /// @param clientRingVmo Active client ring VMO grant table.
    /// @param clientRootInode Per-session locked subtree root inode table.
    /// @param clientRights Per-session capability rights table.
    /// @returns RpcOk on success, or negative RPC status.
    private func AcceptClient(
        ctrlEp uint64,
        scopedRoot uint32,
        sessionRights uint32,
        clientEp[]uint64,
        clientRingVmo[]uint64,
        clientRootInode[]uint32,
        clientRights[]uint32
    ) int32 {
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
        return InstallAcceptedClient(
            ep,
            ringVmo,
            scopedRoot,
            sessionRights,
            clientEp,
            clientRingVmo,
            clientRootInode,
            clientRights
        )
    }

    /// Maps an accepted client session ring VMO into an unused session slot and records its subtree root and rights.
    /// @param ep Client channel endpoint handle.
    /// @param ringVmo Client session ring VMO grant handle.
    /// @param scopedRoot Locked subtree root directory inode.
    /// @param sessionRights Capability rights bitmask.
    /// @param clientEp Active client endpoint table.
    /// @param clientRingVmo Active client ring VMO table.
    /// @param clientRootInode Per-session locked subtree root table.
    /// @param clientRights Per-session rights bitmask table.
    /// @returns RpcOk on success, or negative RPC status.
    private func InstallAcceptedClient(
        ep uint64,
        ringVmo uint64,
        scopedRoot uint32,
        sessionRights uint32,
        clientEp[]uint64,
        clientRingVmo[]uint64,
        clientRootInode[]uint32,
        clientRights[]uint32
    ) int32 {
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
        clientRootInode[slot] = scopedRoot
        clientRights[slot] = sessionRights
        return SipServiceProtocol.RpcOk
    }

    /// Unmaps and closes one disconnected client session slot.
    /// @param slot Zero-based client session slot index.
    /// @param clientEp Active client endpoint table.
    /// @param clientRingVmo Active client ring VMO grant table.
    /// @param clientRootInode Per-session locked subtree root table.
    /// @param clientRights Per-session rights bitmask table.
    private func CloseClient(
        slot int32,
        clientEp[]uint64,
        clientRingVmo[]uint64,
        clientRootInode[]uint32,
        clientRights[]uint32
    ) void {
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
        clientRootInode[slot] = 0U
        clientRights[slot] = 0U
    }

    /// Releases bootstrap mappings and handles cleanly, optionally reporting a startup error code.
    /// @param failEp Non-zero control endpoint to signal on startup failure, or 0 on orderly shutdown.
    /// @param ctrlRingVmo Derived control ring VMO handle.
    /// @param dirEp Supervisor directory channel endpoint handle.
    /// @param dirRingVmo Derived directory ring VMO handle.
    /// @param waitVmo 4 KB WaitSetWait handle-array VMO handle.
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

    /// Reports whether <paramref name="opCode"/> addresses a directory or file inode in Arg0.
    /// @param opCode Filesystem RPC opcode.
    /// @returns True when Arg0 carries a target inode number rather than a volume control parameter.
    private func IsInodeAddressedOp(opCode uint32) bool {
        if opCode == SipServiceProtocol.FsOpStatEntry || opCode == SipServiceProtocol.FsOpQueryTimestamps {
            return true
        }
        if opCode == SipServiceProtocol.FsOpMkdir || opCode == SipServiceProtocol.FsOpWriteFile {
            return true
        }
        if opCode == SipServiceProtocol.FsOpReadFileRoVmo || opCode == SipServiceProtocol.FsOpReadRange {
            return true
        }
        if opCode == SipServiceProtocol.FsOpListDir || opCode == SipServiceProtocol.FsOpListDirUtf8 {
            return true
        }
        if opCode == SipServiceProtocol.FsOpOpenWriteStream || opCode == SipServiceProtocol.FsOpUnlink {
            return true
        }
        if opCode == SipServiceProtocol.FsOpRmdir || opCode == SipServiceProtocol.FsOpRename {
            return true
        }
        return false
    }

    /// Reports whether client channel <paramref name="ep"/> has observed PeerClosed, draining any stale doorbell signal first.
    /// @param ep Active server-side client channel endpoint handle.
    /// @returns True when the peer endpoint is closed and no transferred handle remains queued.
    private func IsClientClosed(ep uint64) bool {
        let p = SipAbi.FastChannelPoll(ep)
        if p == -10L {
            return true
        }
        if p == 0L {
            return SipAbi.FastChannelPoll(ep) == -10L
        }
        return false
    }

    /// Reaps every other client session whose peer endpoint is already closed so unmount busy checks never observe stale slots.
    /// @param volume Primary BasaltFS v2 volume instance.
    /// @param mounts Mounted secondary volume table.
    /// @param callerSlot Active client slot currently dispatching FsOpUnmountVolume.
    /// @param clientEp Active client endpoint table.
    /// @param clientRingVmo Active client session ring VMO table.
    /// @param clientRootInode Per-client subtree root inode table.
    /// @param clientRights Per-client scoped rights table.
    private func ReapClosedClients(
        volume BasaltFsVolume,
        mounts VolumeMountTable,
        callerSlot int32,
        clientEp[]uint64,
        clientRingVmo[]uint64,
        clientRootInode[]uint32,
        clientRights[]uint32
    ) void {
        var c int32 = 0
        while c < MaxClients {
            if c != callerSlot && clientEp[c] != 0UL && IsClientClosed(clientEp[c]) {
                volume.OnClientDisconnected(c)
                mounts.OnClientDisconnected(c)
                CloseClient(c, clientEp, clientRingVmo, clientRootInode, clientRights)
            }
            c = c + 1
        }
    }
}
