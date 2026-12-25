package Basalt.Sip.SystemQualification

import Basalt.ConsoleCore
import Basalt.Sip.Common
import Basalt.Sip.Heap

/// Live qualification runner exercising BasaltFS protected root directories, 255-byte UTF-8 names, 10,240+ dynamic inodes, fragmented >4-extent files, >64 MB chunked streaming I/O, scoped directory capability sessions, mid-commit power-loss tear recovery, and FileFormatInspector self-tests.
public shared class FsScalabilityRunner {
    /// Virtual mapping base for the ReadWrite scoped FS session ring (4 KB).
    private const ScopedRingBaseA uint64 = 0x0000008020800000UL

    /// Virtual mapping base for the ReadOnly scoped FS session ring (4 KB).
    private const ScopedRingBaseB uint64 = 0x0000008020810000UL

    /// Virtual mapping base for 4 MB streaming chunk and directory listing scratch buffers.
    private const StreamScratchBase uint64 = 0x0000008021000000UL

    /// Number of subdirectories created under the scalability test root (26 x 640 = 16,640 dynamic inodes crossing Level-2 InodeTree idx2 == 1 at 16,384).
    private const SubDirCount int32 = 26

    /// Number of entries created inside each subdirectory (exceeds single leaf capacity to force 510-bucket DIR2 promotion).
    private const EntriesPerSubDir int32 = 640

    /// Byte size of one chunked streaming transfer window (4 MB).
    private const StreamChunkBytes uint64 = 4194304UL

    /// Executes all BasaltFS scalability, security, format inspection, and power-loss crash-consistency checks.
    /// @param ctx Active shell execution context connected to FS.ROOT.
    /// @param seed Deterministic 64-bit boot seed.
    /// @returns 1UL on pass, or a diagnostic 0xDEAD95xx failure code.
    public func ExecuteAndVerify(ctx ShellContext, seed uint64) uint64 {
        let fmtSt = VerifyFormatInspector()
        if fmtSt != 1UL {
            return fmtSt
        }
        let rootSt = VerifyProtectedRootLayout(ctx)
        if rootSt != 1UL {
            return rootSt
        }

        var workDir uint32 = 0U
        var workKind uint32 = 0U
        if !LookupLiteral(ctx, 1U, "/users/default/work", out workDir, out workKind) ||
            workDir == 0U ||
            workKind != 1U {
            return 0xDEAD9501UL
        }

        var qualDir uint32 = 0U
        if !MkdirLiteral(ctx, workDir, "fsv2_qual", 0U, out qualDir) {
            return 0xDEAD9502UL
        }

        let utf8St = VerifyUtf8NamesAndRejections(ctx, qualDir)
        if utf8St != 1UL {
            return utf8St
        }

        let inoSt = VerifyTenThousandDynamicInodes(ctx, qualDir)
        if inoSt != 1UL {
            return inoSt
        }

        let fragSt = VerifyFragmentedExtentFile(ctx, qualDir, seed)
        if fragSt != 1UL {
            return fragSt
        }

        let streamSt = VerifyMultiGroupStreamingFile(ctx, qualDir, seed)
        if streamSt != 1UL {
            return streamSt
        }

        let highAgSt = VerifyHighGroupAnd64BitLba(ctx, qualDir, seed)
        if highAgSt != 1UL {
            return highAgSt
        }

        let flagsSt = VerifyFlagsRenameAndStreamAbort(ctx, qualDir, seed)
        if flagsSt != 1UL {
            return flagsSt
        }

        let scopeSt = VerifyScopedSessions(ctx)
        if scopeSt != 1UL {
            return scopeSt
        }

        let tearSt = VerifyPowerLossTearRecovery(ctx, qualDir)
        if tearSt != 1UL {
            return tearSt
        }

        let tsSt = VerifyUtcInodeTimestamps(ctx, qualDir)
        if tsSt != 1UL {
            return tsSt
        }

        let mvSt = VerifyMultiVolumeAndUartConsole(ctx)
        if mvSt != 1UL {
            return mvSt
        }

        let advFsSt = VerifyAdversarialFsAndConsole(ctx)
        if advFsSt != 1UL {
            return advFsSt
        }

        if !RmdirLiteral(ctx, workDir, "fsv2_qual", 0U) {
            return 0xDEAD95FFUL
        }
        return 1UL
    }

    /// Runs the deterministic FileFormatInspector self-test over a temporary 4 KB scratch page.
    /// @returns 1UL on pass, or 0xDEAD9503UL on failure.
    private func VerifyFormatInspector() uint64 {
        var vmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out vmo) != 0L || SipAbi.VmoMap(
            0UL,
            vmo,
            StreamScratchBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if vmo != 0UL {
                let _ = SipAbi.CapRevoke(vmo, 1UL)
            }
            return 0xDEAD9503UL
        }
        let ok = ConsoleSelfChecks.VerifyFileFormatInspector(StreamScratchBase)
        let _ = SipAbi.VmoUnmap(0UL, vmo, StreamScratchBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(vmo, 1UL)
        return if ok {
            1UL
        } else {
            0xDEAD9503UL
        }
    }

    /// Verifies BasaltFS 40-bit createdUtcSec and modifiedUtcSec inode timestamps, overwrite creation-time preservation, and persistence across cold disk remount.
    /// @param ctx Active shell execution context connected to FS.ROOT.
    /// @param qualDir Live qualification scratch directory inode.
    /// @returns 1UL on pass, or a diagnostic 0xDEAD95E0..0xDEAD95EF failure code.
    private func VerifyUtcInodeTimestamps(ctx ShellContext, qualDir uint32) uint64 {
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let tCreate uint64 = 1797508800UL
        let tModify uint64 = 1797509100UL

        let set1St = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpSetUtcClock,
            0U,
            ctx.AllocReqId(),
            tCreate,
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
        if set1St != SipServiceProtocol.RpcOk || r0 < tCreate {
            return 0xDEAD95E0UL
        }

        var srcVmo uint64 = 0UL
        var srcGrant uint64 = 0UL
        var mapped uint64 = 0UL
        let roRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        let createOk = SipAbi.VmoCreate(4096UL, out srcVmo) == 0L
        let mapOk = createOk && SipAbi.VmoMap(
            0UL,
            srcVmo,
            StreamScratchBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) == 0L
        if !mapOk {
            if srcVmo != 0UL {
                let _ = SipAbi.CapRevoke(srcVmo, 1UL)
            }
            return 0xDEAD95E1UL
        }
        SipAbi.WriteU64(StreamScratchBase, 0x315453414C415342UL)
        SipAbi.MemoryFence()
        let grantOk1 = SipAbi.VmoGrant(srcVmo, roRights, out srcGrant) == 0L
        if !grantOk1 || !SipServiceProtocol.SendHandleBlocking(ctx.FsEp, srcGrant) {
            let _ = SipAbi.VmoUnmap(0UL, srcVmo, StreamScratchBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(srcVmo, 1UL)
            return 0xDEAD95E2UL
        }
        let nameBuf = [32]uint8{}
        var nLen int32 = 0
        TextBuf.AppendLiteral(nameBuf, ref nLen, 32, "utc_stamp.txt")
        let _ = SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, nameBuf, 0, nLen)
        let wr1St = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpWriteFile,
            SipServiceProtocol.FsFlagRingPath,
            ctx.AllocReqId(),
            uint64(qualDir),
            8UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(nLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        if wr1St != SipServiceProtocol.RpcOk || r0 == 0UL {
            SipHeap.Release(nameBuf)
            let _ = SipAbi.VmoUnmap(0UL, srcVmo, StreamScratchBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(srcVmo, 1UL)
            return 0xDEAD95E3UL
        }
        let fileIno = uint32(r0)

        var c1 uint64 = 0UL
        var m1 uint64 = 0UL
        let q1St = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpQueryTimestamps,
            0U,
            ctx.AllocReqId(),
            uint64(fileIno),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out c1,
            out m1,
            out r2,
            out r3
        )
        if q1St != SipServiceProtocol.RpcOk || c1 < tCreate || m1 < c1 {
            SipHeap.Release(nameBuf)
            let _ = SipAbi.VmoUnmap(0UL, srcVmo, StreamScratchBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(srcVmo, 1UL)
            return 0xDEAD95E4UL
        }

        let _ = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpSetUtcClock,
            0U,
            ctx.AllocReqId(),
            tModify,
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
        SipAbi.WriteU64(StreamScratchBase, 0x325453414C415342UL)
        SipAbi.MemoryFence()
        let grantOk2 = SipAbi.VmoGrant(srcVmo, roRights, out srcGrant) == 0L
        if !grantOk2 || !SipServiceProtocol.SendHandleBlocking(ctx.FsEp, srcGrant) {
            SipHeap.Release(nameBuf)
            let _ = SipAbi.VmoUnmap(0UL, srcVmo, StreamScratchBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(srcVmo, 1UL)
            return 0xDEAD95E5UL
        }
        let _ = SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, nameBuf, 0, nLen)
        let wr2St = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpWriteFile,
            SipServiceProtocol.FsFlagRingPath,
            ctx.AllocReqId(),
            uint64(qualDir),
            8UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(nLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        if wr2St != SipServiceProtocol.RpcOk || uint32(r0) != fileIno {
            SipHeap.Release(nameBuf)
            let _ = SipAbi.VmoUnmap(0UL, srcVmo, StreamScratchBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(srcVmo, 1UL)
            return 0xDEAD95E6UL
        }
        let _ = SipAbi.VmoUnmap(0UL, srcVmo, StreamScratchBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(srcVmo, 1UL)

        let remSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpRemountFromDisk,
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
        )
        if remSt != SipServiceProtocol.RpcOk {
            SipHeap.Release(nameBuf)
            return 0xDEAD95E7UL
        }

        var c2 uint64 = 0UL
        var m2 uint64 = 0UL
        let q2St = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpQueryTimestamps,
            0U,
            ctx.AllocReqId(),
            uint64(fileIno),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out c2,
            out m2,
            out r2,
            out r3
        )
        if q2St != SipServiceProtocol.RpcOk || c2 != c1 || m2 < tModify {
            SipHeap.Release(nameBuf)
            return 0xDEAD95E8UL
        }

        let _ = SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, nameBuf, 0, nLen)
        SipHeap.Release(nameBuf)
        let unlSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpUnlink,
            SipServiceProtocol.FsFlagRingPath,
            ctx.AllocReqId(),
            uint64(qualDir),
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(nLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        if unlSt != SipServiceProtocol.RpcOk {
            return 0xDEAD95E9UL
        }
        return 1UL
    }

    /// Verifies the five pinned protected root directories exist and cannot be removed.
    /// @param ctx Active shell execution context.
    /// @returns 1UL on pass, or 0xDEAD9504..0xDEAD9506 on failure.
    private func VerifyProtectedRootLayout(ctx ShellContext) uint64 {
        var id uint32 = 0U
        var kind uint32 = 0U
        if !LookupLiteral(ctx, 1U, "/system", out id, out kind) ||
            id != 2U ||
            kind != 1U ||
            !LookupLiteral(ctx, 1U, "/pkgs", out id, out kind) ||
            id != 3U ||
            kind != 1U ||
            !LookupLiteral(ctx, 1U, "/apps", out id, out kind) ||
            id != 4U ||
            kind != 1U ||
            !LookupLiteral(ctx, 1U, "/users", out id, out kind) ||
            id != 5U ||
            kind != 1U ||
            !LookupLiteral(ctx, 1U, "/volumes", out id, out kind) ||
            id != 6U ||
            kind != 1U {
            return 0xDEAD9504UL
        }

        let nameBuf = [16]uint8{}
        var nLen int32 = 0
        TextBuf.AppendLiteral(nameBuf, ref nLen, 16, "system")
        let _ = SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, nameBuf, 0, nLen)
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let rmSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpRmdir,
            SipServiceProtocol.FsFlagRingPath,
            ctx.AllocReqId(),
            1UL,
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(nLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        SipHeap.Release(nameBuf)
        if rmSt != SipServiceProtocol.RpcErrDenied {
            return 0xDEAD9505UL
        }
        return 1UL
    }

    /// Verifies 255-byte multi-byte UTF-8 filename creation, lookup, rename, and rejection of 256-byte, slash, dotdot, and invalid UTF-8 names.
    /// @param ctx Active shell execution context.
    /// @param qualDir Parent test directory inode.
    /// @returns 1UL on pass, or 0xDEAD951x on failure.
    private func VerifyUtf8NamesAndRejections(ctx ShellContext, qualDir uint32) uint64 {
        let name255 = [260]uint8{}
        name255[0] = 0xC3U
        name255[1] = 0xA9U
        name255[2] = 0xE2U
        name255[3] = 0x82U
        name255[4] = 0xACU
        var i int32 = 5
        while i < 255 {
            name255[i] = uint8(97 + (i % 26))
            i = i + 1
        }

        if !SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, name255, 0, 255) {
            SipHeap.Release(name255)
            return 0xDEAD9510UL
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let mkSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpMkdir,
            SipServiceProtocol.FsFlagRingPath,
            ctx.AllocReqId(),
            uint64(qualDir),
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            255UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if mkSt != SipServiceProtocol.RpcOk || r0 == 0UL {
            SipHeap.Release(name255)
            return 0xDEAD9511UL
        }
        let createdIno = uint32(r0)

        let lkSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpLookupPath,
            SipServiceProtocol.FsFlagRingPath,
            ctx.AllocReqId(),
            uint64(qualDir),
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            255UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if lkSt != SipServiceProtocol.RpcOk || uint32(r0) != createdIno {
            SipHeap.Release(name255)
            return 0xDEAD9512UL
        }

        name255[249] = 0x5AU
        if !SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, name255, 0, 250) {
            SipHeap.Release(name255)
            return 0xDEAD9513UL
        }
        let rnSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpRename,
            SipServiceProtocol.FsFlagRingPath,
            ctx.AllocReqId(),
            uint64(createdIno),
            uint64(qualDir),
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            250UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if rnSt != SipServiceProtocol.RpcOk {
            SipHeap.Release(name255)
            return 0xDEAD9514UL
        }

        let rmSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpRmdir,
            SipServiceProtocol.FsFlagRingPath,
            ctx.AllocReqId(),
            uint64(qualDir),
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            250UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if rmSt != SipServiceProtocol.RpcOk {
            SipHeap.Release(name255)
            return 0xDEAD9515UL
        }

        name255[255] = 0x78U
        let _ = SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, name255, 0, 256)
        let tooLongSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpMkdir,
            SipServiceProtocol.FsFlagRingPath,
            ctx.AllocReqId(),
            uint64(qualDir),
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            256UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if tooLongSt != SipServiceProtocol.RpcErrInvalid {
            SipHeap.Release(name255)
            return 0xDEAD9516UL
        }

        name255[0] = 0xFFU
        name255[1] = 0x61U
        let _ = SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, name255, 0, 2)
        let badUtf8St = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpMkdir,
            SipServiceProtocol.FsFlagRingPath,
            ctx.AllocReqId(),
            uint64(qualDir),
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            2UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if badUtf8St != SipServiceProtocol.RpcErrInvalid {
            SipHeap.Release(name255)
            return 0xDEAD9517UL
        }

        name255[0] = 0x2EU
        name255[1] = 0x2EU
        let _ = SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, name255, 0, 2)
        let dotDotSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpMkdir,
            SipServiceProtocol.FsFlagRingPath,
            ctx.AllocReqId(),
            uint64(qualDir),
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            2UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        SipHeap.Release(name255)
        if dotDotSt != SipServiceProtocol.RpcErrInvalid {
            return 0xDEAD9518UL
        }
        return 1UL
    }

    /// Creates 16,640 dynamic inodes across 26 subdirectories (crossing Level-2 InodeTree idx2 == 1 at 16,384 and forcing DIR2 510-bucket promotion), remounts from disk, verifies paginated FsOpListDirUtf8 and O(1) lookups, removes all directories, and verifies _freeStack inode recycling.
    /// @param ctx Active shell execution context.
    /// @param qualDir Parent test directory inode.
    /// @returns 1UL on pass, or 0xDEAD952x on failure.
    private func VerifyTenThousandDynamicInodes(ctx ShellContext, qualDir uint32) uint64 {
        let subDirs = [26]uint32{}
        let nameBuf = [32]uint8{}
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL

        var baseTotal uint64 = 0UL
        var baseUsed uint64 = 0UL
        var baseLive uint64 = 0UL
        var baseGen uint64 = 0UL
        let stBase = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpStatVolume,
            0U,
            ctx.AllocReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out baseTotal,
            out baseUsed,
            out baseLive,
            out baseGen
        )
        if stBase != SipServiceProtocol.RpcOk {
            SipHeap.Release(subDirs)
            SipHeap.Release(nameBuf)
            return 0xDEAD951FUL
        }
        var maxInodeSeen uint32 = 0U

        var d int32 = 0
        while d < SubDirCount {
            var nLen int32 = 0
            TextBuf.AppendLiteral(nameBuf, ref nLen, 32, "bucket_")
            TextBuf.AppendU64(nameBuf, ref nLen, 32, uint64(d))
            let _ = SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, nameBuf, 0, nLen)
            let mkSt = SipServiceProtocol.CallSessionBlocking(
                ctx.FsEp,
                ctx.FsRingVaddr,
                SipServiceProtocol.FsOpMkdir,
                SipServiceProtocol.FsFlagRingPath | SipServiceProtocol.FsFlagNoSync,
                ctx.AllocReqId(),
                uint64(qualDir),
                0UL,
                0UL,
                0UL,
                SipServiceProtocol.RingPathOffset,
                uint64(nLen),
                out r0,
                out r1,
                out r2,
                out r3
            )
            if mkSt != SipServiceProtocol.RpcOk || r0 == 0UL {
                SipHeap.Release(subDirs)
                SipHeap.Release(nameBuf)
                return 0xDEAD9520UL
            }
            subDirs[d] = uint32(r0)
            if uint32(r0) > maxInodeSeen {
                maxInodeSeen = uint32(r0)
            }

            var e int32 = 0
            while e < EntriesPerSubDir {
                var eLen int32 = 0
                TextBuf.AppendLiteral(nameBuf, ref eLen, 32, "n")
                TextBuf.AppendU64(nameBuf, ref eLen, 32, uint64(e))
                let _ = SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, nameBuf, 0, eLen)
                let cSt = SipServiceProtocol.CallSessionBlocking(
                    ctx.FsEp,
                    ctx.FsRingVaddr,
                    SipServiceProtocol.FsOpMkdir,
                    SipServiceProtocol.FsFlagRingPath | SipServiceProtocol.FsFlagNoSync,
                    ctx.AllocReqId(),
                    uint64(subDirs[d]),
                    0UL,
                    0UL,
                    0UL,
                    SipServiceProtocol.RingPathOffset,
                    uint64(eLen),
                    out r0,
                    out r1,
                    out r2,
                    out r3
                )
                if cSt != SipServiceProtocol.RpcOk || r0 == 0UL {
                    SipHeap.Release(subDirs)
                    SipHeap.Release(nameBuf)
                    return 0xDEAD9521UL
                }
                if uint32(r0) > maxInodeSeen {
                    maxInodeSeen = uint32(r0)
                }
                e = e + 1
            }
            d = d + 1
        }
        if maxInodeSeen < 16384U {
            SipHeap.Release(subDirs)
            SipHeap.Release(nameBuf)
            return 0xDEAD952CUL
        }

        let syncSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpSyncVolume,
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
        )
        if syncSt != SipServiceProtocol.RpcOk || r2 < 10250UL {
            SipHeap.Release(subDirs)
            SipHeap.Release(nameBuf)
            return 0xDEAD9522UL
        }

        let remSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpRemountFromDisk,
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
        )
        if remSt != SipServiceProtocol.RpcOk || r2 < 10250UL {
            SipHeap.Release(subDirs)
            SipHeap.Release(nameBuf)
            return 0xDEAD9523UL
        }

        var listVmo uint64 = 0UL
        let rwRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(4096UL, out listVmo) != 0L {
            SipHeap.Release(subDirs)
            SipHeap.Release(nameBuf)
            return 0xDEAD9524UL
        }
        var cursor uint64 = 0UL
        var totalListed uint64 = 0UL
        var pages int32 = 0
        while pages < 64 {
            var grant uint64 = 0UL
            if SipAbi.VmoGrant(listVmo, rwRights, out grant) != 0L || !SipServiceProtocol.SendHandleBlocking(
                ctx.FsEp,
                grant
            ) {
                if grant != 0UL {
                    let _ = SipAbi.CapRevoke(grant, 1UL)
                }
                let _ = SipAbi.CapRevoke(listVmo, 1UL)
                SipHeap.Release(subDirs)
                SipHeap.Release(nameBuf)
                return 0xDEAD9525UL
            }
            let lsSt = SipServiceProtocol.CallSessionBlocking(
                ctx.FsEp,
                ctx.FsRingVaddr,
                SipServiceProtocol.FsOpListDirUtf8,
                0U,
                ctx.AllocReqId(),
                uint64(subDirs[0]),
                cursor,
                4096UL,
                0UL,
                0UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            )
            if lsSt != SipServiceProtocol.RpcOk {
                let _ = SipAbi.CapRevoke(listVmo, 1UL)
                SipHeap.Release(subDirs)
                SipHeap.Release(nameBuf)
                return 0xDEAD9526UL
            }
            totalListed = totalListed + r0
            if r1 == 0UL {
                break
            }
            cursor = r1
            pages = pages + 1
        }
        let _ = SipAbi.CapRevoke(listVmo, 1UL)
        if totalListed != uint64(EntriesPerSubDir) || pages < 2 {
            SipHeap.Release(subDirs)
            SipHeap.Release(nameBuf)
            return 0xDEAD9527UL
        }

        var chkId uint32 = 0U
        var chkKind uint32 = 0U
        if !LookupLiteral(ctx, subDirs[SubDirCount - 1], "n639", out chkId, out chkKind) ||
            chkId == 0U ||
            chkKind != 1U {
            SipHeap.Release(subDirs)
            SipHeap.Release(nameBuf)
            return 0xDEAD9528UL
        }

        d = 0
        while d < SubDirCount {
            var e int32 = 0
            while e < EntriesPerSubDir {
                var eLen int32 = 0
                TextBuf.AppendLiteral(nameBuf, ref eLen, 32, "n")
                TextBuf.AppendU64(nameBuf, ref eLen, 32, uint64(e))
                let _ = SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, nameBuf, 0, eLen)
                let rmSt = SipServiceProtocol.CallSessionBlocking(
                    ctx.FsEp,
                    ctx.FsRingVaddr,
                    SipServiceProtocol.FsOpRmdir,
                    SipServiceProtocol.FsFlagRingPath | SipServiceProtocol.FsFlagNoSync,
                    ctx.AllocReqId(),
                    uint64(subDirs[d]),
                    0UL,
                    0UL,
                    0UL,
                    SipServiceProtocol.RingPathOffset,
                    uint64(eLen),
                    out r0,
                    out r1,
                    out r2,
                    out r3
                )
                if rmSt != SipServiceProtocol.RpcOk {
                    SipHeap.Release(subDirs)
                    SipHeap.Release(nameBuf)
                    return 0xDEAD9529UL
                }
                e = e + 1
            }
            var nLen int32 = 0
            TextBuf.AppendLiteral(nameBuf, ref nLen, 32, "bucket_")
            TextBuf.AppendU64(nameBuf, ref nLen, 32, uint64(d))
            let _ = SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, nameBuf, 0, nLen)
            let rmDirSt = SipServiceProtocol.CallSessionBlocking(
                ctx.FsEp,
                ctx.FsRingVaddr,
                SipServiceProtocol.FsOpRmdir,
                SipServiceProtocol.FsFlagRingPath | SipServiceProtocol.FsFlagNoSync,
                ctx.AllocReqId(),
                uint64(qualDir),
                0UL,
                0UL,
                0UL,
                SipServiceProtocol.RingPathOffset,
                uint64(nLen),
                out r0,
                out r1,
                out r2,
                out r3
            )
            if rmDirSt != SipServiceProtocol.RpcOk {
                SipHeap.Release(subDirs)
                SipHeap.Release(nameBuf)
                return 0xDEAD952AUL
            }
            d = d + 1
        }

        let finalSync = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpSyncVolume,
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
        )
        SipHeap.Release(subDirs)
        SipHeap.Release(nameBuf)
        if finalSync != SipServiceProtocol.RpcOk {
            return 0xDEAD952BUL
        }

        var recycledDir uint32 = 0U
        if !MkdirLiteral(ctx, qualDir, "recycled_slot_check", 0U, out recycledDir) ||
            recycledDir <= 6U ||
            recycledDir > maxInodeSeen {
            return 0xDEAD952DUL
        }
        if !RmdirLiteral(ctx, qualDir, "recycled_slot_check", 0U) {
            return 0xDEAD952EUL
        }
        let stAfter = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpStatVolume,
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
        )
        if stAfter != SipServiceProtocol.RpcOk || r2 != baseLive {
            return 0xDEAD952FUL
        }
        return 1UL
    }

    /// Creates 532 4 KB files, unlinks 266 odd holes, writes a 267-block fragmented file spanning 4 inline extents + 256 ExtentLeaf[0] + 7 ExtentLeaf[1] extents, verifies cold remount full read and cross-leaf FsOpReadRange, and reclaims all blocks.
    /// @param ctx Active shell execution context.
    /// @param qualDir Parent test directory inode.
    /// @param seed Deterministic 64-bit boot seed.
    /// @returns 1UL on pass, or 0xDEAD953x on failure.
    private func VerifyFragmentedExtentFile(ctx ShellContext, qualDir uint32, seed uint64) uint64 {
        let holeTotal int32 = 532
        var pageVmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out pageVmo) != 0L || SipAbi.VmoMap(
            0UL,
            pageVmo,
            StreamScratchBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if pageVmo != 0UL {
                let _ = SipAbi.CapRevoke(pageVmo, 1UL)
            }
            return 0xDEAD9530UL
        }

        let nameBuf = [32]uint8{}
        let roRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        let rwRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL

        var i int32 = 0
        while i < holeTotal {
            SipAbi.WriteU64(StreamScratchBase, seed ^ uint64(i))
            var grant uint64 = 0UL
            if SipAbi.VmoGrant(pageVmo, roRights, out grant) != 0L || !SipServiceProtocol.SendHandleBlocking(
                ctx.FsEp,
                grant
            ) {
                if grant != 0UL {
                    let _ = SipAbi.CapRevoke(grant, 1UL)
                }
                let _ = SipAbi.VmoUnmap(0UL, pageVmo, StreamScratchBase, 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(pageVmo, 1UL)
                SipHeap.Release(nameBuf)
                return 0xDEAD9531UL
            }
            var nLen int32 = 0
            TextBuf.AppendLiteral(nameBuf, ref nLen, 32, "hole_")
            TextBuf.AppendU64(nameBuf, ref nLen, 32, uint64(i))
            let _ = SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, nameBuf, 0, nLen)
            let wSt = SipServiceProtocol.CallSessionBlocking(
                ctx.FsEp,
                ctx.FsRingVaddr,
                SipServiceProtocol.FsOpWriteFile,
                SipServiceProtocol.FsFlagRingPath | SipServiceProtocol.FsFlagNoSync,
                ctx.AllocReqId(),
                uint64(qualDir),
                4096UL,
                0UL,
                0UL,
                SipServiceProtocol.RingPathOffset,
                uint64(nLen),
                out r0,
                out r1,
                out r2,
                out r3
            )
            if wSt != SipServiceProtocol.RpcOk {
                let _ = SipAbi.VmoUnmap(0UL, pageVmo, StreamScratchBase, 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(pageVmo, 1UL)
                SipHeap.Release(nameBuf)
                return 0xDEAD9532UL
            }
            i = i + 1
        }
        let _ = SipAbi.VmoUnmap(0UL, pageVmo, StreamScratchBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(pageVmo, 1UL)

        i = 1
        while i < holeTotal {
            var nLen int32 = 0
            TextBuf.AppendLiteral(nameBuf, ref nLen, 32, "hole_")
            TextBuf.AppendU64(nameBuf, ref nLen, 32, uint64(i))
            let _ = SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, nameBuf, 0, nLen)
            let _ = SipServiceProtocol.CallSessionBlocking(
                ctx.FsEp,
                ctx.FsRingVaddr,
                SipServiceProtocol.FsOpUnlink,
                SipServiceProtocol.FsFlagRingPath | SipServiceProtocol.FsFlagNoSync,
                ctx.AllocReqId(),
                uint64(qualDir),
                0UL,
                0UL,
                0UL,
                SipServiceProtocol.RingPathOffset,
                uint64(nLen),
                out r0,
                out r1,
                out r2,
                out r3
            )
            i = i + 2
        }
        let _ = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpSyncVolume,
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
        )
        var usedBeforeFrag uint64 = 0UL
        let _ = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpStatVolume,
            0U,
            ctx.AllocReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out usedBeforeFrag,
            out r2,
            out r3
        )

        var bigVmo uint64 = 0UL
        let fragBytes uint64 = 267UL * 4096UL
        let sliceOff uint64 = (259UL * 4096UL) + 137UL
        let sliceLen uint64 = 8192UL
        if SipAbi.VmoCreate(fragBytes, out bigVmo) != 0L || SipAbi.VmoMap(
            0UL,
            bigVmo,
            StreamScratchBase,
            0UL,
            fragBytes,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if bigVmo != 0UL {
                let _ = SipAbi.CapRevoke(bigVmo, 1UL)
            }
            SipHeap.Release(nameBuf)
            return 0xDEAD9533UL
        }
        var w uint64 = 0UL
        while w < (fragBytes >> 3) {
            SipAbi.WriteU64(StreamScratchBase + (w * 8UL), (seed ^ 0xF4A6000000000000UL) + (w * 0x9E3779B97F4A7C15UL))
            w = w + 1UL
        }
        let expectedHash = SipServiceProtocol.ComputeFnv1a64(StreamScratchBase, fragBytes)
        let expectedSliceHash = SipServiceProtocol.ComputeFnv1a64(StreamScratchBase + sliceOff, sliceLen)
        let _ = SipAbi.VmoUnmap(0UL, bigVmo, StreamScratchBase, 0UL, fragBytes)

        var bigGrant uint64 = 0UL
        if SipAbi.VmoGrant(bigVmo, roRights, out bigGrant) != 0L || !SipServiceProtocol.SendHandleBlocking(
            ctx.FsEp,
            bigGrant
        ) {
            if bigGrant != 0UL {
                let _ = SipAbi.CapRevoke(bigGrant, 1UL)
            }
            let _ = SipAbi.CapRevoke(bigVmo, 1UL)
            SipHeap.Release(nameBuf)
            return 0xDEAD9534UL
        }
        var fLen int32 = 0
        TextBuf.AppendLiteral(nameBuf, ref fLen, 32, "fragmented_multi_extent.bin")
        let _ = SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, nameBuf, 0, fLen)
        let fwSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpWriteFile,
            SipServiceProtocol.FsFlagRingPath,
            ctx.AllocReqId(),
            uint64(qualDir),
            fragBytes,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(fLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        let _ = SipAbi.CapRevoke(bigVmo, 1UL)
        if fwSt != SipServiceProtocol.RpcOk || r2 != expectedHash {
            SipHeap.Release(nameBuf)
            return 0xDEAD9535UL
        }
        let fragInode = uint32(r0)

        let remSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpRemountFromDisk,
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
        )
        if remSt != SipServiceProtocol.RpcOk {
            SipHeap.Release(nameBuf)
            return 0xDEAD9536UL
        }

        let openSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpReadFileRoVmo,
            0U,
            ctx.AllocReqId(),
            uint64(fragInode),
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
        if openSt != SipServiceProtocol.RpcOk || r1 != fragBytes || r2 != expectedHash {
            SipHeap.Release(nameBuf)
            return 0xDEAD9537UL
        }
        var roVmo uint64 = 0UL
        if !SipServiceProtocol.RecvHandleBlocking(ctx.FsEp, out roVmo) {
            SipHeap.Release(nameBuf)
            return 0xDEAD9538UL
        }
        let _ = SipAbi.CapRevoke(roVmo, 1UL)

        var rangeVmo uint64 = 0UL
        var rangeGrant uint64 = 0UL
        if SipAbi.VmoCreate(sliceLen, out rangeVmo) != 0L || SipAbi.VmoGrant(
            rangeVmo,
            rwRights,
            out rangeGrant
        ) != 0L ||
            !SipServiceProtocol
            .SendHandleBlocking(ctx.FsEp, rangeGrant) {
            if rangeGrant != 0UL {
                let _ = SipAbi.CapRevoke(rangeGrant, 1UL)
            }
            if rangeVmo != 0UL {
                let _ = SipAbi.CapRevoke(rangeVmo, 1UL)
            }
            SipHeap.Release(nameBuf)
            return 0xDEAD9539UL
        }
        let rrSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpReadRange,
            0U,
            ctx.AllocReqId(),
            uint64(fragInode),
            sliceOff,
            sliceLen,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        var sliceOk = false
        if rrSt == SipServiceProtocol.RpcOk && r0 == sliceLen && SipAbi.VmoMap(
            0UL,
            rangeVmo,
            StreamScratchBase,
            0UL,
            sliceLen,
            SipAbi.ProtRead,
            out mapped
        ) == 0L {
            sliceOk = SipServiceProtocol.ComputeFnv1a64(StreamScratchBase, sliceLen) == expectedSliceHash
            let _ = SipAbi.VmoUnmap(0UL, rangeVmo, StreamScratchBase, 0UL, sliceLen)
        }
        let _ = SipAbi.CapRevoke(rangeVmo, 1UL)
        if !sliceOk {
            SipHeap.Release(nameBuf)
            return 0xDEAD953AUL
        }

        let _ = SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, nameBuf, 0, fLen)
        let _ = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpUnlink,
            SipServiceProtocol.FsFlagRingPath,
            ctx.AllocReqId(),
            uint64(qualDir),
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(fLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        var usedAfterFrag uint64 = 0UL
        let _ = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpStatVolume,
            0U,
            ctx.AllocReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out usedAfterFrag,
            out r2,
            out r3
        )
        if usedAfterFrag > usedBeforeFrag {
            SipHeap.Release(nameBuf)
            return 0xDEAD953BUL
        }
        i = 0
        while i < holeTotal {
            var nLen int32 = 0
            TextBuf.AppendLiteral(nameBuf, ref nLen, 32, "hole_")
            TextBuf.AppendU64(nameBuf, ref nLen, 32, uint64(i))
            let _ = SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, nameBuf, 0, nLen)
            let _ = SipServiceProtocol.CallSessionBlocking(
                ctx.FsEp,
                ctx.FsRingVaddr,
                SipServiceProtocol.FsOpUnlink,
                SipServiceProtocol.FsFlagRingPath | SipServiceProtocol.FsFlagNoSync,
                ctx.AllocReqId(),
                uint64(qualDir),
                0UL,
                0UL,
                0UL,
                SipServiceProtocol.RingPathOffset,
                uint64(nLen),
                out r0,
                out r1,
                out r2,
                out r3
            )
            i = i + 2
        }
        let _ = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpSyncVolume,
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
        )
        SipHeap.Release(nameBuf)
        return 1UL
    }

    /// Streams a 68 MB (> 64 MB) multi-chunk file across 128 MB allocation groups via FsOpOpenWriteStream/WriteStreamChunk/CommitWriteStream, verifies RpcErrTooLarge on FsOpReadFileRoVmo, validates FsOpReadRange across cold remount, and reclaims all blocks on unlink.
    /// @param ctx Active shell execution context.
    /// @param qualDir Parent test directory inode.
    /// @param seed Deterministic 64-bit boot seed.
    /// @returns 1UL on pass, or 0xDEAD954x on failure.
    private func VerifyMultiGroupStreamingFile(ctx ShellContext, qualDir uint32, seed uint64) uint64 {
        var totalBlks uint64 = 0UL
        var usedBefore uint64 = 0UL
        var liveBefore uint64 = 0UL
        var genBefore uint64 = 0UL
        let st0 = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpStatVolume,
            0U,
            ctx.AllocReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out totalBlks,
            out usedBefore,
            out liveBefore,
            out genBefore
        )
        if st0 != SipServiceProtocol.RpcOk {
            return 0xDEAD9540UL
        }

        let chunks int32 = if totalBlks >= 49152UL {
            17
        } else {
            4
        }
        let expectedTotalBytes = uint64(chunks) * StreamChunkBytes

        let nameBuf = [32]uint8{}
        var nLen int32 = 0
        TextBuf.AppendLiteral(nameBuf, ref nLen, 32, "streaming_68mib_volume.bin")
        let _ = SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, nameBuf, 0, nLen)

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let openSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpOpenWriteStream,
            SipServiceProtocol.FsFlagRingPath,
            ctx.AllocReqId(),
            uint64(qualDir),
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(nLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        if openSt != SipServiceProtocol.RpcOk || r0 == 0UL {
            SipHeap.Release(nameBuf)
            return 0xDEAD9541UL
        }
        let streamId = r0

        var chunkVmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(StreamChunkBytes, out chunkVmo) != 0L || SipAbi.VmoMap(
            0UL,
            chunkVmo,
            StreamScratchBase,
            0UL,
            StreamChunkBytes,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if chunkVmo != 0UL {
                let _ = SipAbi.CapRevoke(chunkVmo, 1UL)
            }
            SipHeap.Release(nameBuf)
            return 0xDEAD9542UL
        }

        let roRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        let rwRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        var expectedHash uint64 = 0xCBF29CE484222325UL
        var c int32 = 0
        while c < chunks {
            let chunkTag = (seed ^ 0x57EA000000000000UL) + (uint64(c) * 0x10001UL)
            SipAbi.WriteU64(StreamScratchBase + 0x00UL, chunkTag)
            SipAbi.WriteU64(StreamScratchBase + (StreamChunkBytes - 8UL), chunkTag ^ 0xA5A5A5A5A5A5A5A5UL)
            expectedHash = SipServiceProtocol.ComputeFnv1a64Continue(expectedHash, StreamScratchBase, StreamChunkBytes)
            SipAbi.MemoryFence()
            var grant uint64 = 0UL
            if SipAbi.VmoGrant(chunkVmo, roRights, out grant) != 0L || !SipServiceProtocol.SendHandleBlocking(
                ctx.FsEp,
                grant
            ) {
                if grant != 0UL {
                    let _ = SipAbi.CapRevoke(grant, 1UL)
                }
                let _ = SipAbi.VmoUnmap(0UL, chunkVmo, StreamScratchBase, 0UL, StreamChunkBytes)
                let _ = SipAbi.CapRevoke(chunkVmo, 1UL)
                SipHeap.Release(nameBuf)
                return 0xDEAD9543UL
            }
            let wcSt = SipServiceProtocol.CallSessionBlocking(
                ctx.FsEp,
                ctx.FsRingVaddr,
                SipServiceProtocol.FsOpWriteStreamChunk,
                0U,
                ctx.AllocReqId(),
                streamId,
                StreamChunkBytes,
                0UL,
                0UL,
                0UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            )
            if wcSt != SipServiceProtocol.RpcOk || r0 != (uint64(c + 1) * StreamChunkBytes) {
                let _ = SipAbi.VmoUnmap(0UL, chunkVmo, StreamScratchBase, 0UL, StreamChunkBytes)
                let _ = SipAbi.CapRevoke(chunkVmo, 1UL)
                SipHeap.Release(nameBuf)
                return 0xDEAD9544UL
            }
            c = c + 1
        }

        let commitSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpCommitWriteStream,
            0U,
            ctx.AllocReqId(),
            streamId,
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
        if commitSt != SipServiceProtocol.RpcOk || r0 == 0UL || r2 != expectedHash {
            let _ = SipAbi.VmoUnmap(0UL, chunkVmo, StreamScratchBase, 0UL, StreamChunkBytes)
            let _ = SipAbi.CapRevoke(chunkVmo, 1UL)
            SipHeap.Release(nameBuf)
            return 0xDEAD9545UL
        }
        let streamInode = uint32(r0)

        let remSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpRemountFromDisk,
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
        )
        if remSt != SipServiceProtocol.RpcOk {
            let _ = SipAbi.VmoUnmap(0UL, chunkVmo, StreamScratchBase, 0UL, StreamChunkBytes)
            let _ = SipAbi.CapRevoke(chunkVmo, 1UL)
            SipHeap.Release(nameBuf)
            return 0xDEAD9546UL
        }

        if expectedTotalBytes > 67108864UL {
            let roErr = SipServiceProtocol.CallSessionBlocking(
                ctx.FsEp,
                ctx.FsRingVaddr,
                SipServiceProtocol.FsOpReadFileRoVmo,
                0U,
                ctx.AllocReqId(),
                uint64(streamInode),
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
            if roErr != SipServiceProtocol.RpcErrTooLarge {
                let _ = SipAbi.VmoUnmap(0UL, chunkVmo, StreamScratchBase, 0UL, StreamChunkBytes)
                let _ = SipAbi.CapRevoke(chunkVmo, 1UL)
                SipHeap.Release(nameBuf)
                return 0xDEAD9547UL
            }
        }

        let checkIdx = [3]int32{}
        checkIdx[0] = 0
        checkIdx[1] = chunks >> 1
        checkIdx[2] = chunks - 1
        var ci int32 = 0
        while ci < 3 {
            let idx = checkIdx[ci]
            let off = uint64(idx) * StreamChunkBytes
            let expectedTag = (seed ^ 0x57EA000000000000UL) + (uint64(idx) * 0x10001UL)
            SipAbi.WriteU64(StreamScratchBase + 0x00UL, 0UL)
            SipAbi.WriteU64(StreamScratchBase + (StreamChunkBytes - 8UL), 0UL)
            var rwGrant uint64 = 0UL
            if SipAbi.VmoGrant(chunkVmo, rwRights, out rwGrant) != 0L || !SipServiceProtocol.SendHandleBlocking(
                ctx.FsEp,
                rwGrant
            ) {
                if rwGrant != 0UL {
                    let _ = SipAbi.CapRevoke(rwGrant, 1UL)
                }
                SipHeap.Release(checkIdx)
                let _ = SipAbi.VmoUnmap(0UL, chunkVmo, StreamScratchBase, 0UL, StreamChunkBytes)
                let _ = SipAbi.CapRevoke(chunkVmo, 1UL)
                SipHeap.Release(nameBuf)
                return 0xDEAD9548UL
            }
            let rrSt = SipServiceProtocol.CallSessionBlocking(
                ctx.FsEp,
                ctx.FsRingVaddr,
                SipServiceProtocol.FsOpReadRange,
                0U,
                ctx.AllocReqId(),
                uint64(streamInode),
                off,
                StreamChunkBytes,
                0UL,
                0UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            )
            if rrSt != SipServiceProtocol.RpcOk ||
                r0 != StreamChunkBytes ||
                r1 != expectedTotalBytes ||
                r2 != expectedHash ||
                SipAbi.ReadU64(StreamScratchBase + 0x00UL) != expectedTag || SipAbi.ReadU64(
                StreamScratchBase + (StreamChunkBytes - 8UL)
            ) != (expectedTag ^ 0xA5A5A5A5A5A5A5A5UL) {
                SipHeap.Release(checkIdx)
                let _ = SipAbi.VmoUnmap(0UL, chunkVmo, StreamScratchBase, 0UL, StreamChunkBytes)
                let _ = SipAbi.CapRevoke(chunkVmo, 1UL)
                SipHeap.Release(nameBuf)
                return 0xDEAD9549UL
            }
            ci = ci + 1
        }
        SipHeap.Release(checkIdx)
        let _ = SipAbi.VmoUnmap(0UL, chunkVmo, StreamScratchBase, 0UL, StreamChunkBytes)
        let _ = SipAbi.CapRevoke(chunkVmo, 1UL)

        let _ = SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, nameBuf, 0, nLen)
        let unSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpUnlink,
            SipServiceProtocol.FsFlagRingPath,
            ctx.AllocReqId(),
            uint64(qualDir),
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(nLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        SipHeap.Release(nameBuf)
        if unSt != SipServiceProtocol.RpcOk {
            return 0xDEAD954AUL
        }

        var usedAfter uint64 = 0UL
        var liveAfter uint64 = 0UL
        var genAfter uint64 = 0UL
        let _ = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpStatVolume,
            0U,
            ctx.AllocReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out totalBlks,
            out usedAfter,
            out liveAfter,
            out genAfter
        )
        if liveAfter != liveBefore || usedAfter > (usedBefore + 4UL) {
            return 0xDEAD954BUL
        }
        return 1UL
    }

    /// Mints ReadWrite and ReadOnly scoped directory sessions under /apps/scoped_app and proves subtree isolation and monotonic rights attenuation.
    /// @param ctx Active shell execution context.
    /// @returns 1UL on pass, or 0xDEAD955x on failure.
    private func VerifyScopedSessions(ctx ShellContext) uint64 {
        var appsId uint32 = 0U
        var appsKind uint32 = 0U
        if !LookupLiteral(ctx, 1U, "/apps", out appsId, out appsKind) || appsId != 4U {
            return 0xDEAD9550UL
        }
        var appDir uint32 = 0U
        if !MkdirLiteral(ctx, appsId, "scoped_app", 0U, out appDir) {
            return 0xDEAD9551UL
        }

        var rwEp uint64 = 0UL
        var rwRingVmo uint64 = 0UL
        if !OpenScopedSession(
            ctx.FsEp,
            ctx.FsRingVaddr,
            ctx,
            appDir,
            SipServiceProtocol.FsSessionRightRead | SipServiceProtocol.FsSessionRightWrite,
            ScopedRingBaseA,
            out rwEp,
            out rwRingVmo
        ) {
            let _ = RmdirLiteral(ctx, appsId, "scoped_app", 0U)
            return 0xDEAD9552UL
        }

        var roEp uint64 = 0UL
        var roRingVmo uint64 = 0UL
        if !OpenScopedSession(
            rwEp,
            ScopedRingBaseA,
            ctx,
            appDir,
            SipServiceProtocol.FsSessionRightRead,
            ScopedRingBaseB,
            out roEp,
            out roRingVmo
        ) {
            CloseScopedSession(rwEp, rwRingVmo, ScopedRingBaseA)
            let _ = RmdirLiteral(ctx, appsId, "scoped_app", 0U)
            return 0xDEAD9553UL
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL

        let escSys = SipServiceProtocol.CallSessionBlocking(
            rwEp,
            ScopedRingBaseA,
            SipServiceProtocol.FsOpStatEntry,
            0U,
            ctx.AllocReqId(),
            2UL,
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
        let escUsers = SipServiceProtocol.CallSessionBlocking(
            rwEp,
            ScopedRingBaseA,
            SipServiceProtocol.FsOpStatEntry,
            0U,
            ctx.AllocReqId(),
            5UL,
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
        if escSys != SipServiceProtocol.RpcErrDenied || escUsers != SipServiceProtocol.RpcErrDenied {
            CloseScopedSession(roEp, roRingVmo, ScopedRingBaseB)
            CloseScopedSession(rwEp, rwRingVmo, ScopedRingBaseA)
            let _ = RmdirLiteral(ctx, appsId, "scoped_app", 0U)
            return 0xDEAD9554UL
        }

        let nameBuf = [16]uint8{}
        var nLen int32 = 0
        TextBuf.AppendLiteral(nameBuf, ref nLen, 16, "sub")
        let _ = SipServiceProtocol.WriteRingPathSlice(ScopedRingBaseB, nameBuf, 0, nLen)
        let roWriteDenial = SipServiceProtocol.CallSessionBlocking(
            roEp,
            ScopedRingBaseB,
            SipServiceProtocol.FsOpMkdir,
            SipServiceProtocol.FsFlagRingPath,
            ctx.AllocReqId(),
            uint64(appDir),
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(nLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        if roWriteDenial != SipServiceProtocol.RpcErrDenied {
            SipHeap.Release(nameBuf)
            CloseScopedSession(roEp, roRingVmo, ScopedRingBaseB)
            CloseScopedSession(rwEp, rwRingVmo, ScopedRingBaseA)
            let _ = RmdirLiteral(ctx, appsId, "scoped_app", 0U)
            return 0xDEAD9555UL
        }

        let _ = SipServiceProtocol.WriteRingPathSlice(ScopedRingBaseA, nameBuf, 0, nLen)
        let rwMkOk = SipServiceProtocol.CallSessionBlocking(
            rwEp,
            ScopedRingBaseA,
            SipServiceProtocol.FsOpMkdir,
            SipServiceProtocol.FsFlagRingPath,
            ctx.AllocReqId(),
            uint64(appDir),
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(nLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        let rwRmOk = SipServiceProtocol.CallSessionBlocking(
            rwEp,
            ScopedRingBaseA,
            SipServiceProtocol.FsOpRmdir,
            SipServiceProtocol.FsFlagRingPath,
            ctx.AllocReqId(),
            uint64(appDir),
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(nLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        SipHeap.Release(nameBuf)
        if rwMkOk != SipServiceProtocol.RpcOk || rwRmOk != SipServiceProtocol.RpcOk {
            CloseScopedSession(roEp, roRingVmo, ScopedRingBaseB)
            CloseScopedSession(rwEp, rwRingVmo, ScopedRingBaseA)
            let _ = RmdirLiteral(ctx, appsId, "scoped_app", 0U)
            return 0xDEAD9556UL
        }

        var badEp uint64 = 0UL
        var badRing uint64 = 0UL
        let escMint = OpenScopedSession(
            roEp,
            ScopedRingBaseB,
            ctx,
            appDir,
            SipServiceProtocol.FsSessionRightRead | SipServiceProtocol.FsSessionRightWrite,
            StreamScratchBase,
            out badEp,
            out badRing
        )
        if escMint {
            CloseScopedSession(badEp, badRing, StreamScratchBase)
            CloseScopedSession(roEp, roRingVmo, ScopedRingBaseB)
            CloseScopedSession(rwEp, rwRingVmo, ScopedRingBaseA)
            let _ = RmdirLiteral(ctx, appsId, "scoped_app", 0U)
            return 0xDEAD9557UL
        }

        let travBuf = [32]uint8{}
        var travLen int32 = 0
        TextBuf.AppendLiteral(travBuf, ref travLen, 32, "../../../../system")
        let _ = SipServiceProtocol.WriteRingPathSlice(ScopedRingBaseB, travBuf, 0, travLen)
        SipHeap.Release(travBuf)
        let clampSt = SipServiceProtocol.CallSessionBlocking(
            roEp,
            ScopedRingBaseB,
            SipServiceProtocol.FsOpLookupPath,
            SipServiceProtocol.FsFlagRingPath,
            ctx.AllocReqId(),
            uint64(appDir),
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(travLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        if clampSt == SipServiceProtocol.RpcOk && r0 == 2UL {
            CloseScopedSession(roEp, roRingVmo, ScopedRingBaseB)
            CloseScopedSession(rwEp, rwRingVmo, ScopedRingBaseA)
            let _ = RmdirLiteral(ctx, appsId, "scoped_app", 0U)
            return 0xDEAD9559UL
        }

        let fmtDeny = SipServiceProtocol.CallSessionBlocking(
            rwEp,
            ScopedRingBaseA,
            SipServiceProtocol.FsOpFormatVolume,
            0U,
            ctx.AllocReqId(),
            SipServiceProtocol.FormatConfirmMagic,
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
        let remDeny = SipServiceProtocol.CallSessionBlocking(
            rwEp,
            ScopedRingBaseA,
            SipServiceProtocol.FsOpRemountFromDisk,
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
        )
        let tearDeny = SipServiceProtocol.CallSessionBlocking(
            rwEp,
            ScopedRingBaseA,
            SipServiceProtocol.FsOpSimulatePowerLoss,
            0U,
            ctx.AllocReqId(),
            SipServiceProtocol.CrashInjectMagic,
            1UL,
            uint64(appDir),
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        let hintDeny = SipServiceProtocol.CallSessionBlocking(
            rwEp,
            ScopedRingBaseA,
            SipServiceProtocol.FsOpSetAllocGroupHint,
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
        )
        if fmtDeny != SipServiceProtocol.RpcErrDenied ||
            remDeny != SipServiceProtocol.RpcErrDenied ||
            tearDeny != SipServiceProtocol.RpcErrDenied ||
            hintDeny != SipServiceProtocol
            .RpcErrDenied {
            CloseScopedSession(roEp, roRingVmo, ScopedRingBaseB)
            CloseScopedSession(rwEp, rwRingVmo, ScopedRingBaseA)
            let _ = RmdirLiteral(ctx, appsId, "scoped_app", 0U)
            return 0xDEAD955AUL
        }

        CloseScopedSession(roEp, roRingVmo, ScopedRingBaseB)
        CloseScopedSession(rwEp, rwRingVmo, ScopedRingBaseA)
        if !RmdirLiteral(ctx, appsId, "scoped_app", 0U) {
            return 0xDEAD9558UL
        }
        return 1UL
    }

    /// Exercises 2-level GroupDescLeaf materialization (leafIdx >= 1) and 64-bit NVMe LBA DMA (lbaHigh != 0 above 2 TB on 16 TB sparse volumes) with cold remount readback and block reclamation.
    /// @param ctx Active shell execution context.
    /// @param qualDir Parent test directory inode.
    /// @param seed Deterministic 64-bit boot seed.
    /// @returns 1UL on pass, or 0xDEAD957x on failure.
    private func VerifyHighGroupAnd64BitLba(ctx ShellContext, qualDir uint32, seed uint64) uint64 {
        var groupCount uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let qSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpSetAllocGroupHint,
            0U,
            ctx.AllocReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out groupCount,
            out r1,
            out r2,
            out r3
        )
        if qSt != SipServiceProtocol.RpcOk || groupCount == 0UL {
            return 0xDEAD9570UL
        }
        if groupCount <= 256UL {
            return 1UL
        }

        var live0 uint64 = 0UL
        var used0 uint64 = 0UL
        var r0 uint64 = 0UL
        let st0 = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpStatVolume,
            0U,
            ctx.AllocReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out used0,
            out live0,
            out r3
        )
        if st0 != SipServiceProtocol.RpcOk {
            return 0xDEAD9571UL
        }

        let targetGroup = groupCount - 1UL
        let setSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpSetAllocGroupHint,
            0U,
            ctx.AllocReqId(),
            targetGroup,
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
        if setSt != SipServiceProtocol.RpcOk {
            return 0xDEAD9572UL
        }

        var highDir uint32 = 0U
        if !MkdirLiteral(ctx, qualDir, "high_ag_dir", 0U, out highDir) || highDir == 0U {
            let _ = SipServiceProtocol.CallSessionBlocking(
                ctx.FsEp,
                ctx.FsRingVaddr,
                SipServiceProtocol.FsOpSetAllocGroupHint,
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
            )
            return 0xDEAD9573UL
        }

        let fileBytes uint64 = 65536UL
        let sliceOff uint64 = 4096UL + 77UL
        let sliceLen uint64 = 8192UL
        var fileVmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(fileBytes, out fileVmo) != 0L || SipAbi.VmoMap(
            0UL,
            fileVmo,
            StreamScratchBase,
            0UL,
            fileBytes,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if fileVmo != 0UL {
                let _ = SipAbi.CapRevoke(fileVmo, 1UL)
            }
            let _ = RmdirLiteral(ctx, qualDir, "high_ag_dir", 0U)
            return 0xDEAD9574UL
        }
        var w uint64 = 0UL
        while w < (fileBytes >> 3) {
            SipAbi.WriteU64(StreamScratchBase + (w * 8UL), (seed ^ 0x1671B00000000000UL) + (w * 0xBF58476D1CE4E5B9UL))
            w = w + 1UL
        }
        let expectedHash = SipServiceProtocol.ComputeFnv1a64(StreamScratchBase, fileBytes)
        let expectedSliceHash = SipServiceProtocol.ComputeFnv1a64(StreamScratchBase + sliceOff, sliceLen)
        let _ = SipAbi.VmoUnmap(0UL, fileVmo, StreamScratchBase, 0UL, fileBytes)

        let roRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        let rwRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        var grant uint64 = 0UL
        if SipAbi.VmoGrant(fileVmo, roRights, out grant) != 0L || !SipServiceProtocol.SendHandleBlocking(
            ctx.FsEp,
            grant
        ) {
            if grant != 0UL {
                let _ = SipAbi.CapRevoke(grant, 1UL)
            }
            let _ = SipAbi.CapRevoke(fileVmo, 1UL)
            let _ = RmdirLiteral(ctx, qualDir, "high_ag_dir", 0U)
            return 0xDEAD9575UL
        }
        let nameBuf = [32]uint8{}
        var nLen int32 = 0
        TextBuf.AppendLiteral(nameBuf, ref nLen, 32, "high_lba64.bin")
        let _ = SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, nameBuf, 0, nLen)
        let wSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpWriteFile,
            SipServiceProtocol.FsFlagRingPath,
            ctx.AllocReqId(),
            uint64(highDir),
            fileBytes,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(nLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        let _ = SipAbi.CapRevoke(fileVmo, 1UL)
        if wSt != SipServiceProtocol.RpcOk || r2 != expectedHash {
            SipHeap.Release(nameBuf)
            let _ = RmdirLiteral(ctx, qualDir, "high_ag_dir", 0U)
            return 0xDEAD9576UL
        }
        let highFileInode = uint32(r0)

        var usedWithFile uint64 = 0UL
        let _ = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpStatVolume,
            0U,
            ctx.AllocReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out usedWithFile,
            out r2,
            out r3
        )

        let remSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpRemountFromDisk,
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
        )
        if remSt != SipServiceProtocol.RpcOk {
            SipHeap.Release(nameBuf)
            return 0xDEAD9577UL
        }

        let statSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpStatEntry,
            0U,
            ctx.AllocReqId(),
            uint64(highFileInode),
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
        if statSt != SipServiceProtocol.RpcOk ||
            r0 != 2UL ||
            r1 != fileBytes ||
            r2 != expectedHash ||
            r3 != uint64(highDir) {
            SipHeap.Release(nameBuf)
            return 0xDEAD9578UL
        }

        let roSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpReadFileRoVmo,
            0U,
            ctx.AllocReqId(),
            uint64(highFileInode),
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
        var roVmo uint64 = 0UL
        if roSt != SipServiceProtocol.RpcOk ||
            r1 != fileBytes ||
            r2 != expectedHash ||
            !SipServiceProtocol
            .RecvHandleBlocking(ctx.FsEp, out roVmo) {
            if roVmo != 0UL {
                let _ = SipAbi.CapRevoke(roVmo, 1UL)
            }
            SipHeap.Release(nameBuf)
            return 0xDEAD9579UL
        }
        var roOk = false
        if SipAbi.VmoMap(0UL, roVmo, StreamScratchBase, 0UL, fileBytes, SipAbi.ProtRead, out mapped) == 0L {
            roOk = SipServiceProtocol.ComputeFnv1a64(StreamScratchBase, fileBytes) == expectedHash
            let _ = SipAbi.VmoUnmap(0UL, roVmo, StreamScratchBase, 0UL, fileBytes)
        }
        let _ = SipAbi.CapRevoke(roVmo, 1UL)
        if !roOk {
            SipHeap.Release(nameBuf)
            return 0xDEAD957AUL
        }

        var rangeVmo uint64 = 0UL
        var rangeGrant uint64 = 0UL
        if SipAbi.VmoCreate(sliceLen, out rangeVmo) != 0L || SipAbi.VmoGrant(
            rangeVmo,
            rwRights,
            out rangeGrant
        ) != 0L ||
            !SipServiceProtocol
            .SendHandleBlocking(ctx.FsEp, rangeGrant) {
            if rangeGrant != 0UL {
                let _ = SipAbi.CapRevoke(rangeGrant, 1UL)
            }
            if rangeVmo != 0UL {
                let _ = SipAbi.CapRevoke(rangeVmo, 1UL)
            }
            SipHeap.Release(nameBuf)
            return 0xDEAD957BUL
        }
        let rrSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpReadRange,
            0U,
            ctx.AllocReqId(),
            uint64(highFileInode),
            sliceOff,
            sliceLen,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        var sliceOk = false
        if rrSt == SipServiceProtocol.RpcOk && r0 == sliceLen && SipAbi.VmoMap(
            0UL,
            rangeVmo,
            StreamScratchBase,
            0UL,
            sliceLen,
            SipAbi.ProtRead,
            out mapped
        ) == 0L {
            sliceOk = SipServiceProtocol.ComputeFnv1a64(StreamScratchBase, sliceLen) == expectedSliceHash
            let _ = SipAbi.VmoUnmap(0UL, rangeVmo, StreamScratchBase, 0UL, sliceLen)
        }
        let _ = SipAbi.CapRevoke(rangeVmo, 1UL)
        if !sliceOk {
            SipHeap.Release(nameBuf)
            return 0xDEAD957CUL
        }

        let _ = SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, nameBuf, 0, nLen)
        let unSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpUnlink,
            SipServiceProtocol.FsFlagRingPath,
            ctx.AllocReqId(),
            uint64(highDir),
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(nLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        SipHeap.Release(nameBuf)
        if unSt != SipServiceProtocol.RpcOk || !RmdirLiteral(ctx, qualDir, "high_ag_dir", 0U) {
            return 0xDEAD957DUL
        }
        let _ = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpSetAllocGroupHint,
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
        )
        var usedAfter uint64 = 0UL
        var liveAfter uint64 = 0UL
        let stAfter = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpStatVolume,
            0U,
            ctx.AllocReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out usedAfter,
            out liveAfter,
            out r3
        )
        if stAfter != SipServiceProtocol.RpcOk || liveAfter != live0 || (usedAfter + 17UL) > usedWithFile {
            return 0xDEAD957EUL
        }
        return 1UL
    }

    /// Verifies FsFlagCreateExclusive, cross-directory and self FsOpRename (with and without FsFlagReplaceExisting), cycle and protected-root rename rejections, and abandoned write-stream disconnect rollback.
    /// @param ctx Active shell execution context.
    /// @param qualDir Parent test directory inode.
    /// @param seed Deterministic 64-bit boot seed.
    /// @returns 1UL on pass, or 0xDEAD958x on failure.
    private func VerifyFlagsRenameAndStreamAbort(ctx ShellContext, qualDir uint32, seed uint64) uint64 {
        var renA uint32 = 0U
        var renASub uint32 = 0U
        var renB uint32 = 0U
        if !MkdirLiteral(ctx, qualDir, "ren_a", 0U, out renA) ||
            !MkdirLiteral(ctx, renA, "sub", 0U, out renASub) ||
            !MkdirLiteral(ctx, qualDir, "ren_b", 0U, out renB) {
            return 0xDEAD9580UL
        }

        let roRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        var vmoA uint64 = 0UL
        var vmoB uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out vmoA) != 0L || SipAbi.VmoMap(
            0UL,
            vmoA,
            StreamScratchBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if vmoA != 0UL {
                let _ = SipAbi.CapRevoke(vmoA, 1UL)
            }
            return 0xDEAD9581UL
        }
        SipAbi.WriteU64(StreamScratchBase, seed ^ 0xAAAA111122223333UL)
        let hashA = SipServiceProtocol.ComputeFnv1a64(StreamScratchBase, 4096UL)
        let _ = SipAbi.VmoUnmap(0UL, vmoA, StreamScratchBase, 0UL, 4096UL)

        if SipAbi.VmoCreate(8192UL, out vmoB) != 0L || SipAbi.VmoMap(
            0UL,
            vmoB,
            StreamScratchBase,
            0UL,
            8192UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if vmoB != 0UL {
                let _ = SipAbi.CapRevoke(vmoB, 1UL)
            }
            let _ = SipAbi.CapRevoke(vmoA, 1UL)
            return 0xDEAD9581UL
        }
        SipAbi.WriteU64(StreamScratchBase, seed ^ 0xBBBB444455556666UL)
        SipAbi.WriteU64(StreamScratchBase + 4096UL, seed ^ 0xCCCC777788889999UL)
        let hashB = SipServiceProtocol.ComputeFnv1a64(StreamScratchBase, 8192UL)
        let _ = SipAbi.VmoUnmap(0UL, vmoB, StreamScratchBase, 0UL, 8192UL)

        let nameBuf = [64]uint8{}
        var nLen int32 = 0
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        var grant uint64 = 0UL

        TextBuf.AppendLiteral(nameBuf, ref nLen, 64, "src.bin")
        let _ = SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, nameBuf, 0, nLen)
        if SipAbi.VmoGrant(vmoA, roRights, out grant) != 0L || !SipServiceProtocol.SendHandleBlocking(ctx.FsEp, grant) {
            if grant != 0UL {
                let _ = SipAbi.CapRevoke(grant, 1UL)
            }
            let _ = SipAbi.CapRevoke(vmoA, 1UL)
            let _ = SipAbi.CapRevoke(vmoB, 1UL)
            SipHeap.Release(nameBuf)
            return 0xDEAD9582UL
        }
        let exOk = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpWriteFile,
            SipServiceProtocol.FsFlagRingPath | SipServiceProtocol.FsFlagCreateExclusive,
            ctx.AllocReqId(),
            uint64(renA),
            4096UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(nLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        if exOk != SipServiceProtocol.RpcOk || r2 != hashA {
            let _ = SipAbi.CapRevoke(vmoA, 1UL)
            let _ = SipAbi.CapRevoke(vmoB, 1UL)
            SipHeap.Release(nameBuf)
            return 0xDEAD9583UL
        }
        let srcInode = uint32(r0)

        let _ = SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, nameBuf, 0, nLen)
        if SipAbi.VmoGrant(vmoB, roRights, out grant) != 0L || !SipServiceProtocol.SendHandleBlocking(ctx.FsEp, grant) {
            if grant != 0UL {
                let _ = SipAbi.CapRevoke(grant, 1UL)
            }
            let _ = SipAbi.CapRevoke(vmoA, 1UL)
            let _ = SipAbi.CapRevoke(vmoB, 1UL)
            SipHeap.Release(nameBuf)
            return 0xDEAD9584UL
        }
        let exDup = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpWriteFile,
            SipServiceProtocol.FsFlagRingPath | SipServiceProtocol.FsFlagCreateExclusive,
            ctx.AllocReqId(),
            uint64(renA),
            8192UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(nLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        let _ = SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, nameBuf, 0, nLen)
        let exStreamDup = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpOpenWriteStream,
            SipServiceProtocol.FsFlagRingPath | SipServiceProtocol.FsFlagCreateExclusive,
            ctx.AllocReqId(),
            uint64(renA),
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(nLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        let _ = SipAbi.CapRevoke(vmoA, 1UL)
        if exDup != SipServiceProtocol.RpcErrExists || exStreamDup != SipServiceProtocol.RpcErrExists {
            let _ = SipAbi.CapRevoke(vmoB, 1UL)
            SipHeap.Release(nameBuf)
            return 0xDEAD9585UL
        }

        let dstBuf = [32]uint8{}
        var dstLen int32 = 0
        TextBuf.AppendLiteral(dstBuf, ref dstLen, 32, "dst_utf8_")
        dstBuf[dstLen] = 0xC3U
        dstBuf[dstLen + 1] = 0xA9U
        dstLen = dstLen + 2
        TextBuf.AppendLiteral(dstBuf, ref dstLen, 32, ".bin")

        let _ = SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, dstBuf, 0, dstLen)
        let mvSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpRename,
            SipServiceProtocol.FsFlagRingPath,
            ctx.AllocReqId(),
            uint64(srcInode),
            uint64(renB),
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(dstLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        let stMoved = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpStatEntry,
            0U,
            ctx.AllocReqId(),
            uint64(srcInode),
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
        if mvSt != SipServiceProtocol.RpcOk ||
            stMoved != SipServiceProtocol.RpcOk ||
            r2 != hashA ||
            r3 != uint64(renB) {
            let _ = SipAbi.CapRevoke(vmoB, 1UL)
            SipHeap.Release(dstBuf)
            SipHeap.Release(nameBuf)
            return 0xDEAD9586UL
        }

        let _ = SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, dstBuf, 0, dstLen)
        let selfNoRep = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpRename,
            SipServiceProtocol.FsFlagRingPath,
            ctx.AllocReqId(),
            uint64(srcInode),
            uint64(renB),
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(dstLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        let _ = SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, dstBuf, 0, dstLen)
        let selfRep = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpRename,
            SipServiceProtocol.FsFlagRingPath | SipServiceProtocol.FsFlagReplaceExisting,
            ctx.AllocReqId(),
            uint64(srcInode),
            uint64(renB),
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(dstLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        let stSelf = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpStatEntry,
            0U,
            ctx.AllocReqId(),
            uint64(srcInode),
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
        if selfNoRep != SipServiceProtocol.RpcOk ||
            selfRep != SipServiceProtocol.RpcOk ||
            stSelf != SipServiceProtocol.RpcOk ||
            r2 != hashA {
            let _ = SipAbi.CapRevoke(vmoB, 1UL)
            SipHeap.Release(dstBuf)
            SipHeap.Release(nameBuf)
            return 0xDEAD9587UL
        }

        nLen = 0
        TextBuf.AppendLiteral(nameBuf, ref nLen, 64, "new.bin")
        let _ = SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, nameBuf, 0, nLen)
        if SipAbi.VmoGrant(vmoB, roRights, out grant) != 0L || !SipServiceProtocol.SendHandleBlocking(ctx.FsEp, grant) {
            if grant != 0UL {
                let _ = SipAbi.CapRevoke(grant, 1UL)
            }
            let _ = SipAbi.CapRevoke(vmoB, 1UL)
            SipHeap.Release(dstBuf)
            SipHeap.Release(nameBuf)
            return 0xDEAD9588UL
        }
        let wNew = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpWriteFile,
            SipServiceProtocol.FsFlagRingPath,
            ctx.AllocReqId(),
            uint64(renA),
            8192UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(nLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        let _ = SipAbi.CapRevoke(vmoB, 1UL)
        if wNew != SipServiceProtocol.RpcOk || r2 != hashB {
            SipHeap.Release(dstBuf)
            SipHeap.Release(nameBuf)
            return 0xDEAD9588UL
        }
        let newInode = uint32(r0)

        let _ = SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, dstBuf, 0, dstLen)
        let repDenied = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpRename,
            SipServiceProtocol.FsFlagRingPath,
            ctx.AllocReqId(),
            uint64(newInode),
            uint64(renB),
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(dstLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        let _ = SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, dstBuf, 0, dstLen)
        let repOk = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpRename,
            SipServiceProtocol.FsFlagRingPath | SipServiceProtocol.FsFlagReplaceExisting,
            ctx.AllocReqId(),
            uint64(newInode),
            uint64(renB),
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(dstLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        let stOldGone = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpStatEntry,
            0U,
            ctx.AllocReqId(),
            uint64(srcInode),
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
        let stNewAtDst = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpStatEntry,
            0U,
            ctx.AllocReqId(),
            uint64(newInode),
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
        if repDenied != SipServiceProtocol.RpcErrExists ||
            repOk != SipServiceProtocol.RpcOk ||
            stOldGone != SipServiceProtocol.RpcErrNotFound ||
            stNewAtDst != SipServiceProtocol.RpcOk ||
            r1 != 8192UL ||
            r2 != hashB ||
            r3 != uint64(renB) {
            SipHeap.Release(dstBuf)
            SipHeap.Release(nameBuf)
            return 0xDEAD9589UL
        }

        nLen = 0
        TextBuf.AppendLiteral(nameBuf, ref nLen, 64, "loop")
        let _ = SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, nameBuf, 0, nLen)
        let cycSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpRename,
            SipServiceProtocol.FsFlagRingPath,
            ctx.AllocReqId(),
            uint64(renA),
            uint64(renASub),
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(nLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        nLen = 0
        TextBuf.AppendLiteral(nameBuf, ref nLen, 64, "stolen_sys")
        let _ = SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, nameBuf, 0, nLen)
        let protSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpRename,
            SipServiceProtocol.FsFlagRingPath,
            ctx.AllocReqId(),
            2UL,
            uint64(renB),
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(nLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        if cycSt != SipServiceProtocol.RpcErrInvalid || protSt != SipServiceProtocol.RpcErrDenied {
            SipHeap.Release(dstBuf)
            SipHeap.Release(nameBuf)
            return 0xDEAD958AUL
        }

        let _ = SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, dstBuf, 0, dstLen)
        let unDst = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpUnlink,
            SipServiceProtocol.FsFlagRingPath,
            ctx.AllocReqId(),
            uint64(renB),
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(dstLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        SipHeap.Release(dstBuf)
        if unDst != SipServiceProtocol.RpcOk ||
            !RmdirLiteral(ctx, renA, "sub", 0U) ||
            !RmdirLiteral(ctx, qualDir, "ren_a", 0U) ||
            !RmdirLiteral(ctx, qualDir, "ren_b", 0U) {
            SipHeap.Release(nameBuf)
            return 0xDEAD958BUL
        }

        var usedBeforeAbort uint64 = 0UL
        var liveBeforeAbort uint64 = 0UL
        let _ = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpStatVolume,
            0U,
            ctx.AllocReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out usedBeforeAbort,
            out liveBeforeAbort,
            out r3
        )

        var abortEp uint64 = 0UL
        var abortRing uint64 = 0UL
        if !OpenScopedSession(
            ctx.FsEp,
            ctx.FsRingVaddr,
            ctx,
            qualDir,
            SipServiceProtocol.FsSessionRightRead | SipServiceProtocol.FsSessionRightWrite,
            ScopedRingBaseA,
            out abortEp,
            out abortRing
        ) {
            SipHeap.Release(nameBuf)
            return 0xDEAD958CUL
        }

        nLen = 0
        TextBuf.AppendLiteral(nameBuf, ref nLen, 64, "abandoned_stream.bin")
        let _ = SipServiceProtocol.WriteRingPathSlice(ScopedRingBaseA, nameBuf, 0, nLen)
        let openAb = SipServiceProtocol.CallSessionBlocking(
            abortEp,
            ScopedRingBaseA,
            SipServiceProtocol.FsOpOpenWriteStream,
            SipServiceProtocol.FsFlagRingPath,
            ctx.AllocReqId(),
            uint64(qualDir),
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(nLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        SipHeap.Release(nameBuf)
        if openAb != SipServiceProtocol.RpcOk || r0 == 0UL {
            CloseScopedSession(abortEp, abortRing, ScopedRingBaseA)
            return 0xDEAD958DUL
        }
        let abStreamId = r0

        var chunkVmo uint64 = 0UL
        var chunkGrant uint64 = 0UL
        if SipAbi.VmoCreate(StreamChunkBytes, out chunkVmo) != 0L || SipAbi.VmoGrant(
            chunkVmo,
            roRights,
            out chunkGrant
        ) != 0L ||
            !SipServiceProtocol
            .SendHandleBlocking(abortEp, chunkGrant) {
            if chunkGrant != 0UL {
                let _ = SipAbi.CapRevoke(chunkGrant, 1UL)
            }
            if chunkVmo != 0UL {
                let _ = SipAbi.CapRevoke(chunkVmo, 1UL)
            }
            CloseScopedSession(abortEp, abortRing, ScopedRingBaseA)
            return 0xDEAD958EUL
        }
        let wrAb = SipServiceProtocol.CallSessionBlocking(
            abortEp,
            ScopedRingBaseA,
            SipServiceProtocol.FsOpWriteStreamChunk,
            0U,
            ctx.AllocReqId(),
            abStreamId,
            StreamChunkBytes,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        let _ = SipAbi.CapRevoke(chunkVmo, 1UL)
        CloseScopedSession(abortEp, abortRing, ScopedRingBaseA)
        if wrAb != SipServiceProtocol.RpcOk {
            return 0xDEAD958EUL
        }

        let _ = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpSyncVolume,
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
        )
        let _ = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpSyncVolume,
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
        )

        var usedAfterAbort uint64 = 0UL
        var liveAfterAbort uint64 = 0UL
        let stAb = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpStatVolume,
            0U,
            ctx.AllocReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out usedAfterAbort,
            out liveAfterAbort,
            out r3
        )
        var ghostId uint32 = 0U
        var ghostKind uint32 = 0U
        if stAb != SipServiceProtocol.RpcOk ||
            usedAfterAbort > usedBeforeAbort ||
            liveAfterAbort != liveBeforeAbort ||
            (LookupLiteral(ctx, qualDir, "abandoned_stream.bin", out ghostId, out ghostKind) && ghostId != 0U) {
            return 0xDEAD958FUL
        }
        return 1UL
    }

    /// Exercises mid-commit CoW metadata tearing (mode 1) and torn inactive superblock checksum (mode 2) and verifies exact cold-mount recovery with zero leaked blocks.
    /// @param ctx Active shell execution context.
    /// @param qualDir Live directory inode used for mode 1 uncommitted writes.
    /// @returns 1UL on pass, or 0xDEAD956x on failure.
    private func VerifyPowerLossTearRecovery(ctx ShellContext, qualDir uint32) uint64 {
        var total0 uint64 = 0UL
        var used0 uint64 = 0UL
        var live0 uint64 = 0UL
        var gen0 uint64 = 0UL
        let s0 = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpStatVolume,
            0U,
            ctx.AllocReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out total0,
            out used0,
            out live0,
            out gen0
        )
        if s0 != SipServiceProtocol.RpcOk {
            return 0xDEAD9560UL
        }

        var g1 uint64 = 0UL
        var u1 uint64 = 0UL
        var l1 uint64 = 0UL
        var r3 uint64 = 0UL
        let t1 = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpSimulatePowerLoss,
            0U,
            ctx.AllocReqId(),
            SipServiceProtocol.CrashInjectMagic,
            1UL,
            uint64(qualDir),
            0UL,
            0UL,
            0UL,
            out g1,
            out u1,
            out l1,
            out r3
        )
        if t1 != SipServiceProtocol.RpcOk || g1 != gen0 || u1 != used0 || l1 != live0 {
            return 0xDEAD9561UL
        }

        var ghostId uint32 = 0U
        var ghostKind uint32 = 0U
        if LookupLiteral(ctx, qualDir, "__cow_tear_uncommitted.bin", out ghostId, out ghostKind) && ghostId != 0U {
            return 0xDEAD9562UL
        }

        let t2 = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpSimulatePowerLoss,
            0U,
            ctx.AllocReqId(),
            SipServiceProtocol.CrashInjectMagic,
            2UL,
            uint64(qualDir),
            0UL,
            0UL,
            0UL,
            out g1,
            out u1,
            out l1,
            out r3
        )
        if t2 != SipServiceProtocol.RpcOk || g1 != gen0 || u1 != used0 || l1 != live0 {
            return 0xDEAD9563UL
        }
        return 1UL
    }

    /// Resolves a literal UTF-8 path via FsOpLookupPath.
    /// @param ctx Active shell execution context.
    /// @param baseDir Starting directory inode.
    /// @param pathLit Literal path string.
    /// @param outInode Receives resolved inode (0 if absent).
    /// @param outKind Receives inode kind.
    /// @returns True when FsOpLookupPath returned RpcOk.
    private func LookupLiteral(
        ctx ShellContext,
        baseDir uint32,
        pathLit string,
        out outInode uint32,
        out outKind uint32
    ) bool {
        outInode = 0U
        outKind = 0U
        let buf = [128]uint8{}
        var len int32 = 0
        TextBuf.AppendLiteral(buf, ref len, 128, pathLit)
        let ok = SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, buf, 0, len)
        SipHeap.Release(buf)
        if !ok {
            return false
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpLookupPath,
            SipServiceProtocol.FsFlagRingPath,
            ctx.AllocReqId(),
            uint64(baseDir),
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(len),
            out r0,
            out r1,
            out r2,
            out r3
        )
        if st != SipServiceProtocol.RpcOk {
            return false
        }
        outInode = uint32(r0)
        outKind = uint32(r2 & 0xFFFFUL)
        return true
    }

    /// Creates a directory by literal name via FsOpMkdir with FsFlagRingPath.
    /// @param ctx Active shell execution context.
    /// @param parentDir Parent directory inode.
    /// @param nameLit Literal directory name.
    /// @param extraFlags Additional FsFlag* bits.
    /// @param outInode Receives created directory inode.
    /// @returns True on RpcOk.
    private func MkdirLiteral(
        ctx ShellContext,
        parentDir uint32,
        nameLit string,
        extraFlags uint32,
        out outInode uint32
    ) bool {
        outInode = 0U
        let buf = [64]uint8{}
        var len int32 = 0
        TextBuf.AppendLiteral(buf, ref len, 64, nameLit)
        let ok = SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, buf, 0, len)
        SipHeap.Release(buf)
        if !ok {
            return false
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpMkdir,
            SipServiceProtocol.FsFlagRingPath | extraFlags,
            ctx.AllocReqId(),
            uint64(parentDir),
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(len),
            out r0,
            out r1,
            out r2,
            out r3
        )
        if st != SipServiceProtocol.RpcOk || r0 == 0UL {
            return false
        }
        outInode = uint32(r0)
        return true
    }

    /// Removes an empty directory by literal name via FsOpRmdir with FsFlagRingPath.
    /// @param ctx Active shell execution context.
    /// @param parentDir Parent directory inode.
    /// @param nameLit Literal directory name.
    /// @param extraFlags Additional FsFlag* bits.
    /// @returns True on RpcOk.
    private func RmdirLiteral(ctx ShellContext, parentDir uint32, nameLit string, extraFlags uint32) bool {
        let buf = [64]uint8{}
        var len int32 = 0
        TextBuf.AppendLiteral(buf, ref len, 64, nameLit)
        let ok = SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, buf, 0, len)
        SipHeap.Release(buf)
        if !ok {
            return false
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        return SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpRmdir,
            SipServiceProtocol.FsFlagRingPath | extraFlags,
            ctx.AllocReqId(),
            uint64(parentDir),
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(len),
            out r0,
            out r1,
            out r2,
            out r3
        ) == SipServiceProtocol.RpcOk
    }

    /// Verifies multi-volume `/volumes/<label>` mounting (secondary BasaltFS + auto-probed read-only FAT32 with VFAT LFN), cross-mount rename rejection, scoped unmount protection, `volume list`, `UartAnsiDecoder`, and `DirOpConsoleSerialIo`.
    /// @param ctx Active shell IPC context.
    /// @returns 1UL on pass, or a diagnostic `0xDEAD95Ex` failure code.
    private func VerifyMultiVolumeAndUartConsole(ctx ShellContext) uint64 {
        let uartErr = VerifyUartAnsiDecoderAndSerialIo(ctx)
        if uartErr != 1UL {
            return uartErr
        }

        let dataBytes uint64 = 2097152UL
        let fatBytes uint64 = 34111488UL
        var dataVmo uint64 = 0UL
        var dataGrant uint64 = 0UL
        var fatVmo uint64 = 0UL
        var fatGrant uint64 = 0UL
        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(dataBytes, out dataVmo) != 0L {
            return 0xDEAD95E0UL
        }
        if SipAbi.VmoGrant(dataVmo, rwGrant, out dataGrant) != 0L {
            let _ = SipAbi.CapRevoke(dataVmo, 1UL)
            return 0xDEAD95E0UL
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let labelData = "data"
        if !WriteFsRingLiteral(ctx.FsRingVaddr, labelData) || !SipServiceProtocol.SendHandleBlocking(
            ctx.FsEp,
            dataGrant
        ) {
            let _ = SipAbi.CapRevoke(dataVmo, 1UL)
            return 0xDEAD95E1UL
        }
        let mntDataSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpMountVolume,
            SipServiceProtocol.FsFlagRingPath | SipServiceProtocol.FsFlagMountRamVmo,
            ctx.AllocReqId(),
            dataBytes,
            uint64(SipServiceProtocol.MountFsKindBasaltFs),
            SipServiceProtocol.FormatConfirmMagic,
            0UL,
            SipServiceProtocol.RingPathOffset,
            4UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        let dataIsMnt = SipServiceProtocol.IsMountedInode(uint32(r0))
        let dataKindOk = r1 == uint64(SipServiceProtocol.MountFsKindBasaltFs)
        if mntDataSt != SipServiceProtocol.RpcOk || !dataIsMnt || !dataKindOk {
            let _ = SipAbi.CapRevoke(dataVmo, 1UL)
            return 0xDEAD95E2UL
        }
        let dataRootIno = uint32(r0)

        var fileVmo uint64 = 0UL
        var fileRoGrant uint64 = 0UL
        var mapped uint64 = 0UL
        let roGrant = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(4096UL, out fileVmo) != 0L {
            let _ = UnmountLiteral(ctx, "data")
            let _ = SipAbi.CapRevoke(dataVmo, 1UL)
            return 0xDEAD95E3UL
        }
        let mapF = SipAbi.VmoMap(0UL, fileVmo, StreamScratchBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped)
        if mapF != 0L {
            let _ = SipAbi.CapRevoke(fileVmo, 1UL)
            let _ = UnmountLiteral(ctx, "data")
            let _ = SipAbi.CapRevoke(dataVmo, 1UL)
            return 0xDEAD95E3UL
        }
        let payload = "hello-vol2"
        var pi int32 = 0
        while pi < payload.Length {
            SipAbi.WriteU8(StreamScratchBase + uint64(pi), uint8(payload[pi]))
            pi = pi + 1
        }
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, fileVmo, StreamScratchBase, 0UL, 4096UL)

        let gFile = SipAbi.VmoGrant(fileVmo, roGrant, out fileRoGrant)
        var sendFileOk = gFile == 0L && WriteFsRingLiteral(ctx.FsRingVaddr, "note.txt")
        if sendFileOk {
            sendFileOk = SipServiceProtocol.SendHandleBlocking(ctx.FsEp, fileRoGrant)
        }
        if !sendFileOk {
            let _ = SipAbi.CapRevoke(fileVmo, 1UL)
            let _ = UnmountLiteral(ctx, "data")
            let _ = SipAbi.CapRevoke(dataVmo, 1UL)
            return 0xDEAD95E3UL
        }
        let wrDataSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpWriteFile,
            SipServiceProtocol.FsFlagRingPath,
            ctx.AllocReqId(),
            uint64(dataRootIno),
            10UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            8UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        let _ = SipAbi.CapRevoke(fileVmo, 1UL)
        if wrDataSt != SipServiceProtocol.RpcOk || !SipServiceProtocol.IsMountedInode(uint32(r0)) {
            let _ = UnmountLiteral(ctx, "data")
            let _ = SipAbi.CapRevoke(dataVmo, 1UL)
            return 0xDEAD95E4UL
        }

        var noteIno uint32 = 0U
        var noteKind uint32 = 0U
        let gotNote = LookupLiteral(ctx, 1U, "/volumes/data/note.txt", out noteIno, out noteKind)
        if !gotNote || !SipServiceProtocol.IsMountedInode(noteIno) || noteKind != 2U {
            let _ = UnmountLiteral(ctx, "data")
            let _ = SipAbi.CapRevoke(dataVmo, 1UL)
            return 0xDEAD95E5UL
        }

        if !WriteFsRingLiteral(ctx.FsRingVaddr, "note.txt") {
            let _ = UnmountLiteral(ctx, "data")
            let _ = SipAbi.CapRevoke(dataVmo, 1UL)
            return 0xDEAD95E5UL
        }
        let crossRenSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpRename,
            SipServiceProtocol.FsFlagRingPath,
            ctx.AllocReqId(),
            uint64(dataRootIno),
            1UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            8UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if crossRenSt != SipServiceProtocol.RpcErrInvalid {
            let _ = UnmountLiteral(ctx, "data")
            let _ = SipAbi.CapRevoke(dataVmo, 1UL)
            return 0xDEAD95E6UL
        }

        if !BuildSynthesizedFat32Vmo(fatBytes, out fatVmo) {
            let _ = UnmountLiteral(ctx, "data")
            let _ = SipAbi.CapRevoke(dataVmo, 1UL)
            return 0xDEAD95E7UL
        }
        let gFat = SipAbi.VmoGrant(fatVmo, roGrant, out fatGrant)
        if gFat != 0L || !WriteFsRingLiteral(ctx.FsRingVaddr, "usb") || !SipServiceProtocol.SendHandleBlocking(
            ctx.FsEp,
            fatGrant
        ) {
            let _ = SipAbi.CapRevoke(fatVmo, 1UL)
            let _ = UnmountLiteral(ctx, "data")
            let _ = SipAbi.CapRevoke(dataVmo, 1UL)
            return 0xDEAD95E7UL
        }
        let mntFatSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpMountVolume,
            SipServiceProtocol.FsFlagRingPath | SipServiceProtocol.FsFlagMountRamVmo,
            ctx.AllocReqId(),
            fatBytes,
            uint64(SipServiceProtocol.MountFsKindAuto),
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            3UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        let fatIsMnt = SipServiceProtocol.IsMountedInode(uint32(r0))
        let fatKindOk = r1 == uint64(SipServiceProtocol.MountFsKindFat32)
        if mntFatSt != SipServiceProtocol.RpcOk || !fatIsMnt || !fatKindOk {
            let _ = SipAbi.CapRevoke(fatVmo, 1UL)
            let _ = UnmountLiteral(ctx, "data")
            let _ = SipAbi.CapRevoke(dataVmo, 1UL)
            return 0xDEAD95E8UL
        }
        let usbRootIno = uint32(r0)

        var lfnIno uint32 = 0U
        var lfnKind uint32 = 0U
        let gotLfn = LookupLiteral(ctx, 1U, "/volumes/usb/SurfaceNotes.txt", out lfnIno, out lfnKind)
        if !gotLfn || !SipServiceProtocol.IsMountedInode(lfnIno) || lfnKind != 2U {
            let _ = UnmountLiteral(ctx, "usb")
            let _ = UnmountLiteral(ctx, "data")
            let _ = SipAbi.CapRevoke(fatVmo, 1UL)
            let _ = SipAbi.CapRevoke(dataVmo, 1UL)
            return 0xDEAD95E9UL
        }

        let rdLfnSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpReadFileRoVmo,
            0U,
            ctx.AllocReqId(),
            uint64(lfnIno),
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
        var lfnReadOk = false
        if rdLfnSt == SipServiceProtocol.RpcOk && r1 == 14UL {
            var roVmo uint64 = 0UL
            if SipServiceProtocol.RecvHandleBlocking(ctx.FsEp, out roVmo) && roVmo != 0UL {
                let mRo = SipAbi.VmoMap(0UL, roVmo, StreamScratchBase, 0UL, 4096UL, SipAbi.ProtRead, out mapped)
                if mRo == 0L {
                    lfnReadOk = SipAbi.ReadU64(StreamScratchBase) == 0x666C2D3233746166UL
                    let _ = SipAbi.VmoUnmap(0UL, roVmo, StreamScratchBase, 0UL, 4096UL)
                }
                let _ = SipAbi.CapRevoke(roVmo, 1UL)
            }
        }
        if !lfnReadOk {
            let _ = UnmountLiteral(ctx, "usb")
            let _ = UnmountLiteral(ctx, "data")
            let _ = SipAbi.CapRevoke(fatVmo, 1UL)
            let _ = SipAbi.CapRevoke(dataVmo, 1UL)
            return 0xDEAD95EAUL
        }

        let _ = WriteFsRingLiteral(ctx.FsRingVaddr, "blocked")
        let roMkdirSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpMkdir,
            SipServiceProtocol.FsFlagRingPath,
            ctx.AllocReqId(),
            uint64(usbRootIno),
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
        if roMkdirSt != SipServiceProtocol.RpcErrDenied {
            let _ = UnmountLiteral(ctx, "usb")
            let _ = UnmountLiteral(ctx, "data")
            let _ = SipAbi.CapRevoke(fatVmo, 1UL)
            let _ = SipAbi.CapRevoke(dataVmo, 1UL)
            return 0xDEAD95EBUL
        }

        let exec = CommandExecutor(ctx, 0UL, 2000000000UL)
        let parsed = ParsedCommandLine()
        let tbl = ConsoleTable()
        let cmdStr = "volume list"
        let cmdBuf = [32]uint8{}
        var ci int32 = 0
        while ci < cmdStr.Length {
            cmdBuf[ci] = uint8(cmdStr[ci])
            ci = ci + 1
        }
        exec.ExecuteLine(cmdBuf, cmdStr.Length, parsed, tbl)
        let listCliOk = tbl.Kind == ConsoleTable.KindTable && tbl.RowCount == 3
        SipHeap.Release(cmdBuf)
        SipHeap.Release(tbl)
        SipHeap.Release(parsed)
        exec.Release()
        SipHeap.Release(exec)
        if !listCliOk {
            let _ = UnmountLiteral(ctx, "usb")
            let _ = UnmountLiteral(ctx, "data")
            let _ = SipAbi.CapRevoke(fatVmo, 1UL)
            let _ = SipAbi.CapRevoke(dataVmo, 1UL)
            return 0xDEAD95ECUL
        }

        var scEp uint64 = 0UL
        var scRingVmo uint64 = 0UL
        let scRights = SipServiceProtocol.FsSessionRightRead | SipServiceProtocol.FsSessionRightWrite
        if !OpenScopedSession(
            ctx.FsEp,
            ctx.FsRingVaddr,
            ctx,
            dataRootIno,
            scRights,
            ScopedRingBaseA,
            out scEp,
            out scRingVmo
        ) {
            let _ = UnmountLiteral(ctx, "usb")
            let _ = UnmountLiteral(ctx, "data")
            let _ = SipAbi.CapRevoke(fatVmo, 1UL)
            let _ = SipAbi.CapRevoke(dataVmo, 1UL)
            return 0xDEAD95EDUL
        }
        let _ = WriteFsRingLiteral(ScopedRingBaseA, "data")
        let nonAdminUmount = SipServiceProtocol.CallSessionBlocking(
            scEp,
            ScopedRingBaseA,
            SipServiceProtocol.FsOpUnmountVolume,
            SipServiceProtocol.FsFlagRingPath,
            ctx.AllocReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            4UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        let busyUmount = UnmountLiteral(ctx, "data")
        CloseScopedSession(scEp, scRingVmo, ScopedRingBaseA)
        let _ = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpStatVolume,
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
        )

        let umData = UnmountLiteral(ctx, "data")
        let umUsb = UnmountLiteral(ctx, "usb")
        let _ = SipAbi.CapRevoke(fatVmo, 1UL)
        let _ = SipAbi.CapRevoke(dataVmo, 1UL)

        if nonAdminUmount != SipServiceProtocol.RpcErrDenied || busyUmount != SipServiceProtocol.RpcErrExists {
            return 0xDEAD95EEUL
        }
        if umData != SipServiceProtocol.RpcOk || umUsb != SipServiceProtocol.RpcOk {
            return 0xDEAD95EFUL
        }
        return 1UL
    }

    /// Synthesizes a spec-compliant FAT32 image (>= 65,525 clusters) in a newly allocated zero-filled VMO containing `README.TXT` (8.3) and `SurfaceNotes.txt` (VFAT LFN).
    /// @param totalBytes Total VMO byte size (34,111,488 bytes = 66,624 sectors of 512 bytes, 65,536 data clusters).
    /// @param outVmo Receives the populated VMO handle on success.
    /// @returns True when synthesized cleanly.
    private func BuildSynthesizedFat32Vmo(totalBytes uint64, out outVmo uint64) bool {
        outVmo = 0UL
        var vmo uint64 = 0UL
        var mapped uint64 = 0UL
        let mapWindow uint64 = 1048576UL
        if SipAbi.VmoCreate(totalBytes, out vmo) != 0L {
            return false
        }
        let mSt = SipAbi.VmoMap(0UL, vmo, StreamScratchBase, 0UL, mapWindow, SipAbi.ProtReadWrite, out mapped)
        if mSt != 0L {
            let _ = SipAbi.CapRevoke(vmo, 1UL)
            return false
        }
        SipAbi.MemZero(StreamScratchBase, mapWindow)

        let b = StreamScratchBase
        SipAbi.WriteU8(b + 0UL, 0xEBU)
        SipAbi.WriteU8(b + 1UL, 0x58U)
        SipAbi.WriteU8(b + 2UL, 0x90U)
        SipAbi.WriteU16(b + 11UL, 512U)
        SipAbi.WriteU8(b + 13UL, 1U)
        SipAbi.WriteU16(b + 14UL, 32U)
        SipAbi.WriteU8(b + 16UL, 2U)
        SipAbi.WriteU32(b + 32UL, uint32(totalBytes / 512UL))
        SipAbi.WriteU32(b + 36UL, 528U)
        SipAbi.WriteU32(b + 44UL, 2U)
        SipAbi.WriteU16(b + 510UL, 0xAA55U)

        let fat0 = b + (32UL * 512UL)
        SipAbi.WriteU32(fat0 + 0UL, 0x0FFFFFF8U)
        SipAbi.WriteU32(fat0 + 4UL, 0x0FFFFFFFU)
        SipAbi.WriteU32(fat0 + 8UL, 0x0FFFFFFFU)
        SipAbi.WriteU32(fat0 + 12UL, 0x0FFFFFFFU)
        SipAbi.WriteU32(fat0 + 16UL, 0x0FFFFFFFU)

        let firstData uint64 = 32UL + (2UL * 528UL)
        let rootDir = b + (firstData * 512UL)
        WriteAsciiAt(rootDir + 0UL, "README  TXT")
        SipAbi.WriteU8(rootDir + 11UL, 0x20U)
        SipAbi.WriteU16(rootDir + 26UL, 3U)
        SipAbi.WriteU32(rootDir + 28UL, 11U)

        let short2 = "SURFAC~1TXT"
        var csum uint8 = 0U
        var si int32 = 0
        while si < 11 {
            let rot = ((csum & 1U) << 7) | (csum >> 1)
            csum = rot + uint8(short2[si])
            si = si + 1
        }
        WriteLfnEntry(rootDir + 32UL, 0x42U, csum, "txt", true)
        WriteLfnEntry(rootDir + 64UL, 0x01U, csum, "SurfaceNotes.", false)
        WriteAsciiAt(rootDir + 96UL, short2)
        SipAbi.WriteU8(rootDir + 96UL + 11UL, 0x20U)
        SipAbi.WriteU16(rootDir + 96UL + 26UL, 4U)
        SipAbi.WriteU32(rootDir + 96UL + 28UL, 14U)

        WriteAsciiAt(b + ((firstData + 1UL) * 512UL), "fat32-short")
        WriteAsciiAt(b + ((firstData + 2UL) * 512UL), "fat32-lfn-data")

        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, vmo, StreamScratchBase, 0UL, mapWindow)
        outVmo = vmo
        return true
    }

    /// Writes a 32-byte VFAT LFN directory entry into <paramref name="dst"/>.
    /// @param dst Writable 32-byte destination address.
    /// @param seqByte LFN sequence byte (`0x01` or `0x42`).
    /// @param checksum 8-bit VFAT short-name checksum.
    /// @param chunk ASCII slice (up to 13 characters) for this LFN slot.
    /// @param padAfterNul True on the final LFN chunk to write NUL followed by `0xFFFF` padding.
    private func WriteLfnEntry(dst uint64, seqByte uint8, checksum uint8, chunk string, padAfterNul bool) void {
        SipAbi.MemZero(dst, 32UL)
        SipAbi.WriteU8(dst + 0UL, seqByte)
        SipAbi.WriteU8(dst + 11UL, 0x0FU)
        SipAbi.WriteU8(dst + 13UL, checksum)
        var k int32 = 0
        while k < 13 {
            let off = if k < 5 {
                1UL + (uint64(k) * 2UL)
            } else if k < 11 {
                14UL + (uint64(k - 5) * 2UL)
            } else {
                28UL + (uint64(k - 11) * 2UL)
            }
            var ch uint16 = 0xFFFFU
            if k < chunk.Length {
                ch = uint16(chunk[k])
            } else if k == chunk.Length && padAfterNul {
                ch = 0x0000U
            }
            SipAbi.WriteU16(dst + off, ch)
            k = k + 1
        }
    }

    /// Writes raw ASCII bytes from <paramref name="lit"/> into mapped memory <paramref name="dst"/>.
    /// @param dst Writable destination virtual address.
    /// @param lit ASCII literal string.
    private func WriteAsciiAt(dst uint64, lit string) void {
        var i int32 = 0
        while i < lit.Length {
            SipAbi.WriteU8(dst + uint64(i), uint8(lit[i]))
            i = i + 1
        }
    }

    /// Writes an ASCII literal into an FS session ring's upper path slot (`+0x840`).
    /// @param ringAddr Mapped 4 KB FS session ring virtual base address.
    /// @param lit ASCII literal string.
    /// @returns True when written cleanly.
    private func WriteFsRingLiteral(ringAddr uint64, lit string) bool {
        var i int32 = 0
        while i < lit.Length {
            SipAbi.WriteU8(ringAddr + SipServiceProtocol.RingPathOffset + uint64(i), uint8(lit[i]))
            i = i + 1
        }
        SipAbi.MemoryFence()
        return true
    }

    /// Issues `FsOpUnmountVolume` for mount <paramref name="label"/> on the root FS session.
    /// @param ctx Active shell IPC context.
    /// @param label Mount label literal.
    /// @returns Signed RPC status code.
    private func UnmountLiteral(ctx ShellContext, label string) int32 {
        if !WriteFsRingLiteral(ctx.FsRingVaddr, label) {
            return SipServiceProtocol.RpcErrInvalid
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        return SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpUnmountVolume,
            SipServiceProtocol.FsFlagRingPath,
            ctx.AllocReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(label.Length),
            out r0,
            out r1,
            out r2,
            out r3
        )
    }

    /// Verifies `UartAnsiDecoder` across ASCII, control, CSI, and SS3 sequences plus privileged `DirOpConsoleSerialIo` round-trip.
    /// @param ctx Active shell IPC context.
    /// @returns 1UL on pass, or a `0xDEAD95Fx` failure code.
    private func VerifyUartAnsiDecoderAndSerialIo(ctx ShellContext) uint64 {
        let dec = UartAnsiDecoder()
        var ok = dec.FeedByte(65U) == 65U
        ok = ok && dec.FeedByte(13U) == 13U
        ok = ok && dec.FeedByte(127U) == 8U
        ok = ok && dec.FeedByte(9U) == 9U
        ok = ok && dec.FeedByte(3U) == ((InputNetworkProtocol.ModCtrl << 16) | 99U)
        ok = ok && dec.FeedByte(12U) == ((InputNetworkProtocol.ModCtrl << 16) | 108U)

        ok = ok && dec.FeedByte(27U) == 0U && dec.FeedByte(91U) == 0U
        ok = ok && dec.FeedByte(65U) == InputNetworkProtocol.KeyUp
        ok = ok && dec.FeedByte(27U) == 0U && dec.FeedByte(91U) == 0U
        ok = ok && dec.FeedByte(66U) == InputNetworkProtocol.KeyDown
        ok = ok && dec.FeedByte(27U) == 0U && dec.FeedByte(91U) == 0U
        ok = ok && dec.FeedByte(67U) == InputNetworkProtocol.KeyRight
        ok = ok && dec.FeedByte(27U) == 0U && dec.FeedByte(91U) == 0U
        ok = ok && dec.FeedByte(68U) == InputNetworkProtocol.KeyLeft
        ok = ok && dec.FeedByte(27U) == 0U && dec.FeedByte(91U) == 0U && dec.FeedByte(51U) == 0U
        ok = ok && dec.FeedByte(126U) == InputNetworkProtocol.KeyDelete
        ok = ok && dec.FeedByte(27U) == 0U && dec.FeedByte(91U) == 0U && dec.FeedByte(53U) == 0U
        ok = ok && dec.FeedByte(126U) == InputNetworkProtocol.KeyPageUp
        ok = ok && dec.FeedByte(27U) == 0U && dec.FeedByte(79U) == 0U
        ok = ok && dec.FeedByte(72U) == InputNetworkProtocol.KeyHome
        ok = ok && dec.FeedByte(27U) == 0U && dec.FeedByte(79U) == 0U
        ok = ok && dec.FeedByte(70U) == InputNetworkProtocol.KeyEnd
        SipHeap.Release(dec)
        if !ok {
            return 0xDEAD95F1UL
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let ioSt = SipServiceProtocol.CallSessionBlocking(
            ctx.DirEp,
            ctx.DirRingVaddr,
            SipServiceProtocol.DirOpConsoleSerialIo,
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
        )
        if ioSt != SipServiceProtocol.RpcOk {
            return 0xDEAD95F2UL
        }
        return 1UL
    }

    /// Executes adversarial FS deadlock-DoS, evil FAT32/BasaltFS RAM mounts, DiskProvisionGuard overflow, UartAnsiDecoder CSI flood, and CommandParser boundary probes.
    /// @param ctx Active shell execution context connected to FS.ROOT.
    /// @returns 1UL when every adversarial probe was contained cleanly, or a 0xDEAD95Fx diagnostic code.
    private func VerifyAdversarialFsAndConsole(ctx ShellContext) uint64 {
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL

        if SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpListDir,
            0U,
            ctx.AllocReqId(),
            1UL,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        ) != SipServiceProtocol.RpcErrInvalid {
            return 0xDEAD95F3UL
        }
        if SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpWriteFile,
            0U,
            ctx.AllocReqId(),
            1UL,
            64UL,
            0UL,
            0UL,
            0x7478742E646162UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        ) != SipServiceProtocol.RpcErrInvalid {
            return 0xDEAD95F3UL
        }
        if SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpStatVolume,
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
        ) != SipServiceProtocol.RpcOk {
            return 0xDEAD95F3UL
        }

        let guardObj = DiskProvisionGuard()
        guardObj.BeginScan()
        guardObj.LayoutState = SipServiceProtocol.DiskLayoutGpt
        guardObj.RecordPartitionEntry(
            SipServiceProtocol.EspPartitionGuidLow,
            SipServiceProtocol.EspPartitionGuidHigh,
            2048UL,
            4095UL,
            1000000UL
        )
        var fg int32 = 0
        while fg < 33 {
            let baseLba = 10000UL + (uint64(fg) * 2048UL)
            guardObj.RecordPartitionEntry(
                0x1122334455667788UL,
                0x99AABBCCDDEEFF00UL,
                baseLba,
                baseLba + 1023UL,
                1000000UL
            )
            fg = fg + 1
        }
        guardObj.LockForeignIntervals()
        let overflowDenied = !guardObj.IsWriteRangeAllowed(2048UL, 8UL, 1000000UL) && !guardObj.IsWriteRangeAllowed(
            1UL,
            1UL,
            1000000UL
        )
        SipHeap.Release(guardObj)
        if !overflowDenied {
            return 0xDEAD95F4UL
        }

        var evilVmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(65536UL, out evilVmo) != 0L || SipAbi.VmoMap(
            0UL,
            evilVmo,
            StreamScratchBase,
            0UL,
            65536UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if evilVmo != 0UL {
                let _ = SipAbi.CapRevoke(evilVmo, 1UL)
            }
            return 0xDEAD95F5UL
        }
        SipAbi.MemZero(StreamScratchBase, 65536UL)
        SipAbi.WriteU16(StreamScratchBase + 11UL, 512U)
        SipAbi.WriteU8(StreamScratchBase + 13UL, 1U)
        SipAbi.WriteU16(StreamScratchBase + 14UL, 8U)
        SipAbi.WriteU8(StreamScratchBase + 16UL, 1U)
        SipAbi.WriteU32(StreamScratchBase + 32UL, 0xFFFFFFFFU)
        SipAbi.WriteU32(StreamScratchBase + 36UL, 4U)
        SipAbi.WriteU32(StreamScratchBase + 44UL, 2U)
        SipAbi.WriteU16(StreamScratchBase + 510UL, 0xAA55U)
        SipAbi.MemoryFence()

        let roGrantRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        var evilGrant uint64 = 0UL
        let evilFatName0 uint64 = 0x317461666C697665UL
        var evilOk = SipAbi.VmoGrant(evilVmo, roGrantRights, out evilGrant) == 0L &&
            SipServiceProtocol.SendHandleBlocking(ctx.FsEp, evilGrant)
        if evilOk {
            let stFat1 = SipServiceProtocol.CallSessionBlocking(
                ctx.FsEp,
                ctx.FsRingVaddr,
                SipServiceProtocol.FsOpMountVolume,
                SipServiceProtocol.FsFlagMountRamVmo | SipServiceProtocol.FsFlagMountReadOnly,
                ctx.AllocReqId(),
                65536UL,
                uint64(SipServiceProtocol.MountFsKindFat32),
                0UL,
                0UL,
                evilFatName0,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            )
            evilOk = stFat1 == SipServiceProtocol.RpcErrUnsupportedFormat
        }
        if evilOk {
            SipAbi.WriteU32(StreamScratchBase + 32UL, 128U)
            SipAbi.WriteU32(StreamScratchBase + 44UL, 0x05000000U)
            SipAbi.MemoryFence()
            evilGrant = 0UL
            evilOk = SipAbi.VmoGrant(evilVmo, roGrantRights, out evilGrant) == 0L &&
                SipServiceProtocol.SendHandleBlocking(ctx.FsEp, evilGrant)
            if evilOk {
                let stFat2 = SipServiceProtocol.CallSessionBlocking(
                    ctx.FsEp,
                    ctx.FsRingVaddr,
                    SipServiceProtocol.FsOpMountVolume,
                    SipServiceProtocol.FsFlagMountRamVmo | SipServiceProtocol.FsFlagMountReadOnly,
                    ctx.AllocReqId(),
                    65536UL,
                    uint64(SipServiceProtocol.MountFsKindFat32),
                    0UL,
                    0UL,
                    evilFatName0,
                    0UL,
                    out r0,
                    out r1,
                    out r2,
                    out r3
                )
                evilOk = stFat2 == SipServiceProtocol.RpcErrUnsupportedFormat
            }
        }
        if !evilOk {
            let _ = SipAbi.VmoUnmap(0UL, evilVmo, StreamScratchBase, 0UL, 65536UL)
            let _ = SipAbi.CapRevoke(evilVmo, 1UL)
            return 0xDEAD95F5UL
        }

        SipAbi.MemZero(StreamScratchBase, 4096UL)
        SipAbi.WriteU64(StreamScratchBase + 0x00UL, SipServiceProtocol.BasaltFsSuperblockMagic)
        SipAbi.WriteU64(StreamScratchBase + 0x08UL, 1UL)
        SipAbi.WriteU64(StreamScratchBase + 0x10UL, 1000000UL)
        SipAbi.WriteU64(StreamScratchBase + 0x18UL, 10UL)
        SipAbi.WriteU64(StreamScratchBase + 0x20UL, 6UL)
        SipAbi.WriteU64(StreamScratchBase + 0x28UL, 7UL)
        SipAbi.WriteU64(StreamScratchBase + 0x30UL, 999999UL)
        SipAbi.WriteU64(StreamScratchBase + 0x38UL, 4UL)
        SipAbi.WriteU64(StreamScratchBase + 0x40UL, 1UL)
        SipAbi.WriteU64(StreamScratchBase + 0xFF8UL, SipServiceProtocol.ComputeFnv1a64(StreamScratchBase, 4088UL))
        SipAbi.MemoryFence()
        evilGrant = 0UL
        var bfsOk = SipAbi.VmoGrant(evilVmo, roGrantRights, out evilGrant) == 0L &&
            SipServiceProtocol.SendHandleBlocking(ctx.FsEp, evilGrant)
        if bfsOk {
            let stBfs = SipServiceProtocol.CallSessionBlocking(
                ctx.FsEp,
                ctx.FsRingVaddr,
                SipServiceProtocol.FsOpMountVolume,
                SipServiceProtocol.FsFlagMountRamVmo | SipServiceProtocol.FsFlagMountReadOnly,
                ctx.AllocReqId(),
                65536UL,
                uint64(SipServiceProtocol.MountFsKindBasaltFs),
                0UL,
                0UL,
                0x317366626C697665UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            )
            bfsOk = stBfs == SipServiceProtocol.RpcErrUnsupportedFormat
        }
        let _ = SipAbi.VmoUnmap(0UL, evilVmo, StreamScratchBase, 0UL, 65536UL)
        let _ = SipAbi.CapRevoke(evilVmo, 1UL)
        if !bfsOk {
            return 0xDEAD95F6UL
        }

        let unrecSt = VerifyUnrecognizedVolumeNotFormatted(ctx)
        if unrecSt != 1UL {
            return unrecSt
        }

        let advDec = UartAnsiDecoder()
        var decOk = advDec.FeedByte(27U) == 0U && advDec.FeedByte(91U) == 0U
        var fi int32 = 0
        while fi < 17 {
            decOk = decOk && advDec.FeedByte(59U) == 0U
            fi = fi + 1
        }
        decOk = decOk && advDec.FeedByte(65U) == 0U && advDec.FeedByte(66U) == 66U
        decOk = decOk && advDec.FeedByte(27U) == 0U && advDec.FeedByte(91U) == 0U && advDec.FeedByte(49U) == 0U &&
            advDec.FeedByte(27U) == 0U && advDec.FeedByte(91U) == 0U && advDec.FeedByte(
            65U
        ) == InputNetworkProtocol.KeyUp
        SipHeap.Release(advDec)
        if !decOk {
            return 0xDEAD95F7UL
        }

        let parsed = ParsedCommandLine()
        let badBuf = [32]uint8{}
        badBuf[0] = 102U
        badBuf[1] = 115U
        badBuf[2] = 0U
        badBuf[3] = 108U
        badBuf[4] = 115U
        var parseOk = !CommandParser.Parse(badBuf, 5, parsed) && parsed.HasSyntaxError
        parseOk = parseOk && !CommandParser.Parse(badBuf, -1, parsed) && parsed.HasSyntaxError
        badBuf[2] = 32U
        badBuf[3] = 34U
        badBuf[4] = 97U
        parseOk = parseOk && !CommandParser.Parse(badBuf, 5, parsed) && parsed.HasSyntaxError
        let pipeBomb = [24]uint8{}
        var pLen int32 = 0
        TextBuf.AppendLiteral(pipeBomb, ref pLen, 24, "a|b|c|d|e|f")
        parseOk = parseOk && !CommandParser.Parse(pipeBomb, pLen, parsed) && parsed.HasSyntaxError
        SipHeap.Release(pipeBomb)
        SipHeap.Release(badBuf)
        SipHeap.Release(parsed)
        if !parseOk {
            return 0xDEAD95F8UL
        }

        return 1UL
    }

    /// Mounts a writable RAM VMO holding two damaged pre-release BasaltFS superblocks without the format magic and asserts refusal with zero modified bytes.
    /// @param ctx Active shell execution context connected to FS.ROOT.
    /// @returns 1UL on pass, or 0xDEAD95F9UL on failure.
    private func VerifyUnrecognizedVolumeNotFormatted(ctx ShellContext) uint64 {
        var ramVmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(65536UL, out ramVmo) != 0L || SipAbi.VmoMap(
            0UL,
            ramVmo,
            StreamScratchBase,
            0UL,
            65536UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if ramVmo != 0UL {
                let _ = SipAbi.CapRevoke(ramVmo, 1UL)
            }
            return 0xDEAD95F9UL
        }
        SipAbi.MemZero(StreamScratchBase, 65536UL)
        SipAbi.WriteU64(StreamScratchBase + 0x0000UL, 0xBA5A174653563032UL)
        SipAbi.WriteU64(StreamScratchBase + 0x0008UL, 7UL)
        SipAbi.WriteU64(StreamScratchBase + 0x1000UL, 0xBA5A174653563032UL)
        SipAbi.WriteU64(StreamScratchBase + 0x1008UL, 8UL)
        SipAbi.MemoryFence()
        let beforeHash = SipServiceProtocol.ComputeFnv1a64(StreamScratchBase, 65536UL)

        let rwGrantRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        var grantVmo uint64 = 0UL
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        var ok = SipAbi.VmoGrant(ramVmo, rwGrantRights, out grantVmo) == 0L && SipServiceProtocol.SendHandleBlocking(
            ctx.FsEp,
            grantVmo
        )
        if ok {
            let st = SipServiceProtocol.CallSessionBlocking(
                ctx.FsEp,
                ctx.FsRingVaddr,
                SipServiceProtocol.FsOpMountVolume,
                SipServiceProtocol.FsFlagMountRamVmo,
                ctx.AllocReqId(),
                65536UL,
                uint64(SipServiceProtocol.MountFsKindBasaltFs),
                0UL,
                0UL,
                0x316365726E75UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            )
            let afterHash = SipServiceProtocol.ComputeFnv1a64(StreamScratchBase, 65536UL)
            ok = st == SipServiceProtocol.RpcErrUnsupportedFormat && afterHash == beforeHash
        }
        let _ = SipAbi.VmoUnmap(0UL, ramVmo, StreamScratchBase, 0UL, 65536UL)
        let _ = SipAbi.CapRevoke(ramVmo, 1UL)
        return if ok {
            1UL
        } else {
            0xDEAD95F9UL
        }
    }

    /// Mints a new capability-scoped FS session over <paramref name="parentEp"/> locked to (<paramref name="targetDir"/>, <paramref name="rights"/>).
    /// @param parentEp Existing parent FS session endpoint.
    /// @param parentRingVaddr Mapped 4 KB parent FS session ring.
    /// @param ctx Shell execution context for correlation IDs.
    /// @param targetDir Subtree root directory inode for the new session.
    /// @param rights Attenuated FsSessionRight* bitmask.
    /// @param ringVaddr Virtual base address to map the child session ring.
    /// @param outClientEp Receives the client endpoint handle on success.
    /// @param outRingVmo Receives the client ring VMO handle on success.
    /// @returns True when FsOpOpenScopedSession succeeded.
    private func OpenScopedSession(
        parentEp uint64,
        parentRingVaddr uint64,
        ctx ShellContext,
        targetDir uint32,
        rights uint32,
        ringVaddr uint64,
        out outClientEp uint64,
        out outRingVmo uint64
    ) bool {
        outClientEp = 0UL
        outRingVmo = 0UL
        var ringVmo uint64 = 0UL
        var mapped uint64 = 0UL
        var cEp uint64 = 0UL
        var sEp uint64 = 0UL
        var cGrant uint64 = 0UL
        let cliRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap
        if SipAbi.VmoCreate(4096UL, out ringVmo) != 0L || SipAbi.VmoGrant(ringVmo, cliRights, out cGrant) != 0L ||
            SipAbi.VmoMap(0UL, cGrant, ringVaddr, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
            SipAbi.ChannelCreate(ringVmo, 16UL, out cEp, out sEp) != 0L {
            if sEp != 0UL {
                let _ = SipAbi.CapRevoke(sEp, 0UL)
            }
            if cEp != 0UL {
                let _ = SipAbi.CapRevoke(cEp, 0UL)
            }
            if cGrant != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, cGrant, ringVaddr, 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(cGrant, 1UL)
            }
            if ringVmo != 0UL {
                let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            }
            return false
        }
        SipServiceProtocol.InitSessionRing(ringVaddr, 1U)
        if !SipServiceProtocol.SendHandleBlocking(parentEp, sEp) {
            let _ = SipAbi.CapRevoke(sEp, 0UL)
            let _ = SipAbi.CapRevoke(cEp, 0UL)
            let _ = SipAbi.VmoUnmap(0UL, cGrant, ringVaddr, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(cGrant, 1UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return false
        }
        if !SipServiceProtocol.SendHandleBlocking(parentEp, ringVmo) {
            let _ = SipAbi.CapRevoke(cEp, 0UL)
            let _ = SipAbi.VmoUnmap(0UL, cGrant, ringVaddr, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(cGrant, 1UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return false
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            parentEp,
            parentRingVaddr,
            SipServiceProtocol.FsOpOpenScopedSession,
            0U,
            ctx.AllocReqId(),
            uint64(targetDir),
            uint64(rights),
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
            let _ = SipAbi.CapRevoke(cEp, 0UL)
            let _ = SipAbi.VmoUnmap(0UL, cGrant, ringVaddr, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(cGrant, 1UL)
            return false
        }
        outClientEp = cEp
        outRingVmo = cGrant
        return true
    }

    /// Closes a scoped FS client endpoint and unmaps/destroys its 4 KB session ring VMO.
    /// @param ep Client endpoint handle.
    /// @param ringVmo Client ring VMO handle.
    /// @param ringVaddr Virtual address where <paramref name="ringVmo"/> is mapped.
    private func CloseScopedSession(ep uint64, ringVmo uint64, ringVaddr uint64) void {
        if ep != 0UL {
            let _ = SipAbi.CapRevoke(ep, 0UL)
        }
        if ringVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, ringVmo, ringVaddr, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
        }
    }
}
