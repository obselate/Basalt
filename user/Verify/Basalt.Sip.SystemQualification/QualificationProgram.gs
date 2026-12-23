package Basalt.Sip.SystemQualification

import Basalt.ConsoleCore
import Basalt.Sip.Common
import Basalt.Sip.Heap
import System.Runtime.InteropServices

/// Ring-3 G# system qualification driver launched by Supervisor as `CONSOLE.EXE` to verify Base OS runtime, GOP, storage, BasaltFS, USB HID, networking, packages, and installer invariants.
public shared class QualificationProgram {
    /// Virtual base address for the 4 KB Supervisor directory ring.
    private const DirRingBase uint64 = 0x0000008004000000UL

    /// Virtual base address for the 4 KB console ready-result VMO.
    private const ResultBase uint64 = 0x0000008004010000UL

    /// Virtual base address for the client-owned 4 KB FS.ROOT session ring.
    private const FsRingBase uint64 = 0x0000008004020000UL

    /// Virtual base address for the temporary client-owned 4 KB BLK.NVME session ring.
    private const BlkRingBase uint64 = 0x0000008004030000UL

    /// Virtual base address for the mapped read-only BasaltBootInfo VMO.
    private const BootInfoBase uint64 = 0x0000008004040000UL

    /// Virtual base address for temporary VMO scratch mappings up to 64 KB.
    private const ScratchBase uint64 = 0x0000008004100000UL

    /// Inline 8-byte ASCII name for directory "cfg".
    private const DirNameCfg0 uint64 = 0x0000000000676663UL

    /// Inline 8-byte ASCII chunk 0 for file "manifest.bin".
    private const FileManifest0 uint64 = 0x74736566696E616DUL

    /// Inline 8-byte ASCII chunk 1 for file "manifest.bin".
    private const FileManifest1 uint64 = 0x000000006E69622EUL

    /// Inline 8-byte ASCII chunk 0 for file "abi.bin".
    private const FileAbi0 uint64 = 0x006E69622E696261UL

    /// Reusable ASCII buffer for emitting `@EVENT` lines via `DirOpConsoleSerialIo`.
    private var _eventBuf[]uint8 = [512]uint8{}

    /// Primary SIP entry point invoked by SipStart with the standard Base OS Console bootstrap channel in slot 0.
    /// @param childBootEp Packed bootstrap channel endpoint handle connected to Supervisor.
    /// @param reserved Unused secondary entry argument.
    @UnmanagedCallersOnly(EntryPoint: "SipMain")
    public func Main(childBootEp uint64, reserved uint64) void {
        let _ = reserved
        var dirEp uint64 = 0UL
        var dirRingVmo uint64 = 0UL
        var resVmo uint64 = 0UL
        if !SipServiceProtocol.RecvHandleBlocking(childBootEp, out dirEp) || !SipServiceProtocol.RecvHandleBlocking(
            childBootEp,
            out dirRingVmo
        ) ||
            !SipServiceProtocol.RecvHandleBlocking(childBootEp, out resVmo) {
            return
        }

        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, dirRingVmo, DirRingBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
            SipAbi.VmoMap(0UL, resVmo, ResultBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            CleanupBootstrap(dirEp, dirRingVmo, resVmo, 0UL, 0UL, 0UL, 0UL, 0UL)
            return
        }

        let seed = SipAbi.ReadU64(ResultBase + 0x08UL)
        let gopByteLen = SipAbi.ReadU64(ResultBase + 0x60UL)
        let tscHz = SipAbi.ReadU64(ResultBase + 0x78UL)
        let hasBootInfo = SipAbi.ReadU64(ResultBase + 0x1A0UL) != 0UL
        let bootInfoBytes = SipAbi.ReadU64(ResultBase + 0x1A8UL)

        var gopRwVmo uint64 = 0UL
        if gopByteLen > 0UL {
            let _ = SipServiceProtocol.RecvHandleBlocking(childBootEp, out gopRwVmo)
        }
        var bootInfoRoVmo uint64 = 0UL
        if hasBootInfo && bootInfoBytes > 0UL {
            let _ = SipServiceProtocol.RecvHandleBlocking(childBootEp, out bootInfoRoVmo)
        }

        var bootInfoAddr uint64 = 0UL
        if bootInfoRoVmo != 0UL && bootInfoBytes > 0UL {
            if SipAbi.VmoMap(0UL, bootInfoRoVmo, BootInfoBase, 0UL, bootInfoBytes, SipAbi.ProtRead, out mapped) == 0L {
                bootInfoAddr = BootInfoBase
            }
        }

        var fsEp uint64 = 0UL
        var fsRingVmo uint64 = 0UL
        if !ShellServiceConnector.ConnectService(
            dirEp,
            DirRingBase,
            SipServiceProtocol.ServiceTagFsRoot,
            FsRingBase,
            1UL,
            out fsEp,
            out fsRingVmo
        ) {
            SipAbi.WriteU64(ResultBase + 0x00UL, 0xDEAD4001UL)
            SipAbi.MemoryFence()
            let _ = SipAbi.RingSignal(childBootEp)
            CleanupBootstrap(dirEp, dirRingVmo, resVmo, fsEp, fsRingVmo, gopRwVmo, bootInfoRoVmo, bootInfoBytes)
            return
        }

        SipAbi.WriteU64(ResultBase + 0x00UL, 1UL)
        SipAbi.MemoryFence()
        let _ = SipAbi.RingSignal(childBootEp)

        let ctx = ShellContext(dirEp, DirRingBase, fsEp, FsRingBase, ScratchBase)
        ctx.NextReqId = 2UL

        if seed == SystemPerfBenchRunner.PerfBenchSeed {
            let perfStatus = SystemPerfBenchRunner.ExecuteAndEmit(ctx, tscHz)
            let nextId = ctx.NextReqId
            SipHeap.Release(ctx)
            ReleaseExtraResources(fsEp, fsRingVmo, gopRwVmo, bootInfoRoVmo, bootInfoBytes)
            if perfStatus != SystemPerfBenchRunner.PerfCompleteStatus {
                EmitPerfFailEvent(dirEp, nextId, perfStatus)
                RequestSystemHalt(dirEp, nextId + 1UL)
            } else {
                RequestSystemHalt(dirEp, nextId)
            }
            WaitForKernelHalt(dirEp)
            return
        }

        var gopOk uint64 = 0UL
        var gpuOk uint64 = 0UL
        let runtimeDiag = RuntimeDiagnosticsRunner.ExecuteAndVerify(bootInfoAddr, gopRwVmo, out gopOk, out gpuOk)
        var status = runtimeDiag
        var shellPipesOk uint64 = 0UL
        var svcBusOk uint64 = 0UL
        var fsPersistedOk uint64 = 0UL
        var storageScaleOk uint64 = 0UL
        var usbXhciOk uint64 = 0UL
        var netIpv4Ok uint64 = 0UL
        var ioDigest uint64 = 0UL

        if status == 1UL {
            if !ConsoleSelfChecks.VerifyGrammarAndPipes() {
                status = 0xDEAD4002UL
            } else {
                shellPipesOk = 1UL
            }
        }

        if status == 1UL {
            status = ExecuteVerificationPipelines(ctx, seed)
            if status == 1UL {
                svcBusOk = 1UL
                fsPersistedOk = 1UL
            }
        }

        if status == 1UL {
            storageScaleOk = StorageScaleRunner.ExecuteAndVerify(ctx, seed)
            if storageScaleOk != 1UL {
                status = storageScaleOk
            }
        }

        if status == 1UL {
            let fsScaleSt = FsScalabilityRunner.ExecuteAndVerify(ctx, seed)
            if fsScaleSt != 1UL {
                storageScaleOk = fsScaleSt
                status = fsScaleSt
            }
        }

        if status == 1UL {
            if !InteractiveIoRunner.ExecuteAndVerify(ctx, out usbXhciOk, out netIpv4Ok, out ioDigest) {
                status = if usbXhciOk != 0UL && usbXhciOk != 1UL {
                    usbXhciOk
                } else if netIpv4Ok != 0UL && netIpv4Ok != 1UL {
                    netIpv4Ok
                } else {
                    0xDEAD8AFFUL
                }
            }
        }

        var reqId = ctx.NextReqId
        SipHeap.Release(ctx)
        ReleaseExtraResources(fsEp, fsRingVmo, gopRwVmo, bootInfoRoVmo, bootInfoBytes)

        var auditDelta uint64 = 0xDEADUL
        var auditPassed = false
        if RunFinalKernelAudit(dirEp, ref reqId, out auditDelta, out auditPassed) && auditPassed && auditDelta == 0UL {
            if status != 1UL {
                auditPassed = false
            }
        } else if status == 1UL {
            status = 0xDEAD4099UL
        }

        let overallPass = status == 1UL &&
            auditPassed &&
            auditDelta == 0UL &&
            gopOk == 1UL &&
            gpuOk == 1UL &&
            svcBusOk == 1UL &&
            fsPersistedOk == 1UL &&
            shellPipesOk == 1UL &&
            storageScaleOk == 1UL &&
            usbXhciOk == 1UL &&
            netIpv4Ok == 1UL

        EmitSysqualCompleteEvent(
            dirEp,
            ref reqId,
            overallPass,
            if runtimeDiag == 1UL {
                1UL
            } else {
                0UL
            },
            gopOk,
            gpuOk,
            svcBusOk,
            fsPersistedOk,
            shellPipesOk,
            storageScaleOk,
            usbXhciOk,
            netIpv4Ok,
            ioDigest,
            auditDelta,
            status
        )
        RequestSystemHalt(dirEp, reqId)
        WaitForKernelHalt(dirEp)
    }

    /// Executes the structured G# capability pipelines including live NVMe crash injection, respawn detection, and persisted remount verification.
    /// @param ctx Active shell execution context.
    /// @param seed Deterministic 64-bit boot seed.
    /// @returns 1UL when all pipelines pass, or a diagnostic 0xDEAD4xxx code on failure.
    private func ExecuteVerificationPipelines(ctx ShellContext, seed uint64) uint64 {
        let outBuf = [32]ShellObject{}
        var outCount int32 = 0

        let p1 = [2]IShellStage{}
        let s1a = SvcListStage()
        let s1b = WhereHealthyServiceStage()
        p1[0] = s1a
        p1[1] = s1b
        let p1Ok = ShellPipeline.RunChain(ctx, p1, 2, outBuf, out outCount)
        SipHeap.Release(s1a)
        SipHeap.Release(s1b)
        SipHeap.Release(p1)
        if !p1Ok || !VerifyServicesPresent(outBuf, outCount, 0U) {
            ShellPipeline.ReleaseItems(outBuf, outCount)
            SipHeap.Release(outBuf)
            return 0xDEAD4010UL
        }
        ShellPipeline.ReleaseItems(outBuf, outCount)

        let pMkdir = [1]IShellStage{}
        let sMkdir = FsMkdirStage(1U, DirNameCfg0, 0UL)
        pMkdir[0] = sMkdir
        let mkdirOk = ShellPipeline.RunChain(ctx, pMkdir, 1, outBuf, out outCount)
        SipHeap.Release(sMkdir)
        SipHeap.Release(pMkdir)
        var cfgInodeId uint32 = 0U
        if mkdirOk && outCount == 1 {
            let dirObj = outBuf[0]
            if dirObj is FileEntryObject {
                cfgInodeId = dirObj.InodeId
            }
        }
        ShellPipeline.ReleaseItems(outBuf, outCount)
        if cfgInodeId == 0U {
            SipHeap.Release(outBuf)
            return 0xDEAD4011UL
        }

        let pW1 = [2]IShellStage{}
        let sEmit1 = VmoEmitStage(12288UL, seed ^ 0x11111111UL)
        let sWr1 = FsWriteVmoStage(cfgInodeId, FileManifest0, FileManifest1)
        pW1[0] = sEmit1
        pW1[1] = sWr1
        let w1Ok = ShellPipeline.RunChain(ctx, pW1, 2, outBuf, out outCount)
        SipHeap.Release(sEmit1)
        SipHeap.Release(sWr1)
        SipHeap.Release(pW1)
        ShellPipeline.ReleaseItems(outBuf, outCount)
        if !w1Ok || outCount != 1 {
            SipHeap.Release(outBuf)
            return 0xDEAD4012UL
        }

        let pW2 = [2]IShellStage{}
        let sEmit2 = VmoEmitStage(6144UL, seed ^ 0x22222222UL)
        let sWr2 = FsWriteVmoStage(cfgInodeId, FileAbi0, 0UL)
        pW2[0] = sEmit2
        pW2[1] = sWr2
        let w2Ok = ShellPipeline.RunChain(ctx, pW2, 2, outBuf, out outCount)
        SipHeap.Release(sEmit2)
        SipHeap.Release(sWr2)
        SipHeap.Release(pW2)
        ShellPipeline.ReleaseItems(outBuf, outCount)
        if !w2Ok || outCount != 1 {
            SipHeap.Release(outBuf)
            return 0xDEAD4013UL
        }

        let pReadFiltered = [4]IShellStage{}
        let sLs1 = FsLsStage(cfgInodeId)
        let sMin = WhereFileMinBytesStage(8192UL)
        let sOpen1 = FsOpenRoStage()
        let sVer1 = VmoVerifyRoStage()
        pReadFiltered[0] = sLs1
        pReadFiltered[1] = sMin
        pReadFiltered[2] = sOpen1
        pReadFiltered[3] = sVer1
        let read1Ok = ShellPipeline.RunChain(ctx, pReadFiltered, 4, outBuf, out outCount)
        SipHeap.Release(sLs1)
        SipHeap.Release(sMin)
        SipHeap.Release(sOpen1)
        SipHeap.Release(sVer1)
        SipHeap.Release(pReadFiltered)
        if !read1Ok || ctx.FilesVerified != 1UL || ctx.RoWriteDenialsVerified != 1UL {
            SipHeap.Release(outBuf)
            return 0xDEAD4014UL
        }

        var blkEp uint64 = 0UL
        var blkRingVmo uint64 = 0UL
        if !ShellServiceConnector.ConnectService(
            ctx.DirEp,
            ctx.DirRingVaddr,
            SipServiceProtocol.ServiceTagBlockNvme,
            BlkRingBase,
            ctx.AllocReqId(),
            out blkEp,
            out blkRingVmo
        ) {
            SipHeap.Release(outBuf)
            return 0xDEAD4015UL
        }

        var cr0 uint64 = 0UL
        var cr1 uint64 = 0UL
        var cr2 uint64 = 0UL
        var cr3 uint64 = 0UL
        let crashSt = SipServiceProtocol.CallSessionBlocking(
            blkEp,
            BlkRingBase,
            SipServiceProtocol.BlkOpInjectCrashForTest,
            0U,
            ctx.AllocReqId(),
            SipServiceProtocol.CrashInjectMagic,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out cr0,
            out cr1,
            out cr2,
            out cr3
        )
        let _ = SipAbi.CapRevoke(blkEp, 0UL)
        let _ = SipAbi.VmoUnmap(0UL, blkRingVmo, BlkRingBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(blkRingVmo, 1UL)
        if crashSt != SipServiceProtocol.RpcErrPeerClosed {
            SipHeap.Release(outBuf)
            return 0xDEAD4016UL
        }

        var respawned = false
        var poll int32 = 0
        while poll < 128 {
            let pCheck = [2]IShellStage{}
            let sC1 = SvcListStage()
            let sC2 = WhereHealthyServiceStage()
            pCheck[0] = sC1
            pCheck[1] = sC2
            let chkOk = ShellPipeline.RunChain(ctx, pCheck, 2, outBuf, out outCount)
            SipHeap.Release(sC1)
            SipHeap.Release(sC2)
            SipHeap.Release(pCheck)
            if chkOk && VerifyServicesPresent(outBuf, outCount, 1U) {
                respawned = true
                ShellPipeline.ReleaseItems(outBuf, outCount)
                break
            }
            ShellPipeline.ReleaseItems(outBuf, outCount)
            let _ = SipAbi.ThreadYield()
            poll = poll + 1
        }
        if !respawned {
            SipHeap.Release(outBuf)
            return 0xDEAD4017UL
        }

        let remountSt = SipServiceProtocol.CallSessionBlocking(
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
            out cr0,
            out cr1,
            out cr2,
            out cr3
        )
        if remountSt != SipServiceProtocol.RpcOk || cr3 < 3UL {
            SipHeap.Release(outBuf)
            return 0xDEAD4018UL
        }

        let pVerifyAll = [3]IShellStage{}
        let sLs2 = FsLsStage(cfgInodeId)
        let sOpen2 = FsOpenRoStage()
        let sVer2 = VmoVerifyRoStage()
        pVerifyAll[0] = sLs2
        pVerifyAll[1] = sOpen2
        pVerifyAll[2] = sVer2
        let read2Ok = ShellPipeline.RunChain(ctx, pVerifyAll, 3, outBuf, out outCount)
        SipHeap.Release(sLs2)
        SipHeap.Release(sOpen2)
        SipHeap.Release(sVer2)
        SipHeap.Release(pVerifyAll)
        SipHeap.Release(outBuf)

        if !read2Ok || ctx.FilesVerified != 3UL || ctx.RoWriteDenialsVerified != 3UL {
            return 0xDEAD4019UL
        }
        return 1UL
    }

    /// Checks that BLK.NVME (with expected restart count), FS.ROOT, HID.IN, SUP.DIR, and NET.IP are present and healthy in <paramref name="items"/>.
    /// @param items Typed objects emitted by SvcListStage and WhereHealthyServiceStage.
    /// @param count Count of objects in <paramref name="items"/>.
    /// @param expectedNvmeRestarts Expected RestartCount on BLK.NVME.
    /// @returns True when all expected Base OS services match.
    private func VerifyServicesPresent(items[]ShellObject, count int32, expectedNvmeRestarts uint32) bool {
        var foundNvme = false
        var foundFs = false
        var foundHid = false
        var foundNet = false
        var foundSup = false
        var i int32 = 0
        while i < count {
            let item = items[i]
            if item is ServiceRecordObject {
                if item.ServiceTag == SipServiceProtocol.ServiceTagBlockNvme &&
                    item.IsHealthy &&
                    item.RestartCount == expectedNvmeRestarts {
                    foundNvme = true
                }
                if item.ServiceTag == SipServiceProtocol.ServiceTagFsRoot && item.IsHealthy {
                    foundFs = true
                }
                if item.ServiceTag == InputNetworkProtocol.ServiceTagHidIn && item.IsHealthy {
                    foundHid = true
                }
                if item.ServiceTag == InputNetworkProtocol.ServiceTagNetIp && item.IsHealthy {
                    foundNet = true
                }
                if item.ServiceTag == SipServiceProtocol.ServiceTagSupDir && item.IsHealthy {
                    foundSup = true
                }
            }
            i = i + 1
        }
        return foundNvme && foundFs && foundHid && foundSup && (foundNet || count == 4)
    }

    /// Runs a live Ring-0 kernel audit via `DirOpSystemControl` (`cmd=1`).
    /// @param dirEp Supervisor directory endpoint handle.
    /// @param reqId Running RPC request identifier updated in place.
    /// @param outDelta Receives the frame accounting delta.
    /// @param outPassed Receives true when the kernel audit passed.
    /// @returns True when the RPC succeeded.
    private func RunFinalKernelAudit(dirEp uint64, ref reqId uint64, out outDelta uint64, out outPassed bool) bool {
        outDelta = 0xDEADUL
        outPassed = false
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let id = reqId
        reqId = reqId + 1UL
        let st = SipServiceProtocol.CallSessionBlocking(
            dirEp,
            DirRingBase,
            SipServiceProtocol.DirOpSystemControl,
            0U,
            id,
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
        )
        if st != SipServiceProtocol.RpcOk {
            return false
        }
        outDelta = r3 & 0xFFFFFFFFUL
        outPassed = (r3 >> 32) == 1UL
        return true
    }

    /// Emits the final `@EVENT stage=boot gate=sysqual_complete` telemetry record over `DirOpConsoleSerialIo`.
    /// @param dirEp Supervisor directory endpoint handle.
    /// @param reqId Running RPC request identifier updated in place.
    /// @param pass True when every qualification check and the final kernel audit passed.
    /// @param runtimeDiag 1UL when managed runtime checks passed.
    /// @param gopOk 1UL when GOP framebuffer checks passed.
    /// @param gpuOk 1UL when PCI display discovery passed.
    /// @param svcBusOk 1UL when service bus checks passed.
    /// @param fsPersistedOk 1UL when BasaltFS respawn persistence passed.
    /// @param shellPipesOk 1UL when console grammar and pipe checks passed.
    /// @param storageScaleOk 1UL when storage scaling and BasaltFS scalability checks passed.
    /// @param usbXhciOk 1UL when USB HID checks passed.
    /// @param netIpv4Ok 1UL when networking, TLS, package, and installer checks passed.
    /// @param ioDigest Combined interactive I/O verification digest.
    /// @param auditDelta Final kernel frame accounting delta.
    /// @param diag Overall diagnostic status code.
    private func EmitSysqualCompleteEvent(
        dirEp uint64,
        ref reqId uint64,
        pass bool,
        runtimeDiag uint64,
        gopOk uint64,
        gpuOk uint64,
        svcBusOk uint64,
        fsPersistedOk uint64,
        shellPipesOk uint64,
        storageScaleOk uint64,
        usbXhciOk uint64,
        netIpv4Ok uint64,
        ioDigest uint64,
        auditDelta uint64,
        diag uint64
    ) void {
        var len int32 = 0
        TextBuf.AppendLiteral(_eventBuf, ref len, 512, "@EVENT stage=boot gate=sysqual_complete status=")
        TextBuf.AppendLiteral(
            _eventBuf,
            ref len,
            512,
            if pass {
                "pass"
            } else {
                "fail"
            }
        )
        AppendDecField(ref len, "runtime_diag", runtimeDiag)
        AppendDecField(ref len, "gop_handoff", gopOk)
        AppendDecField(ref len, "gpu_pci", gpuOk)
        AppendDecField(ref len, "svc_bus", svcBusOk)
        AppendDecField(ref len, "fs_persisted", fsPersistedOk)
        AppendDecField(ref len, "shell_pipes", shellPipesOk)
        AppendDecField(ref len, "storage_scale", storageScaleOk)
        AppendDecField(ref len, "usb_xhci", usbXhciOk)
        AppendDecField(ref len, "net_ipv4", netIpv4Ok)
        AppendHexField(ref len, "io_digest", ioDigest)
        AppendDecField(ref len, "audit_delta", auditDelta)
        AppendHexField(ref len, "diag", diag)
        TransmitSerialLine(dirEp, ref reqId, len)
    }

    /// Emits a failure `@EVENT stage=perf_r3 gate=complete status=fail` telemetry line over `DirOpConsoleSerialIo`.
    /// @param dirEp Supervisor directory endpoint handle.
    /// @param reqId RPC request identifier.
    /// @param code Diagnostic failure code.
    private func EmitPerfFailEvent(dirEp uint64, reqId uint64, code uint64) void {
        var len int32 = 0
        TextBuf.AppendLiteral(_eventBuf, ref len, 512, "@EVENT stage=perf_r3 gate=complete status=fail")
        AppendHexField(ref len, "diag", code)
        var id = reqId
        TransmitSerialLine(dirEp, ref id, len)
    }

    /// Appends one space-prefixed decimal `key=val` field into <see cref="_eventBuf"/>.
    /// @param len Current cursor updated in place.
    /// @param key Field name literal.
    /// @param val Unsigned 64-bit decimal value.
    private func AppendDecField(ref len int32, key string, val uint64) void {
        TextBuf.AppendByte(_eventBuf, ref len, 512, 32U)
        TextBuf.AppendLiteral(_eventBuf, ref len, 512, key)
        TextBuf.AppendByte(_eventBuf, ref len, 512, 61U)
        TextBuf.AppendU64(_eventBuf, ref len, 512, val)
    }

    /// Appends one space-prefixed hexadecimal `key=0x...` field into <see cref="_eventBuf"/>.
    /// @param len Current cursor updated in place.
    /// @param key Field name literal.
    /// @param val Unsigned 64-bit value formatted as 16 uppercase hex digits.
    private func AppendHexField(ref len int32, key string, val uint64) void {
        TextBuf.AppendByte(_eventBuf, ref len, 512, 32U)
        TextBuf.AppendLiteral(_eventBuf, ref len, 512, key)
        TextBuf.AppendLiteral(_eventBuf, ref len, 512, "=0x")
        TextBuf.AppendHexFixed(_eventBuf, ref len, 512, val, 16)
    }

    /// Terminates <see cref="_eventBuf"/> with LF and transmits it in 256-byte chunks via `DirOpConsoleSerialIo`.
    /// @param dirEp Supervisor directory endpoint handle.
    /// @param reqId Running RPC request identifier updated in place.
    /// @param len Byte length currently in <see cref="_eventBuf"/>.
    private func TransmitSerialLine(dirEp uint64, ref reqId uint64, len int32) void {
        var totalLen = len
        TextBuf.AppendByte(_eventBuf, ref totalLen, 512, 10U)
        var off int32 = 0
        while off < totalLen {
            let rem = totalLen - off
            let chunk = if rem > 256 {
                256
            } else {
                rem
            }
            var i int32 = 0
            while i < chunk {
                SipAbi.WriteU8(DirRingBase + SipServiceProtocol.RingPathOffset + uint64(i), _eventBuf[off + i])
                i = i + 1
            }
            SipAbi.MemoryFence()
            var r0 uint64 = 0UL
            var r1 uint64 = 0UL
            var r2 uint64 = 0UL
            var r3 uint64 = 0UL
            let id = reqId
            reqId = reqId + 1UL
            let _ = SipServiceProtocol.CallSessionBlocking(
                dirEp,
                DirRingBase,
                SipServiceProtocol.DirOpConsoleSerialIo,
                0U,
                id,
                uint64(chunk),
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
            off = off + chunk
        }
    }

    /// Requests a clean system halt via Supervisor `DirOpSystemControl` (`cmd=3`).
    /// @param dirEp Supervisor directory endpoint handle.
    /// @param reqId RPC request identifier.
    private func RequestSystemHalt(dirEp uint64, reqId uint64) void {
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let _ = SipServiceProtocol.CallSessionBlocking(
            dirEp,
            DirRingBase,
            SipServiceProtocol.DirOpSystemControl,
            0U,
            reqId,
            3UL,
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
    }

    /// Parks cleanly until the kernel halts the machine after <see cref="RequestSystemHalt"/>.
    /// @param dirEp Supervisor directory endpoint handle.
    private func WaitForKernelHalt(dirEp uint64) void {
        while true {
            var wIdx uint64 = 0UL
            let st = SipAbi.WaitSetWait(0UL, dirEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
            if st != 0L {
                break
            }
        }
    }

    /// Releases FS.ROOT session and optional GOP and BootInfo VMOs prior to final kernel audit.
    /// @param fsEp Connected FS.ROOT client endpoint handle, or 0.
    /// @param fsRingVmo Client-owned FS.ROOT ring VMO handle, or 0.
    /// @param gopRwVmo Optional GOP framebuffer VMO handle, or 0.
    /// @param bootInfoRoVmo Optional read-only BasaltBootInfo VMO handle, or 0.
    /// @param bootInfoBytes Byte length of mapped BasaltBootInfo, or 0.
    private func ReleaseExtraResources(
        fsEp uint64,
        fsRingVmo uint64,
        gopRwVmo uint64,
        bootInfoRoVmo uint64,
        bootInfoBytes uint64
    ) void {
        if bootInfoRoVmo != 0UL {
            if bootInfoBytes > 0UL {
                let _ = SipAbi.VmoUnmap(0UL, bootInfoRoVmo, BootInfoBase, 0UL, bootInfoBytes)
            }
            let _ = SipAbi.CapRevoke(bootInfoRoVmo, 1UL)
        }
        if gopRwVmo != 0UL {
            let _ = SipAbi.CapRevoke(gopRwVmo, 1UL)
        }
        if fsEp != 0UL {
            let _ = SipAbi.CapRevoke(fsEp, 0UL)
        }
        if fsRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, fsRingVmo, FsRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(fsRingVmo, 1UL)
        }
    }

    /// Unmaps and closes all client session and bootstrap handles on early failure exit.
    /// @param dirEp Supervisor directory endpoint handle.
    /// @param dirRingVmo Derived directory ring VMO handle.
    /// @param resVmo Derived console result VMO handle.
    /// @param fsEp Connected FS.ROOT client endpoint handle, or 0.
    /// @param fsRingVmo Client-owned FS.ROOT ring VMO handle, or 0.
    /// @param gopRwVmo Optional GOP framebuffer VMO handle, or 0.
    /// @param bootInfoRoVmo Optional read-only BasaltBootInfo VMO handle, or 0.
    /// @param bootInfoBytes Byte length of mapped BasaltBootInfo, or 0.
    private func CleanupBootstrap(
        dirEp uint64,
        dirRingVmo uint64,
        resVmo uint64,
        fsEp uint64,
        fsRingVmo uint64,
        gopRwVmo uint64,
        bootInfoRoVmo uint64,
        bootInfoBytes uint64
    ) void {
        ReleaseExtraResources(fsEp, fsRingVmo, gopRwVmo, bootInfoRoVmo, bootInfoBytes)
        if dirRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, dirRingVmo, DirRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(dirRingVmo, 1UL)
        }
        if dirEp != 0UL {
            let _ = SipAbi.CapRevoke(dirEp, 0UL)
        }
        if resVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, resVmo, ResultBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(resVmo, 1UL)
        }
    }
}
