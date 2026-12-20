package Basalt.Sip.SystemQualification

import Basalt.Sip.Common
import Basalt.Sip.Heap
import Basalt.Sip.Shell

/// Ring-3 load-tier performance benchmark measuring real console commands, Supervisor/FS/NVMe/Compositor RPCs, 64 KB VMO streaming, and PicoHost ELF64 execution across idle, light, and heavy contention tiers.
public shared class SystemPerfBenchRunner {
    /// Dedicated deterministic seed selecting the Ring-3 end-to-end performance benchmark mode inside SYSQUAL.EXE.
    public const PerfBenchSeed uint64 = 0x5045524600000001UL

    /// Dedicated SYSQUAL completion status sentinel indicating perf_r3 benchmark mode finished cleanly.
    public const PerfCompleteStatus uint64 = 0x50455246UL

    /// Virtual mapping base for the 4 KB UI.COMP benchmark session ring.
    private const CompRingBase uint64 = 0x0000008024000000UL

    /// Virtual mapping base for the 4 KB BLK.NVME benchmark session ring.
    private const NvmeRingBase uint64 = 0x0000008024010000UL

    /// Virtual mapping base for the 4 KB sorted cycle sample buffer.
    private const SamplesBase uint64 = 0x0000008024020000UL

    /// Virtual mapping base for the 4 KB background load worker shared coordination VMO.
    private const LoadSharedBase uint64 = 0x0000008002000000UL

    /// Virtual mapping base inside background load worker tasks for executable code.
    private const LoadCodeBase uint64 = 0x0000000000400000UL

    /// Virtual mapping base for temporary staging of the background worker code VMO.
    private const LoadCodeStageBase uint64 = 0x0000008024030000UL

    /// Virtual mapping base for 64 KB filesystem and NVMe DMA staging VMO.
    private const IoBufBase uint64 = 0x0000008024100000UL

    /// Virtual mapping base for the 40 KB (120x80) compositor benchmark swapchain surface.
    private const SurfaceBase uint64 = 0x0000008024200000UL

    /// Virtual mapping base for the 4 KB PicoHost control VMO during ELF64 execution timing.
    private const PicoCtrlBase uint64 = 0x0000008024300000UL

    /// Virtual mapping base for the 4 KB minimal ELF64 payload scratch page.
    private const PicoElfScratchBase uint64 = 0x0000008024310000UL

    /// Number of warmup runs discarded before timed Ring-3 command and RPC samples.
    private const WarmupRuns uint64 = 4UL

    /// Number of timed samples collected for fast console commands and service RPCs.
    private const CmdSampleCount uint64 = 24UL

    /// Number of timed samples collected for full PicoHost ELF64 spawn-exec-teardown cycles.
    private const PicoSampleCount uint64 = 8UL

    /// Maximum concurrent background load tasks spawned in heavy load tier.
    private const MaxLoadTasks int32 = 4

    /// Pre-allocated private section VMO scratch array for PicoHost sandbox launches.
    private var _picoPrivVmos[]uint64 = [16]uint64{}

    /// Reusable ASCII line buffer for COM1 @EVENT emission over DirOpConsoleSerialIo.
    private var _lineBuf[]uint8 = [512]uint8{}

    /// Reusable ASCII command input buffer for CommandExecutor.ExecuteLine.
    private var _cmdBuf[]uint8 = [128]uint8{}

    /// Active background load task capability handles.
    private var _loadTasks[]uint64 = [4]uint64{}

    /// Active background load thread capability handles.
    private var _loadThreads[]uint64 = [4]uint64{}

    /// Executes the full Ring-3 load-tier benchmark suite across idle (0), light (1), and heavy (2) load tiers and emits @EVENT stage=perf_r3 telemetry.
    /// @param ctx Active shell IPC context with SUP.DIR and FS.ROOT channels.
    /// @param tscHz Hardware-calibrated TSC frequency in Hz.
    /// @param picoHostRoVmo Staged read-only PICOHOST.EXE VMO handle, or 0 if unavailable.
    /// @param picoHostImgBytes Exact byte length of PICOHOST.EXE.
    /// @returns PerfCompleteStatus on pass, or a non-zero 0xDEAD7xxx diagnostic failure code.
    public func ExecuteAndEmit(ctx ShellContext, tscHz uint64, picoHostRoVmo uint64, picoHostImgBytes uint64) uint64 {
        var samplesVmo uint64 = 0UL
        var loadSharedVmo uint64 = 0UL
        var loadCodeVmo uint64 = 0UL
        var ioBufVmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out samplesVmo) != 0L || SipAbi.VmoMap(
            0UL,
            samplesVmo,
            SamplesBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.VmoCreate(4096UL, out loadSharedVmo) != 0L || SipAbi.VmoMap(
            0UL,
            loadSharedVmo,
            LoadSharedBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.VmoCreate(65536UL, out ioBufVmo) != 0L || SipAbi.VmoMap(
            0UL,
            ioBufVmo,
            IoBufBase,
            0UL,
            65536UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            !CreateLoadWorkerCodeVmo(out loadCodeVmo) {
            CleanupSetup(samplesVmo, loadSharedVmo, loadCodeVmo, ioBufVmo)
            return 0xDEAD7301UL
        }

        var compEp uint64 = 0UL
        var compRingVmo uint64 = 0UL
        let hasComp = ShellServiceConnector.ConnectService(
            ctx.DirEp,
            ctx.DirRingVaddr,
            VulkanCapsuleProtocol.ServiceTagUiComp,
            CompRingBase,
            ctx.AllocReqId(),
            out compEp,
            out compRingVmo
        )

        var nvmeEp uint64 = 0UL
        var nvmeRingVmo uint64 = 0UL
        var nvmeBufSlot uint64 = 0UL
        let hasNvme = ConnectAndRegisterNvme(ctx, ioBufVmo, out nvmeEp, out nvmeRingVmo, out nvmeBufSlot)

        let hasPico = picoHostRoVmo != 0UL &&
            picoHostImgBytes > 0UL &&
            PicoProcessLauncher.PrepareSharedPicoHostTemplate(picoHostRoVmo, picoHostImgBytes)

        let exec = CommandExecutor(ctx, 0UL, compEp, CompRingBase, tscHz, 0UL, 0UL)
        exec.SeedDefaultVolumeIfEmpty()
        let parsed = ParsedCommandLine()
        let cmdTable = ConsoleTable()

        var winId uint32 = 0U
        var winSurfaceVmo uint64 = 0UL
        if hasComp {
            let _ = CreateBenchWindow(ctx, compEp, out winId, out winSurfaceVmo)
        }

        var envLen int32 = 0
        BeginLine(ref envLen, "env", "pass")
        AppendDecField(ref envLen, "tsc_hz", tscHz)
        AppendDecField(
            ref envLen,
            "has_comp",
            if hasComp {
                1UL
            } else {
                0UL
            }
        )
        AppendDecField(
            ref envLen,
            "has_nvme",
            if hasNvme {
                1UL
            } else {
                0UL
            }
        )
        AppendDecField(
            ref envLen,
            "has_pico",
            if hasPico {
                1UL
            } else {
                0UL
            }
        )
        FlushLine(ctx, ref envLen)

        var ok = true
        var tier uint64 = 0UL
        while tier < 3UL && ok {
            let bgCount int32 = if tier == 0UL {
                0
            } else if tier == 1UL {
                1
            } else {
                MaxLoadTasks
            }
            if !StartBackgroundLoadTasks(bgCount, loadCodeVmo, loadSharedVmo) {
                ok = false
                break
            }

            ok = BenchCommand(ctx, exec, parsed, cmdTable, "cmd_system_status", "system status", tier, tscHz) &&
                BenchCommand(ctx, exec, parsed, cmdTable, "cmd_system_audit", "system audit", tier, tscHz) &&
                BenchCommand(ctx, exec, parsed, cmdTable, "cmd_service_list", "service list", tier, tscHz) &&
                BenchCommand(
                ctx,
                exec,
                parsed,
                cmdTable,
                "cmd_service_pipeline",
                "service list | where state == online | sort tag",
                tier,
                tscHz
            ) &&
                BenchCommand(ctx, exec, parsed, cmdTable, "cmd_task_list", "task list", tier, tscHz) &&
                BenchCommand(ctx, exec, parsed, cmdTable, "cmd_device_list", "device list", tier, tscHz) &&
                BenchCommand(ctx, exec, parsed, cmdTable, "cmd_volume_list", "volume list", tier, tscHz) &&
                BenchCommand(ctx, exec, parsed, cmdTable, "cmd_file_list", "file list /system", tier, tscHz) &&
                BenchCommandWriteRead(ctx, exec, parsed, cmdTable, tier, tscHz) &&
                BenchSupDirListRpc(ctx, ioBufVmo, tier, tscHz) &&
                BenchFsLookupRpc(ctx, tier, tscHz) &&
                BenchFsWriteRead4kRpc(ctx, ioBufVmo, tier, tscHz) &&
                BenchFsStream64kRpc(ctx, ioBufVmo, tier, tscHz)

            if ok && hasNvme {
                ok = BenchNvmeRead4kRpc(ctx, nvmeEp, nvmeBufSlot, tier, tscHz)
            }
            if ok && hasComp && winId != 0U {
                ok = BenchCompositorPresentRpc(ctx, compEp, winId, tier, tscHz)
            }
            if ok && hasPico {
                ok = BenchPicoElfExec(ctx, tscHz, tier)
            }

            StopBackgroundLoadTasks(bgCount)
            tier = tier + 1UL
        }

        if hasComp && winId != 0U {
            DestroyBenchWindow(ctx, compEp, winId, winSurfaceVmo)
        }
        if hasPico {
            PicoProcessLauncher.ReleaseSharedPicoHostTemplate(picoHostRoVmo, picoHostImgBytes)
        }
        if hasNvme {
            let _ = SipAbi.CapRevoke(nvmeEp, 0UL)
            let _ = SipAbi.VmoUnmap(0UL, nvmeRingVmo, NvmeRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(nvmeRingVmo, 1UL)
        }
        if hasComp {
            let _ = SipAbi.CapRevoke(compEp, 0UL)
            let _ = SipAbi.VmoUnmap(0UL, compRingVmo, CompRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(compRingVmo, 1UL)
        }
        SipHeap.Release(cmdTable)
        SipHeap.Release(parsed)
        SipHeap.Release(exec)
        CleanupSetup(samplesVmo, loadSharedVmo, loadCodeVmo, ioBufVmo)

        if !ok {
            return 0xDEAD7302UL
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let audSt = SipServiceProtocol.CallSessionBlocking(
            ctx.DirEp,
            ctx.DirRingVaddr,
            SipServiceProtocol.DirOpSystemControl,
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
        )
        let delta = r3 & 0xFFFFFFFFUL
        let passedAudit = (r3 >> 32) == 1UL
        let audOk = audSt == SipServiceProtocol.RpcOk && passedAudit && delta == 0UL

        var aLen int32 = 0
        BeginLine(
            ref aLen,
            "audit",
            if audOk {
                "pass"
            } else {
                "fail"
            }
        )
        AppendDecField(ref aLen, "delta", delta)
        FlushLine(ctx, ref aLen)
        if !audOk {
            return 0xDEAD7303UL
        }

        var cLen int32 = 0
        BeginLine(ref cLen, "complete", "pass")
        FlushLine(ctx, ref cLen)
        return PerfCompleteStatus
    }

    /// Times end-to-end execution of one console command line through CommandExecutor.ExecuteLine.
    /// @param ctx Active shell IPC context.
    /// @param exec Live ConsoleCore command executor.
    /// @param parsed Reusable parsed command line object.
    /// @param cmdTable Reusable command output table object.
    /// @param gate Metric gate name for @EVENT emission.
    /// @param cmdText Literal ASCII command string to execute.
    /// @param tier Active load tier (0..2).
    /// @param tscHz Calibrated TSC frequency in Hz.
    /// @returns True when every command invocation succeeded without returning KindError.
    private func BenchCommand(
        ctx ShellContext,
        exec CommandExecutor,
        parsed ParsedCommandLine,
        cmdTable ConsoleTable,
        gate string,
        cmdText string,
        tier uint64,
        tscHz uint64
    ) bool {
        var cmdLen int32 = 0
        TextBuf.AppendLiteral(_cmdBuf, ref cmdLen, 128, cmdText)
        var i uint64 = 0UL
        while i < WarmupRuns {
            exec.ExecuteLine(_cmdBuf, cmdLen, parsed, cmdTable)
            if cmdTable.Kind == ConsoleTable.KindError {
                var fLen int32 = 0
                BeginTierLine(ref fLen, gate, tier, "fail")
                AppendDecField(ref fLen, "phase", 0UL)
                FlushLine(ctx, ref fLen)
                return false
            }
            i = i + 1UL
        }
        i = 0UL
        while i < CmdSampleCount {
            let t0 = SipAbi.ReadTsc()
            exec.ExecuteLine(_cmdBuf, cmdLen, parsed, cmdTable)
            let dt = SipAbi.ReadTsc() - t0
            if cmdTable.Kind == ConsoleTable.KindError {
                var fLen int32 = 0
                BeginTierLine(ref fLen, gate, tier, "fail")
                AppendDecField(ref fLen, "phase", 1UL)
                FlushLine(ctx, ref fLen)
                return false
            }
            SipAbi.WriteU64(SamplesBase + (i * 8UL), dt)
            i = i + 1UL
        }
        EmitLatencyEvent(ctx, gate, tier, tscHz, CmdSampleCount)
        return true
    }

    /// Times end-to-end file write + cat + rm console command cycle over BasaltFS v2.
    /// @param ctx Active shell IPC context.
    /// @param exec Live ConsoleCore command executor.
    /// @param parsed Reusable parsed command line object.
    /// @param cmdTable Reusable command output table object.
    /// @param tier Active load tier (0..2).
    /// @param tscHz Calibrated TSC frequency in Hz.
    /// @returns True when all write/cat/rm command cycles succeeded.
    private func BenchCommandWriteRead(
        ctx ShellContext,
        exec CommandExecutor,
        parsed ParsedCommandLine,
        cmdTable ConsoleTable,
        tier uint64,
        tscHz uint64
    ) bool {
        let wrBuf = [96]uint8{}
        var wrLen int32 = 0
        TextBuf.AppendLiteral(wrBuf, ref wrLen, 96, "file write /users/default/work/perf_cmd.txt ")
        TextBuf.AppendLiteral(wrBuf, ref wrLen, 96, "text:\"basalt_perf_payload\"")
        let rdBuf = [64]uint8{}
        var rdLen int32 = 0
        TextBuf.AppendLiteral(rdBuf, ref rdLen, 64, "file read /users/default/work/perf_cmd.txt")
        let rmBuf = [64]uint8{}
        var rmLen int32 = 0
        TextBuf.AppendLiteral(rmBuf, ref rmLen, 64, "file remove /users/default/work/perf_cmd.txt")

        var ok = true
        var i uint64 = 0UL
        while i < WarmupRuns && ok {
            exec.ExecuteLine(wrBuf, wrLen, parsed, cmdTable)
            ok = cmdTable.Kind != ConsoleTable.KindError
            if ok {
                exec.ExecuteLine(rdBuf, rdLen, parsed, cmdTable)
                ok = cmdTable.Kind != ConsoleTable.KindError
            }
            i = i + 1UL
        }
        i = 0UL
        while i < CmdSampleCount && ok {
            let t0 = SipAbi.ReadTsc()
            exec.ExecuteLine(wrBuf, wrLen, parsed, cmdTable)
            if cmdTable.Kind == ConsoleTable.KindError {
                ok = false
                break
            }
            exec.ExecuteLine(rdBuf, rdLen, parsed, cmdTable)
            let dt = SipAbi.ReadTsc() - t0
            if cmdTable.Kind == ConsoleTable.KindError {
                ok = false
                break
            }
            SipAbi.WriteU64(SamplesBase + (i * 8UL), dt)
            i = i + 1UL
        }
        exec.ExecuteLine(rmBuf, rmLen, parsed, cmdTable)
        SipHeap.Release(rmBuf)
        SipHeap.Release(rdBuf)
        SipHeap.Release(wrBuf)
        if !ok {
            return false
        }
        EmitLatencyEvent(ctx, "cmd_file_write_read", tier, tscHz, CmdSampleCount)
        return true
    }

    /// Times raw SUP.DIR DirOpListServices RPC round-trip latency.
    /// @param ctx Active shell IPC context.
    /// @param ioBufVmo Writable scratch VMO handle used for grant transfer.
    /// @param tier Active load tier (0..2).
    /// @param tscHz Calibrated TSC frequency in Hz.
    /// @returns True on success.
    private func BenchSupDirListRpc(ctx ShellContext, ioBufVmo uint64, tier uint64, tscHz uint64) bool {
        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        var i uint64 = 0UL
        while i < (WarmupRuns + CmdSampleCount) {
            var g uint64 = 0UL
            let t0 = SipAbi.ReadTsc()
            if SipAbi.VmoGrant(ioBufVmo, rwGrant, out g) != 0L || !SipServiceProtocol.SendHandleBlocking(ctx.DirEp, g) {
                return false
            }
            let st = SipServiceProtocol.CallSessionBlocking(
                ctx.DirEp,
                ctx.DirRingVaddr,
                SipServiceProtocol.DirOpListServices,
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
            let dt = SipAbi.ReadTsc() - t0
            if st != SipServiceProtocol.RpcOk {
                return false
            }
            if i >= WarmupRuns {
                SipAbi.WriteU64(SamplesBase + ((i - WarmupRuns) * 8UL), dt)
            }
            i = i + 1UL
        }
        EmitLatencyEvent(ctx, "rpc_sup_dir_list", tier, tscHz, CmdSampleCount)
        return true
    }

    /// Times raw FS.ROOT FsOpLookup RPC round-trip latency against `/system`.
    /// @param ctx Active shell IPC context.
    /// @param tier Active load tier (0..2).
    /// @param tscHz Calibrated TSC frequency in Hz.
    /// @returns True on success.
    private func BenchFsLookupRpc(ctx ShellContext, tier uint64, tscHz uint64) bool {
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let nameSystem0 uint64 = 0x00006D6574737973UL
        var i uint64 = 0UL
        while i < (WarmupRuns + CmdSampleCount) {
            let t0 = SipAbi.ReadTsc()
            let st = SipServiceProtocol.CallSessionBlocking(
                ctx.FsEp,
                ctx.FsRingVaddr,
                SipServiceProtocol.FsOpLookupPath,
                0U,
                ctx.AllocReqId(),
                1UL,
                0UL,
                0UL,
                0UL,
                nameSystem0,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            )
            let dt = SipAbi.ReadTsc() - t0
            if st != SipServiceProtocol.RpcOk {
                return false
            }
            if i >= WarmupRuns {
                SipAbi.WriteU64(SamplesBase + ((i - WarmupRuns) * 8UL), dt)
            }
            i = i + 1UL
        }
        EmitLatencyEvent(ctx, "rpc_fs_lookup", tier, tscHz, CmdSampleCount)
        return true
    }

    /// Times raw FS.ROOT 4 KB VMO write (with CoW commit) and 4 KB VMO read round-trips.
    /// @param ctx Active shell IPC context.
    /// @param ioBufVmo 64 KB writable staging VMO handle.
    /// @param tier Active load tier (0..2).
    /// @param tscHz Calibrated TSC frequency in Hz.
    /// @returns True on success.
    private func BenchFsWriteRead4kRpc(ctx ShellContext, ioBufVmo uint64, tier uint64, tscHz uint64) bool {
        let roGrant = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        let name0 uint64 = 0x6B3466726570UL
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        var i uint64 = 0UL
        while i < (WarmupRuns + CmdSampleCount) {
            SipAbi.WriteU64(IoBufBase, 0xBA5A170000000000UL | i)
            SipAbi.MemoryFence()
            var g uint64 = 0UL
            let t0 = SipAbi.ReadTsc()
            if SipAbi.VmoGrant(ioBufVmo, roGrant, out g) != 0L || !SipServiceProtocol.SendHandleBlocking(ctx.FsEp, g) {
                return false
            }
            let st = SipServiceProtocol.CallSessionBlocking(
                ctx.FsEp,
                ctx.FsRingVaddr,
                SipServiceProtocol.FsOpWriteFile,
                0U,
                ctx.AllocReqId(),
                5UL,
                4096UL,
                0UL,
                0UL,
                name0,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            )
            let dt = SipAbi.ReadTsc() - t0
            if st != SipServiceProtocol.RpcOk {
                return false
            }
            if i >= WarmupRuns {
                SipAbi.WriteU64(SamplesBase + ((i - WarmupRuns) * 8UL), dt)
            }
            i = i + 1UL
        }
        EmitLatencyEvent(ctx, "rpc_fs_write_4k", tier, tscHz, CmdSampleCount)

        i = 0UL
        while i < (WarmupRuns + CmdSampleCount) {
            let t0 = SipAbi.ReadTsc()
            let st = SipServiceProtocol.CallSessionBlocking(
                ctx.FsEp,
                ctx.FsRingVaddr,
                SipServiceProtocol.FsOpReadFileRoVmo,
                0U,
                ctx.AllocReqId(),
                5UL,
                0UL,
                0UL,
                0UL,
                name0,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            )
            var fileVmo uint64 = 0UL
            let gotH = st == SipServiceProtocol.RpcOk && SipServiceProtocol.RecvHandleBlocking(ctx.FsEp, out fileVmo)
            let dt = SipAbi.ReadTsc() - t0
            if !gotH {
                return false
            }
            let _ = SipAbi.CapRevoke(fileVmo, 1UL)
            if i >= WarmupRuns {
                SipAbi.WriteU64(SamplesBase + ((i - WarmupRuns) * 8UL), dt)
            }
            i = i + 1UL
        }
        EmitLatencyEvent(ctx, "rpc_fs_read_4k", tier, tscHz, CmdSampleCount)

        let _ = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpUnlink,
            0U,
            ctx.AllocReqId(),
            5UL,
            0UL,
            0UL,
            0UL,
            name0,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        return true
    }

    /// Times 64 KB BasaltFS v2 VMO write latency and calculates effective write throughput in KB/s.
    /// @param ctx Active shell IPC context.
    /// @param ioBufVmo 64 KB staging VMO handle.
    /// @param tier Active load tier (0..2).
    /// @param tscHz Calibrated TSC frequency in Hz.
    /// @returns True on success.
    private func BenchFsStream64kRpc(ctx ShellContext, ioBufVmo uint64, tier uint64, tscHz uint64) bool {
        let roGrant = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        let name0 uint64 = 0x6B343666726570UL
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        var i uint64 = 0UL
        while i < (WarmupRuns + CmdSampleCount) {
            SipAbi.WriteU64(IoBufBase, 0x6464000000000000UL | i)
            SipAbi.MemoryFence()
            var g uint64 = 0UL
            let t0 = SipAbi.ReadTsc()
            if SipAbi.VmoGrant(ioBufVmo, roGrant, out g) != 0L || !SipServiceProtocol.SendHandleBlocking(ctx.FsEp, g) {
                return false
            }
            let st = SipServiceProtocol.CallSessionBlocking(
                ctx.FsEp,
                ctx.FsRingVaddr,
                SipServiceProtocol.FsOpWriteFile,
                0U,
                ctx.AllocReqId(),
                5UL,
                65536UL,
                0UL,
                0UL,
                name0,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            )
            let dt = SipAbi.ReadTsc() - t0
            if st != SipServiceProtocol.RpcOk {
                return false
            }
            if i >= WarmupRuns {
                SipAbi.WriteU64(SamplesBase + ((i - WarmupRuns) * 8UL), dt)
            }
            i = i + 1UL
        }
        EmitLatencyEvent(ctx, "rpc_fs_write_64k", tier, tscHz, CmdSampleCount)

        let _ = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpUnlink,
            0U,
            ctx.AllocReqId(),
            5UL,
            0UL,
            0UL,
            0UL,
            name0,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        return true
    }

    /// Times raw BLK.NVME 4 KB DMA block read round-trip latency.
    /// @param ctx Active shell IPC context.
    /// @param nvmeEp Connected BLK.NVME client endpoint.
    /// @param bufSlot Registered DMA buffer slot identifier.
    /// @param tier Active load tier (0..2).
    /// @param tscHz Calibrated TSC frequency in Hz.
    /// @returns True on success.
    private func BenchNvmeRead4kRpc(ctx ShellContext, nvmeEp uint64, bufSlot uint64, tier uint64, tscHz uint64) bool {
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        var i uint64 = 0UL
        while i < (WarmupRuns + CmdSampleCount) {
            let t0 = SipAbi.ReadTsc()
            let st = SipServiceProtocol.CallSessionBlocking(
                nvmeEp,
                NvmeRingBase,
                SipServiceProtocol.BlkOpReadBlocks,
                0U,
                ctx.AllocReqId(),
                bufSlot,
                0UL,
                0UL,
                8UL,
                0UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            )
            let dt = SipAbi.ReadTsc() - t0
            if st != SipServiceProtocol.RpcOk {
                return false
            }
            if i >= WarmupRuns {
                SipAbi.WriteU64(SamplesBase + ((i - WarmupRuns) * 8UL), dt)
            }
            i = i + 1UL
        }
        EmitLatencyEvent(ctx, "rpc_nvme_read_4k", tier, tscHz, CmdSampleCount)
        return true
    }

    /// Times UI.COMP + GPU.VK damage-tracked compositor window present round-trip latency.
    /// @param ctx Active shell IPC context.
    /// @param compEp Connected UI.COMP client endpoint.
    /// @param winId Active benchmark window identifier.
    /// @param tier Active load tier (0..2).
    /// @param tscHz Calibrated TSC frequency in Hz.
    /// @returns True on success.
    private func BenchCompositorPresentRpc(
        ctx ShellContext,
        compEp uint64,
        winId uint32,
        tier uint64,
        tscHz uint64
    ) bool {
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        var i uint64 = 0UL
        while i < (WarmupRuns + CmdSampleCount) {
            SipAbi.WriteU32(SurfaceBase + ((i & 63UL) * 4UL), 0xFF38BDF8U ^ uint32(i))
            SipAbi.MemoryFence()
            let t0 = SipAbi.ReadTsc()
            let st = SipServiceProtocol.CallSessionBlocking(
                compEp,
                CompRingBase,
                VulkanCapsuleProtocol.CompOpPresentWindow,
                VulkanCapsuleProtocol.PresentFlagSkipHash,
                ctx.AllocReqId(),
                uint64(winId),
                0UL,
                (16UL << 32) | 16UL,
                0UL,
                0UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            )
            let dt = SipAbi.ReadTsc() - t0
            if st != SipServiceProtocol.RpcOk {
                return false
            }
            if i >= WarmupRuns {
                SipAbi.WriteU64(SamplesBase + ((i - WarmupRuns) * 8UL), dt)
            }
            i = i + 1UL
        }
        EmitLatencyEvent(ctx, "rpc_comp_present", tier, tscHz, CmdSampleCount)
        return true
    }

    /// Times end-to-end PICOHOST.EXE launch, minimal ELF64 execution (16 reflected Linux getpid syscalls + exit_group), and sandbox teardown.
    /// @param ctx Active shell IPC context.
    /// @param tscHz Calibrated TSC frequency in Hz.
    /// @param tier Active load tier (0..2).
    /// @returns True on success.
    private func BenchPicoElfExec(ctx ShellContext, tscHz uint64, tier uint64) bool {
        var ctrlVmo uint64 = 0UL
        var imgVmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out ctrlVmo) != 0L || SipAbi.VmoMap(
            0UL,
            ctrlVmo,
            PicoCtrlBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.VmoCreate(4096UL, out imgVmo) != 0L || SipAbi.VmoMap(
            0UL,
            imgVmo,
            PicoElfScratchBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if imgVmo != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, imgVmo, PicoElfScratchBase, 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(imgVmo, 1UL)
            }
            if ctrlVmo != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, ctrlVmo, PicoCtrlBase, 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(ctrlVmo, 1UL)
            }
            return false
        }

        WriteMinimalLinuxPerfElf64(PicoElfScratchBase)
        SipAbi.MemoryFence()
        let roGrant = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        var wIdx uint64 = 0UL
        var ok = true
        var i uint64 = 0UL
        while i < (2UL + PicoSampleCount) && ok {
            var grant uint64 = 0UL
            if SipAbi.VmoGrant(imgVmo, roGrant, out grant) != 0L {
                ok = false
                break
            }
            PicoProcessLauncher.InitControlVmo(
                PicoCtrlBase,
                PicoLauncherProtocol.GuestKindLinuxElf64,
                tscHz,
                4096UL,
                4U,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL
            )
            var t uint64 = 0UL
            var th uint64 = 0UL
            var ep uint64 = 0UL
            var rg uint64 = 0UL
            let t0 = SipAbi.ReadTsc()
            let launched = PicoProcessLauncher.LaunchSharedPicoSandbox(
                ctx,
                0x73000000UL | (tier << 16) | i,
                ctrlVmo,
                grant,
                _picoPrivVmos,
                out t,
                out th,
                out ep,
                out rg
            )
            if launched {
                let _ = SipAbi.WaitSetWait(0UL, th, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
                SipAbi.MemoryFence()
            } else {
                let _ = SipAbi.CapRevoke(grant, 1UL)
                ok = false
            }
            let st = SipAbi.ReadU64(PicoCtrlBase + PicoLauncherProtocol.OffStatus)
            let ex = SipAbi.ReadU64(PicoCtrlBase + PicoLauncherProtocol.OffGuestExitCode)
            PicoProcessLauncher.TeardownSandbox(t, th, ep, rg, _picoPrivVmos)
            let dt = SipAbi.ReadTsc() - t0
            if !launched || st != 2UL || ex != 0UL {
                ok = false
                break
            }
            if i >= 2UL {
                SipAbi.WriteU64(SamplesBase + ((i - 2UL) * 8UL), dt)
            }
            i = i + 1UL
        }

        let _ = SipAbi.VmoUnmap(0UL, imgVmo, PicoElfScratchBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(imgVmo, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, ctrlVmo, PicoCtrlBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(ctrlVmo, 1UL)
        if !ok {
            return false
        }
        EmitLatencyEvent(ctx, "pico_elf_exec", tier, tscHz, PicoSampleCount)
        return true
    }

    /// Writes a minimal 4 KB x86_64 ET_EXEC ELF64 binary that performs 16 Linux getpid (39) syscalls and exits cleanly via exit_group (231).
    /// @param dst Writable 4 KB scratch page base address.
    private func WriteMinimalLinuxPerfElf64(dst uint64) void {
        SipAbi.MemZero(dst, 4096UL)
        SipAbi.WriteU32(dst + 0x00UL, 0x464C457Fu)
        SipAbi.WriteU8(dst + 0x04UL, 2U)
        SipAbi.WriteU8(dst + 0x05UL, 1U)
        SipAbi.WriteU8(dst + 0x06UL, 1U)
        SipAbi.WriteU16(dst + 0x10UL, 2U)
        SipAbi.WriteU16(dst + 0x12UL, 62U)
        SipAbi.WriteU32(dst + 0x14UL, 1U)
        SipAbi.WriteU64(dst + 0x18UL, 0x0000000000400100UL)
        SipAbi.WriteU64(dst + 0x20UL, 64UL)
        SipAbi.WriteU16(dst + 0x34UL, 64U)
        SipAbi.WriteU16(dst + 0x36UL, 56U)
        SipAbi.WriteU16(dst + 0x38UL, 1U)
        SipAbi.WriteU32(dst + 64UL + 0x00UL, 1U)
        SipAbi.WriteU32(dst + 64UL + 0x04UL, 5U)
        SipAbi.WriteU64(dst + 64UL + 0x08UL, 0UL)
        SipAbi.WriteU64(dst + 64UL + 0x10UL, 0x0000000000400000UL)
        SipAbi.WriteU64(dst + 64UL + 0x18UL, 0x0000000000400000UL)
        SipAbi.WriteU64(dst + 64UL + 0x20UL, 4096UL)
        SipAbi.WriteU64(dst + 64UL + 0x28UL, 4096UL)
        SipAbi.WriteU64(dst + 64UL + 0x30UL, 4096UL)

        let c = dst + 0x100UL
        SipAbi.WriteU8(c + 0UL, 0xBBU)
        SipAbi.WriteU32(c + 1UL, 16U)
        SipAbi.WriteU8(c + 5UL, 0xB8U)
        SipAbi.WriteU32(c + 6UL, 39U)
        SipAbi.WriteU8(c + 10UL, 0x0FU)
        SipAbi.WriteU8(c + 11UL, 0x05U)
        SipAbi.WriteU8(c + 12UL, 0xFFU)
        SipAbi.WriteU8(c + 13UL, 0xCBU)
        SipAbi.WriteU8(c + 14UL, 0x75U)
        SipAbi.WriteU8(c + 15UL, 0xF5U)
        SipAbi.WriteU8(c + 16UL, 0x31U)
        SipAbi.WriteU8(c + 17UL, 0xFFU)
        SipAbi.WriteU8(c + 18UL, 0xB8U)
        SipAbi.WriteU32(c + 19UL, 231U)
        SipAbi.WriteU8(c + 23UL, 0x0FU)
        SipAbi.WriteU8(c + 24UL, 0x05U)
    }

    /// Creates a 4 KB executable code VMO containing the x86_64 CPU/syscall background contention worker loop.
    /// @param outCodeVmo Receives the executable code VMO handle.
    /// @returns True on success.
    private func CreateLoadWorkerCodeVmo(out outCodeVmo uint64) bool {
        outCodeVmo = 0UL
        var vmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out vmo) != 0L || SipAbi.VmoMap(
            0UL,
            vmo,
            LoadCodeStageBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if vmo != 0UL {
                let _ = SipAbi.CapRevoke(vmo, 1UL)
            }
            return false
        }
        SipAbi.MemZero(LoadCodeStageBase, 4096UL)
        let p = LoadCodeStageBase
        SipAbi.WriteU8(p + 0UL, 0x49U)
        SipAbi.WriteU8(p + 1UL, 0xBEU)
        SipAbi.WriteU64(p + 2UL, LoadSharedBase)
        SipAbi.WriteU8(p + 10UL, 0x49U)
        SipAbi.WriteU8(p + 11UL, 0xBFU)
        SipAbi.WriteU64(p + 12UL, 0x00007FFFFFFF0000UL)
        SipAbi.WriteU8(p + 20UL, 0x49U)
        SipAbi.WriteU8(p + 21UL, 0x89U)
        SipAbi.WriteU8(p + 22UL, 0xFCU)
        SipAbi.WriteU8(p + 23UL, 0xF0U)
        SipAbi.WriteU8(p + 24UL, 0x49U)
        SipAbi.WriteU8(p + 25UL, 0xFFU)
        SipAbi.WriteU8(p + 26UL, 0x46U)
        SipAbi.WriteU8(p + 27UL, 0x08U)
        SipAbi.WriteU8(p + 28UL, 0x48U)
        SipAbi.WriteU8(p + 29UL, 0xBBU)
        SipAbi.WriteU64(p + 30UL, 0x9E3779B97F4A7C15UL)
        SipAbi.WriteU8(p + 38UL, 0x49U)
        SipAbi.WriteU8(p + 39UL, 0x83U)
        SipAbi.WriteU8(p + 40UL, 0x3EU)
        SipAbi.WriteU8(p + 41UL, 0x00U)
        SipAbi.WriteU8(p + 42UL, 0x75U)
        SipAbi.WriteU8(p + 43UL, 0x39U)
        SipAbi.WriteU8(p + 44UL, 0xB9U)
        SipAbi.WriteU32(p + 45UL, 256U)
        SipAbi.WriteU8(p + 49UL, 0x48U)
        SipAbi.WriteU8(p + 50UL, 0x6BU)
        SipAbi.WriteU8(p + 51UL, 0xDBU)
        SipAbi.WriteU8(p + 52UL, 0x0DU)
        SipAbi.WriteU8(p + 53UL, 0x48U)
        SipAbi.WriteU8(p + 54UL, 0x83U)
        SipAbi.WriteU8(p + 55UL, 0xC3U)
        SipAbi.WriteU8(p + 56UL, 0x11U)
        SipAbi.WriteU8(p + 57UL, 0xFFU)
        SipAbi.WriteU8(p + 58UL, 0xC9U)
        SipAbi.WriteU8(p + 59UL, 0x75U)
        SipAbi.WriteU8(p + 60UL, 0xF4U)
        SipAbi.WriteU8(p + 61UL, 0x4DU)
        SipAbi.WriteU8(p + 62UL, 0x85U)
        SipAbi.WriteU8(p + 63UL, 0xE4U)
        SipAbi.WriteU8(p + 64UL, 0x74U)
        SipAbi.WriteU8(p + 65UL, 0xE4U)
        SipAbi.WriteU8(p + 66UL, 0x31U)
        SipAbi.WriteU8(p + 67UL, 0xC0U)
        SipAbi.WriteU8(p + 68UL, 0xBFU)
        SipAbi.WriteU32(p + 69UL, 4096U)
        SipAbi.WriteU8(p + 73UL, 0x31U)
        SipAbi.WriteU8(p + 74UL, 0xF6U)
        SipAbi.WriteU8(p + 75UL, 0x41U)
        SipAbi.WriteU8(p + 76UL, 0xFFU)
        SipAbi.WriteU8(p + 77UL, 0xD7U)
        SipAbi.WriteU8(p + 78UL, 0x48U)
        SipAbi.WriteU8(p + 79UL, 0x85U)
        SipAbi.WriteU8(p + 80UL, 0xC0U)
        SipAbi.WriteU8(p + 81UL, 0x75U)
        SipAbi.WriteU8(p + 82UL, 0xD3U)
        SipAbi.WriteU8(p + 83UL, 0xB8U)
        SipAbi.WriteU32(p + 84UL, 3U)
        SipAbi.WriteU8(p + 88UL, 0x48U)
        SipAbi.WriteU8(p + 89UL, 0x89U)
        SipAbi.WriteU8(p + 90UL, 0xD7U)
        SipAbi.WriteU8(p + 91UL, 0xBEU)
        SipAbi.WriteU32(p + 92UL, 1U)
        SipAbi.WriteU8(p + 96UL, 0x41U)
        SipAbi.WriteU8(p + 97UL, 0xFFU)
        SipAbi.WriteU8(p + 98UL, 0xD7U)
        SipAbi.WriteU8(p + 99UL, 0xEBU)
        SipAbi.WriteU8(p + 100UL, 0xC1U)
        SipAbi.WriteU8(p + 101UL, 0xB8U)
        SipAbi.WriteU32(p + 102UL, 8U)
        SipAbi.WriteU8(p + 106UL, 0x48U)
        SipAbi.WriteU8(p + 107UL, 0xBFU)
        SipAbi.WriteU64(p + 108UL, 0xBA5A1708E8170001UL)
        SipAbi.WriteU8(p + 116UL, 0x41U)
        SipAbi.WriteU8(p + 117UL, 0xFFU)
        SipAbi.WriteU8(p + 118UL, 0xD7U)
        SipAbi.WriteU8(p + 119UL, 0x0FU)
        SipAbi.WriteU8(p + 120UL, 0x0BU)
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, vmo, LoadCodeStageBase, 0UL, 4096UL)
        outCodeVmo = vmo
        return true
    }

    /// Spawns <paramref name="count"/> isolated Ring-3 background load tasks producing realistic CPU, CR3, and allocator contention.
    /// @param count Number of background load tasks (0, 1, or 4).
    /// @param codeVmo Executable load worker code VMO handle.
    /// @param sharedVmo Shared stop-flag and ready-counter VMO handle.
    /// @returns True when all requested tasks started cleanly.
    private func StartBackgroundLoadTasks(count int32, codeVmo uint64, sharedVmo uint64) bool {
        SipAbi.WriteU64(LoadSharedBase + 0x00UL, 0UL)
        SipAbi.WriteU64(LoadSharedBase + 0x08UL, 0UL)
        SipAbi.MemoryFence()
        var i int32 = 0
        while i < MaxLoadTasks {
            _loadTasks[i] = 0UL
            _loadThreads[i] = 0UL
            i = i + 1
        }
        var mapped uint64 = 0UL
        i = 0
        while i < count {
            var task uint64 = 0UL
            var th uint64 = 0UL
            let modeArg = if count > 1 && (i & 1) == 1 {
                1UL
            } else {
                0UL
            }
            if SipAbi.TaskCreate(0UL, 0UL, out task) != 0L || SipAbi.VmoMap(
                task,
                codeVmo,
                LoadCodeBase,
                0UL,
                4096UL,
                SipAbi.ProtReadExec,
                out mapped
            ) != 0L ||
                SipAbi.VmoMap(task, sharedVmo, LoadSharedBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
                SipAbi.ThreadSpawn(task, LoadCodeBase, 0UL, modeArg, out th) != 0L {
                if task != 0UL {
                    let _ = SipAbi.CapRevoke(task, 0UL)
                }
                StopBackgroundLoadTasks(i)
                return false
            }
            _loadTasks[i] = task
            _loadThreads[i] = th
            i = i + 1
        }
        while SipAbi.ReadU64(LoadSharedBase + 0x08UL) < uint64(count) {
            let _ = SipAbi.ThreadYield()
        }
        return true
    }

    /// Signals all active Ring-3 background load tasks to exit cleanly and revokes their capabilities.
    /// @param count Number of active background load tasks to stop.
    private func StopBackgroundLoadTasks(count int32) void {
        SipAbi.WriteU64(LoadSharedBase + 0x00UL, 1UL)
        SipAbi.MemoryFence()
        var wIdx uint64 = 0UL
        var i int32 = 0
        while i < count {
            if _loadThreads[i] != 0UL {
                let _ = SipAbi.WaitSetWait(0UL, _loadThreads[i], 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
                let _ = SipAbi.CapRevoke(_loadThreads[i], 0UL)
                _loadThreads[i] = 0UL
            }
            if _loadTasks[i] != 0UL {
                let _ = SipAbi.CapRevoke(_loadTasks[i], 0UL)
                _loadTasks[i] = 0UL
            }
            i = i + 1
        }
    }

    /// Connects a BLK.NVME client session and registers <paramref name="ioBufVmo"/> for 4 KB DMA block read benchmarks.
    /// @param ctx Active shell IPC context.
    /// @param ioBufVmo 64 KB writable staging VMO handle.
    /// @param outEp Receives the connected BLK.NVME client endpoint.
    /// @param outRingVmo Receives the 4 KB client ring VMO handle.
    /// @param outSlot Receives the registered DMA buffer slot identifier.
    /// @returns True when BLK.NVME connected and registered the DMA buffer cleanly.
    private func ConnectAndRegisterNvme(
        ctx ShellContext,
        ioBufVmo uint64,
        out outEp uint64,
        out outRingVmo uint64,
        out outSlot uint64
    ) bool {
        outEp = 0UL
        outRingVmo = 0UL
        outSlot = 0UL
        if !ShellServiceConnector.ConnectService(
            ctx.DirEp,
            ctx.DirRingVaddr,
            SipServiceProtocol.ServiceTagBlockNvme,
            NvmeRingBase,
            ctx.AllocReqId(),
            out outEp,
            out outRingVmo
        ) {
            return false
        }
        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        var grant uint64 = 0UL
        if SipAbi.VmoGrant(ioBufVmo, rwGrant, out grant) != 0L || !SipServiceProtocol.SendHandleBlocking(outEp, grant) {
            let _ = SipAbi.CapRevoke(outEp, 0UL)
            let _ = SipAbi.VmoUnmap(0UL, outRingVmo, NvmeRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(outRingVmo, 1UL)
            outEp = 0UL
            outRingVmo = 0UL
            return false
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            outEp,
            NvmeRingBase,
            SipServiceProtocol.BlkOpRegisterBuffer,
            0U,
            ctx.AllocReqId(),
            65536UL,
            SipAbi.DmaReadWrite,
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
            let _ = SipAbi.CapRevoke(outEp, 0UL)
            let _ = SipAbi.VmoUnmap(0UL, outRingVmo, NvmeRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(outRingVmo, 1UL)
            outEp = 0UL
            outRingVmo = 0UL
            return false
        }
        outSlot = r0
        return true
    }

    /// Creates one 120x80 compositor benchmark window backed by a 40 KB swapchain VMO.
    /// @param ctx Active shell IPC context.
    /// @param compEp Connected UI.COMP client endpoint.
    /// @param outWinId Receives the created window identifier.
    /// @param outSurfVmo Receives the mapped swapchain surface VMO handle.
    /// @returns True on success.
    private func CreateBenchWindow(ctx ShellContext, compEp uint64, out outWinId uint32, out outSurfVmo uint64) bool {
        outWinId = 0U
        outSurfVmo = 0UL
        var vmo uint64 = 0UL
        var mapped uint64 = 0UL
        var grant uint64 = 0UL
        let roGrant = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(40960UL, out vmo) != 0L || SipAbi.VmoMap(
            0UL,
            vmo,
            SurfaceBase,
            0UL,
            40960UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.VmoGrant(vmo, roGrant, out grant) != 0L || !SipServiceProtocol.SendHandleBlocking(compEp, grant) {
            if vmo != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, vmo, SurfaceBase, 0UL, 40960UL)
                let _ = SipAbi.CapRevoke(vmo, 1UL)
            }
            return false
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            compEp,
            CompRingBase,
            VulkanCapsuleProtocol.CompOpCreateWindow,
            0U,
            ctx.AllocReqId(),
            (80UL << 32) | 120UL,
            (40UL << 32) | 40UL,
            (40960UL << 32) | 480UL,
            0UL,
            0x46524550UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if st != SipServiceProtocol.RpcOk || r0 == 0UL {
            let _ = SipAbi.VmoUnmap(0UL, vmo, SurfaceBase, 0UL, 40960UL)
            let _ = SipAbi.CapRevoke(vmo, 1UL)
            return false
        }
        outWinId = uint32(r0)
        outSurfVmo = vmo
        return true
    }

    /// Destroys the compositor benchmark window and unmaps its swapchain surface VMO.
    /// @param ctx Active shell IPC context.
    /// @param compEp Connected UI.COMP client endpoint.
    /// @param winId Window identifier to destroy.
    /// @param surfVmo Swapchain surface VMO handle.
    private func DestroyBenchWindow(ctx ShellContext, compEp uint64, winId uint32, surfVmo uint64) void {
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let _ = SipServiceProtocol.CallSessionBlocking(
            compEp,
            CompRingBase,
            VulkanCapsuleProtocol.CompOpDestroyWindow,
            0U,
            ctx.AllocReqId(),
            uint64(winId),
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
        if surfVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, surfVmo, SurfaceBase, 0UL, 40960UL)
            let _ = SipAbi.CapRevoke(surfVmo, 1UL)
        }
    }

    /// Sorts <paramref name="count"/> cycle samples at SamplesBase and emits an `@EVENT stage=perf_r3` line over COM1.
    /// @param ctx Active shell IPC context.
    /// @param gate Metric gate name.
    /// @param tier Load tier selector (0..2).
    /// @param tscHz Calibrated TSC frequency in Hz.
    /// @param count Number of recorded cycle samples.
    private func EmitLatencyEvent(ctx ShellContext, gate string, tier uint64, tscHz uint64, count uint64) void {
        var i uint64 = 1UL
        while i < count {
            let key = SipAbi.ReadU64(SamplesBase + (i * 8UL))
            var j = i
            while j > 0UL {
                let prev = SipAbi.ReadU64(SamplesBase + ((j - 1UL) * 8UL))
                if prev <= key {
                    break
                }
                SipAbi.WriteU64(SamplesBase + (j * 8UL), prev)
                j = j - 1UL
            }
            SipAbi.WriteU64(SamplesBase + (j * 8UL), key)
            i = i + 1UL
        }
        let p50 = SipAbi.ReadU64(SamplesBase + ((count / 2UL) * 8UL))
        let p95Idx = (count * 95UL) / 100UL
        let p99Idx = (count * 99UL) / 100UL
        let p95 = SipAbi.ReadU64(
            SamplesBase +
                (
                (
                    if p95Idx >= count {
                        count - 1UL
                    } else {
                        p95Idx
                    }
                ) * 8UL
            )
        )
        let p99 = SipAbi.ReadU64(
            SamplesBase +
                (
                (
                    if p99Idx >= count {
                        count - 1UL
                    } else {
                        p99Idx
                    }
                ) * 8UL
            )
        )
        let maxV = SipAbi.ReadU64(SamplesBase + ((count - 1UL) * 8UL))
        let mhz = if tscHz >= 1000000UL {
            tscHz / 1000000UL
        } else {
            1000UL
        }

        var len int32 = 0
        BeginTierLine(ref len, gate, tier, "pass")
        AppendDecField(ref len, "tier", tier)
        AppendDecField(ref len, "samples", count)
        AppendDecField(ref len, "p50_cyc", p50)
        AppendDecField(ref len, "p95_cyc", p95)
        AppendDecField(ref len, "p99_cyc", p99)
        AppendDecField(ref len, "max_cyc", maxV)
        AppendDecField(ref len, "p50_ns", (p50 * 1000UL) / mhz)
        AppendDecField(ref len, "p99_ns", (p99 * 1000UL) / mhz)
        AppendDecField(ref len, "max_ns", (maxV * 1000UL) / mhz)
        FlushLine(ctx, ref len)
    }

    /// Starts formatting an `@EVENT stage=perf_r3 gate=<gate> status=<status>` telemetry line into `_lineBuf`.
    /// @param len Output cursor initialized to the header length.
    /// @param gate Metric gate name.
    /// @param status Event status string (`pass` or `fail`).
    private func BeginLine(ref len int32, gate string, status string) void {
        len = 0
        TextBuf.AppendLiteral(_lineBuf, ref len, 512, "@EVENT stage=perf_r3 gate=")
        TextBuf.AppendLiteral(_lineBuf, ref len, 512, gate)
        TextBuf.AppendLiteral(_lineBuf, ref len, 512, " status=")
        TextBuf.AppendLiteral(_lineBuf, ref len, 512, status)
    }

    /// Starts formatting a tier-suffixed `@EVENT stage=perf_r3 gate=<gate>_<tier> status=<status>` telemetry line into `_lineBuf`.
    /// @param len Output cursor initialized to the header length.
    /// @param gate Base metric gate name.
    /// @param tier Load tier selector (0=idle, 1=light, 2=heavy).
    /// @param status Event status string (`pass` or `fail`).
    private func BeginTierLine(ref len int32, gate string, tier uint64, status string) void {
        len = 0
        TextBuf.AppendLiteral(_lineBuf, ref len, 512, "@EVENT stage=perf_r3 gate=")
        TextBuf.AppendLiteral(_lineBuf, ref len, 512, gate)
        if tier == 0UL {
            TextBuf.AppendLiteral(_lineBuf, ref len, 512, "_idle")
        } else if tier == 1UL {
            TextBuf.AppendLiteral(_lineBuf, ref len, 512, "_light")
        } else {
            TextBuf.AppendLiteral(_lineBuf, ref len, 512, "_heavy")
        }
        TextBuf.AppendLiteral(_lineBuf, ref len, 512, " status=")
        TextBuf.AppendLiteral(_lineBuf, ref len, 512, status)
    }

    /// Appends one space-prefixed decimal `key=val` field into `_lineBuf`.
    /// @param len Current cursor updated in place.
    /// @param key Field name.
    /// @param val Unsigned 64-bit decimal value.
    private func AppendDecField(ref len int32, key string, val uint64) void {
        TextBuf.AppendByte(_lineBuf, ref len, 512, 32U)
        TextBuf.AppendLiteral(_lineBuf, ref len, 512, key)
        TextBuf.AppendByte(_lineBuf, ref len, 512, 61U)
        TextBuf.AppendU64(_lineBuf, ref len, 512, val)
    }

    /// Terminates `_lineBuf` with LF and transmits it to COM1 via Supervisor's privileged `DirOpConsoleSerialIo` RPC.
    /// @param ctx Active shell IPC context.
    /// @param len Current line byte count.
    private func FlushLine(ctx ShellContext, ref len int32) void {
        TextBuf.AppendByte(_lineBuf, ref len, 512, 10U)
        var off int32 = 0
        while off < len {
            let rem = len - off
            let chunk = if rem > 256 {
                256
            } else {
                rem
            }
            var i int32 = 0
            while i < chunk {
                SipAbi.WriteU8(ctx.DirRingVaddr + SipServiceProtocol.RingPathOffset + uint64(i), _lineBuf[off + i])
                i = i + 1
            }
            SipAbi.MemoryFence()
            var r0 uint64 = 0UL
            var r1 uint64 = 0UL
            var r2 uint64 = 0UL
            var r3 uint64 = 0UL
            let _ = SipServiceProtocol.CallSessionBlocking(
                ctx.DirEp,
                ctx.DirRingVaddr,
                SipServiceProtocol.DirOpConsoleSerialIo,
                0U,
                ctx.AllocReqId(),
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

    /// Unmaps and revokes all shared benchmark setup VMOs.
    /// @param samplesVmo Sample storage VMO handle.
    /// @param loadSharedVmo Background worker shared VMO handle.
    /// @param loadCodeVmo Background worker executable code VMO handle.
    /// @param ioBufVmo 64 KB staging VMO handle.
    private func CleanupSetup(samplesVmo uint64, loadSharedVmo uint64, loadCodeVmo uint64, ioBufVmo uint64) void {
        if ioBufVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, ioBufVmo, IoBufBase, 0UL, 65536UL)
            let _ = SipAbi.CapRevoke(ioBufVmo, 1UL)
        }
        if loadCodeVmo != 0UL {
            let _ = SipAbi.CapRevoke(loadCodeVmo, 1UL)
        }
        if loadSharedVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, loadSharedVmo, LoadSharedBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(loadSharedVmo, 1UL)
        }
        if samplesVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, samplesVmo, SamplesBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(samplesVmo, 1UL)
        }
    }
}
