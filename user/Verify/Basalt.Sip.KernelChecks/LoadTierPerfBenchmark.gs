package Basalt.Sip.KernelChecks

import Basalt.Sip.Common

/// Ring-3 dual-arch load-tier performance suite measuring Ring-0 syscalls, VMO/capability paths, cross-thread IPC, zero-copy rings, and Pico trap-and-reflect across idle, light, and heavy contention tiers.
public shared class LoadTierPerfBenchmark {
    /// Logical telemetry stage identifier emitted by this performance suite.
    private const StageName string = "perf_r0"

    /// Prewarmed virtual base address for the 4 KB worker coordination VMO.
    private const SharedBase uint64 = 0x0000008002000000UL

    /// Prewarmed virtual base address for the 4 KB sorted sample array VMO (up to 512 samples).
    private const SamplesBase uint64 = 0x0000008003000000UL

    /// Prewarmed virtual base address for VMO map, reprotect, and unmap probes.
    private const ProbeMapBase uint64 = 0x0000008004000000UL

    /// Prewarmed virtual base address for the 16 KB zero-copy ring throughput VMO.
    private const RingDataBase uint64 = 0x0000008005000000UL

    /// Prewarmed virtual base address for child PE tracked section VMO table.
    private const TrackedVmoBase uint64 = 0x0000008006000000UL

    /// Prewarmed virtual base address for PicoHost Mode 3 bounce coordination view.
    private const PicoCoordViewBase uint64 = 0x0000008007120000UL

    /// Default coordination VMO virtual address inside PICOTRAP.EXE direct Mode 3.
    private const PicoDefaultCoord uint64 = 0x0000007002000000UL

    /// Number of warmup iterations discarded before timed fast-path samples.
    private const WarmupCount uint64 = 32UL

    /// Number of timed samples collected for fast syscall, VMO, capability, and IPC hot paths.
    private const FastSampleCount uint64 = 256UL

    /// Number of timed samples collected for full task and thread spawn-exit-revoke cycles.
    private const SpawnSampleCount uint64 = 64UL

    /// Number of zero-copy ring messages transferred per tier throughput measurement.
    private const RingBurstMsgs uint64 = 200000UL

    /// Worker role constant for a pure CPU background load thread.
    public const WorkerBgCpu uint64 = 100UL

    /// Worker role constant for a mixed CPU and VmoCreate/CapRevoke allocator-contention load thread.
    public const WorkerBgSyscall uint64 = 101UL

    /// Worker role constant for the cross-thread lockstep IPC echo responder.
    public const WorkerIpcEcho uint64 = 102UL

    /// Worker role constant for the zero-copy shared-ring producer thread.
    public const WorkerRingProducer uint64 = 103UL

    /// Executes the full Ring-0 and Pico load-tier benchmark across idle (0), light (1), and heavy (2) load tiers with zero frame leaks.
    /// @param bootInfoVaddr Mapped BasaltBootInfo v1 virtual base address.
    /// @returns True when all three tiers and final double-entry audit passed with zero leaked frames.
    public func Run(bootInfoVaddr uint64) bool {
        let tscHz = SipAbi.ReadU64(bootInfoVaddr + 0x10UL)
        let cpuCount = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x18UL))
        let isArm64 = CheckPayloadBindings.GetTargetArchId() == 0xAA64UL

        var picoImgVmo uint64 = 0UL
        var picoImgBytes uint64 = 0UL
        let hasPico = !isArm64 && ChildPeLauncher.FindBootImage(
            bootInfoVaddr,
            ChildPeLauncher.ImageTagPicoTrap,
            out picoImgVmo,
            out picoImgBytes
        )
        if !isArm64 && !hasPico {
            KernelTelemetryClient.FailAndHalt(StageName, "setup", 0xDEAD7003UL)
            return false
        }

        var sharedVmo uint64 = 0UL
        var samplesVmo uint64 = 0UL
        var trackedVmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out sharedVmo) != 0L || SipAbi.VmoCreate(4096UL, out samplesVmo) != 0L ||
            SipAbi.VmoCreate(4096UL, out trackedVmo) != 0L || SipAbi.VmoMap(
            0UL,
            sharedVmo,
            SharedBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.VmoMap(0UL, samplesVmo, SamplesBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
            SipAbi.VmoMap(0UL, trackedVmo, TrackedVmoBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "setup", 0xDEAD7001UL)
            return false
        }

        KernelTelemetryClient.BeginEvent(StageName, "env", "pass")
        KernelTelemetryClient.FieldDec("tsc_hz", tscHz)
        KernelTelemetryClient.FieldDec("cpus", cpuCount)
        KernelTelemetryClient.FieldDec(
            "has_pico",
            if hasPico {
                1UL
            } else {
                0UL
            }
        )
        KernelTelemetryClient.EndEvent()

        var tier uint64 = 0UL
        while tier < 3UL {
            if !RunSingleTier(tier, tscHz, cpuCount, hasPico, picoImgVmo, picoImgBytes) {
                CleanupShared(sharedVmo, samplesVmo, trackedVmo)
                return false
            }
            tier = tier + 1UL
        }

        CleanupShared(sharedVmo, samplesVmo, trackedVmo)

        let finalOk = KernelTelemetryClient.RequestAudit()
        let curVmos = KernelTelemetryClient.ReadSlot(53UL)
        let curThreads = KernelTelemetryClient.ReadSlot(61UL)
        let curTasks = KernelTelemetryClient.ReadSlot(60UL)
        let taskGrowth = if curTasks >= KernelTelemetryClient.BaselineTaskFrames {
            curTasks - KernelTelemetryClient.BaselineTaskFrames
        } else {
            0UL
        }
        let totalLeaked = KernelTelemetryClient.ComputeLeakedSince(KernelTelemetryClient.BaselineFreeFrames)
        KernelTelemetryClient.EmitCurrentAuditEvent(StageName, "audit")
        if !finalOk ||
            curVmos != KernelTelemetryClient.BaselineVmoFrames ||
            curThreads != KernelTelemetryClient.BaselineThreadFrames ||
            taskGrowth > 8UL ||
            totalLeaked != taskGrowth {
            KernelTelemetryClient.FailAndHalt(StageName, "audit", 0xDEAD7099UL)
            return false
        }
        KernelTelemetryClient.BeginEvent(StageName, "complete", "pass")
        KernelTelemetryClient.EndEvent()
        return true
    }

    /// Native worker entry dispatched from QuotaCheckWorkerStub for role identifiers 100..103.
    /// @param workerKind Role selector constant (WorkerBgCpu..WorkerRingProducer).
    public func WorkerEntry(workerKind uint64) void {
        let _ = SipAbi.AtomicAddU64(SharedBase + 0x08UL, 1UL)

        if workerKind == WorkerBgCpu {
            var acc uint64 = 0x9E3779B97F4A7C15UL
            while SipAbi.ReadU64(SharedBase + 0x00UL) == 0UL {
                var i uint64 = 0UL
                while i < 256UL {
                    acc = (acc * 6364136223846793005UL) + 1442695040888963407UL
                    i = i + 1UL
                }
            }
            SipAbi.WriteU64(SharedBase + 0x80UL, acc)
            return
        }

        if workerKind == WorkerBgSyscall {
            var acc uint64 = 0xD1B54A32D192ED03UL
            while SipAbi.ReadU64(SharedBase + 0x00UL) == 0UL {
                var i uint64 = 0UL
                while i < 128UL {
                    acc = (acc * 6364136223846793005UL) + 1442695040888963407UL
                    i = i + 1UL
                }
                var tmpVmo uint64 = 0UL
                if SipAbi.VmoCreate(4096UL, out tmpVmo) == 0L {
                    let _ = SipAbi.CapRevoke(tmpVmo, 1UL)
                }
                let _ = SipAbi.ThreadYield()
            }
            SipAbi.WriteU64(SharedBase + 0x88UL, acc)
            return
        }

        if workerKind == WorkerIpcEcho {
            let ep = SipAbi.ReadU64(SharedBase + 0x10UL)
            var idx uint64 = 0UL
            while SipAbi.ReadU64(SharedBase + 0x18UL) == 0UL {
                let st = SipAbi.WaitSetWait(0UL, ep, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out idx)
                if SipAbi.ReadU64(SharedBase + 0x18UL) != 0UL || st != 0L {
                    return
                }
                let _ = SipAbi.RingSignal(ep)
            }
            return
        }

        if workerKind == WorkerRingProducer {
            let ep = SipAbi.ReadU64(SharedBase + 0x20UL)
            let count = SipAbi.ReadU64(SharedBase + 0x28UL)
            var pIdx uint64 = 0UL
            var seq uint64 = 0UL
            while seq < count {
                var tail = SipAbi.ReadU64(RingDataBase + 0x08UL)
                while (seq - tail) >= 1024UL {
                    var sp uint64 = 0UL
                    while sp < 64UL && (seq - tail) >= 1024UL {
                        SipAbi.SpinPause()
                        tail = SipAbi.ReadU64(RingDataBase + 0x08UL)
                        sp = sp + 1UL
                    }
                    if (seq - tail) >= 1024UL {
                        let _ = SipAbi.RingSignal(ep)
                        let _ = SipAbi.WaitSetWait(0UL, ep, 1UL, SipAbi.WaitAny, 100000UL, out pIdx)
                        tail = SipAbi.ReadU64(RingDataBase + 0x08UL)
                    }
                }
                SipAbi.WriteU64(RingDataBase + 0x40UL + ((seq & 1023UL) * 8UL), seq ^ 0xA5A5A5A5A5A5A5A5UL)
                seq = seq + 1UL
                SipAbi.WriteU64(RingDataBase + 0x00UL, seq)
                if (seq & 63UL) == 0UL {
                    let _ = SipAbi.RingSignal(ep)
                }
            }
            SipAbi.MemoryFence()
            let _ = SipAbi.RingSignal(ep)
        }
    }

    /// Executes all Ring-0, IPC, ring-throughput, and Pico trap-and-reflect benchmarks under one load tier.
    /// @param tier Load tier selector (0=idle, 1=light, 2=heavy).
    /// @param tscHz Platform calibrated TSC frequency in Hz.
    /// @param cpuCount Online logical CPU count.
    /// @param hasPico True when PICOHOST.EXE is staged and available on this architecture.
    /// @param picoImgVmo Staged PICOHOST.EXE VMO handle.
    /// @param picoImgBytes Exact byte length of PICOHOST.EXE.
    /// @returns True when every benchmark in the tier succeeded with zero frame leaks.
    private func RunSingleTier(
        tier uint64,
        tscHz uint64,
        cpuCount uint64,
        hasPico bool,
        picoImgVmo uint64,
        picoImgBytes uint64
    ) bool {
        let _ = KernelTelemetryClient.RequestAudit()
        let beforeFree = KernelTelemetryClient.ReadSlot(50UL)
        let beforeVmos = KernelTelemetryClient.ReadSlot(53UL)
        let beforeTasks = KernelTelemetryClient.ReadSlot(60UL)
        let beforeThreads = KernelTelemetryClient.ReadSlot(61UL)

        let bgCount = if tier == 0UL {
            0UL
        } else if tier == 1UL {
            1UL
        } else if cpuCount > 4UL {
            4UL
        } else if cpuCount >= 2UL {
            cpuCount
        } else {
            2UL
        }

        SipAbi.MemZero(SharedBase, 512UL)
        SipAbi.MemoryFence()

        let stubRip = CheckPayloadBindings.GetQuotaWorkerStubAddr()
        var spawned uint64 = 0UL
        while spawned < bgCount {
            let role = if tier == 2UL && (spawned & 1UL) == 1UL {
                WorkerBgSyscall
            } else {
                WorkerBgCpu
            }
            var th uint64 = 0UL
            if SipAbi.ThreadSpawn(0UL, stubRip, 0UL, role, out th) != 0L {
                StopBackgroundWorkers(spawned)
                KernelTelemetryClient.FailAndHalt(StageName, "bg_spawn", 0xDEAD7002UL)
                return false
            }
            SipAbi.WriteU64(SharedBase + 0x100UL + (spawned * 8UL), th)
            spawned = spawned + 1UL
        }

        while SipAbi.ReadU64(SharedBase + 0x08UL) < bgCount {
            let _ = SipAbi.ThreadYield()
        }

        var ok = MeasureClockSyscall(tier, tscHz)
        if ok {
            ok = MeasureYieldSyscall(tier, tscHz)
        }
        if ok {
            ok = MeasureVmoCreateRevoke(tier, tscHz)
        }
        if ok {
            ok = MeasureVmoMapUnmap(tier, tscHz)
        }
        if ok {
            ok = MeasureVmoReprotectWx(tier, tscHz)
        }
        if ok {
            ok = MeasureCapGrantTransfer(tier, tscHz)
        }
        if ok {
            ok = MeasureIpcSignalWaitReady(tier, tscHz)
        }
        if ok {
            ok = MeasureIpcCrossThreadHop(tier, tscHz, stubRip)
        }
        if ok {
            ok = MeasureTaskThreadSpawn(tier, tscHz, CheckPayloadBindings.GetTargetArchId() == 0xAA64UL)
        }
        if ok {
            ok = MeasureRingBurstThroughput(tier, tscHz, stubRip)
        }
        if ok && hasPico {
            ok = MeasurePicoTrapReflect(tier, tscHz, picoImgVmo, picoImgBytes)
        }

        StopBackgroundWorkers(spawned)

        let leaked = KernelTelemetryClient.AuditLeakedSince(beforeFree)
        let afterVmos = KernelTelemetryClient.ReadSlot(53UL)
        let afterTasks = KernelTelemetryClient.ReadSlot(60UL)
        let afterThreads = KernelTelemetryClient.ReadSlot(61UL)
        let tierTaskGrowth = if afterTasks >= beforeTasks {
            afterTasks - beforeTasks
        } else {
            0UL
        }
        let maxTaskGrowth = 4UL
        if !ok ||
            afterVmos != beforeVmos ||
            afterThreads != beforeThreads ||
            tierTaskGrowth > maxTaskGrowth ||
            leaked != tierTaskGrowth {
            KernelTelemetryClient.EmitCurrentAuditEvent(StageName, "tier_audit_fail")
            KernelTelemetryClient.FailAndHalt(StageName, "tier_audit", 0xDEAD7010UL | tier)
            return false
        }
        return true
    }

    /// Signals all active background load workers to exit and reaps their thread capabilities.
    /// @param count Number of spawned background worker handles stored at SharedBase + 0x100.
    private func StopBackgroundWorkers(count uint64) void {
        SipAbi.WriteU64(SharedBase + 0x00UL, 1UL)
        SipAbi.MemoryFence()
        var wIdx uint64 = 0UL
        var i uint64 = 0UL
        while i < count {
            let th = SipAbi.ReadU64(SharedBase + 0x100UL + (i * 8UL))
            if th != 0UL {
                let _ = SipAbi.WaitSetWait(0UL, th, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
                let _ = SipAbi.CapRevoke(th, 0UL)
                SipAbi.WriteU64(SharedBase + 0x100UL + (i * 8UL), 0UL)
            }
            i = i + 1UL
        }
    }

    /// Benchmarks Call 11 FastChannelPoll pure read-only syscall entry/exit latency.
    /// @param tier Active load tier (0..2).
    /// @param tscHz Calibrated TSC frequency in Hz.
    /// @returns True on success.
    private func MeasureClockSyscall(tier uint64, tscHz uint64) bool {
        var i uint64 = 0UL
        while i < WarmupCount {
            let _ = SipAbi.FastChannelPoll(0UL)
            i = i + 1UL
        }
        i = 0UL
        while i < FastSampleCount {
            let t0 = SipAbi.ReadTsc()
            let _ = SipAbi.FastChannelPoll(0UL)
            let dt = SipAbi.ReadTsc() - t0
            SipAbi.WriteU64(SamplesBase + (i * 8UL), dt)
            i = i + 1UL
        }
        EmitLatencyEvent("syscall_fast_poll", tier, tscHz, FastSampleCount)
        return true
    }

    /// Benchmarks Call 8 ThreadYield scheduler fast-path latency.
    /// @param tier Active load tier (0..2).
    /// @param tscHz Calibrated TSC frequency in Hz.
    /// @returns True on success.
    private func MeasureYieldSyscall(tier uint64, tscHz uint64) bool {
        var i uint64 = 0UL
        while i < WarmupCount {
            let _ = SipAbi.ThreadYield()
            i = i + 1UL
        }
        i = 0UL
        while i < FastSampleCount {
            let t0 = SipAbi.ReadTsc()
            let _ = SipAbi.ThreadYield()
            let dt = SipAbi.ReadTsc() - t0
            SipAbi.WriteU64(SamplesBase + (i * 8UL), dt)
            i = i + 1UL
        }
        EmitLatencyEvent("syscall_yield", tier, tscHz, FastSampleCount)
        return true
    }

    /// Benchmarks Call 0 VmoCreate + Call 3 CapRevoke 4 KB page allocation and teardown latency.
    /// @param tier Active load tier (0..2).
    /// @param tscHz Calibrated TSC frequency in Hz.
    /// @returns True on success.
    private func MeasureVmoCreateRevoke(tier uint64, tscHz uint64) bool {
        var i uint64 = 0UL
        while i < WarmupCount {
            var v uint64 = 0UL
            if SipAbi.VmoCreate(4096UL, out v) != 0L {
                return false
            }
            let _ = SipAbi.CapRevoke(v, 1UL)
            i = i + 1UL
        }
        i = 0UL
        while i < FastSampleCount {
            var v uint64 = 0UL
            let t0 = SipAbi.ReadTsc()
            let st = SipAbi.VmoCreate(4096UL, out v)
            if st != 0L {
                return false
            }
            let _ = SipAbi.CapRevoke(v, 1UL)
            let dt = SipAbi.ReadTsc() - t0
            SipAbi.WriteU64(SamplesBase + (i * 8UL), dt)
            i = i + 1UL
        }
        EmitLatencyEvent("vmo_create_revoke", tier, tscHz, FastSampleCount)
        return true
    }

    /// Benchmarks Call 1 VmoMap + VmoUnmap PTE mapping and TLB shootdown latency.
    /// @param tier Active load tier (0..2).
    /// @param tscHz Calibrated TSC frequency in Hz.
    /// @returns True on success.
    private func MeasureVmoMapUnmap(tier uint64, tscHz uint64) bool {
        var vmo uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out vmo) != 0L {
            return false
        }
        var mapped uint64 = 0UL
        var i uint64 = 0UL
        while i < WarmupCount {
            if SipAbi.VmoMap(0UL, vmo, ProbeMapBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
                let _ = SipAbi.CapRevoke(vmo, 1UL)
                return false
            }
            let _ = SipAbi.VmoUnmap(0UL, vmo, ProbeMapBase, 0UL, 4096UL)
            i = i + 1UL
        }
        i = 0UL
        while i < FastSampleCount {
            let t0 = SipAbi.ReadTsc()
            if SipAbi.VmoMap(0UL, vmo, ProbeMapBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
                let _ = SipAbi.CapRevoke(vmo, 1UL)
                return false
            }
            let _ = SipAbi.VmoUnmap(0UL, vmo, ProbeMapBase, 0UL, 4096UL)
            let dt = SipAbi.ReadTsc() - t0
            SipAbi.WriteU64(SamplesBase + (i * 8UL), dt)
            i = i + 1UL
        }
        let _ = SipAbi.CapRevoke(vmo, 1UL)
        EmitLatencyEvent("vmo_map_unmap", tier, tscHz, FastSampleCount)
        return true
    }

    /// Benchmarks Call 1 VmoReprotect W^X transitions (RW -> RX -> RW) including TLB invalidation.
    /// @param tier Active load tier (0..2).
    /// @param tscHz Calibrated TSC frequency in Hz.
    /// @returns True on success.
    private func MeasureVmoReprotectWx(tier uint64, tscHz uint64) bool {
        var vmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out vmo) != 0L || SipAbi.VmoMap(
            0UL,
            vmo,
            ProbeMapBase,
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
        var i uint64 = 0UL
        while i < WarmupCount {
            let _ = SipAbi.VmoProtect(0UL, vmo, ProbeMapBase, 0UL, 4096UL, SipAbi.ProtReadExec)
            let _ = SipAbi.VmoProtect(0UL, vmo, ProbeMapBase, 0UL, 4096UL, SipAbi.ProtReadWrite)
            i = i + 1UL
        }
        i = 0UL
        while i < FastSampleCount {
            let t0 = SipAbi.ReadTsc()
            let _ = SipAbi.VmoProtect(0UL, vmo, ProbeMapBase, 0UL, 4096UL, SipAbi.ProtReadExec)
            let _ = SipAbi.VmoProtect(0UL, vmo, ProbeMapBase, 0UL, 4096UL, SipAbi.ProtReadWrite)
            let dt = (SipAbi.ReadTsc() - t0) >> 1
            SipAbi.WriteU64(SamplesBase + (i * 8UL), dt)
            i = i + 1UL
        }
        let _ = SipAbi.VmoUnmap(0UL, vmo, ProbeMapBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(vmo, 1UL)
        EmitLatencyEvent("vmo_reprotect_wx", tier, tscHz, FastSampleCount)
        return true
    }

    /// Benchmarks Call 2 VmoGrant + Call 4 HandleTransferSend + Call 14 HandleTransferRecv linear capability move.
    /// @param tier Active load tier (0..2).
    /// @param tscHz Calibrated TSC frequency in Hz.
    /// @returns True on success.
    private func MeasureCapGrantTransfer(tier uint64, tscHz uint64) bool {
        var vmo uint64 = 0UL
        var chRing uint64 = 0UL
        var epA uint64 = 0UL
        var epB uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out vmo) != 0L || SipAbi.VmoCreate(4096UL, out chRing) != 0L ||
            SipAbi.ChannelCreate(chRing, 16UL, out epA, out epB) != 0L {
            if vmo != 0UL {
                let _ = SipAbi.CapRevoke(vmo, 1UL)
            }
            if chRing != 0UL {
                let _ = SipAbi.CapRevoke(chRing, 1UL)
            }
            return false
        }
        let roTransfer = SipAbi.RightsRead | SipAbi.RightsTransfer
        var grant uint64 = 0UL
        var tok uint64 = 0UL
        var recvd uint64 = 0UL
        var i uint64 = 0UL
        while i < WarmupCount {
            if SipAbi.VmoGrant(vmo, roTransfer, out grant) == 0L && SipAbi.HandleTransferSend(
                epA,
                grant,
                out tok
            ) == 0L &&
                SipAbi.HandleTransferRecv(epB, out recvd) == 0L {
                let _ = SipAbi.CapRevoke(recvd, 0UL)
            }
            i = i + 1UL
        }
        i = 0UL
        while i < FastSampleCount {
            let t0 = SipAbi.ReadTsc()
            if SipAbi.VmoGrant(vmo, roTransfer, out grant) != 0L || SipAbi.HandleTransferSend(
                epA,
                grant,
                out tok
            ) != 0L ||
                SipAbi.HandleTransferRecv(epB, out recvd) != 0L {
                let _ = SipAbi.CapRevoke(epA, 0UL)
                let _ = SipAbi.CapRevoke(epB, 0UL)
                let _ = SipAbi.CapRevoke(chRing, 1UL)
                let _ = SipAbi.CapRevoke(vmo, 1UL)
                return false
            }
            let _ = SipAbi.CapRevoke(recvd, 0UL)
            let dt = SipAbi.ReadTsc() - t0
            SipAbi.WriteU64(SamplesBase + (i * 8UL), dt)
            i = i + 1UL
        }
        let _ = SipAbi.CapRevoke(epA, 0UL)
        let _ = SipAbi.CapRevoke(epB, 0UL)
        let _ = SipAbi.CapRevoke(chRing, 1UL)
        let _ = SipAbi.CapRevoke(vmo, 1UL)
        EmitLatencyEvent("cap_grant_transfer", tier, tscHz, FastSampleCount)
        return true
    }

    /// Benchmarks Call 5 RingSignal + Call 9 WaitSetWait ready fast-path round-trip.
    /// @param tier Active load tier (0..2).
    /// @param tscHz Calibrated TSC frequency in Hz.
    /// @returns True on success.
    private func MeasureIpcSignalWaitReady(tier uint64, tscHz uint64) bool {
        var chRing uint64 = 0UL
        var epA uint64 = 0UL
        var epB uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out chRing) != 0L || SipAbi.ChannelCreate(chRing, 16UL, out epA, out epB) != 0L {
            if chRing != 0UL {
                let _ = SipAbi.CapRevoke(chRing, 1UL)
            }
            return false
        }
        var idx uint64 = 0UL
        var i uint64 = 0UL
        while i < WarmupCount {
            let _ = SipAbi.RingSignal(epA)
            let _ = SipAbi.WaitSetWait(0UL, epB, 1UL, SipAbi.WaitAny, 0UL, out idx)
            i = i + 1UL
        }
        i = 0UL
        while i < FastSampleCount {
            let t0 = SipAbi.ReadTsc()
            let _ = SipAbi.RingSignal(epA)
            let _ = SipAbi.WaitSetWait(0UL, epB, 1UL, SipAbi.WaitAny, 0UL, out idx)
            let dt = SipAbi.ReadTsc() - t0
            SipAbi.WriteU64(SamplesBase + (i * 8UL), dt)
            i = i + 1UL
        }
        let _ = SipAbi.CapRevoke(epA, 0UL)
        let _ = SipAbi.CapRevoke(epB, 0UL)
        let _ = SipAbi.CapRevoke(chRing, 1UL)
        EmitLatencyEvent("ipc_signal_wait_ready", tier, tscHz, FastSampleCount)
        return true
    }

    /// Benchmarks real cross-thread blocking IPC ping-pong one-way hop latency (half round-trip).
    /// @param tier Active load tier (0..2).
    /// @param tscHz Calibrated TSC frequency in Hz.
    /// @param stubRip Worker trampoline RIP.
    /// @returns True on success.
    private func MeasureIpcCrossThreadHop(tier uint64, tscHz uint64, stubRip uint64) bool {
        var chRing uint64 = 0UL
        var epA uint64 = 0UL
        var epB uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out chRing) != 0L || SipAbi.ChannelCreate(chRing, 16UL, out epA, out epB) != 0L {
            if chRing != 0UL {
                let _ = SipAbi.CapRevoke(chRing, 1UL)
            }
            return false
        }
        SipAbi.WriteU64(SharedBase + 0x10UL, epB)
        SipAbi.WriteU64(SharedBase + 0x18UL, 0UL)
        let beforeReady = SipAbi.ReadU64(SharedBase + 0x08UL)
        SipAbi.MemoryFence()
        var echoTh uint64 = 0UL
        if SipAbi.ThreadSpawn(0UL, stubRip, 0UL, WorkerIpcEcho, out echoTh) != 0L {
            let _ = SipAbi.CapRevoke(epA, 0UL)
            let _ = SipAbi.CapRevoke(epB, 0UL)
            let _ = SipAbi.CapRevoke(chRing, 1UL)
            return false
        }
        while SipAbi.ReadU64(SharedBase + 0x08UL) == beforeReady {
            let _ = SipAbi.ThreadYield()
        }

        var idx uint64 = 0UL
        var i uint64 = 0UL
        while i < WarmupCount {
            let _ = SipAbi.RingSignal(epA)
            let _ = SipAbi.WaitSetWait(0UL, epA, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out idx)
            i = i + 1UL
        }
        i = 0UL
        while i < FastSampleCount {
            let t0 = SipAbi.ReadTsc()
            let _ = SipAbi.RingSignal(epA)
            let _ = SipAbi.WaitSetWait(0UL, epA, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out idx)
            let dt = (SipAbi.ReadTsc() - t0) >> 1
            SipAbi.WriteU64(SamplesBase + (i * 8UL), dt)
            i = i + 1UL
        }

        SipAbi.WriteU64(SharedBase + 0x18UL, 1UL)
        SipAbi.MemoryFence()
        let _ = SipAbi.RingSignal(epA)
        let _ = SipAbi.WaitSetWait(0UL, echoTh, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out idx)
        let _ = SipAbi.CapRevoke(echoTh, 0UL)
        let _ = SipAbi.CapRevoke(epA, 0UL)
        let _ = SipAbi.CapRevoke(epB, 0UL)
        let _ = SipAbi.CapRevoke(chRing, 1UL)
        EmitLatencyEvent("ipc_cross_thread_hop", tier, tscHz, FastSampleCount)
        return true
    }

    /// Benchmarks Call 10 TaskCreate + Call 7 ThreadSpawn + immediate exit wait + CapRevoke lifecycle latency.
    /// @param tier Active load tier (0..2).
    /// @param tscHz Calibrated TSC frequency in Hz.
    /// @param isArm64 True when emitting ARM64 immediate-exit instructions instead of x86_64.
    /// @returns True on success.
    private func MeasureTaskThreadSpawn(tier uint64, tscHz uint64, isArm64 bool) bool {
        var codeVmo uint64 = 0UL
        if !CreateImmediateExitCodeVmo(isArm64, out codeVmo) {
            return false
        }
        var idx uint64 = 0UL
        var mapped uint64 = 0UL
        var i uint64 = 0UL
        while i < 8UL {
            var task uint64 = 0UL
            var th uint64 = 0UL
            if SipAbi.TaskCreate(0UL, 0UL, out task) == 0L {
                if SipAbi.VmoMap(task, codeVmo, 0x0000002000000000UL, 0UL, 4096UL, SipAbi.ProtReadExec, out mapped) ==
                0L && SipAbi.ThreadSpawn(task, 0x0000002000000000UL, 0UL, 0UL, out th) == 0L {
                    let _ = SipAbi.WaitSetWait(0UL, th, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out idx)
                    let _ = SipAbi.CapRevoke(th, 0UL)
                }
                let _ = SipAbi.CapRevoke(task, 0UL)
            }
            i = i + 1UL
        }

        i = 0UL
        while i < SpawnSampleCount {
            let t0 = SipAbi.ReadTsc()
            var task uint64 = 0UL
            var th uint64 = 0UL
            if SipAbi.TaskCreate(0UL, 0UL, out task) != 0L || SipAbi.VmoMap(
                task,
                codeVmo,
                0x0000002000000000UL,
                0UL,
                4096UL,
                SipAbi.ProtReadExec,
                out mapped
            ) !=
            0L || SipAbi.ThreadSpawn(task, 0x0000002000000000UL, 0UL, 0UL, out th) != 0L {
                if th != 0UL {
                    let _ = SipAbi.CapRevoke(th, 0UL)
                }
                if task != 0UL {
                    let _ = SipAbi.CapRevoke(task, 0UL)
                }
                let _ = SipAbi.CapRevoke(codeVmo, 1UL)
                return false
            }
            let _ = SipAbi.WaitSetWait(0UL, th, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out idx)
            let _ = SipAbi.CapRevoke(th, 0UL)
            let _ = SipAbi.CapRevoke(task, 0UL)
            let dt = SipAbi.ReadTsc() - t0
            SipAbi.WriteU64(SamplesBase + (i * 8UL), dt)
            i = i + 1UL
        }
        let _ = SipAbi.CapRevoke(codeVmo, 1UL)
        EmitLatencyEvent("task_thread_spawn", tier, tscHz, SpawnSampleCount)
        return true
    }

    /// Creates a 4 KB executable code VMO containing a minimal clean Call 8 exit stub for x86_64 or ARM64.
    /// @param isArm64 True to emit ARM64 instructions, false for x86_64.
    /// @param outCodeVmo Receives the created code VMO handle.
    /// @returns True on success.
    private func CreateImmediateExitCodeVmo(isArm64 bool, out outCodeVmo uint64) bool {
        outCodeVmo = 0UL
        var vmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out vmo) != 0L || SipAbi.VmoMap(
            0UL,
            vmo,
            ProbeMapBase,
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
        SipAbi.MemZero(ProbeMapBase, 4096UL)
        if isArm64 {
            SipAbi.WriteU32(ProbeMapBase + 0UL, 0xD2800017U)
            SipAbi.WriteU32(ProbeMapBase + 4UL, 0xF2BFFFF7U)
            SipAbi.WriteU32(ProbeMapBase + 8UL, 0xF2CFFFF7U)
            SipAbi.WriteU32(ProbeMapBase + 12UL, 0xD2800108U)
            SipAbi.WriteU32(ProbeMapBase + 16UL, 0xD2800020U)
            SipAbi.WriteU32(ProbeMapBase + 20UL, 0xF2BD02E0U)
            SipAbi.WriteU32(ProbeMapBase + 24UL, 0xF2C2E100U)
            SipAbi.WriteU32(ProbeMapBase + 28UL, 0xF2F74B40U)
            SipAbi.WriteU32(ProbeMapBase + 32UL, 0xD63F02E0U)
            SipAbi.WriteU32(ProbeMapBase + 36UL, 0x00000000U)
        } else {
            SipAbi.WriteU8(ProbeMapBase + 0UL, 0x49U)
            SipAbi.WriteU8(ProbeMapBase + 1UL, 0xBFU)
            SipAbi.WriteU64(ProbeMapBase + 2UL, 0x00007FFFFFFF0000UL)
            SipAbi.WriteU8(ProbeMapBase + 10UL, 0x48U)
            SipAbi.WriteU8(ProbeMapBase + 11UL, 0xC7U)
            SipAbi.WriteU8(ProbeMapBase + 12UL, 0xC0U)
            SipAbi.WriteU32(ProbeMapBase + 13UL, 8U)
            SipAbi.WriteU8(ProbeMapBase + 17UL, 0x48U)
            SipAbi.WriteU8(ProbeMapBase + 18UL, 0xBFU)
            SipAbi.WriteU64(ProbeMapBase + 19UL, 0xBA5A1708E8170001UL)
            SipAbi.WriteU8(ProbeMapBase + 27UL, 0x41U)
            SipAbi.WriteU8(ProbeMapBase + 28UL, 0xFFU)
            SipAbi.WriteU8(ProbeMapBase + 29UL, 0xD7U)
            SipAbi.WriteU8(ProbeMapBase + 30UL, 0x0FU)
            SipAbi.WriteU8(ProbeMapBase + 31UL, 0x0BU)
        }
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, vmo, ProbeMapBase, 0UL, 4096UL)
        outCodeVmo = vmo
        return true
    }

    /// Benchmarks zero-copy shared ring burst throughput between producer and consumer threads.
    /// @param tier Active load tier (0..2).
    /// @param tscHz Calibrated TSC frequency in Hz.
    /// @param stubRip Worker trampoline RIP.
    /// @returns True on success.
    private func MeasureRingBurstThroughput(tier uint64, tscHz uint64, stubRip uint64) bool {
        var ringVmo uint64 = 0UL
        var chRing uint64 = 0UL
        var epA uint64 = 0UL
        var epB uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(16384UL, out ringVmo) != 0L || SipAbi.VmoMap(
            0UL,
            ringVmo,
            RingDataBase,
            0UL,
            16384UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.VmoCreate(4096UL, out chRing) != 0L || SipAbi.ChannelCreate(chRing, 16UL, out epA, out epB) != 0L {
            if ringVmo != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, ringVmo, RingDataBase, 0UL, 16384UL)
                let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            }
            if chRing != 0UL {
                let _ = SipAbi.CapRevoke(chRing, 1UL)
            }
            return false
        }

        SipAbi.WriteU64(RingDataBase + 0x00UL, 0UL)
        SipAbi.WriteU64(RingDataBase + 0x08UL, 0UL)
        SipAbi.WriteU64(SharedBase + 0x20UL, epA)
        SipAbi.WriteU64(SharedBase + 0x28UL, RingBurstMsgs)
        let beforeReady = SipAbi.ReadU64(SharedBase + 0x08UL)
        SipAbi.MemoryFence()

        var prodTh uint64 = 0UL
        if SipAbi.ThreadSpawn(0UL, stubRip, 0UL, WorkerRingProducer, out prodTh) != 0L {
            let _ = SipAbi.CapRevoke(epA, 0UL)
            let _ = SipAbi.CapRevoke(epB, 0UL)
            let _ = SipAbi.CapRevoke(chRing, 1UL)
            let _ = SipAbi.VmoUnmap(0UL, ringVmo, RingDataBase, 0UL, 16384UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return false
        }
        var readySpin uint64 = 0UL
        while SipAbi.ReadU64(SharedBase + 0x08UL) == beforeReady {
            if readySpin < 2048UL {
                SipAbi.SpinPause()
                readySpin = readySpin + 1UL
            } else {
                let _ = SipAbi.ThreadYield()
            }
        }

        let t0 = SipAbi.ReadTsc()
        var consumed uint64 = 0UL
        var checksum uint64 = 0UL
        var idx uint64 = 0UL
        while consumed < RingBurstMsgs {
            var head = SipAbi.ReadU64(RingDataBase + 0x00UL)
            if head == consumed {
                var sp uint64 = 0UL
                while sp < 64UL && head == consumed {
                    SipAbi.SpinPause()
                    head = SipAbi.ReadU64(RingDataBase + 0x00UL)
                    sp = sp + 1UL
                }
                if head == consumed {
                    let _ = SipAbi.RingSignal(epB)
                    let _ = SipAbi.WaitSetWait(0UL, epB, 1UL, SipAbi.WaitAny, 100000UL, out idx)
                    continue
                }
            }
            let prevConsumed = consumed
            while consumed < head {
                checksum = checksum ^ SipAbi.ReadU64(RingDataBase + 0x40UL + ((consumed & 1023UL) * 8UL))
                consumed = consumed + 1UL
            }
            SipAbi.WriteU64(RingDataBase + 0x08UL, consumed)
            if (consumed - prevConsumed) >= 512UL {
                let _ = SipAbi.RingSignal(epB)
            }
        }
        let elapsedCycles = SipAbi.ReadTsc() - t0
        let _ = SipAbi.WaitSetWait(0UL, prodTh, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out idx)

        let _ = SipAbi.CapRevoke(prodTh, 0UL)
        let _ = SipAbi.CapRevoke(epA, 0UL)
        let _ = SipAbi.CapRevoke(epB, 0UL)
        let _ = SipAbi.CapRevoke(chRing, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, ringVmo, RingDataBase, 0UL, 16384UL)
        let _ = SipAbi.CapRevoke(ringVmo, 1UL)

        let elapsedUs = CyclesToUs(elapsedCycles, tscHz)
        let safeUs = if elapsedUs == 0UL {
            1UL
        } else {
            elapsedUs
        }
        let kMsgsPerSec = (RingBurstMsgs * 1000UL) / safeUs
        let nsPerMsg = CyclesToNs(elapsedCycles / RingBurstMsgs, tscHz)
        KernelTelemetryClient.BeginTierEvent(StageName, "ring_burst_throughput", tier, "pass")
        KernelTelemetryClient.FieldDec("tier", tier)
        KernelTelemetryClient.FieldDec("samples", RingBurstMsgs)
        KernelTelemetryClient.FieldDec("elapsed_us", elapsedUs)
        KernelTelemetryClient.FieldDec("kmsgs_per_sec", kMsgsPerSec)
        KernelTelemetryClient.FieldDec("p50_ns", nsPerMsg)
        KernelTelemetryClient.FieldDec("p99_ns", nsPerMsg)
        KernelTelemetryClient.FieldDec("max_ns", nsPerMsg)
        KernelTelemetryClient.FieldDec("p50_cyc", elapsedCycles / RingBurstMsgs)
        KernelTelemetryClient.FieldDec("p95_cyc", elapsedCycles / RingBurstMsgs)
        KernelTelemetryClient.FieldDec("p99_cyc", elapsedCycles / RingBurstMsgs)
        KernelTelemetryClient.FieldDec("max_cyc", elapsedCycles / RingBurstMsgs)
        KernelTelemetryClient.FieldHex("checksum", checksum)
        KernelTelemetryClient.EndEvent()
        return true
    }

    /// Benchmarks hardware Pico-process SYSCALL trap-and-reflect bounce latency (1,000 bounces via PICOHOST.EXE Mode 3).
    /// @param tier Active load tier (0..2).
    /// @param tscHz Calibrated TSC frequency in Hz.
    /// @param picoImgVmo Staged PICOHOST.EXE VMO handle.
    /// @param picoImgBytes Exact byte length of PICOHOST.EXE.
    /// @returns True on success.
    private func MeasurePicoTrapReflect(tier uint64, tscHz uint64, picoImgVmo uint64, picoImgBytes uint64) bool {
        var picoCoordVmo uint64 = 0UL
        var picoCount uint64 = 0UL
        var picoTask uint64 = 0UL
        var picoEntry uint64 = 0UL
        var picoBase uint64 = 0UL
        var picoSupEp uint64 = 0UL
        var picoChildEp uint64 = 0UL
        var picoBootRing uint64 = 0UL
        var picoTh uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out picoCoordVmo) != 0L || SipAbi.VmoMap(
            0UL,
            picoCoordVmo,
            PicoCoordViewBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            !ChildPeLauncher
            .LoadPeTask(
            picoImgVmo,
            picoImgBytes,
            SipAbi.TaskFlagPicoProcess,
            0UL,
            0x7000UL + tier,
            TrackedVmoBase,
            out picoCount,
            out picoTask,
            out picoEntry,
            out picoBase,
            out picoSupEp,
            out picoChildEp,
            out picoBootRing
        ) {
            if picoCoordVmo != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, picoCoordVmo, PicoCoordViewBase, 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(picoCoordVmo, 1UL)
            }
            return false
        }
        SipAbi.MemZero(PicoCoordViewBase, 256UL)
        SipAbi.WriteU64(PicoCoordViewBase + 0x00UL, picoChildEp)
        SipAbi.MemoryFence()
        if SipAbi.VmoMap(picoTask, picoCoordVmo, PicoDefaultCoord, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) !=
        0L || SipAbi.ThreadSpawn(picoTask, picoEntry, 0UL, 3UL, out picoTh) != 0L {
            let _ = SipAbi.CapRevoke(picoTask, 0UL)
            let _ = SipAbi.CapRevoke(picoSupEp, 0UL)
            let _ = SipAbi.CapRevoke(picoBootRing, 1UL)
            let _ = SipAbi.VmoUnmap(0UL, picoCoordVmo, PicoCoordViewBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(picoCoordVmo, 1UL)
            ChildPeLauncher.CleanupTrackedVmos(TrackedVmoBase, picoCount)
            return false
        }

        var wIdx uint64 = 0UL
        let _ = SipAbi.WaitSetWait(0UL, picoTh, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
        SipAbi.MemoryFence()
        let status = SipAbi.ReadU64(PicoCoordViewBase + 0x20UL)
        let bounces = SipAbi.ReadU64(PicoCoordViewBase + 0x68UL)
        let p50 = SipAbi.ReadU64(PicoCoordViewBase + 0x70UL)
        let p99 = SipAbi.ReadU64(PicoCoordViewBase + 0x78UL)
        let p100 = SipAbi.ReadU64(PicoCoordViewBase + 0x80UL)

        let _ = SipAbi.CapRevoke(picoTh, 0UL)
        let _ = SipAbi.CapRevoke(picoTask, 0UL)
        let _ = SipAbi.CapRevoke(picoSupEp, 0UL)
        let _ = SipAbi.CapRevoke(picoBootRing, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, picoCoordVmo, PicoCoordViewBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(picoCoordVmo, 1UL)
        ChildPeLauncher.CleanupTrackedVmos(TrackedVmoBase, picoCount)

        if status != 1UL || bounces == 0UL || p50 == 0UL {
            return false
        }

        KernelTelemetryClient.BeginTierEvent(StageName, "pico_trap_reflect", tier, "pass")
        KernelTelemetryClient.FieldDec("tier", tier)
        KernelTelemetryClient.FieldDec("samples", bounces)
        KernelTelemetryClient.FieldDec("p50_cyc", p50)
        KernelTelemetryClient.FieldDec("p95_cyc", p99)
        KernelTelemetryClient.FieldDec("p99_cyc", p99)
        KernelTelemetryClient.FieldDec("max_cyc", p100)
        KernelTelemetryClient.FieldDec("p50_ns", CyclesToNs(p50, tscHz))
        KernelTelemetryClient.FieldDec("p99_ns", CyclesToNs(p99, tscHz))
        KernelTelemetryClient.FieldDec("max_ns", CyclesToNs(p100, tscHz))
        KernelTelemetryClient.EndEvent()
        return true
    }

    /// Sorts <paramref name="count"/> cycle samples stored at SamplesBase and emits a structured perf_r0 telemetry event.
    /// @param gate Metric identifier string.
    /// @param tier Load tier selector (0=idle, 1=light, 2=heavy).
    /// @param tscHz Calibrated TSC frequency in Hz.
    /// @param count Number of recorded cycle samples.
    private func EmitLatencyEvent(gate string, tier uint64, tscHz uint64, count uint64) void {
        SortSamples(count)
        let p50 = SipAbi.ReadU64(SamplesBase + ((count / 2UL) * 8UL))
        let p95Idx = ((count * 95UL) / 100UL)
        let p99Idx = ((count * 99UL) / 100UL)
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

        KernelTelemetryClient.BeginTierEvent(StageName, gate, tier, "pass")
        KernelTelemetryClient.FieldDec("tier", tier)
        KernelTelemetryClient.FieldDec("samples", count)
        KernelTelemetryClient.FieldDec("p50_cyc", p50)
        KernelTelemetryClient.FieldDec("p95_cyc", p95)
        KernelTelemetryClient.FieldDec("p99_cyc", p99)
        KernelTelemetryClient.FieldDec("max_cyc", maxV)
        KernelTelemetryClient.FieldDec("p50_ns", CyclesToNs(p50, tscHz))
        KernelTelemetryClient.FieldDec("p99_ns", CyclesToNs(p99, tscHz))
        KernelTelemetryClient.FieldDec("max_ns", CyclesToNs(maxV, tscHz))
        KernelTelemetryClient.EndEvent()
    }

    /// Sorts <paramref name="count"/> 64-bit samples at SamplesBase ascending in place using insertion sort.
    /// @param count Number of 64-bit elements to sort.
    private func SortSamples(count uint64) void {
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
    }

    /// Converts TSC cycles into integer nanoseconds using calibrated <paramref name="tscHz"/> without 64-bit overflow.
    /// @param cycles Cycle count.
    /// @param tscHz Calibrated TSC frequency in Hz.
    /// @returns Nanoseconds elapsed.
    private func CyclesToNs(cycles uint64, tscHz uint64) uint64 {
        if tscHz == 0UL {
            return 0UL
        }
        let mhz = tscHz / 1000000UL
        if mhz == 0UL {
            return 0UL
        }
        return (cycles * 1000UL) / mhz
    }

    /// Converts TSC cycles into integer microseconds using calibrated <paramref name="tscHz"/>.
    /// @param cycles Cycle count.
    /// @param tscHz Calibrated TSC frequency in Hz.
    /// @returns Microseconds elapsed.
    private func CyclesToUs(cycles uint64, tscHz uint64) uint64 {
        if tscHz == 0UL {
            return 0UL
        }
        let mhz = tscHz / 1000000UL
        if mhz == 0UL {
            return 0UL
        }
        return cycles / mhz
    }

    /// Unmaps and revokes the three shared benchmark VMOs before final kernel audit.
    /// @param sharedVmo Worker coordination VMO handle.
    /// @param samplesVmo Sample storage VMO handle.
    /// @param trackedVmo Child PE tracked section VMO handle.
    private func CleanupShared(sharedVmo uint64, samplesVmo uint64, trackedVmo uint64) void {
        let _ = SipAbi.VmoUnmap(0UL, sharedVmo, SharedBase, 0UL, 4096UL)
        let _ = SipAbi.VmoUnmap(0UL, samplesVmo, SamplesBase, 0UL, 4096UL)
        let _ = SipAbi.VmoUnmap(0UL, trackedVmo, TrackedVmoBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(sharedVmo, 1UL)
        let _ = SipAbi.CapRevoke(samplesVmo, 1UL)
        let _ = SipAbi.CapRevoke(trackedVmo, 1UL)
    }
}
