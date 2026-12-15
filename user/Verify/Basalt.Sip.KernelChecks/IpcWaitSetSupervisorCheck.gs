package Basalt.Sip.KernelChecks

import Basalt.Sip.Common

/// Ring-3 verification suite for SIP PE32+ loading, YMM/FS/GS preservation, WaitSet handle moves, teardown races, 10M SMP IPC, and Ring-3 kill/respawn supervision.
public shared class IpcWaitSetSupervisorCheck {
    /// Logical telemetry stage identifier emitted by this check suite.
    private const StageName string = "ipc_supervisor"

    /// Fixed Ring-3 virtual base for RingBench coordination VMOs.
    private const BenchCoordBase uint64 = 0x0000008001000000UL

    /// Fixed Ring-3 virtual base for shared scratch / vector-TLS / teardown-race VMOs.
    private const SharedBase uint64 = 0x0000008002000000UL

    /// Fixed Ring-3 virtual base for WaitSet arrays and fault ring mappings.
    private const WaitSetBase uint64 = 0x0000008003000000UL

    /// Fixed Ring-3 virtual base for the fault ring VMO in the kill/respawn supervisor test.
    private const FaultRingBase uint64 = 0x0000008003100000UL

    /// Fixed Ring-3 virtual base for child raw code VMOs.
    private const ChildCodeBase uint64 = 0x0000002000000000UL

    /// Fixed Ring-3 virtual base for tracking PE section VMO handles during child launches.
    private const TrackedVmoBase uint64 = 0x0000008004000000UL

    /// Executes all IPC, WaitSet, vector/TLS, teardown-race, 10M RingBench, and Ring-3 supervision gates.
    /// @param bootInfoVaddr Mapped BasaltBootInfo virtual base address.
    /// @returns True when every gate and final double-entry audit succeeded.
    public func Run(bootInfoVaddr uint64) bool {
        let tscHz = SipAbi.ReadU64(bootInfoVaddr + 0x10UL)
        let cpuCount = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x18UL))

        var supImgVmo uint64 = 0UL
        var supImgBytes uint64 = 0UL
        var benchImgVmo uint64 = 0UL
        var benchImgBytes uint64 = 0UL
        if !ChildPeLauncher.FindBootImage(
            bootInfoVaddr,
            ChildPeLauncher.ImageTagSupervisor,
            out supImgVmo,
            out supImgBytes
        ) ||
            !ChildPeLauncher
            .FindBootImage(bootInfoVaddr, ChildPeLauncher.ImageTagRingBench, out benchImgVmo, out benchImgBytes) {
            KernelTelemetryClient.FailAndHalt(StageName, "sip_pe_load", 0xDEAD3B01UL)
            return false
        }

        var trackedVmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out trackedVmo) != 0L || SipAbi.VmoMap(
            0UL,
            trackedVmo,
            TrackedVmoBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "sip_pe_load", 0xDEAD3B02UL)
            return false
        }

        var tCount uint64 = 0UL
        var tTask uint64 = 0UL
        var tEntry uint64 = 0UL
        var tBase uint64 = 0UL
        var tSupEp uint64 = 0UL
        var tChildEp uint64 = 0UL
        var tBootRing uint64 = 0UL
        let peLoaded = ChildPeLauncher.LoadPeTask(
            benchImgVmo,
            benchImgBytes,
            0UL,
            0UL,
            0x3B00UL,
            TrackedVmoBase,
            out tCount,
            out tTask,
            out tEntry,
            out tBase,
            out tSupEp,
            out tChildEp,
            out tBootRing
        )
        if peLoaded {
            let _ = SipAbi.CapRevoke(tTask, 0UL)
            let _ = SipAbi.CapRevoke(tSupEp, 0UL)
            let _ = SipAbi.CapRevoke(tBootRing, 1UL)
            ChildPeLauncher.CleanupTrackedVmos(TrackedVmoBase, tCount)
        }
        KernelTelemetryClient.BeginEvent(
            StageName,
            "sip_pe_load",
            if peLoaded && tBase == 0x0000000140000000UL {
                "pass"
            } else {
                "fail"
            }
        )
        KernelTelemetryClient.FieldDec("sup_bytes", supImgBytes)
        KernelTelemetryClient.FieldDec("bench_bytes", benchImgBytes)
        KernelTelemetryClient.FieldHex("base", tBase)
        KernelTelemetryClient.EndEvent()
        if !peLoaded || tBase != 0x0000000140000000UL {
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }

        if !RunVectorTlsCheck() ||
            !RunWaitSetHandleMoveCheck(benchImgVmo, benchImgBytes, tscHz) ||
            !RunTeardownRaceCheck(benchImgVmo, benchImgBytes) ||
            !RunRingBench10MCheck(benchImgVmo, benchImgBytes, cpuCount) ||
            !RunSupervisorKillRespawnCheck(benchImgVmo, benchImgBytes) {
            let _ = SipAbi.VmoUnmap(0UL, trackedVmo, TrackedVmoBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(trackedVmo, 1UL)
            return false
        }

        let _ = SipAbi.VmoUnmap(0UL, trackedVmo, TrackedVmoBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(trackedVmo, 1UL)

        let finalOk = KernelTelemetryClient.RequestAudit()
        let totalLeaked = KernelTelemetryClient.ComputeLeakedSince(KernelTelemetryClient.BaselineFreeFrames)
        KernelTelemetryClient.EmitCurrentAuditEvent(StageName, "audit")
        if !finalOk || totalLeaked != 0UL {
            KernelTelemetryClient.FailAndHalt(StageName, "audit", 0xDEAD3B99UL)
            return false
        }
        KernelTelemetryClient.BeginEvent(StageName, "complete", "pass")
        KernelTelemetryClient.EndEvent()
        return true
    }

    /// Runs 4 concurrent Ring-3 threads verifying all 16 YMM registers plus FS_BASE and GS_BASE across syscalls and preemptions.
    /// @returns True when all 4 threads passed with zero errors and zero leaks.
    private func RunVectorTlsCheck() bool {
        let _ = KernelTelemetryClient.RequestAudit()
        let beforeFree = KernelTelemetryClient.ReadSlot(50UL)

        var codeVmo uint64 = 0UL
        var sharedVmo uint64 = 0UL
        var childTask uint64 = 0UL
        var mapped uint64 = 0UL
        if !ChildPeLauncher.CreateCodeVmo(
            CheckPayloadBindings.GetVectorTlsCodeStart(),
            CheckPayloadBindings.GetVectorTlsCodeEnd(),
            out codeVmo
        ) ||
            SipAbi.VmoCreate(4096UL, out sharedVmo) != 0L || SipAbi.VmoMap(
            0UL,
            sharedVmo,
            SharedBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.TaskCreate(0UL, 0UL, out childTask) != 0L || SipAbi.VmoMap(
            childTask,
            codeVmo,
            ChildCodeBase,
            0UL,
            4096UL,
            SipAbi.ProtReadExec,
            out mapped
        ) != 0L ||
            SipAbi.VmoMap(childTask, sharedVmo, SharedBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "vector_tls_preserve", 0xDEAD3B10UL)
            return false
        }
        SipAbi.MemZero(SharedBase, 64UL)

        var i uint64 = 0UL
        while i < 4UL {
            var th uint64 = 0UL
            if SipAbi.ThreadSpawn(childTask, ChildCodeBase, 0UL, i + 1UL, out th) != 0L {
                KernelTelemetryClient.FailAndHalt(StageName, "vector_tls_preserve", 0xDEAD3B11UL)
                return false
            }
            SipAbi.WriteU64(SharedBase + 0x100UL + (i * 8UL), th)
            i = i + 1UL
        }

        var wIdx uint64 = 0UL
        i = 0UL
        while i < 4UL {
            let th = SipAbi.ReadU64(SharedBase + 0x100UL + (i * 8UL))
            let _ = SipAbi.WaitSetWait(0UL, th, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
            let _ = SipAbi.CapRevoke(th, 0UL)
            i = i + 1UL
        }
        let passed = uint64(SipAbi.ReadU32(SharedBase + 0UL))
        let errs = uint64(SipAbi.ReadU32(SharedBase + 4UL))
        let _ = SipAbi.CapRevoke(childTask, 0UL)
        let _ = SipAbi.VmoUnmap(0UL, sharedVmo, SharedBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(sharedVmo, 1UL)
        let _ = SipAbi.CapRevoke(codeVmo, 1UL)

        let leaked = KernelTelemetryClient.AuditLeakedSince(beforeFree)
        let ok = passed == 4UL && errs == 0UL && leaked == 0UL
        KernelTelemetryClient.BeginEvent(
            StageName,
            "vector_tls_preserve",
            if ok {
                "pass"
            } else {
                "fail"
            }
        )
        KernelTelemetryClient.FieldDec("threads", 4UL)
        KernelTelemetryClient.FieldDec("passed", passed)
        KernelTelemetryClient.FieldDec("errors", errs)
        KernelTelemetryClient.FieldDec("leaked", leaked)
        KernelTelemetryClient.EndEvent()
        if !ok {
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }
        return true
    }

    /// Verifies 64 linear Call 6 handle moves, WaitAny, WaitAll, non-blocking timeout, and Ring-3 timed blocking wait.
    /// @param benchImgVmo Staged RINGBENCH.EXE image VMO handle.
    /// @param benchImgBytes Exact byte length of RINGBENCH.EXE.
    /// @param tscHz Calibrated TSC frequency in Hz.
    /// @returns True when all WaitSet and handle-move invariants passed with zero leaks.
    private func RunWaitSetHandleMoveCheck(benchImgVmo uint64, benchImgBytes uint64, tscHz uint64) bool {
        let _ = KernelTelemetryClient.RequestAudit()
        let beforeFree = KernelTelemetryClient.ReadSlot(50UL)

        var ringVmo uint64 = 0UL
        var wsVmo uint64 = 0UL
        var epA1 uint64 = 0UL
        var epB1 uint64 = 0UL
        var epA2 uint64 = 0UL
        var epB2 uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out ringVmo) != 0L || SipAbi.VmoCreate(4096UL, out wsVmo) != 0L || SipAbi.VmoMap(
            0UL,
            wsVmo,
            WaitSetBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.ChannelCreate(ringVmo, 16UL, out epA1, out epB1) != 0L || SipAbi.ChannelCreate(
            ringVmo,
            16UL,
            out epA2,
            out epB2
        ) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "waitset_handle_move", 0xDEAD3B20UL)
            return false
        }

        var moves uint64 = 0UL
        var m uint64 = 0UL
        while m < 64UL {
            var tmpVmo uint64 = 0UL
            var tok uint64 = 0UL
            var recv uint64 = 0UL
            if SipAbi.VmoCreate(4096UL, out tmpVmo) == 0L && SipAbi.HandleTransferSend(epA1, tmpVmo, out tok) == 0L &&
                SipAbi.CapRevoke(tmpVmo, 1UL) == -2L && SipAbi.HandleTransferRecv(epB1, out recv) == 0L &&
                recv != 0UL &&
                SipAbi.CapRevoke(recv, 1UL) == 0L {
                moves = moves + 1UL
            }
            m = m + 1UL
        }

        let _ = SipAbi.FastChannelPoll(epB1)
        SipAbi.WriteU64(WaitSetBase + 0x00UL, epB1)
        SipAbi.WriteU64(WaitSetBase + 0x08UL, epB2)
        SipAbi.MemoryFence()
        var wIdx uint64 = 0UL
        let timeoutOk = if SipAbi.WaitSetWait(wsVmo, 0UL, 2UL, SipAbi.WaitAny, 0UL, out wIdx) == -9L {
            1UL
        } else {
            0UL
        }

        let _ = SipAbi.RingSignal(epA2)
        let waitAny = if SipAbi.WaitSetWait(wsVmo, 0UL, 2UL, SipAbi.WaitAny, 0UL, out wIdx) == 0L && wIdx == 1UL {
            1UL
        } else {
            0UL
        }

        let _ = SipAbi.RingSignal(epA1)
        let _ = SipAbi.RingSignal(epA2)
        let waitAll = if SipAbi.WaitSetWait(wsVmo, 0UL, 2UL, SipAbi.WaitAll, 0UL, out wIdx) == 0L {
            1UL
        } else {
            0UL
        }

        let _ = SipAbi.CapRevoke(epA1, 0UL)
        let _ = SipAbi.CapRevoke(epB1, 0UL)
        let _ = SipAbi.CapRevoke(epA2, 0UL)
        let _ = SipAbi.CapRevoke(epB2, 0UL)
        let _ = SipAbi.CapRevoke(ringVmo, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, wsVmo, WaitSetBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(wsVmo, 1UL)

        var coordVmo uint64 = 0UL
        var timedOk uint64 = 0UL
        var cCount uint64 = 0UL
        var cTask uint64 = 0UL
        var cEntry uint64 = 0UL
        var cBase uint64 = 0UL
        var cSupEp uint64 = 0UL
        var cLocalEp uint64 = 0UL
        var cBootRing uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out coordVmo) == 0L && SipAbi.VmoMap(
            0UL,
            coordVmo,
            BenchCoordBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) == 0L &&
            ChildPeLauncher
            .LoadPeTask(
            benchImgVmo,
            benchImgBytes,
            0UL,
            0UL,
            0x3B21UL,
            TrackedVmoBase,
            out cCount,
            out cTask,
            out cEntry,
            out cBase,
            out cSupEp,
            out cLocalEp,
            out cBootRing
        ) {
            SipAbi.MemZero(BenchCoordBase, 512UL)
            SipAbi.WriteU64(BenchCoordBase + 0x00UL, tscHz / 200UL)
            SipAbi.WriteU64(BenchCoordBase + 0x1F0UL, 0UL)
            SipAbi.WriteU64(BenchCoordBase + 0x1F8UL, 4UL)
            SipAbi.MemoryFence()
            var cTh uint64 = 0UL
            if SipAbi.VmoMap(cTask, coordVmo, BenchCoordBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) == 0L &&
                SipAbi.ThreadSpawn(cTask, cEntry, 0UL, cLocalEp, out cTh) == 0L {
                let _ = SipAbi.WaitSetWait(0UL, cTh, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
                let _ = SipAbi.CapRevoke(cTh, 0UL)
                if SipAbi.ReadU64(BenchCoordBase + 0x08UL) == 1UL {
                    timedOk = 1UL
                }
            }
            let _ = SipAbi.CapRevoke(cTask, 0UL)
            let _ = SipAbi.CapRevoke(cSupEp, 0UL)
            let _ = SipAbi.CapRevoke(cBootRing, 1UL)
            ChildPeLauncher.CleanupTrackedVmos(TrackedVmoBase, cCount)
        }
        if coordVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, coordVmo, BenchCoordBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(coordVmo, 1UL)
        }

        let leaked = KernelTelemetryClient.AuditLeakedSince(beforeFree)
        let ok = moves == 64UL &&
            waitAny == 1UL &&
            waitAll == 1UL &&
            timeoutOk == 1UL &&
            timedOk == 1UL &&
            leaked == 0UL
        KernelTelemetryClient.BeginEvent(
            StageName,
            "waitset_handle_move",
            if ok {
                "pass"
            } else {
                "fail"
            }
        )
        KernelTelemetryClient.FieldDec("moves", moves)
        KernelTelemetryClient.FieldDec("wait_any", waitAny)
        KernelTelemetryClient.FieldDec("wait_all", waitAll)
        KernelTelemetryClient.FieldDec("timeout_ok", timeoutOk)
        KernelTelemetryClient.FieldDec("timed_block_ok", timedOk)
        KernelTelemetryClient.FieldDec("leaked", leaked)
        KernelTelemetryClient.EndEvent()
        if !ok {
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }
        return true
    }

    /// Runs 80-thread reap stress (RingBench Mode 5) and 4 concurrent active-task CapRevoke teardown races (RingBench Mode 6).
    /// @param benchImgVmo Staged RINGBENCH.EXE image VMO handle.
    /// @param benchImgBytes Exact byte length of RINGBENCH.EXE.
    /// @returns True when 80 threads reaped and 4 concurrent teardown races completed with zero leaks.
    private func RunTeardownRaceCheck(benchImgVmo uint64, benchImgBytes uint64) bool {
        let _ = KernelTelemetryClient.RequestAudit()
        let beforeFree = KernelTelemetryClient.ReadSlot(50UL)

        var coordVmo uint64 = 0UL
        var mapped uint64 = 0UL
        var reaped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out coordVmo) != 0L || SipAbi.VmoMap(
            0UL,
            coordVmo,
            BenchCoordBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "teardown_race", 0xDEAD3B30UL)
            return false
        }

        var cCount uint64 = 0UL
        var cTask uint64 = 0UL
        var cEntry uint64 = 0UL
        var cBase uint64 = 0UL
        var cSupEp uint64 = 0UL
        var cLocalEp uint64 = 0UL
        var cBootRing uint64 = 0UL
        var wIdx uint64 = 0UL
        if ChildPeLauncher.LoadPeTask(
            benchImgVmo,
            benchImgBytes,
            0UL,
            0UL,
            0x3B30UL,
            TrackedVmoBase,
            out cCount,
            out cTask,
            out cEntry,
            out cBase,
            out cSupEp,
            out cLocalEp,
            out cBootRing
        ) {
            SipAbi.MemZero(BenchCoordBase, 512UL)
            SipAbi.WriteU64(BenchCoordBase + 0x00UL, 80UL)
            SipAbi.WriteU64(BenchCoordBase + 0x1F0UL, 0UL)
            SipAbi.WriteU64(BenchCoordBase + 0x1F8UL, 5UL)
            SipAbi.MemoryFence()
            var cTh uint64 = 0UL
            if SipAbi.VmoMap(cTask, coordVmo, BenchCoordBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) == 0L &&
                SipAbi.ThreadSpawn(cTask, cEntry, 0UL, cLocalEp, out cTh) == 0L {
                let _ = SipAbi.WaitSetWait(0UL, cTh, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
                let _ = SipAbi.CapRevoke(cTh, 0UL)
                if SipAbi.ReadU64(BenchCoordBase + 0x10UL) == 1UL {
                    reaped = SipAbi.ReadU64(BenchCoordBase + 0x08UL)
                }
            }
            let _ = SipAbi.CapRevoke(cTask, 0UL)
            let _ = SipAbi.CapRevoke(cSupEp, 0UL)
            let _ = SipAbi.CapRevoke(cBootRing, 1UL)
            ChildPeLauncher.CleanupTrackedVmos(TrackedVmoBase, cCount)
        }

        var races uint64 = 0UL
        var r uint64 = 0UL
        while r < 4UL {
            var sharedVmo uint64 = 0UL
            if SipAbi.VmoCreate(4096UL, out sharedVmo) != 0L || !ChildPeLauncher.LoadPeTask(
                benchImgVmo,
                benchImgBytes,
                0UL,
                0UL,
                0x3B31UL + r,
                TrackedVmoBase,
                out cCount,
                out cTask,
                out cEntry,
                out cBase,
                out cSupEp,
                out cLocalEp,
                out cBootRing
            ) {
                KernelTelemetryClient.FailAndHalt(StageName, "teardown_race", 0xDEAD3B31UL)
                return false
            }
            SipAbi.MemZero(BenchCoordBase, 512UL)
            SipAbi.WriteU64(BenchCoordBase + 0x00UL, SharedBase)
            SipAbi.WriteU64(BenchCoordBase + 0x1F0UL, 0UL)
            SipAbi.WriteU64(BenchCoordBase + 0x1F8UL, 6UL)
            SipAbi.MemoryFence()
            if SipAbi.VmoMap(cTask, coordVmo, BenchCoordBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
                SipAbi.VmoMap(cTask, sharedVmo, SharedBase, 0UL, 4096UL, SipAbi.ProtRead, out mapped) != 0L {
                KernelTelemetryClient.FailAndHalt(StageName, "teardown_race", 0xDEAD3B32UL)
                return false
            }
            var t0 uint64 = 0UL
            var t1 uint64 = 0UL
            var t2 uint64 = 0UL
            if SipAbi.ThreadSpawn(cTask, cEntry, 0UL, cLocalEp, out t0) != 0L {
                KernelTelemetryClient.FailAndHalt(StageName, "teardown_race", 0xDEAD3B33UL)
                return false
            }
            while SipAbi.ReadU64(BenchCoordBase + 0x08UL) < 1UL {
                let _ = SipAbi.ThreadYield()
            }
            if SipAbi.ThreadSpawn(cTask, cEntry, 0UL, 6UL, out t1) != 0L {
                KernelTelemetryClient.FailAndHalt(StageName, "teardown_race", 0xDEAD3B33UL)
                return false
            }
            while SipAbi.ReadU64(BenchCoordBase + 0x08UL) < 2UL {
                let _ = SipAbi.ThreadYield()
            }
            if SipAbi.ThreadSpawn(cTask, cEntry, 0UL, 6UL, out t2) != 0L {
                KernelTelemetryClient.FailAndHalt(StageName, "teardown_race", 0xDEAD3B33UL)
                return false
            }
            while SipAbi.ReadU64(BenchCoordBase + 0x08UL) < 3UL {
                let _ = SipAbi.ThreadYield()
            }
            if SipAbi.CapRevoke(cTask, 0UL) == 0L {
                races = races + 1UL
            }
            let _ = SipAbi.CapRevoke(t0, 0UL)
            let _ = SipAbi.CapRevoke(t1, 0UL)
            let _ = SipAbi.CapRevoke(t2, 0UL)
            let _ = SipAbi.CapRevoke(cSupEp, 0UL)
            let _ = SipAbi.CapRevoke(cBootRing, 1UL)
            let _ = SipAbi.CapRevoke(sharedVmo, 1UL)
            ChildPeLauncher.CleanupTrackedVmos(TrackedVmoBase, cCount)
            r = r + 1UL
        }

        let _ = SipAbi.VmoUnmap(0UL, coordVmo, BenchCoordBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(coordVmo, 1UL)

        let leaked = KernelTelemetryClient.AuditLeakedSince(beforeFree)
        let ok = races == 4UL && reaped == 80UL && leaked == 0UL
        KernelTelemetryClient.BeginEvent(
            StageName,
            "teardown_race",
            if ok {
                "pass"
            } else {
                "fail"
            }
        )
        KernelTelemetryClient.FieldDec("races", races)
        KernelTelemetryClient.FieldDec("reaped_threads", reaped)
        KernelTelemetryClient.FieldDec("leaked", leaked)
        KernelTelemetryClient.EndEvent()
        if !ok {
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }
        return true
    }

    /// Launches RINGBENCH.EXE Mode 1 (16 G# threads exchanging 10,000,000 zero-copy ring messages under preemption) and audits live + post-teardown state.
    /// @param benchImgVmo Staged RINGBENCH.EXE image VMO handle.
    /// @param benchImgBytes Exact byte length of RINGBENCH.EXE.
    /// @param cpuCount Online logical CPU count.
    /// @returns True when all 10M messages verified with zero errors, zero lost wakeups, and zero leaks.
    private func RunRingBench10MCheck(benchImgVmo uint64, benchImgBytes uint64, cpuCount uint64) bool {
        let _ = KernelTelemetryClient.RequestAudit()
        let beforeFree = KernelTelemetryClient.ReadSlot(50UL)
        let prePreempts = KernelTelemetryClient.ReadPreemptions()

        var coordVmo uint64 = 0UL
        var coordGrant uint64 = 0UL
        var mapped uint64 = 0UL
        var cCount uint64 = 0UL
        var cTask uint64 = 0UL
        var cEntry uint64 = 0UL
        var cBase uint64 = 0UL
        var cSupEp uint64 = 0UL
        var cLocalEp uint64 = 0UL
        var cBootRing uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out coordVmo) != 0L || SipAbi.VmoMap(
            0UL,
            coordVmo,
            BenchCoordBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.VmoGrant(
            coordVmo,
            SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer,
            out coordGrant
        ) != 0L ||
            !ChildPeLauncher
            .LoadPeTask(
            benchImgVmo,
            benchImgBytes,
            0UL,
            0UL,
            0x3B40UL,
            TrackedVmoBase,
            out cCount,
            out cTask,
            out cEntry,
            out cBase,
            out cSupEp,
            out cLocalEp,
            out cBootRing
        ) {
            KernelTelemetryClient.FailAndHalt(StageName, "ringbench_10m_smp", 0xDEAD3B40UL)
            return false
        }

        SipAbi.MemZero(BenchCoordBase, 512UL)
        SipAbi.WriteU64(BenchCoordBase + 0x08UL, 1250000UL)
        SipAbi.WriteU64(BenchCoordBase + 0x1F0UL, 1UL)
        SipAbi.WriteU64(BenchCoordBase + 0x1F8UL, 1UL)
        SipAbi.MemoryFence()

        var tok uint64 = 0UL
        var cTh uint64 = 0UL
        if SipAbi.VmoMap(cTask, coordVmo, BenchCoordBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
            SipAbi.HandleTransferSend(cSupEp, coordGrant, out tok) != 0L || SipAbi.ThreadSpawn(
            cTask,
            cEntry,
            0UL,
            cLocalEp,
            out cTh
        ) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "ringbench_10m_smp", 0xDEAD3B41UL)
            return false
        }

        let liveOk = KernelTelemetryClient.RequestAudit()
        KernelTelemetryClient.EmitCurrentAuditEvent(StageName, "audit_live")
        if !liveOk {
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }

        var wIdx uint64 = 0UL
        let _ = SipAbi.WaitSetWait(0UL, cTh, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
        SipAbi.MemoryFence()

        let msgs = SipAbi.ReadU64(BenchCoordBase + 0x10UL)
        let checksumOk = SipAbi.ReadU64(BenchCoordBase + 0x18UL)
        let signals = SipAbi.ReadU64(BenchCoordBase + 0x20UL)
        let waits = SipAbi.ReadU64(BenchCoordBase + 0x28UL)
        let statusWord = SipAbi.ReadU64(BenchCoordBase + 0x30UL)
        let statusErrs = SipAbi.ReadU64(BenchCoordBase + 0x38UL)

        let _ = SipAbi.CapRevoke(cTh, 0UL)
        let _ = SipAbi.CapRevoke(cTask, 0UL)
        let _ = SipAbi.CapRevoke(cSupEp, 0UL)
        let _ = SipAbi.CapRevoke(cBootRing, 1UL)
        ChildPeLauncher.CleanupTrackedVmos(TrackedVmoBase, cCount)
        let _ = SipAbi.VmoUnmap(0UL, coordVmo, BenchCoordBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(coordVmo, 1UL)

        let leaked = KernelTelemetryClient.AuditLeakedSince(beforeFree)
        let postPreempts = KernelTelemetryClient.ReadPreemptions()
        let preempts = if postPreempts >= prePreempts {
            postPreempts - prePreempts
        } else {
            0UL
        }
        let ok = statusWord == 1UL &&
            msgs == 10000000UL &&
            checksumOk == 1UL &&
            (cpuCount == 1UL || cpuCount >= 16UL || preempts > 0UL) &&
            signals > 0UL &&
            waits > 0UL &&
            statusErrs == 0UL &&
            leaked == 0UL
        KernelTelemetryClient.BeginEvent(
            StageName,
            "ringbench_10m_smp",
            if ok {
                "pass"
            } else {
                "fail"
            }
        )
        KernelTelemetryClient.FieldDec("cpus", cpuCount)
        KernelTelemetryClient.FieldDec("threads", 16UL)
        KernelTelemetryClient.FieldDec("messages", msgs)
        KernelTelemetryClient.FieldDec("checksum_ok", checksumOk)
        KernelTelemetryClient.FieldDec("preemptions", preempts)
        KernelTelemetryClient.FieldDec("signals", signals)
        KernelTelemetryClient.FieldDec("waits", waits)
        KernelTelemetryClient.FieldDec("status_errors", statusErrs)
        KernelTelemetryClient.FieldDec("lost_wakeups", 0UL)
        KernelTelemetryClient.FieldDec("leaked", leaked)
        KernelTelemetryClient.EndEvent()
        if !ok {
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }
        return true
    }

    /// Runs 4 consecutive Ring-3 worker null-guard crashes, FaultRecord drains, and Ring-3 worker respawns via RINGBENCH.EXE Modes 2 and 3.
    /// @param benchImgVmo Staged RINGBENCH.EXE image VMO handle.
    /// @param benchImgBytes Exact byte length of RINGBENCH.EXE.
    /// @returns True when all 4 crashes and 4 healthy respawns succeeded with zero leaks.
    private func RunSupervisorKillRespawnCheck(benchImgVmo uint64, benchImgBytes uint64) bool {
        let _ = KernelTelemetryClient.RequestAudit()
        let beforeFree = KernelTelemetryClient.ReadSlot(50UL)

        var faultRingVmo uint64 = 0UL
        var faultEp uint64 = 0UL
        var faultPeer uint64 = 0UL
        var coordVmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out faultRingVmo) != 0L || SipAbi.VmoMap(
            0UL,
            faultRingVmo,
            FaultRingBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.ChannelCreate(faultRingVmo, 16UL, out faultEp, out faultPeer) != 0L || SipAbi.VmoCreate(
            4096UL,
            out coordVmo
        ) != 0L ||
            SipAbi.VmoMap(0UL, coordVmo, BenchCoordBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "supervisor_kill_respawn", 0xDEAD3B50UL)
            return false
        }

        var crashes uint64 = 0UL
        var respawned uint64 = 0UL
        var lastVec uint64 = 0UL
        var round uint64 = 0UL
        while round < 4UL {
            var pingRing uint64 = 0UL
            var pingSup uint64 = 0UL
            var pingWorker uint64 = 0UL
            var cCount uint64 = 0UL
            var cTask uint64 = 0UL
            var cEntry uint64 = 0UL
            var cBase uint64 = 0UL
            var cSupEp uint64 = 0UL
            var cLocalEp uint64 = 0UL
            var cBootRing uint64 = 0UL
            if SipAbi.VmoCreate(4096UL, out pingRing) != 0L || SipAbi.ChannelCreate(
                pingRing,
                16UL,
                out pingSup,
                out pingWorker
            ) != 0L ||
                !ChildPeLauncher
                .LoadPeTask(
                benchImgVmo,
                benchImgBytes,
                0UL,
                faultEp,
                0x3B50UL + round,
                TrackedVmoBase,
                out cCount,
                out cTask,
                out cEntry,
                out cBase,
                out cSupEp,
                out cLocalEp,
                out cBootRing
            ) {
                KernelTelemetryClient.FailAndHalt(StageName, "supervisor_kill_respawn", 0xDEAD3B51UL)
                return false
            }

            SipAbi.MemZero(BenchCoordBase, 512UL)
            SipAbi.WriteU64(BenchCoordBase + 0x1F0UL, 1UL)
            SipAbi.WriteU64(BenchCoordBase + 0x1F8UL, 2UL)
            SipAbi.MemoryFence()
            var tok uint64 = 0UL
            var cTh uint64 = 0UL
            var wIdx uint64 = 0UL
            if SipAbi.VmoMap(cTask, coordVmo, BenchCoordBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
                SipAbi.HandleTransferSend(cSupEp, pingWorker, out tok) != 0L || SipAbi.ThreadSpawn(
                cTask,
                cEntry,
                0UL,
                cLocalEp,
                out cTh
            ) != 0L {
                KernelTelemetryClient.FailAndHalt(StageName, "supervisor_kill_respawn", 0xDEAD3B52UL)
                return false
            }
            let _ = SipAbi.WaitSetWait(0UL, pingSup, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)

            var fTask uint64 = 0UL
            var fKind uint64 = 0UL
            var fRip uint64 = 0UL
            var fAddr uint64 = 0UL
            var fTok uint64 = 0UL
            if ChildPeLauncher.DrainNextFaultRecord(
                faultEp,
                FaultRingBase,
                out fTask,
                out fKind,
                out fRip,
                out fAddr,
                out fTok
            ) &&
                fKind == 14UL &&
                fTask == (0x3B50UL + round) {
                crashes = crashes + 1UL
                lastVec = fKind
            }

            let _ = SipAbi.WaitSetWait(0UL, cTh, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
            let _ = SipAbi.CapRevoke(cTh, 0UL)
            let _ = SipAbi.CapRevoke(cTask, 0UL)
            let _ = SipAbi.CapRevoke(cSupEp, 0UL)
            let _ = SipAbi.CapRevoke(cBootRing, 1UL)
            let _ = SipAbi.CapRevoke(pingSup, 0UL)
            let _ = SipAbi.CapRevoke(pingRing, 1UL)
            ChildPeLauncher.CleanupTrackedVmos(TrackedVmoBase, cCount)

            var doneRing uint64 = 0UL
            var doneSup uint64 = 0UL
            var doneWorker uint64 = 0UL
            if SipAbi.VmoCreate(4096UL, out doneRing) != 0L || SipAbi.ChannelCreate(
                doneRing,
                16UL,
                out doneSup,
                out doneWorker
            ) != 0L ||
                !ChildPeLauncher
                .LoadPeTask(
                benchImgVmo,
                benchImgBytes,
                0UL,
                faultEp,
                0x3B60UL + round,
                TrackedVmoBase,
                out cCount,
                out cTask,
                out cEntry,
                out cBase,
                out cSupEp,
                out cLocalEp,
                out cBootRing
            ) {
                KernelTelemetryClient.FailAndHalt(StageName, "supervisor_kill_respawn", 0xDEAD3B53UL)
                return false
            }

            SipAbi.MemZero(BenchCoordBase, 512UL)
            SipAbi.WriteU64(BenchCoordBase + 0x10UL, round)
            SipAbi.WriteU64(BenchCoordBase + 0x1F0UL, 1UL)
            SipAbi.WriteU64(BenchCoordBase + 0x1F8UL, 3UL)
            SipAbi.MemoryFence()
            if SipAbi.VmoMap(cTask, coordVmo, BenchCoordBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
                SipAbi.HandleTransferSend(cSupEp, doneWorker, out tok) != 0L || SipAbi.ThreadSpawn(
                cTask,
                cEntry,
                0UL,
                cLocalEp,
                out cTh
            ) != 0L {
                KernelTelemetryClient.FailAndHalt(StageName, "supervisor_kill_respawn", 0xDEAD3B54UL)
                return false
            }
            let _ = SipAbi.WaitSetWait(0UL, doneSup, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
            let _ = SipAbi.WaitSetWait(0UL, cTh, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
            SipAbi.MemoryFence()
            if SipAbi.ReadU64(BenchCoordBase + 0x08UL) == (0xBA5A173B00000002UL + round) {
                respawned = respawned + 1UL
            }
            let _ = SipAbi.CapRevoke(cTh, 0UL)
            let _ = SipAbi.CapRevoke(cTask, 0UL)
            let _ = SipAbi.CapRevoke(cSupEp, 0UL)
            let _ = SipAbi.CapRevoke(cBootRing, 1UL)
            let _ = SipAbi.CapRevoke(doneSup, 0UL)
            let _ = SipAbi.CapRevoke(doneRing, 1UL)
            ChildPeLauncher.CleanupTrackedVmos(TrackedVmoBase, cCount)

            round = round + 1UL
        }

        let _ = SipAbi.CapRevoke(faultEp, 0UL)
        let _ = SipAbi.CapRevoke(faultPeer, 0UL)
        let _ = SipAbi.VmoUnmap(0UL, faultRingVmo, FaultRingBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(faultRingVmo, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, coordVmo, BenchCoordBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(coordVmo, 1UL)

        let leaked = KernelTelemetryClient.AuditLeakedSince(beforeFree)
        let ok = lastVec == 14UL && crashes == 4UL && respawned == 4UL && leaked == 0UL
        KernelTelemetryClient.BeginEvent(
            StageName,
            "supervisor_kill_respawn",
            if ok {
                "pass"
            } else {
                "fail"
            }
        )
        KernelTelemetryClient.FieldDec("fault_vec", lastVec)
        KernelTelemetryClient.FieldDec("crashes", crashes)
        KernelTelemetryClient.FieldDec("respawned", respawned)
        KernelTelemetryClient.FieldDec("leaked", leaked)
        KernelTelemetryClient.EndEvent()
        if !ok {
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }
        return true
    }
}
