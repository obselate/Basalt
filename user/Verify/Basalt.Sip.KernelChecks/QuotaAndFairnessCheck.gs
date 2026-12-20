package Basalt.Sip.KernelChecks

import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Ring-3 dual-arch check suite for hierarchical subtree quotas (M3) and cycle-accounted wakeup fairness (M4).
public shared class QuotaAndFairnessCheck {
    /// Logical telemetry stage identifier emitted by this check suite.
    private const StageName string = "quota_fairness"

    /// Prewarmed Ring-3 virtual base for the 4 KB worker coordination VMO.
    private const SharedBase uint64 = 0x0000008002000000UL

    /// Prewarmed Ring-3 virtual base for the 4 KB latency sample VMO.
    private const SamplesBase uint64 = 0x0000008003000000UL

    /// Number of measured external wakeup latency pings per phase.
    private const SampleCount uint64 = 48UL

    /// Worker role constant for a pure CPU hog burning 100% of one core.
    private const WorkerCpuHog uint64 = 1UL

    /// Worker role constant for the low-duty-cycle interactive responder.
    private const WorkerResponder uint64 = 2UL

    /// Worker role constant for a hostile 1-tick micro-sleep attacker.
    private const WorkerMicroSleeper uint64 = 3UL

    /// Worker role constant for colluding ping-pong attacker A.
    private const WorkerPingPongA uint64 = 4UL

    /// Worker role constant for colluding ping-pong attacker B.
    private const WorkerPingPongB uint64 = 5UL

    /// Worker role constant for tight zero-work direct-handoff ping-pong thread A.
    private const WorkerFastPingPongA uint64 = 6UL

    /// Worker role constant for tight zero-work direct-handoff ping-pong thread B.
    private const WorkerFastPingPongB uint64 = 7UL

    /// Worker role constant for an innocent victim compute thread guarded against ping-pong starvation.
    private const WorkerVictim uint64 = 8UL

    /// Executes subtree quota containment, wakeup-fairness, and direct-handoff starvation gates with zero leaks.
    /// @param bootInfoVaddr Mapped BasaltBootInfo virtual base address.
    /// @returns True when every quota, fairness, direct-handoff, and double-entry audit gate succeeded.
    public func Run(bootInfoVaddr uint64) bool {
        let tscHz = SipAbi.ReadU64(bootInfoVaddr + 0x10UL)
        let cpuCount = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x18UL))

        if !RunSubtreeContainmentCheck() {
            return false
        }
        if !RunWakeupAndAntiGamingCheck(tscHz, cpuCount) {
            return false
        }
        if !RunDirectHandoffStarvationGate(tscHz, cpuCount) {
            return false
        }

        let finalOk = KernelTelemetryClient.RequestAudit()
        let totalLeaked = KernelTelemetryClient.ComputeLeakedSince(KernelTelemetryClient.BaselineFreeFrames)
        KernelTelemetryClient.EmitCurrentAuditEvent(StageName, "audit")
        if !finalOk || totalLeaked != 0UL {
            KernelTelemetryClient.FailAndHalt(StageName, "audit", 0xDEAD8099UL)
            return false
        }
        KernelTelemetryClient.BeginEvent(StageName, "complete", "pass")
        KernelTelemetryClient.EndEvent()
        return true
    }

    /// Native worker entry invoked by ChkQuotaWorkerStub for CPU hogs, interactive responders, and scheduler attackers.
    /// @param workerKind Role selector constant (WorkerCpuHog..WorkerPingPongB).
    @UnmanagedCallersOnly(EntryPoint = "QuotaCheckWorkerEntry")
    public func WorkerEntry(workerKind uint64) void {
        if workerKind >= 100UL {
            LoadTierPerfBenchmark.WorkerEntry(workerKind)
            return
        }
        let _ = SipAbi.AtomicAddU64(SharedBase + 0x08UL, 1UL)
        let quantum = SipAbi.ReadU64(SharedBase + 0x40UL)

        if workerKind == WorkerCpuHog {
            var acc uint64 = 0x9E3779B97F4A7C15UL
            while SipAbi.ReadU64(SharedBase + 0x00UL) == 0UL {
                acc = (acc * 6364136223846793005UL) + 1442695040888963407UL
            }
            SipAbi.WriteU64(SharedBase + 0x80UL, acc)
            return
        }

        if workerKind == WorkerResponder {
            let ep = SipAbi.ReadU64(SharedBase + 0x10UL)
            var idx uint64 = 0UL
            while SipAbi.ReadU64(SharedBase + 0x00UL) == 0UL {
                let st = SipAbi.WaitSetWait(0UL, ep, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out idx)
                let wakeTsc = SipAbi.ReadTsc()
                if SipAbi.ReadU64(SharedBase + 0x00UL) != 0UL || st != 0L {
                    return
                }
                SipAbi.WriteU64(SharedBase + 0x28UL, wakeTsc)
                SipAbi.MemoryFence()
                let _ = SipAbi.AtomicAddU64(SharedBase + 0x20UL, 1UL)
            }
            return
        }

        if workerKind == WorkerMicroSleeper {
            var idx uint64 = 0UL
            var acc uint64 = 1UL
            let burnSpan = if quantum > 2UL {
                quantum / 2UL
            } else {
                5000UL
            }
            while SipAbi.ReadU64(SharedBase + 0x48UL) == 0UL {
                let endTsc = SipAbi.ReadTsc() + burnSpan
                while SipAbi.ReadTsc() < endTsc && SipAbi.ReadU64(SharedBase + 0x48UL) == 0UL {
                    acc = (acc * 2862933555777941757UL) + 3037000493UL
                }
                let _ = SipAbi.WaitSetWait(0UL, 0UL, 0UL, SipAbi.WaitAny, 1UL, out idx)
            }
            SipAbi.WriteU64(SharedBase + 0x88UL, acc)
            return
        }

        if workerKind == WorkerPingPongA {
            let epA = SipAbi.ReadU64(SharedBase + 0x30UL)
            var idx uint64 = 0UL
            var acc uint64 = 3UL
            while SipAbi.ReadU64(SharedBase + 0x48UL) == 0UL {
                let endTsc = SipAbi.ReadTsc() + quantum
                while SipAbi.ReadTsc() < endTsc && SipAbi.ReadU64(SharedBase + 0x48UL) == 0UL {
                    acc = (acc * 2862933555777941757UL) + 3037000493UL
                }
                let _ = SipAbi.RingSignal(epA)
                let _ = SipAbi.WaitSetWait(0UL, epA, 1UL, SipAbi.WaitAny, quantum * 2UL, out idx)
            }
            SipAbi.WriteU64(SharedBase + 0x90UL, acc)
            return
        }

        if workerKind == WorkerPingPongB {
            let epB = SipAbi.ReadU64(SharedBase + 0x38UL)
            var idx uint64 = 0UL
            var acc uint64 = 5UL
            while SipAbi.ReadU64(SharedBase + 0x48UL) == 0UL {
                let _ = SipAbi.WaitSetWait(0UL, epB, 1UL, SipAbi.WaitAny, quantum * 2UL, out idx)
                let endTsc = SipAbi.ReadTsc() + quantum
                while SipAbi.ReadTsc() < endTsc && SipAbi.ReadU64(SharedBase + 0x48UL) == 0UL {
                    acc = (acc * 2862933555777941757UL) + 3037000493UL
                }
                let _ = SipAbi.RingSignal(epB)
            }
            SipAbi.WriteU64(SharedBase + 0x98UL, acc)
            return
        }

        if workerKind == WorkerFastPingPongA {
            let epA = SipAbi.ReadU64(SharedBase + 0x50UL)
            var idx uint64 = 0UL
            while SipAbi.ReadU64(SharedBase + 0x48UL) == 0UL {
                let _ = SipAbi.RingSignal(epA)
                let _ = SipAbi.WaitSetWait(0UL, epA, 1UL, SipAbi.WaitAny, quantum * 2UL, out idx)
                let _ = SipAbi.AtomicAddU64(SharedBase + 0x60UL, 1UL)
            }
            return
        }

        if workerKind == WorkerFastPingPongB {
            let epB = SipAbi.ReadU64(SharedBase + 0x58UL)
            var idx uint64 = 0UL
            while SipAbi.ReadU64(SharedBase + 0x48UL) == 0UL {
                let _ = SipAbi.WaitSetWait(0UL, epB, 1UL, SipAbi.WaitAny, quantum * 2UL, out idx)
                let _ = SipAbi.RingSignal(epB)
                let _ = SipAbi.AtomicAddU64(SharedBase + 0x68UL, 1UL)
            }
            return
        }

        if workerKind == WorkerVictim {
            var acc uint64 = 7UL
            while SipAbi.ReadU64(SharedBase + 0x48UL) == 0UL {
                var step uint64 = 0UL
                while step < 256UL {
                    acc = (acc * 6364136223846793005UL) + 1442695040888963407UL
                    step = step + 1UL
                }
                let _ = SipAbi.AtomicAddU64(SharedBase + 0x70UL, 1UL)
            }
            SipAbi.WriteU64(SharedBase + 0xA0UL, acc)
            return
        }
    }

    /// Verifies Call 10 TaskCreateWithQuota validation, sparse page-table frame ceiling, and thread ceiling.
    /// @returns True when every quota boundary failed closed with OutOfMemory and zero frames leaked.
    private func RunSubtreeContainmentCheck() bool {
        let _ = KernelTelemetryClient.RequestAudit()
        let beforeFree = KernelTelemetryClient.ReadSlot(50UL)

        var badTask uint64 = 0UL
        let badZeroSt = SipAbi.TaskCreateWithQuota(SipAbi.TaskFlagResourceQuota, 0UL, 0UL, 16UL, 2UL, out badTask)

        var jailedTask uint64 = 0UL
        var vmo uint64 = 0UL
        var codeVmo uint64 = 0UL
        var mapped uint64 = 0UL
        if badZeroSt != -1L || SipAbi.TaskCreateWithQuota(
            SipAbi.TaskFlagResourceQuota,
            0UL,
            20UL,
            16UL,
            2UL,
            out jailedTask
        ) != 0L ||
            SipAbi.VmoCreate(4096UL, out vmo) != 0L || !ChildPeLauncher.CreateCodeVmo(
            CheckPayloadBindings.GetSmpAvx2CodeStart(),
            CheckPayloadBindings.GetSmpAvx2CodeEnd(),
            out codeVmo
        ) {
            KernelTelemetryClient.FailAndHalt(StageName, "subtree_containment", 0xDEAD8101UL)
            return false
        }

        var ptHitOom = false
        var mappedCount uint64 = 0UL
        var i uint64 = 0UL
        while i < 10UL {
            let va = 0x0000008000000000UL + (i * 0x0000008000000000UL)
            let mSt = SipAbi.VmoMap(jailedTask, vmo, va, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped)
            if mSt == 0L {
                mappedCount = mappedCount + 1UL
            } else if mSt == -5L {
                ptHitOom = true
                break
            } else {
                break
            }
            i = i + 1UL
        }

        i = 0UL
        while i < mappedCount {
            let va = 0x0000008000000000UL + (i * 0x0000008000000000UL)
            let _ = SipAbi.VmoUnmap(jailedTask, vmo, va, 0UL, 4096UL)
            i = i + 1UL
        }

        let _ = SipAbi.CapRevoke(jailedTask, 0UL)

        var threadTask uint64 = 0UL
        var sharedVmo uint64 = 0UL
        let childCodeBase = 0x0000002000000000UL
        if SipAbi.TaskCreateWithQuota(SipAbi.TaskFlagResourceQuota, 0UL, 64UL, 16UL, 1UL, out threadTask) != 0L ||
            SipAbi.VmoCreate(4096UL, out sharedVmo) != 0L || SipAbi.VmoMap(
            0UL,
            sharedVmo,
            SharedBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.VmoMap(threadTask, codeVmo, childCodeBase, 0UL, 4096UL, SipAbi.ProtReadExec, out mapped) != 0L ||
            SipAbi.VmoMap(threadTask, sharedVmo, SharedBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "subtree_containment", 0xDEAD8102UL)
            return false
        }
        SipAbi.MemZero(SharedBase, 256UL)
        SipAbi.MemoryFence()

        var th1 uint64 = 0UL
        var th2 uint64 = 0UL
        let sp1 = SipAbi.ThreadSpawn(threadTask, childCodeBase, 0UL, 0UL, out th1)
        let sp2 = SipAbi.ThreadSpawn(threadTask, childCodeBase, 0UL, 1UL, out th2)

        SipAbi.WriteU32(SharedBase + 0UL, 1U)
        SipAbi.MemoryFence()
        var wIdx uint64 = 0UL
        if sp1 == 0L && th1 != 0UL {
            let _ = SipAbi.WaitSetWait(0UL, th1, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
            let _ = SipAbi.CapRevoke(th1, 0UL)
        }
        if sp2 == 0L && th2 != 0UL {
            let _ = SipAbi.WaitSetWait(0UL, th2, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
            let _ = SipAbi.CapRevoke(th2, 0UL)
        }
        let _ = SipAbi.CapRevoke(threadTask, 0UL)
        let _ = SipAbi.VmoUnmap(0UL, sharedVmo, SharedBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(sharedVmo, 1UL)
        let _ = SipAbi.CapRevoke(codeVmo, 1UL)
        let _ = SipAbi.CapRevoke(vmo, 1UL)

        let leaked = KernelTelemetryClient.AuditLeakedSince(beforeFree)
        let ok = badZeroSt == -1L && ptHitOom && mappedCount > 0UL && sp1 == 0L && sp2 == -5L && leaked == 0UL
        KernelTelemetryClient.BeginEvent(
            StageName,
            "subtree_containment",
            if ok {
                "pass"
            } else {
                "fail"
            }
        )
        KernelTelemetryClient.FieldDec(
            "pt_oom",
            if ptHitOom {
                1UL
            } else {
                0UL
            }
        )
        KernelTelemetryClient.FieldDec("mapped_before_oom", mappedCount)
        KernelTelemetryClient.FieldDec(
            "thread_oom",
            if sp2 == -5L {
                1UL
            } else {
                0UL
            }
        )
        KernelTelemetryClient.FieldDec("leaked", leaked)
        KernelTelemetryClient.EndEvent()
        if !ok {
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }
        return true
    }

    /// Measures interactive wakeup latency under full-core CPU saturation and live micro-sleep plus ping-pong attacks.
    /// @param tscHz Calibrated architectural cycle counter frequency in Hz.
    /// @param cpuCount Online logical CPU count.
    /// @returns True when both pure-hog and adversarial wakeup latencies stay far below one quantum with zero leaks.
    private func RunWakeupAndAntiGamingCheck(tscHz uint64, cpuCount uint64) bool {
        let _ = KernelTelemetryClient.RequestAudit()
        let beforeFree = KernelTelemetryClient.ReadSlot(50UL)

        let rawQuantum = tscHz / 250UL
        let quantum = if rawQuantum >= 10000UL {
            rawQuantum
        } else {
            10000UL
        }
        let hogCount = if cpuCount >= 1UL && cpuCount <= 16UL {
            cpuCount
        } else {
            4UL
        }

        var sharedVmo uint64 = 0UL
        var samplesVmo uint64 = 0UL
        var respRing uint64 = 0UL
        var atkRing uint64 = 0UL
        var respEpA uint64 = 0UL
        var respEpB uint64 = 0UL
        var atkEpA uint64 = 0UL
        var atkEpB uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out sharedVmo) != 0L || SipAbi.VmoCreate(4096UL, out samplesVmo) != 0L ||
            SipAbi.VmoCreate(4096UL, out respRing) != 0L || SipAbi.VmoCreate(4096UL, out atkRing) != 0L ||
            SipAbi.VmoMap(0UL, sharedVmo, SharedBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
            SipAbi.VmoMap(0UL, samplesVmo, SamplesBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
            SipAbi.ChannelCreate(respRing, 16UL, out respEpA, out respEpB) != 0L || SipAbi.ChannelCreate(
            atkRing,
            16UL,
            out atkEpA,
            out atkEpB
        ) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "wakeup_and_antigaming", 0xDEAD8201UL)
            return false
        }

        SipAbi.MemZero(SharedBase, 512UL)
        SipAbi.MemZero(SamplesBase, 4096UL)
        SipAbi.WriteU64(SharedBase + 0x10UL, respEpB)
        SipAbi.WriteU64(SharedBase + 0x30UL, atkEpA)
        SipAbi.WriteU64(SharedBase + 0x38UL, atkEpB)
        SipAbi.WriteU64(SharedBase + 0x40UL, quantum)
        SipAbi.MemoryFence()

        let workerRip = CheckPayloadBindings.GetQuotaWorkerStubAddr()
        var totalSpawned uint64 = 0UL

        var respTh uint64 = 0UL
        if SipAbi.ThreadSpawn(0UL, workerRip, 0UL, WorkerResponder, out respTh) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "wakeup_and_antigaming", 0xDEAD8202UL)
            return false
        }
        SipAbi.WriteU64(SharedBase + 0x100UL + (totalSpawned * 8UL), respTh)
        totalSpawned = totalSpawned + 1UL

        var h uint64 = 0UL
        while h < hogCount {
            var th uint64 = 0UL
            if SipAbi.ThreadSpawn(0UL, workerRip, 0UL, WorkerCpuHog, out th) != 0L {
                KernelTelemetryClient.FailAndHalt(StageName, "wakeup_and_antigaming", 0xDEAD8203UL)
                return false
            }
            SipAbi.WriteU64(SharedBase + 0x100UL + (totalSpawned * 8UL), th)
            totalSpawned = totalSpawned + 1UL
            h = h + 1UL
        }

        while SipAbi.ReadU64(SharedBase + 0x08UL) < totalSpawned {
            let _ = SipAbi.ThreadYield()
        }

        var wIdx uint64 = 0UL
        let _ = SipAbi.WaitSetWait(0UL, 0UL, 0UL, SipAbi.WaitAny, quantum * 3UL, out wIdx)

        var p50 uint64 = 0UL
        var p99 uint64 = 0UL
        var avg uint64 = 0UL
        MeasureWakeupSamples(respEpA, quantum, out p50, out p99, out avg)

        var atk1 uint64 = 0UL
        var atk2 uint64 = 0UL
        var atk3 uint64 = 0UL
        if SipAbi.ThreadSpawn(0UL, workerRip, 0UL, WorkerMicroSleeper, out atk1) != 0L || SipAbi.ThreadSpawn(
            0UL,
            workerRip,
            0UL,
            WorkerPingPongA,
            out atk2
        ) != 0L ||
            SipAbi.ThreadSpawn(0UL, workerRip, 0UL, WorkerPingPongB, out atk3) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "wakeup_and_antigaming", 0xDEAD8204UL)
            return false
        }
        SipAbi.WriteU64(SharedBase + 0x100UL + (totalSpawned * 8UL), atk1)
        totalSpawned = totalSpawned + 1UL
        SipAbi.WriteU64(SharedBase + 0x100UL + (totalSpawned * 8UL), atk2)
        totalSpawned = totalSpawned + 1UL
        SipAbi.WriteU64(SharedBase + 0x100UL + (totalSpawned * 8UL), atk3)
        totalSpawned = totalSpawned + 1UL

        while SipAbi.ReadU64(SharedBase + 0x08UL) < totalSpawned {
            let _ = SipAbi.ThreadYield()
        }
        let _ = SipAbi.WaitSetWait(0UL, 0UL, 0UL, SipAbi.WaitAny, quantum * 3UL, out wIdx)

        var advP50 uint64 = 0UL
        var advP99 uint64 = 0UL
        var advAvg uint64 = 0UL
        MeasureWakeupSamples(respEpA, quantum, out advP50, out advP99, out advAvg)

        SipAbi.WriteU64(SharedBase + 0x48UL, 1UL)
        SipAbi.WriteU64(SharedBase + 0x00UL, 1UL)
        SipAbi.MemoryFence()
        let _ = SipAbi.RingSignal(respEpA)
        let _ = SipAbi.RingSignal(atkEpA)
        let _ = SipAbi.RingSignal(atkEpB)

        var j uint64 = 0UL
        while j < totalSpawned {
            let th = SipAbi.ReadU64(SharedBase + 0x100UL + (j * 8UL))
            let _ = SipAbi.WaitSetWait(0UL, th, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
            let _ = SipAbi.CapRevoke(th, 0UL)
            j = j + 1UL
        }

        let _ = SipAbi.CapRevoke(respEpA, 0UL)
        let _ = SipAbi.CapRevoke(respEpB, 0UL)
        let _ = SipAbi.CapRevoke(atkEpA, 0UL)
        let _ = SipAbi.CapRevoke(atkEpB, 0UL)
        let _ = SipAbi.CapRevoke(respRing, 1UL)
        let _ = SipAbi.CapRevoke(atkRing, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, sharedVmo, SharedBase, 0UL, 4096UL)
        let _ = SipAbi.VmoUnmap(0UL, samplesVmo, SamplesBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(sharedVmo, 1UL)
        let _ = SipAbi.CapRevoke(samplesVmo, 1UL)

        let leaked = KernelTelemetryClient.AuditLeakedSince(beforeFree)
        let maxAllowedP50 = quantum / 2UL
        let ok = p50 > 0UL && p50 < maxAllowedP50 && advP50 > 0UL && advP50 < maxAllowedP50 && leaked == 0UL
        KernelTelemetryClient.BeginEvent(
            StageName,
            "wakeup_and_antigaming",
            if ok {
                "pass"
            } else {
                "fail"
            }
        )
        KernelTelemetryClient.FieldDec("cpus", hogCount)
        KernelTelemetryClient.FieldDec("quantum_cycles", quantum)
        KernelTelemetryClient.FieldDec("p50_cycles", p50)
        KernelTelemetryClient.FieldDec("p99_cycles", p99)
        KernelTelemetryClient.FieldDec("avg_cycles", avg)
        KernelTelemetryClient.FieldDec("adv_p50_cycles", advP50)
        KernelTelemetryClient.FieldDec("adv_p99_cycles", advP99)
        KernelTelemetryClient.FieldDec("adv_avg_cycles", advAvg)
        KernelTelemetryClient.FieldDec("leaked", leaked)
        KernelTelemetryClient.EndEvent()
        if !ok {
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }
        return true
    }

    /// Collects SampleCount external RingSignal-to-WaitSetWait wakeup deltas and computes p50, p99, and average cycles.
    /// @param respEpA Sender channel endpoint connected to the blocked interactive responder.
    /// @param quantum Scheduler quantum duration in cycles used for spacing between pings.
    /// @param outP50 Receives the 50th percentile wakeup latency in cycles.
    /// @param outP99 Receives the 99th percentile wakeup latency in cycles.
    /// @param outAvg Receives the mean wakeup latency in cycles.
    private func MeasureWakeupSamples(
        respEpA uint64,
        quantum uint64,
        out outP50 uint64,
        out outP99 uint64,
        out outAvg uint64
    ) void {
        var wIdx uint64 = 0UL
        let spacing = if quantum > 8UL {
            quantum / 4UL
        } else {
            1000UL
        }
        var sum uint64 = 0UL
        var s uint64 = 0UL
        while s < SampleCount {
            let _ = SipAbi.WaitSetWait(0UL, 0UL, 0UL, SipAbi.WaitAny, spacing, out wIdx)
            let prevAck = SipAbi.ReadU64(SharedBase + 0x20UL)
            let sendTsc = SipAbi.ReadTsc()
            SipAbi.WriteU64(SharedBase + 0x18UL, sendTsc)
            SipAbi.MemoryFence()
            let _ = SipAbi.RingSignal(respEpA)
            while SipAbi.ReadU64(SharedBase + 0x20UL) == prevAck {
                SipAbi.SpinPause()
            }
            let wakeTsc = SipAbi.ReadU64(SharedBase + 0x28UL)
            let delta = if wakeTsc > sendTsc {
                wakeTsc - sendTsc
            } else {
                1UL
            }
            SipAbi.WriteU64(SamplesBase + (s * 8UL), delta)
            sum = sum + delta
            s = s + 1UL
        }

        var i uint64 = 1UL
        while i < SampleCount {
            let key = SipAbi.ReadU64(SamplesBase + (i * 8UL))
            var j = i
            while j > 0UL && SipAbi.ReadU64(SamplesBase + ((j - 1UL) * 8UL)) > key {
                SipAbi.WriteU64(SamplesBase + (j * 8UL), SipAbi.ReadU64(SamplesBase + ((j - 1UL) * 8UL)))
                j = j - 1UL
            }
            SipAbi.WriteU64(SamplesBase + (j * 8UL), key)
            i = i + 1UL
        }

        outP50 = SipAbi.ReadU64(SamplesBase + ((SampleCount / 2UL) * 8UL))
        outP99 = SipAbi.ReadU64(SamplesBase + ((SampleCount - 1UL) * 8UL))
        outAvg = sum / SampleCount
    }

    /// Verifies bounded same-core direct handoff fires during rapid IPC ping-pong while colluding pairs cannot starve innocent workers or responders.
    /// @param tscHz Calibrated architectural cycle counter frequency in Hz.
    /// @param cpuCount Online logical CPU count.
    /// @returns True when direct handoffs occurred, victim progress and responder p50 stayed healthy, and zero frames leaked.
    private func RunDirectHandoffStarvationGate(tscHz uint64, cpuCount uint64) bool {
        let _ = KernelTelemetryClient.RequestAudit()
        let beforeFree = KernelTelemetryClient.ReadSlot(50UL)
        let beforeHandoffs = KernelTelemetryClient.ReadDirectHandoffs()

        let rawQuantum = tscHz / 250UL
        let quantum = if rawQuantum >= 10000UL {
            rawQuantum
        } else {
            10000UL
        }
        let hogCount = if cpuCount >= 1UL && cpuCount <= 16UL {
            cpuCount
        } else {
            4UL
        }

        var sharedVmo uint64 = 0UL
        var samplesVmo uint64 = 0UL
        var respRing uint64 = 0UL
        var fastRing uint64 = 0UL
        var respEpA uint64 = 0UL
        var respEpB uint64 = 0UL
        var fastEpA uint64 = 0UL
        var fastEpB uint64 = 0UL
        var mapped uint64 = 0UL
        var setupOk = SipAbi.VmoCreate(4096UL, out sharedVmo) == 0L
        setupOk = setupOk && SipAbi.VmoCreate(4096UL, out samplesVmo) == 0L
        setupOk = setupOk && SipAbi.VmoCreate(4096UL, out respRing) == 0L
        setupOk = setupOk && SipAbi.VmoCreate(4096UL, out fastRing) == 0L
        setupOk = setupOk && SipAbi.VmoMap(
            0UL,
            sharedVmo,
            SharedBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) == 0L
        setupOk = setupOk && SipAbi.VmoMap(
            0UL,
            samplesVmo,
            SamplesBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) == 0L
        setupOk = setupOk && SipAbi.ChannelCreate(respRing, 16UL, out respEpA, out respEpB) == 0L
        setupOk = setupOk && SipAbi.ChannelCreate(fastRing, 16UL, out fastEpA, out fastEpB) == 0L
        if !setupOk {
            KernelTelemetryClient.FailAndHalt(StageName, "direct_handoff_starvation", 0xDEAD8301UL)
            return false
        }

        SipAbi.MemZero(SharedBase, 512UL)
        SipAbi.MemZero(SamplesBase, 4096UL)
        SipAbi.WriteU64(SharedBase + 0x10UL, respEpB)
        SipAbi.WriteU64(SharedBase + 0x40UL, quantum)
        SipAbi.WriteU64(SharedBase + 0x50UL, fastEpA)
        SipAbi.WriteU64(SharedBase + 0x58UL, fastEpB)
        SipAbi.MemoryFence()

        let workerRip = CheckPayloadBindings.GetQuotaWorkerStubAddr()
        var totalSpawned uint64 = 0UL
        var fastA uint64 = 0UL
        var fastB uint64 = 0UL
        if SipAbi.ThreadSpawn(0UL, workerRip, 0UL, WorkerFastPingPongB, out fastB) != 0L || SipAbi.ThreadSpawn(
            0UL,
            workerRip,
            0UL,
            WorkerFastPingPongA,
            out fastA
        ) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "direct_handoff_starvation", 0xDEAD8302UL)
            return false
        }
        SipAbi.WriteU64(SharedBase + 0x100UL + (totalSpawned * 8UL), fastB)
        totalSpawned = totalSpawned + 1UL
        SipAbi.WriteU64(SharedBase + 0x100UL + (totalSpawned * 8UL), fastA)
        totalSpawned = totalSpawned + 1UL

        while SipAbi.ReadU64(SharedBase + 0x08UL) < totalSpawned {
            let _ = SipAbi.ThreadYield()
        }
        var wIdx uint64 = 0UL
        let _ = SipAbi.WaitSetWait(0UL, 0UL, 0UL, SipAbi.WaitAny, quantum * 3UL, out wIdx)

        var respTh uint64 = 0UL
        var victimTh uint64 = 0UL
        if SipAbi.ThreadSpawn(0UL, workerRip, 0UL, WorkerResponder, out respTh) != 0L || SipAbi.ThreadSpawn(
            0UL,
            workerRip,
            0UL,
            WorkerVictim,
            out victimTh
        ) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "direct_handoff_starvation", 0xDEAD8303UL)
            return false
        }
        SipAbi.WriteU64(SharedBase + 0x100UL + (totalSpawned * 8UL), respTh)
        totalSpawned = totalSpawned + 1UL
        SipAbi.WriteU64(SharedBase + 0x100UL + (totalSpawned * 8UL), victimTh)
        totalSpawned = totalSpawned + 1UL

        var h uint64 = 0UL
        while h < hogCount {
            var hogTh uint64 = 0UL
            if SipAbi.ThreadSpawn(0UL, workerRip, 0UL, WorkerCpuHog, out hogTh) != 0L {
                KernelTelemetryClient.FailAndHalt(StageName, "direct_handoff_starvation", 0xDEAD8304UL)
                return false
            }
            SipAbi.WriteU64(SharedBase + 0x100UL + (totalSpawned * 8UL), hogTh)
            totalSpawned = totalSpawned + 1UL
            h = h + 1UL
        }

        while SipAbi.ReadU64(SharedBase + 0x08UL) < totalSpawned {
            let _ = SipAbi.ThreadYield()
        }
        let _ = SipAbi.WaitSetWait(0UL, 0UL, 0UL, SipAbi.WaitAny, quantum * 2UL, out wIdx)
        SipAbi.WriteU64(SharedBase + 0x70UL, 0UL)
        SipAbi.MemoryFence()

        var starvP50 uint64 = 0UL
        var starvP99 uint64 = 0UL
        var starvAvg uint64 = 0UL
        MeasureWakeupSamples(respEpA, quantum, out starvP50, out starvP99, out starvAvg)
        let victimIters = SipAbi.ReadU64(SharedBase + 0x70UL)
        let fastRounds = SipAbi.ReadU64(SharedBase + 0x60UL)

        SipAbi.WriteU64(SharedBase + 0x48UL, 1UL)
        SipAbi.WriteU64(SharedBase + 0x00UL, 1UL)
        SipAbi.MemoryFence()
        let _ = SipAbi.RingSignal(respEpA)
        let _ = SipAbi.RingSignal(fastEpA)
        let _ = SipAbi.RingSignal(fastEpB)

        var j uint64 = 0UL
        while j < totalSpawned {
            let th = SipAbi.ReadU64(SharedBase + 0x100UL + (j * 8UL))
            let _ = SipAbi.WaitSetWait(0UL, th, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
            let _ = SipAbi.CapRevoke(th, 0UL)
            j = j + 1UL
        }

        let _ = SipAbi.CapRevoke(respEpA, 0UL)
        let _ = SipAbi.CapRevoke(respEpB, 0UL)
        let _ = SipAbi.CapRevoke(fastEpA, 0UL)
        let _ = SipAbi.CapRevoke(fastEpB, 0UL)
        let _ = SipAbi.CapRevoke(respRing, 1UL)
        let _ = SipAbi.CapRevoke(fastRing, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, sharedVmo, SharedBase, 0UL, 4096UL)
        let _ = SipAbi.VmoUnmap(0UL, samplesVmo, SamplesBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(sharedVmo, 1UL)
        let _ = SipAbi.CapRevoke(samplesVmo, 1UL)

        let leaked = KernelTelemetryClient.AuditLeakedSince(beforeFree)
        let afterHandoffs = KernelTelemetryClient.ReadDirectHandoffs()
        let handoffDelta = if afterHandoffs >= beforeHandoffs {
            afterHandoffs - beforeHandoffs
        } else {
            0UL
        }
        let maxAllowedP50 = quantum / 2UL
        let ok = handoffDelta > 0UL &&
            fastRounds > 0UL &&
            victimIters >= 16UL &&
            starvP50 > 0UL &&
            starvP50 < maxAllowedP50 &&
            leaked == 0UL
        KernelTelemetryClient.BeginEvent(
            StageName,
            "direct_handoff_starvation",
            if ok {
                "pass"
            } else {
                "fail"
            }
        )
        KernelTelemetryClient.FieldDec("handoffs", handoffDelta)
        KernelTelemetryClient.FieldDec("fast_rounds", fastRounds)
        KernelTelemetryClient.FieldDec("victim_iters", victimIters)
        KernelTelemetryClient.FieldDec("p50_cycles", starvP50)
        KernelTelemetryClient.FieldDec("p99_cycles", starvP99)
        KernelTelemetryClient.FieldDec("leaked", leaked)
        KernelTelemetryClient.EndEvent()
        if !ok {
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }
        return true
    }
}
