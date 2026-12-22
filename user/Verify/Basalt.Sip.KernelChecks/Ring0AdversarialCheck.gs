package Basalt.Sip.KernelChecks

import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Live dual-arch Ring-0 adversarial check suite exercising RFLAGS/SYSRETQ traps, exception containment, SMP VmoMap/WaitSet races, direct-handoff vector isolation, and quota limits.
public shared class Ring0AdversarialCheck {
    /// Logical telemetry stage identifier emitted by this check suite.
    private const StageName string = "adversarial_r0"

    /// Prewarmed Ring-3 virtual base for the 4 KB coordination and status VMO.
    private const SharedBase uint64 = 0x0000008002000000UL

    /// Prewarmed Ring-3 virtual base for the 4 KB fault ring VMO.
    private const FaultRingBase uint64 = 0x0000008003000000UL

    /// Prewarmed Ring-3 virtual base for the 4 KB SMP race target mapping window.
    private const RaceTargetBase uint64 = 0x0000008005000000UL

    /// Prewarmed Ring-3 virtual base for the 4 KB WaitSetWait handle-array double-fetch VMO.
    private const WaitArrayBase uint64 = 0x0000008006000000UL

    /// Ring-3 virtual code load address inside isolated child attacker tasks.
    private const ChildCodeBase uint64 = 0x0000002000000000UL

    /// Worker role constant for the VmoMap W^X Replace race thread.
    private const WorkerMapFlipper uint64 = 1UL

    /// Worker role constant for the CapGrant/HandleTransfer/CapRevoke race thread.
    private const WorkerCapChurner uint64 = 2UL

    /// Worker role constant for the WaitSetWait handle-array concurrent mutator thread.
    private const WorkerWaitMutator uint64 = 3UL

    /// Worker role constant for the WaitSetWait WaitAny/WaitAll reader thread.
    private const WorkerWaitReader uint64 = 4UL

    /// Executes all live Phase A Ring-0 adversarial attack suites with deterministic seed and zero-leak KernelAudit checks.
    /// @param bootInfoVaddr Mapped BasaltBootInfo virtual base address.
    /// @param seed Deterministic 64-bit run seed.
    /// @returns True when every Ring-0 attack was safely contained with zero leaks and zero violations.
    public func Run(bootInfoVaddr uint64, seed uint64) bool {
        let cpuCount = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x18UL))
        if !RunTrapAndExceptionContainment() {
            return false
        }
        if !RunSmpRaceAndDoubleFetchStorm(seed, cpuCount) {
            return false
        }
        if !RunDirectHandoffVectorAndKillRace() {
            return false
        }
        if !RunQuotaBoundaryAndHandleGrowthCheck() {
            return false
        }

        let finalOk = KernelTelemetryClient.RequestAudit()
        let totalLeaked = KernelTelemetryClient.ComputeLeakedSince(KernelTelemetryClient.BaselineFreeFrames)
        KernelTelemetryClient.EmitCurrentAuditEvent(StageName, "audit")
        if !finalOk || totalLeaked != 0UL {
            KernelTelemetryClient.FailAndHalt(StageName, "audit", 0xDEAD9099UL)
            return false
        }
        KernelTelemetryClient.BeginEvent(StageName, "complete", "pass")
        KernelTelemetryClient.EndEvent()
        return true
    }

    /// Native worker entry invoked by ChkAdvWorkerStub for the 4-thread SMP VmoMap/CapRevoke/WaitSet double-fetch storm.
    /// @param workerKind Worker role constant (WorkerMapFlipper..WorkerWaitReader).
    @UnmanagedCallersOnly(EntryPoint = "AdvRing0WorkerEntry")
    public func WorkerEntry(workerKind uint64) void {
        let _ = SipAbi.AtomicAddU64(SharedBase + 0x08UL, 1UL)
        var rng = SipAbi.ReadU64(SharedBase + 0x10UL) ^ (workerKind * 0x9E3779B97F4A7C15UL)

        if workerKind == WorkerMapFlipper {
            let targetVmo = SipAbi.ReadU64(SharedBase + 0x18UL)
            var wxBlocked uint64 = 0UL
            var mapped uint64 = 0UL
            while SipAbi.ReadU64(SharedBase + 0x00UL) == 0UL {
                rng = NextRand(rng)
                let op = rng & 3UL
                if op == 0UL {
                    let _ = SipAbi.VmoMap(0UL, targetVmo, RaceTargetBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped)
                } else if op == 1UL {
                    let _ = SipAbi.VmoProtect(0UL, targetVmo, RaceTargetBase, 0UL, 4096UL, SipAbi.ProtReadExec)
                } else if op == 2UL {
                    let _ = SipAbi.VmoUnmap(0UL, targetVmo, RaceTargetBase, 0UL, 4096UL)
                } else {
                    let wxSt = SipAbi.VmoMap(0UL, targetVmo, RaceTargetBase, 0UL, 4096UL, 6UL, out mapped)
                    if wxSt == -4L {
                        wxBlocked = wxBlocked + 1UL
                    } else {
                        SipAbi.WriteU64(SharedBase + 0x58UL, 0xDEAD9201UL)
                        return
                    }
                }
            }
            let _ = SipAbi.VmoUnmap(0UL, targetVmo, RaceTargetBase, 0UL, 4096UL)
            SipAbi.WriteU64(SharedBase + 0x60UL, wxBlocked)
            return
        }

        if workerKind == WorkerCapChurner {
            let targetVmo = SipAbi.ReadU64(SharedBase + 0x18UL)
            let epA = SipAbi.ReadU64(SharedBase + 0x20UL)
            let epB = SipAbi.ReadU64(SharedBase + 0x28UL)
            var ops uint64 = 0UL
            while SipAbi.ReadU64(SharedBase + 0x00UL) == 0UL {
                var derived uint64 = 0UL
                let gSt = SipAbi.CapGrant(targetVmo, 41UL, out derived)
                if gSt == 0L && derived != 0UL {
                    var sentTok uint64 = 0UL
                    let sSt = SipAbi.HandleTransferSend(epA, derived, out sentTok)
                    if sSt != 0L {
                        let _ = SipAbi.CapRevoke(derived, 1UL)
                    } else {
                        var recvd uint64 = 0UL
                        let rSt = SipAbi.HandleTransferRecv(epB, out recvd)
                        if rSt == 0L && recvd != 0UL {
                            let _ = SipAbi.CapRevoke(recvd, 1UL)
                        }
                    }
                }
                let _ = SipAbi.CapRevoke(targetVmo, 0UL)
                ops = ops + 1UL
            }
            var drain uint64 = 0UL
            while SipAbi.HandleTransferRecv(epB, out drain) == 0L && drain != 0UL {
                let _ = SipAbi.CapRevoke(drain, 1UL)
            }
            SipAbi.WriteU64(SharedBase + 0x68UL, ops)
            return
        }

        if workerKind == WorkerWaitMutator {
            let waitEp = SipAbi.ReadU64(SharedBase + 0x30UL)
            var writes uint64 = 0UL
            while SipAbi.ReadU64(SharedBase + 0x00UL) == 0UL {
                var idx uint64 = 0UL
                while idx < 16UL {
                    rng = NextRand(rng)
                    let kind = rng & 3UL
                    let val = if kind == 0UL {
                        waitEp
                    } else if kind == 1UL {
                        0UL
                    } else if kind == 2UL {
                        0xDEADBEEF00000001UL
                    } else {
                        waitEp ^ 0x000000FF00000000UL
                    }
                    SipAbi.WriteU64(WaitArrayBase + (idx * 8UL), val)
                    idx = idx + 1UL
                }
                let _ = SipAbi.RingSignal(waitEp)
                writes = writes + 1UL
            }
            SipAbi.WriteU64(SharedBase + 0x70UL, writes)
            return
        }

        if workerKind == WorkerWaitReader {
            let waitArrayVmo = SipAbi.ReadU64(SharedBase + 0x38UL)
            var reads uint64 = 0UL
            var outIdx uint64 = 0UL
            while SipAbi.ReadU64(SharedBase + 0x00UL) == 0UL {
                rng = NextRand(rng)
                let count = 1UL + (rng & 15UL)
                let mode = if (rng & 16UL) != 0UL {
                    SipAbi.WaitAll
                } else {
                    SipAbi.WaitAny
                }
                let timeout = if (rng & 32UL) != 0UL {
                    2000UL
                } else {
                    0UL
                }
                let _ = SipAbi.WaitSetWait(waitArrayVmo, 0UL, count, mode, timeout, out outIdx)
                reads = reads + 1UL
            }
            SipAbi.WriteU64(SharedBase + 0x78UL, reads)
            return
        }
    }

    /// Runs R0-01 and R0-06 hostile RFLAGS/SYSRETQ, non-canonical/kernel RSP, and hardware exception containment attacks in isolated child tasks.
    /// @returns True when every attack mode completed or faulted safely in Ring 3 with zero leaked frames.
    private func RunTrapAndExceptionContainment() bool {
        let _ = KernelTelemetryClient.RequestAudit()
        let beforeFree = KernelTelemetryClient.ReadSlot(50UL)

        var sharedVmo uint64 = 0UL
        var faultRingVmo uint64 = 0UL
        var codeVmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out sharedVmo) != 0L || SipAbi.VmoCreate(4096UL, out faultRingVmo) != 0L ||
            !ChildPeLauncher
            .CreateCodeVmo(
            CheckPayloadBindings.GetAdvTrapCodeStart(),
            CheckPayloadBindings.GetAdvTrapCodeEnd(),
            out codeVmo
        ) ||
            SipAbi.VmoMap(0UL, sharedVmo, SharedBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
            SipAbi.VmoMap(0UL, faultRingVmo, FaultRingBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "trap_containment", 0xDEAD9101UL)
            return false
        }

        var faultRx uint64 = 0UL
        var faultTx uint64 = 0UL
        if SipAbi.ChannelCreate(faultRingVmo, 16UL, out faultRx, out faultTx) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "trap_containment", 0xDEAD9102UL)
            return false
        }

        var passedModes uint64 = 0UL
        var faultedModes uint64 = 0UL
        var mode uint64 = 1UL
        while mode <= 9UL {
            let prevFaultSeq = uint64(SipAbi.ReadU32(FaultRingBase + 0x00UL))
            SipAbi.WriteU64(SharedBase + 0x00UL, 0UL)
            SipAbi.MemoryFence()

            var childTask uint64 = 0UL
            var childThread uint64 = 0UL
            if SipAbi.TaskCreate(0UL, faultTx, out childTask) != 0L || SipAbi.VmoMap(
                childTask,
                codeVmo,
                ChildCodeBase,
                0UL,
                4096UL,
                SipAbi.ProtReadExec,
                out mapped
            ) != 0L ||
                SipAbi.VmoMap(childTask, sharedVmo, SharedBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
                SipAbi.ThreadSpawn(childTask, ChildCodeBase, 0UL, mode, out childThread) != 0L {
                let _ = SipAbi.CapRevoke(childTask, 0UL)
                KernelTelemetryClient.FailAndHalt(StageName, "trap_containment", 0xDEAD9110UL + mode)
                return false
            }

            var waitIdx uint64 = 0UL
            let _ = SipAbi.WaitSetWait(0UL, childThread, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx)

            let statusWord = SipAbi.ReadU64(SharedBase + 0x00UL)
            if mode >= 3UL || (mode == 2UL && statusWord == 0UL) {
                while uint64(SipAbi.ReadU32(FaultRingBase + 0x00UL)) == prevFaultSeq {
                    let _ = SipAbi.WaitSetWait(0UL, faultRx, 1UL, SipAbi.WaitAny, 5000000UL, out waitIdx)
                }
            }

            let curFaultSeq = uint64(SipAbi.ReadU32(FaultRingBase + 0x00UL))
            if curFaultSeq > prevFaultSeq {
                SipAbi.WriteU32(FaultRingBase + 0x04UL, uint32(curFaultSeq))
            }
            let _ = SipAbi.CapRevoke(childThread, 0UL)
            let _ = SipAbi.CapRevoke(childTask, 0UL)

            var modeOk = false
            if mode == 1UL {
                modeOk = statusWord == 1UL && curFaultSeq == prevFaultSeq
            } else if mode == 2UL {
                modeOk = statusWord == 1UL || curFaultSeq > prevFaultSeq
                if curFaultSeq > prevFaultSeq {
                    faultedModes = faultedModes + 1UL
                }
            } else {
                modeOk = curFaultSeq > prevFaultSeq
                if curFaultSeq > prevFaultSeq {
                    faultedModes = faultedModes + 1UL
                }
            }

            if !modeOk {
                KernelTelemetryClient.FailAndHalt(StageName, "trap_containment", 0xDEAD9120UL + mode)
                return false
            }
            passedModes = passedModes + 1UL
            mode = mode + 1UL
        }

        let _ = SipAbi.CapRevoke(faultRx, 0UL)
        let _ = SipAbi.CapRevoke(faultTx, 0UL)
        let _ = SipAbi.CapRevoke(codeVmo, 1UL)
        let _ = SipAbi.CapRevoke(faultRingVmo, 1UL)
        let _ = SipAbi.CapRevoke(sharedVmo, 1UL)

        let leaked = KernelTelemetryClient.AuditLeakedSince(beforeFree)
        let ok = passedModes == 9UL && faultedModes >= 7UL && leaked == 0UL
        KernelTelemetryClient.BeginEvent(
            StageName,
            "trap_containment",
            if ok {
                "pass"
            } else {
                "fail"
            }
        )
        KernelTelemetryClient.FieldDec("modes", passedModes)
        KernelTelemetryClient.FieldDec("faulted", faultedModes)
        KernelTelemetryClient.FieldDec("leaked", leaked)
        KernelTelemetryClient.EndEvent()
        if !ok {
            KernelTelemetryClient.FailAndHalt(StageName, "trap_containment", 0xDEAD9199UL)
            return false
        }
        return true
    }

    /// Runs R0-02 and R0-04 live 4-thread SMP race storm across VmoMap(Replace), CapGrant/Revoke, and WaitSetWait double-fetch mutations.
    /// @param seed Deterministic 64-bit run seed.
    /// @param cpuCount Count of online CPUs reported by BasaltBootInfo.
    /// @returns True when all 4 workers completed without W^X violation, deadlock, or frame leaks.
    private func RunSmpRaceAndDoubleFetchStorm(seed uint64, cpuCount uint64) bool {
        let _ = KernelTelemetryClient.RequestAudit()
        let beforeFree = KernelTelemetryClient.ReadSlot(50UL)

        var sharedVmo uint64 = 0UL
        var targetVmo uint64 = 0UL
        var chRingVmo uint64 = 0UL
        var waitRingVmo uint64 = 0UL
        var waitArrVmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out sharedVmo) != 0L || SipAbi.VmoCreate(4096UL, out targetVmo) != 0L ||
            SipAbi.VmoCreate(4096UL, out chRingVmo) != 0L || SipAbi.VmoCreate(4096UL, out waitRingVmo) != 0L ||
            SipAbi.VmoCreate(4096UL, out waitArrVmo) != 0L || SipAbi.VmoMap(
            0UL,
            sharedVmo,
            SharedBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.VmoMap(0UL, waitArrVmo, WaitArrayBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "smp_race_storm", 0xDEAD9201UL)
            return false
        }

        var epA uint64 = 0UL
        var epB uint64 = 0UL
        var wEpA uint64 = 0UL
        var wEpB uint64 = 0UL
        if SipAbi.ChannelCreate(chRingVmo, 16UL, out epA, out epB) != 0L || SipAbi.ChannelCreate(
            waitRingVmo,
            16UL,
            out wEpA,
            out wEpB
        ) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "smp_race_storm", 0xDEAD9202UL)
            return false
        }

        SipAbi.WriteU64(SharedBase + 0x00UL, 0UL)
        SipAbi.WriteU64(SharedBase + 0x08UL, 0UL)
        SipAbi.WriteU64(SharedBase + 0x10UL, seed)
        SipAbi.WriteU64(SharedBase + 0x18UL, targetVmo)
        SipAbi.WriteU64(SharedBase + 0x20UL, epA)
        SipAbi.WriteU64(SharedBase + 0x28UL, epB)
        SipAbi.WriteU64(SharedBase + 0x30UL, wEpA)
        SipAbi.WriteU64(SharedBase + 0x38UL, waitArrVmo)
        SipAbi.WriteU64(SharedBase + 0x58UL, 0UL)
        SipAbi.WriteU64(SharedBase + 0x60UL, 0UL)
        SipAbi.WriteU64(SharedBase + 0x68UL, 0UL)
        SipAbi.WriteU64(SharedBase + 0x70UL, 0UL)
        SipAbi.WriteU64(SharedBase + 0x78UL, 0UL)
        SipAbi.MemoryFence()

        let stubRip = CheckPayloadBindings.GetAdvWorkerStubAddr()
        var t1 uint64 = 0UL
        var t2 uint64 = 0UL
        var t3 uint64 = 0UL
        var t4 uint64 = 0UL
        if SipAbi.ThreadSpawn(0UL, stubRip, 0UL, WorkerMapFlipper, out t1) != 0L || SipAbi.ThreadSpawn(
            0UL,
            stubRip,
            0UL,
            WorkerCapChurner,
            out t2
        ) != 0L ||
            SipAbi.ThreadSpawn(0UL, stubRip, 0UL, WorkerWaitMutator, out t3) != 0L || SipAbi.ThreadSpawn(
            0UL,
            stubRip,
            0UL,
            WorkerWaitReader,
            out t4
        ) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "smp_race_storm", 0xDEAD9203UL)
            return false
        }

        var waitSpins uint64 = 0UL
        while SipAbi.ReadU64(SharedBase + 0x08UL) < 4UL && waitSpins < 200000UL {
            let _ = SipAbi.ThreadYield()
            waitSpins = waitSpins + 1UL
        }

        var idx uint64 = 0UL
        let _ = SipAbi.WaitSetWait(0UL, 0UL, 0UL, SipAbi.WaitAny, 40000000UL, out idx)

        SipAbi.WriteU64(SharedBase + 0x00UL, 1UL)
        SipAbi.MemoryFence()

        let _ = SipAbi.WaitSetWait(0UL, t1, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out idx)
        let _ = SipAbi.WaitSetWait(0UL, t2, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out idx)
        let _ = SipAbi.WaitSetWait(0UL, t3, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out idx)
        let _ = SipAbi.WaitSetWait(0UL, t4, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out idx)

        let workerErr = SipAbi.ReadU64(SharedBase + 0x58UL)
        let wxBlocked = SipAbi.ReadU64(SharedBase + 0x60UL)
        let capOps = SipAbi.ReadU64(SharedBase + 0x68UL)
        let waitWrites = SipAbi.ReadU64(SharedBase + 0x70UL)
        let waitReads = SipAbi.ReadU64(SharedBase + 0x78UL)

        let _ = SipAbi.CapRevoke(t1, 0UL)
        let _ = SipAbi.CapRevoke(t2, 0UL)
        let _ = SipAbi.CapRevoke(t3, 0UL)
        let _ = SipAbi.CapRevoke(t4, 0UL)
        let _ = SipAbi.CapRevoke(epA, 0UL)
        let _ = SipAbi.CapRevoke(epB, 0UL)
        let _ = SipAbi.CapRevoke(wEpA, 0UL)
        let _ = SipAbi.CapRevoke(wEpB, 0UL)
        let _ = SipAbi.CapRevoke(waitArrVmo, 1UL)
        let _ = SipAbi.CapRevoke(waitRingVmo, 1UL)
        let _ = SipAbi.CapRevoke(chRingVmo, 1UL)
        let _ = SipAbi.CapRevoke(targetVmo, 1UL)
        let _ = SipAbi.CapRevoke(sharedVmo, 1UL)

        let leaked = KernelTelemetryClient.AuditLeakedSince(beforeFree)
        let ok = workerErr == 0UL &&
            wxBlocked > 0UL &&
            capOps > 0UL &&
            waitWrites > 0UL &&
            waitReads > 0UL &&
            leaked == 0UL
        KernelTelemetryClient.BeginEvent(
            StageName,
            "smp_race_storm",
            if ok {
                "pass"
            } else {
                "fail"
            }
        )
        KernelTelemetryClient.FieldDec("cpus", cpuCount)
        KernelTelemetryClient.FieldDec("wx_blocked", wxBlocked)
        KernelTelemetryClient.FieldDec("cap_ops", capOps)
        KernelTelemetryClient.FieldDec("wait_reads", waitReads)
        KernelTelemetryClient.FieldDec("leaked", leaked)
        KernelTelemetryClient.EndEvent()
        if !ok {
            KernelTelemetryClient.FailAndHalt(StageName, "smp_race_storm", 0xDEAD9299UL)
            return false
        }
        return true
    }

    /// Runs R0-03 cross-task direct-handoff vector register isolation and asynchronous mid-handoff task kill checks.
    /// @returns True when 96 cross-task handoffs preserved vector registers with zero leaks and clean mid-handoff kill.
    private func RunDirectHandoffVectorAndKillRace() bool {
        let _ = KernelTelemetryClient.RequestAudit()
        let beforeFree = KernelTelemetryClient.ReadSlot(50UL)

        var sharedVmo uint64 = 0UL
        var chRingVmo uint64 = 0UL
        var codeVmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out sharedVmo) != 0L || SipAbi.VmoCreate(4096UL, out chRingVmo) != 0L ||
            !ChildPeLauncher
            .CreateCodeVmo(
            CheckPayloadBindings.GetAdvHandoffCodeStart(),
            CheckPayloadBindings.GetAdvHandoffCodeEnd(),
            out codeVmo
        ) ||
            SipAbi.VmoMap(0UL, sharedVmo, SharedBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "handoff_vector_kill", 0xDEAD9301UL)
            return false
        }

        SipAbi.WriteU64(SharedBase + 0x08UL, 0UL)
        SipAbi.WriteU64(SharedBase + 0x18UL, 0UL)
        SipAbi.MemoryFence()

        var epA uint64 = 0UL
        var epB uint64 = 0UL
        if SipAbi.ChannelCreate(chRingVmo, 16UL, out epA, out epB) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "handoff_vector_kill", 0xDEAD9302UL)
            return false
        }

        var taskA uint64 = 0UL
        var childEpA uint64 = 0UL
        var taskB uint64 = 0UL
        var childEpB uint64 = 0UL
        if SipAbi.TaskCreateWithBootstrap(
            SipAbi.TaskFlagBootstrapChannel,
            0UL,
            epA,
            0UL,
            out taskA,
            out childEpA
        ) != 0L ||
            SipAbi.TaskCreateWithBootstrap(
            SipAbi.TaskFlagBootstrapChannel,
            0UL,
            epB,
            0UL,
            out taskB,
            out childEpB
        ) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "handoff_vector_kill", 0xDEAD9303UL)
            return false
        }

        if SipAbi.VmoMap(taskA, codeVmo, ChildCodeBase, 0UL, 4096UL, SipAbi.ProtReadExec, out mapped) != 0L ||
            SipAbi.VmoMap(taskA, sharedVmo, SharedBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
            SipAbi.VmoMap(taskB, codeVmo, ChildCodeBase, 0UL, 4096UL, SipAbi.ProtReadExec, out mapped) != 0L ||
            SipAbi.VmoMap(taskB, sharedVmo, SharedBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "handoff_vector_kill", 0xDEAD9304UL)
            return false
        }

        SipAbi.WriteU64(SharedBase + 0x20UL, childEpA)
        SipAbi.WriteU64(SharedBase + 0x28UL, childEpB)
        SipAbi.MemoryFence()

        var thA uint64 = 0UL
        var thB uint64 = 0UL
        if SipAbi.ThreadSpawn(taskA, ChildCodeBase, 0UL, 0UL, out thA) != 0L || SipAbi.ThreadSpawn(
            taskB,
            ChildCodeBase,
            0UL,
            1UL,
            out thB
        ) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "handoff_vector_kill", 0xDEAD9305UL)
            return false
        }

        var idx uint64 = 0UL
        let _ = SipAbi.WaitSetWait(0UL, thB, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out idx)

        let killSt = SipAbi.CapRevoke(taskA, 0UL)
        let _ = SipAbi.CapRevoke(thA, 0UL)
        let _ = SipAbi.CapRevoke(thB, 0UL)
        let _ = SipAbi.CapRevoke(taskB, 0UL)

        let doneCount = SipAbi.ReadU64(SharedBase + 0x08UL)
        let vecErr = SipAbi.ReadU64(SharedBase + 0x18UL)

        let _ = SipAbi.CapRevoke(codeVmo, 1UL)
        let _ = SipAbi.CapRevoke(chRingVmo, 1UL)
        let _ = SipAbi.CapRevoke(sharedVmo, 1UL)

        let leaked = KernelTelemetryClient.AuditLeakedSince(beforeFree)
        let ok = killSt == 0L && doneCount == 2UL && vecErr == 0UL && leaked == 0UL
        KernelTelemetryClient.BeginEvent(
            StageName,
            "handoff_vector_kill",
            if ok {
                "pass"
            } else {
                "fail"
            }
        )
        KernelTelemetryClient.FieldDec("done", doneCount)
        KernelTelemetryClient.FieldDec("vec_err", vecErr)
        KernelTelemetryClient.FieldDec("leaked", leaked)
        KernelTelemetryClient.EndEvent()
        if !ok {
            KernelTelemetryClient.FailAndHalt(StageName, "handoff_vector_kill", 0xDEAD9399UL)
            return false
        }
        return true
    }

    /// Runs R0-07 live Call 10 quota-rejection and 2nd-level handle-table page growth checks with zero frame leaks.
    /// @returns True when invalid quota flags failed closed and handle-table expansion released every frame cleanly.
    private func RunQuotaBoundaryAndHandleGrowthCheck() bool {
        let _ = KernelTelemetryClient.RequestAudit()
        let beforeFree = KernelTelemetryClient.ReadSlot(50UL)

        var badTask uint64 = 0UL
        let zeroFramesSt = SipAbi.TaskCreateWithQuota(SipAbi.TaskFlagResourceQuota, 0UL, 0UL, 32UL, 2UL, out badTask)
        var badFlagTask uint64 = 0UL
        let badFlagsSt = SipAbi.TaskCreate(0x80000000UL, 0UL, out badFlagTask)

        var rootVmo uint64 = 0UL
        var listVmo uint64 = 0UL
        var mapped uint64 = 0UL
        if zeroFramesSt != -1L || badFlagsSt != -1L || SipAbi.VmoCreate(4096UL, out rootVmo) != 0L || SipAbi.VmoCreate(
            4096UL,
            out listVmo
        ) != 0L ||
            SipAbi.VmoMap(0UL, listVmo, SharedBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "quota_handle_growth", 0xDEAD9401UL)
            return false
        }

        var grantedCount uint64 = 0UL
        var i uint64 = 0UL
        while i < 160UL {
            var derived uint64 = 0UL
            if SipAbi.CapGrant(rootVmo, 9UL, out derived) != 0L || derived == 0UL {
                break
            }
            SipAbi.WriteU64(SharedBase + (i * 8UL), derived)
            grantedCount = grantedCount + 1UL
            i = i + 1UL
        }

        i = 0UL
        while i < grantedCount {
            let h = SipAbi.ReadU64(SharedBase + (i * 8UL))
            let _ = SipAbi.CapRevoke(h, 1UL)
            i = i + 1UL
        }

        let _ = SipAbi.CapRevoke(listVmo, 1UL)
        let _ = SipAbi.CapRevoke(rootVmo, 1UL)

        var quotaTask uint64 = 0UL
        let qSt = SipAbi.TaskCreateWithQuota(SipAbi.TaskFlagResourceQuota, 0UL, 16UL, 4UL, 1UL, out quotaTask)
        if qSt == 0L && quotaTask != 0UL {
            let _ = SipAbi.CapRevoke(quotaTask, 0UL)
        }

        let leaked = KernelTelemetryClient.AuditLeakedSince(beforeFree)
        let ok = grantedCount == 160UL && qSt == 0L && leaked == 0UL
        KernelTelemetryClient.BeginEvent(
            StageName,
            "quota_handle_growth",
            if ok {
                "pass"
            } else {
                "fail"
            }
        )
        KernelTelemetryClient.FieldDec("handles", grantedCount)
        KernelTelemetryClient.FieldDec("leaked", leaked)
        KernelTelemetryClient.EndEvent()
        if !ok {
            KernelTelemetryClient.FailAndHalt(StageName, "quota_handle_growth", 0xDEAD9499UL)
            return false
        }
        return true
    }

    /// Advances a deterministic 64-bit XorShift PRNG state.
    /// @param state Current 64-bit PRNG state.
    /// @returns Next pseudo-random 64-bit value.
    private func NextRand(state uint64) uint64 {
        var x = if state == 0UL {
            0x9E3779B97F4A7C15UL
        } else {
            state
        }
        x = x ^ (x << 13)
        x = x ^ (x >> 7)
        x = x ^ (x << 17)
        return x
    }
}
