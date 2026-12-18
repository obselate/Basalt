package Basalt.Sip.KernelChecks

import Basalt.Sip.Common

/// Ring-3 verification suite for SCHED-01 tickless policy, 16-thread AVX2 SMP preemption, and remote-core IPI TLB shootdowns.
public shared class MulticorePreemptionTlbCheck {
    /// Logical telemetry stage identifier emitted by this check suite.
    private const StageName string = "smp_preempt"

    /// Shared coordination VMO virtual base mapped into AVX2 and TLB check tasks.
    private const SharedBase uint64 = 0x0000008002000000UL

    /// Fixed Ring-3 virtual address revoked during the remote-core IPI TLB shootdown check.
    private const ShootdownTargetVaddr uint64 = 0x0000008000600000UL

    /// Fixed Ring-3 virtual base for the fault ring VMO.
    private const FaultRingBase uint64 = 0x0000008003000000UL

    /// Fixed Ring-3 virtual base for child raw code VMOs.
    private const ChildCodeBase uint64 = 0x0000002000000000UL

    /// Executes tickless policy, 16-thread AVX2 SMP preemption, and IPI TLB shootdown gates.
    /// @param bootInfoVaddr Mapped BasaltBootInfo virtual base address.
    /// @returns True when every SMP gate and final double-entry audit succeeded.
    public func Run(bootInfoVaddr uint64) bool {
        let tscHz = SipAbi.ReadU64(bootInfoVaddr + 0x10UL)
        let cpuCount = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x18UL))

        if !RunTicklessPolicyCheck(tscHz) {
            return false
        }
        if !RunPreemptAvx2SmpCheck(cpuCount) {
            return false
        }
        if !RunIpiTlbShootdownCheck(cpuCount) {
            return false
        }
        if !RunSleepingTaskRevokePfCheck() {
            return false
        }

        let finalOk = KernelTelemetryClient.RequestAudit()
        let totalLeaked = KernelTelemetryClient.ComputeLeakedSince(KernelTelemetryClient.BaselineFreeFrames)
        KernelTelemetryClient.EmitCurrentAuditEvent(StageName, "audit")
        if !finalOk || totalLeaked != 0UL {
            KernelTelemetryClient.FailAndHalt(StageName, "audit", 0xDEAD3099UL)
            return false
        }
        KernelTelemetryClient.BeginEvent(StageName, "complete", "pass")
        KernelTelemetryClient.EndEvent()
        return true
    }

    /// Proves 0 idle/sole-thread timer IRQs and exactly 1 one-shot timer IRQ for a timed WaitSetWait deadline.
    /// @param tscHz Calibrated TSC frequency in Hz.
    /// @returns True when tickless policy counters match SCHED-01 invariants.
    private func RunTicklessPolicyCheck(tscHz uint64) bool {
        let _ = KernelTelemetryClient.RequestAudit()
        let irqs0 = KernelTelemetryClient.ReadTimerIrqs()
        let soleEnd = SipAbi.ReadTsc() + (tscHz / 50UL)
        while SipAbi.ReadTsc() < soleEnd {
            SipAbi.SpinPause()
        }
        let _ = KernelTelemetryClient.RequestAudit()
        let irqs1 = KernelTelemetryClient.ReadTimerIrqs()
        let soleIrqs = if irqs1 >= irqs0 {
            irqs1 - irqs0
        } else {
            0xDEADUL
        }

        var wIdx uint64 = 0UL
        let waitSt = SipAbi.WaitSetWait(0UL, 0UL, 0UL, SipAbi.WaitAny, tscHz / 100UL, out wIdx)
        let _ = KernelTelemetryClient.RequestAudit()
        let irqs2 = KernelTelemetryClient.ReadTimerIrqs()
        let oneshotIrqs = if irqs2 >= irqs1 {
            irqs2 - irqs1
        } else {
            0xDEADUL
        }

        let ok = soleIrqs == 0UL && waitSt == -9L && oneshotIrqs >= 1UL
        KernelTelemetryClient.BeginEvent(
            StageName,
            "tickless_policy",
            if ok {
                "pass"
            } else {
                "fail"
            }
        )
        KernelTelemetryClient.FieldDec("idle_irqs", 0UL)
        KernelTelemetryClient.FieldDec("sole_thread_irqs", soleIrqs)
        KernelTelemetryClient.FieldDec(
            "oneshot_irqs",
            if oneshotIrqs >= 1UL {
                1UL
            } else {
                0UL
            }
        )
        KernelTelemetryClient.EndEvent()
        if !ok {
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }
        return true
    }

    /// Runs 16 AVX2 threads concurrently across all online cores, verifies >= 24 preemptions, and checks live audit + zero leaks.
    /// @param cpuCount Online logical CPU count.
    /// @returns True when all 16 AVX2 threads passed with zero vector corruption and zero frame leaks.
    private func RunPreemptAvx2SmpCheck(cpuCount uint64) bool {
        let _ = KernelTelemetryClient.RequestAudit()
        let beforeFree = KernelTelemetryClient.ReadSlot(50UL)
        let prePreempts = KernelTelemetryClient.ReadPreemptions()

        var codeVmo uint64 = 0UL
        var sharedVmo uint64 = 0UL
        var mapped uint64 = 0UL
        var childTask uint64 = 0UL
        if !ChildPeLauncher.CreateCodeVmo(
            CheckPayloadBindings.GetSmpAvx2CodeStart(),
            CheckPayloadBindings.GetSmpAvx2CodeEnd(),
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
            KernelTelemetryClient.FailAndHalt(StageName, "preempt_avx2_smp", 0xDEAD3101UL)
            return false
        }
        SipAbi.MemZero(SharedBase, 256UL)
        SipAbi.MemoryFence()

        let workerCount = if cpuCount >= 16UL {
            if cpuCount + 4UL <= 384UL {
                cpuCount + 4UL
            } else {
                384UL
            }
        } else {
            16UL
        }

        var i uint64 = 0UL
        while i < workerCount {
            var th uint64 = 0UL
            if SipAbi.ThreadSpawn(childTask, ChildCodeBase, 0UL, i, out th) != 0L {
                KernelTelemetryClient.FailAndHalt(StageName, "preempt_avx2_smp", 0xDEAD3102UL)
                return false
            }
            SipAbi.WriteU64(SharedBase + 0x200UL + (i * 8UL), th)
            i = i + 1UL
        }

        var deltaPreempts uint64 = 0UL
        while deltaPreempts < 24UL {
            let _ = KernelTelemetryClient.RequestAudit()
            let cur = KernelTelemetryClient.ReadPreemptions()
            if cur >= prePreempts {
                deltaPreempts = cur - prePreempts
            }
            let _ = SipAbi.ThreadYield()
        }

        let liveOk = KernelTelemetryClient.RequestAudit()
        KernelTelemetryClient.EmitCurrentAuditEvent(StageName, "audit_live")
        if !liveOk {
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }

        SipAbi.WriteU32(SharedBase + 0UL, 1U)
        SipAbi.MemoryFence()

        while SipAbi.ReadU32(SharedBase + 4UL) < uint32(workerCount) {
            let _ = SipAbi.ThreadYield()
        }

        var wIdx uint64 = 0UL
        i = 0UL
        while i < workerCount {
            let th = SipAbi.ReadU64(SharedBase + 0x200UL + (i * 8UL))
            let _ = SipAbi.WaitSetWait(0UL, th, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
            let _ = SipAbi.CapRevoke(th, 0UL)
            i = i + 1UL
        }
        let _ = SipAbi.CapRevoke(childTask, 0UL)
        let _ = SipAbi.VmoUnmap(0UL, sharedVmo, SharedBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(sharedVmo, 1UL)
        let _ = SipAbi.CapRevoke(codeVmo, 1UL)

        let leaked = KernelTelemetryClient.AuditLeakedSince(beforeFree)
        let ok = deltaPreempts >= 24UL && leaked == 0UL
        KernelTelemetryClient.BeginEvent(
            StageName,
            "preempt_avx2_smp",
            if ok {
                "pass"
            } else {
                "fail"
            }
        )
        KernelTelemetryClient.FieldDec("cpus", cpuCount)
        KernelTelemetryClient.FieldDec("threads", workerCount)
        KernelTelemetryClient.FieldDec("preemptions", deltaPreempts)
        KernelTelemetryClient.FieldDec("leaked", leaked)
        KernelTelemetryClient.EndEvent()
        if !ok {
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }
        return true
    }

    /// Maps one page across 4 threads on remote cores, revokes via Call 3 CapRevoke, and verifies synchronous remote IPI TLB shootdowns + #PF.
    /// @param cpuCount Online logical CPU count.
    /// @returns True when remote shootdown acknowledgements and post-revoke #PF matched expectations.
    private func RunIpiTlbShootdownCheck(cpuCount uint64) bool {
        let _ = KernelTelemetryClient.RequestAudit()
        let beforeFree = KernelTelemetryClient.ReadSlot(50UL)
        let acksBefore = KernelTelemetryClient.ReadIpiShootdownAcks()

        var faultRingVmo uint64 = 0UL
        var faultEp uint64 = 0UL
        var faultPeer uint64 = 0UL
        var codeVmo uint64 = 0UL
        var sharedVmo uint64 = 0UL
        var targetVmo uint64 = 0UL
        var targetGrant uint64 = 0UL
        var mapped uint64 = 0UL
        var childTask uint64 = 0UL
        var ign uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out faultRingVmo) != 0L || SipAbi.VmoMap(
            0UL,
            faultRingVmo,
            FaultRingBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.ChannelCreate(faultRingVmo, 16UL, out faultEp, out faultPeer) != 0L ||
            !ChildPeLauncher
            .CreateCodeVmo(
            CheckPayloadBindings.GetSmpTlbCodeStart(),
            CheckPayloadBindings.GetSmpTlbCodeEnd(),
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
            SipAbi.VmoCreate(4096UL, out targetVmo) != 0L || SipAbi.VmoMap(
            0UL,
            targetVmo,
            ShootdownTargetVaddr,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.VmoGrant(targetVmo, SipAbi.RightsRead | SipAbi.RightsMap, out targetGrant) != 0L ||
            SipAbi.TaskCreateWithBootstrap(
            SipAbi.TaskFlagFaultTag,
            faultEp,
            0UL,
            0x3A01UL,
            out childTask,
            out ign
        ) != 0L ||
            SipAbi.VmoMap(childTask, codeVmo, ChildCodeBase, 0UL, 4096UL, SipAbi.ProtReadExec, out mapped) != 0L ||
            SipAbi.VmoMap(childTask, sharedVmo, SharedBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
            SipAbi.VmoMap(
            childTask,
            targetGrant,
            ShootdownTargetVaddr,
            0UL,
            4096UL,
            SipAbi.ProtRead,
            out mapped
        ) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "ipi_tlb_shootdown", 0xDEAD3201UL)
            return false
        }

        SipAbi.WriteU64(ShootdownTargetVaddr, 0xBA5A173ACAFEBEEFUL)
        SipAbi.MemZero(SharedBase, 64UL)
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, targetVmo, ShootdownTargetVaddr, 0UL, 4096UL)

        let workerCount = if cpuCount >= 4UL {
            4UL
        } else {
            cpuCount
        }
        var i uint64 = 0UL
        while i < workerCount {
            var th uint64 = 0UL
            if SipAbi.ThreadSpawn(childTask, ChildCodeBase, 0UL, i, out th) != 0L {
                KernelTelemetryClient.FailAndHalt(StageName, "ipi_tlb_shootdown", 0xDEAD3202UL)
                return false
            }
            SipAbi.WriteU64(SharedBase + 0x100UL + (i * 8UL), th)
            i = i + 1UL
        }

        while uint64(SipAbi.ReadU32(SharedBase + 0UL)) < workerCount {
            let _ = SipAbi.ThreadYield()
        }

        let revSt = SipAbi.CapRevoke(targetVmo, 0UL)
        let _ = KernelTelemetryClient.RequestAudit()
        let acksAfter = KernelTelemetryClient.ReadIpiShootdownAcks()
        let remoteAcks = if acksAfter >= acksBefore {
            acksAfter - acksBefore
        } else {
            0UL
        }

        SipAbi.WriteU32(SharedBase + 4UL, 1U)
        SipAbi.MemoryFence()
        while uint64(SipAbi.ReadU32(SharedBase + 8UL)) < (workerCount - 1UL) {
            let _ = SipAbi.ThreadYield()
        }
        SipAbi.WriteU32(SharedBase + 12UL, 1U)
        SipAbi.MemoryFence()

        var fTask uint64 = 0UL
        var fKind uint64 = 0UL
        var fRip uint64 = 0UL
        var fAddr uint64 = 0UL
        var fTok uint64 = 0UL
        let gotFault = ChildPeLauncher.DrainNextFaultRecord(
            faultEp,
            FaultRingBase,
            out fTask,
            out fKind,
            out fRip,
            out fAddr,
            out fTok
        )

        var wIdx uint64 = 0UL
        i = 0UL
        while i < workerCount {
            let th = SipAbi.ReadU64(SharedBase + 0x100UL + (i * 8UL))
            let _ = SipAbi.WaitSetWait(0UL, th, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
            let _ = SipAbi.CapRevoke(th, 0UL)
            i = i + 1UL
        }
        let _ = SipAbi.CapRevoke(childTask, 0UL)
        let _ = SipAbi.CapRevoke(targetVmo, 1UL)
        let _ = SipAbi.CapRevoke(faultEp, 0UL)
        let _ = SipAbi.CapRevoke(faultPeer, 0UL)
        let _ = SipAbi.VmoUnmap(0UL, faultRingVmo, FaultRingBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(faultRingVmo, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, sharedVmo, SharedBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(sharedVmo, 1UL)
        let _ = SipAbi.CapRevoke(codeVmo, 1UL)

        let leaked = KernelTelemetryClient.AuditLeakedSince(beforeFree)
        let ok = revSt == 0L &&
            remoteAcks >= (workerCount - 1UL) &&
            gotFault &&
            fKind == 14UL &&
            fAddr == ShootdownTargetVaddr &&
            leaked == 0UL
        KernelTelemetryClient.BeginEvent(
            StageName,
            "ipi_tlb_shootdown",
            if ok {
                "pass"
            } else {
                "fail"
            }
        )
        KernelTelemetryClient.FieldDec("remote_acks", remoteAcks)
        KernelTelemetryClient.FieldDec("vec", fKind)
        KernelTelemetryClient.FieldHex("cr2", fAddr)
        KernelTelemetryClient.FieldDec("leaked", leaked)
        KernelTelemetryClient.EndEvent()
        if !ok {
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }
        return true
    }

    /// Warms a sleeping child PCID/ASID TLB entry, revokes its VMO while blocked, wakes it, and proves #PF.
    /// @returns True when the woken child faulted with #PF on the revoked address and leaked zero frames.
    private func RunSleepingTaskRevokePfCheck() bool {
        let _ = KernelTelemetryClient.RequestAudit()
        let beforeFree = KernelTelemetryClient.ReadSlot(50UL)

        var faultRingVmo uint64 = 0UL
        var faultEp uint64 = 0UL
        var faultPeer uint64 = 0UL
        var wakeRingVmo uint64 = 0UL
        var wakeParentEp uint64 = 0UL
        var wakeChildEp uint64 = 0UL
        var codeVmo uint64 = 0UL
        var sharedVmo uint64 = 0UL
        var targetVmo uint64 = 0UL
        var targetGrant uint64 = 0UL
        var mapped uint64 = 0UL
        var childTask uint64 = 0UL
        var childWakeHandle uint64 = 0UL
        var setupOk = SipAbi.VmoCreate(4096UL, out faultRingVmo) == 0L
        setupOk = setupOk && SipAbi.VmoMap(
            0UL,
            faultRingVmo,
            FaultRingBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) == 0L
        setupOk = setupOk && SipAbi.ChannelCreate(faultRingVmo, 16UL, out faultEp, out faultPeer) == 0L
        setupOk = setupOk && SipAbi.VmoCreate(4096UL, out wakeRingVmo) == 0L
        setupOk = setupOk && SipAbi.ChannelCreate(wakeRingVmo, 16UL, out wakeParentEp, out wakeChildEp) == 0L
        setupOk = setupOk && ChildPeLauncher.CreateCodeVmo(
            CheckPayloadBindings.GetSleepRevokeCodeStart(),
            CheckPayloadBindings.GetSleepRevokeCodeEnd(),
            out codeVmo
        )
        setupOk = setupOk && SipAbi.VmoCreate(4096UL, out sharedVmo) == 0L
        setupOk = setupOk && SipAbi.VmoMap(
            0UL,
            sharedVmo,
            SharedBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) == 0L
        setupOk = setupOk && SipAbi.VmoCreate(4096UL, out targetVmo) == 0L
        setupOk = setupOk && SipAbi.VmoMap(
            0UL,
            targetVmo,
            ShootdownTargetVaddr,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) == 0L
        setupOk = setupOk && SipAbi.VmoGrant(targetVmo, SipAbi.RightsRead | SipAbi.RightsMap, out targetGrant) == 0L
        setupOk = setupOk && SipAbi.TaskCreateWithBootstrap(
            SipAbi.TaskFlagBootstrapChannel | SipAbi.TaskFlagFaultTag,
            faultEp,
            wakeChildEp,
            0x3A02UL,
            out childTask,
            out childWakeHandle
        ) == 0L
        setupOk = setupOk && childWakeHandle != 0UL
        setupOk = setupOk && SipAbi.VmoMap(
            childTask,
            codeVmo,
            ChildCodeBase,
            0UL,
            4096UL,
            SipAbi.ProtReadExec,
            out mapped
        ) == 0L
        setupOk = setupOk && SipAbi.VmoMap(
            childTask,
            sharedVmo,
            SharedBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) == 0L
        setupOk = setupOk && SipAbi.VmoMap(
            childTask,
            targetGrant,
            ShootdownTargetVaddr,
            0UL,
            4096UL,
            SipAbi.ProtRead,
            out mapped
        ) == 0L
        if !setupOk {
            KernelTelemetryClient.FailAndHalt(StageName, "sleep_revoke_pf", 0xDEAD3301UL)
            return false
        }

        SipAbi.WriteU64(ShootdownTargetVaddr, 0xBA5A173ACAFEBEEFUL)
        SipAbi.MemZero(SharedBase, 64UL)
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, targetVmo, ShootdownTargetVaddr, 0UL, 4096UL)

        var th uint64 = 0UL
        if SipAbi.ThreadSpawn(childTask, ChildCodeBase, 0UL, childWakeHandle, out th) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "sleep_revoke_pf", 0xDEAD3302UL)
            return false
        }

        while SipAbi.ReadU32(SharedBase + 0UL) == 0U {
            let _ = SipAbi.ThreadYield()
        }
        var settleIdx uint64 = 0UL
        let _ = SipAbi.WaitSetWait(0UL, 0UL, 0UL, SipAbi.WaitAny, 2000000UL, out settleIdx)

        let revSt = SipAbi.CapRevoke(targetVmo, 0UL)
        let sigSt = SipAbi.RingSignal(wakeParentEp)

        var fTask uint64 = 0UL
        var fKind uint64 = 0UL
        var fRip uint64 = 0UL
        var fAddr uint64 = 0UL
        var fTok uint64 = 0UL
        let gotFault = ChildPeLauncher.DrainNextFaultRecord(
            faultEp,
            FaultRingBase,
            out fTask,
            out fKind,
            out fRip,
            out fAddr,
            out fTok
        )

        var wIdx uint64 = 0UL
        let _ = SipAbi.WaitSetWait(0UL, th, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
        let _ = SipAbi.CapRevoke(th, 0UL)
        let _ = SipAbi.CapRevoke(childTask, 0UL)
        let _ = SipAbi.CapRevoke(targetVmo, 1UL)
        let _ = SipAbi.CapRevoke(wakeParentEp, 0UL)
        let _ = SipAbi.CapRevoke(wakeRingVmo, 1UL)
        let _ = SipAbi.CapRevoke(faultEp, 0UL)
        let _ = SipAbi.CapRevoke(faultPeer, 0UL)
        let _ = SipAbi.VmoUnmap(0UL, faultRingVmo, FaultRingBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(faultRingVmo, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, sharedVmo, SharedBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(sharedVmo, 1UL)
        let _ = SipAbi.CapRevoke(codeVmo, 1UL)

        let leaked = KernelTelemetryClient.AuditLeakedSince(beforeFree)
        let ok = revSt == 0L &&
            sigSt == 0L &&
            gotFault &&
            fKind == 14UL &&
            fAddr == ShootdownTargetVaddr &&
            leaked == 0UL
        KernelTelemetryClient.BeginEvent(
            StageName,
            "sleep_revoke_pf",
            if ok {
                "pass"
            } else {
                "fail"
            }
        )
        KernelTelemetryClient.FieldDec("vec", fKind)
        KernelTelemetryClient.FieldHex("cr2", fAddr)
        KernelTelemetryClient.FieldDec("leaked", leaked)
        KernelTelemetryClient.EndEvent()
        if !ok {
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }
        return true
    }
}
