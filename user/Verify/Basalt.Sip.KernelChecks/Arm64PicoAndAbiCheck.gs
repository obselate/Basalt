package Basalt.Sip.KernelChecks

import Basalt.Sip.Common

/// Native ARM64 verification gates for Pico-process SVC reflection, adversarial containment, and frozen 15-call ABI validation.
public shared class Arm64PicoAndAbiCheck {
    /// Fixed Ring-3 virtual base for Pico adversarial scratch VMO mapping.
    private const SharedBase uint64 = 0x0000008002000000UL

    /// Fixed Ring-3 virtual base for Pico revoked trap-frame check.
    private const RevokeTfBase uint64 = 0x0000008000300000UL

    /// Fixed Ring-3 virtual base for Pico adversarial child code VMO inside child tasks.
    private const ChildCodeBase uint64 = 0x0000002000000000UL

    /// Pre-warmed Ring-3 scratch window inside the root task for copying child code pages.
    private const CodeStageBase uint64 = 0x0000008004000000UL

    /// Fixed Ring-3 virtual base for fault channel ring VMO.
    private const FaultRingBase uint64 = 0x0000008003000000UL

    /// Runs ARM64 Pico-process adversarial containment and native ABICLNT.EXE SVC reflection checks.
    /// @param bootInfoVaddr Mapped BasaltBootInfo v1 virtual base address.
    /// @returns True when all ARM64 Pico reflection, containment, and zero-leak audit gates passed.
    public func RunPicoIsolation(bootInfoVaddr uint64) bool {
        let _ = KernelTelemetryClient.RequestAudit()
        let beforeFree = KernelTelemetryClient.ReadSlot(50UL)

        let badRspOk = RunAdversarialSubCheck(1UL, SipAbi.TaskFlagPicoProcess, false)
        let badRipOk = RunAdversarialSubCheck(2UL, SipAbi.TaskFlagPicoProcess, true)
        let nonPicoOk = RunAdversarialSubCheck(3UL, 0UL, false)
        let revokedTfOk = RunRevokedTrapFrameSubCheck()

        let advOk = badRspOk && badRipOk && nonPicoOk && revokedTfOk
        let advLeaked = KernelTelemetryClient.AuditLeakedSince(beforeFree)
        KernelTelemetryClient.BeginEvent(
            "pico_isolation",
            "arm64_pico_adversarial",
            if advOk && advLeaked == 0UL {
                "pass"
            } else {
                "fail"
            }
        )
        KernelTelemetryClient.FieldDec(
            "bad_rsp",
            if badRspOk {
                1UL
            } else {
                0UL
            }
        )
        KernelTelemetryClient.FieldDec(
            "bad_rip",
            if badRipOk {
                1UL
            } else {
                0UL
            }
        )
        KernelTelemetryClient.FieldDec(
            "non_pico",
            if nonPicoOk {
                1UL
            } else {
                0UL
            }
        )
        KernelTelemetryClient.FieldDec(
            "revoked_tf",
            if revokedTfOk {
                1UL
            } else {
                0UL
            }
        )
        KernelTelemetryClient.FieldDec("leaked", advLeaked)
        KernelTelemetryClient.EndEvent()
        if !advOk || advLeaked != 0UL {
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }

        let finalOk = KernelTelemetryClient.RequestAudit()
        let totalLeaked = KernelTelemetryClient.ComputeLeakedSince(KernelTelemetryClient.BaselineFreeFrames)
        KernelTelemetryClient.EmitCurrentAuditEvent("pico_isolation", "audit")
        if !finalOk || totalLeaked != 0UL {
            KernelTelemetryClient.FailAndHalt("pico_isolation", "audit", 0xDEAD4099UL)
            return false
        }
        KernelTelemetryClient.BeginEvent("pico_isolation", "complete", "pass")
        KernelTelemetryClient.FieldDec("leaked", totalLeaked)
        KernelTelemetryClient.EndEvent()
        return true
    }

    /// Runs ARM64 frozen 15-call ABI validation and Pico SVC reflection via native ABICLNT.EXE with zero-leak audit.
    /// @param bootInfoVaddr Mapped BasaltBootInfo v1 virtual base address.
    /// @param seed Deterministic 64-bit run seed.
    /// @returns True when ABICLNT.EXE verified all 15 ABI calls with zero register leaks and zero frame leaks.
    public func RunAbiChaos(bootInfoVaddr uint64, seed uint64) bool {
        var clientImgVmo uint64 = 0UL
        var clientImgBytes uint64 = 0UL
        if !ChildPeLauncher.FindBootImage(
            bootInfoVaddr,
            ChildPeLauncher.ImageTagAbiClient,
            out clientImgVmo,
            out clientImgBytes
        ) {
            KernelTelemetryClient.FailAndHalt("abi_chaos", "arm64_abi_client", 0xDEAD6001UL)
            return false
        }

        var rootDevCap uint64 = 0UL
        var bar0Size uint64 = 0UL
        var msixVectors uint64 = 0UL
        var tableExclOff uint64 = 0UL
        let _ = ChildPeLauncher.FindNvmeDevice(
            bootInfoVaddr,
            out rootDevCap,
            out bar0Size,
            out msixVectors,
            out tableExclOff
        )

        var trackedVmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out trackedVmo) != 0L || SipAbi.VmoMap(
            0UL,
            trackedVmo,
            AbiFuzzChaosCheck.TrackedVmoBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            KernelTelemetryClient.FailAndHalt("abi_chaos", "arm64_abi_client", 0xDEAD6002UL)
            return false
        }

        let compatOk = AbiLatencyCompatCheck.RunAbiBinaryCompatV1Gate(
            bootInfoVaddr,
            clientImgVmo,
            clientImgBytes,
            rootDevCap,
            bar0Size,
            msixVectors,
            seed
        )
        let _ = SipAbi.VmoUnmap(0UL, trackedVmo, AbiFuzzChaosCheck.TrackedVmoBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(trackedVmo, 1UL)
        if !compatOk {
            return false
        }

        let finalOk = KernelTelemetryClient.RequestAudit()
        let totalLeaked = KernelTelemetryClient.ComputeLeakedSince(KernelTelemetryClient.BaselineFreeFrames)
        KernelTelemetryClient.EmitCurrentAuditEvent("abi_chaos", "audit")
        if !finalOk || totalLeaked != 0UL {
            KernelTelemetryClient.FailAndHalt("abi_chaos", "audit", 0xDEAD6099UL)
            return false
        }
        KernelTelemetryClient.BeginEvent("abi_chaos", "complete", "pass")
        KernelTelemetryClient.FieldDec("leaked", totalLeaked)
        KernelTelemetryClient.EndEvent()
        return true
    }

    /// Executes one adversarial Pico containment payload sub-mode (1=bad_rsp, 2=bad_rip, 3=nonpico_reg).
    /// @param subMode Payload mode passed in X0.
    /// @param taskFlags TaskCreate flags applied to the child task.
    /// @param expectFault True when the child is expected to trigger a Ring-3 fault rather than clean exit.
    /// @returns True when the expected containment outcome occurred cleanly.
    private func RunAdversarialSubCheck(subMode uint64, taskFlags uint64, expectFault bool) bool {
        var faultRingVmo uint64 = 0UL
        var faultEp uint64 = 0UL
        var faultPeer uint64 = 0UL
        var codeVmo uint64 = 0UL
        var sharedVmo uint64 = 0UL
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
            out codeVmo
        ) != 0L ||
            SipAbi.VmoCreate(4096UL, out sharedVmo) != 0L || SipAbi.VmoMap(
            0UL,
            sharedVmo,
            SharedBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            return false
        }

        SipAbi.MemZero(FaultRingBase, 4096UL)
        SipAbi.MemZero(SharedBase, 4096UL)

        var codeMap uint64 = 0UL
        let srcStart = CheckPayloadBindings.GetPicoAdvCodeStart()
        let srcLen = CheckPayloadBindings.GetPicoAdvCodeEnd() - srcStart
        if SipAbi.VmoMap(0UL, codeVmo, CodeStageBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out codeMap) != 0L {
            return false
        }
        SipAbi.MemCopy(CodeStageBase, srcStart, srcLen)
        let _ = SipAbi.VmoUnmap(0UL, codeVmo, CodeStageBase, 0UL, 4096UL)

        var childTask uint64 = 0UL
        var childTh uint64 = 0UL
        var wIdx uint64 = 0UL
        var ok = false
        if SipAbi.TaskCreate(taskFlags, faultEp, out childTask) == 0L && SipAbi.VmoMap(
            childTask,
            codeVmo,
            ChildCodeBase,
            0UL,
            4096UL,
            SipAbi.ProtReadExec,
            out mapped
        ) == 0L &&
            SipAbi.VmoMap(childTask, sharedVmo, SharedBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) == 0L &&
            SipAbi.ThreadSpawn(childTask, ChildCodeBase, 0UL, subMode, out childTh) == 0L {
            if expectFault {
                let _ = SipAbi.WaitSetWait(0UL, faultEp, 1UL, 0UL, 0xFFFF_FFFF_FFFF_FFFFUL, out wIdx)
                let wSeq = SipAbi.ReadU32(FaultRingBase + 0x00UL)
                let fKind = SipAbi.ReadU32(FaultRingBase + 0x48UL)
                ok = wSeq >= 1U && fKind == 14U
            } else {
                let _ = SipAbi.WaitSetWait(0UL, childTh, 1UL, 0UL, 0xFFFF_FFFF_FFFF_FFFFUL, out wIdx)
                ok = SipAbi.ReadU64(SharedBase) == 1UL
            }
        }

        if childTh != 0UL {
            let _ = SipAbi.CapRevoke(childTh, 0UL)
        }
        if childTask != 0UL {
            let _ = SipAbi.CapRevoke(childTask, 0UL)
        }
        let _ = SipAbi.VmoUnmap(0UL, sharedVmo, SharedBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(sharedVmo, 1UL)
        let _ = SipAbi.CapRevoke(codeVmo, 1UL)
        let _ = SipAbi.CapRevoke(faultEp, 0UL)
        let _ = SipAbi.CapRevoke(faultPeer, 0UL)
        let _ = SipAbi.VmoUnmap(0UL, faultRingVmo, FaultRingBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(faultRingVmo, 1UL)
        return ok
    }

    /// Executes Pico adversarial sub-mode 4 verifying that revoking the trap-frame VMO invalidates cached Pico reflection with Revoked (-7).
    /// @returns True when the child observed KernelStatus.Revoked (-7) after parent VMO revocation.
    private func RunRevokedTrapFrameSubCheck() bool {
        var faultRingVmo uint64 = 0UL
        var faultEp uint64 = 0UL
        var faultPeer uint64 = 0UL
        var codeVmo uint64 = 0UL
        var sharedVmo uint64 = 0UL
        var tfVmo uint64 = 0UL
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
            out codeVmo
        ) != 0L ||
            SipAbi.VmoCreate(4096UL, out sharedVmo) != 0L || SipAbi.VmoCreate(4096UL, out tfVmo) != 0L || SipAbi.VmoMap(
            0UL,
            sharedVmo,
            SharedBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            return false
        }

        SipAbi.MemZero(FaultRingBase, 4096UL)
        SipAbi.MemZero(SharedBase, 4096UL)

        let srcStart = CheckPayloadBindings.GetPicoAdvCodeStart()
        let srcLen = CheckPayloadBindings.GetPicoAdvCodeEnd() - srcStart
        if SipAbi.VmoMap(0UL, codeVmo, CodeStageBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            return false
        }
        SipAbi.MemCopy(CodeStageBase, srcStart, srcLen)
        let _ = SipAbi.VmoUnmap(0UL, codeVmo, CodeStageBase, 0UL, 4096UL)

        var childTask uint64 = 0UL
        var childTh uint64 = 0UL
        var wIdx uint64 = 0UL
        var ok = false
        if SipAbi.TaskCreate(SipAbi.TaskFlagPicoProcess, faultEp, out childTask) == 0L && SipAbi.VmoMap(
            childTask,
            codeVmo,
            ChildCodeBase,
            0UL,
            4096UL,
            SipAbi.ProtReadExec,
            out mapped
        ) == 0L &&
            SipAbi.VmoMap(childTask, sharedVmo, SharedBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) == 0L &&
            SipAbi.VmoMap(childTask, tfVmo, RevokeTfBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) == 0L &&
            SipAbi.ThreadSpawn(childTask, ChildCodeBase, 0UL, 4UL, out childTh) == 0L {
            var spin uint64 = 0UL
            while SipAbi.ReadU64(SharedBase + 0x08UL) == 0UL && spin < 20_000_000UL {
                SipAbi.SpinPause()
                spin = spin + 1UL
            }
            let _ = SipAbi.CapRevoke(tfVmo, 1UL)
            tfVmo = 0UL
            SipAbi.WriteU64(SharedBase + 0x10UL, 1UL)
            SipAbi.MemoryFence()
            let _ = SipAbi.WaitSetWait(0UL, childTh, 1UL, 0UL, 0xFFFF_FFFF_FFFF_FFFFUL, out wIdx)
            ok = SipAbi.ReadU64(SharedBase) == 1UL
        }

        if tfVmo != 0UL {
            let _ = SipAbi.CapRevoke(tfVmo, 1UL)
        }
        if childTh != 0UL {
            let _ = SipAbi.CapRevoke(childTh, 0UL)
        }
        if childTask != 0UL {
            let _ = SipAbi.CapRevoke(childTask, 0UL)
        }
        let _ = SipAbi.VmoUnmap(0UL, sharedVmo, SharedBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(sharedVmo, 1UL)
        let _ = SipAbi.CapRevoke(codeVmo, 1UL)
        let _ = SipAbi.CapRevoke(faultEp, 0UL)
        let _ = SipAbi.CapRevoke(faultPeer, 0UL)
        let _ = SipAbi.VmoUnmap(0UL, faultRingVmo, FaultRingBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(faultRingVmo, 1UL)
        return ok
    }
}
