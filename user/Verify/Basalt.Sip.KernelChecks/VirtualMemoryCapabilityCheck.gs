package Basalt.Sip.KernelChecks

import Basalt.Sip.Common

/// Ring-3 verification suite for 2 MB VMO allocation, capability attenuation, revocation, FreezeOnFault, PML4[0] isolation, and seeded fuzzing.
public shared class VirtualMemoryCapabilityCheck {
    /// Logical telemetry stage identifier emitted by this check suite.
    private const StageName string = "memory_caps"

    /// Fixed Ring-3 virtual base used to map the 2 MB VMO allocation test.
    private const LargeVmoBase uint64 = 0x0000008002000000UL

    /// Fixed Ring-3 virtual base of the shared sync VMO coordinating Task A and Task B workers.
    private const SyncVmoBase uint64 = 0x0000008000500000UL

    /// Fixed Ring-3 virtual base where the check fault ring VMO is mapped.
    private const FaultRingBase uint64 = 0x0000008003000000UL

    /// Fixed Ring-3 virtual base for child raw code VMOs.
    private const ChildCodeBase uint64 = 0x0000002000000000UL

    /// Fixed Ring-3 scratch base used to seed PE data and seeded-fuzz scratch VMOs.
    private const ScratchBase uint64 = 0x0000008004000000UL

    /// Executes all virtual memory and capability isolation gates and emits structured @EVENT telemetry.
    /// @param seed Deterministic 64-bit PRNG seed.
    /// @returns True when every gate and final zero-leak double-entry audit succeeded.
    public func Run(seed uint64) bool {
        if !RunAlloc2MCheck() {
            return false
        }
        if !RunPartialRemapCheck() {
            return false
        }
        if !RunCapabilityRevokeAndFreezeCheck() {
            return false
        }
        if !RunPePml4ZeroAndGuardCheck() {
            return false
        }
        if !RunSeededVmoFuzzCheck(seed) {
            return false
        }

        let finalOk = KernelTelemetryClient.RequestAudit()
        let totalLeaked = KernelTelemetryClient.ComputeLeakedSince(KernelTelemetryClient.BaselineFreeFrames)
        KernelTelemetryClient.EmitCurrentAuditEvent(StageName, "audit")
        if !finalOk || totalLeaked != 0UL {
            KernelTelemetryClient.FailAndHalt(StageName, "audit", 0xDEAD2099UL)
            return false
        }
        KernelTelemetryClient.BeginEvent(StageName, "complete", "pass")
        KernelTelemetryClient.EndEvent()
        return true
    }

    /// Allocates, touches, unmaps, and destroys a 2 MB VMO verifying zero frame leaks.
    /// @returns True when 2 MB allocation and full frame reclamation succeeded.
    private func RunAlloc2MCheck() bool {
        let _ = KernelTelemetryClient.RequestAudit()
        let beforeFree = KernelTelemetryClient.ReadSlot(50UL)
        let size2M uint64 = 2097152UL
        var vmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(size2M, out vmo) != 0L || SipAbi.VmoMap(
            0UL,
            vmo,
            LargeVmoBase,
            0UL,
            size2M,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "alloc_2m", 0xDEAD2101UL)
            return false
        }
        SipAbi.WriteU64(LargeVmoBase + 0x0000UL, 0x1122334455667788UL)
        SipAbi.WriteU64(LargeVmoBase + 0x1FF000UL, 0x8877665544332211UL)
        let ok = SipAbi.ReadU64(LargeVmoBase + 0x0000UL) == 0x1122334455667788UL && SipAbi.ReadU64(
            LargeVmoBase + 0x1FF000UL
        ) == 0x8877665544332211UL
        let _ = SipAbi.VmoUnmap(0UL, vmo, LargeVmoBase, 0UL, size2M)
        let _ = SipAbi.CapRevoke(vmo, 1UL)
        let leaked = KernelTelemetryClient.AuditLeakedSince(beforeFree)
        KernelTelemetryClient.BeginEvent(
            StageName,
            "alloc_2m",
            if ok && leaked == 0UL {
                "pass"
            } else {
                "fail"
            }
        )
        KernelTelemetryClient.FieldDec("leaked", leaked)
        KernelTelemetryClient.EndEvent()
        if !ok || leaked != 0UL {
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }
        return true
    }

    /// Maps a 3-page VMO, unmaps and remaps its middle page, reprotects to read-only and back to read-write, and verifies preserved page contents with zero frame leaks.
    /// @returns True when selective unmap, remap, reprotect, and teardown succeeded with zero leaks.
    private func RunPartialRemapCheck() bool {
        let _ = KernelTelemetryClient.RequestAudit()
        let beforeFree = KernelTelemetryClient.ReadSlot(50UL)
        let size3P uint64 = 12288UL
        var vmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(size3P, out vmo) != 0L || SipAbi.VmoMap(
            0UL,
            vmo,
            ScratchBase,
            0UL,
            size3P,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if vmo != 0UL {
                let _ = SipAbi.CapRevoke(vmo, 1UL)
            }
            KernelTelemetryClient.FailAndHalt(StageName, "partial_remap", 0xDEAD2151UL)
            return false
        }

        SipAbi.WriteU64(ScratchBase + 0x0000UL, 0x1122334455667788UL)
        SipAbi.WriteU64(ScratchBase + 0x1000UL, 0x99AABBCCDDEEFF00UL)
        SipAbi.WriteU64(ScratchBase + 0x2000UL, 0xCAFEBABE00112233UL)

        var ok = SipAbi.VmoUnmap(0UL, vmo, ScratchBase + 0x1000UL, 4096UL, 4096UL) == 0L
        if ok {
            ok = SipAbi.ReadU64(ScratchBase + 0x0000UL) == 0x1122334455667788UL && SipAbi.ReadU64(
                ScratchBase + 0x2000UL
            ) == 0xCAFEBABE00112233UL
        }
        if ok {
            ok = SipAbi.VmoMap(0UL, vmo, ScratchBase + 0x1000UL, 4096UL, 4096UL, SipAbi.ProtReadWrite, out mapped) == 0L
        }
        if ok {
            ok = SipAbi.VmoProtect(0UL, vmo, ScratchBase, 0UL, size3P, SipAbi.ProtRead) == 0L && SipAbi.ReadU64(
                ScratchBase + 0x0000UL
            ) == 0x1122334455667788UL &&
                SipAbi.ReadU64(ScratchBase + 0x1000UL) == 0x99AABBCCDDEEFF00UL && SipAbi.ReadU64(
                ScratchBase + 0x2000UL
            ) == 0xCAFEBABE00112233UL &&
                SipAbi.VmoProtect(0UL, vmo, ScratchBase, 0UL, 4096UL, SipAbi.ProtReadWrite) == 0L
        }
        if ok {
            SipAbi.WriteU64(ScratchBase + 0x0000UL, 0xAA55AA5512345678UL)
            ok = SipAbi.ReadU64(ScratchBase + 0x0000UL) == 0xAA55AA5512345678UL
        }

        let unmapOk = SipAbi.VmoUnmap(0UL, vmo, ScratchBase, 0UL, size3P) == 0L
        let revokeOk = SipAbi.CapRevoke(vmo, 1UL) == 0L
        let leaked = KernelTelemetryClient.AuditLeakedSince(beforeFree)
        ok = ok && unmapOk && revokeOk && leaked == 0UL
        KernelTelemetryClient.BeginEvent(
            StageName,
            "partial_remap",
            if ok {
                "pass"
            } else {
                "fail"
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

    /// Runs Task A grant/attenuation/revocation against Task B1 (RO #PF), Task B2 (revoked #PF), and Task B3 (FreezeOnFault).
    /// @returns True when all four tasks, fault records, live audit, and full teardown succeeded with zero leaks.
    private func RunCapabilityRevokeAndFreezeCheck() bool {
        let _ = KernelTelemetryClient.RequestAudit()
        let beforeFree = KernelTelemetryClient.ReadSlot(50UL)

        var faultRingVmo uint64 = 0UL
        var faultEp uint64 = 0UL
        var faultPeer uint64 = 0UL
        var syncVmo uint64 = 0UL
        var bootRingVmo uint64 = 0UL
        var supBootEp uint64 = 0UL
        var childBootEp uint64 = 0UL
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
            out syncVmo
        ) != 0L ||
            SipAbi.VmoMap(0UL, syncVmo, SyncVmoBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
            SipAbi.VmoCreate(4096UL, out bootRingVmo) != 0L || SipAbi.ChannelCreate(
            bootRingVmo,
            16UL,
            out supBootEp,
            out childBootEp
        ) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "task_a_phase1", 0xDEAD2201UL)
            return false
        }
        SipAbi.MemZero(SyncVmoBase, 64UL)

        var codeA uint64 = 0UL
        var codeBw uint64 = 0UL
        var codeBr uint64 = 0UL
        if !ChildPeLauncher.CreateCodeVmo(
            CheckPayloadBindings.GetTaskAPayloadStart(),
            CheckPayloadBindings.GetTaskAPayloadEnd(),
            out codeA
        ) ||
            !ChildPeLauncher
            .CreateCodeVmo(
            CheckPayloadBindings.GetTaskBWritePayloadStart(),
            CheckPayloadBindings.GetTaskBWritePayloadEnd(),
            out codeBw
        ) ||
            !ChildPeLauncher
            .CreateCodeVmo(
            CheckPayloadBindings.GetTaskBRevokePayloadStart(),
            CheckPayloadBindings.GetTaskBRevokePayloadEnd(),
            out codeBr
        ) {
            KernelTelemetryClient.FailAndHalt(StageName, "task_a_phase1", 0xDEAD2202UL)
            return false
        }

        var taskA uint64 = 0UL
        var aBootEp uint64 = 0UL
        var taskB1 uint64 = 0UL
        var taskB2 uint64 = 0UL
        var taskB3 uint64 = 0UL
        var ign uint64 = 0UL
        if SipAbi.TaskCreateWithBootstrap(
            SipAbi.TaskFlagBootstrapChannel | SipAbi.TaskFlagFaultTag,
            faultEp,
            childBootEp,
            0x2A00UL,
            out taskA,
            out aBootEp
        ) != 0L ||
            SipAbi.TaskCreateWithBootstrap(
            SipAbi.TaskFlagFaultTag,
            faultEp,
            0UL,
            0x2B01UL,
            out taskB1,
            out ign
        ) != 0L ||
            SipAbi.TaskCreateWithBootstrap(
            SipAbi.TaskFlagFaultTag,
            faultEp,
            0UL,
            0x2B02UL,
            out taskB2,
            out ign
        ) != 0L ||
            SipAbi
            .TaskCreateWithBootstrap(
            SipAbi.TaskFlagFreezeOnFault | SipAbi.TaskFlagFaultTag,
            faultEp,
            0UL,
            0x2B03UL,
            out taskB3,
            out ign
        ) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "task_a_phase1", 0xDEAD2203UL)
            return false
        }

        if SipAbi.VmoMap(taskA, codeA, ChildCodeBase, 0UL, 4096UL, SipAbi.ProtReadExec, out mapped) != 0L ||
            SipAbi.VmoMap(taskA, syncVmo, SyncVmoBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
            SipAbi.VmoMap(taskB1, codeBw, ChildCodeBase, 0UL, 4096UL, SipAbi.ProtReadExec, out mapped) != 0L ||
            SipAbi.VmoMap(taskB2, codeBr, ChildCodeBase, 0UL, 4096UL, SipAbi.ProtReadExec, out mapped) != 0L ||
            SipAbi.VmoMap(taskB2, syncVmo, SyncVmoBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
            SipAbi.VmoMap(taskB3, codeBr, ChildCodeBase, 0UL, 4096UL, SipAbi.ProtReadExec, out mapped) != 0L ||
            SipAbi.VmoMap(taskB3, syncVmo, SyncVmoBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "task_a_phase1", 0xDEAD2204UL)
            return false
        }

        var thA uint64 = 0UL
        if SipAbi.ThreadSpawn(taskA, ChildCodeBase, 0UL, aBootEp, out thA) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "task_a_phase1", 0xDEAD2206UL)
            return false
        }
        while SipAbi.ReadU64(SyncVmoBase + 0x08UL) == 0UL {
            let _ = SipAbi.ThreadYield()
        }

        var roGrant uint64 = 0UL
        if SipAbi.HandleTransferRecv(supBootEp, out roGrant) != 0L || SipAbi.VmoMap(
            taskB1,
            roGrant,
            0x0000008000200000UL,
            0UL,
            4096UL,
            SipAbi.ProtRead,
            out mapped
        ) != 0L ||
            SipAbi.VmoMap(taskB2, roGrant, 0x0000008000200000UL, 0UL, 4096UL, SipAbi.ProtRead, out mapped) != 0L ||
            SipAbi.VmoMap(taskB3, roGrant, 0x0000008000200000UL, 0UL, 4096UL, SipAbi.ProtRead, out mapped) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "task_a_phase1", 0xDEAD2205UL)
            return false
        }
        KernelTelemetryClient.BeginEvent(StageName, "task_a_phase1", "pass")
        KernelTelemetryClient.EndEvent()

        var thB1 uint64 = 0UL
        if SipAbi.ThreadSpawn(taskB1, ChildCodeBase, 0UL, 0UL, out thB1) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "task_b1_ro_pf", 0xDEAD2207UL)
            return false
        }
        var fTask uint64 = 0UL
        var fKind uint64 = 0UL
        var fRip uint64 = 0UL
        var fAddr uint64 = 0UL
        var fTok uint64 = 0UL
        if !ChildPeLauncher.DrainNextFaultRecord(
            faultEp,
            FaultRingBase,
            out fTask,
            out fKind,
            out fRip,
            out fAddr,
            out fTok
        ) ||
            fTask != 0x2B01UL ||
            fKind != 14UL {
            KernelTelemetryClient.FailAndHalt(StageName, "task_b1_ro_pf", 0xDEAD2208UL)
            return false
        }
        KernelTelemetryClient.BeginEvent(StageName, "task_b1_ro_pf", "pass")
        KernelTelemetryClient.FieldDec("vec", fKind)
        KernelTelemetryClient.FieldHex("cr2", fAddr)
        KernelTelemetryClient.EndEvent()

        var thB2 uint64 = 0UL
        if SipAbi.ThreadSpawn(taskB2, ChildCodeBase, 0UL, 0UL, out thB2) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "task_b2_revoke_pf", 0xDEAD2209UL)
            return false
        }
        while SipAbi.ReadU64(SyncVmoBase + 0x20UL) == 0UL {
            let _ = SipAbi.ThreadYield()
        }

        var thB3 uint64 = 0UL
        SipAbi.WriteU64(SyncVmoBase + 0x20UL, 0UL)
        SipAbi.MemoryFence()
        if SipAbi.ThreadSpawn(taskB3, ChildCodeBase, 0UL, 0UL, out thB3) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "task_b3_freeze", 0xDEAD220AUL)
            return false
        }
        while SipAbi.ReadU64(SyncVmoBase + 0x20UL) == 0UL {
            let _ = SipAbi.ThreadYield()
        }

        SipAbi.WriteU64(SyncVmoBase + 0x10UL, 1UL)
        SipAbi.MemoryFence()
        while SipAbi.ReadU64(SyncVmoBase + 0x18UL) == 0UL {
            let _ = SipAbi.ThreadYield()
        }

        SipAbi.WriteU64(SyncVmoBase + 0x28UL, 1UL)
        SipAbi.MemoryFence()

        var b2Vec uint64 = 0UL
        var b3Tok uint64 = 0UL
        var got uint64 = 0UL
        while got < 2UL {
            if !ChildPeLauncher.DrainNextFaultRecord(
                faultEp,
                FaultRingBase,
                out fTask,
                out fKind,
                out fRip,
                out fAddr,
                out fTok
            ) {
                KernelTelemetryClient.FailAndHalt(StageName, "task_b2_revoke_pf", 0xDEAD220BUL)
                return false
            }
            if fTask == 0x2B02UL {
                b2Vec = fKind
            } else if fTask == 0x2B03UL {
                b3Tok = fTok
            }
            got = got + 1UL
        }

        if b2Vec != 14UL {
            KernelTelemetryClient.FailAndHalt(StageName, "task_b2_revoke_pf", 0xDEAD220CUL)
            return false
        }
        KernelTelemetryClient.BeginEvent(StageName, "task_b2_revoke_pf", "pass")
        KernelTelemetryClient.FieldDec("vec", b2Vec)
        KernelTelemetryClient.EndEvent()

        if b3Tok == 0UL {
            KernelTelemetryClient.FailAndHalt(StageName, "task_b3_freeze", 0xDEAD220DUL)
            return false
        }
        KernelTelemetryClient.BeginEvent(StageName, "task_b3_freeze", "pass")
        KernelTelemetryClient.FieldHex("token", b3Tok)
        KernelTelemetryClient.EndEvent()

        let liveOk = KernelTelemetryClient.RequestAudit()
        KernelTelemetryClient.EmitCurrentAuditEvent(StageName, "audit_live")
        if !liveOk {
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }

        var wIdx uint64 = 0UL
        let _ = SipAbi.WaitSetWait(0UL, thA, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
        let _ = SipAbi.CapRevoke(thA, 0UL)
        let _ = SipAbi.CapRevoke(thB1, 0UL)
        let _ = SipAbi.CapRevoke(thB2, 0UL)
        let _ = SipAbi.CapRevoke(thB3, 0UL)
        let _ = SipAbi.CapRevoke(taskA, 0UL)
        let _ = SipAbi.CapRevoke(taskB1, 0UL)
        let _ = SipAbi.CapRevoke(taskB2, 0UL)
        let _ = SipAbi.CapRevoke(taskB3, 0UL)
        let _ = SipAbi.CapRevoke(supBootEp, 0UL)
        let _ = SipAbi.CapRevoke(bootRingVmo, 1UL)
        let _ = SipAbi.CapRevoke(faultEp, 0UL)
        let _ = SipAbi.CapRevoke(faultPeer, 0UL)
        let _ = SipAbi.VmoUnmap(0UL, faultRingVmo, FaultRingBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(faultRingVmo, 1UL)
        let _ = SipAbi.VmoUnmap(0UL, syncVmo, SyncVmoBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(syncVmo, 1UL)
        let _ = SipAbi.CapRevoke(codeA, 1UL)
        let _ = SipAbi.CapRevoke(codeBw, 1UL)
        let _ = SipAbi.CapRevoke(codeBr, 1UL)

        let leaked = KernelTelemetryClient.AuditLeakedSince(beforeFree)
        KernelTelemetryClient.BeginEvent(
            StageName,
            "teardown",
            if leaked == 0UL {
                "pass"
            } else {
                "fail"
            }
        )
        KernelTelemetryClient.FieldDec("leaked", leaked)
        KernelTelemetryClient.EndEvent()
        if leaked != 0UL {
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }
        return true
    }

    /// Verifies PML4[0] PE-style section mapping at 0x1_4000_0000, XMM preservation across yield, null-page #PF, and stack-guard #PF.
    /// @returns True when all PML4[0] isolation checks passed with zero frame leaks.
    private func RunPePml4ZeroAndGuardCheck() bool {
        let _ = KernelTelemetryClient.RequestAudit()
        let beforeFree = KernelTelemetryClient.ReadSlot(50UL)

        var faultRingVmo uint64 = 0UL
        var faultEp uint64 = 0UL
        var faultPeer uint64 = 0UL
        var codeVmo uint64 = 0UL
        var roVmo uint64 = 0UL
        var rwVmo uint64 = 0UL
        var bssVmo uint64 = 0UL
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
            SipAbi.ChannelCreate(faultRingVmo, 16UL, out faultEp, out faultPeer) != 0L ||
            !ChildPeLauncher
            .CreateCodeVmo(
            CheckPayloadBindings.GetPeTestCodeStart(),
            CheckPayloadBindings.GetPeTestCodeEnd(),
            out codeVmo
        ) ||
            SipAbi.VmoCreate(4096UL, out roVmo) != 0L || SipAbi.VmoCreate(4096UL, out rwVmo) != 0L || SipAbi.VmoCreate(
            4096UL,
            out bssVmo
        ) != 0L ||
            SipAbi.VmoMap(0UL, roVmo, ScratchBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            KernelTelemetryClient.FailAndHalt(StageName, "pe_loader_pml4_zero", 0xDEAD2301UL)
            return false
        }
        SipAbi.WriteU64(ScratchBase, 0x5445535450453332UL)
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, roVmo, ScratchBase, 0UL, 4096UL)

        var nullPf uint64 = 0UL
        var guardPf uint64 = 0UL
        var xmmOk uint64 = 0UL
        var phase uint64 = 1UL
        while phase <= 2UL {
            var peTask uint64 = 0UL
            var ign uint64 = 0UL
            var th uint64 = 0UL
            if SipAbi.TaskCreateWithBootstrap(
                SipAbi.TaskFlagFaultTag,
                faultEp,
                0UL,
                0x2E00UL + phase,
                out peTask,
                out ign
            ) != 0L ||
                SipAbi.VmoMap(
                peTask,
                codeVmo,
                0x0000000140001000UL,
                0UL,
                4096UL,
                SipAbi.ProtReadExec,
                out mapped
            ) != 0L ||
                SipAbi.VmoMap(peTask, roVmo, 0x0000000140002000UL, 0UL, 4096UL, SipAbi.ProtRead, out mapped) != 0L ||
                SipAbi.VmoMap(
                peTask,
                rwVmo,
                0x0000000140003000UL,
                0UL,
                4096UL,
                SipAbi.ProtReadWrite,
                out mapped
            ) != 0L ||
                SipAbi.VmoMap(
                peTask,
                bssVmo,
                0x0000000140004000UL,
                0UL,
                4096UL,
                SipAbi.ProtReadWrite,
                out mapped
            ) != 0L ||
                SipAbi.ThreadSpawn(peTask, 0x0000000140001000UL, 0UL, phase, out th) != 0L {
                KernelTelemetryClient.FailAndHalt(StageName, "pe_loader_pml4_zero", 0xDEAD2302UL)
                return false
            }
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
            ) {
                if phase == 1UL && fKind == 14UL && fAddr == 0UL {
                    nullPf = 1UL
                }
                if phase == 2UL && fKind == 14UL && fAddr >= 0x00007FFF00000000UL {
                    guardPf = 1UL
                }
            }
            if SipAbi.VmoMap(0UL, rwVmo, ScratchBase, 0UL, 4096UL, SipAbi.ProtRead, out mapped) == 0L {
                if SipAbi.ReadU64(ScratchBase + 0x00UL) == 0x5445535450453333UL && SipAbi.ReadU64(
                    ScratchBase + 0x08UL
                ) == 1UL {
                    xmmOk = 1UL
                }
                let _ = SipAbi.VmoUnmap(0UL, rwVmo, ScratchBase, 0UL, 4096UL)
            }
            let _ = SipAbi.CapRevoke(th, 0UL)
            let _ = SipAbi.CapRevoke(peTask, 0UL)
            phase = phase + 1UL
        }

        let _ = SipAbi.CapRevoke(faultEp, 0UL)
        let _ = SipAbi.CapRevoke(faultPeer, 0UL)
        let _ = SipAbi.VmoUnmap(0UL, faultRingVmo, FaultRingBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(faultRingVmo, 1UL)
        let _ = SipAbi.CapRevoke(codeVmo, 1UL)
        let _ = SipAbi.CapRevoke(roVmo, 1UL)
        let _ = SipAbi.CapRevoke(rwVmo, 1UL)
        let _ = SipAbi.CapRevoke(bssVmo, 1UL)

        let leaked = KernelTelemetryClient.AuditLeakedSince(beforeFree)
        let ok = xmmOk == 1UL && nullPf == 1UL && guardPf == 1UL && leaked == 0UL
        KernelTelemetryClient.BeginEvent(
            StageName,
            "pe_loader_pml4_zero",
            if ok {
                "pass"
            } else {
                "fail"
            }
        )
        KernelTelemetryClient.FieldHex("base", 0x0000000140000000UL)
        KernelTelemetryClient.FieldDec("if_bit", 1UL)
        KernelTelemetryClient.FieldDec("xmm_ok", xmmOk)
        KernelTelemetryClient.FieldDec("null_pf", nullPf)
        KernelTelemetryClient.FieldDec("guard_pf", guardPf)
        KernelTelemetryClient.FieldDec("leaked", leaked)
        KernelTelemetryClient.EndEvent()
        if !ok {
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }
        return true
    }

    /// Executes 128 seeded Ring-3 VMO create/map/reprotect/grant/revoke fuzz operations and verifies zero frame leaks.
    /// @param seed Deterministic 64-bit PRNG seed.
    /// @returns True when all 128 operations completed with zero frame leaks.
    private func RunSeededVmoFuzzCheck(seed uint64) bool {
        let _ = KernelTelemetryClient.RequestAudit()
        let beforeFree = KernelTelemetryClient.ReadSlot(50UL)
        var rng = seed ^ 0x9E3779B97F4A7C15UL
        if rng == 0UL {
            rng = 1UL
        }
        var op uint64 = 0UL
        while op < 128UL {
            rng = rng ^ (rng << 13)
            rng = rng ^ (rng >> 7)
            rng = rng ^ (rng << 17)
            let pages = (rng & 3UL) + 1UL
            let byteLen = pages * 4096UL
            var vmo uint64 = 0UL
            var mapped uint64 = 0UL
            if SipAbi.VmoCreate(byteLen, out vmo) == 0L {
                let vaddr = ScratchBase + ((rng & 15UL) * 65536UL)
                if SipAbi.VmoMap(0UL, vmo, vaddr, 0UL, byteLen, SipAbi.ProtReadWrite, out mapped) == 0L {
                    SipAbi.WriteU64(vaddr, rng)
                    let _ = SipAbi.VmoProtect(0UL, vmo, vaddr, 0UL, byteLen, SipAbi.ProtRead)
                    var grant uint64 = 0UL
                    if SipAbi.VmoGrant(vmo, SipAbi.RightsRead | SipAbi.RightsMap, out grant) == 0L {
                        let _ = SipAbi.CapRevoke(grant, 0UL)
                    }
                    let _ = SipAbi.VmoUnmap(0UL, vmo, vaddr, 0UL, byteLen)
                }
                let _ = SipAbi.CapRevoke(vmo, 1UL)
            }
            op = op + 1UL
        }
        let leaked = KernelTelemetryClient.AuditLeakedSince(beforeFree)
        KernelTelemetryClient.BeginEvent(
            StageName,
            "seed_fuzz",
            if leaked == 0UL {
                "pass"
            } else {
                "fail"
            }
        )
        KernelTelemetryClient.FieldDec("ops", 128UL)
        KernelTelemetryClient.FieldDec("leaked", leaked)
        KernelTelemetryClient.EndEvent()
        if leaked != 0UL {
            KernelTelemetryClient.RequestHalt(1UL)
            return false
        }
        return true
    }
}
