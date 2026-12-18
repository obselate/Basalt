using System;
using Basalt.Kernel.Arch;
using Basalt.Kernel.Audit;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Tasks;

namespace Basalt.Kernel.Tests
{
    /// <summary>Deterministic host verification covering Stage A1 epoch-checked PCID/ASID tags, EverLoadedCpuMask revoke invalidation, and paired KPTI user roots.</summary>
    internal static unsafe class ContextIsolationTests
    {
        /// <summary>Runs all Stage A1 context-tag cache, sleeping-task revoke, and KPTI root isolation tests.</summary>
        /// <param name="resetKernelWorld">Callback resetting the 128 MB host arena, allocator, PML4, and task tables.</param>
        internal static void Run(Action resetKernelWorld)
        {
            TestContextTagCacheHitsWrapAndEpochs(resetKernelWorld);
            TestSleepingTaskRevokeInvalidatesEverLoadedCores(resetKernelWorld);
            TestKptiPairedRootsMirroringAndAuditConservation(resetKernelWorld);
            TestBootOptionsKptiParsing();
        }

        /// <summary>Asserts a Boolean invariant and throws with <paramref name="message"/> on failure.</summary>
        /// <param name="cond">Boolean condition.</param>
        /// <param name="message">Failure diagnostic message.</param>
        private static void Assert(bool cond, string message)
        {
            if (!cond)
            {
                throw new InvalidOperationException($"[StageA1] {message}");
            }
        }

        /// <summary>Verifies per-core PCID/ASID tag hits, 128-slot wraparound eviction, generation changes, epoch mismatches, and paired KPTI user PCID derivation.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestContextTagCacheHitsWrapAndEpochs(Action resetKernelWorld)
        {
            resetKernelWorld();
            ContextTagCache.Reset(8u);

            Assert(ContextTagCache.ComputeTagForTask(1u) == 1, "Task 1 must map to tag 1");
            Assert(ContextTagCache.ComputeTagForTask(128u) == 128, "Task 128 must map to tag 128");
            Assert(ContextTagCache.ComputeTagForTask(129u) == 1, "Task 129 must wrap to tag 1");
            Assert(ContextTagCache.ComputeKptiUserPcid(1) == 0x0801, "KPTI user PCID must set bit 11");
            Assert(ContextTagCache.ComputeKptiUserPcid(128) == 0x0880, "KPTI user PCID for tag 128 must be 0x0880");

            Assert(!ContextTagCache.PrepareDispatch(0u, 1u, 1u, 0x100000UL, 1UL, out ushort tag1), "First dispatch on CPU 0 must miss");
            Assert(tag1 == 1, "Task 1 tag mismatch");
            Assert(ContextTagCache.PrepareDispatch(0u, 1u, 1u, 0x100000UL, 1UL, out ushort tag1Hit), "Second identical dispatch on CPU 0 must hit");
            Assert(tag1Hit == 1, "Task 1 hit tag mismatch");

            Assert(!ContextTagCache.PrepareDispatch(1u, 1u, 1u, 0x100000UL, 1UL, out ushort tag1Cpu1), "First dispatch on CPU 1 must miss independently of CPU 0");
            Assert(tag1Cpu1 == 1, "CPU 1 tag mismatch");
            Assert(ContextTagCache.PrepareDispatch(1u, 1u, 1u, 0x100000UL, 1UL, out _), "Repeat dispatch on CPU 1 must hit");

            Assert(!ContextTagCache.PrepareDispatch(0u, 1u, 1u, 0x100000UL, 2UL, out _), "Bumped mutation epoch must miss");
            Assert(ContextTagCache.PrepareDispatch(0u, 1u, 1u, 0x100000UL, 2UL, out _), "Updated mutation epoch must hit on repeat");

            Assert(!ContextTagCache.PrepareDispatch(0u, 1u, 2u, 0x100000UL, 2UL, out _), "Bumped task generation must miss");
            Assert(ContextTagCache.PrepareDispatch(0u, 1u, 2u, 0x100000UL, 2UL, out _), "Updated task generation must hit on repeat");

            Assert(!ContextTagCache.PrepareDispatch(0u, 129u, 1u, 0x200000UL, 1UL, out ushort wrapTag), "Wrapping task 129 must evict slot 0 and miss");
            Assert(wrapTag == 1, "Wrap task 129 must reuse tag 1");
            Assert(!ContextTagCache.PrepareDispatch(0u, 1u, 2u, 0x100000UL, 2UL, out _), "Evicted task 1 must miss when returning to CPU 0");

            CpuMask everMask;
            CpuMask.Clear(&everMask);
            CpuMask.AtomicSet(&everMask, 0u);
            CpuMask.AtomicSet(&everMask, 1u);
            ContextTagCache.InvalidateTaskAcrossMask(&everMask, 1u, 8u);
            Assert(!ContextTagCache.PrepareDispatch(0u, 1u, 2u, 0x100000UL, 2UL, out _), "InvalidateTaskAcrossMask must force miss on CPU 0");
            Assert(!ContextTagCache.PrepareDispatch(1u, 1u, 2u, 0x100000UL, 2UL, out _), "InvalidateTaskAcrossMask must force miss on CPU 1");
        }

        /// <summary>Verifies that revoking a shared VMO mapped in a sleeping task bumps its epoch and invalidates cached tags across EverLoadedCpuMask.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestSleepingTaskRevokeInvalidatesEverLoadedCores(Action resetKernelWorld)
        {
            resetKernelWorld();
            TaskControlBlock* owner = TaskManager.CreateHostTask(TaskFlags.None);
            TaskControlBlock* sleeper = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(owner != null && sleeper != null, "Failed to create owner and sleeper tasks");

            Assert(VmoStore.Create(owner, 4096UL, 0UL, out ulong rootVmo) == KernelStatus.Ok, "VmoCreate failed");
            Assert(VmoStore.Grant(owner, rootVmo, RightsMask.Read | RightsMask.Map, out ulong derivedVmo) == KernelStatus.Ok, "VmoGrant failed");

            ulong targetVirt = 0x0000_0020_0000_0000UL;
            Assert(TaskManager.TryInsertHandle(owner, ObjectKind.Task, RightsMask.AllTask, sleeper->TaskId, 0, out ulong sleeperTaskHandle, out _), "Task handle insert failed");
            Assert(VmoStore.Map(owner, sleeperTaskHandle, derivedVmo, targetVirt, 0UL, 4096UL, MapProt.Read, out _) == KernelStatus.Ok, "Sleeper VmoMap failed");

            CpuMask.AtomicSet(&sleeper->EverLoadedCpuMask, 5u);
            ulong preRevokeEpoch = sleeper->Pml4MutationEpoch;
            Assert(!ContextTagCache.PrepareDispatch(5u, sleeper->TaskId, sleeper->ObjectGeneration, sleeper->Pml4Physical, preRevokeEpoch, out ushort sleepTag), "Initial sleeper dispatch must miss");
            Assert(ContextTagCache.PrepareDispatch(5u, sleeper->TaskId, sleeper->ObjectGeneration, sleeper->Pml4Physical, preRevokeEpoch, out _), "Warm sleeper dispatch must hit");

            Assert(VmoStore.Revoke(owner, rootVmo) == KernelStatus.Ok, "Owner VmoRevoke failed");
            Assert(sleeper->Pml4MutationEpoch > preRevokeEpoch, "Revoke must bump sleeping task Pml4MutationEpoch");
            Assert(ContextTagCache.TryReadSlot(5u, sleepTag, out ContextTagSlot afterSlot), "Slot read failed");
            Assert(afterSlot.MutationEpoch == 0UL, "Revoke must invalidate cached tag epoch on sleeping EverLoadedCpuMask core 5");
            Assert(!ContextTagCache.PrepareDispatch(5u, sleeper->TaskId, sleeper->ObjectGeneration, sleeper->Pml4Physical, sleeper->Pml4MutationEpoch, out _), "Sleeper wakeup on core 5 must miss and flush TLB");
            Assert(!PageTables.TryLookupUserPte(sleeper->Pml4Physical, targetVirt, out _), "Revoked PTE must be absent");

            AuditReport audit = KernelAudit.VerifyAll();
            Assert(audit.Passed && audit.FrameAccountingDelta == 0UL, $"Post-revoke audit failed delta={audit.FrameAccountingDelta}");
        }

        /// <summary>Verifies paired KPTI user PML4 mirroring, strict higher-half template confinement, quota accounting, and zero-delta KernelAudit conservation.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestKptiPairedRootsMirroringAndAuditConservation(Action resetKernelWorld)
        {
            resetKernelWorld();
            Assert(PageTables.InitializeKptiTemplate(), "InitializeKptiTemplate failed");
            Assert(PageTables.KptiEnabled && PageTables.TaskRootFrameCount == 2UL, "KPTI must allocate 2 root frames per task");

            ulong kptiFramePhys = PhysicalAllocator.AllocZeroFrame4K();
            Assert(kptiFramePhys != 0UL, "KPTI test backing frame allocation failed");
            ulong kptiVirt = PageTables.HigherHalfBase + kptiFramePhys;
            Assert(PageTables.MapKptiPage4K(kptiVirt, kptiFramePhys, PageTables.PtePresent | PageTables.PteNx), "MapKptiPage4K failed");
            Assert(PageTables.AuditKptiTemplate() == 0UL, "Clean KPTI template failed isolation audit");

            ulong kernelOnlyVirt = PageTables.HigherHalfBase + 0x0040_0000UL;
            PageTables.Map2M(PageTables.Pml4Physical, kernelOnlyVirt, 0x0040_0000UL, PageTables.PtePresent | PageTables.PteWrite | PageTables.PteNx);

            TaskControlBlock* root = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(root != null, "Root KPTI task creation failed");
            Assert(PageTables.AuditKptiUserRoot(root->Pml4Physical) == 0UL, "Initial KPTI user root failed parity/confinement audit");

            ulong vmoHandle;
            Assert(VmoStore.Create(root, 8192UL, 0UL, out vmoHandle) == KernelStatus.Ok, "KPTI VmoCreate failed");
            ulong lowSlotVirt = 0x0000_0010_0000_0000UL;
            ulong highSlotVirt = 0x0000_0100_0000_0000UL;
            Assert(VmoStore.Map(root, 0UL, vmoHandle, lowSlotVirt, 0UL, 4096UL, MapProt.Read | MapProt.Write, out _) == KernelStatus.Ok, "Low PML4 slot map failed");
            Assert(VmoStore.Map(root, 0UL, vmoHandle, highSlotVirt, 4096UL, 4096UL, MapProt.Read, out _) == KernelStatus.Ok, "High PML4 slot map failed");
            Assert(PageTables.AuditKptiUserRoot(root->Pml4Physical) == 0UL, "KPTI user root must mirror new PML4[0..255] slots");

            ulong userRootPhys = PageTables.GetTaskUserPml4Physical(root->Pml4Physical);
            Assert(userRootPhys == root->Pml4Physical + PageTables.Page4K, "KPTI user root must be paired adjacent frame");
            Assert(PageTables.TryLookupUserPte(userRootPhys, lowSlotVirt, out _), "Low user mapping must be visible through KPTI user root");
            Assert(PageTables.TryLookupUserPte(userRootPhys, highSlotVirt, out _), "High user mapping must be visible through KPTI user root");

            ulong* kptiUserPml4 = (ulong*)KernelPlatform.PhysToVirt(userRootPhys);
            ulong* fullKernelPml4 = (ulong*)KernelPlatform.PhysToVirt(PageTables.Pml4Physical);
            int kptiSlot = (int)((kptiVirt >> 39) & 0x1FFUL);
            Assert((kptiUserPml4[kptiSlot] & PageTables.AddrMask) != (fullKernelPml4[kptiSlot] & PageTables.AddrMask),
                "KPTI user root must NOT alias the full kernel higher-half PDPT containing direct-map RAM");

            PhysicalAllocator.FreeFrame4K(kptiFramePhys);
            AuditReport liveAudit = KernelAudit.VerifyAll();
            Assert(liveAudit.Passed && liveAudit.FrameAccountingDelta == 0UL,
                $"KPTI live audit failed delta={liveAudit.FrameAccountingDelta} sup={liveAudit.SupervisorBoundaryViolations} hdl={liveAudit.HandleIntegrityViolations}");

            Assert(VmoStore.Map(root, 0UL, vmoHandle, lowSlotVirt, 0UL, 4096UL, MapProt.None, out _) == KernelStatus.Ok, "KPTI unmap low failed");
            Assert(VmoStore.Map(root, 0UL, vmoHandle, highSlotVirt, 4096UL, 4096UL, MapProt.None, out _) == KernelStatus.Ok, "KPTI unmap high failed");
            Assert(PageTables.AuditKptiUserRoot(root->Pml4Physical) == 0UL, "KPTI user root failed post-unmap audit");

            TaskManager.DestroyHostTask(root);
            AuditReport afterDestroy = KernelAudit.VerifyAll();
            Assert(afterDestroy.Passed && afterDestroy.FrameAccountingDelta == 0UL,
                $"KPTI post-destroy audit failed delta={afterDestroy.FrameAccountingDelta}");

            resetKernelWorld();
        }

        /// <summary>Verifies BootOptions parsing for kpti=on and kpti=auto while rejecting insecure kpti=off.</summary>
        private static void TestBootOptionsKptiParsing()
        {
            BootConfig cfg = BootOptions.CreateDefault();
            Assert(cfg.ForceKpti == 0, "Default ForceKpti must be 0 (auto)");

            byte* onBuf = stackalloc byte[8];
            onBuf[0] = (byte)'k'; onBuf[1] = (byte)'p'; onBuf[2] = (byte)'t'; onBuf[3] = (byte)'i';
            onBuf[4] = (byte)'='; onBuf[5] = (byte)'o'; onBuf[6] = (byte)'n';
            Assert(BootOptions.ParseAscii(onBuf, 7, BootConfigSource.BootCfgFile, ref cfg), "kpti=on must parse");
            Assert(cfg.ForceKpti == 1, "kpti=on must set ForceKpti=1");

            byte* offBuf = stackalloc byte[8];
            offBuf[0] = (byte)'k'; offBuf[1] = (byte)'p'; offBuf[2] = (byte)'t'; offBuf[3] = (byte)'i';
            offBuf[4] = (byte)'='; offBuf[5] = (byte)'o'; offBuf[6] = (byte)'f'; offBuf[7] = (byte)'f';
            Assert(!BootOptions.ParseAscii(offBuf, 8, BootConfigSource.LoadOptions, ref cfg), "kpti=off must be rejected");
            Assert(cfg.ForceKpti == 1, "Rejected kpti=off must not clear ForceKpti");

            byte* autoBuf = stackalloc byte[9];
            autoBuf[0] = (byte)'k'; autoBuf[1] = (byte)'p'; autoBuf[2] = (byte)'t'; autoBuf[3] = (byte)'i';
            autoBuf[4] = (byte)'='; autoBuf[5] = (byte)'a'; autoBuf[6] = (byte)'u'; autoBuf[7] = (byte)'t'; autoBuf[8] = (byte)'o';
            Assert(BootOptions.ParseAscii(autoBuf, 9, BootConfigSource.LoadOptions, ref cfg), "kpti=auto must parse");
            Assert(cfg.ForceKpti == 0, "kpti=auto must restore ForceKpti=0");
        }
    }
}
