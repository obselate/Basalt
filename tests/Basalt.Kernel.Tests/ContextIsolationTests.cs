using System;
using System.Runtime.InteropServices;
using System.Text;
using Basalt.ImageBuilder;
using Basalt.Kernel.Arch;
using Basalt.Kernel.Audit;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Ipc;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Sched;
using Basalt.Kernel.Tasks;
using Basalt.Kernel.Uefi;

namespace Basalt.Kernel.Tests
{
    /// <summary>Deterministic host verification covering PCID/ASID tags, KPTI user roots, and bounded direct thread handoff.</summary>
    internal static unsafe class ContextIsolationTests
    {
        /// <summary>Runs all context-tag cache, sleeping-task revoke, KPTI root isolation, and direct handoff tests.</summary>
        /// <param name="resetKernelWorld">Callback resetting the 128 MB host arena, allocator, PML4, and task tables.</param>
        internal static void Run(Action resetKernelWorld)
        {
            TestContextTagCacheHitsWrapAndEpochs(resetKernelWorld);
            TestSleepingTaskRevokeInvalidatesEverLoadedCores(resetKernelWorld);
            TestKptiPairedRootsMirroringAndAuditConservation(resetKernelWorld);
            TestBootOptionsKptiParsing();
            TestDirectHandoffPolicyAndChannelCapture(resetKernelWorld);
            TestRangeShootdownNoOpReprotectAndLocalTagPreserve(resetKernelWorld);
            TestAcpiSdtRsdpLengthValidation(resetKernelWorld);
            TestSlotStateReservedFlagsRejected();
            TestBootSetRejectsLinesAfterSignature();
        }

        /// <summary>Asserts a Boolean invariant and throws with <paramref name="message"/> on failure.</summary>
        /// <param name="cond">Boolean condition.</param>
        /// <param name="message">Failure diagnostic message.</param>
        private static void Assert(bool cond, string message)
        {
            if (!cond)
            {
                throw new InvalidOperationException($"[ContextIsolation] {message}");
            }
        }

        /// <summary>Verifies 8-way set-associative LRU PCID/ASID hits, full-set coexistence, 9th-way LRU eviction, epochs, and paired KPTI user PCID derivation.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestContextTagCacheHitsWrapAndEpochs(Action resetKernelWorld)
        {
            resetKernelWorld();
            ContextTagCache.Reset(8u, ContextTagCache.MaxX64KptiPcidTag);

            Assert(ContextTagCache.SlotsPerCore == 2047, "Default x86_64 KPTI tag capacity must be 2047");
            Assert(ContextTagCache.ComputeTagForTask(1u) == 1, "Task 1 must map to tag 1");
            Assert(ContextTagCache.ComputeTagForTask(2047u) == 2047, "Task 2047 must map to tag 2047");
            Assert(ContextTagCache.ComputeTagForTask(2048u) == 1, "Task 2048 must wrap to tag 1");
            Assert(ContextTagCache.ComputeKptiUserPcid(1) == 0x0801, "KPTI user PCID must set bit 11");
            Assert(ContextTagCache.ComputeKptiUserPcid(2047) == 0x0FFF, "KPTI user PCID for tag 2047 must be 0x0FFF");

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

            for (uint t = 2u; t <= 8u; t++)
            {
                Assert(!ContextTagCache.PrepareDispatch(0u, t, 1u, 0x100000UL + (t * 0x1000UL), 1UL, out ushort wayTag), $"Initial dispatch for set-0 task {t} must miss");
                Assert(wayTag == t, $"Set-0 task {t} expected way tag {t}, got {wayTag}");
            }
            for (uint t = 1u; t <= 8u; t++)
            {
                uint gen = t == 1u ? 2u : 1u;
                ulong ep = t == 1u ? 2UL : 1UL;
                Assert(ContextTagCache.PrepareDispatch(0u, t, gen, 0x100000UL + (t == 1u ? 0UL : (t * 0x1000UL)), ep, out _), $"All 8 tasks in set 0 must coexist (task {t})");
            }

            Assert(ContextTagCache.PrepareDispatch(0u, 1u, 2u, 0x100000UL, 2UL, out _), "Refresh task 1 recency");
            Assert(!ContextTagCache.PrepareDispatch(0u, 2049u, 1u, 0x300000UL, 1UL, out ushort lruTag), "9th task in set 0 must miss and evict LRU way");
            Assert(lruTag == 2, $"LRU eviction must replace task 2 (tag 2), got tag {lruTag}");
            Assert(ContextTagCache.PrepareDispatch(0u, 1u, 2u, 0x100000UL, 2UL, out _), "Recently used task 1 must remain hot after 9th-way eviction");
            Assert(!ContextTagCache.PrepareDispatch(0u, 2u, 1u, 0x102000UL, 1UL, out _), "Evicted task 2 must miss when returning to CPU 0");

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

        /// <summary>Verifies direct handoff 4-hop cap, remaining-deadline enforcement, older-runnable-thread refusal, and sole-waiter Call 5 capture.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestDirectHandoffPolicyAndChannelCapture(Action resetKernelWorld)
        {
            resetKernelWorld();
            TicklessPolicy.Reset();
            TicklessPolicy.SetActiveCpuCount(4u);

            ulong quantum = 1_600_000UL;
            ulong deadline = 10_000_000UL + quantum;
            Assert(TicklessPolicy.CanContinueDirectHandoff(0u, 10_100_000UL, deadline, quantum), "Hop 0 with remaining budget must allow handoff");
            Assert(TicklessPolicy.CanContinueDirectHandoff(3u, 11_000_000UL, deadline, quantum), "Hop 3 with remaining budget must allow handoff");
            Assert(!TicklessPolicy.CanContinueDirectHandoff(TicklessPolicy.MaxDirectHandoffHops, 10_100_000UL, deadline, quantum),
                "Hop 4 must stop direct handoff chain");
            Assert(!TicklessPolicy.CanContinueDirectHandoff(0u, deadline, deadline, quantum),
                "Expired slice deadline must stop direct handoff");
            Assert(!TicklessPolicy.CanContinueDirectHandoff(0u, deadline - (quantum / 32UL), deadline, quantum),
                "Nearly-expired slice below minimum threshold must stop direct handoff");

            TicklessPolicy.SetDirectHandoffHint(0u, sourceThreadId: 10u, targetThreadId: 20u, targetGen: 7u);
            Assert(!TicklessPolicy.TryConsumeDirectHandoffHint(0u, sourceThreadId: 11u, out _, out _),
                "Mismatched source thread must not consume another thread's hint");
            Assert(!TicklessPolicy.TryConsumeDirectHandoffHint(0u, sourceThreadId: 10u, out _, out _),
                "Failed consume must still clear stale hint");

            TicklessPolicy.SetDirectHandoffHint(0u, sourceThreadId: 10u, targetThreadId: 20u, targetGen: 7u);
            Assert(TicklessPolicy.TryConsumeDirectHandoffHint(0u, sourceThreadId: 10u, out uint claimedTid, out uint claimedGen) &&
                claimedTid == 20u && claimedGen == 7u,
                "Matching source thread must consume recorded handoff hint");
            Assert(!TicklessPolicy.TryConsumeDirectHandoffHint(0u, sourceThreadId: 10u, out _, out _),
                "Consumed hint must not fire twice");

            Assert(TicklessPolicy.Enqueue(0u, 20u), "Enqueue target thread on local CPU 0 failed");
            Assert(TicklessPolicy.TryClaimDirectHandoff(0u, 20u), "Sole thread on local CPU 0 must be claimable for direct handoff");
            Assert(TicklessPolicy.GetRunnableCount(0u) == 0u, "Claimed thread must be removed from local runqueue");

            Assert(TicklessPolicy.Enqueue(0u, 30u), "Enqueue older runnable thread on CPU 0 failed");
            Assert(TicklessPolicy.Enqueue(0u, 20u), "Enqueue peer thread behind older thread failed");
            Assert(!TicklessPolicy.TryClaimDirectHandoff(0u, 20u), "Direct handoff must refuse when an older runnable thread is queued locally");
            Assert(TicklessPolicy.GetRunnableCount(0u) == 2u, "Refused direct handoff must preserve both queued threads");
            TicklessPolicy.ClearAllQueues();

            Assert(TicklessPolicy.Enqueue(1u, 20u), "Enqueue target thread on idle remote CPU 1 failed");
            Assert(TicklessPolicy.TryClaimDirectHandoff(0u, 20u), "Local CPU 0 with empty queue must claim sole target from remote CPU 1");
            Assert(TicklessPolicy.GetRunnableCount(1u) == 0u, "Remote claim must pop target from remote CPU 1");

            Assert(TicklessPolicy.Enqueue(1u, 30u), "Enqueue older thread on remote CPU 1 failed");
            Assert(TicklessPolicy.Enqueue(1u, 20u), "Enqueue peer behind older thread on remote CPU 1 failed");
            Assert(!TicklessPolicy.TryClaimDirectHandoff(0u, 20u), "Remote direct handoff must refuse when remote queue holds an older thread");
            Assert(TicklessPolicy.TryClaimDirectHandoff(0u, 20u, donorHasCredit: true), "Credited donor must claim peer behind non-boosted remote thread");
            Assert(TicklessPolicy.GetRunnableCount(1u) == 1u, "Credited remote claim must preserve older remote thread");
            Assert(TicklessPolicy.EnqueueFront(0u, 40u, setBoostWake: true), "Enqueue local boosted waiter failed");
            Assert(TicklessPolicy.Enqueue(1u, 20u), "Re-enqueue peer on remote CPU 1 failed");
            Assert(!TicklessPolicy.TryClaimDirectHandoff(0u, 20u, donorHasCredit: true), "Credited donor must yield when a different boosted waiter sits on local CPU");
            TicklessPolicy.ClearAllQueues();

            TaskControlBlock* taskA = TaskManager.CreateHostTask(TaskFlags.None);
            TaskControlBlock* taskB = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(taskA != null && taskB != null, "Channel handoff test tasks failed");
            Assert(VmoStore.Create(taskA, 4096UL, 0UL, out ulong ringVmo) == KernelStatus.Ok, "Ring VMO create failed");
            Assert(ChannelStore.CreateChannel(taskA, ringVmo, 16u, out ulong epA, out ulong epB) == KernelStatus.Ok, "ChannelCreate failed");

            ChannelStore.BeginWait(taskA, callerThreadId: 5u, callerCpuId: 0u, 0UL, epB, 1u, WaitMode.WaitAny, TicklessPolicy.NoDeadline, 1000UL,
                out KernelStatus wSt, out _, out bool blocked);
            Assert(wSt == KernelStatus.Ok && blocked, "Single waiter must block on epB");
            Assert(ChannelStore.Signal(taskA, epA, 2000UL, out uint singleTid, out uint singleGen) == KernelStatus.Ok, "Single waiter Signal failed");
            Assert(singleTid == 5u && singleGen == 1u, $"Single waiter Signal must report thread 5 gen 1, got tid={singleTid} gen={singleGen}");

            ChannelStore.BeginWait(taskA, callerThreadId: 6u, callerCpuId: 0u, 0UL, epB, 1u, WaitMode.WaitAny, TicklessPolicy.NoDeadline, 3000UL,
                out _, out _, out bool b6);
            ChannelStore.BeginWait(taskA, callerThreadId: 7u, callerCpuId: 1u, 0UL, epB, 1u, WaitMode.WaitAny, TicklessPolicy.NoDeadline, 3000UL,
                out _, out _, out bool b7);
            Assert(b6 && b7, "Two waiters must block");
            Assert(ChannelStore.Signal(taskA, epA, 4000UL, out uint multiTid, out _) == KernelStatus.Ok, "Two-waiter Signal failed");
            Assert(multiTid == 6u, "Signal wakes one channel consumer at a time when SignalPending is consumed");
            ChannelStore.CancelThreadWaitLocked(7u);

            Assert(ChannelStore.Signal(taskA, epA, 5000UL, out uint noWaiterTid, out uint noWaiterGen) == KernelStatus.Ok, "Zero-waiter Signal failed");
            Assert(noWaiterTid == 0u && noWaiterGen == 0u, "Zero-waiter Signal must report no handoff target");

            TaskManager.DestroyHostTask(taskB);
            TaskManager.DestroyHostTask(taskA);
            AuditReport finalAudit = KernelAudit.VerifyAll();
            Assert(finalAudit.Passed && finalAudit.FrameAccountingDelta == 0UL, "Direct handoff post-test audit must conserve every frame");
        }

        /// <summary>Verifies range TLB shootdowns up to 32 pages, no-op reprotect elision, local tag preservation, and >32-page full-flush escalation.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestRangeShootdownNoOpReprotectAndLocalTagPreserve(Action resetKernelWorld)
        {
            resetKernelWorld();
            TaskControlBlock* task = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(task != null, "Range shootdown test task creation failed");

            uint localCpu = KernelPlatform.GetCurrentCpuId();
            uint remoteCpu = (localCpu + 1u) & 63u;
            CpuMask.AtomicSet(&task->ActiveCpuMask, localCpu);
            CpuMask.AtomicSet(&task->EverLoadedCpuMask, localCpu);
            CpuMask.AtomicSet(&task->EverLoadedCpuMask, remoteCpu);

            ulong vmoSize = 40UL * PageTables.Page4K;
            Assert(VmoStore.Create(task, vmoSize, 0UL, out ulong vmoHandle) == KernelStatus.Ok, "Range test VMO create failed");
            ulong baseVirt = 0x0000_0030_0000_0000UL;
            Assert(VmoStore.Map(task, 0UL, vmoHandle, baseVirt, 0UL, vmoSize, MapProt.Read | MapProt.Write, out _) == KernelStatus.Ok, "Range test VMO map failed");

            Assert(!ContextTagCache.PrepareDispatch(localCpu, task->TaskId, task->ObjectGeneration, task->Pml4Physical, task->Pml4MutationEpoch, out ushort tag), "Initial local dispatch must miss");
            Assert(!ContextTagCache.PrepareDispatch(remoteCpu, task->TaskId, task->ObjectGeneration, task->Pml4Physical, task->Pml4MutationEpoch, out _), "Initial remote dispatch must miss");

            ulong shootsBefore = KernelPlatform.TlbShootdownCount;
            ulong flushesBefore = KernelPlatform.TlbFlushCount;
            ulong invlpgBefore = KernelPlatform.InvlpgCount;
            ulong epochBefore = task->Pml4MutationEpoch;

            Assert(VmoStore.Map(task, 0UL, vmoHandle, baseVirt, 0UL, 4UL * PageTables.Page4K, MapProt.Read | MapProt.Write | MapProt.Replace, out _) == KernelStatus.Ok, "No-op reprotect failed");
            Assert(KernelPlatform.TlbShootdownCount == shootsBefore, "No-op reprotect must not trigger TLB shootdown");
            Assert(task->Pml4MutationEpoch == epochBefore, "No-op reprotect must not bump Pml4MutationEpoch");

            Assert(VmoStore.Map(task, 0UL, vmoHandle, baseVirt, 0UL, 4UL * PageTables.Page4K, MapProt.Read | MapProt.Replace, out _) == KernelStatus.Ok, "4-page RW->RO reprotect failed");
            Assert(KernelPlatform.TlbShootdownCount == shootsBefore + 1UL, "4-page reprotect must issue 1 shootdown");
            Assert(KernelPlatform.TlbFlushCount == flushesBefore, "4-page reprotect must use range shootdown rather than full flush");
            Assert(KernelPlatform.InvlpgCount == invlpgBefore + 4UL, "4-page reprotect must record 4 page invalidations");
            Assert(ContextTagCache.PrepareDispatch(localCpu, task->TaskId, task->ObjectGeneration, task->Pml4Physical, task->Pml4MutationEpoch, out _), "Local CPU tag must stay hot after range reprotect");
            Assert(!ContextTagCache.PrepareDispatch(remoteCpu, task->TaskId, task->ObjectGeneration, task->Pml4Physical, task->Pml4MutationEpoch, out _), "Inactive remote CPU tag must be invalidated");

            shootsBefore = KernelPlatform.TlbShootdownCount;
            flushesBefore = KernelPlatform.TlbFlushCount;
            invlpgBefore = KernelPlatform.InvlpgCount;
            Assert(VmoStore.Map(task, 0UL, vmoHandle, baseVirt, 0UL, 4UL * PageTables.Page4K, MapProt.None, out _) == KernelStatus.Ok, "4-page unmap failed");
            Assert(KernelPlatform.TlbShootdownCount == shootsBefore + 1UL, "4-page unmap must issue 1 shootdown");
            Assert(KernelPlatform.TlbFlushCount == flushesBefore, "4-page unmap must use range shootdown rather than full flush");
            Assert(KernelPlatform.InvlpgCount == invlpgBefore + 4UL, "4-page unmap must record 4 page invalidations");
            Assert(ContextTagCache.PrepareDispatch(localCpu, task->TaskId, task->ObjectGeneration, task->Pml4Physical, task->Pml4MutationEpoch, out _), "Local CPU tag must stay hot after range unmap");

            shootsBefore = KernelPlatform.TlbShootdownCount;
            flushesBefore = KernelPlatform.TlbFlushCount;
            Assert(VmoStore.Map(task, 0UL, vmoHandle, baseVirt + (4UL * PageTables.Page4K), 4UL * PageTables.Page4K, 36UL * PageTables.Page4K, MapProt.None, out _) == KernelStatus.Ok, "36-page unmap failed");
            Assert(KernelPlatform.TlbShootdownCount == shootsBefore + 1UL, "36-page unmap must issue 1 shootdown");
            Assert(KernelPlatform.TlbFlushCount == flushesBefore + 1UL, "36-page unmap (>32 pages) must escalate to full flush");
            Assert(ContextTagCache.TryReadSlot(localCpu, tag, out ContextTagSlot afterFull) && afterFull.MutationEpoch == 0UL, "Full flush unmap must invalidate local CPU tag");

            Assert(VmoStore.Create(task, 8UL * PageTables.Page4K, 0UL, out ulong smallVmo) == KernelStatus.Ok, "Small VMO create failed");
            Assert(VmoStore.Map(task, 0UL, smallVmo, baseVirt, 0UL, 8UL * PageTables.Page4K, MapProt.Read | MapProt.Write, out _) == KernelStatus.Ok, "Small VMO map failed");
            Assert(!ContextTagCache.PrepareDispatch(localCpu, task->TaskId, task->ObjectGeneration, task->Pml4Physical, task->Pml4MutationEpoch, out _), "Post-map dispatch must prime local tag");
            flushesBefore = KernelPlatform.TlbFlushCount;
            invlpgBefore = KernelPlatform.InvlpgCount;
            Assert(TaskManager.TryResolveHandleLocked(task, smallVmo, ObjectKind.Vmo, out CapabilitySlot* smallSlot), "Small VMO slot lookup failed");
            Assert(VmoStore.CloseVmoHandleLocked(task, smallSlot, HandleCodec.GetSlotIndex(smallVmo)) == KernelStatus.Ok, "Small VMO close failed");
            Assert(KernelPlatform.TlbFlushCount == flushesBefore, "Single-mapping 8-page VMO close must use range shootdown rather than full flush");
            Assert(KernelPlatform.InvlpgCount == invlpgBefore + 8UL, "Single-mapping 8-page VMO close must record 8 page invalidations");
            Assert(ContextTagCache.PrepareDispatch(localCpu, task->TaskId, task->ObjectGeneration, task->Pml4Physical, task->Pml4MutationEpoch, out _), "Local CPU tag must stay hot after single-mapping 8-page VMO close");

            TaskManager.DestroyHostTask(task);
            AuditReport audit = KernelAudit.VerifyAll();
            Assert(audit.Passed && audit.FrameAccountingDelta == 0UL, "Range shootdown test must conserve every frame");
        }

        /// <summary>Builds a minimal checksummed ACPI v2 RSDP and XSDT pair and verifies bounded rsdpLen validation.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestAcpiSdtRsdpLengthValidation(Action resetKernelWorld)
        {
            resetKernelWorld();
            const ulong rsdpPhys = 0x0010_0000UL;
            const ulong xsdtPhys = 0x0010_2000UL;
            byte* rsdp = (byte*)KernelPlatform.PhysToVirt(rsdpPhys);
            byte* xsdt = (byte*)KernelPlatform.PhysToVirt(xsdtPhys);

            *(uint*)(xsdt + 0) = AcpiSdt.XsdtSignature;
            *(uint*)(xsdt + 4) = 36u;
            xsdt[9] = ComputeAcpiChecksumByte(xsdt, 36u);

            WriteValidRsdpV2(rsdp, xsdtPhys, 36u);
            Assert(AcpiSdt.TryResolveRootSdt(rsdpPhys, out _, out uint entryCount, out bool is64) && is64 && entryCount == 0u,
                "Valid 36-byte ACPI v2 RSDP with valid checksums must resolve XSDT");

            WriteValidRsdpV2(rsdp, xsdtPhys, 4096u);
            Assert(!AcpiSdt.TryResolveRootSdt(rsdpPhys, out _, out _, out _),
                "Oversized 4096-byte ACPI v2 RSDP must be rejected even with matching checksum");

            WriteValidRsdpV2(rsdp, xsdtPhys, 35u);
            Assert(!AcpiSdt.TryResolveRootSdt(rsdpPhys, out _, out _, out _),
                "Truncated 35-byte ACPI v2 RSDP must be rejected");

            WriteValidRsdpV2(rsdp, xsdtPhys, 36u);
            rsdp[21] ^= 0xFF;
            Assert(!AcpiSdt.TryResolveRootSdt(rsdpPhys, out _, out _, out _),
                "ACPI v2 RSDP with corrupted extended checksum must be rejected");
        }

        /// <summary>Populates a synthetic ACPI v2 RSDP buffer with valid v1 and extended checksum bytes.</summary>
        /// <param name="rsdp">Destination writable RSDP buffer.</param>
        /// <param name="xsdtPhys">Physical address of the synthetic XSDT.</param>
        /// <param name="rsdpLen">Length field encoded in the RSDP.</param>
        private static void WriteValidRsdpV2(byte* rsdp, ulong xsdtPhys, uint rsdpLen)
        {
            uint clearLen = rsdpLen > 36u ? rsdpLen : 36u;
            for (uint i = 0; i < clearLen; i++)
            {
                rsdp[i] = 0;
            }
            *(ulong*)(rsdp + 0) = AcpiSdt.RsdpSignature;
            rsdp[15] = 2;
            *(uint*)(rsdp + 20) = rsdpLen;
            *(ulong*)(rsdp + 24) = xsdtPhys;
            rsdp[8] = ComputeAcpiChecksumByte(rsdp, 20u);
            rsdp[32] = ComputeAcpiChecksumByte(rsdp, rsdpLen);
        }

        /// <summary>Computes the byte value that makes the sum of <paramref name="len"/> bytes equal 0 modulo 256.</summary>
        /// <param name="ptr">Buffer start pointer.</param>
        /// <param name="len">Total byte count.</param>
        /// <returns>Checksum byte value.</returns>
        private static byte ComputeAcpiChecksumByte(byte* ptr, uint len)
        {
            byte sum = 0;
            for (uint i = 0; i < len; i++)
            {
                sum = (byte)(sum + ptr[i]);
            }
            return (byte)(0 - sum);
        }

        /// <summary>Verifies version 1 BASALT.SLOT parsing accepts zero ReservedFlags and rejects non-zero ReservedFlags even with a valid CRC-32.</summary>
        private static void TestSlotStateReservedFlagsRejected()
        {
            byte* buf = stackalloc byte[BasaltSlotState.SlotRecordBytes];
            BasaltSlotRecord validRec = default;
            validRec.Magic = BasaltSlotState.ExpectedMagic;
            validRec.Version = BasaltSlotState.ExpectedVersion;
            validRec.State = BootSlotLifecycleState.Confirmed;
            validRec.ReservedFlags = 0u;
            BasaltSlotState.Serialize(in validRec, buf);
            Assert(BasaltSlotState.TryParse(buf, BasaltSlotState.SlotRecordBytes, out _),
                "Valid version 1 BASALT.SLOT record with ReservedFlags=0 must parse");

            BasaltSlotRecord badRec = validRec;
            badRec.ReservedFlags = 0xDEAD_BEEFu;
            BasaltSlotState.Serialize(in badRec, buf);
            Assert(!BasaltSlotState.TryParse(buf, BasaltSlotState.SlotRecordBytes, out _),
                "Version 1 BASALT.SLOT record with non-zero ReservedFlags must be rejected");
        }

        /// <summary>Verifies signed BOOT.CFG verification rejects trailing non-empty lines and hash lines placed after # sig_rsa2048=.</summary>
        private static void TestBootSetRejectsLinesAfterSignature()
        {
            byte[] kernel = MakeSyntheticPe32Plus(0x8664, 0x01);
            byte[][] sips = new byte[BootSetAuthenticator.RequiredBaseSipCount][];
            for (int i = 0; i < sips.Length; i++)
            {
                sips[i] = MakeSyntheticPe32Plus(0x8664, (byte)(0x10 + i));
            }
            ulong[] tags = new ulong[]
            {
                0x0000_0000_4943_4841UL,
                0x0045_4C4F_534E_4F43UL,
                0x0000_0000_0000_5346UL,
                0x0000_0000_0054_454EUL,
                0x0000_0000_454D_564EUL,
                0x5349_5652_4550_5553UL,
                0x0000_0000_4943_4858UL
            };

            string validCfg = BootSetManifestBuilder.BuildSignedBootCfg(
                isArm64: false,
                "root=SUPERVISOR profile=default auto_halt=0",
                "1.0.0",
                kernel,
                sips);
            Assert(InvokeBootSetAuth(Encoding.ASCII.GetBytes(validCfg), 0x8664u, kernel, tags, sips) == BootSetAuthResult.Ok,
                "Valid signed BOOT.CFG must pass VerifyBootSet");

            string trailingCfg = validCfg + "# kernel_sha256=" + new string('a', 64) + "\n";
            Assert(InvokeBootSetAuth(Encoding.ASCII.GetBytes(trailingCfg), 0x8664u, kernel, tags, sips) == BootSetAuthResult.InvalidManifest,
                "BOOT.CFG with # kernel_sha256= after # sig_rsa2048= must return InvalidManifest");

            string[] lines = validCfg.Split('\n', StringSplitOptions.RemoveEmptyEntries);
            StringBuilder moved = new StringBuilder();
            string sigLine = string.Empty;
            string kernelLine = string.Empty;
            for (int i = 0; i < lines.Length; i++)
            {
                if (lines[i].StartsWith("# sig_rsa2048=", StringComparison.Ordinal))
                {
                    sigLine = lines[i];
                }
                else if (lines[i].StartsWith("# kernel_sha256=", StringComparison.Ordinal))
                {
                    kernelLine = lines[i];
                }
            }
            for (int i = 0; i < lines.Length; i++)
            {
                if (lines[i].StartsWith("# sig_rsa2048=", StringComparison.Ordinal) ||
                    lines[i].StartsWith("# kernel_sha256=", StringComparison.Ordinal))
                {
                    continue;
                }
                moved.Append(lines[i]).Append('\n');
            }
            moved.Append(sigLine).Append('\n').Append(kernelLine).Append('\n');
            Assert(InvokeBootSetAuth(Encoding.ASCII.GetBytes(moved.ToString()), 0x8664u, kernel, tags, sips) == BootSetAuthResult.InvalidManifest,
                "BOOT.CFG with # sig_rsa2048= placed before # kernel_sha256= must return InvalidManifest");
        }

        /// <summary>Creates a minimal 256-byte PE32+ image header suitable for BootSetAuthenticator unit tests.</summary>
        /// <param name="machine">PE32+ COFF machine value.</param>
        /// <param name="seedByte">Distinct payload byte.</param>
        /// <returns>Synthetic PE32+ image bytes.</returns>
        private static byte[] MakeSyntheticPe32Plus(ushort machine, byte seedByte)
        {
            byte[] img = new byte[256];
            img[0] = (byte)'M';
            img[1] = (byte)'Z';
            img[0x3C] = 0x40;
            img[0x40] = (byte)'P';
            img[0x41] = (byte)'E';
            img[0x44] = (byte)(machine & 0xFFu);
            img[0x45] = (byte)((machine >> 8) & 0xFFu);
            img[0x58] = 0x0B;
            img[0x59] = 0x02;
            img[0x80] = seedByte;
            return img;
        }

        /// <summary>Invokes <see cref="BootSetAuthenticator.VerifyBootSet"/> over managed test byte arrays.</summary>
        /// <param name="cfgBytes">ASCII BOOT.CFG bytes.</param>
        /// <param name="expectedMachine">Expected PE32+ machine code.</param>
        /// <param name="kernelBytes">Kernel image bytes.</param>
        /// <param name="tags">Canonical staged SIP tags.</param>
        /// <param name="sips">Canonical staged SIP byte arrays.</param>
        /// <returns>Authentication result code.</returns>
        private static BootSetAuthResult InvokeBootSetAuth(
            byte[] cfgBytes,
            uint expectedMachine,
            byte[] kernelBytes,
            ulong[] tags,
            byte[][] sips)
        {
            BootConfig parsed = BootOptions.CreateDefault();
            fixed (byte* cfgPtr = cfgBytes)
            fixed (byte* kernPtr = kernelBytes)
            fixed (ulong* tagPtr = tags)
            {
                BootOptions.ParseAscii(cfgPtr, cfgBytes.Length, BootConfigSource.BootCfgFile, ref parsed);
                byte** dataPtrs = stackalloc byte*[sips.Length];
                nuint* lens = stackalloc nuint[sips.Length];
                GCHandle[] pins = new GCHandle[sips.Length];
                try
                {
                    for (int i = 0; i < sips.Length; i++)
                    {
                        pins[i] = GCHandle.Alloc(sips[i], GCHandleType.Pinned);
                        dataPtrs[i] = (byte*)pins[i].AddrOfPinnedObject();
                        lens[i] = (nuint)sips[i].Length;
                    }
                    return BootSetAuthenticator.VerifyBootSet(
                        cfgPtr,
                        cfgBytes.Length,
                        in parsed,
                        loadOptionsOverrideForbidden: false,
                        expectedMachine,
                        kernPtr,
                        (nuint)kernelBytes.Length,
                        (uint)sips.Length,
                        tagPtr,
                        dataPtrs,
                        lens);
                }
                finally
                {
                    for (int i = 0; i < pins.Length; i++)
                    {
                        if (pins[i].IsAllocated)
                        {
                            pins[i].Free();
                        }
                    }
                }
            }
        }
    }
}
