using System;
using Basalt.Kernel.Arch;
using Basalt.Kernel.Audit;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Io;
using Basalt.Kernel.Ipc;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Sched;
using Basalt.Kernel.Tasks;

namespace Basalt.Kernel.Tests
{
    /// <summary>Adversarial host regression suite covering autonomous HWP idle policy, hierarchical subtree resource quotas, and cycle-accounted scheduler fairness.</summary>
    internal static unsafe class TaskQuotaAndSchedulerHardeningTests
    {
        /// <summary>Executes all M1a, M3, and M4 adversarial host hardening checks.</summary>
        /// <param name="resetKernelWorld">Callback resetting the 32 MB host arena, allocator, PML4, and kernel stores.</param>
        internal static void Run(Action resetKernelWorld)
        {
            TestHwpPowerPolicyMatrix();
            TestSiblingForkBombAndNestedAttenuation(resetKernelWorld);
            TestSparsePageTableAndHandleTableQuotas(resetKernelWorld);
            TestVmoOverflowBlocksAndLinearTransferAtCap(resetKernelWorld);
            TestCrossTaskVmoLaunderingAndIommuQuarantine(resetKernelWorld);
            TestSchedulerSleepCreditAntiGamingAndAntiStarvation(resetKernelWorld);
        }

        /// <summary>Asserts a Boolean invariant and throws with <paramref name="message"/> on failure.</summary>
        /// <param name="cond">Boolean condition.</param>
        /// <param name="message">Failure diagnostic message.</param>
        private static void Assert(bool cond, string message)
        {
            if (!cond)
            {
                throw new InvalidOperationException($"[Suite20-QuotaFairness] {message}");
            }
        }

        /// <summary>Packs max handles (low 32) and max threads (high 32) for Call 10 ResourceQuota.</summary>
        /// <param name="maxHandles">Maximum live capability handles in the subtree, or 0 for unlimited.</param>
        /// <param name="maxThreads">Maximum live threads in the subtree, or 0 for unlimited.</param>
        /// <returns>Packed 64-bit Call 10 Arg5 value.</returns>
        private static ulong PackHandlesThreads(uint maxHandles, uint maxThreads)
        {
            return ((ulong)maxThreads << 32) | (ulong)maxHandles;
        }

        /// <summary>Verifies bare-metal HWP gating, hypervisor lockout, inverted capability clamping, and EPP masking.</summary>
        private static void TestHwpPowerPolicyMatrix()
        {
            Assert(!HwpPowerPolicy.ShouldConfigureBareMetalHwp(hasHwp: true, isHypervisorPresent: true), "Hypervisor guest must never write HWP MSRs");
            Assert(!HwpPowerPolicy.ShouldConfigureBareMetalHwp(hasHwp: false, isHypervisorPresent: false), "CPU without HWP must skip HWP MSRs");
            Assert(HwpPowerPolicy.ShouldConfigureBareMetalHwp(hasHwp: true, isHypervisorPresent: false), "Bare-metal HWP CPU must enable HWP");

            ulong normalCaps = 0x0000_0000_0414_1E30UL;
            ulong reqWithEpp = HwpPowerPolicy.ComputeAutonomousHwpRequest(0xABCD_0000_00FF_FFFFUL, normalCaps, hasHwpEpp: true);
            Assert((reqWithEpp & 0xFFUL) == 0x04UL, "Normal HWP min must match lowest performance 0x04");
            Assert(((reqWithEpp >> 8) & 0xFFUL) == 0x30UL, "Normal HWP max must match highest performance 0x30");
            Assert(((reqWithEpp >> 16) & 0xFFUL) == 0UL, "Autonomous HWP desired performance must be 0");
            Assert(((reqWithEpp >> 24) & 0xFFUL) == HwpPowerPolicy.BalancedEnergyPerformancePreference, "HWP EPP must equal balanced 0x80 when supported");
            Assert((reqWithEpp >> 32) == 0xABCD_0000UL, "Upper HWP request bits must be preserved");

            ulong reqNoEpp = HwpPowerPolicy.ComputeAutonomousHwpRequest(0x0000_0000_5500_0000UL, normalCaps, hasHwpEpp: false);
            Assert(((reqNoEpp >> 24) & 0xFFUL) == 0x55UL, "HWP EPP bits must be preserved untouched when CPUID lacks HWP EPP");

            ulong invertedCaps = 0x0000_0000_3000_0010UL;
            ulong clampedInv = HwpPowerPolicy.ComputeAutonomousHwpRequest(0UL, invertedCaps, hasHwpEpp: true);
            Assert((clampedInv & 0xFFUL) == 0x30UL && ((clampedInv >> 8) & 0xFFUL) == 0xFFUL, "Inverted lowest > highest must clamp max >= min");

            ulong zeroCaps = 0UL;
            ulong clampedZero = HwpPowerPolicy.ComputeAutonomousHwpRequest(0UL, zeroCaps, hasHwpEpp: false);
            Assert((clampedZero & 0xFFUL) == 1UL && ((clampedZero >> 8) & 0xFFUL) == 0xFFUL && ((clampedZero >> 16) & 0xFFUL) == 0UL, "Zero capabilities must clamp to min=1 max=0xFF desired=0");
        }

        /// <summary>Verifies 32-way sibling fork-tree containment, nested sub-group attenuation, and > 32 depth rejection.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestSiblingForkBombAndNestedAttenuation(Action resetKernelWorld)
        {
            resetKernelWorld();
            TaskControlBlock* root = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(root != null, "Root task create failed");

            KernelStatus parentSt = SyscallContractCore.DispatchDualTargetCall(
                root,
                10UL,
                (ulong)TaskFlags.ResourceQuota,
                0UL,
                0UL,
                0UL,
                40UL,
                PackHandlesThreads(16u, 8u),
                1UL,
                out ulong parentCap,
                out _);
            Assert(parentSt == KernelStatus.Ok && parentCap != 0UL, "Parent quota task create failed");
            Assert(TaskManager.TryResolveHandle(root, parentCap, ObjectKind.Task, out CapabilitySlot* pSlot), "Resolve parentCap failed");
            TaskControlBlock* parent = TaskManager.GetTaskById(pSlot->ObjectId);
            Assert(parent != null && parent->QuotaGroupId != 0u, "Parent quota group missing");

            ulong* siblings = stackalloc ulong[32];
            int created = 0;
            bool hitOom = false;
            for (int i = 0; i < 32; i++)
            {
                KernelStatus st = SyscallContractCore.DispatchDualTargetCall(
                    parent,
                    10UL,
                    0UL,
                    0UL,
                    0UL,
                    0UL,
                    0UL,
                    0UL,
                    (ulong)(i + 2),
                    out ulong sibCap,
                    out _);
                if (st == KernelStatus.Ok)
                {
                    siblings[created++] = sibCap;
                }
                else
                {
                    Assert(st == KernelStatus.OutOfMemory, "Sibling fork bomb must fail with OutOfMemory");
                    hitOom = true;
                    break;
                }
            }
            Assert(hitOom && created > 0 && created < 16, "32-way sibling fork bomb must stop inside 40-frame subtree budget");
            Assert(KernelAudit.VerifyAll().Passed, "KernelAudit failed during sibling fork bomb");

            for (int i = 0; i < created; i++)
            {
                Assert(SyscallContractCore.DispatchDualTargetCall(parent, 3UL, siblings[i], 0UL, 0UL, 0UL, 0UL, 0UL, 100UL, out _, out _) == KernelStatus.Ok, "Close sibling failed");
            }
            Assert(KernelAudit.VerifyAll().Passed, "KernelAudit failed after sibling cleanup");

            KernelStatus subSt = SyscallContractCore.DispatchDualTargetCall(
                parent,
                10UL,
                (ulong)TaskFlags.ResourceQuota,
                0UL,
                0UL,
                0UL,
                9999UL,
                PackHandlesThreads(999u, 999u),
                200UL,
                out ulong subCap,
                out _);
            Assert(subSt == KernelStatus.Ok && subCap != 0UL, "Nested sub-group create failed");
            Assert(TaskManager.TryResolveHandle(parent, subCap, ObjectKind.Task, out CapabilitySlot* subSlot), "Resolve subCap failed");
            TaskControlBlock* sub = TaskManager.GetTaskById(subSlot->ObjectId);
            Assert(sub != null && sub->QuotaGroupId != 0u && sub->QuotaGroupId != parent->QuotaGroupId, "Nested child must get distinct sub-group");
            TaskQuotaGroup* subGrp = TaskQuotaStore.TryGetGroupLocked(sub->QuotaGroupId);
            Assert(subGrp != null && subGrp->MaxFrames == 40UL && subGrp->MaxHandles == 16u && subGrp->MaxThreads == 8u, "Nested sub-group limits must clamp to enclosing parent");

            Assert(SyscallContractCore.DispatchDualTargetCall(parent, 3UL, subCap, 0UL, 0UL, 0UL, 0UL, 0UL, 201UL, out _, out _) == KernelStatus.Ok, "Close subCap failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(root, 3UL, parentCap, 0UL, 0UL, 0UL, 0UL, 0UL, 202UL, out _, out _) == KernelStatus.Ok, "Close parentCap failed");

            TaskControlBlock* chainParent = root;
            ulong* chainCaps = stackalloc ulong[TaskQuotaStore.MaxHierarchyDepth + 2];
            TaskControlBlock** chainOwners = stackalloc TaskControlBlock*[TaskQuotaStore.MaxHierarchyDepth + 2];
            int depthCreated = 0;
            bool depthBlocked = false;
            for (int d = 0; d < TaskQuotaStore.MaxHierarchyDepth + 2; d++)
            {
                KernelStatus dSt = SyscallContractCore.DispatchDualTargetCall(
                    chainParent,
                    10UL,
                    (ulong)TaskFlags.ResourceQuota,
                    0UL,
                    0UL,
                    0UL,
                    1024UL,
                    PackHandlesThreads(128u, 64u),
                    (ulong)(300 + d),
                    out ulong dCap,
                    out _);
                if (dSt == KernelStatus.Ok)
                {
                    chainOwners[depthCreated] = chainParent;
                    chainCaps[depthCreated] = dCap;
                    depthCreated++;
                    Assert(TaskManager.TryResolveHandle(chainParent, dCap, ObjectKind.Task, out CapabilitySlot* dSlot), "Resolve chain child failed");
                    chainParent = TaskManager.GetTaskById(dSlot->ObjectId);
                }
                else
                {
                    Assert(dSt == KernelStatus.OutOfMemory, "Excessive quota nesting depth must fail with OutOfMemory");
                    depthBlocked = true;
                    break;
                }
            }
            Assert(depthBlocked && depthCreated == TaskQuotaStore.MaxHierarchyDepth, "Quota nesting must cap exactly at MaxHierarchyDepth");
            Assert(KernelAudit.VerifyAll().Passed, "KernelAudit failed at MaxHierarchyDepth");

            Assert(SyscallContractCore.DispatchDualTargetCall(root, 3UL, chainCaps[0], 0UL, 0UL, 0UL, 0UL, 0UL, 400UL, out _, out _) == KernelStatus.Ok, "Close root of chain failed");
            Assert(TaskQuotaStore.ActiveGroupCount == 0u, "Closing quota chain root must reclaim all nested quota groups");
            TaskManager.DestroyTask(root);
            Assert(KernelAudit.VerifyAll().Passed, "KernelAudit failed after fork-tree and depth test");
        }

        /// <summary>Verifies sparse VmoMap page-table frame charging/pruning and > 256 demand-paged handle table frame charging/refunding.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestSparsePageTableAndHandleTableQuotas(Action resetKernelWorld)
        {
            resetKernelWorld();
            TaskControlBlock* root = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(root != null, "Root task create failed");

            KernelStatus childSt = SyscallContractCore.DispatchDualTargetCall(
                root,
                10UL,
                (ulong)TaskFlags.ResourceQuota,
                0UL,
                0UL,
                0UL,
                24UL,
                PackHandlesThreads(64u, 8u),
                1UL,
                out ulong childCap,
                out _);
            Assert(childSt == KernelStatus.Ok, "Sparse-map quota child create failed");
            Assert(TaskManager.TryResolveHandle(root, childCap, ObjectKind.Task, out CapabilitySlot* cSlot), "Resolve childCap failed");
            TaskControlBlock* child = TaskManager.GetTaskById(cSlot->ObjectId);

            Assert(VmoStore.Create(child, PageTables.Page4K, 0UL, out ulong vmoH) == KernelStatus.Ok, "Create 4K VMO failed");
            bool hitPtOom = false;
            ulong mappedCount = 0UL;
            for (ulong i = 0UL; i < 12UL; i++)
            {
                ulong sparseVa = 0x0000_0080_0000_0000UL + (i * 0x0000_0080_0000_0000UL);
                KernelStatus mSt = VmoStore.Map(child, 0UL, vmoH, sparseVa, 0UL, PageTables.Page4K, MapProt.Read | MapProt.Write, out _);
                if (mSt == KernelStatus.Ok)
                {
                    mappedCount++;
                }
                else
                {
                    Assert(mSt == KernelStatus.OutOfMemory, "Sparse page-table bomb must fail with OutOfMemory");
                    hitPtOom = true;
                    break;
                }
            }
            Assert(hitPtOom && mappedCount > 0UL && mappedCount < 10UL, "Sparse page-table allocations must be bounded by MaxFrames");
            Assert(KernelAudit.VerifyAll().Passed, "KernelAudit failed during sparse page-table bomb");

            for (ulong i = 0UL; i < mappedCount; i++)
            {
                ulong sparseVa = 0x0000_0080_0000_0000UL + (i * 0x0000_0080_0000_0000UL);
                Assert(VmoStore.Map(child, 0UL, vmoH, sparseVa, 0UL, PageTables.Page4K, MapProt.None, out _) == KernelStatus.Ok, "Sparse unmap failed");
            }
            Assert(SyscallContractCore.DispatchDualTargetCall(child, 3UL, vmoH, 1UL, 0UL, 0UL, 0UL, 0UL, 2UL, out _, out _) == KernelStatus.Ok, "Destroy VMO failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(root, 3UL, childCap, 0UL, 0UL, 0UL, 0UL, 0UL, 3UL, out _, out _) == KernelStatus.Ok, "Destroy childCap failed");
            Assert(TaskQuotaStore.ActiveGroupCount == 0u, "Quota group leaked after sparse map test");

            KernelStatus hChildSt = SyscallContractCore.DispatchDualTargetCall(
                root,
                10UL,
                (ulong)TaskFlags.ResourceQuota,
                0UL,
                0UL,
                0UL,
                6UL,
                PackHandlesThreads(400u, 4u),
                4UL,
                out ulong hChildCap,
                out _);
            Assert(hChildSt == KernelStatus.Ok, "Handle-table quota child create failed");
            Assert(TaskManager.TryResolveHandle(root, hChildCap, ObjectKind.Task, out CapabilitySlot* hcSlot), "Resolve hChildCap failed");
            TaskControlBlock* hChild = TaskManager.GetTaskById(hcSlot->ObjectId);
            Assert(VmoStore.Create(hChild, PageTables.Page4K, 0UL, out ulong baseVmo) == KernelStatus.Ok, "Create base VMO for handle expansion failed");

            ulong* grants = stackalloc ulong[320];
            int grantCount = 0;
            bool hitFrameLimit = false;
            for (int i = 0; i < 320; i++)
            {
                KernelStatus gSt = VmoStore.Grant(hChild, baseVmo, RightsMask.Read | RightsMask.Map, out ulong gH);
                if (gSt == KernelStatus.Ok)
                {
                    grants[grantCount++] = gH;
                }
                else
                {
                    Assert(gSt == KernelStatus.OutOfMemory, "Demand-paged handle/derived expansion must fail with OutOfMemory");
                    hitFrameLimit = true;
                    break;
                }
            }
            Assert(hitFrameLimit && grantCount > 0 && grantCount < 320, "Handle leaf + derived overflow expansion must respect 6-frame ceiling");
            Assert(KernelAudit.VerifyAll().Passed, "KernelAudit failed during handle table expansion");

            for (int i = 0; i < grantCount; i++)
            {
                Assert(SyscallContractCore.DispatchDualTargetCall(hChild, 3UL, grants[i], 1UL, 0UL, 0UL, 0UL, 0UL, 5UL, out _, out _) == KernelStatus.Ok, "Close grant failed");
            }
            Assert(SyscallContractCore.DispatchDualTargetCall(hChild, 3UL, baseVmo, 1UL, 0UL, 0UL, 0UL, 0UL, 6UL, out _, out _) == KernelStatus.Ok, "Destroy base VMO failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(root, 3UL, hChildCap, 0UL, 0UL, 0UL, 0UL, 0UL, 7UL, out _, out _) == KernelStatus.Ok, "Destroy hChildCap failed");
            TaskManager.DestroyTask(root);
            Assert(TaskQuotaStore.ActiveGroupCount == 0u && KernelAudit.VerifyAll().Passed, "KernelAudit failed after handle expansion test");
        }

        /// <summary>Verifies VmoMappingBlock and VmoDerivedBlock overflow frame accounting and atomic HandleTransfer at MaxHandles.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestVmoOverflowBlocksAndLinearTransferAtCap(Action resetKernelWorld)
        {
            resetKernelWorld();
            TaskControlBlock* root = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(root != null, "Root task create failed");

            KernelStatus pSt = SyscallContractCore.DispatchDualTargetCall(
                root,
                10UL,
                (ulong)TaskFlags.ResourceQuota,
                0UL,
                0UL,
                0UL,
                64UL,
                PackHandlesThreads(4u, 4u),
                1UL,
                out ulong pCap,
                out _);
            Assert(pSt == KernelStatus.Ok, "Create tight-handle parent failed");
            Assert(TaskManager.TryResolveHandle(root, pCap, ObjectKind.Task, out CapabilitySlot* pSlot), "Resolve pCap failed");
            TaskControlBlock* parent = TaskManager.GetTaskById(pSlot->ObjectId);

            Assert(VmoStore.Create(parent, PageTables.Page4K, 0UL, out ulong ringVmo) == KernelStatus.Ok, "Create ring VMO failed");
            Assert(ChannelStore.CreateChannel(parent, ringVmo, 16u, out ulong epA, out ulong epB) == KernelStatus.Ok, "Create channel failed");
            TaskQuotaGroup* grp = TaskQuotaStore.TryGetGroupLocked(parent->QuotaGroupId);
            Assert(grp != null && grp->UsedHandles == 3u, "Expected 3 used handles (ringVmo, epA, epB)");

            KernelStatus cSt = SyscallContractCore.DispatchDualTargetCall(
                parent,
                10UL,
                (ulong)TaskFlags.BootstrapChannel,
                0UL,
                epB,
                0UL,
                0UL,
                0UL,
                2UL,
                out ulong childCap,
                out ulong childEp);
            Assert(cSt == KernelStatus.Ok && childCap != 0UL && childEp != 0UL, "BootstrapChannel move inside same quota group at handle cap must succeed");
            Assert(grp->UsedHandles == 4u, "Expected 4 used handles (ringVmo, epA, childCap, childEp)");
            Assert(TaskManager.TryResolveHandle(parent, childCap, ObjectKind.Task, out CapabilitySlot* chSlot), "Resolve childCap failed");
            TaskControlBlock* child = TaskManager.GetTaskById(chSlot->ObjectId);

            Assert(VmoStore.Create(parent, PageTables.Page4K, 0UL, out _) == KernelStatus.OutOfMemory, "5th handle must be rejected at MaxHandles=4");

            KernelStatus moveSt = ChannelStore.TransferHandle(parent, epA, ringVmo, 3UL, out _);
            Assert(moveSt == KernelStatus.Ok, "Intra-group HandleTransfer at UsedHandles == MaxHandles must succeed");
            Assert(ChannelStore.TransferHandle(child, childEp, 0UL, 4UL, out ulong recvRing) == KernelStatus.Ok && recvRing != 0UL, "Receive ringVmo in child failed");
            Assert(grp->UsedHandles == 4u, "Handle count must remain 4 after intra-group linear move");

            KernelStatus fullOtherSt = SyscallContractCore.DispatchDualTargetCall(
                root,
                10UL,
                (ulong)TaskFlags.ResourceQuota,
                0UL,
                0UL,
                0UL,
                32UL,
                PackHandlesThreads(1u, 4u),
                5UL,
                out ulong otherCap,
                out _);
            Assert(fullOtherSt == KernelStatus.Ok, "Create unrelated full quota group failed");
            Assert(TaskManager.TryResolveHandle(root, otherCap, ObjectKind.Task, out CapabilitySlot* oSlot), "Resolve otherCap failed");
            TaskControlBlock* other = TaskManager.GetTaskById(oSlot->ObjectId);
            Assert(VmoStore.Create(root, PageTables.Page4K, 0UL, out ulong crossRing) == KernelStatus.Ok, "Create cross ring failed");
            Assert(ChannelStore.CreateChannel(root, crossRing, 16u, out ulong rootEp, out ulong otherEpInit) == KernelStatus.Ok, "Create cross channel failed");
            Assert(ChannelStore.TransferHandle(root, rootEp, otherEpInit, 6UL, out _) == KernelStatus.InvalidArgument, "Self-channel transfer must fail");

            Assert(ChannelStore.CreateChannel(root, crossRing, 16u, out ulong bridgeA, out ulong bridgeB) == KernelStatus.Ok, "Create bridge channel failed");
            KernelStatus other2St = SyscallContractCore.DispatchDualTargetCall(
                other,
                10UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                7UL,
                out ulong otherChildCap,
                out _);
            Assert(other2St == KernelStatus.Ok && otherChildCap != 0UL, "Fill other group to 1/1 handle failed");

            TaskQuotaGroup* otherGrp = TaskQuotaStore.TryGetGroupLocked(other->QuotaGroupId);
            Assert(otherGrp != null && otherGrp->UsedHandles == 1u, "Other group must be at 1/1 handle limit");

            Assert(SyscallContractCore.DispatchDualTargetCall(root, 3UL, otherEpInit, 0UL, 0UL, 0UL, 0UL, 0UL, 8UL, out _, out _) == KernelStatus.Ok, "Close unused ep failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(root, 3UL, rootEp, 0UL, 0UL, 0UL, 0UL, 0UL, 9UL, out _, out _) == KernelStatus.Ok, "Close unused rootEp failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(root, 3UL, bridgeA, 0UL, 0UL, 0UL, 0UL, 0UL, 10UL, out _, out _) == KernelStatus.Ok, "Close bridgeA failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(root, 3UL, bridgeB, 0UL, 0UL, 0UL, 0UL, 0UL, 11UL, out _, out _) == KernelStatus.Ok, "Close bridgeB failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(root, 3UL, crossRing, 1UL, 0UL, 0UL, 0UL, 0UL, 12UL, out _, out _) == KernelStatus.Ok, "Destroy crossRing failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(root, 3UL, otherCap, 0UL, 0UL, 0UL, 0UL, 0UL, 13UL, out _, out _) == KernelStatus.Ok, "Close otherCap failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(root, 3UL, pCap, 0UL, 0UL, 0UL, 0UL, 0UL, 14UL, out _, out _) == KernelStatus.Ok, "Close pCap failed");

            KernelStatus ovSt = SyscallContractCore.DispatchDualTargetCall(
                root,
                10UL,
                (ulong)TaskFlags.ResourceQuota,
                0UL,
                0UL,
                0UL,
                32UL,
                PackHandlesThreads(32u, 4u),
                15UL,
                out ulong ovCap,
                out _);
            Assert(ovSt == KernelStatus.Ok, "Create overflow-block test task failed");
            Assert(TaskManager.TryResolveHandle(root, ovCap, ObjectKind.Task, out CapabilitySlot* ovSlot), "Resolve ovCap failed");
            TaskControlBlock* ovTask = TaskManager.GetTaskById(ovSlot->ObjectId);
            TaskQuotaGroup* ovGrp = TaskQuotaStore.TryGetGroupLocked(ovTask->QuotaGroupId);
            Assert(VmoStore.Create(ovTask, PageTables.Page4K, 0UL, out ulong ovVmo) == KernelStatus.Ok, "Create ovVmo failed");
            ulong framesBeforeMapOv = ovGrp->UsedFrames;
            for (ulong m = 0UL; m < 6UL; m++)
            {
                ulong va = 0x0000_0080_0000_0000UL + (m * PageTables.Page4K);
                Assert(VmoStore.Map(ovTask, 0UL, ovVmo, va, 0UL, PageTables.Page4K, MapProt.Read | MapProt.Write, out _) == KernelStatus.Ok, "Overflow VMO map failed");
            }
            Assert(ovGrp->UsedFrames > framesBeforeMapOv, "VmoMappingBlock overflow (>4 mappings) must charge quota frames");
            ulong framesBeforeDerOv = ovGrp->UsedFrames;
            for (int g = 0; g < 10; g++)
            {
                Assert(VmoStore.Grant(ovTask, ovVmo, RightsMask.Read, out _) == KernelStatus.Ok, "Overflow VmoGrant failed");
            }
            Assert(ovGrp->UsedFrames > framesBeforeDerOv, "VmoDerivedBlock overflow (>8 grants) must charge quota frames");
            Assert(KernelAudit.VerifyAll().Passed, "KernelAudit failed with active VMO overflow blocks");

            Assert(SyscallContractCore.DispatchDualTargetCall(root, 3UL, ovCap, 0UL, 0UL, 0UL, 0UL, 0UL, 16UL, out _, out _) == KernelStatus.Ok, "Close ovCap failed");
            TaskManager.DestroyTask(root);
            Assert(TaskQuotaStore.ActiveGroupCount == 0u && KernelAudit.VerifyAll().Passed, "KernelAudit failed after overflow and linear transfer test");
        }

        /// <summary>Verifies cross-task VMO IPC laundering resistance and IOMMU SLPT frame charging plus VT-d timeout quarantine rollup.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestCrossTaskVmoLaunderingAndIommuQuarantine(Action resetKernelWorld)
        {
            resetKernelWorld();
            IommuDomainStore.ActivateHardware(IommuBackendKind.IntelVtd, slptLevels: 4, agawCode: 2, coherent: true);
            DeviceDescriptor desc = default;
            desc.Segment = 0;
            desc.Bdf = 0x0100;
            desc.VendorDeviceId = 0x1234_8086u;
            desc.ClassRev = 0x0108_0200u;
            uint devId = IommuDomainStore.RegisterDiscoveredDevice(in desc);
            Assert(devId != 0u, "Register synthetic PCIe device failed");

            TaskControlBlock* root = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(root != null, "Root task create failed");

            KernelStatus aSt = SyscallContractCore.DispatchDualTargetCall(
                root,
                10UL,
                (ulong)TaskFlags.ResourceQuota,
                0UL,
                0UL,
                0UL,
                64UL,
                PackHandlesThreads(32u, 4u),
                1UL,
                out ulong aCap,
                out _);
            Assert(aSt == KernelStatus.Ok, "Create laundering sender task A failed");
            Assert(TaskManager.TryResolveHandle(root, aCap, ObjectKind.Task, out CapabilitySlot* aSlot), "Resolve aCap failed");
            TaskControlBlock* taskA = TaskManager.GetTaskById(aSlot->ObjectId);
            uint groupA = taskA->QuotaGroupId;

            Assert(VmoStore.Create(root, PageTables.Page4K, 0UL, out ulong ringVmo) == KernelStatus.Ok, "Create ringVmo failed");
            Assert(ChannelStore.CreateChannel(root, ringVmo, 16u, out ulong rootEp, out ulong epForA) == KernelStatus.Ok, "Create channel failed");
            KernelStatus bSt = SyscallContractCore.DispatchDualTargetCall(
                taskA,
                10UL,
                (ulong)TaskFlags.ResourceQuota,
                0UL,
                0UL,
                0UL,
                48UL,
                PackHandlesThreads(16u, 4u),
                2UL,
                out ulong subCap,
                out _);
            Assert(bSt == KernelStatus.Ok, "Create sub-quota task failed");
            Assert(TaskManager.TryResolveHandle(taskA, subCap, ObjectKind.Task, out CapabilitySlot* subSlot), "Resolve subCap failed");
            TaskControlBlock* subTask = TaskManager.GetTaskById(subSlot->ObjectId);
            uint subGroup = subTask->QuotaGroupId;

            Assert(VmoStore.Create(subTask, 4UL * PageTables.Page4K, 0UL, out ulong launderVmo) == KernelStatus.Ok, "Create 4-page VMO in subTask failed");
            Assert(ChannelStore.CreateChannel(root, ringVmo, 16u, out ulong recvEp, out ulong sendEp) == KernelStatus.Ok, "Create second channel failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(root, 3UL, rootEp, 0UL, 0UL, 0UL, 0UL, 0UL, 3UL, out _, out _) == KernelStatus.Ok, "Close unused rootEp failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(root, 3UL, epForA, 0UL, 0UL, 0UL, 0UL, 0UL, 4UL, out _, out _) == KernelStatus.Ok, "Close unused epForA failed");

            KernelStatus hSt = SyscallContractCore.DispatchDualTargetCall(
                subTask,
                10UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                5UL,
                out ulong helperCap,
                out _);
            Assert(hSt == KernelStatus.Ok, "Create helper failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(subTask, 3UL, helperCap, 0UL, 0UL, 0UL, 0UL, 0UL, 6UL, out _, out _) == KernelStatus.Ok, "Close helper failed");

            KernelStatus bootLaunderSt = SyscallContractCore.DispatchDualTargetCall(
                root,
                10UL,
                (ulong)TaskFlags.BootstrapChannel,
                0UL,
                sendEp,
                0UL,
                0UL,
                0UL,
                7UL,
                out ulong unscopedCap,
                out ulong unscopedEp);
            Assert(bootLaunderSt == KernelStatus.Ok && unscopedEp != 0UL, "Create unconstrained receiver failed");
            Assert(TaskManager.TryResolveHandle(root, unscopedCap, ObjectKind.Task, out CapabilitySlot* uSlot), "Resolve unscopedCap failed");
            TaskControlBlock* unscoped = TaskManager.GetTaskById(uSlot->ObjectId);

            Assert(ChannelStore.CreateChannel(subTask, launderVmo, 16u, out ulong sEp0, out ulong sEp1) == KernelStatus.Ok, "Create subTask channel failed");
            Assert(VmoStore.Grant(subTask, launderVmo, RightsMask.Read | RightsMask.Transfer, out ulong grantH) == KernelStatus.Ok, "Grant launderVmo failed");
            Assert(IommuDomainStore.GrantDeviceToTask(subTask, devId, out ulong devCap) == KernelStatus.Ok, "Grant DeviceCap to subTask failed");
            Assert(IommuDomainStore.BindVmo(subTask, devCap, launderVmo, 0x0010_0000UL, DmaRights.ReadWrite) == KernelStatus.Ok, "BindVmo on quota subTask failed");

            TaskQuotaGroup* subGrpPtr = TaskQuotaStore.TryGetGroupLocked(subGroup);
            TaskQuotaGroup* grpAPtr = TaskQuotaStore.TryGetGroupLocked(groupA);
            Assert(subGrpPtr != null && grpAPtr != null, "Quota groups must be active");
            Assert(subGrpPtr->UsedFrames >= 10UL, "Subgroup must include task + VMO + SLPT frames");
            Assert(KernelAudit.VerifyAll().Passed, "KernelAudit failed with active quota SLPT");

            KernelPlatform.FailNextIommuDomainSync = true;
            Assert(SyscallContractCore.DispatchDualTargetCall(taskA, 3UL, subCap, 0UL, 0UL, 0UL, 0UL, 0UL, 8UL, out _, out _) == KernelStatus.HardwareError, "Closing subTask on QI timeout must report HardwareError");
            KernelPlatform.FailNextIommuDomainSync = false;

            Assert(TaskQuotaStore.TryGetGroupLocked(subGroup) == null, "Exited child sub-group must reclaim while rolling quarantined frames up to parent");
            Assert(grpAPtr->QuarantinedFrames >= 8UL, "Parent groupA must inherit quarantined VMO + SLPT frames");
            Assert(grpAPtr->UsedFrames >= grpAPtr->QuarantinedFrames, "Parent UsedFrames must retain quarantined frames permanently");
            Assert(KernelAudit.VerifyAll().Passed, "KernelAudit failed after quarantined SLPT rollup");

            Assert(SyscallContractCore.DispatchDualTargetCall(root, 3UL, aCap, 0UL, 0UL, 0UL, 0UL, 0UL, 9UL, out _, out _) == KernelStatus.Ok, "Close aCap failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(root, 3UL, unscopedCap, 0UL, 0UL, 0UL, 0UL, 0UL, 10UL, out _, out _) == KernelStatus.Ok, "Close unscopedCap failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(root, 3UL, recvEp, 0UL, 0UL, 0UL, 0UL, 0UL, 11UL, out _, out _) == KernelStatus.Ok, "Close recvEp failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(root, 3UL, ringVmo, 1UL, 0UL, 0UL, 0UL, 0UL, 12UL, out _, out _) == KernelStatus.Ok, "Close ringVmo failed");
            TaskManager.DestroyTask(root);
            Assert(TaskQuotaStore.ActiveGroupCount == 0u && KernelAudit.VerifyAll().Passed, "KernelAudit failed after IOMMU quarantine cleanup");

            resetKernelWorld();
            TaskControlBlock* root2 = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(VmoStore.Create(root2, PageTables.Page4K, 0UL, out ulong chRing) == KernelStatus.Ok, "Create chRing failed");
            Assert(ChannelStore.CreateChannel(root2, chRing, 16u, out ulong rEp, out ulong cEp) == KernelStatus.Ok, "Create launder channel failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(
                root2,
                10UL,
                (ulong)(TaskFlags.ResourceQuota | TaskFlags.BootstrapChannel),
                0UL,
                cEp,
                0UL,
                20UL,
                PackHandlesThreads(16u, 4u),
                20UL,
                out ulong senderCap,
                out ulong senderEp) == KernelStatus.Ok, "Create quota sender failed");
            Assert(TaskManager.TryResolveHandle(root2, senderCap, ObjectKind.Task, out CapabilitySlot* sSlot), "Resolve senderCap failed");
            TaskControlBlock* sender = TaskManager.GetTaskById(sSlot->ObjectId);
            uint senderQg = sender->QuotaGroupId;

            Assert(VmoStore.Create(sender, 6UL * PageTables.Page4K, 0UL, out ulong bigVmo) == KernelStatus.Ok, "Create 6-page VMO in sender failed");
            Assert(ChannelStore.TransferHandle(sender, senderEp, bigVmo, 21UL, out _) == KernelStatus.Ok, "Transfer 6-page VMO to root2 failed");
            Assert(ChannelStore.TransferHandle(root2, rEp, 0UL, 22UL, out ulong rootRecvVmo) == KernelStatus.Ok && rootRecvVmo != 0UL, "Receive 6-page VMO in root2 failed");

            Assert(SyscallContractCore.DispatchDualTargetCall(root2, 3UL, senderCap, 0UL, 0UL, 0UL, 0UL, 0UL, 23UL, out _, out _) == KernelStatus.Ok, "Destroy sender task failed");
            TaskQuotaGroup* retainedGrp = TaskQuotaStore.TryGetGroupLocked(senderQg);
            Assert(retainedGrp != null && retainedGrp->LiveRefCount == 1u && retainedGrp->UsedFrames == 6UL, "Transferred VMO must keep creator quota group alive and charged after creator exits");
            Assert(KernelAudit.VerifyAll().Passed, "KernelAudit failed while laundered VMO outlived creator");

            Assert(SyscallContractCore.DispatchDualTargetCall(root2, 3UL, rootRecvVmo, 1UL, 0UL, 0UL, 0UL, 0UL, 24UL, out _, out _) == KernelStatus.Ok, "Destroy transferred VMO failed");
            Assert(TaskQuotaStore.ActiveGroupCount == 0u, "Destroying transferred VMO must release retained quota group");
            Assert(SyscallContractCore.DispatchDualTargetCall(root2, 3UL, rEp, 0UL, 0UL, 0UL, 0UL, 0UL, 25UL, out _, out _) == KernelStatus.Ok, "Close rEp failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(root2, 3UL, chRing, 1UL, 0UL, 0UL, 0UL, 0UL, 26UL, out _, out _) == KernelStatus.Ok, "Destroy chRing failed");
            TaskManager.DestroyTask(root2);
            Assert(KernelAudit.VerifyAll().Passed, "KernelAudit failed after VMO laundering test");

            resetKernelWorld();
            IommuDomainStore.ActivateHardware(IommuBackendKind.IntelVtd, slptLevels: 4, agawCode: 2, coherent: true);
            DeviceDescriptor warmDesc = default;
            warmDesc.Segment = 0;
            warmDesc.Bdf = 0x0200;
            warmDesc.VendorDeviceId = 0x5678_8086u;
            warmDesc.ClassRev = 0x0108_0200u;
            uint warmDevId = IommuDomainStore.RegisterDiscoveredDevice(in warmDesc);
            Assert(warmDevId != 0u, "Register warm-SLPT synthetic device failed");

            TaskControlBlock* root3 = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(IommuDomainStore.GrantDeviceToTask(root3, warmDevId, out ulong warmDevCap) == KernelStatus.Ok, "Grant warmDevCap to root3 failed");
            Assert(VmoStore.Create(root3, PageTables.Page4K, 0UL, out ulong warmVmo) == KernelStatus.Ok, "Create warmVmo failed");
            Assert(IommuDomainStore.BindVmo(root3, warmDevCap, warmVmo, 0x0010_0000UL, DmaRights.ReadWrite) == KernelStatus.Ok, "Initial root3 BindVmo failed");
            Assert(IommuDomainStore.BindVmo(root3, warmDevCap, warmVmo, 0x0010_0000UL, DmaRights.None) == KernelStatus.Ok, "Initial root3 UnbindVmo failed");
            DeviceDescriptor* warmDevPtr = IommuDomainStore.GetDevicePtr(warmDevId);
            Assert(warmDevPtr != null && warmDevPtr->SlptRootPhys != 0UL && warmDevPtr->BoundVmoCount == 0u && warmDevPtr->SlptQuotaGroupId == 0u, "Warm SLPT must remain active and unconstrained before transfer");

            Assert(VmoStore.Create(root3, PageTables.Page4K, 0UL, out ulong warmRing) == KernelStatus.Ok, "Create warmRing failed");
            Assert(ChannelStore.CreateChannel(root3, warmRing, 16u, out ulong wEpA, out ulong wEpB) == KernelStatus.Ok, "Create warm transfer channel failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(
                root3,
                10UL,
                (ulong)(TaskFlags.ResourceQuota | TaskFlags.BootstrapChannel),
                0UL,
                wEpB,
                0UL,
                14UL,
                PackHandlesThreads(16u, 4u),
                30UL,
                out ulong jailedCap,
                out ulong jailedEp) == KernelStatus.Ok, "Create quota-jailed warm-SLPT receiver failed");
            Assert(TaskManager.TryResolveHandle(root3, jailedCap, ObjectKind.Task, out CapabilitySlot* jSlot), "Resolve jailedCap failed");
            TaskControlBlock* jailedTask = TaskManager.GetTaskById(jSlot->ObjectId);

            Assert(ChannelStore.TransferHandle(root3, wEpA, warmDevCap, 31UL, out _) == KernelStatus.Ok, "Transfer warmDevCap to jailedTask failed");
            Assert(ChannelStore.TransferHandle(jailedTask, jailedEp, 0UL, 32UL, out ulong jailedDevCap) == KernelStatus.Ok && jailedDevCap != 0UL, "Receive warmDevCap in jailedTask failed");
            Assert(VmoStore.Create(jailedTask, PageTables.Page4K, 0UL, out ulong jailedVmo) == KernelStatus.Ok, "Create jailedVmo failed");

            bool hitSlptOom = false;
            int boundCount = 0;
            for (int k = 0; k < 8; k++)
            {
                ulong sparseIova = 0x0000_0080_0000_0000UL + ((ulong)k * 0x0000_0080_0000_0000UL);
                KernelStatus bSt2 = IommuDomainStore.BindVmo(jailedTask, jailedDevCap, jailedVmo, sparseIova, DmaRights.ReadWrite);
                if (bSt2 == KernelStatus.Ok)
                {
                    boundCount++;
                }
                else
                {
                    Assert(bSt2 == KernelStatus.OutOfMemory, "Warm-SLPT sparse IOVA bomb must fail with OutOfMemory inside receiver quota");
                    hitSlptOom = true;
                    break;
                }
            }
            Assert(hitSlptOom && boundCount < 8, "Warm SLPT transferred from unconstrained task must re-attribute frames and bound receiver");
            Assert(warmDevPtr->SlptQuotaGroupId == jailedTask->QuotaGroupId, "Warm SLPT must be owned by jailedTask quota group after BindVmo");
            Assert(KernelAudit.VerifyAll().Passed, "KernelAudit failed after warm-SLPT quota re-attribution");

            Assert(SyscallContractCore.DispatchDualTargetCall(root3, 3UL, jailedCap, 0UL, 0UL, 0UL, 0UL, 0UL, 33UL, out _, out _) == KernelStatus.Ok, "Close jailedCap failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(root3, 3UL, wEpA, 0UL, 0UL, 0UL, 0UL, 0UL, 34UL, out _, out _) == KernelStatus.Ok, "Close wEpA failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(root3, 3UL, warmRing, 1UL, 0UL, 0UL, 0UL, 0UL, 35UL, out _, out _) == KernelStatus.Ok, "Destroy warmRing failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(root3, 3UL, warmVmo, 1UL, 0UL, 0UL, 0UL, 0UL, 36UL, out _, out _) == KernelStatus.Ok, "Destroy warmVmo failed");
            TaskManager.DestroyTask(root3);
            Assert(TaskQuotaStore.ActiveGroupCount == 0u && KernelAudit.VerifyAll().Passed, "KernelAudit failed after warm-SLPT cleanup");
        }

        /// <summary>Executes 100,000-step scheduler anti-gaming verification for micro-sleepers, 2/3-thread ping-pong rings, honest responders, and EnqueueFront anti-starvation.</summary>
        /// <param name="resetKernelWorld">World reset callback.</param>
        private static void TestSchedulerSleepCreditAntiGamingAndAntiStarvation(Action resetKernelWorld)
        {
            const ulong quantum = 12_000_000UL;

            uint microCredit = TicklessPolicy.InitialSleepCredit;
            ulong microConsumed = 0UL;
            ulong microSleep = 0UL;
            for (int step = 0; step < 25_000; step++)
            {
                TicklessPolicy.AccountCpuBurst(quantum / 2UL, quantum, ref microCredit, ref microConsumed, ref microSleep);
                bool boost = TicklessPolicy.AccountWakeupSleep(quantum / 1000UL, quantum, externalWake: false, ref microCredit, ref microSleep);
                if (step >= 4)
                {
                    Assert(microCredit == 0u && !boost, "1-tick micro-sleeper must drain to 0 credit and never boost");
                }
            }

            uint ping2CreditA = TicklessPolicy.InitialSleepCredit;
            ulong ping2ConsA = 0UL;
            ulong ping2SleepA = 0UL;
            uint ping2CreditB = TicklessPolicy.InitialSleepCredit;
            ulong ping2ConsB = 0UL;
            ulong ping2SleepB = 0UL;
            for (int step = 0; step < 25_000; step++)
            {
                TicklessPolicy.AccountCpuBurst(quantum, quantum, ref ping2CreditA, ref ping2ConsA, ref ping2SleepA);
                bool boostB = TicklessPolicy.AccountWakeupSleep(quantum, quantum, externalWake: true, ref ping2CreditB, ref ping2SleepB);
                TicklessPolicy.AccountCpuBurst(quantum, quantum, ref ping2CreditB, ref ping2ConsB, ref ping2SleepB);
                bool boostA = TicklessPolicy.AccountWakeupSleep(quantum, quantum, externalWake: true, ref ping2CreditA, ref ping2SleepA);
                if (step >= 8)
                {
                    Assert(ping2CreditA == 0u && ping2CreditB == 0u && !boostA && !boostB, "2-thread colluding ping-pong hogs must drain to 0 credit");
                }
            }

            uint* ring3Credit = stackalloc uint[3];
            ulong* ring3Cons = stackalloc ulong[3];
            ulong* ring3Sleep = stackalloc ulong[3];
            for (int i = 0; i < 3; i++)
            {
                ring3Credit[i] = TicklessPolicy.InitialSleepCredit;
                ring3Cons[i] = 0UL;
                ring3Sleep[i] = 0UL;
            }
            for (int step = 0; step < 25_000; step++)
            {
                int runner = step % 3;
                int next = (step + 1) % 3;
                TicklessPolicy.AccountCpuBurst(quantum, quantum, ref ring3Credit[runner], ref ring3Cons[runner], ref ring3Sleep[runner]);
                bool boostNext = TicklessPolicy.AccountWakeupSleep(quantum * 2UL, quantum, externalWake: true, ref ring3Credit[next], ref ring3Sleep[next]);
                if (step >= 30)
                {
                    Assert(ring3Credit[next] == 0u && !boostNext, "3-thread colluding ping-pong hogs must drain to 0 credit under 4:1 ratio");
                }
            }

            uint honestCredit = TicklessPolicy.InitialSleepCredit;
            ulong honestCons = 0UL;
            ulong honestSleep = 0UL;
            for (int step = 0; step < 25_000; step++)
            {
                TicklessPolicy.AccountCpuBurst(5_000UL, quantum, ref honestCredit, ref honestCons, ref honestSleep);
                bool boost = TicklessPolicy.AccountWakeupSleep(quantum, quantum, externalWake: true, ref honestCredit, ref honestSleep);
                Assert(boost && honestCredit >= 2u, "Honest interactive responder must retain positive sleep credit across 25,000 wakeups");
            }

            Assert(!TicklessPolicy.IsEffectiveSleepCreditExhausted(2u, 0UL, 1_000UL, 1_000UL + quantum, quantum), "Live thread below 2*quantum must retain credit");
            Assert(TicklessPolicy.IsEffectiveSleepCreditExhausted(2u, 0UL, 1_000UL, 1_000UL + (2UL * quantum), quantum), "Live uninterrupted hog at 2*quantum must read as exhausted");
            Assert(TicklessPolicy.IsEffectiveSleepCreditExhausted(1u, quantum / 2UL, 1_000UL, 1_000UL + (quantum / 2UL), quantum), "Carried sub-quantum burst plus live burst must exhaust credit");

            resetKernelWorld();
            TicklessPolicy.Reset();
            Assert(TicklessPolicy.Enqueue(0u, 100u), "Enqueue tail thread failed");
            for (uint k = 0; k < TicklessPolicy.MaxConsecutiveFrontEnqueues; k++)
            {
                Assert(TicklessPolicy.EnqueueFront(0u, 200u + k, setBoostWake: true), "EnqueueFront within cap failed");
            }
            Assert(TicklessPolicy.HasBoostWakePending(0u), "BoostWakePending must be set after EnqueueFront");
            Assert(TicklessPolicy.EnqueueFront(0u, 300u, setBoostWake: true), "9th EnqueueFront must fall back to tail");

            bool poppedTailBeforeNinth = false;
            for (int pop = 0; pop < 9; pop++)
            {
                Assert(TicklessPolicy.TryPopOrSteal(0u, 1u, out uint popped, out _), "TryPopOrSteal failed");
                if (popped == 100u)
                {
                    poppedTailBeforeNinth = true;
                    break;
                }
            }
            Assert(poppedTailBeforeNinth, "Anti-starvation cap must pop tail-queued thread on or before the 9th pop");
            Assert(TicklessPolicy.TryPopOrSteal(0u, 1u, out uint lastPop, out _) && lastPop == 300u, "Overflow front enqueue must sit behind original tail thread");
            TicklessPolicy.Reset();

            Assert(TicklessPolicy.Enqueue(0u, 400u), "Enqueue tail thread for multi-boost steal test failed");
            Assert(TicklessPolicy.EnqueueFront(0u, 401u, setBoostWake: true), "EnqueueFront first boosted thread failed");
            Assert(TicklessPolicy.EnqueueFront(0u, 402u, setBoostWake: true), "EnqueueFront second boosted thread failed");
            Assert(TicklessPolicy.HasBoostWakePending(0u), "BoostWakePending must be true with two boosted threads at head");
            Assert(TicklessPolicy.TryPopOrSteal(1u, 2u, out uint stolen1, out _) && stolen1 == 402u, "Remote core must steal head boosted thread");
            Assert(TicklessPolicy.HasBoostWakePending(0u), "BoostWakePending must remain true while second boosted thread stays at head");
            Assert(TicklessPolicy.TryPopOrSteal(0u, 2u, out uint popped2, out _) && popped2 == 401u, "Local core must pop second boosted thread");
            Assert(!TicklessPolicy.HasBoostWakePending(0u), "BoostWakePending must clear once non-boosted tail thread reaches head");
            Assert(TicklessPolicy.TryPopOrSteal(0u, 2u, out uint popped3, out _) && popped3 == 400u, "Final non-boosted tail thread must pop cleanly");
            TicklessPolicy.Reset();
        }
    }
}
