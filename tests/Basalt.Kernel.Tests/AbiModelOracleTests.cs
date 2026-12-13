using System;
using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Audit;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Io;
using Basalt.Kernel.Ipc;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Sync;
using Basalt.Kernel.Tasks;

namespace Basalt.Kernel.Tests
{
    /// <summary>Layer 1 host-side exhaustive Ring-0 ABI oracle, blocker regression proofs, IOMMU fault injection, and 100,000-step differential model checker.</summary>
    internal static unsafe class AbiModelOracleTests
    {
        /// <summary>Base virtual address used for host VMO mapping and reprotection tests.</summary>
        private const ulong OracleVirtBase = 0x0000_0080_0200_0000UL;

        /// <summary>Number of stateful differential model-checker steps executed per verification run.</summary>
        internal const int ModelCheckerSteps = 100_000;

        /// <summary>Executes all Layer 1 ABI blocker proofs, VT-d fault injection, and the 100,000-step stateful differential model checker.</summary>
        /// <param name="seed">Deterministic 64-bit PRNG seed.</param>
        /// <param name="resetWorld">Callback resetting physical memory, page tables, and kernel object stores.</param>
        internal static void Run(ulong seed, Action resetWorld)
        {
            VerifyVmoUnmapAndReprotect(resetWorld);
            VerifyFaultRingSizingAndOverflow(resetWorld);
            VerifyOrphanReclamationAndSelfRevoke(resetWorld);
            VerifyDeviceCapLeasesAndIommuFaultInjection(resetWorld);
            RunStatefulDifferentialModelChecker(seed, ModelCheckerSteps, resetWorld);
        }

        /// <summary>Verifies selective MapProt.None unmap splits, in-place MapProt.Replace W^X transitions, and derived handle close isolation.</summary>
        /// <param name="resetWorld">World reset callback.</param>
        private static void VerifyVmoUnmapAndReprotect(Action resetWorld)
        {
            resetWorld();
            ulong baseline = PhysicalAllocator.FreeFrameCount;
            TaskControlBlock* task = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(task != null, "CreateHostTask failed in VerifyVmoUnmapAndReprotect");

            Assert(SyscallContractCore.DispatchDualTargetCall(task, 0UL, 4UL * PageTables.Page4K, 0UL, 0UL, 0UL, 0UL, 0UL, 1UL, out ulong vmo, out ulong o1) == KernelStatus.Ok && vmo != 0 && o1 == 0, "Call 0 VmoCreate 4 pages failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(task, 1UL, 0UL, vmo, OracleVirtBase, 0UL, 4UL * PageTables.Page4K, (ulong)(MapProt.Read | MapProt.Write), 2UL, out ulong mapped, out o1) == KernelStatus.Ok && mapped == OracleVirtBase && o1 == 0, "Call 1 initial map failed");

            Assert(SyscallContractCore.DispatchDualTargetCall(task, 1UL, 0UL, vmo, OracleVirtBase, 0UL, 4UL * PageTables.Page4K, (ulong)(MapProt.Read | MapProt.Write | MapProt.Execute | MapProt.Replace), 3UL, out ulong badOut0, out ulong badOut1) == KernelStatus.WxViolation && badOut0 == 0 && badOut1 == 0, "Replace with RWX must fail WxViolation with zeroed outputs");
            Assert(SyscallContractCore.DispatchDualTargetCall(task, 1UL, 0UL, vmo, OracleVirtBase + 0x100000UL, 0UL, PageTables.Page4K, (ulong)(MapProt.Read | MapProt.Replace), 4UL, out badOut0, out badOut1) == KernelStatus.InvalidArgument && badOut0 == 0 && badOut1 == 0, "Replace on unmapped VA must fail InvalidArgument");

            Assert(SyscallContractCore.DispatchDualTargetCall(task, 1UL, 0UL, vmo, OracleVirtBase, 0UL, 4UL * PageTables.Page4K, (ulong)(MapProt.Read | MapProt.Execute | MapProt.Replace), 5UL, out mapped, out o1) == KernelStatus.Ok && mapped == OracleVirtBase, "Replace RW->RX failed");
            Assert(PageTables.AuditTaskUserWx(task->Pml4Physical) == 0UL, "RW->RX replace caused W^X violation");
            Assert(SyscallContractCore.DispatchDualTargetCall(task, 1UL, 0UL, vmo, OracleVirtBase + PageTables.Page4K, PageTables.Page4K, PageTables.Page4K, (ulong)(MapProt.Read | MapProt.Replace), 6UL, out mapped, out o1) == KernelStatus.Ok, "Subrange Replace RX->RO failed");

            Assert(SyscallContractCore.DispatchDualTargetCall(task, 1UL, 0UL, vmo, OracleVirtBase + PageTables.Page4K, PageTables.Page4K, PageTables.Page4K, (ulong)MapProt.None, 7UL, out _, out _) == KernelStatus.Ok, "Middle page MapProt.None split unmap failed");
            Assert(PageTables.TryLookupUserPte(task->Pml4Physical, OracleVirtBase, out _), "Page 0 must remain mapped after middle unmap");
            Assert(!PageTables.TryLookupUserPte(task->Pml4Physical, OracleVirtBase + PageTables.Page4K, out _), "Page 1 must be unmapped after middle unmap");
            Assert(PageTables.TryLookupUserPte(task->Pml4Physical, OracleVirtBase + (2UL * PageTables.Page4K), out _), "Page 2 must remain mapped after middle unmap");

            Assert(SyscallContractCore.DispatchDualTargetCall(task, 1UL, 0UL, vmo, OracleVirtBase, 0UL, PageTables.Page4K, (ulong)MapProt.None, 8UL, out _, out _) == KernelStatus.Ok, "Head unmap failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(task, 1UL, 0UL, vmo, OracleVirtBase + (3UL * PageTables.Page4K), 3UL * PageTables.Page4K, PageTables.Page4K, (ulong)MapProt.None, 9UL, out _, out _) == KernelStatus.Ok, "Tail unmap failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(task, 1UL, 0UL, vmo, OracleVirtBase + (2UL * PageTables.Page4K), 2UL * PageTables.Page4K, PageTables.Page4K, (ulong)MapProt.None, 10UL, out _, out _) == KernelStatus.Ok, "Final page unmap failed");
            Assert(!PageTables.TryLookupUserPte(task->Pml4Physical, OracleVirtBase + (2UL * PageTables.Page4K), out _), "Final page remained mapped");

            Assert(SyscallContractCore.DispatchDualTargetCall(task, 2UL, vmo, (ulong)(RightsMask.Read | RightsMask.Map), 0UL, 0UL, 0UL, 0UL, 11UL, out ulong derived, out _) == KernelStatus.Ok, "Call 2 VmoGrant failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(task, 1UL, 0UL, derived, OracleVirtBase, 0UL, PageTables.Page4K, (ulong)MapProt.Read, 12UL, out _, out _) == KernelStatus.Ok, "Derived VMO map failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(task, 3UL, derived, 1UL, 0UL, 0UL, 0UL, 0UL, 13UL, out _, out _) == KernelStatus.Ok, "Closing derived VMO handle failed");
            Assert(PageTables.TryLookupUserPte(task->Pml4Physical, OracleVirtBase, out _), "Closing derived handle must keep live view intact until root revoke");
            Assert(SyscallContractCore.DispatchDualTargetCall(task, 3UL, vmo, 0UL, 0UL, 0UL, 0UL, 0UL, 14UL, out _, out _) == KernelStatus.Ok, "Root revoke failed");
            Assert(!PageTables.TryLookupUserPte(task->Pml4Physical, OracleVirtBase, out _), "Root revoke must unmap derived view");

            Assert(SyscallContractCore.DispatchDualTargetCall(task, 3UL, vmo, 1UL, 0UL, 0UL, 0UL, 0UL, 15UL, out _, out _) == KernelStatus.Ok, "Root VMO close failed");
            TaskManager.DestroyHostTask(task);
            AuditReport audit = KernelAudit.VerifyAll();
            Assert(audit.Passed && PhysicalAllocator.FreeFrameCount == baseline, "VerifyVmoUnmapAndReprotect leaked frames or failed audit");
        }

        /// <summary>Verifies fault ring sizing validation, non-overlapping snapshot base, overflow DroppedCount, EndpointGeneration, FaultTag, and DMA FreezeOnFault snapshots.</summary>
        /// <param name="resetWorld">World reset callback.</param>
        private static void VerifyFaultRingSizingAndOverflow(Action resetWorld)
        {
            resetWorld();
            ulong baseline = PhysicalAllocator.FreeFrameCount;
            TaskControlBlock* sup = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(sup != null, "CreateHostTask failed in VerifyFaultRingSizingAndOverflow");

            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 0UL, PageTables.Page4K, 0UL, 0UL, 0UL, 0UL, 0UL, 1UL, out ulong smallVmo, out _) == KernelStatus.Ok, "Create 4K VMO failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 4UL, smallVmo, 32UL, 0UL, 0UL, 0UL, 0UL, 2UL, out ulong badFaultEp, out ulong badPeer) == KernelStatus.Ok, "ChannelCreate cap=32 on 4K VMO failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 10UL, 0UL, badFaultEp, 0UL, 0UL, 0UL, 0UL, 3UL, out ulong badChild, out ulong badOut1) == KernelStatus.InvalidArgument && badChild == 0 && badOut1 == 0, "TaskCreate must reject undersized 4K fault ring for capacity=32");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, badFaultEp, 0UL, 0UL, 0UL, 0UL, 0UL, 4UL, out _, out _) == KernelStatus.Ok, "Close badFaultEp failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, badPeer, 0UL, 0UL, 0UL, 0UL, 0UL, 5UL, out _, out _) == KernelStatus.Ok, "Close badPeer failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, smallVmo, 1UL, 0UL, 0UL, 0UL, 0UL, 6UL, out _, out _) == KernelStatus.Ok, "Close smallVmo failed");

            ulong reqBytes = ChannelStore.GetRequiredFaultRingBytes(32u);
            Assert(reqBytes > PageTables.Page4K && reqBytes <= 2UL * PageTables.Page4K, $"Unexpected cap=32 fault ring size {reqBytes}");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 0UL, 2UL * PageTables.Page4K, 0UL, 0UL, 0UL, 0UL, 0UL, 7UL, out ulong bigVmo, out _) == KernelStatus.Ok, "Create 8K VMO failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 4UL, bigVmo, 32UL, 0UL, 0UL, 0UL, 0UL, 8UL, out ulong faultEp, out ulong peerEp) == KernelStatus.Ok, "ChannelCreate cap=32 on 8K VMO failed");

            const ulong ExpectedTag = 0x55AA_1234_9988_7766UL;
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 10UL, (ulong)(TaskFlags.FreezeOnFault | TaskFlags.FaultTag), faultEp, 0UL, ExpectedTag, 0UL, 0UL, 9UL, out ulong childHandle, out _) == KernelStatus.Ok, "TaskCreate with 8K fault ring and FaultTag failed");
            uint childId = 0;
            uint faultEpId = 0;
            uint faultEpGen = 0;
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                Assert(TaskManager.TryResolveHandleLocked(sup, childHandle, ObjectKind.Task, out CapabilitySlot* cSlot), "Resolve childHandle failed");
                childId = cSlot->ObjectId;
                Assert(ChannelStore.TryGetEndpointIdLocked(sup, faultEp, out faultEpId), "TryGetEndpointIdLocked failed");
                faultEpGen = ChannelStore.GetEndpointPtr(faultEpId)->EndpointGeneration;
                IrqSpinLock.Release(tlk, tok);
            }
            TaskControlBlock* child = TaskManager.GetTaskById(childId);
            Assert(child != null && child->FaultCorrelationId == ExpectedTag && child->SupervisorFaultEndpointGen == faultEpGen && child->IsRootTask == 0u, "Child FaultTag or EndpointGeneration mismatch");

            ulong snapBase = ChannelStore.GetFaultSnapshotBaseOffset(32u);
            Assert(snapBase >= ChannelStore.FaultRingSlotsOffset + (32UL * ChannelStore.FaultRingSlotStride), "Snapshot base overlaps cap=32 FaultRecord slots");
            for (uint i = 0; i < 35u; i++)
            {
                FaultRecord rec = new FaultRecord
                {
                    FaultingTask = child->FaultCorrelationId,
                    FaultKind = i == 0 ? 0x100u : 14u,
                    FaultRip = 0x140001000UL + i,
                    FaultAddress = 0x0FE0UL + i,
                    FrozenStateHandle = i == 0 ? 0xF000_0001UL : 0UL
                };
                bool posted = ChannelStore.PostFaultRecord(faultEpId, faultEpGen, in rec, frozenFrame: null, faultingThreadId: 0u, frozenThreadCount: 2u, 100UL + i);
                Assert(i < 32u ? posted : !posted, $"Unexpected PostFaultRecord outcome at step {i}");
            }

            uint writeSeq = 0;
            uint dropped = 0;
            uint hdrSnapBase = 0;
            Assert(VmoStore.ReadBytes(sup, bigVmo, 0UL, (byte*)&writeSeq, 4UL) == KernelStatus.Ok && writeSeq == 32u, $"Expected writeSeq=32, got {writeSeq}");
            Assert(VmoStore.ReadBytes(sup, bigVmo, 12UL, (byte*)&dropped, 4UL) == KernelStatus.Ok && dropped == 3u, $"Expected droppedCount=3, got {dropped}");
            Assert(VmoStore.ReadBytes(sup, bigVmo, 16UL, (byte*)&hdrSnapBase, 4UL) == KernelStatus.Ok && hdrSnapBase == (uint)snapBase, "Header SnapshotBaseOffset mismatch");

            FaultRecord slot20 = default;
            FrozenTaskSnapshot snap0 = default;
            Assert(VmoStore.ReadBytes(sup, bigVmo, ChannelStore.FaultRingSlotsOffset + (20UL * ChannelStore.FaultRingSlotStride), (byte*)&slot20, (ulong)sizeof(FaultRecord)) == KernelStatus.Ok, "Read FaultRecord[20] failed");
            Assert(VmoStore.ReadBytes(sup, bigVmo, snapBase, (byte*)&snap0, (ulong)sizeof(FrozenTaskSnapshot)) == KernelStatus.Ok, "Read DMA FrozenTaskSnapshot[0] failed");
            Assert(slot20.FaultingTask == ExpectedTag && slot20.FaultAddress == 0x0FE0UL + 20UL, "FaultRecord[20] corrupted or FaultTag mismatch");
            Assert(snap0.FrozenStateHandle == 0xF000_0001UL && snap0.FrozenThreadCount == 2u, "DMA FreezeOnFault snapshot missing or overwritten by FaultRecord[20]");

            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, faultEp, 0UL, 0UL, 0UL, 0UL, 0UL, 200UL, out _, out _) == KernelStatus.Ok, "Close faultEp failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, peerEp, 0UL, 0UL, 0UL, 0UL, 0UL, 201UL, out _, out _) == KernelStatus.Ok, "Close peerEp failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 4UL, bigVmo, 16UL, 0UL, 0UL, 0UL, 0UL, 202UL, out ulong reusedEpA, out ulong reusedEpB) == KernelStatus.Ok, "Reuse endpoint slot failed");
            FaultRecord staleRec = new FaultRecord { FaultingTask = ExpectedTag, FaultKind = 14u };
            Assert(!ChannelStore.PostFaultRecord(faultEpId, faultEpGen, in staleRec, null, 0u, 0u, 203UL), "Stale EndpointGeneration post must be rejected after endpoint reuse");

            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, reusedEpA, 0UL, 0UL, 0UL, 0UL, 0UL, 204UL, out _, out _) == KernelStatus.Ok, "Close reusedEpA failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, reusedEpB, 0UL, 0UL, 0UL, 0UL, 0UL, 205UL, out _, out _) == KernelStatus.Ok, "Close reusedEpB failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, childHandle, 0UL, 0UL, 0UL, 0UL, 0UL, 206UL, out _, out _) == KernelStatus.Ok, "Close childHandle failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, bigVmo, 1UL, 0UL, 0UL, 0UL, 0UL, 207UL, out _, out _) == KernelStatus.Ok, "Close bigVmo failed");

            TaskManager.DestroyHostTask(sup);
            AuditReport audit = KernelAudit.VerifyAll();
            Assert(audit.Passed && PhysicalAllocator.FreeFrameCount == baseline, "VerifyFaultRingSizingAndOverflow leaked frames or failed audit");
        }

        /// <summary>Verifies unread-inbox Task handle orphan collection, KernelAudit non-root reachability detection, and self-revoke slot preservation.</summary>
        /// <param name="resetWorld">World reset callback.</param>
        private static void VerifyOrphanReclamationAndSelfRevoke(Action resetWorld)
        {
            resetWorld();
            ulong baseline = PhysicalAllocator.FreeFrameCount;
            TaskControlBlock* parent = TaskManager.CreateHostTask(TaskFlags.None);
            TaskControlBlock* peer = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(parent != null && peer != null, "CreateHostTask failed in VerifyOrphanReclamationAndSelfRevoke");

            Assert(VmoStore.Create(parent, PageTables.Page4K, 0, out ulong ringVmo) == KernelStatus.Ok, "Create ringVmo failed");
            Assert(ChannelStore.CreateCrossTaskChannel(parent, peer, ringVmo, 16u, out ulong epParent, out ulong epPeer) == KernelStatus.Ok, "CreateCrossTaskChannel failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(parent, 10UL, 0UL, 0UL, 0UL, 0UL, 0UL, 0UL, 1UL, out ulong childHandle, out _) == KernelStatus.Ok, "Create child failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(parent, 6UL, epParent, childHandle, 0UL, 0UL, 0UL, 0UL, 2UL, out _, out _) == KernelStatus.Ok, "Transfer child handle to peer inbox failed");

            Assert(SyscallContractCore.DispatchDualTargetCall(peer, 3UL, epPeer, 0UL, 0UL, 0UL, 0UL, 0UL, 3UL, out _, out _) == KernelStatus.Ok, "Closing peer endpoint with unread Task handle failed");
            AuditReport midAudit = KernelAudit.VerifyAll();
            Assert(midAudit.Passed, $"Unread-inbox Task handle close left orphaned child: handles={midAudit.HandleIntegrityViolations} delta={midAudit.FrameAccountingDelta}");

            Assert(SyscallContractCore.DispatchDualTargetCall(parent, 10UL, 0UL, 0UL, 0UL, 0UL, 0UL, 0UL, 4UL, out ulong orphanTestChild, out _) == KernelStatus.Ok, "Create orphanTestChild failed");
            uint orphanChildId = 0;
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                Assert(TaskManager.TryResolveHandleLocked(parent, orphanTestChild, ObjectKind.Task, out CapabilitySlot* s), "Resolve orphanTestChild failed");
                orphanChildId = s->ObjectId;
                TaskManager.ClearSlotForLinearMoveLocked(parent, HandleCodec.GetSlotIndex(orphanTestChild));
                IrqSpinLock.Release(tlk, tok);
            }
            AuditReport orphanAudit = KernelAudit.VerifyAll();
            Assert(!orphanAudit.Passed && orphanAudit.HandleIntegrityViolations > 0UL, "KernelAudit failed to detect artificially orphaned non-root child task");
            TaskManager.DestroyHostTask(TaskManager.GetTaskById(orphanChildId));

            Assert(TaskManager.TryInsertHandle(parent, ObjectKind.Task, RightsMask.AllTask, parent->TaskId, 0, out ulong selfHandle, out _), "Insert self Task handle failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(parent, 3UL, selfHandle, 0UL, 0UL, 0UL, 0UL, 0UL, 5UL, out ulong sr0, out ulong sr1) == KernelStatus.InvalidArgument && sr0 == 0 && sr1 == 0, "Self-revoke must return InvalidArgument with zeroed outputs");
            Assert(SyscallContractCore.DispatchDualTargetCall(parent, 3UL, selfHandle, 0UL, 0UL, 0UL, 0UL, 0UL, 6UL, out _, out _) == KernelStatus.InvalidArgument, "Self-revoke must NOT wipe caller's Task handle slot");

            TaskManager.DestroyHostTask(peer);
            TaskManager.DestroyHostTask(parent);
            AuditReport finalAudit = KernelAudit.VerifyAll();
            Assert(finalAudit.Passed && PhysicalAllocator.FreeFrameCount == baseline, "VerifyOrphanReclamationAndSelfRevoke leaked frames or failed audit");
        }

        /// <summary>Verifies two-tier DeviceCap leases across 3 drivers, selective Call 12 DmaNone unbind, and VT-d completion fault injection quarantine.</summary>
        /// <param name="resetWorld">World reset callback.</param>
        private static void VerifyDeviceCapLeasesAndIommuFaultInjection(Action resetWorld)
        {
            resetWorld();
            ClearFaultInjectionFlags();
            IommuDomainStore.ResetAllForTests();
            IommuDomainStore.ActivateHardware(IommuBackendKind.IntelVtd, slptLevels: 4, agawCode: 2, coherent: true);
            ulong baseline = PhysicalAllocator.FreeFrameCount;

            uint devId = RegisterSyntheticNvmeDevice(0x0018, 0x0008_0000UL);
            Assert(devId != 0u, "RegisterSyntheticNvmeDevice failed");

            TaskControlBlock* sup = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(sup != null, "CreateHostTask sup failed");
            Assert(IommuDomainStore.GrantDeviceToTask(sup, devId, out ulong rootDevCap) == KernelStatus.Ok, "GrantDeviceToTask sup failed");

            RightsMask leaseRights = RightsMask.Read | RightsMask.Write | RightsMask.Map | RightsMask.Transfer | RightsMask.Manage;
            for (int round = 0; round < 3; round++)
            {
                TaskControlBlock* drv = TaskManager.CreateHostTask(TaskFlags.None);
                Assert(drv != null, "CreateHostTask drv failed");
                Assert(VmoStore.Create(sup, PageTables.Page4K, 0, out ulong chVmo) == KernelStatus.Ok, "Create chVmo failed");
                Assert(ChannelStore.CreateCrossTaskChannel(sup, drv, chVmo, 16u, out ulong supEp, out ulong drvEp) == KernelStatus.Ok, "CreateCrossTaskChannel failed");

                Assert(SyscallContractCore.DispatchDualTargetCall(sup, 2UL, rootDevCap, (ulong)leaseRights, 0UL, 0UL, 0UL, 0UL, 10UL + (ulong)round, out ulong leaseCap, out _) == KernelStatus.Ok, $"Call 2 DeviceCap lease grant round {round} failed");
                Assert(SyscallContractCore.DispatchDualTargetCall(sup, 2UL, rootDevCap, (ulong)leaseRights, 0UL, 0UL, 0UL, 0UL, 11UL + (ulong)round, out ulong dupLease, out _) == KernelStatus.Busy && dupLease == 0, "Second active DeviceCap lease must fail Busy");

                Assert(SyscallContractCore.DispatchDualTargetCall(sup, 6UL, supEp, leaseCap, 0UL, 0UL, 0UL, 0UL, 12UL, out _, out _) == KernelStatus.Ok, "Send leaseCap failed");
                Assert(SyscallContractCore.DispatchDualTargetCall(drv, 6UL, drvEp, 0UL, 0UL, 0UL, 0UL, 0UL, 13UL, out ulong drvDevCap, out _) == KernelStatus.Ok, "Recv drvDevCap failed");

                Assert(SyscallContractCore.DispatchDualTargetCall(drv, 0UL, PageTables.Page4K, 0UL, 0UL, 0UL, 0UL, 0UL, 14UL, out ulong vmo1, out _) == KernelStatus.Ok, "Create vmo1 failed");
                Assert(SyscallContractCore.DispatchDualTargetCall(drv, 0UL, PageTables.Page4K, 0UL, 0UL, 0UL, 0UL, 0UL, 15UL, out ulong vmo2, out _) == KernelStatus.Ok, "Create vmo2 failed");
                Assert(SyscallContractCore.DispatchDualTargetCall(drv, 12UL, drvDevCap, vmo1, 0x1_0000_0000UL, (ulong)DmaRights.ReadWrite, 0UL, 0UL, 16UL, out _, out _) == KernelStatus.Ok, "Bind vmo1 failed");
                Assert(SyscallContractCore.DispatchDualTargetCall(drv, 12UL, drvDevCap, vmo2, 0x2_0000_0000UL, (ulong)DmaRights.Read, 0UL, 0UL, 17UL, out _, out _) == KernelStatus.Ok, "Bind vmo2 failed");
                Assert(SyscallContractCore.DispatchDualTargetCall(drv, 12UL, drvDevCap, vmo2, 0x2_0000_0000UL, (ulong)DmaRights.None, 0UL, 0UL, 18UL, out _, out _) == KernelStatus.Ok, "Selective DmaNone unbind vmo2 failed");
                Assert(IommuDomainStore.GetDevicePtr(devId)->BoundVmoCount == 1u, "Selective DmaNone unbind must keep vmo1 bound");
                Assert(SyscallContractCore.DispatchDualTargetCall(drv, 12UL, drvDevCap, vmo2, 0x2_0000_0000UL, (ulong)DmaRights.ReadWrite, 0UL, 0UL, 19UL, out _, out _) == KernelStatus.Ok, "Rebind at freed IOVA failed");
                Assert(SyscallContractCore.DispatchDualTargetCall(drv, 14UL, drvDevCap, 0UL, 0UL, 0UL, 0UL, 0UL, 20UL, out ulong irq0, out _) == KernelStatus.Ok && irq0 != 0, "IrqBindEvent on leased DeviceCap failed");

                Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, rootDevCap, 0UL, 0UL, 0UL, 0UL, 0UL, 21UL, out _, out _) == KernelStatus.Ok, "Root DeviceCap lease revoke failed");
                Assert(SyscallContractCore.DispatchDualTargetCall(drv, 12UL, drvDevCap, vmo1, 0x3_0000_0000UL, (ulong)DmaRights.Read, 0UL, 0UL, 22UL, out _, out _) == KernelStatus.InvalidHandle, "Revoked lease must return InvalidHandle after slot invalidation");
                Assert(IommuDomainStore.GetDevicePtr(devId)->BoundVmoCount == 0u, "Lease revoke must clear all active DMA bindings");

                TaskManager.DestroyHostTask(drv);
                Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, supEp, 0UL, 0UL, 0UL, 0UL, 0UL, 23UL, out _, out _) == KernelStatus.Ok, "Close supEp failed");
                Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, chVmo, 1UL, 0UL, 0UL, 0UL, 0UL, 24UL, out _, out _) == KernelStatus.Ok, "Close chVmo failed");
                Assert(KernelAudit.VerifyAll().Passed, $"Audit failed after DeviceCap lease round {round}");
            }

            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 0UL, PageTables.Page4K, 0UL, 0UL, 0UL, 0UL, 0UL, 30UL, out ulong dmaVmo, out _) == KernelStatus.Ok, "Create dmaVmo failed");
            KernelPlatform.FailNextIommuDomainSync = true;
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 12UL, rootDevCap, dmaVmo, 0x4_0000_0000UL, (ulong)DmaRights.ReadWrite, 0UL, 0UL, 31UL, out _, out _) == KernelStatus.HardwareError, "Failed VT-d domain sync must return HardwareError (-12)");
            Assert(IommuDomainStore.GetDevicePtr(devId)->PermanentlyQuarantined != 0u, "Failed VT-d domain sync must permanently quarantine device");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 12UL, rootDevCap, dmaVmo, 0x5_0000_0000UL, (ulong)DmaRights.ReadWrite, 0UL, 0UL, 32UL, out _, out _) == KernelStatus.HardwareError, "Quarantined device must reject subsequent DMA bind with HardwareError");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 14UL, rootDevCap, 0UL, 0UL, 0UL, 0UL, 0UL, 33UL, out ulong qIrq, out _) == KernelStatus.HardwareError && qIrq == 0, "Quarantined device must reject IrqBindEvent with HardwareError");

            uint dev2Id = RegisterSyntheticNvmeDevice(0x0020, 0x0009_0000UL);
            ulong dev2Cap = 0UL;
            Assert(dev2Id != 0u && IommuDomainStore.GrantDeviceToTask(sup, dev2Id, out dev2Cap) == KernelStatus.Ok, "Register/grant dev2 failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 0UL, PageTables.Page4K, 0UL, 0UL, 0UL, 0UL, 0UL, 33UL, out ulong dmaVmo2, out _) == KernelStatus.Ok, "Create dmaVmo2 failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 12UL, dev2Cap, dmaVmo, 0x6_0000_0000UL, (ulong)DmaRights.ReadWrite, 0UL, 0UL, 34UL, out _, out _) == KernelStatus.Ok, "dev2 initial DMA bind 1 failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 12UL, dev2Cap, dmaVmo2, 0x7_0000_0000UL, (ulong)DmaRights.ReadWrite, 0UL, 0UL, 34UL, out _, out _) == KernelStatus.Ok, "dev2 initial DMA bind 2 failed");
            KernelPlatform.FailNextIommuIotlbFlush = true;
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 12UL, dev2Cap, dmaVmo, 0x6_0000_0000UL, (ulong)DmaRights.None, 0UL, 0UL, 35UL, out _, out _) == KernelStatus.HardwareError, "Failed VT-d IOTLB flush during DmaNone unbind must return HardwareError");
            Assert(IommuDomainStore.GetDevicePtr(dev2Id)->PermanentlyQuarantined != 0u, "Failed VT-d IOTLB flush must permanently quarantine dev2");
            KernelPlatform.FailNextIommuDomainSync = true;
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, dmaVmo2, 1UL, 0UL, 0UL, 0UL, 0UL, 35UL, out _, out _) == KernelStatus.Ok, "Closing dmaVmo2 while VT-d domain sync fails must quarantine backing frames safely");
            Assert(IommuDomainStore.QuarantinedHwFrameCount > 0u, "Failed VT-d unbind must quarantine unconfirmed SLPT and backing frames instead of freeing");

            uint dev3Id = RegisterSyntheticNvmeDevice(0x0028, 0x000A_0000UL);
            ulong dev3Cap = 0UL;
            Assert(dev3Id != 0u && IommuDomainStore.GrantDeviceToTask(sup, dev3Id, out dev3Cap) == KernelStatus.Ok, "Register/grant dev3 failed");
            KernelPlatform.FailNextIommuIecFlush = true;
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 14UL, dev3Cap, 0UL, 0UL, 0UL, 0UL, 0UL, 36UL, out ulong badIrq, out _) == KernelStatus.HardwareError && badIrq == 0, "Failed VT-d IEC flush during IrqBindEvent must return HardwareError");
            Assert(IommuDomainStore.GetDevicePtr(dev3Id)->PermanentlyQuarantined != 0u, "Failed IEC flush must quarantine device");

            TaskManager.DestroyHostTask(sup);
            AuditReport quarantinedAudit = KernelAudit.VerifyAll();
            Assert(quarantinedAudit.Passed && quarantinedAudit.FrameAccountingDelta == 0UL && quarantinedAudit.IommuFrames == IommuDomainStore.QuarantinedHwFrameCount, "Quarantined frames must pass KernelAudit with zero accounting delta");
            Assert(PhysicalAllocator.FreeFrameCount + IommuDomainStore.QuarantinedHwFrameCount == baseline, "Total frames minus quarantined frames must match baseline");
            ClearFaultInjectionFlags();
            IommuDomainStore.ResetAllForTests();
        }

        /// <summary>Executes a 100,000-step stateful differential model checker against SyscallContractCore with exact status prediction and periodic KernelAudit.</summary>
        /// <param name="seed">Deterministic 64-bit seed.</param>
        /// <param name="steps">Total model-checker steps to execute.</param>
        /// <param name="resetWorld">World reset callback.</param>
        private static void RunStatefulDifferentialModelChecker(ulong seed, int steps, Action resetWorld)
        {
            resetWorld();
            ClearFaultInjectionFlags();
            IommuDomainStore.ResetAllForTests();
            IommuDomainStore.ActivateHardware(IommuBackendKind.IntelVtd, slptLevels: 4, agawCode: 2, coherent: true);
            ulong baseline = PhysicalAllocator.FreeFrameCount;

            uint devId = RegisterSyntheticNvmeDevice(0x0030, 0x000B_0000UL);
            Assert(devId != 0u, "Model checker RegisterSyntheticNvmeDevice failed");

            fixed (TaskTableStorage* pinnedTasks = &TaskManager.Tasks)
            {
            Assert(pinnedTasks != null, "Task table pin failed");
            TaskControlBlock* rootA = TaskManager.CreateHostTask(TaskFlags.None);
            TaskControlBlock* rootB = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(rootA != null && rootB != null, "Model checker CreateHostTask failed");
            Assert(IommuDomainStore.GrantDeviceToTask(rootA, devId, out ulong rootDevCap) == KernelStatus.Ok, "Model checker GrantDeviceToTask failed");

            ulong[] vmoRoots = new ulong[8];
            ulong[] vmoDerived = new ulong[8];
            bool[] vmoMapped = new bool[8];
            bool[] vmoRevoked = new bool[8];
            int[] vmoInboxRefs = new int[8];
            ulong[] chRings = new ulong[4];
            ulong[] chEpA = new ulong[4];
            ulong[] chEpB = new ulong[4];
            int[] chInboxCount = new int[4];
            int[,] chInboxVmo = new int[4, 4];
            ulong[] children = new ulong[4];
            ulong activeLease = 0UL;
            bool leaseInB = false;
            ulong leaseBoundIova = 0UL;
            ulong leaseBoundVmo = 0UL;

            ulong rng = seed ^ 0xA5A5_1234_5678_F00DUL;
            if (rng == 0UL)
            {
                rng = 0xBA5A_1716_0000_0001UL;
            }

            for (int step = 0; step < steps; step++)
            {
                ulong r = NextRand(ref rng);
                uint op = (uint)(r % 16UL);
                ulong now = 1000UL + (ulong)step;

                if (op == 0u)
                {
                    int idx = (int)((r >> 8) & 7UL);
                    if (vmoRoots[idx] == 0UL)
                    {
                        KernelStatus st = SyscallContractCore.DispatchDualTargetCall(rootA, 0UL, 2UL * PageTables.Page4K, 0UL, 0UL, 0UL, 0UL, 0UL, now, out ulong h, out ulong o1);
                        AssertStep(st == KernelStatus.Ok && h != 0 && o1 == 0, step, "VmoCreate expected Ok", st);
                        vmoRoots[idx] = h;
                        vmoDerived[idx] = 0UL;
                        vmoMapped[idx] = false;
                        vmoRevoked[idx] = false;
                        vmoInboxRefs[idx] = 0;
                    }
                    else
                    {
                        KernelStatus st = SyscallContractCore.DispatchDualTargetCall(rootA, 0UL, 0UL, 0UL, 0UL, 0UL, 0UL, 0UL, now, out ulong o0, out ulong o1);
                        AssertStep(st == KernelStatus.InvalidArgument && o0 == 0 && o1 == 0, step, "VmoCreate(0) expected InvalidArgument", st);
                    }
                }
                else if (op == 1u)
                {
                    int idx = (int)((r >> 8) & 7UL);
                    ulong va = OracleVirtBase + ((ulong)idx * 4UL * PageTables.Page4K);
                    if (vmoRoots[idx] != 0UL)
                    {
                        if (!vmoMapped[idx])
                        {
                            KernelStatus st = SyscallContractCore.DispatchDualTargetCall(rootA, 1UL, 0UL, vmoRoots[idx], va, 0UL, 2UL * PageTables.Page4K, (ulong)(MapProt.Read | MapProt.Write), now, out ulong m, out ulong o1);
                            AssertStep(st == KernelStatus.Ok && m == va && o1 == 0, step, "VmoMap expected Ok", st);
                            vmoMapped[idx] = true;
                        }
                        else if ((r & 16UL) != 0UL)
                        {
                            KernelStatus st = SyscallContractCore.DispatchDualTargetCall(rootA, 1UL, 0UL, vmoRoots[idx], va, 0UL, 2UL * PageTables.Page4K, (ulong)(MapProt.Read | MapProt.Replace), now, out ulong m, out ulong o1);
                            AssertStep(st == KernelStatus.Ok && m == va && o1 == 0, step, "VmoProtect expected Ok", st);
                        }
                        else
                        {
                            KernelStatus st = SyscallContractCore.DispatchDualTargetCall(rootA, 1UL, 0UL, vmoRoots[idx], va, 0UL, 2UL * PageTables.Page4K, (ulong)MapProt.None, now, out _, out _);
                            AssertStep(st == KernelStatus.Ok, step, "VmoUnmap expected Ok", st);
                            vmoMapped[idx] = false;
                        }
                    }
                    else
                    {
                        KernelStatus st = SyscallContractCore.DispatchDualTargetCall(rootA, 1UL, 0UL, 0x0001_0010_0001UL, va, 0UL, PageTables.Page4K, (ulong)MapProt.Read, now, out ulong o0, out ulong o1);
                        AssertStep(st == KernelStatus.InvalidHandle && o0 == 0 && o1 == 0, step, "VmoMap bad handle expected InvalidHandle", st);
                    }
                }
                else if (op == 2u)
                {
                    int idx = (int)((r >> 8) & 7UL);
                    if (vmoRoots[idx] != 0UL && vmoDerived[idx] == 0UL)
                    {
                        KernelStatus st = SyscallContractCore.DispatchDualTargetCall(rootA, 2UL, vmoRoots[idx], (ulong)(RightsMask.Read | RightsMask.Map | RightsMask.Transfer), 0UL, 0UL, 0UL, 0UL, now, out ulong d, out ulong o1);
                        if (vmoRevoked[idx])
                        {
                            AssertStep(st == KernelStatus.Revoked && d == 0 && o1 == 0, step, "VmoGrant after revoke expected Revoked", st);
                        }
                        else
                        {
                            AssertStep(st == KernelStatus.Ok && d != 0 && o1 == 0, step, "VmoGrant expected Ok", st);
                            vmoDerived[idx] = d;
                        }
                    }
                    else
                    {
                        KernelStatus st = SyscallContractCore.DispatchDualTargetCall(rootA, 2UL, 0xDEAD_0010_0000UL, (ulong)RightsMask.Read, 0UL, 0UL, 0UL, 0UL, now, out ulong o0, out ulong o1);
                        AssertStep(st == KernelStatus.InvalidHandle && o0 == 0 && o1 == 0, step, "CapGrant bad handle expected InvalidHandle", st);
                    }
                }
                else if (op == 3u)
                {
                    int idx = (int)((r >> 8) & 7UL);
                    if (vmoRoots[idx] != 0UL)
                    {
                        if (vmoDerived[idx] != 0UL && (r & 32UL) != 0UL && vmoInboxRefs[idx] == 0)
                        {
                            KernelStatus st = SyscallContractCore.DispatchDualTargetCall(rootA, 3UL, vmoRoots[idx], 0UL, 0UL, 0UL, 0UL, 0UL, now, out _, out _);
                            AssertStep(st == KernelStatus.Ok, step, "VmoRevoke derived expected Ok", st);
                            vmoDerived[idx] = 0UL;
                            vmoRevoked[idx] = true;
                        }
                        else if (leaseBoundVmo != vmoRoots[idx] && vmoInboxRefs[idx] == 0)
                        {
                            if (vmoDerived[idx] != 0UL)
                            {
                                KernelStatus revSt = SyscallContractCore.DispatchDualTargetCall(rootA, 3UL, vmoRoots[idx], 0UL, 0UL, 0UL, 0UL, 0UL, now, out _, out _);
                                AssertStep(revSt == KernelStatus.Ok, step, "Pre-close revoke failed", revSt);
                                vmoDerived[idx] = 0UL;
                                vmoRevoked[idx] = true;
                            }
                            KernelStatus st = SyscallContractCore.DispatchDualTargetCall(rootA, 3UL, vmoRoots[idx], 1UL, 0UL, 0UL, 0UL, 0UL, now, out _, out _);
                            AssertStep(st == KernelStatus.Ok, step, "VmoClose expected Ok", st);
                            vmoRoots[idx] = 0UL;
                            vmoMapped[idx] = false;
                            vmoRevoked[idx] = false;
                        }
                    }
                }
                else if (op == 4u)
                {
                    int idx = (int)((r >> 8) & 3UL);
                    if (chRings[idx] == 0UL)
                    {
                        KernelStatus rvSt = SyscallContractCore.DispatchDualTargetCall(rootA, 0UL, PageTables.Page4K, 0UL, 0UL, 0UL, 0UL, 0UL, now, out ulong rv, out _);
                        AssertStep(rvSt == KernelStatus.Ok, step, "Model chRing create failed", rvSt);
                        KernelStatus st = SyscallContractCore.DispatchDualTargetCall(rootA, 4UL, rv, 16UL, 0UL, 0UL, 0UL, 0UL, now, out ulong ea, out ulong eb);
                        AssertStep(st == KernelStatus.Ok && ea != 0 && eb != 0, step, "ChannelCreate expected Ok", st);
                        chRings[idx] = rv;
                        chEpA[idx] = ea;
                        chEpB[idx] = eb;
                        chInboxCount[idx] = 0;
                    }
                    else
                    {
                        KernelStatus st = SyscallContractCore.DispatchDualTargetCall(rootA, 4UL, chRings[idx], 3UL, 0UL, 0UL, 0UL, 0UL, now, out ulong o0, out ulong o1);
                        AssertStep(st == KernelStatus.InvalidArgument && o0 == 0 && o1 == 0, step, "non-pow2 ChannelCreate expected InvalidArgument", st);
                    }
                }
                else if (op == 5u)
                {
                    int idx = (int)((r >> 8) & 3UL);
                    if (chEpA[idx] != 0UL)
                    {
                        KernelStatus st = SyscallContractCore.DispatchDualTargetCall(rootA, 5UL, chEpA[idx], 0UL, 0UL, 0UL, 0UL, 0UL, now, out ulong o0, out ulong o1);
                        AssertStep(st == KernelStatus.Ok && o0 == 0 && o1 == 0, step, "RingSignal expected Ok", st);
                    }
                }
                else if (op == 6u)
                {
                    int idx = (int)((r >> 8) & 3UL);
                    if (chEpA[idx] != 0UL && chEpB[idx] != 0UL)
                    {
                        int vIdx = (int)((r >> 12) & 7UL);
                        if (chInboxCount[idx] < 4 && vmoDerived[vIdx] != 0UL)
                        {
                            KernelStatus st = SyscallContractCore.DispatchDualTargetCall(rootA, 6UL, chEpA[idx], vmoDerived[vIdx], 0UL, 0UL, 0UL, 0UL, now, out _, out _);
                            AssertStep(st == KernelStatus.Ok, step, "HandleTransferSend expected Ok", st);
                            vmoDerived[vIdx] = 0UL;
                            chInboxVmo[idx, chInboxCount[idx]] = vIdx;
                            chInboxCount[idx]++;
                            vmoInboxRefs[vIdx]++;
                        }
                        else if (chInboxCount[idx] > 0)
                        {
                            KernelStatus st = SyscallContractCore.DispatchDualTargetCall(rootA, 6UL, chEpB[idx], 0UL, 0UL, 0UL, 0UL, 0UL, now, out ulong recvd, out _);
                            AssertStep(st == KernelStatus.Ok && recvd != 0, step, "HandleTransferRecv expected Ok", st);
                            int poppedVmo = chInboxVmo[idx, 0];
                            for (int k = 1; k < chInboxCount[idx]; k++)
                            {
                                chInboxVmo[idx, k - 1] = chInboxVmo[idx, k];
                            }
                            chInboxCount[idx]--;
                            vmoInboxRefs[poppedVmo]--;
                            KernelStatus clSt = SyscallContractCore.DispatchDualTargetCall(rootA, 3UL, recvd, 1UL, 0UL, 0UL, 0UL, 0UL, now, out _, out _);
                            AssertStep(clSt == KernelStatus.Ok, step, "Close recvd handle failed", clSt);
                        }
                        else
                        {
                            KernelStatus st = SyscallContractCore.DispatchDualTargetCall(rootA, 6UL, chEpB[idx], 0UL, 0UL, 0UL, 0UL, 0UL, now, out ulong o0, out ulong o1);
                            AssertStep(st == KernelStatus.TimedOut && o0 == 0 && o1 == 0, step, "empty HandleTransferRecv expected TimedOut", st);
                        }
                    }
                }
                else if (op == 7u)
                {
                    int idx = (int)((r >> 8) & 3UL);
                    if (chRings[idx] != 0UL)
                    {
                        for (int k = 0; k < chInboxCount[idx]; k++)
                        {
                            vmoInboxRefs[chInboxVmo[idx, k]]--;
                        }
                        KernelStatus s1 = SyscallContractCore.DispatchDualTargetCall(rootA, 3UL, chEpA[idx], 0UL, 0UL, 0UL, 0UL, 0UL, now, out _, out _);
                        KernelStatus s2 = SyscallContractCore.DispatchDualTargetCall(rootA, 3UL, chEpB[idx], 0UL, 0UL, 0UL, 0UL, 0UL, now, out _, out _);
                        KernelStatus s3 = SyscallContractCore.DispatchDualTargetCall(rootA, 3UL, chRings[idx], 1UL, 0UL, 0UL, 0UL, 0UL, now, out _, out _);
                        AssertStep(s1 == KernelStatus.Ok && s2 == KernelStatus.Ok && s3 == KernelStatus.Ok, step, "Close channel teardown failed", s1);
                        chRings[idx] = 0UL;
                        chEpA[idx] = 0UL;
                        chEpB[idx] = 0UL;
                        chInboxCount[idx] = 0;
                    }
                }
                else if (op == 8u)
                {
                    int idx = (int)((r >> 8) & 3UL);
                    if (children[idx] == 0UL)
                    {
                        KernelStatus st = SyscallContractCore.DispatchDualTargetCall(rootA, 10UL, (ulong)TaskFlags.FaultTag, 0UL, 0UL, 0x8000UL + (ulong)step, 0UL, 0UL, now, out ulong cHandle, out ulong cBoot);
                        AssertStep(st == KernelStatus.Ok && cHandle != 0 && cBoot == 0, step, "TaskCreate expected Ok", st);
                        children[idx] = cHandle;
                    }
                    else
                    {
                        KernelStatus st = SyscallContractCore.DispatchDualTargetCall(rootA, 3UL, children[idx], 0UL, 0UL, 0UL, 0UL, 0UL, now, out _, out _);
                        AssertStep(st == KernelStatus.Ok, step, "child CapRevoke expected Ok", st);
                        children[idx] = 0UL;
                    }
                }
                else if (op == 9u)
                {
                    if (activeLease == 0UL)
                    {
                        RightsMask lr = RightsMask.Read | RightsMask.Write | RightsMask.Map | RightsMask.Transfer | RightsMask.Manage;
                        KernelStatus st = SyscallContractCore.DispatchDualTargetCall(rootA, 2UL, rootDevCap, (ulong)lr, 0UL, 0UL, 0UL, 0UL, now, out ulong lease, out ulong o1);
                        AssertStep(st == KernelStatus.Ok && lease != 0 && o1 == 0, step, "DeviceCap lease grant expected Ok", st);
                        activeLease = lease;
                        leaseInB = false;
                        leaseBoundIova = 0UL;
                        leaseBoundVmo = 0UL;
                    }
                    else
                    {
                        KernelStatus st = SyscallContractCore.DispatchDualTargetCall(rootA, 3UL, rootDevCap, 0UL, 0UL, 0UL, 0UL, 0UL, now, out _, out _);
                        AssertStep(st == KernelStatus.Ok, step, "root DeviceCap lease revoke expected Ok", st);
                        activeLease = 0UL;
                        leaseInB = false;
                        leaseBoundIova = 0UL;
                        leaseBoundVmo = 0UL;
                    }
                }
                else if (op == 10u)
                {
                    if (activeLease != 0UL && !leaseInB)
                    {
                        int vIdx = (int)((r >> 8) & 7UL);
                        if (leaseBoundIova == 0UL && vmoRoots[vIdx] != 0UL)
                        {
                            ulong iova = 0x10_0000_0000UL + ((ulong)vIdx * 0x100_0000UL);
                            KernelStatus st = SyscallContractCore.DispatchDualTargetCall(rootA, 12UL, activeLease, vmoRoots[vIdx], iova, (ulong)DmaRights.ReadWrite, 0UL, 0UL, now, out _, out _);
                            AssertStep(st == KernelStatus.Ok, step, "IommuBindVmo on lease expected Ok", st);
                            leaseBoundIova = iova;
                            leaseBoundVmo = vmoRoots[vIdx];
                        }
                        else if (leaseBoundIova != 0UL)
                        {
                            KernelStatus st = SyscallContractCore.DispatchDualTargetCall(rootA, 12UL, activeLease, leaseBoundVmo, leaseBoundIova, (ulong)DmaRights.None, 0UL, 0UL, now, out _, out _);
                            AssertStep(st == KernelStatus.Ok, step, "selective DmaNone unbind expected Ok", st);
                            leaseBoundIova = 0UL;
                            leaseBoundVmo = 0UL;
                        }
                    }
                }
                else if (op == 11u)
                {
                    if (activeLease != 0UL && !leaseInB)
                    {
                        KernelStatus st = SyscallContractCore.DispatchDualTargetCall(rootA, 14UL, activeLease, (r >> 8) & 3UL, 0UL, 0UL, 0UL, 0UL, now, out ulong irqH, out ulong o1);
                        AssertStep(st == KernelStatus.Ok && irqH != 0 && o1 == 0, step, "IrqBindEvent expected Ok", st);
                        KernelStatus clSt = SyscallContractCore.DispatchDualTargetCall(rootA, 3UL, irqH, 0UL, 0UL, 0UL, 0UL, 0UL, now, out _, out _);
                        AssertStep(clSt == KernelStatus.Ok, step, "Close IrqEvent failed", clSt);
                    }
                }
                else
                {
                    ulong badCall = 15UL + (r & 63UL);
                    KernelStatus st = SyscallContractCore.DispatchDualTargetCall(rootA, badCall, r, r ^ 0xFFUL, 0UL, 0UL, 0UL, 0UL, now, out ulong o0, out ulong o1);
                    AssertStep(st == KernelStatus.InvalidArgument && o0 == 0 && o1 == 0, step, "unknown call expected InvalidArgument with zeroed outputs", st);
                }

                if ((step & 4095) == 4095)
                {
                    AuditReport stepAudit = KernelAudit.VerifyAll();
                    AssertStep(stepAudit.Passed, step, "KernelAudit failed during model check", KernelStatus.Ok);
                }
            }

            if (activeLease != 0UL)
            {
                Assert(SyscallContractCore.DispatchDualTargetCall(rootA, 3UL, rootDevCap, 0UL, 0UL, 0UL, 0UL, 0UL, 999_000UL, out _, out _) == KernelStatus.Ok, "Final lease revoke failed");
            }
            TaskManager.DestroyHostTask(rootB);
            TaskManager.DestroyHostTask(rootA);
            }

            AuditReport finalAudit = KernelAudit.VerifyAll();
            Assert(finalAudit.Passed && finalAudit.IommuFrames == 0UL, $"Model checker final audit failed: delta={finalAudit.FrameAccountingDelta} handles={finalAudit.HandleIntegrityViolations} iommu={finalAudit.IommuFrames}");
            Assert(PhysicalAllocator.FreeFrameCount == baseline, $"Model checker leaked frames: expected {baseline}, got {PhysicalAllocator.FreeFrameCount}");
            IommuDomainStore.ResetAllForTests();
        }

        /// <summary>Registers a synthetic PCIe NVMe device descriptor in <see cref="IommuDomainStore"/>.</summary>
        /// <param name="bdf">16-bit PCI Bus/Device/Function requester identifier.</param>
        /// <param name="bar0Phys">4 KiB-aligned simulated BAR0 physical base address.</param>
        /// <returns>One-based registered device identifier.</returns>
        private static uint RegisterSyntheticNvmeDevice(ushort bdf, ulong bar0Phys)
        {
            DeviceDescriptor desc = default;
            desc.Segment = 0;
            desc.Bdf = bdf;
            desc.VendorDeviceId = 0x0010_1B36u;
            desc.ClassRev = 0x0108_0202u;
            desc.UnitIndex = 0;
            desc.MsixCapOffset = 0x80;
            desc.MsixTableBir = 0;
            desc.MsixPbaBir = 0;
            desc.MsixTableCount = 4;
            desc.MsixTableOffset = 0x2000;
            desc.MsixPbaOffset = 0x3000;
            desc.BarBasePhys[0] = bar0Phys;
            desc.BarByteSize[0] = 4UL * PageTables.Page4K;
            return IommuDomainStore.RegisterDiscoveredDevice(in desc);
        }

        /// <summary>Clears all host-side IOMMU completion fault-injection switches.</summary>
        private static void ClearFaultInjectionFlags()
        {
            KernelPlatform.FailNextIommuDomainSync = false;
            KernelPlatform.FailNextIommuIotlbFlush = false;
            KernelPlatform.FailNextIommuIecFlush = false;
        }

        /// <summary>Advances a deterministic 64-bit XorShift PRNG.</summary>
        /// <param name="state">Mutable PRNG state.</param>
        /// <returns>Next 64-bit pseudo-random unsigned value.</returns>
        private static ulong NextRand(ref ulong state)
        {
            ulong x = state;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            state = x;
            return x;
        }

        /// <summary>Throws a formatted step failure exception only when <paramref name="condition"/> is false, avoiding per-step heap allocations.</summary>
        /// <param name="condition">Invariant expression that must hold true.</param>
        /// <param name="step">Zero-based model-checker step index.</param>
        /// <param name="message">Failure description.</param>
        /// <param name="actual">Actual observed <see cref="KernelStatus"/>.</param>
        private static void AssertStep(bool condition, int step, string message, KernelStatus actual)
        {
            if (!condition)
            {
                throw new InvalidOperationException($"Model step {step}: {message} (got {actual})");
            }
        }

        /// <summary>Throws an exception with <paramref name="message"/> if <paramref name="condition"/> is false.</summary>
        /// <param name="condition">Condition to assert.</param>
        /// <param name="message">Diagnostic failure text.</param>
        private static void Assert(bool condition, string message)
        {
            if (!condition)
            {
                throw new InvalidOperationException(message);
            }
        }
    }
}
