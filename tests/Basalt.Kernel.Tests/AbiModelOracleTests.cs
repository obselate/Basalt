using System;
using System.Threading;
using System.Threading.Tasks;
using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Audit;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Io;
using Basalt.Kernel.Ipc;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Sched;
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
            VerifyOverlappingFaultCleanupAndCall3(resetWorld);
            VerifyRound2BlockersAndConcurrency(resetWorld);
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

            Assert(SyscallContractCore.DispatchDualTargetCall(task, 1UL, 0UL, vmo, OracleVirtBase + PageTables.Page4K, PageTables.Page4K, PageTables.Page4K, (ulong)(MapProt.Read | MapProt.Write), 8UL, out _, out _) == KernelStatus.Ok, "Refilling middle split page failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(task, 1UL, 0UL, vmo, OracleVirtBase, 0UL, 4UL * PageTables.Page4K, (ulong)(MapProt.Read | MapProt.Replace), 9UL, out _, out _) == KernelStatus.Ok, "Full-span Replace after split-and-refill must succeed");
            Assert(SyscallContractCore.DispatchDualTargetCall(task, 1UL, 0UL, vmo, OracleVirtBase, 0UL, 4UL * PageTables.Page4K, (ulong)MapProt.None, 10UL, out _, out _) == KernelStatus.Ok, "Full-span Unmap after split-and-refill must succeed");
            Assert(!PageTables.TryLookupUserPte(task->Pml4Physical, OracleVirtBase + (2UL * PageTables.Page4K), out _), "Page 2 remained mapped after full-span unmap");

            Assert(SyscallContractCore.DispatchDualTargetCall(task, 2UL, vmo, (ulong)(RightsMask.Read | RightsMask.Map), 0UL, 0UL, 0UL, 0UL, 11UL, out ulong derived, out _) == KernelStatus.Ok, "Call 2 VmoGrant failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(task, 1UL, 0UL, vmo, OracleVirtBase, 0UL, PageTables.Page4K, (ulong)MapProt.Read, 11UL, out _, out _) == KernelStatus.Ok, "Root page 0 map failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(task, 1UL, 0UL, derived, OracleVirtBase + PageTables.Page4K, PageTables.Page4K, PageTables.Page4K, (ulong)MapProt.Read, 12UL, out _, out _) == KernelStatus.Ok, "Derived page 1 map failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(task, 1UL, 0UL, derived, OracleVirtBase, 0UL, 2UL * PageTables.Page4K, (ulong)(MapProt.Read | MapProt.Replace), 12UL, out _, out _) == KernelStatus.AccessDenied, "Derived caller must not reprotect root-mapped neighbor slice");
            Assert(SyscallContractCore.DispatchDualTargetCall(task, 1UL, 0UL, derived, OracleVirtBase, 0UL, 2UL * PageTables.Page4K, (ulong)MapProt.None, 12UL, out _, out _) == KernelStatus.AccessDenied, "Derived caller must not unmap root-mapped neighbor slice");
            Assert(SyscallContractCore.DispatchDualTargetCall(task, 1UL, 0UL, vmo, OracleVirtBase, 0UL, 2UL * PageTables.Page4K, (ulong)(MapProt.Read | MapProt.Replace), 12UL, out _, out _) == KernelStatus.Ok, "Root caller must reprotect contiguous root+derived span");
            Assert(SyscallContractCore.DispatchDualTargetCall(task, 3UL, derived, 1UL, 0UL, 0UL, 0UL, 0UL, 13UL, out _, out _) == KernelStatus.Ok, "Closing derived VMO handle failed");
            Assert(PageTables.TryLookupUserPte(task->Pml4Physical, OracleVirtBase + PageTables.Page4K, out _), "Closing derived handle must keep live view intact until root revoke");
            Assert(SyscallContractCore.DispatchDualTargetCall(task, 3UL, vmo, 0UL, 0UL, 0UL, 0UL, 0UL, 14UL, out _, out _) == KernelStatus.Ok, "Root revoke failed");
            Assert(PageTables.TryLookupUserPte(task->Pml4Physical, OracleVirtBase, out _), "Root revoke must preserve root-mapped page 0");
            Assert(!PageTables.TryLookupUserPte(task->Pml4Physical, OracleVirtBase + PageTables.Page4K, out _), "Root revoke must unmap derived-mapped page 1");
            Assert(SyscallContractCore.DispatchDualTargetCall(task, 1UL, 0UL, vmo, OracleVirtBase, 0UL, PageTables.Page4K, (ulong)MapProt.None, 14UL, out _, out _) == KernelStatus.Ok, "Unmap remaining root page 0 failed");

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
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 0UL, VmoStore.MaxPagesPerVmo * PageTables.Page4K, 0UL, 0UL, 0UL, 0UL, 0UL, 33UL, out ulong maxDmaVmo, out _) == KernelStatus.Ok, "Create max 4096-page DMA VMO failed");
            ulong[] maxVmoFrames = CaptureVmoBackingFrames(sup, maxDmaVmo, VmoStore.MaxPagesPerVmo);
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 0UL, PageTables.Page4K, 0UL, 0UL, 0UL, 0UL, 0UL, 33UL, out ulong dmaVmo2, out _) == KernelStatus.Ok, "Create dmaVmo2 failed");
            ulong[] dmaVmo2Frames = CaptureVmoBackingFrames(sup, dmaVmo2, 1u);
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 12UL, dev2Cap, maxDmaVmo, 0x6_0000_0000UL, (ulong)DmaRights.ReadWrite, 0UL, 0UL, 34UL, out _, out _) == KernelStatus.Ok, "dev2 initial 16 MiB DMA bind failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 12UL, dev2Cap, dmaVmo2, 0x7_0000_0000UL, (ulong)DmaRights.ReadWrite, 0UL, 0UL, 34UL, out _, out _) == KernelStatus.Ok, "dev2 initial DMA bind 2 failed");
            KernelPlatform.FailNextIommuIotlbFlush = true;
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 12UL, dev2Cap, maxDmaVmo, 0x6_0000_0000UL, (ulong)DmaRights.None, 0UL, 0UL, 35UL, out _, out _) == KernelStatus.HardwareError, "Failed VT-d IOTLB flush during DmaNone unbind must return HardwareError");
            Assert(IommuDomainStore.GetDevicePtr(dev2Id)->PermanentlyQuarantined != 0u, "Failed VT-d IOTLB flush must permanently quarantine dev2");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, maxDmaVmo, 1UL, 0UL, 0UL, 0UL, 0UL, 35UL, out _, out _) == KernelStatus.HardwareError, "Closing 16 MiB VMO tainted by selective unbind timeout must return HardwareError");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, maxDmaVmo, 1UL, 0UL, 0UL, 0UL, 0UL, 35UL, out _, out _) == KernelStatus.InvalidHandle, "Failing VMO close must consume handle slot");
            for (int p = 0; p < maxVmoFrames.Length; p++)
            {
                Assert(IommuDomainStore.IsFrameQuarantined(maxVmoFrames[p]), $"Max-size VMO backing frame {p} was not quarantined after selective unbind timeout");
            }
            KernelPlatform.FailNextIommuDomainSync = true;
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, dmaVmo2, 1UL, 0UL, 0UL, 0UL, 0UL, 35UL, out _, out _) == KernelStatus.HardwareError, "Closing dmaVmo2 while VT-d domain sync fails must return HardwareError");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, dmaVmo2, 1UL, 0UL, 0UL, 0UL, 0UL, 35UL, out _, out _) == KernelStatus.InvalidHandle, "Timed-out dmaVmo2 close must consume handle slot");
            Assert(IommuDomainStore.IsFrameQuarantined(dmaVmo2Frames[0]), "dmaVmo2 backing frame must be quarantined");
            Assert(IommuDomainStore.QuarantinedHwFrameCount >= VmoStore.MaxPagesPerVmo + 1UL, "Quarantined frame count must exceed 4096 frames without cap truncation");

            uint dev3Id = RegisterSyntheticNvmeDevice(0x0028, 0x000A_0000UL);
            ulong dev3Cap = 0UL;
            Assert(dev3Id != 0u && IommuDomainStore.GrantDeviceToTask(sup, dev3Id, out dev3Cap) == KernelStatus.Ok, "Register/grant dev3 failed");
            KernelPlatform.FailNextIommuIecFlush = true;
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 14UL, dev3Cap, 0UL, 0UL, 0UL, 0UL, 0UL, 36UL, out ulong badIrq, out _) == KernelStatus.HardwareError && badIrq == 0, "Failed VT-d IEC flush during IrqBindEvent must return HardwareError");
            Assert(IommuDomainStore.GetDevicePtr(dev3Id)->PermanentlyQuarantined != 0u, "Failed IEC flush must quarantine device");

            uint dev4Id = RegisterSyntheticNvmeDevice(0x0038, 0x000C_0000UL);
            ulong dev4Cap = 0UL;
            Assert(dev4Id != 0u && IommuDomainStore.GrantDeviceToTask(sup, dev4Id, out dev4Cap) == KernelStatus.Ok, "Register/grant dev4 failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 0UL, 4UL * PageTables.Page4K, 0UL, 0UL, 0UL, 0UL, 0UL, 37UL, out ulong tdVmo, out _) == KernelStatus.Ok, "Create tdVmo failed");
            ulong[] tdFrames = CaptureVmoBackingFrames(sup, tdVmo, 4u);
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 12UL, dev4Cap, tdVmo, 0x8_0000_0000UL, (ulong)DmaRights.ReadWrite, 0UL, 0UL, 37UL, out _, out _) == KernelStatus.Ok, "Bind tdVmo on dev4 failed");
            KernelPlatform.FailNextIommuDomainSync = true;
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, dev4Cap, 1UL, 0UL, 0UL, 0UL, 0UL, 38UL, out _, out _) == KernelStatus.HardwareError, "Closing dev4Cap with failed domain sync must return HardwareError");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, dev4Cap, 1UL, 0UL, 0UL, 0UL, 0UL, 38UL, out _, out _) == KernelStatus.InvalidHandle, "Failing dev4Cap close must consume handle slot");

            uint dev5Id = RegisterSyntheticNvmeDevice(0x0040, 0x000E_0000UL);
            Assert(dev5Id != 0u, "Register dev5 failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 10UL, 0UL, 0UL, 0UL, 0UL, 0UL, 0UL, 39UL, out ulong liveDrvCap, out _) == KernelStatus.Ok, "Create liveDrv failed");
            TaskControlBlock* liveDrv = ResolveChildTask(sup, liveDrvCap);
            Assert(IommuDomainStore.GrantDeviceToTask(liveDrv, dev5Id, out ulong drv5DevCap) == KernelStatus.Ok, "Grant dev5 to liveDrv failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(liveDrv, 0UL, 4UL * PageTables.Page4K, 0UL, 0UL, 0UL, 0UL, 0UL, 39UL, out ulong drv5Vmo, out _) == KernelStatus.Ok, "Create drv5Vmo failed");
            ulong[] drv5Frames = CaptureVmoBackingFrames(liveDrv, drv5Vmo, 4u);
            Assert(SyscallContractCore.DispatchDualTargetCall(liveDrv, 12UL, drv5DevCap, drv5Vmo, 0x9_0000_0000UL, (ulong)DmaRights.ReadWrite, 0UL, 0UL, 39UL, out _, out _) == KernelStatus.Ok, "Bind drv5Vmo failed");
            KernelPlatform.FailNextIommuDomainSync = true;
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, liveDrvCap, 0UL, 0UL, 0UL, 0UL, 0UL, 40UL, out ulong ldOut0, out ulong ldOut1) == KernelStatus.HardwareError && ldOut0 == 0 && ldOut1 == 0, "Closing live driver task with failed domain sync must return HardwareError with zero outputs");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, liveDrvCap, 0UL, 0UL, 0UL, 0UL, 0UL, 40UL, out _, out _) == KernelStatus.InvalidHandle, "Repeat close of liveDrvCap must return InvalidHandle");
            for (int p = 0; p < drv5Frames.Length; p++)
            {
                Assert(IommuDomainStore.IsFrameQuarantined(drv5Frames[p]), $"Live driver close failed to quarantine DMA backing frame {p}");
            }

            uint dev6Id = RegisterSyntheticNvmeDevice(0x0048, 0x0010_0000UL);
            Assert(dev6Id != 0u, "Register dev6 failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 0UL, PageTables.Page4K, 0UL, 0UL, 0UL, 0UL, 0UL, 41UL, out ulong inboxRingVmo, out _) == KernelStatus.Ok, "Create inboxRingVmo failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 4UL, inboxRingVmo, 16UL, 0UL, 0UL, 0UL, 0UL, 41UL, out ulong inboxEpA, out ulong inboxEpB) == KernelStatus.Ok, "Create inbox channel failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 10UL, 0UL, 0UL, 0UL, 0UL, 0UL, 0UL, 41UL, out ulong unreadParentCap, out _) == KernelStatus.Ok, "Create unreadParent failed");
            TaskControlBlock* unreadParent = ResolveChildTask(sup, unreadParentCap);
            Assert(SyscallContractCore.DispatchDualTargetCall(unreadParent, 10UL, 0UL, 0UL, 0UL, 0UL, 0UL, 0UL, 41UL, out ulong nestedDrvCap, out _) == KernelStatus.Ok, "Create nestedDrv failed");
            TaskControlBlock* nestedDrv = ResolveChildTask(unreadParent, nestedDrvCap);
            Assert(IommuDomainStore.GrantDeviceToTask(nestedDrv, dev6Id, out ulong drv6DevCap) == KernelStatus.Ok, "Grant dev6 to nestedDrv failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(nestedDrv, 0UL, 4UL * PageTables.Page4K, 0UL, 0UL, 0UL, 0UL, 0UL, 41UL, out ulong drv6Vmo, out _) == KernelStatus.Ok, "Create drv6Vmo failed");
            ulong[] drv6Frames = CaptureVmoBackingFrames(nestedDrv, drv6Vmo, 4u);
            Assert(SyscallContractCore.DispatchDualTargetCall(nestedDrv, 12UL, drv6DevCap, drv6Vmo, 0xA_0000_0000UL, (ulong)DmaRights.ReadWrite, 0UL, 0UL, 41UL, out _, out _) == KernelStatus.Ok, "Bind drv6Vmo failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 6UL, inboxEpA, unreadParentCap, 0UL, 0UL, 0UL, 0UL, 42UL, out _, out _) == KernelStatus.Ok, "Queue unreadParentCap into inboxEpB failed");
            KernelPlatform.FailNextIommuDomainSync = true;
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, inboxEpB, 0UL, 0UL, 0UL, 0UL, 0UL, 43UL, out ulong epOut0, out ulong epOut1) == KernelStatus.HardwareError && epOut0 == 0 && epOut1 == 0, "Closing endpoint with unread nested DMA child must propagate HardwareError with zero outputs");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, inboxEpB, 0UL, 0UL, 0UL, 0UL, 0UL, 43UL, out _, out _) == KernelStatus.InvalidHandle, "Repeat close of inboxEpB must return InvalidHandle");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, inboxEpA, 0UL, 0UL, 0UL, 0UL, 0UL, 43UL, out _, out _) == KernelStatus.Ok, "Close inboxEpA failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, inboxRingVmo, 1UL, 0UL, 0UL, 0UL, 0UL, 43UL, out _, out _) == KernelStatus.Ok, "Close inboxRingVmo failed");
            for (int p = 0; p < drv6Frames.Length; p++)
            {
                Assert(IommuDomainStore.IsFrameQuarantined(drv6Frames[p]), $"Unread nested driver cleanup failed to quarantine DMA backing frame {p}");
            }

            uint dev7Id = RegisterSyntheticNvmeDevice(0x0050, 0x0012_0000UL);
            Assert(dev7Id != 0u, "Register dev7 failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 10UL, 0UL, 0UL, 0UL, 0UL, 0UL, 0UL, 44UL, out ulong faultDrvCap, out _) == KernelStatus.Ok, "Create faultDrv failed");
            TaskControlBlock* faultDrv = ResolveChildTask(sup, faultDrvCap);
            Assert(IommuDomainStore.GrantDeviceToTask(faultDrv, dev7Id, out ulong drv7DevCap) == KernelStatus.Ok, "Grant dev7 to faultDrv failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(faultDrv, 0UL, 4UL * PageTables.Page4K, 0UL, 0UL, 0UL, 0UL, 0UL, 44UL, out ulong drv7Vmo, out _) == KernelStatus.Ok, "Create drv7Vmo failed");
            ulong[] drv7Frames = CaptureVmoBackingFrames(faultDrv, drv7Vmo, 4u);
            Assert(SyscallContractCore.DispatchDualTargetCall(faultDrv, 12UL, drv7DevCap, drv7Vmo, 0xB_0000_0000UL, (ulong)DmaRights.ReadWrite, 0UL, 0UL, 44UL, out _, out _) == KernelStatus.Ok, "Bind drv7Vmo failed");
            KernelPlatform.FailNextIommuDomainSync = true;
            Assert(!TaskManager.SimulateFaultKill(faultDrv), "Simulated fault kill with domain sync timeout must report unsynced");
            for (int p = 0; p < drv7Frames.Length; p++)
            {
                Assert(IommuDomainStore.IsFrameQuarantined(drv7Frames[p]), $"Fault-killed driver failed to quarantine DMA backing frame {p}");
            }
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, faultDrvCap, 0UL, 0UL, 0UL, 0UL, 0UL, 45UL, out ulong fkOut0, out ulong fkOut1) == KernelStatus.Ok && fkOut0 == 0 && fkOut1 == 0, "First close of already-reclaimed killed task must preserve Ok");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, faultDrvCap, 0UL, 0UL, 0UL, 0UL, 0UL, 45UL, out _, out _) == KernelStatus.InvalidHandle, "Repeat close of killed task must return InvalidHandle");

            TaskManager.DestroyHostTask(sup);
            for (int p = 0; p < tdFrames.Length; p++)
            {
                Assert(IommuDomainStore.IsFrameQuarantined(tdFrames[p]), $"Device-teardown-tainted VMO frame {p} was freed instead of quarantined on task destruction");
            }
            AuditReport quarantinedAudit = KernelAudit.VerifyAll();
            Assert(quarantinedAudit.Passed && quarantinedAudit.FrameAccountingDelta == 0UL && quarantinedAudit.IommuFrames == IommuDomainStore.QuarantinedHwFrameCount, "Quarantined frames must pass KernelAudit with zero accounting delta");
            Assert(PhysicalAllocator.FreeFrameCount + IommuDomainStore.QuarantinedHwFrameCount == baseline, "Total frames minus quarantined frames must match baseline");
            ClearFaultInjectionFlags();
            IommuDomainStore.ResetAllForTests();
            Assert(!IommuDomainStore.IsFrameQuarantined(maxVmoFrames[0]) && !IommuDomainStore.IsFrameQuarantined(tdFrames[0]) && !IommuDomainStore.IsFrameQuarantined(drv5Frames[0]) && !IommuDomainStore.IsFrameQuarantined(drv6Frames[0]) && IommuDomainStore.QuarantinedHwFrameCount == 0UL, "ResetAllForTests must clear quarantined frame bitmap");
        }

        /// <summary>Verifies Call 3 overlapping with two-phase fault Stopping waits for teardown completion on both success (immediate device reuse) and injected VT-d timeout (-12, quarantine, zero leaks).</summary>
        /// <param name="resetWorld">World reset callback.</param>
        private static void VerifyOverlappingFaultCleanupAndCall3(Action resetWorld)
        {
            resetWorld();
            ClearFaultInjectionFlags();
            IommuDomainStore.ResetAllForTests();
            IommuDomainStore.ActivateHardware(IommuBackendKind.IntelVtd, slptLevels: 4, agawCode: 2, coherent: true);
            ulong baseline = PhysicalAllocator.FreeFrameCount;

            TaskControlBlock* sup = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(sup != null, "CreateHostTask sup failed in VerifyOverlappingFaultCleanupAndCall3");
            ulong leaseRights = (ulong)(RightsMask.Read | RightsMask.Write | RightsMask.Map | RightsMask.Manage | RightsMask.Transfer);

            uint dev1Id = RegisterSyntheticNvmeDevice(0x0060, 0x0014_0000UL);
            ulong dev1RootCap = 0UL;
            Assert(dev1Id != 0u && IommuDomainStore.GrantDeviceToTask(sup, dev1Id, out dev1RootCap) == KernelStatus.Ok, "Register/grant dev1 failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 0UL, PageTables.Page4K, 0UL, 0UL, 0UL, 0UL, 0UL, 1UL, out ulong ringVmo, out _) == KernelStatus.Ok, "Create ringVmo failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 4UL, ringVmo, 16UL, 0UL, 0UL, 0UL, 0UL, 1UL, out ulong bootEpA, out ulong bootEpB) == KernelStatus.Ok, "Create bootstrap channel failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 10UL, (ulong)TaskFlags.BootstrapChannel, 0UL, bootEpB, 0UL, 0UL, 0UL, 1UL, out ulong ovChild1Cap, out ulong child1BootEp) == KernelStatus.Ok, "Create ovChild1 failed");
            TaskControlBlock* ovChild1 = ResolveChildTask(sup, ovChild1Cap);
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 2UL, dev1RootCap, leaseRights, 0UL, 0UL, 0UL, 0UL, 2UL, out ulong dev1LeaseCap, out _) == KernelStatus.Ok, "Lease dev1 failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 6UL, bootEpA, dev1LeaseCap, 0UL, 0UL, 0UL, 0UL, 2UL, out _, out _) == KernelStatus.Ok, "Send dev1LeaseCap failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(ovChild1, 6UL, child1BootEp, 0UL, 0UL, 0UL, 0UL, 0UL, 2UL, out ulong child1DevCap, out _) == KernelStatus.Ok, "Recv child1DevCap failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(ovChild1, 0UL, 4UL * PageTables.Page4K, 0UL, 0UL, 0UL, 0UL, 0UL, 2UL, out ulong ov1Vmo, out _) == KernelStatus.Ok, "Create ov1Vmo failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(ovChild1, 12UL, child1DevCap, ov1Vmo, 0xC_0000_0000UL, (ulong)DmaRights.ReadWrite, 0UL, 0UL, 2UL, out _, out _) == KernelStatus.Ok, "Bind ov1Vmo failed");

            using var entered1 = new ManualResetEventSlim(false);
            using var release1 = new ManualResetEventSlim(false);
            nint supAddr = (nint)sup;
            nint child1Addr = (nint)ovChild1;
            try
            {
                TaskManager.OnStoppingDrainWindow = () =>
                {
                    TaskManager.OnStoppingDrainWindow = null;
                    entered1.Set();
                    Assert(release1.Wait(5000), "Overlap test A drain window timed out");
                };

                Task<bool> faultTask1 = Task.Run(() => TaskManager.SimulateFaultKill((TaskControlBlock*)child1Addr));
                Assert(entered1.Wait(5000), "Overlap test A did not reach Stopping drain window");

                ulong close1Out0 = 0xAAUL;
                ulong close1Out1 = 0xBBUL;
                Task<KernelStatus> closeTask1 = Task.Run(() =>
                {
                    KernelStatus st = SyscallContractCore.DispatchDualTargetCall((TaskControlBlock*)supAddr, 3UL, ovChild1Cap, 0UL, 0UL, 0UL, 0UL, 0UL, 3UL, out ulong o0, out ulong o1);
                    close1Out0 = o0;
                    close1Out1 = o1;
                    return st;
                });

                SpinWait sw1 = default;
                while (Volatile.Read(ref ovChild1->PendingCloseWaiters) < 2u)
                {
                    sw1.SpinOnce();
                }
                Assert(!closeTask1.Wait(15), "Overlapping Call 3 returned prematurely before fault teardown completed");
                Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, ovChild1Cap, 0UL, 0UL, 0UL, 0UL, 0UL, 3UL, out _, out _) == KernelStatus.InvalidHandle, "Repeat Call 3 during overlap must return InvalidHandle");

                release1.Set();
                Assert(faultTask1.Wait(5000) && faultTask1.Result, "Overlap test A fault teardown failed");
                Assert(closeTask1.Wait(5000) && closeTask1.Result == KernelStatus.Ok && close1Out0 == 0UL && close1Out1 == 0UL, "Overlap test A Call 3 must return Ok with zero outputs");
                Assert(ovChild1->State == TaskState.Free, "Overlap test A task slot must be Free at Call 3 return point");
                Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, ovChild1Cap, 0UL, 0UL, 0UL, 0UL, 0UL, 4UL, out _, out _) == KernelStatus.InvalidHandle, "Post-overlap repeat Call 3 must return InvalidHandle");

                Assert(SyscallContractCore.DispatchDualTargetCall(sup, 2UL, dev1RootCap, leaseRights, 0UL, 0UL, 0UL, 0UL, 4UL, out ulong reusedLease, out _) == KernelStatus.Ok, "Device must be immediately reusable via CapGrant at overlapping Call 3 return point");
                Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, reusedLease, 0UL, 0UL, 0UL, 0UL, 0UL, 4UL, out _, out _) == KernelStatus.Ok, "Revoke reusedLease failed");
                Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, dev1RootCap, 1UL, 0UL, 0UL, 0UL, 0UL, 4UL, out _, out _) == KernelStatus.Ok, "Close dev1RootCap failed");
                Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, bootEpA, 0UL, 0UL, 0UL, 0UL, 0UL, 4UL, out _, out _) == KernelStatus.Ok, "Close bootEpA failed");
                Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, ringVmo, 1UL, 0UL, 0UL, 0UL, 0UL, 4UL, out _, out _) == KernelStatus.Ok, "Close ringVmo failed");

                AuditReport midAudit = KernelAudit.VerifyAll();
                Assert(midAudit.Passed && midAudit.FrameAccountingDelta == 0UL, "Overlap test A post-reuse KernelAudit failed");

                uint dev2Id = RegisterSyntheticNvmeDevice(0x0068, 0x0016_0000UL);
                Assert(dev2Id != 0u, "Register dev2 failed");
                Assert(SyscallContractCore.DispatchDualTargetCall(sup, 10UL, 0UL, 0UL, 0UL, 0UL, 0UL, 0UL, 5UL, out ulong ovChild2Cap, out _) == KernelStatus.Ok, "Create ovChild2 failed");
                TaskControlBlock* ovChild2 = ResolveChildTask(sup, ovChild2Cap);
                Assert(SyscallContractCore.DispatchDualTargetCall(ovChild2, 10UL, 0UL, 0UL, 0UL, 0UL, 0UL, 0UL, 5UL, out ulong ovGrand2Cap, out _) == KernelStatus.Ok, "Create ovGrand2 failed");
                TaskControlBlock* ovGrand2 = ResolveChildTask(ovChild2, ovGrand2Cap);
                Assert(IommuDomainStore.GrantDeviceToTask(ovGrand2, dev2Id, out ulong grand2DevCap) == KernelStatus.Ok, "Grant dev2 to ovGrand2 failed");
                Assert(SyscallContractCore.DispatchDualTargetCall(ovGrand2, 0UL, 4UL * PageTables.Page4K, 0UL, 0UL, 0UL, 0UL, 0UL, 5UL, out ulong ov2Vmo, out _) == KernelStatus.Ok, "Create ov2Vmo failed");
                ulong[] ov2Frames = CaptureVmoBackingFrames(ovGrand2, ov2Vmo, 4u);
                Assert(SyscallContractCore.DispatchDualTargetCall(ovGrand2, 12UL, grand2DevCap, ov2Vmo, 0xD_0000_0000UL, (ulong)DmaRights.ReadWrite, 0UL, 0UL, 5UL, out _, out _) == KernelStatus.Ok, "Bind ov2Vmo failed");

                using var entered2 = new ManualResetEventSlim(false);
                using var release2 = new ManualResetEventSlim(false);
                nint child2Addr = (nint)ovChild2;
                TaskManager.OnStoppingDrainWindow = () =>
                {
                    TaskManager.OnStoppingDrainWindow = null;
                    entered2.Set();
                    Assert(release2.Wait(5000), "Overlap test B drain window timed out");
                };

                Task<bool> faultTask2 = Task.Run(() => TaskManager.SimulateFaultKill((TaskControlBlock*)child2Addr));
                Assert(entered2.Wait(5000), "Overlap test B did not reach Stopping drain window");

                ulong close2Out0 = 0xCCUL;
                ulong close2Out1 = 0xDDUL;
                Task<KernelStatus> closeTask2 = Task.Run(() =>
                {
                    KernelStatus st = SyscallContractCore.DispatchDualTargetCall((TaskControlBlock*)supAddr, 3UL, ovChild2Cap, 0UL, 0UL, 0UL, 0UL, 0UL, 6UL, out ulong o0, out ulong o1);
                    close2Out0 = o0;
                    close2Out1 = o1;
                    return st;
                });

                SpinWait sw2 = default;
                while (Volatile.Read(ref ovChild2->PendingCloseWaiters) < 2u)
                {
                    sw2.SpinOnce();
                }
                Assert(!closeTask2.Wait(15), "Overlapping Call 3 with timeout returned prematurely");
                Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, ovChild2Cap, 0UL, 0UL, 0UL, 0UL, 0UL, 6UL, out _, out _) == KernelStatus.InvalidHandle, "Repeat Call 3 during timeout overlap must return InvalidHandle");

                KernelPlatform.FailNextIommuDomainSync = true;
                release2.Set();
                Assert(faultTask2.Wait(5000) && !faultTask2.Result, "Overlap test B fault teardown must report unsynced hardware timeout");
                Assert(closeTask2.Wait(5000) && closeTask2.Result == KernelStatus.HardwareError && close2Out0 == 0UL && close2Out1 == 0UL, "Overlap test B Call 3 must propagate HardwareError (-12) with zero outputs");
                Assert(ovChild2->State == TaskState.Free && ovGrand2->State == TaskState.Free, "Overlap test B task slots must be Free after teardown completes");
                Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, ovChild2Cap, 0UL, 0UL, 0UL, 0UL, 0UL, 7UL, out _, out _) == KernelStatus.InvalidHandle, "Post-timeout repeat Call 3 must return InvalidHandle");
                Assert(IommuDomainStore.GetDevicePtr(dev2Id)->PermanentlyQuarantined != 0u, "Timeout during overlapping teardown must permanently quarantine device");
                for (int p = 0; p < ov2Frames.Length; p++)
                {
                    Assert(IommuDomainStore.IsFrameQuarantined(ov2Frames[p]), $"Overlapping teardown timeout failed to quarantine DMA backing frame {p}");
                }

                TaskManager.DestroyHostTask(sup);
                AuditReport finalAudit = KernelAudit.VerifyAll();
                Assert(finalAudit.Passed && finalAudit.FrameAccountingDelta == 0UL && finalAudit.IommuFrames == IommuDomainStore.QuarantinedHwFrameCount, "Overlap test B final KernelAudit failed");
                Assert(PhysicalAllocator.FreeFrameCount + IommuDomainStore.QuarantinedHwFrameCount == baseline, "Overlap test B frame accounting mismatch");
            }
            finally
            {
                TaskManager.OnStoppingDrainWindow = null;
                ClearFaultInjectionFlags();
                IommuDomainStore.ResetAllForTests();
            }
        }

        /// <summary>Resolves a live child <see cref="TaskControlBlock"/> from a parent's Task handle under TaskLock.</summary>
        /// <param name="parent">Parent task holding <paramref name="taskHandle"/>.</param>
        /// <param name="taskHandle">Packed Task capability handle.</param>
        /// <returns>Pointer to the child <see cref="TaskControlBlock"/>.</returns>
        private static TaskControlBlock* ResolveChildTask(TaskControlBlock* parent, ulong taskHandle)
        {
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                Assert(TaskManager.TryResolveHandleLocked(parent, taskHandle, ObjectKind.Task, out CapabilitySlot* slot), "ResolveChildTask handle failed");
                TaskControlBlock* child = TaskManager.GetTaskById(slot->ObjectId);
                IrqSpinLock.Release(tlk, tTok);
                Assert(child != null, "ResolveChildTask target null");
                return child;
            }
        }

        /// <summary>Captures exact 4 KiB physical backing frame addresses for <paramref name="vmoHandle"/> under TaskLock and VmoLock.</summary>
        /// <param name="owner">Task holding <paramref name="vmoHandle"/>.</param>
        /// <param name="vmoHandle">Packed VMO capability handle.</param>
        /// <param name="expectedPages">Expected page count.</param>
        /// <returns>Array of 4 KiB physical frame addresses.</returns>
        private static ulong[] CaptureVmoBackingFrames(TaskControlBlock* owner, ulong vmoHandle, uint expectedPages)
        {
            ulong[] frames = new ulong[expectedPages];
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                Assert(TaskManager.TryResolveHandleLocked(owner, vmoHandle, ObjectKind.Vmo, out CapabilitySlot* slot), "CaptureVmoBackingFrames resolve failed");
                VmoObject* vmo = VmoStore.GetVmoPtr(slot->ObjectId);
                Assert(vmo->Active != 0 && vmo->PageCount == expectedPages, "CaptureVmoBackingFrames page count mismatch");
                for (uint p = 0; p < expectedPages; p++)
                {
                    frames[p] = VmoStore.GetBackingFramePhys(vmo, p);
                }
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
            }
            return frames;
        }

        /// <summary>Verifies R2 lock-rank wait cancel, R3 Call 9 zeroed RDX boundary, R4 killed tombstone lifecycle, R5 deep nested inbox cleanup, and R6 concurrent atomic fault-ring wrap.</summary>
        /// <param name="resetWorld">World reset callback.</param>
        private static void VerifyRound2BlockersAndConcurrency(Action resetWorld)
        {
            resetWorld();
            ulong baseline = PhysicalAllocator.FreeFrameCount;
            TaskControlBlock* sup = TaskManager.CreateHostTask(TaskFlags.None);
            Assert(sup != null, "CreateHostTask failed in VerifyRound2BlockersAndConcurrency");

            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 0UL, PageTables.Page4K, 0UL, 0UL, 0UL, 0UL, 0UL, 1UL, out ulong ringVmo, out _) == KernelStatus.Ok, "Create ringVmo failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 4UL, ringVmo, 16UL, 0UL, 0UL, 0UL, 0UL, 2UL, out ulong bPeer, out ulong bMove) == KernelStatus.Ok, "Create bootstrap channel failed");

            TaskManager.TotalWakeupCount = 0;
            ChannelStore.BeginWait(sup, 6u, 0u, 0UL, bMove, 1u, WaitMode.WaitAny, TicklessPolicy.NoDeadline, 10UL, out _, out _, out bool bBlocked);
            Assert(bBlocked, "Parent thread 6 must block on bMove");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 10UL, (ulong)(TaskFlags.BootstrapChannel | TaskFlags.FaultTag), 0UL, bMove, 0xB0070002UL, 0UL, 0UL, 11UL, out ulong bChild, out ulong bChildLocal) == KernelStatus.Ok && bChildLocal != 0, "R2 Call 10 bootstrap move with blocked waiter failed");
            Assert(TaskManager.TotalWakeupCount == 1u && TaskManager.LastWokenThreadId == 6u && TaskManager.LastWokenStatus == KernelStatus.InvalidHandle && TaskManager.LastWokenAbiRdx == 0UL, "R2 cancelled waiter must receive InvalidHandle with RDX == 0");

            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 4UL, ringVmo, 16UL, 0UL, 0UL, 0UL, 0UL, 12UL, out ulong w0A, out ulong w0B) == KernelStatus.Ok, "Create w0 failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 4UL, ringVmo, 16UL, 0UL, 0UL, 0UL, 0UL, 12UL, out ulong w1A, out ulong w1B) == KernelStatus.Ok, "Create w1 failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 0UL, PageTables.Page4K, 0UL, 0UL, 0UL, 0UL, 0UL, 12UL, out ulong wArrVmo, out _) == KernelStatus.Ok, "Create wArrVmo failed");
            ulong* wArr = stackalloc ulong[2];
            wArr[0] = w0B;
            wArr[1] = w1B;
            Assert(VmoStore.WriteBytes(sup, wArrVmo, 0UL, (byte*)wArr, 16UL) == KernelStatus.Ok, "Write wArrVmo failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, w1A, 0UL, 0UL, 0UL, 0UL, 0UL, 13UL, out _, out _) == KernelStatus.Ok, "Close w1A failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 9UL, wArrVmo, 0UL, 2UL, (ulong)WaitMode.WaitAll, 0UL, 0UL, 14UL, out ulong call9Out0, out ulong call9Out1) == KernelStatus.PeerClosed && call9Out0 == 0UL && call9Out1 == 0UL, "R3 Call 9 PeerClosed on index 1 must zero RDX and R8 at ABI boundary");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, w0A, 0UL, 0UL, 0UL, 0UL, 0UL, 15UL, out _, out _) == KernelStatus.Ok, "Close w0A failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, w0B, 0UL, 0UL, 0UL, 0UL, 0UL, 15UL, out _, out _) == KernelStatus.Ok, "Close w0B failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, w1B, 0UL, 0UL, 0UL, 0UL, 0UL, 15UL, out _, out _) == KernelStatus.Ok, "Close w1B failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, wArrVmo, 1UL, 0UL, 0UL, 0UL, 0UL, 15UL, out _, out _) == KernelStatus.Ok, "Close wArrVmo failed");

            uint bChildId = 0;
            uint bChildGen = 0;
            Assert(TaskManager.TryResolveHandle(sup, bChild, ObjectKind.Task, out CapabilitySlot* bChildSlot), "Resolve bChild failed");
            bChildId = bChildSlot->ObjectId;
            bChildGen = bChildSlot->TargetGeneration;
            TaskControlBlock* bChildTcb = TaskManager.GetTaskById(bChildId);
            TaskManager.SimulateFaultKill(bChildTcb);
            Assert(bChildTcb->State == TaskState.Killed && bChildTcb->Pml4Physical == 0 && bChildTcb->TrampolinePhys == 0, "R4 faulted child must reclaim frames and retain TaskState.Killed until parent CapRevoke");
            Assert(KernelAudit.VerifyAll().Passed, "R4 KernelAudit must pass while TaskState.Killed tombstone is owned by parent");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 10UL, 0UL, 0UL, 0UL, 0UL, 0UL, 0UL, 16UL, out ulong otherChild, out _) == KernelStatus.Ok, "Create otherChild failed");
            Assert(TaskManager.TryResolveHandle(sup, otherChild, ObjectKind.Task, out CapabilitySlot* otherSlot) && otherSlot->ObjectId != bChildId, "R4 TaskCreate must not reuse TaskState.Killed slot before parent CapRevoke");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 1UL, bChild, ringVmo, OracleVirtBase, 0UL, PageTables.Page4K, (ulong)MapProt.Read, 16UL, out _, out _) == KernelStatus.InvalidHandle, "R4 VmoMap into TaskState.Killed must fail InvalidHandle");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, bChild, 0UL, 0UL, 0UL, 0UL, 0UL, 17UL, out _, out _) == KernelStatus.Ok, "R4 first CapRevoke on faulted child must return Ok");
            Assert(bChildTcb->State == TaskState.Free, "R4 first CapRevoke must release TaskState.Killed slot to Free");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, bChild, 0UL, 0UL, 0UL, 0UL, 0UL, 17UL, out _, out _) == KernelStatus.InvalidHandle, "R4 repeat CapRevoke on faulted child must return InvalidHandle");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 10UL, 0UL, 0UL, 0UL, 0UL, 0UL, 0UL, 18UL, out ulong reusedChild, out _) == KernelStatus.Ok, "Create reusedChild failed");
            Assert(TaskManager.TryResolveHandle(sup, reusedChild, ObjectKind.Task, out CapabilitySlot* reusedSlot) && reusedSlot->ObjectId == bChildId && reusedSlot->TargetGeneration != bChildGen, "R4 freed task slot must be reusable with incremented generation");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, otherChild, 0UL, 0UL, 0UL, 0UL, 0UL, 19UL, out _, out _) == KernelStatus.Ok, "Close otherChild failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, reusedChild, 0UL, 0UL, 0UL, 0UL, 0UL, 19UL, out _, out _) == KernelStatus.Ok, "Close reusedChild failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, bPeer, 0UL, 0UL, 0UL, 0UL, 0UL, 19UL, out _, out _) == KernelStatus.Ok, "Close bPeer failed");

            ulong beforeNestedFrames = PhysicalAllocator.FreeFrameCount;
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 4UL, ringVmo, 16UL, 0UL, 0UL, 0UL, 0UL, 20UL, out ulong outA, out ulong outB) == KernelStatus.Ok, "Create outer channel failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 4UL, ringVmo, 16UL, 0UL, 0UL, 0UL, 0UL, 20UL, out ulong midA, out ulong midB) == KernelStatus.Ok, "Create mid channel failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 4UL, ringVmo, 16UL, 0UL, 0UL, 0UL, 0UL, 20UL, out ulong in1A, out ulong in1B) == KernelStatus.Ok, "Create in1 channel failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 4UL, ringVmo, 16UL, 0UL, 0UL, 0UL, 0UL, 20UL, out ulong in2A, out ulong in2B) == KernelStatus.Ok, "Create in2 channel failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 6UL, outA, midB, 0UL, 0UL, 0UL, 0UL, 21UL, out ulong midSlotTok, out _) == KernelStatus.Ok, "Move midB into outB failed");
            ulong guessedInFlight = HandleCodec.Pack(
                (((CapabilitySlot*)sup->HandleSlots) + (uint)midSlotTok)->Generation,
                (((CapabilitySlot*)sup->HandleSlots) + (uint)midSlotTok)->Rights,
                ObjectKind.Channel,
                (uint)midSlotTok);
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 5UL, guessedInFlight, 0UL, 0UL, 0UL, 0UL, 0UL, 21UL, out _, out _) == KernelStatus.InvalidHandle, "R5 undelivered InFlightInbox handle must reject premature RingSignal");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 6UL, midA, in1B, 0UL, 0UL, 0UL, 0UL, 22UL, out _, out _) == KernelStatus.Ok, "Move in1B into midB failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 6UL, midA, in2B, 0UL, 0UL, 0UL, 0UL, 22UL, out _, out _) == KernelStatus.Ok, "Move in2B into midB failed");
            for (int c = 0; c < 12; c++)
            {
                Assert(SyscallContractCore.DispatchDualTargetCall(sup, 10UL, 0UL, 0UL, 0UL, 0UL, 0UL, 0UL, 23UL + (ulong)c, out ulong nChild, out _) == KernelStatus.Ok, $"Create nested child {c} failed");
                ulong dstEp = (c < 6) ? in1A : in2A;
                Assert(SyscallContractCore.DispatchDualTargetCall(sup, 6UL, dstEp, nChild, 0UL, 0UL, 0UL, 0UL, 23UL + (ulong)c, out _, out _) == KernelStatus.Ok, $"Send nested child {c} failed");
            }
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, outB, 0UL, 0UL, 0UL, 0UL, 0UL, 40UL, out _, out _) == KernelStatus.Ok, "R5 closing outer endpoint with 12 deeply nested children failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, outA, 0UL, 0UL, 0UL, 0UL, 0UL, 41UL, out _, out _) == KernelStatus.Ok, "Close outA failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, midA, 0UL, 0UL, 0UL, 0UL, 0UL, 41UL, out _, out _) == KernelStatus.Ok, "Close midA failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, in1A, 0UL, 0UL, 0UL, 0UL, 0UL, 41UL, out _, out _) == KernelStatus.Ok, "Close in1A failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, in2A, 0UL, 0UL, 0UL, 0UL, 0UL, 41UL, out _, out _) == KernelStatus.Ok, "Close in2A failed");
            Assert(KernelAudit.VerifyAll().Passed && PhysicalAllocator.FreeFrameCount == beforeNestedFrames, "R5 deeply nested unread inbox cleanup leaked tasks or frames");

            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 0UL, PageTables.Page4K, 0UL, 0UL, 0UL, 0UL, 0UL, 50UL, out ulong fRingVmo, out _) == KernelStatus.Ok, "Create R6 fault ring VMO failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 4UL, fRingVmo, 16UL, 0UL, 0UL, 0UL, 0UL, 51UL, out ulong fSupEp, out ulong fPeerEp) == KernelStatus.Ok, "Create R6 fault channel failed");
            uint fSupEpId = 0;
            byte* fHdr = null;
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                Assert(ChannelStore.TryGetEndpointIdLocked(sup, fSupEp, out fSupEpId), "Resolve fSupEpId failed");
                Assert(TaskManager.TryResolveHandleLocked(sup, fRingVmo, ObjectKind.Vmo, out CapabilitySlot* frSlot), "Resolve fRingVmo failed");
                fHdr = VmoStore.TryGetPageZeroVirtLocked(frSlot->ObjectId, 0u, PageTables.Page4K);
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
            }
            Assert(fHdr != null && fSupEpId != 0, "R6 page zero pointer missing");

            RunConcurrentFaultRingPass(fSupEpId, fHdr, startSeq: 0u, totalCount: 600);
            RunConcurrentFaultRingPass(fSupEpId, fHdr, startSeq: 0xFFFF_FF00u, totalCount: 520);

            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, fSupEp, 0UL, 0UL, 0UL, 0UL, 0UL, 60UL, out _, out _) == KernelStatus.Ok, "Close fSupEp failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, fPeerEp, 0UL, 0UL, 0UL, 0UL, 0UL, 60UL, out _, out _) == KernelStatus.Ok, "Close fPeerEp failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, fRingVmo, 1UL, 0UL, 0UL, 0UL, 0UL, 60UL, out _, out _) == KernelStatus.Ok, "Close fRingVmo failed");

            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 4UL, ringVmo, 16UL, 0UL, 0UL, 0UL, 0UL, 61UL, out ulong rxEpA, out ulong rxEpB) == KernelStatus.Ok, "Create Call 6 semantics channel failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 0UL, PageTables.Page4K, 0UL, 0UL, 0UL, 0UL, 0UL, 61UL, out ulong rvRoot1, out _) == KernelStatus.Ok, "Create rvRoot1 failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 0UL, PageTables.Page4K, 0UL, 0UL, 0UL, 0UL, 0UL, 61UL, out ulong rvRoot2, out _) == KernelStatus.Ok, "Create rvRoot2 failed");
            ulong rvTag2 = 0xCA11_0006_F1F0_0002UL;
            Assert(VmoStore.WriteBytes(sup, rvRoot2, 0UL, (byte*)&rvTag2, 8UL) == KernelStatus.Ok, "Write rvTag2 failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 2UL, rvRoot1, (ulong)(RightsMask.Read | RightsMask.Transfer), 0UL, 0UL, 0UL, 0UL, 62UL, out ulong rvDer1, out _) == KernelStatus.Ok, "Grant rvDer1 failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 2UL, rvRoot2, (ulong)(RightsMask.Read | RightsMask.Transfer), 0UL, 0UL, 0UL, 0UL, 62UL, out ulong rvDer2, out _) == KernelStatus.Ok, "Grant rvDer2 failed");
            uint rxDevId = RegisterSyntheticNvmeDevice(0x0058, 0x0014_0000UL);
            ulong rxRootDev = 0UL;
            Assert(rxDevId != 0u && IommuDomainStore.GrantDeviceToTask(sup, rxDevId, out rxRootDev) == KernelStatus.Ok, "Grant rxRootDev failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 2UL, rxRootDev, (ulong)(RightsMask.Read | RightsMask.Transfer | RightsMask.Manage), 0UL, 0UL, 0UL, 0UL, 62UL, out ulong rxLease, out _) == KernelStatus.Ok, "Grant rxLease failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 6UL, rxEpA, rvDer1, 0UL, 0UL, 0UL, 0UL, 63UL, out _, out _) == KernelStatus.Ok, "Send rvDer1 failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 6UL, rxEpA, rxLease, 0UL, 0UL, 0UL, 0UL, 63UL, out _, out _) == KernelStatus.Ok, "Send rxLease failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 6UL, rxEpA, rvDer2, 0UL, 0UL, 0UL, 0UL, 63UL, out _, out _) == KernelStatus.Ok, "Send rvDer2 failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, rvRoot1, 0UL, 0UL, 0UL, 0UL, 0UL, 64UL, out _, out _) == KernelStatus.Ok, "Revoke rvRoot1 while in inbox failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, rxRootDev, 0UL, 0UL, 0UL, 0UL, 0UL, 64UL, out _, out _) == KernelStatus.Ok, "Revoke rxLease while in inbox failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 6UL, rxEpB, 0UL, 0UL, 0UL, 0UL, 0UL, 65UL, out ulong d1Out0, out ulong d1Out1) == KernelStatus.Revoked && d1Out0 == 0 && d1Out1 == 0, "Dequeue of in-flight revoked VMO must return Revoked with zero outputs");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 6UL, rxEpB, 0UL, 0UL, 0UL, 0UL, 0UL, 65UL, out ulong d2Out0, out ulong d2Out1) == KernelStatus.Revoked && d2Out0 == 0 && d2Out1 == 0, "Dequeue of in-flight revoked DeviceCap lease must return Revoked with zero outputs");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 6UL, rxEpB, 0UL, 0UL, 0UL, 0UL, 0UL, 65UL, out ulong d3Handle, out ulong d3Out1) == KernelStatus.Ok && d3Handle != 0 && d3Out1 == 0, "Next valid FIFO entry must survive revoked heads");
            ulong readRvTag2 = 0UL;
            Assert(VmoStore.ReadBytes(sup, d3Handle, 0UL, (byte*)&readRvTag2, 8UL) == KernelStatus.Ok && readRvTag2 == rvTag2, "Surviving FIFO entry VMO identity mismatch");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 6UL, rxEpB, 0UL, 0UL, 0UL, 0UL, 0UL, 66UL, out ulong e1Out0, out ulong e1Out1) == KernelStatus.TimedOut && e1Out0 == 0 && e1Out1 == 0, "Empty dequeue with live peer must return TimedOut");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, rxEpA, 0UL, 0UL, 0UL, 0UL, 0UL, 67UL, out _, out _) == KernelStatus.Ok, "Close rxEpA failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 6UL, rxEpB, 0UL, 0UL, 0UL, 0UL, 0UL, 68UL, out ulong e2Out0, out ulong e2Out1) == KernelStatus.PeerClosed && e2Out0 == 0 && e2Out1 == 0, "Empty dequeue with closed peer must return PeerClosed with zero outputs");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, d3Handle, 1UL, 0UL, 0UL, 0UL, 0UL, 69UL, out _, out _) == KernelStatus.Ok, "Close d3Handle failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, rxEpB, 0UL, 0UL, 0UL, 0UL, 0UL, 69UL, out _, out _) == KernelStatus.Ok, "Close rxEpB failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, rxRootDev, 1UL, 0UL, 0UL, 0UL, 0UL, 69UL, out _, out _) == KernelStatus.Ok, "Close rxRootDev failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, rvRoot1, 1UL, 0UL, 0UL, 0UL, 0UL, 69UL, out _, out _) == KernelStatus.Ok, "Close rvRoot1 failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, rvRoot2, 1UL, 0UL, 0UL, 0UL, 0UL, 69UL, out _, out _) == KernelStatus.Ok, "Close rvRoot2 failed");
            Assert(SyscallContractCore.DispatchDualTargetCall(sup, 3UL, ringVmo, 1UL, 0UL, 0UL, 0UL, 0UL, 69UL, out _, out _) == KernelStatus.Ok, "Close ringVmo failed");

            TaskManager.DestroyHostTask(sup);
            IommuDomainStore.ResetAllForTests();
            AuditReport finalAudit = KernelAudit.VerifyAll();
            Assert(finalAudit.Passed && PhysicalAllocator.FreeFrameCount == baseline, "VerifyRound2BlockersAndConcurrency leaked frames or failed audit");
        }

        /// <summary>Runs a concurrent producer/consumer fault-ring pass crossing 255 to 256 and 32-bit wrap boundaries with exact tag and drop verification.</summary>
        /// <param name="faultEpId">One-based fault endpoint identifier.</param>
        /// <param name="hdr">Higher-half pointer to page 0 of the fault ring VMO.</param>
        /// <param name="startSeq">Initial 32-bit cursor sequence value.</param>
        /// <param name="totalCount">Total fault records to produce and consume concurrently.</param>
        private static void RunConcurrentFaultRingPass(uint faultEpId, byte* hdr, uint startSeq, int totalCount)
        {
            uint* writeSeqPtr = (uint*)(hdr + 0x00);
            uint* readSeqPtr = (uint*)(hdr + 0x04);
            uint* droppedPtr = (uint*)(hdr + 0x0C);
            KernelPlatform.AtomicStoreReleaseU32(writeSeqPtr, startSeq);
            KernelPlatform.AtomicStoreReleaseU32(readSeqPtr, startSeq);
            KernelPlatform.AtomicStoreReleaseU32(droppedPtr, 0u);

            int produced = 0;
            int droppedExpected = 0;
            int consumed = 0;
            int consumerErrors = 0;
            int producerDone = 0;
            ulong expectedNextId = 1UL;

            var consumer = new Thread(() =>
            {
                uint localRead = startSeq;
                while (true)
                {
                    uint w = KernelPlatform.AtomicLoadAcquireU32(writeSeqPtr);
                    uint diff = w - localRead;
                    if (diff > 16u)
                    {
                        Interlocked.Increment(ref consumerErrors);
                        break;
                    }
                    if (diff == 0u)
                    {
                        if (Volatile.Read(ref producerDone) != 0)
                        {
                            uint finalW = KernelPlatform.AtomicLoadAcquireU32(writeSeqPtr);
                            if (finalW == localRead)
                            {
                                break;
                            }
                        }
                        Thread.SpinWait(1);
                        continue;
                    }
                    ulong slotOff = ChannelStore.FaultRingSlotsOffset + ((ulong)(localRead & 15u) * ChannelStore.FaultRingSlotStride);
                    FaultRecord* rec = (FaultRecord*)(hdr + slotOff);
                    if (rec->FaultKind != 14u || rec->FaultingTask < expectedNextId)
                    {
                        Interlocked.Increment(ref consumerErrors);
                    }
                    expectedNextId = rec->FaultingTask + 1UL;
                    localRead++;
                    consumed++;
                    KernelPlatform.AtomicStoreReleaseU32(readSeqPtr, localRead);
                }
            });

            consumer.Start();
            for (int i = 0; i < totalCount; i++)
            {
                FaultRecord rec = new FaultRecord
                {
                    FaultingTask = (ulong)(i + 1),
                    FaultKind = 14u,
                    ExtraCode = 0u,
                    FaultRip = 0x400000UL + (ulong)i,
                    FaultAddress = 0x0FE0UL,
                    FrozenStateHandle = 0UL
                };
                if (ChannelStore.PostFaultRecord(faultEpId, in rec, (ulong)(i + 1)))
                {
                    produced++;
                }
                else
                {
                    droppedExpected++;
                }
            }
            Volatile.Write(ref producerDone, 1);
            consumer.Join();

            uint obsDropped = KernelPlatform.AtomicLoadAcquireU32(droppedPtr);
            Assert(consumerErrors == 0, $"R6 concurrent fault-ring drain observed {consumerErrors} torn/ordering errors (startSeq=0x{startSeq:X8})");
            Assert(consumed == produced && (produced + droppedExpected) == totalCount, $"R6 count mismatch consumed={consumed} produced={produced} dropped={droppedExpected}");
            Assert(obsDropped == (uint)droppedExpected, $"R6 DroppedCount mismatch obs={obsDropped} expected={droppedExpected}");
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
            ulong[] vmoTags = new ulong[8];
            ulong[] vmoDerived = new ulong[8];
            bool[] vmoMapped = new bool[8];
            bool[] vmoRevoked = new bool[8];
            int[] vmoInboxRefs = new int[8];
            ulong[] chRings = new ulong[4];
            ulong[] chEpA = new ulong[4];
            ulong[] chEpB = new ulong[4];
            int[] chInboxCount = new int[4];
            int[,] chInboxVmo = new int[4, 4];
            bool[,] chInboxRevoked = new bool[4, 4];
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
                        ulong tag = 0xBA5A_0000_0000_0000UL | ((ulong)(uint)step << 8) | (ulong)(uint)idx;
                        AssertStep(VmoStore.WriteBytes(rootA, h, 0UL, (byte*)&tag, 8UL) == KernelStatus.Ok, step, "Stamp VMO identity tag failed", KernelStatus.Ok);
                        vmoRoots[idx] = h;
                        vmoTags[idx] = tag;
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
                        if ((vmoDerived[idx] != 0UL || vmoInboxRefs[idx] > 0) && (r & 32UL) != 0UL)
                        {
                            KernelStatus st = SyscallContractCore.DispatchDualTargetCall(rootA, 3UL, vmoRoots[idx], 0UL, 0UL, 0UL, 0UL, 0UL, now, out _, out _);
                            AssertStep(st == KernelStatus.Ok, step, "VmoRevoke derived expected Ok", st);
                            vmoDerived[idx] = 0UL;
                            vmoRevoked[idx] = true;
                            for (int c = 0; c < 4; c++)
                            {
                                for (int k = 0; k < chInboxCount[c]; k++)
                                {
                                    if (chInboxVmo[c, k] == idx && !chInboxRevoked[c, k])
                                    {
                                        chInboxRevoked[c, k] = true;
                                        vmoInboxRefs[idx]--;
                                    }
                                }
                            }
                        }
                        else if (leaseBoundVmo != vmoRoots[idx])
                        {
                            if (vmoDerived[idx] != 0UL || vmoInboxRefs[idx] > 0)
                            {
                                KernelStatus revSt = SyscallContractCore.DispatchDualTargetCall(rootA, 3UL, vmoRoots[idx], 0UL, 0UL, 0UL, 0UL, 0UL, now, out _, out _);
                                AssertStep(revSt == KernelStatus.Ok, step, "Pre-close revoke failed", revSt);
                                vmoDerived[idx] = 0UL;
                                vmoRevoked[idx] = true;
                                for (int c = 0; c < 4; c++)
                                {
                                    for (int k = 0; k < chInboxCount[c]; k++)
                                    {
                                        if (chInboxVmo[c, k] == idx && !chInboxRevoked[c, k])
                                        {
                                            chInboxRevoked[c, k] = true;
                                            vmoInboxRefs[idx]--;
                                        }
                                    }
                                }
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
                            chInboxRevoked[idx, chInboxCount[idx]] = false;
                            chInboxCount[idx]++;
                            vmoInboxRefs[vIdx]++;
                        }
                        else if (chInboxCount[idx] > 0)
                        {
                            KernelStatus st = SyscallContractCore.DispatchDualTargetCall(rootA, 6UL, chEpB[idx], 0UL, 0UL, 0UL, 0UL, 0UL, now, out ulong recvd, out ulong recvdOut1);
                            int poppedVmo = chInboxVmo[idx, 0];
                            bool wasRevoked = chInboxRevoked[idx, 0];
                            for (int k = 1; k < chInboxCount[idx]; k++)
                            {
                                chInboxVmo[idx, k - 1] = chInboxVmo[idx, k];
                                chInboxRevoked[idx, k - 1] = chInboxRevoked[idx, k];
                            }
                            chInboxCount[idx]--;
                            if (wasRevoked)
                            {
                                AssertStep(st == KernelStatus.Revoked && recvd == 0 && recvdOut1 == 0, step, "HandleTransferRecv of revoked inbox entry expected Revoked with zero outputs", st);
                            }
                            else
                            {
                                AssertStep(st == KernelStatus.Ok && recvd != 0 && recvdOut1 == 0, step, "HandleTransferRecv expected Ok", st);
                                ulong readTag = 0UL;
                                KernelStatus readSt = VmoStore.ReadBytes(rootA, recvd, 0UL, (byte*)&readTag, 8UL);
                                AssertStep(readSt == KernelStatus.Ok && readTag == vmoTags[poppedVmo], step, "HandleTransferRecv FIFO VMO identity mismatch", readSt);
                                vmoInboxRefs[poppedVmo]--;
                                KernelStatus clSt = SyscallContractCore.DispatchDualTargetCall(rootA, 3UL, recvd, 1UL, 0UL, 0UL, 0UL, 0UL, now, out _, out _);
                                AssertStep(clSt == KernelStatus.Ok, step, "Close recvd handle failed", clSt);
                            }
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
                        bool wasEmpty = chInboxCount[idx] == 0;
                        for (int k = 0; k < chInboxCount[idx]; k++)
                        {
                            if (!chInboxRevoked[idx, k])
                            {
                                vmoInboxRefs[chInboxVmo[idx, k]]--;
                            }
                        }
                        KernelStatus s1 = SyscallContractCore.DispatchDualTargetCall(rootA, 3UL, chEpA[idx], 0UL, 0UL, 0UL, 0UL, 0UL, now, out _, out _);
                        if (wasEmpty)
                        {
                            KernelStatus pcSt = SyscallContractCore.DispatchDualTargetCall(rootA, 6UL, chEpB[idx], 0UL, 0UL, 0UL, 0UL, 0UL, now, out ulong pc0, out ulong pc1);
                            AssertStep(pcSt == KernelStatus.PeerClosed && pc0 == 0 && pc1 == 0, step, "Empty closed-peer HandleTransferRecv expected PeerClosed", pcSt);
                        }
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
