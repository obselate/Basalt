using System.Runtime.InteropServices;
using Basalt.Kernel.Arch;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Io;
using Basalt.Kernel.Ipc;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Sched;
using Basalt.Kernel.Sync;
using Basalt.Kernel.Tasks;

namespace Basalt.Kernel.Audit
{
    /// <summary>Summarizes the results of a full double-entry RAM, page-table, W^X, 1-to-1 frame uniqueness, and handle integrity audit.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct AuditReport
    {
        /// <summary>True only when every conservation, uniqueness, W^X, supervisor boundary, and handle integrity invariant passed.</summary>
        internal bool Passed;

        /// <summary>Total usable 4 KB frames registered in <see cref="PhysicalAllocator"/>.</summary>
        internal ulong TotalFrames;

        /// <summary>Free frame count reported by <see cref="PhysicalAllocator.FreeFrameCount"/>.</summary>
        internal ulong FreeReported;

        /// <summary>Exact free frame count recomputed by popcounting the 512 KB bitmap.</summary>
        internal ulong FreeBitmapPopcount;

        /// <summary>4 KB frames allocated to the root kernel page-table hierarchy.</summary>
        internal ulong KernelTableFrames;

        /// <summary>4 KB frames allocated to boot and per-CPU kernel stacks.</summary>
        internal ulong CpuFrames;

        /// <summary>4 KB frames owned by active tasks (user page tables, trampoline, and optional raw payload frame).</summary>
        internal ulong TaskFrames;

        /// <summary>4 KB frames owned by active threads (4 KB XSAVE state buffers).</summary>
        internal ulong ThreadFrames;

        /// <summary>4 KB frames owned by active VMOs (frame lists plus backing data and thread stack pages).</summary>
        internal ulong VmoFrames;

        /// <summary>4 KB frames owned by demand-paged IPC channel endpoint directory and chunk tables.</summary>
        internal ulong IpcFrames;

        /// <summary>4 KB frames owned by IOMMU hardware tables (Root, Context, IRTA, QI) and active device SLPT hierarchies.</summary>
        internal ulong IommuFrames;

        /// <summary>Count of writable-and-executable leaf mappings detected across kernel and task PML4 trees.</summary>
        internal ulong RwxViolations;

        /// <summary>Count of supervisor-region user-bit, kernel lower-half, or null-guard violations.</summary>
        internal ulong SupervisorBoundaryViolations;

        /// <summary>Count of broken handle, VMO mapping, PTE leaf, layout, or physical frame uniqueness violations.</summary>
        internal ulong HandleIntegrityViolations;

        /// <summary>Absolute discrepancy between <see cref="TotalFrames"/> and the sum of all accounted frame categories.</summary>
        internal ulong FrameAccountingDelta;
    }

    /// <summary>Verifies global kernel invariants across physical RAM, PML4 hierarchies, CPUs, threads, VMOs, and task capability tables.</summary>
    internal static unsafe class KernelAudit
    {
        /// <summary>Verifies that every static .bss backing store is large enough for its struct layout and element count.</summary>
        /// <returns>True when every storage struct fits its element array with zero overflow.</returns>
        internal static bool VerifyStorageLayouts()
        {
            if (sizeof(CapabilitySlot) != 16 ||
                sizeof(SyscallFrame) != 256 ||
                sizeof(PicoTrapFrame) != 160 ||
                sizeof(PicoFaultFrame) != 304 ||
                sizeof(FrozenTaskSnapshot) != 192 ||
                sizeof(BasaltBootInfoHeader) != 128 ||
                sizeof(BasaltBootDeviceEntry) != 128 ||
                sizeof(BasaltBootImageEntry) != 32 ||
                sizeof(BasaltBootPlatformExt) != 128)
            {
                return false;
            }
            if (sizeof(TaskHandleTable) == 0 || sizeof(HandleDirEntry) != 16 || sizeof(ChannelEndpoint) != 128 || sizeof(EventPortPacket) != 16 || sizeof(PortBinding) != 64)
            {
                return false;
            }
            if (sizeof(VmoMappingBlock) > 4096 ||
                sizeof(VmoDerivedBlock) > 4096 ||
                sizeof(VmoObject) == 0 ||
                (sizeof(VmoObject) * VmoStore.VmosPerChunk) > 4096 ||
                (sizeof(ChannelEndpoint) * ChannelStore.EndpointsPerChunk) != 4096)
            {
                return false;
            }
            if (sizeof(CoreRunQueue) != 64 || sizeof(RunQueueNode) != 16)
            {
                return false;
            }
            if (sizeof(FrameMagazine) != 576 || sizeof(ShardedLockSlot) != 64)
            {
                return false;
            }
            if (sizeof(TaskQuotaGroup) != 64 || sizeof(TaskQuotaAuditSlot) != 32 ||
                sizeof(ContextTagSlot) != 32 || sizeof(CoreContextHeader) != 32)
            {
                return false;
            }
            if (sizeof(DeviceDescriptor) == 0 || sizeof(DmaBindingEntry) == 0 || sizeof(IrqEventEntry) == 0)
            {
                return false;
            }
            return true;
        }

        /// <summary>Runs a complete atomic double-entry conservation, uniqueness, and security invariant check under the strict lock hierarchy.</summary>
        /// <returns>An <see cref="AuditReport"/> detailing exact frame counts and any detected violations.</returns>
        internal static AuditReport VerifyAll()
        {
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            fixed (TicketSpinLock* alk = &PhysicalAllocator.AllocLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                PhysicalAllocator.WaitInFlightDeferredFrees();
                SpinLockToken aTok = IrqSpinLock.Acquire(alk, LockRank.PhysicalAllocator);
                AuditReport report = VerifyAllLocked();
                IrqSpinLock.Release(alk, aTok);
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
                return report;
            }
        }

        /// <summary>Records <paramref name="phys"/> as an owned 4 KB physical frame and flags any overlap with the free bitmap or prior owners.</summary>
        /// <param name="phys">4 KB-aligned physical address to claim.</param>
        /// <param name="seenWords">Pointer to <see cref="PhysicalAllocator.SeenBitmapPhys"/> words.</param>
        /// <param name="freeWords">Pointer to <see cref="PhysicalAllocator.FreeBitmapPhys"/> words.</param>
        /// <param name="usedWords">Number of bitmap words cleared for this audit pass.</param>
        /// <param name="violations">Violation counter incremented if alignment, range, free-bit, or uniqueness fails.</param>
        private static void MarkUniqueOwnedFrame(
            ulong phys,
            ulong* seenWords,
            ulong* freeWords,
            int usedWords,
            ref ulong violations)
        {
            if (!PhysicalAllocator.TryPhysToCompactBit(phys, out ulong bitIdx))
            {
                violations++;
                return;
            }
            int wordIdx = (int)(bitIdx >> 6);
            if (wordIdx >= usedWords)
            {
                violations++;
                return;
            }
            ulong bit = 1UL << (int)(bitIdx & 63UL);
            if ((freeWords[wordIdx] & bit) != 0 || (seenWords[wordIdx] & bit) != 0)
            {
                violations++;
                return;
            }
            seenWords[wordIdx] |= bit;
        }

        /// <summary>Recursively walks a page-table tree, marking every owned 4 KB page-table frame unique and returning the table frame count.</summary>
        /// <param name="tablePhys">Physical address of the current table.</param>
        /// <param name="level">Hierarchy level (4 for PML4, 3 for PDPT, 2 for PD, 1 for PT).</param>
        /// <param name="userHalfOnly">True when walking a task PML4 to visit only PML4[0..255].</param>
        /// <param name="seenWords">Pointer to <see cref="PhysicalAllocator.SeenBitmapPhys"/> words.</param>
        /// <param name="freeWords">Pointer to <see cref="PhysicalAllocator.FreeBitmapPhys"/> words.</param>
        /// <param name="usedWords">Number of bitmap words active in this pass.</param>
        /// <param name="violations">Violation counter incremented on duplicate or free-bit collision.</param>
        /// <returns>Exact number of 4 KB page-table frames visited.</returns>
        private static ulong WalkTableUniqueFrames(
            ulong tablePhys,
            int level,
            bool userHalfOnly,
            ulong* seenWords,
            ulong* freeWords,
            int usedWords,
            ref ulong violations)
        {
            MarkUniqueOwnedFrame(tablePhys, seenWords, freeWords, usedWords, ref violations);
            ulong count = 1;
            if (level <= 1)
            {
                return count;
            }

            ulong* table = (ulong*)KernelPlatform.PhysToVirt(tablePhys);
            int limit = (level == 4 && userHalfOnly) ? 256 : 512;
            for (int i = 0; i < limit; i++)
            {
                ulong entry = table[i];
                if (!PageTables.IsIntermediateTableEntry(entry, level))
                {
                    continue;
                }
                count += WalkTableUniqueFrames(
                    entry & PageTables.AddrMask,
                    level - 1,
                    userHalfOnly: false,
                    seenWords,
                    freeWords,
                    usedWords,
                    ref violations);
            }
            return count;
        }

        /// <summary>Computes the full audit snapshot while TaskLock, VmoLock, and AllocLock are all held.</summary>
        /// <returns>Populated <see cref="AuditReport"/>.</returns>
        private static AuditReport VerifyAllLocked()
        {
            AuditReport report = default;
            report.TotalFrames = PhysicalAllocator.TotalFrameCount;
            report.FreeReported = PhysicalAllocator.FreeFrameCount;
            report.KernelTableFrames = PageTables.KernelTableFrameCount;
            report.CpuFrames = KernelPlatform.GetCpuLocalFrameCount();
            report.ThreadFrames = TaskManager.CountActiveThreadFramesLocked();
            report.IommuFrames = IommuDomainStore.AllocatedFrameCount;

            if (!VerifyStorageLayouts())
            {
                report.HandleIntegrityViolations++;
            }

            int usedWords = PhysicalAllocator.BitmapWordCount;
            ulong* seenWords = PhysicalAllocator.GetSeenBitmapWords();
            ulong* freeWords = PhysicalAllocator.GetFreeBitmapWords();
            if (seenWords == null || freeWords == null || usedWords <= 0)
            {
                report.HandleIntegrityViolations++;
                return report;
            }
            {
                for (int i = 0; i < usedWords; i++)
                {
                    seenWords[i] = 0;
                }

                report.FreeBitmapPopcount = PhysicalAllocator.AuditAndCountFreeFramesLocked(
                    seenWords,
                    freeWords,
                    usedWords,
                    ref report.HandleIntegrityViolations);

                if (PageTables.Pml4Physical != 0)
                {
                    report.RwxViolations += PageTables.AuditWxRecursive(PageTables.Pml4Physical, 4, out _);
                    report.SupervisorBoundaryViolations += PageTables.AuditSupervisorBoundary(PageTables.Pml4Physical);
                    ulong walkedKernelTables = WalkTableUniqueFrames(
                        PageTables.Pml4Physical,
                        4,
                        userHalfOnly: false,
                        seenWords,
                        freeWords,
                        usedWords,
                        ref report.HandleIntegrityViolations);
                    if (PageTables.KptiPml4Physical != 0UL)
                    {
                        report.RwxViolations += PageTables.AuditWxRecursive(PageTables.KptiPml4Physical, 4, out _);
                        report.SupervisorBoundaryViolations += PageTables.AuditKptiTemplate();
                        walkedKernelTables += WalkTableUniqueFrames(
                            PageTables.KptiPml4Physical,
                            4,
                            userHalfOnly: false,
                            seenWords,
                            freeWords,
                            usedWords,
                            ref report.HandleIntegrityViolations);
                    }
                    if (walkedKernelTables != report.KernelTableFrames)
                    {
                        report.HandleIntegrityViolations++;
                    }
                }

                uint cpuStackCount = KernelPlatform.GetCpuLocalStackFrameCount();
                if ((ulong)cpuStackCount != report.CpuFrames)
                {
                    report.HandleIntegrityViolations++;
                }
                for (uint i = 0; i < cpuStackCount; i++)
                {
                    MarkUniqueOwnedFrame(
                        KernelPlatform.GetCpuLocalStackFramePhys(i),
                        seenWords,
                        freeWords,
                        usedWords,
                        ref report.HandleIntegrityViolations);
                }

                const int FastOwnerTallyLimit = 512;
                ushort* taskManageOwners = stackalloc ushort[FastOwnerTallyLimit];
                for (int i = 0; i < FastOwnerTallyLimit; i++)
                {
                    taskManageOwners[i] = 0;
                }

                for (int i = 0; i < TaskManager.MaxTasks; i++)
                {
                    TaskControlBlock* task = TaskManager.GetTaskSlot(i);
                    if (task->State == TaskState.Free)
                    {
                        continue;
                    }

                    if (task->Pml4Physical != 0)
                    {
                        ulong userTables = WalkTableUniqueFrames(
                            task->Pml4Physical,
                            4,
                            userHalfOnly: true,
                            seenWords,
                            freeWords,
                            usedWords,
                            ref report.HandleIntegrityViolations);
                        report.TaskFrames += userTables;
                        if (PageTables.KptiEnabled)
                        {
                            report.TaskFrames++;
                            MarkUniqueOwnedFrame(
                                task->Pml4Physical + PageTables.Page4K,
                                seenWords,
                                freeWords,
                                usedWords,
                                ref report.HandleIntegrityViolations);
                            report.SupervisorBoundaryViolations += PageTables.AuditKptiUserRoot(task->Pml4Physical);
                        }
                        report.RwxViolations += PageTables.AuditTaskUserWx(task->Pml4Physical);
                        report.SupervisorBoundaryViolations += PageTables.AuditSupervisorBoundary(task->Pml4Physical);
                    }
                    if (task->TrampolinePhys != 0)
                    {
                        report.TaskFrames++;
                        MarkUniqueOwnedFrame(task->TrampolinePhys, seenWords, freeWords, usedWords, ref report.HandleIntegrityViolations);
                    }

                    ulong walkedHandlePages = 0UL;
                    if (task->Handles.Leaf0Phys != 0UL)
                    {
                        walkedHandlePages++;
                        MarkUniqueOwnedFrame(task->Handles.Leaf0Phys, seenWords, freeWords, usedWords, ref report.HandleIntegrityViolations);
                        CapabilitySlot* leaf0 = (CapabilitySlot*)PhysicalAllocator.PhysToVirt(task->Handles.Leaf0Phys);
                        AuditHandleLeafSlots(task, leaf0, 0u, taskManageOwners, FastOwnerTallyLimit, ref report.HandleIntegrityViolations);
                    }
                    for (int d = 0; d < CapabilityTableOps.MaxDirs; d++)
                    {
                        ulong dirPhys = task->Handles.DirPhys[d];
                        if (dirPhys == 0UL)
                        {
                            continue;
                        }
                        walkedHandlePages++;
                        MarkUniqueOwnedFrame(dirPhys, seenWords, freeWords, usedWords, ref report.HandleIntegrityViolations);
                        HandleDirEntry* dir = (HandleDirEntry*)PhysicalAllocator.PhysToVirt(dirPhys);
                        int startL = d == 0 ? 1 : 0;
                        for (int l = startL; l < CapabilityTableOps.LeavesPerDir; l++)
                        {
                            ulong leafPhys = dir[l].LeafPhys;
                            if (leafPhys == 0UL)
                            {
                                continue;
                            }
                            walkedHandlePages++;
                            MarkUniqueOwnedFrame(leafPhys, seenWords, freeWords, usedWords, ref report.HandleIntegrityViolations);
                            CapabilitySlot* leafSlots = (CapabilitySlot*)PhysicalAllocator.PhysToVirt(leafPhys);
                            uint baseSlot = ((uint)d << 16) | ((uint)l << 8);
                            AuditHandleLeafSlots(task, leafSlots, baseSlot, taskManageOwners, FastOwnerTallyLimit, ref report.HandleIntegrityViolations);
                        }
                    }
                    if (walkedHandlePages != task->Handles.OwnedPageCount)
                    {
                        report.HandleIntegrityViolations++;
                    }
                    report.TaskFrames += walkedHandlePages;
                }

                for (int i = 0; i < TaskManager.MaxTasks; i++)
                {
                    TaskControlBlock* child = TaskManager.GetTaskSlot(i);
                    if (child->State == TaskState.Free ||
                        child->State == TaskState.Stopping ||
                        child->IsRootTask != 0)
                    {
                        continue;
                    }
                    bool hasOwnerHandle;
                    if (i < FastOwnerTallyLimit)
                    {
                        ushort tally = taskManageOwners[i];
                        hasOwnerHandle = tally > 0;
                        if (tally < 0xFFFFu && tally != child->ManageHandleRefCount)
                        {
                            report.HandleIntegrityViolations++;
                        }
                    }
                    else
                    {
                        hasOwnerHandle = false;
                        for (int p = 0; p < TaskManager.MaxTasks && !hasOwnerHandle; p++)
                        {
                            TaskControlBlock* holder = TaskManager.GetTaskSlot(p);
                            if (holder->State == TaskState.Free || holder->LiveHandleCount == 0u)
                            {
                                continue;
                            }
                            uint scanSlot = 0u;
                            while (CapabilityTableOps.TryFindNextOccupiedSlot(&holder->Handles, scanSlot, out uint s))
                            {
                                scanSlot = s + 1u;
                                CapabilitySlot* hSlot = CapabilityTableOps.TryGetSlotPtr(&holder->Handles, s);
                                if (hSlot != null &&
                                    hSlot->Kind == ObjectKind.Task &&
                                    (hSlot->Rights & RightsMask.Manage) != 0 &&
                                    hSlot->ObjectId == child->TaskId &&
                                    hSlot->TargetGeneration == child->ObjectGeneration)
                                {
                                    hasOwnerHandle = true;
                                    break;
                                }
                            }
                        }
                    }
                    if (!hasOwnerHandle && child->State != TaskState.Killed)
                    {
                        hasOwnerHandle = TaskManager.HasUncompletedCloseRegistrationLocked(child->TaskId, child->ObjectGeneration);
                    }
                    if (!hasOwnerHandle)
                    {
                        report.HandleIntegrityViolations++;
                    }
                }

                report.HandleIntegrityViolations += TaskManager.AuditCloseRegistrationsLocked();

                ulong walkedThreadFrames = 0;
                for (int t = 0; t < ChannelStore.MaxWaiters; t++)
                {
                    ulong xsavePhys = TaskManager.GetActiveThreadXsaveFramePhysLocked(t);
                    if (xsavePhys != 0)
                    {
                        walkedThreadFrames++;
                        MarkUniqueOwnedFrame(xsavePhys, seenWords, freeWords, usedWords, ref report.HandleIntegrityViolations);
                    }
                }
                if (walkedThreadFrames != report.ThreadFrames)
                {
                    report.HandleIntegrityViolations++;
                }

                report.HandleIntegrityViolations += ChannelStore.AuditEndpointsLocked();
                ulong walkedIpcFrames = ChannelStore.WalkTableUniqueFrames(
                    seenWords,
                    freeWords,
                    usedWords,
                    ref report.HandleIntegrityViolations);
                if (walkedIpcFrames != ChannelStore.TableFrameCount)
                {
                    report.HandleIntegrityViolations++;
                }
                report.IpcFrames = walkedIpcFrames;

                ulong walkedIommu = 0;
                walkedIommu += IommuDomainStore.WalkPermanentUniqueFrames(
                    seenWords,
                    freeWords,
                    usedWords,
                    ref report.HandleIntegrityViolations);
                walkedIommu += IommuDomainStore.WalkBindingBlockUniqueFrames(
                    seenWords,
                    freeWords,
                    usedWords,
                    ref report.HandleIntegrityViolations);
                walkedIommu += IommuDomainStore.WalkQuarantinedUniqueFrames(
                    seenWords,
                    freeWords,
                    usedWords,
                    ref report.HandleIntegrityViolations);
                walkedIommu += IommuDomainStore.WalkPendingFlushUniqueFrames(
                    seenWords,
                    freeWords,
                    usedWords,
                    ref report.HandleIntegrityViolations);
                for (uint d = 1u; d <= IommuDomainStore.MaxDevices; d++)
                {
                    DeviceDescriptor* dev = IommuDomainStore.GetDevicePtr(d);
                    if (dev != null && dev->Active != 0 && dev->SlptRootPhys != 0)
                    {
                        walkedIommu += IommuDomainStore.WalkSlptUniqueFrames(
                            dev->SlptRootPhys,
                            IommuDomainStore.SlptLevels,
                            seenWords,
                            freeWords,
                            usedWords,
                            ref report.HandleIntegrityViolations);
                    }
                }
                if (walkedIommu != report.IommuFrames)
                {
                    report.HandleIntegrityViolations++;
                }
                report.HandleIntegrityViolations += IommuDomainStore.AuditLocked();

                ulong walkedVmoTableFrames = VmoStore.WalkTableUniqueFrames(
                    seenWords,
                    freeWords,
                    usedWords,
                    ref report.HandleIntegrityViolations);
                if (walkedVmoTableFrames != VmoStore.TableFrameCount)
                {
                    report.HandleIntegrityViolations++;
                }
                report.VmoFrames += walkedVmoTableFrames;

                for (uint v = 0; v < (uint)VmoStore.MaxVmos; v++)
                {
                    VmoObject* vmo = VmoStore.GetVmoPtr(v);
                    if (vmo == null || vmo->Active == 0)
                    {
                        continue;
                    }

                    ulong walkedVmoMeta = 0UL;
                    if (vmo->MmioPhysBase != 0UL)
                    {
                        if (vmo->PageCount == 0 ||
                            vmo->PageCount > VmoStore.MaxMmioPagesPerVmo ||
                            vmo->TopRadixSlots != 0u ||
                            vmo->RadixDepth != 0 ||
                            (vmo->MmioPhysBase & (PageTables.Page4K - 1UL)) != 0UL)
                        {
                            report.HandleIntegrityViolations++;
                        }
                    }
                    else
                    {
                        if (vmo->PageCount == 0 || vmo->PageCount > VmoStore.MaxPagesPerVmo)
                        {
                            report.HandleIntegrityViolations++;
                        }
                        else
                        {
                            uint backingLimit = vmo->Initializing != 0 ? vmo->AllocatedBackingPages : vmo->PageCount;
                            if (vmo->RadixDepth == 1)
                            {
                                for (uint l = 0; l < vmo->TopRadixSlots; l++)
                                {
                                    ulong l0Phys = vmo->FrameListPages[l];
                                    if (vmo->Initializing != 0 && l0Phys == 0UL)
                                    {
                                        continue;
                                    }
                                    walkedVmoMeta++;
                                    MarkUniqueOwnedFrame(l0Phys, seenWords, freeWords, usedWords, ref report.HandleIntegrityViolations);
                                }
                            }
                            else if (vmo->RadixDepth == 2)
                            {
                                uint remainingL0 = (vmo->PageCount + 511u) >> 9;
                                for (uint d = 0; d < vmo->TopRadixSlots; d++)
                                {
                                    ulong l1Phys = vmo->FrameListPages[d];
                                    uint batch = remainingL0 > 512u ? 512u : remainingL0;
                                    remainingL0 -= batch;
                                    if (vmo->Initializing != 0 && l1Phys == 0UL)
                                    {
                                        continue;
                                    }
                                    walkedVmoMeta++;
                                    MarkUniqueOwnedFrame(l1Phys, seenWords, freeWords, usedWords, ref report.HandleIntegrityViolations);
                                    if (l1Phys != 0UL)
                                    {
                                        ulong* l1Virt = (ulong*)PhysicalAllocator.PhysToVirt(l1Phys);
                                        for (uint l = 0; l < batch; l++)
                                        {
                                            ulong l0Phys = l1Virt[l];
                                            if (vmo->Initializing != 0 && l0Phys == 0UL)
                                            {
                                                continue;
                                            }
                                            walkedVmoMeta++;
                                            MarkUniqueOwnedFrame(l0Phys, seenWords, freeWords, usedWords, ref report.HandleIntegrityViolations);
                                        }
                                    }
                                }
                            }
                            report.VmoFrames += backingLimit;
                            for (uint p = 0; p < backingLimit; p++)
                            {
                                ulong frame = VmoStore.GetBackingFramePhys(vmo, p);
                                MarkUniqueOwnedFrame(frame, seenWords, freeWords, usedWords, ref report.HandleIntegrityViolations);
                            }
                        }
                    }

                    if (vmo->AbortedInit == 0 && TaskManager.GetTaskById(vmo->OwnerTaskId) == null)
                    {
                        report.HandleIntegrityViolations++;
                    }

                    VmoMappingEntry* inlineMaps = (VmoMappingEntry*)vmo->InlineMappings;
                    for (int m = 0; m < VmoStore.InlineMappingCount; m++)
                    {
                        AuditSingleVmoMapping(vmo, inlineMaps + m, ref report.HandleIntegrityViolations);
                    }
                    ulong mapBlkPhys = vmo->MappingOverflowHeadPhys;
                    while (mapBlkPhys != 0UL)
                    {
                        walkedVmoMeta++;
                        MarkUniqueOwnedFrame(mapBlkPhys, seenWords, freeWords, usedWords, ref report.HandleIntegrityViolations);
                        VmoMappingBlock* blk = (VmoMappingBlock*)PhysicalAllocator.PhysToVirt(mapBlkPhys);
                        VmoMappingEntry* entries = (VmoMappingEntry*)blk->Entries;
                        for (int m = 0; m < VmoStore.MappingsPerOverflowBlock; m++)
                        {
                            AuditSingleVmoMapping(vmo, entries + m, ref report.HandleIntegrityViolations);
                        }
                        mapBlkPhys = blk->NextBlockPhys;
                    }

                    VmoDerivedHandleEntry* inlineDer = (VmoDerivedHandleEntry*)vmo->InlineDerived;
                    for (int d = 0; d < VmoStore.InlineDerivedCount; d++)
                    {
                        AuditSingleVmoDerived(v, inlineDer + d, ref report.HandleIntegrityViolations);
                    }
                    ulong derBlkPhys = vmo->DerivedOverflowHeadPhys;
                    while (derBlkPhys != 0UL)
                    {
                        walkedVmoMeta++;
                        MarkUniqueOwnedFrame(derBlkPhys, seenWords, freeWords, usedWords, ref report.HandleIntegrityViolations);
                        VmoDerivedBlock* blk = (VmoDerivedBlock*)PhysicalAllocator.PhysToVirt(derBlkPhys);
                        VmoDerivedHandleEntry* entries = (VmoDerivedHandleEntry*)blk->Entries;
                        for (int d = 0; d < VmoStore.DerivedPerOverflowBlock; d++)
                        {
                            AuditSingleVmoDerived(v, entries + d, ref report.HandleIntegrityViolations);
                        }
                        derBlkPhys = blk->NextBlockPhys;
                    }

                    if (walkedVmoMeta != vmo->MetadataPageCount)
                    {
                        report.HandleIntegrityViolations++;
                    }
                    report.VmoFrames += walkedVmoMeta;
                }

                report.HandleIntegrityViolations += TaskQuotaStore.AuditLocked();
            }

            ulong accounted = report.FreeBitmapPopcount
                            + report.KernelTableFrames
                            + report.CpuFrames
                            + report.TaskFrames
                            + report.ThreadFrames
                            + report.VmoFrames
                            + report.IpcFrames
                            + report.IommuFrames;
            report.FrameAccountingDelta = accounted >= report.TotalFrames
                ? (accounted - report.TotalFrames)
                : (report.TotalFrames - accounted);

            report.Passed =
                report.FreeBitmapPopcount == report.FreeReported &&
                report.FrameAccountingDelta == 0 &&
                report.RwxViolations == 0 &&
                report.SupervisorBoundaryViolations == 0 &&
                report.HandleIntegrityViolations == 0;

            return report;
        }

        /// <summary>Validates one active VMO virtual mapping record against the owning task's PML4 page tables.</summary>
        /// <param name="vmo">Active VMO descriptor.</param>
        /// <param name="mapping">Mapping record to inspect.</param>
        /// <param name="violations">Running integrity violation counter incremented on mismatch.</param>
        private static void AuditSingleVmoMapping(VmoObject* vmo, VmoMappingEntry* mapping, ref ulong violations)
        {
            if (mapping->Active == 0)
            {
                return;
            }
            TaskControlBlock* mappedTask = TaskManager.GetTaskById(mapping->TaskId);
            if (mappedTask == null || mappedTask->State == TaskState.Free || mappedTask->Pml4Physical == 0)
            {
                violations++;
                return;
            }
            for (uint p = 0; p < mapping->PageCount; p++)
            {
                ulong vaddr = mapping->UserVirt + ((ulong)p * PageTables.Page4K);
                ulong expectedPhys = VmoStore.GetBackingFramePhys(vmo, mapping->StartPage + p);
                if (!PageTables.TryLookupUserPte(mappedTask->Pml4Physical, vaddr, out ulong pte) ||
                    (pte & PageTables.AddrMask) != expectedPhys)
                {
                    violations++;
                }
            }
        }

        /// <summary>Validates one active derived VMO capability handle record against the holding task's handle table.</summary>
        /// <param name="vmoId">Zero-based VMO descriptor identifier.</param>
        /// <param name="derived">Derived handle record to inspect.</param>
        /// <param name="violations">Running integrity violation counter incremented on mismatch.</param>
        private static void AuditSingleVmoDerived(uint vmoId, VmoDerivedHandleEntry* derived, ref ulong violations)
        {
            if (derived->Active == 0)
            {
                return;
            }
            TaskControlBlock* holder = TaskManager.GetTaskById(derived->TaskId);
            if (holder == null || holder->State == TaskState.Free || derived->SlotIndex >= (uint)TaskManager.MaxHandlesPerTask)
            {
                violations++;
                return;
            }
            CapabilitySlot* slot = TaskManager.TryGetHandleSlotLocked(holder, derived->SlotIndex);
            if (slot == null || slot->Kind != ObjectKind.Vmo || slot->ObjectId != vmoId || slot->IsDerivedGrant == 0)
            {
                violations++;
            }
        }

        /// <summary>Validates all 256 capability slots inside one allocated leaf page for <paramref name="task"/>.</summary>
        /// <param name="task">Task owning the handle leaf.</param>
        /// <param name="slots">Pointer to the 256 <see cref="CapabilitySlot"/> entries in the leaf.</param>
        /// <param name="baseSlotIndex">Global zero-based slot index of <paramref name="slots"/>[0].</param>
        /// <param name="taskManageOwners">Single-pass owner-handle count tally indexed by (TaskId - 1).</param>
        /// <param name="tallyLimit">Number of entries in <paramref name="taskManageOwners"/>.</param>
        /// <param name="violations">Running integrity violation counter incremented on any inconsistency.</param>
        private static void AuditHandleLeafSlots(
            TaskControlBlock* task,
            CapabilitySlot* slots,
            uint baseSlotIndex,
            ushort* taskManageOwners,
            int tallyLimit,
            ref ulong violations)
        {
            for (uint i = 0; i < (uint)CapabilityTableOps.SlotsPerLeaf; i++)
            {
                uint globalSlot = baseSlotIndex + i;
                if (slots[i].Generation == 0u)
                {
                    violations++;
                }
                if (slots[i].Kind == ObjectKind.Vmo)
                {
                    if (!VmoStore.IsVmoActive(slots[i].ObjectId))
                    {
                        violations++;
                    }
                }
                else if (slots[i].Kind == ObjectKind.Task)
                {
                    if (slots[i].ObjectId == 0 || slots[i].ObjectId > (uint)TaskManager.MaxTasks || slots[i].TargetGeneration == 0)
                    {
                        violations++;
                    }
                    else if ((slots[i].Rights & RightsMask.Manage) != 0 && slots[i].ObjectId <= (uint)tallyLimit)
                    {
                        TaskControlBlock* target = TaskManager.GetTaskById(slots[i].ObjectId);
                        if (target != null && target->State != TaskState.Free && target->ObjectGeneration == slots[i].TargetGeneration)
                        {
                            ushort prev = taskManageOwners[slots[i].ObjectId - 1u];
                            if (prev < 0xFFFFu)
                            {
                                taskManageOwners[slots[i].ObjectId - 1u] = (ushort)(prev + 1u);
                            }
                        }
                    }
                }
                else if (slots[i].Kind == ObjectKind.Channel)
                {
                    if (!ChannelStore.IsEndpointHeldByLocked(slots[i].ObjectId, task->TaskId, globalSlot))
                    {
                        violations++;
                    }
                }
                else if (slots[i].Kind == ObjectKind.Thread)
                {
                    if (slots[i].ObjectId == 0 || slots[i].ObjectId > (uint)ChannelStore.MaxWaiters || slots[i].TargetGeneration == 0)
                    {
                        violations++;
                    }
                }
                else if (slots[i].Kind == ObjectKind.DeviceCap)
                {
                    if (!IommuDomainStore.IsDeviceHeldByLocked(slots[i].ObjectId, task->TaskId, globalSlot, slots[i].TargetGeneration, slots[i].IsDerivedGrant))
                    {
                        violations++;
                    }
                }
                else if (slots[i].Kind == ObjectKind.IrqEvent)
                {
                    if (!IommuDomainStore.IsIrqEventHeldByLocked(slots[i].ObjectId, task->TaskId, globalSlot, slots[i].TargetGeneration))
                    {
                        violations++;
                    }
                }
                else if (slots[i].Kind != ObjectKind.None)
                {
                    violations++;
                }
            }
        }
    }
}
