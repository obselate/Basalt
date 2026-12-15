using System.Runtime.InteropServices;
using Basalt.Kernel.Arch.X86_64;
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

        /// <summary>Total usable 4 KiB frames registered in <see cref="PhysicalAllocator"/>.</summary>
        internal ulong TotalFrames;

        /// <summary>Free frame count reported by <see cref="PhysicalAllocator.FreeFrameCount"/>.</summary>
        internal ulong FreeReported;

        /// <summary>Exact free frame count recomputed by popcounting the 512 KiB bitmap.</summary>
        internal ulong FreeBitmapPopcount;

        /// <summary>4 KiB frames allocated to the root kernel page-table hierarchy.</summary>
        internal ulong KernelTableFrames;

        /// <summary>4 KiB frames allocated to boot and per-CPU kernel stacks.</summary>
        internal ulong CpuFrames;

        /// <summary>4 KiB frames owned by active tasks (user page tables, trampoline, and optional raw payload frame).</summary>
        internal ulong TaskFrames;

        /// <summary>4 KiB frames owned by active threads (4 KiB XSAVE state buffers).</summary>
        internal ulong ThreadFrames;

        /// <summary>4 KiB frames owned by active VMOs (frame lists plus backing data and thread stack pages).</summary>
        internal ulong VmoFrames;

        /// <summary>4 KiB frames owned by IOMMU hardware tables (Root, Context, IRTA, QI) and active device SLPT hierarchies.</summary>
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
        /// <summary>Static 2 MiB bitmap in .bss verifying 1-to-1 physical frame uniqueness across all live kernel structures.</summary>
        private static FrameBitmap2MiB _seenFrames;

        /// <summary>Verifies that every static .bss backing store is large enough for its struct layout and element count.</summary>
        /// <returns>True when every storage struct fits its element array with zero overflow.</returns>
        internal static bool VerifyStorageLayouts()
        {
            if (sizeof(CapabilitySlot) != 16 ||
                sizeof(SyscallFrame) != 256 ||
                sizeof(PicoTrapFrame) != 160 ||
                sizeof(FrozenTaskSnapshot) != 192 ||
                sizeof(BasaltBootInfoHeader) != 128 ||
                sizeof(BasaltBootDeviceEntry) != 128 ||
                sizeof(BasaltBootImageEntry) != 32)
            {
                return false;
            }
            if (sizeof(TaskControlBlock) * TaskManager.MaxTasks > sizeof(TaskTableStorage))
            {
                return false;
            }
            if (sizeof(CloseRegistration) * TaskManager.MaxCloseRegistrations > sizeof(CloseRegistrationStorage))
            {
                return false;
            }
            if (sizeof(VmoObject) * VmoStore.MaxVmos > sizeof(VmoTableStorage))
            {
                return false;
            }
            if (sizeof(VmoMappingEntry) * VmoStore.MaxVmos * VmoStore.MaxMappingsPerVmo > sizeof(VmoMappingStorage))
            {
                return false;
            }
            if (sizeof(VmoDerivedHandleEntry) * VmoStore.MaxVmos * VmoStore.MaxDerivedPerVmo > sizeof(VmoDerivedStorage))
            {
                return false;
            }
            if (sizeof(ChannelEndpoint) * ChannelStore.MaxEndpoints > sizeof(ChannelEndpointStorage))
            {
                return false;
            }
            if (sizeof(WaitSlot) * ChannelStore.MaxWaiters > sizeof(WaitSlotStorage))
            {
                return false;
            }
            if (sizeof(CoreRunQueue) * TicklessPolicy.MaxCpus > sizeof(AllCoreRunQueuesStorage))
            {
                return false;
            }
            if (sizeof(DeviceDescriptor) * IommuDomainStore.MaxDevices > sizeof(DeviceTableStorage))
            {
                return false;
            }
            if (sizeof(DmaBindingEntry) * IommuDomainStore.MaxDmaBindings > sizeof(DmaBindingStorage))
            {
                return false;
            }
            if (sizeof(IrqEventEntry) * IommuDomainStore.MaxIrqEvents > sizeof(IrqEventStorage))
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
                SpinLockToken aTok = IrqSpinLock.Acquire(alk, LockRank.PhysicalAllocator);
                AuditReport report = VerifyAllLocked();
                IrqSpinLock.Release(alk, aTok);
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
                return report;
            }
        }

        /// <summary>Records <paramref name="phys"/> as an owned 4 KiB physical frame and flags any overlap with the free bitmap or prior owners.</summary>
        /// <param name="phys">4 KiB-aligned physical address to claim.</param>
        /// <param name="seenWords">Pointer to <see cref="_seenFrames"/> words.</param>
        /// <param name="freeWords">Pointer to <see cref="PhysicalAllocator.FreeBitmap"/> words.</param>
        /// <param name="usedWords">Number of bitmap words cleared for this audit pass.</param>
        /// <param name="violations">Violation counter incremented if alignment, range, free-bit, or uniqueness fails.</param>
        private static void MarkUniqueOwnedFrame(
            ulong phys,
            ulong* seenWords,
            ulong* freeWords,
            int usedWords,
            ref ulong violations)
        {
            if (phys == 0 || (phys & (PhysicalAllocator.Page4K - 1)) != 0)
            {
                violations++;
                return;
            }
            ulong frame = phys >> 12;
            if (frame < (PhysicalAllocator.MinUsablePhys >> 12) || frame >= PhysicalAllocator.MaxManagedFrames)
            {
                violations++;
                return;
            }
            int wordIdx = (int)(frame >> 6);
            if (wordIdx >= usedWords)
            {
                violations++;
                return;
            }
            ulong bit = 1UL << (int)(frame & 63UL);
            if ((freeWords[wordIdx] & bit) != 0 || (seenWords[wordIdx] & bit) != 0)
            {
                violations++;
                return;
            }
            seenWords[wordIdx] |= bit;
        }

        /// <summary>Recursively walks a page-table tree, marking every owned 4 KiB page-table frame unique and returning the table frame count.</summary>
        /// <param name="tablePhys">Physical address of the current table.</param>
        /// <param name="level">Hierarchy level (4 for PML4, 3 for PDPT, 2 for PD, 1 for PT).</param>
        /// <param name="userHalfOnly">True when walking a task PML4 to visit only PML4[0..255].</param>
        /// <param name="seenWords">Pointer to <see cref="_seenFrames"/> words.</param>
        /// <param name="freeWords">Pointer to <see cref="PhysicalAllocator.FreeBitmap"/> words.</param>
        /// <param name="usedWords">Number of bitmap words active in this pass.</param>
        /// <param name="violations">Violation counter incremented on duplicate or free-bit collision.</param>
        /// <returns>Exact number of 4 KiB page-table frames visited.</returns>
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
                if ((entry & PageTables.PtePresent) == 0)
                {
                    continue;
                }
                if ((level == 3 || level == 2) && (entry & PageTables.PtePs) != 0)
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
            report.FreeBitmapPopcount = PhysicalAllocator.CountBitmapFreeFramesLocked();
            report.KernelTableFrames = PageTables.KernelTableFrameCount;
            report.CpuFrames = KernelPlatform.GetCpuLocalFrameCount();
            report.ThreadFrames = TaskManager.CountActiveThreadFramesLocked();
            report.IommuFrames = IommuDomainStore.AllocatedFrameCount;

            if (!VerifyStorageLayouts())
            {
                report.HandleIntegrityViolations++;
            }

            int usedWords = PhysicalAllocator.BitmapWordCount;
            if (PhysicalAllocator.MaxPhysicalAddress > 0 && PhysicalAllocator.MaxPhysicalAddress < (PhysicalAllocator.MaxManagedFrames << 12))
            {
                ulong needed = ((PhysicalAllocator.MaxPhysicalAddress + 0x3FFFFUL) >> 18) + 1UL;
                usedWords = needed < (ulong)PhysicalAllocator.BitmapWordCount ? (int)needed : PhysicalAllocator.BitmapWordCount;
            }

            fixed (FrameBitmap2MiB* seenBmp = &_seenFrames)
            fixed (FrameBitmap2MiB* freeBmp = &PhysicalAllocator.FreeBitmap)
            {
                ulong* seenWords = seenBmp->Words;
                ulong* freeWords = freeBmp->Words;
                for (int i = 0; i < usedWords; i++)
                {
                    seenWords[i] = 0;
                }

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
                        report.RwxViolations += PageTables.AuditTaskUserWx(task->Pml4Physical);
                        report.SupervisorBoundaryViolations += PageTables.AuditSupervisorBoundary(task->Pml4Physical);
                    }
                    if (task->TrampolinePhys != 0)
                    {
                        report.TaskFrames++;
                        MarkUniqueOwnedFrame(task->TrampolinePhys, seenWords, freeWords, usedWords, ref report.HandleIntegrityViolations);
                    }
                    if (task->CodePhys != 0)
                    {
                        report.TaskFrames++;
                        MarkUniqueOwnedFrame(task->CodePhys, seenWords, freeWords, usedWords, ref report.HandleIntegrityViolations);
                    }

                    CapabilitySlot* slots = (CapabilitySlot*)task->HandleSlots;
                    for (int s = 0; s < TaskManager.MaxHandlesPerTask; s++)
                    {
                        if (slots[s].Generation == 0)
                        {
                            report.HandleIntegrityViolations++;
                        }
                        if (slots[s].Kind == ObjectKind.Vmo)
                        {
                            if (!VmoStore.IsVmoActive(slots[s].ObjectId))
                            {
                                report.HandleIntegrityViolations++;
                            }
                        }
                        else if (slots[s].Kind == ObjectKind.Task)
                        {
                            if (slots[s].ObjectId == 0 || slots[s].ObjectId > TaskManager.MaxTasks || slots[s].TargetGeneration == 0)
                            {
                                report.HandleIntegrityViolations++;
                            }
                        }
                        else if (slots[s].Kind == ObjectKind.Channel)
                        {
                            if (!ChannelStore.IsEndpointHeldByLocked(slots[s].ObjectId, task->TaskId, (uint)s))
                            {
                                report.HandleIntegrityViolations++;
                            }
                        }
                        else if (slots[s].Kind == ObjectKind.Thread)
                        {
                            if (slots[s].ObjectId == 0 || slots[s].ObjectId > ChannelStore.MaxWaiters || slots[s].TargetGeneration == 0)
                            {
                                report.HandleIntegrityViolations++;
                            }
                        }
                        else if (slots[s].Kind == ObjectKind.DeviceCap)
                        {
                            if (!IommuDomainStore.IsDeviceHeldByLocked(slots[s].ObjectId, task->TaskId, (uint)s, slots[s].TargetGeneration, slots[s].IsDerivedGrant))
                            {
                                report.HandleIntegrityViolations++;
                            }
                        }
                        else if (slots[s].Kind == ObjectKind.IrqEvent)
                        {
                            if (!IommuDomainStore.IsIrqEventHeldByLocked(slots[s].ObjectId, task->TaskId, (uint)s, slots[s].TargetGeneration))
                            {
                                report.HandleIntegrityViolations++;
                            }
                        }
                        else if (slots[s].Kind != ObjectKind.None)
                        {
                            report.HandleIntegrityViolations++;
                        }
                    }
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
                    bool hasOwnerHandle = false;
                    for (int p = 0; p < TaskManager.MaxTasks && !hasOwnerHandle; p++)
                    {
                        TaskControlBlock* holder = TaskManager.GetTaskSlot(p);
                        if (holder->State == TaskState.Free)
                        {
                            continue;
                        }
                        CapabilitySlot* hSlots = (CapabilitySlot*)holder->HandleSlots;
                        for (int s = 0; s < TaskManager.MaxHandlesPerTask; s++)
                        {
                            if (hSlots[s].Kind == ObjectKind.Task &&
                                (hSlots[s].Rights & RightsMask.Manage) != 0 &&
                                hSlots[s].ObjectId == child->TaskId &&
                                hSlots[s].TargetGeneration == child->ObjectGeneration)
                            {
                                hasOwnerHandle = true;
                                break;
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

                ulong walkedIommu = 0;
                for (uint f = 0; f < IommuDomainStore.PermanentHwFrameCount; f++)
                {
                    MarkUniqueOwnedFrame(
                        IommuDomainStore.GetPermanentHwFramePhys(f),
                        seenWords,
                        freeWords,
                        usedWords,
                        ref report.HandleIntegrityViolations);
                    walkedIommu++;
                }
                walkedIommu += IommuDomainStore.WalkQuarantinedUniqueFrames(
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

                for (uint v = 0; v < VmoStore.MaxVmos; v++)
                {
                    VmoObject* vmo = VmoStore.GetVmoPtr(v);
                    if (vmo->Active == 0)
                    {
                        continue;
                    }

                    if (vmo->MmioPhysBase != 0UL)
                    {
                        if (vmo->PageCount == 0 ||
                            vmo->PageCount > VmoStore.MaxPagesPerVmo ||
                            vmo->FrameListPageCount != 0u ||
                            (vmo->MmioPhysBase & (PageTables.Page4K - 1UL)) != 0UL)
                        {
                            report.HandleIntegrityViolations++;
                        }
                    }
                    else
                    {
                        uint expectedListPages = vmo->PageCount <= VmoStore.MaxFrameListPagesPerVmo
                            ? 0u
                            : ((vmo->PageCount + 511u) >> 9);
                        if (vmo->PageCount == 0 ||
                            vmo->PageCount > VmoStore.MaxPagesPerVmo ||
                            vmo->FrameListPageCount != expectedListPages)
                        {
                            report.HandleIntegrityViolations++;
                        }
                        else
                        {
                            report.VmoFrames += (ulong)vmo->FrameListPageCount + vmo->PageCount;
                            for (uint l = 0; l < vmo->FrameListPageCount; l++)
                            {
                                MarkUniqueOwnedFrame(vmo->FrameListPages[l], seenWords, freeWords, usedWords, ref report.HandleIntegrityViolations);
                            }
                            for (uint p = 0; p < vmo->PageCount; p++)
                            {
                                ulong frame = VmoStore.GetBackingFramePhys(vmo, p);
                                MarkUniqueOwnedFrame(frame, seenWords, freeWords, usedWords, ref report.HandleIntegrityViolations);
                            }
                        }
                    }

                    if (TaskManager.GetTaskById(vmo->OwnerTaskId) == null)
                    {
                        report.HandleIntegrityViolations++;
                    }

                    VmoMappingEntry* mappings = VmoStore.GetMappingsPtr(v);
                    for (int m = 0; m < VmoStore.MaxMappingsPerVmo; m++)
                    {
                        if (mappings[m].Active == 0)
                        {
                            continue;
                        }
                        TaskControlBlock* mappedTask = TaskManager.GetTaskById(mappings[m].TaskId);
                        if (mappedTask == null || mappedTask->State == TaskState.Free || mappedTask->Pml4Physical == 0)
                        {
                            report.HandleIntegrityViolations++;
                            continue;
                        }
                        for (uint p = 0; p < mappings[m].PageCount; p++)
                        {
                            ulong vaddr = mappings[m].UserVirt + ((ulong)p * PageTables.Page4K);
                            ulong expectedPhys = VmoStore.GetBackingFramePhys(vmo, mappings[m].StartPage + p);
                            if (!PageTables.TryLookupUserPte(mappedTask->Pml4Physical, vaddr, out ulong pte) ||
                                (pte & PageTables.AddrMask) != expectedPhys)
                            {
                                report.HandleIntegrityViolations++;
                            }
                        }
                    }

                    VmoDerivedHandleEntry* derived = VmoStore.GetDerivedPtr(v);
                    for (int d = 0; d < VmoStore.MaxDerivedPerVmo; d++)
                    {
                        if (derived[d].Active == 0)
                        {
                            continue;
                        }
                        TaskControlBlock* holder = TaskManager.GetTaskById(derived[d].TaskId);
                        if (holder == null || holder->State == TaskState.Free || derived[d].SlotIndex >= TaskManager.MaxHandlesPerTask)
                        {
                            report.HandleIntegrityViolations++;
                            continue;
                        }
                        CapabilitySlot* slot = ((CapabilitySlot*)holder->HandleSlots) + derived[d].SlotIndex;
                        if (slot->Kind != ObjectKind.Vmo || slot->ObjectId != v || slot->IsDerivedGrant == 0)
                        {
                            report.HandleIntegrityViolations++;
                        }
                    }
                }
            }

            ulong accounted = report.FreeBitmapPopcount
                            + report.KernelTableFrames
                            + report.CpuFrames
                            + report.TaskFrames
                            + report.ThreadFrames
                            + report.VmoFrames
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
    }
}
