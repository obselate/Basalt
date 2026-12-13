using System.Runtime.InteropServices;
using Basalt.Kernel.Arch.X86_64;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Ipc;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Sync;
using Basalt.Kernel.Tasks;

namespace Basalt.Kernel.Audit
{
    /// <summary>Summarizes the results of a full double-entry RAM, page-table, W^X, and handle integrity audit.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct AuditReport
    {
        /// <summary>True only when every conservation, W^X, supervisor boundary, and handle integrity invariant passed.</summary>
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

        /// <summary>Count of writable-and-executable leaf mappings detected across kernel and task PML4 trees.</summary>
        internal ulong RwxViolations;

        /// <summary>Count of supervisor-region user-bit, kernel lower-half, or null-guard violations.</summary>
        internal ulong SupervisorBoundaryViolations;

        /// <summary>Count of broken handle, VMO mapping, or derived-handle cross-references.</summary>
        internal ulong HandleIntegrityViolations;

        /// <summary>Absolute discrepancy between <see cref="TotalFrames"/> and the sum of all accounted frame categories.</summary>
        internal ulong FrameAccountingDelta;
    }

    /// <summary>Verifies global kernel invariants across physical RAM, PML4 hierarchies, CPUs, threads, VMOs, and task capability tables.</summary>
    internal static unsafe class KernelAudit
    {
        /// <summary>Runs a complete atomic double-entry conservation and security invariant check under the strict lock hierarchy.</summary>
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

            if (PageTables.Pml4Physical != 0)
            {
                report.RwxViolations += PageTables.AuditWxRecursive(PageTables.Pml4Physical, 4, out _);
                report.SupervisorBoundaryViolations += PageTables.AuditSupervisorBoundary(PageTables.Pml4Physical);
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
                    report.TaskFrames += PageTables.CountUserTableFrames(task->Pml4Physical);
                    report.RwxViolations += PageTables.AuditTaskUserWx(task->Pml4Physical);
                    report.SupervisorBoundaryViolations += PageTables.AuditSupervisorBoundary(task->Pml4Physical);
                }
                if (task->TrampolinePhys != 0)
                {
                    report.TaskFrames++;
                }
                if (task->CodePhys != 0)
                {
                    report.TaskFrames++;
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
                        if (slots[s].ObjectId == 0 || slots[s].ObjectId > TaskManager.MaxTasks)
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
                        if (slots[s].ObjectId == 0 || slots[s].ObjectId > ChannelStore.MaxWaiters)
                        {
                            report.HandleIntegrityViolations++;
                        }
                    }
                }
            }

            report.HandleIntegrityViolations += ChannelStore.AuditEndpointsLocked();

            for (uint v = 0; v < VmoStore.MaxVmos; v++)
            {
                VmoObject* vmo = VmoStore.GetVmoPtr(v);
                if (vmo->Active == 0)
                {
                    continue;
                }

                if (vmo->FrameListPhys == 0 || vmo->PageCount == 0)
                {
                    report.HandleIntegrityViolations++;
                }
                else
                {
                    report.VmoFrames += 1UL + vmo->PageCount;
                    ulong* frameList = (ulong*)PhysicalAllocator.PhysToVirt(vmo->FrameListPhys);
                    for (uint p = 0; p < vmo->PageCount; p++)
                    {
                        if (frameList[p] == 0)
                        {
                            report.HandleIntegrityViolations++;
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
                    if (mappedTask == null || mappedTask->State == TaskState.Free)
                    {
                        report.HandleIntegrityViolations++;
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

            ulong accounted = report.FreeBitmapPopcount
                            + report.KernelTableFrames
                            + report.CpuFrames
                            + report.TaskFrames
                            + report.ThreadFrames
                            + report.VmoFrames;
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
