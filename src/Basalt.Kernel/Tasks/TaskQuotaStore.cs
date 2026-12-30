using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Basalt.Kernel.Io;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;

namespace Basalt.Kernel.Tasks
{
    /// <summary>Stores hierarchical subtree physical-frame, handle, and thread budgets and live usage for one quota group.</summary>
    [StructLayout(LayoutKind.Sequential, Size = 64)]
    internal struct TaskQuotaGroup
    {
        /// <summary>One-based quota group identifier (0 when free).</summary>
        internal uint GroupId;

        /// <summary>One-based enclosing parent quota group identifier, or 0 for a top-level quota root.</summary>
        internal uint ParentGroupId;

        /// <summary>Reference count of live tasks, threads, VMOs, overflow blocks, device SLPTs, and child quota groups bound to this group.</summary>
        internal uint LiveRefCount;

        /// <summary>Hard subtree capability handle ceiling (0 for unlimited).</summary>
        internal uint MaxHandles;

        /// <summary>Current count of live capability handles across this group and all descendant groups.</summary>
        internal uint UsedHandles;

        /// <summary>Hard subtree live thread ceiling (0 for unlimited).</summary>
        internal uint MaxThreads;

        /// <summary>Current count of live threads across this group and all descendant groups.</summary>
        internal uint UsedThreads;

        /// <summary>Explicit alignment padding.</summary>
        internal uint Pad;

        /// <summary>Hard subtree 4 KB physical frame ceiling covering VMOs, page tables, handle tables, XSAVE buffers, and SLPTs.</summary>
        internal ulong MaxFrames;

        /// <summary>Current count of 4 KB physical frames charged across this group and all descendant groups, including quarantined frames.</summary>
        internal ulong UsedFrames;

        /// <summary>Count of permanently quarantined 4 KB frames directly owned by this group and retained in <see cref="UsedFrames"/>.</summary>
        internal ulong QuarantinedFrames;

        /// <summary>Reserved alignment word.</summary>
        internal ulong ReservedPad;
    }

    /// <summary>Holds double-entry recomputed totals for one <see cref="TaskQuotaGroup"/> during <see cref="Audit.KernelAudit"/> verification.</summary>
    [StructLayout(LayoutKind.Sequential, Size = 32)]
    internal struct TaskQuotaAuditSlot
    {
        /// <summary>Recomputed direct live object and child-group reference count.</summary>
        internal uint ExpectedRefs;

        /// <summary>Recomputed subtree live capability handle count.</summary>
        internal uint ExpectedHandles;

        /// <summary>Recomputed subtree live thread count.</summary>
        internal uint ExpectedThreads;

        /// <summary>Explicit alignment padding.</summary>
        internal uint Pad;

        /// <summary>Recomputed subtree 4 KB physical frame count including quarantined frames.</summary>
        internal ulong ExpectedFrames;

        /// <summary>Reserved alignment word.</summary>
        internal ulong ReservedPad;
    }

    /// <summary>Manages inescapable, reference-counted hierarchical subtree resource quotas across tasks, threads, VMOs, page tables, handle tables, and IOMMU SLPTs.</summary>
    internal static unsafe class TaskQuotaStore
    {
        /// <summary>Maximum allowed nesting depth of distinct child quota groups.</summary>
        internal const int MaxHierarchyDepth = 32;

        /// <summary>Dynamic boot-proportional capacity of concurrent quota groups.</summary>
        internal static int MaxGroups;

        /// <summary>Physical base address of the permanently carved <see cref="TaskQuotaGroup"/> array.</summary>
        private static ulong _groupsPhys;

        /// <summary>Physical base address of the permanently carved <see cref="TaskQuotaAuditSlot"/> scratch array.</summary>
        private static ulong _auditScratchPhys;

        /// <summary>PhysicalAllocator initialization epoch for which quota arenas were carved.</summary>
        private static ulong _allocatedEpoch;

        /// <summary>Count of currently active quota groups maintained under <see cref="TaskManager.TaskLock"/>.</summary>
        private static uint _activeGroupCount;

        /// <summary>Gets the current count of active hierarchical quota groups.</summary>
        internal static uint ActiveGroupCount => _activeGroupCount;

        /// <summary>Ensures boot-proportional quota group and audit scratch arenas are carved for the active <see cref="PhysicalAllocator.InitEpoch"/>.</summary>
        internal static void EnsureInitialized()
        {
            ulong epoch = PhysicalAllocator.InitEpoch;
            if (_allocatedEpoch == epoch && _groupsPhys != 0UL && _auditScratchPhys != 0UL)
            {
                return;
            }
            if (epoch == 0UL || PhysicalAllocator.FreeBitmapPhys == 0UL)
            {
                return;
            }
            ulong ramMB = (PhysicalAllocator.TotalFrameCount + 255UL) >> 8;
            int groups = 64;
            while (groups < 4096 && (ulong)(groups * 2) <= ramMB)
            {
                groups *= 2;
            }
            ulong groupsBytes = (ulong)(uint)groups * (ulong)sizeof(TaskQuotaGroup);
            ulong auditBytes = (ulong)(uint)groups * (ulong)sizeof(TaskQuotaAuditSlot);
            ulong gPhys = PhysicalAllocator.CarvePermanentArenaBytes(groupsBytes);
            ulong aPhys = PhysicalAllocator.CarvePermanentArenaBytes(auditBytes);
            if (gPhys == 0UL || aPhys == 0UL)
            {
                KernelPlatform.Panic("TaskQuotaStore arena carve failed");
                return;
            }
            _groupsPhys = gPhys;
            _auditScratchPhys = aPhys;
            MaxGroups = groups;
            _activeGroupCount = 0u;
            _allocatedEpoch = epoch;
        }

        /// <summary>Clears all quota groups to the free state during kernel or host test initialization.</summary>
        internal static void Reset()
        {
            EnsureInitialized();
            _activeGroupCount = 0u;
            if (_groupsPhys == 0UL || MaxGroups <= 0)
            {
                return;
            }
            ulong* words = (ulong*)PhysicalAllocator.PhysToVirt(_groupsPhys);
            int totalWords = (MaxGroups * sizeof(TaskQuotaGroup)) / 8;
            for (int i = 0; i < totalWords; i++)
            {
                words[i] = 0UL;
            }
        }

        /// <summary>Returns a pointer to the quota group slot for one-based <paramref name="groupId"/>, or null when invalid or inactive.</summary>
        /// <param name="groupId">One-based quota group identifier.</param>
        /// <returns>Pointer to the active <see cref="TaskQuotaGroup"/>, or null.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static TaskQuotaGroup* TryGetGroupLocked(uint groupId)
        {
            if (groupId == 0u || _groupsPhys == 0UL || groupId > (uint)MaxGroups)
            {
                return null;
            }
            TaskQuotaGroup* g = ((TaskQuotaGroup*)PhysicalAllocator.PhysToVirt(_groupsPhys)) + (groupId - 1u);
            return g->GroupId == groupId ? g : null;
        }

        /// <summary>Binds a newly created child task to its parent's shared quota group or allocates a nested attenuated sub-group under <see cref="TaskManager.TaskLock"/>.</summary>
        /// <param name="parentGroupId">Parent task's quota group identifier, or 0 if unconstrained.</param>
        /// <param name="requestNewGroup">True when <c>TaskFlags.ResourceQuota</c> requests an explicit nested budget.</param>
        /// <param name="maxFrames">Requested 4 KB physical frame ceiling when <paramref name="requestNewGroup"/> is true.</param>
        /// <param name="maxHandles">Requested live handle ceiling (0 for unlimited) when <paramref name="requestNewGroup"/> is true.</param>
        /// <param name="maxThreads">Requested live thread ceiling (0 for unlimited) when <paramref name="requestNewGroup"/> is true.</param>
        /// <param name="outGroupId">Receives the bound quota group identifier (0 if unconstrained).</param>
        /// <returns>True when the child task was bound to its quota group cleanly.</returns>
        internal static bool TryBindChildGroupLocked(
            uint parentGroupId,
            bool requestNewGroup,
            ulong maxFrames,
            uint maxHandles,
            uint maxThreads,
            out uint outGroupId)
        {
            outGroupId = 0u;
            if (!requestNewGroup)
            {
                if (parentGroupId == 0u)
                {
                    return true;
                }
                if (!AddReferenceLocked(parentGroupId))
                {
                    return false;
                }
                outGroupId = parentGroupId;
                return true;
            }

            EnsureInitialized();
            if (_groupsPhys == 0UL || MaxGroups <= 0)
            {
                return false;
            }

            if (parentGroupId != 0u)
            {
                int depth = 0;
                uint cursor = parentGroupId;
                while (cursor != 0u)
                {
                    TaskQuotaGroup* anc = TryGetGroupLocked(cursor);
                    if (anc == null)
                    {
                        return false;
                    }
                    depth++;
                    if (depth >= MaxHierarchyDepth)
                    {
                        return false;
                    }
                    if (anc->MaxFrames != 0UL && maxFrames > anc->MaxFrames)
                    {
                        maxFrames = anc->MaxFrames;
                    }
                    if (anc->MaxHandles != 0u && (maxHandles == 0u || maxHandles > anc->MaxHandles))
                    {
                        maxHandles = anc->MaxHandles;
                    }
                    if (anc->MaxThreads != 0u && (maxThreads == 0u || maxThreads > anc->MaxThreads))
                    {
                        maxThreads = anc->MaxThreads;
                    }
                    cursor = anc->ParentGroupId;
                }
            }

            TaskQuotaGroup* basePtr = (TaskQuotaGroup*)PhysicalAllocator.PhysToVirt(_groupsPhys);
            int freeSlot = -1;
            for (int i = 0; i < MaxGroups; i++)
            {
                if (basePtr[i].GroupId == 0u)
                {
                    freeSlot = i;
                    break;
                }
            }
            if (freeSlot < 0)
            {
                return false;
            }

            if (parentGroupId != 0u && !AddReferenceLocked(parentGroupId))
            {
                return false;
            }

            TaskQuotaGroup* g = basePtr + freeSlot;
            g->GroupId = (uint)(freeSlot + 1);
            g->ParentGroupId = parentGroupId;
            g->LiveRefCount = 1u;
            g->MaxHandles = maxHandles;
            g->UsedHandles = 0u;
            g->MaxThreads = maxThreads;
            g->UsedThreads = 0u;
            g->Pad = 0u;
            g->MaxFrames = maxFrames;
            g->UsedFrames = 0UL;
            g->QuarantinedFrames = 0UL;
            g->ReservedPad = 0UL;
            _activeGroupCount++;
            outGroupId = g->GroupId;
            return true;
        }

        /// <summary>Increments the live reference count of <paramref name="groupId"/> under <see cref="TaskManager.TaskLock"/>.</summary>
        /// <param name="groupId">One-based quota group identifier, or 0 for unconstrained.</param>
        /// <returns>True when unconstrained or when the reference count was incremented.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static bool AddReferenceLocked(uint groupId)
        {
            if (groupId == 0u)
            {
                return true;
            }
            TaskQuotaGroup* g = TryGetGroupLocked(groupId);
            if (g == null)
            {
                return false;
            }
            g->LiveRefCount++;
            return true;
        }

        /// <summary>Decrements the live reference count of <paramref name="groupId"/>, reclaiming empty groups and cascading up ancestors iteratively.</summary>
        /// <param name="groupId">One-based quota group identifier, or 0 for unconstrained.</param>
        internal static void ReleaseReferenceLocked(uint groupId)
        {
            uint cur = groupId;
            int steps = 0;
            while (cur != 0u && steps < MaxHierarchyDepth)
            {
                TaskQuotaGroup* g = TryGetGroupLocked(cur);
                if (g == null)
                {
                    return;
                }
                if (g->LiveRefCount > 0u)
                {
                    g->LiveRefCount--;
                }
                if (g->LiveRefCount != 0u)
                {
                    return;
                }
                uint parentId = g->ParentGroupId;
                ulong residualQuarantined = g->QuarantinedFrames;
                if (parentId != 0u && residualQuarantined != 0UL)
                {
                    TaskQuotaGroup* parent = TryGetGroupLocked(parentId);
                    if (parent != null)
                    {
                        parent->QuarantinedFrames += residualQuarantined;
                    }
                }
                g->GroupId = 0u;
                g->ParentGroupId = 0u;
                g->LiveRefCount = 0u;
                g->MaxHandles = 0u;
                g->UsedHandles = 0u;
                g->MaxThreads = 0u;
                g->UsedThreads = 0u;
                g->Pad = 0u;
                g->MaxFrames = 0UL;
                g->UsedFrames = 0UL;
                g->QuarantinedFrames = 0UL;
                g->ReservedPad = 0UL;
                if (_activeGroupCount > 0u)
                {
                    _activeGroupCount--;
                }
                cur = parentId;
                steps++;
            }
        }

        /// <summary>Atomically charges <paramref name="count"/> 4 KB physical frames across <paramref name="groupId"/> and all enclosing ancestor groups.</summary>
        /// <param name="groupId">One-based quota group identifier, or 0 for unconstrained.</param>
        /// <param name="count">Number of 4 KB physical frames to charge.</param>
        /// <returns>True when every group along the ancestor chain had headroom and was charged.</returns>
        internal static bool TryChargeFramesLocked(uint groupId, ulong count)
        {
            if (groupId == 0u || count == 0UL)
            {
                return true;
            }
            uint cur = groupId;
            int depth = 0;
            while (cur != 0u)
            {
                if (depth >= MaxHierarchyDepth)
                {
                    return false;
                }
                TaskQuotaGroup* g = TryGetGroupLocked(cur);
                if (g == null)
                {
                    return false;
                }
                if (g->MaxFrames != 0UL)
                {
                    if (g->UsedFrames > g->MaxFrames || (g->MaxFrames - g->UsedFrames) < count)
                    {
                        return false;
                    }
                }
                cur = g->ParentGroupId;
                depth++;
            }

            cur = groupId;
            while (cur != 0u)
            {
                TaskQuotaGroup* g = TryGetGroupLocked(cur);
                if (g == null)
                {
                    break;
                }
                g->UsedFrames += count;
                cur = g->ParentGroupId;
            }
            return true;
        }

        /// <summary>Refunds <paramref name="count"/> freed 4 KB physical frames across <paramref name="groupId"/> and all enclosing ancestor groups.</summary>
        /// <param name="groupId">One-based quota group identifier, or 0 for unconstrained.</param>
        /// <param name="count">Number of 4 KB physical frames returned to the physical allocator.</param>
        internal static void RefundFramesLocked(uint groupId, ulong count)
        {
            if (groupId == 0u || count == 0UL)
            {
                return;
            }
            uint cur = groupId;
            int depth = 0;
            while (cur != 0u && depth < MaxHierarchyDepth)
            {
                TaskQuotaGroup* g = TryGetGroupLocked(cur);
                if (g == null)
                {
                    return;
                }
                g->UsedFrames = g->UsedFrames >= count ? (g->UsedFrames - count) : 0UL;
                cur = g->ParentGroupId;
                depth++;
            }
        }

        /// <summary>Records <paramref name="count"/> already-charged frames as permanently quarantined on <paramref name="groupId"/> so they stay accounted without refund.</summary>
        /// <param name="groupId">One-based owning quota group identifier, or 0 for unconstrained.</param>
        /// <param name="count">Number of 4 KB frames withheld from physical allocator reuse.</param>
        internal static void RecordQuarantinedFramesLocked(uint groupId, ulong count)
        {
            if (groupId == 0u || count == 0UL)
            {
                return;
            }
            TaskQuotaGroup* g = TryGetGroupLocked(groupId);
            if (g != null)
            {
                g->QuarantinedFrames += count;
            }
        }

        /// <summary>Atomically charges <paramref name="count"/> live capability handles across <paramref name="groupId"/> and all enclosing ancestor groups.</summary>
        /// <param name="groupId">One-based quota group identifier, or 0 for unconstrained.</param>
        /// <param name="count">Number of capability handles to charge.</param>
        /// <returns>True when every group along the ancestor chain had handle headroom and was charged.</returns>
        internal static bool TryChargeHandlesLocked(uint groupId, uint count)
        {
            if (groupId == 0u || count == 0u)
            {
                return true;
            }
            uint cur = groupId;
            int depth = 0;
            while (cur != 0u)
            {
                if (depth >= MaxHierarchyDepth)
                {
                    return false;
                }
                TaskQuotaGroup* g = TryGetGroupLocked(cur);
                if (g == null)
                {
                    return false;
                }
                if (g->MaxHandles != 0u)
                {
                    if (g->UsedHandles > g->MaxHandles || (g->MaxHandles - g->UsedHandles) < count)
                    {
                        return false;
                    }
                }
                cur = g->ParentGroupId;
                depth++;
            }

            cur = groupId;
            while (cur != 0u)
            {
                TaskQuotaGroup* g = TryGetGroupLocked(cur);
                if (g == null)
                {
                    break;
                }
                g->UsedHandles += count;
                cur = g->ParentGroupId;
            }
            return true;
        }

        /// <summary>Refunds <paramref name="count"/> closed capability handles across <paramref name="groupId"/> and all enclosing ancestor groups.</summary>
        /// <param name="groupId">One-based quota group identifier, or 0 for unconstrained.</param>
        /// <param name="count">Number of capability handles closed.</param>
        internal static void RefundHandlesLocked(uint groupId, uint count)
        {
            if (groupId == 0u || count == 0u)
            {
                return;
            }
            uint cur = groupId;
            int depth = 0;
            while (cur != 0u && depth < MaxHierarchyDepth)
            {
                TaskQuotaGroup* g = TryGetGroupLocked(cur);
                if (g == null)
                {
                    return;
                }
                g->UsedHandles = g->UsedHandles >= count ? (g->UsedHandles - count) : 0u;
                cur = g->ParentGroupId;
                depth++;
            }
        }

        /// <summary>Atomically charges <paramref name="count"/> live threads across <paramref name="groupId"/> and all enclosing ancestor groups.</summary>
        /// <param name="groupId">One-based quota group identifier, or 0 for unconstrained.</param>
        /// <param name="count">Number of live threads to charge.</param>
        /// <returns>True when every group along the ancestor chain had thread headroom and was charged.</returns>
        internal static bool TryChargeThreadsLocked(uint groupId, uint count)
        {
            if (groupId == 0u || count == 0u)
            {
                return true;
            }
            uint cur = groupId;
            int depth = 0;
            while (cur != 0u)
            {
                if (depth >= MaxHierarchyDepth)
                {
                    return false;
                }
                TaskQuotaGroup* g = TryGetGroupLocked(cur);
                if (g == null)
                {
                    return false;
                }
                if (g->MaxThreads != 0u)
                {
                    if (g->UsedThreads > g->MaxThreads || (g->MaxThreads - g->UsedThreads) < count)
                    {
                        return false;
                    }
                }
                cur = g->ParentGroupId;
                depth++;
            }

            cur = groupId;
            while (cur != 0u)
            {
                TaskQuotaGroup* g = TryGetGroupLocked(cur);
                if (g == null)
                {
                    break;
                }
                g->UsedThreads += count;
                cur = g->ParentGroupId;
            }
            return true;
        }

        /// <summary>Refunds <paramref name="count"/> reaped threads across <paramref name="groupId"/> and all enclosing ancestor groups.</summary>
        /// <param name="groupId">One-based quota group identifier, or 0 for unconstrained.</param>
        /// <param name="count">Number of reaped threads.</param>
        internal static void RefundThreadsLocked(uint groupId, uint count)
        {
            if (groupId == 0u || count == 0u)
            {
                return;
            }
            uint cur = groupId;
            int depth = 0;
            while (cur != 0u && depth < MaxHierarchyDepth)
            {
                TaskQuotaGroup* g = TryGetGroupLocked(cur);
                if (g == null)
                {
                    return;
                }
                g->UsedThreads = g->UsedThreads >= count ? (g->UsedThreads - count) : 0u;
                cur = g->ParentGroupId;
                depth++;
            }
        }

        /// <summary>Accumulates recomputed live frames, handles, and threads into <paramref name="groupId"/> and all enclosing ancestor scratch slots.</summary>
        /// <param name="scratch">Audit scratch slot array.</param>
        /// <param name="groupId">Starting one-based quota group identifier.</param>
        /// <param name="frames">Direct 4 KB physical frame count to propagate.</param>
        /// <param name="handles">Direct live capability handle count to propagate.</param>
        /// <param name="threads">Direct live thread count to propagate.</param>
        /// <param name="violations">Violation counter incremented if an invalid or cyclic group chain is encountered.</param>
        private static void PropagateAuditTotals(
            TaskQuotaAuditSlot* scratch,
            uint groupId,
            ulong frames,
            uint handles,
            uint threads,
            ref ulong violations)
        {
            uint cur = groupId;
            int depth = 0;
            while (cur != 0u)
            {
                if (depth >= MaxHierarchyDepth)
                {
                    violations++;
                    return;
                }
                TaskQuotaGroup* g = TryGetGroupLocked(cur);
                if (g == null)
                {
                    violations++;
                    return;
                }
                TaskQuotaAuditSlot* s = scratch + (cur - 1u);
                s->ExpectedFrames += frames;
                s->ExpectedHandles += handles;
                s->ExpectedThreads += threads;
                cur = g->ParentGroupId;
                depth++;
            }
        }

        /// <summary>Performs a complete double-entry audit of every quota group against live tasks, threads, VMOs, overflow blocks, and IOMMU SLPTs while TaskLock, VmoLock, and AllocLock are held.</summary>
        /// <returns>Zero when every quota group matches live kernel allocations with no limit violations, or the violation count.</returns>
        internal static ulong AuditLocked()
        {
            if (_groupsPhys == 0UL || _auditScratchPhys == 0UL || MaxGroups <= 0)
            {
                return 0UL;
            }
            ulong violations = 0UL;
            TaskQuotaGroup* groups = (TaskQuotaGroup*)PhysicalAllocator.PhysToVirt(_groupsPhys);
            TaskQuotaAuditSlot* scratch = (TaskQuotaAuditSlot*)PhysicalAllocator.PhysToVirt(_auditScratchPhys);
            ulong* scratchWords = (ulong*)scratch;
            int totalScratchWords = (MaxGroups * sizeof(TaskQuotaAuditSlot)) / 8;
            for (int w = 0; w < totalScratchWords; w++)
            {
                scratchWords[w] = 0UL;
            }

            uint observedActive = 0u;
            for (int i = 0; i < MaxGroups; i++)
            {
                TaskQuotaGroup* g = groups + i;
                if (g->GroupId == 0u)
                {
                    continue;
                }
                observedActive++;
                if (g->GroupId != (uint)(i + 1) || g->LiveRefCount == 0u)
                {
                    violations++;
                }
                if (g->ParentGroupId != 0u)
                {
                    TaskQuotaGroup* p = TryGetGroupLocked(g->ParentGroupId);
                    if (p == null)
                    {
                        violations++;
                    }
                    else
                    {
                        scratch[g->ParentGroupId - 1u].ExpectedRefs++;
                    }
                }
                if (g->QuarantinedFrames != 0UL)
                {
                    PropagateAuditTotals(scratch, g->GroupId, g->QuarantinedFrames, 0u, 0u, ref violations);
                }
            }
            if (observedActive != _activeGroupCount)
            {
                violations++;
            }

            for (int i = 0; i < TaskManager.MaxTasks; i++)
            {
                TaskControlBlock* task = TaskManager.GetTaskSlot(i);
                if (task->State == TaskState.Free || task->QuotaGroupId == 0u)
                {
                    continue;
                }
                uint qg = task->QuotaGroupId;
                if (TryGetGroupLocked(qg) == null)
                {
                    violations++;
                    continue;
                }
                scratch[qg - 1u].ExpectedRefs++;
                ulong taskFrames = (task->Pml4Physical != 0UL ? Basalt.Kernel.Arch.PageTables.TaskRootFrameCount : 0UL) +
                                   task->UserTableFrameCount +
                                   (task->TrampolinePhys != 0UL ? 1UL : 0UL) +
                                   task->Handles.OwnedPageCount;
                PropagateAuditTotals(scratch, qg, taskFrames, task->LiveHandleCount, 0u, ref violations);
            }

            for (int t = 0; t < Ipc.ChannelStore.MaxWaiters; t++)
            {
                uint thQg = TaskManager.GetActiveThreadQuotaGroupIdLocked(t);
                if (thQg == 0u)
                {
                    continue;
                }
                if (TryGetGroupLocked(thQg) == null)
                {
                    violations++;
                    continue;
                }
                scratch[thQg - 1u].ExpectedRefs++;
                ulong xsaveFrames = TaskManager.HasActiveThreadXsaveFrameLocked(t) ? 1UL : 0UL;
                PropagateAuditTotals(scratch, thQg, xsaveFrames, 0u, 1u, ref violations);
            }

            for (uint v = 0u; v < (uint)VmoStore.MaxVmos; v++)
            {
                VmoObject* vmo = VmoStore.GetVmoPtr(v);
                if (vmo == null || vmo->Active == 0u)
                {
                    continue;
                }
                if (vmo->ChargedQuotaGroupId != 0u)
                {
                    uint vQg = vmo->ChargedQuotaGroupId;
                    if (TryGetGroupLocked(vQg) == null)
                    {
                        violations++;
                    }
                    else
                    {
                        scratch[vQg - 1u].ExpectedRefs++;
                        PropagateAuditTotals(scratch, vQg, vmo->ChargedFrameCount, 0u, 0u, ref violations);
                    }
                }
                ulong mapBlkPhys = vmo->MappingOverflowHeadPhys;
                while (mapBlkPhys != 0UL)
                {
                    VmoMappingBlock* blk = (VmoMappingBlock*)PhysicalAllocator.PhysToVirt(mapBlkPhys);
                    if (blk->ChargedQuotaGroupId != 0u)
                    {
                        uint bQg = blk->ChargedQuotaGroupId;
                        if (TryGetGroupLocked(bQg) == null)
                        {
                            violations++;
                        }
                        else
                        {
                            scratch[bQg - 1u].ExpectedRefs++;
                            PropagateAuditTotals(scratch, bQg, 1UL, 0u, 0u, ref violations);
                        }
                    }
                    mapBlkPhys = blk->NextBlockPhys;
                }
                ulong derBlkPhys = vmo->DerivedOverflowHeadPhys;
                while (derBlkPhys != 0UL)
                {
                    VmoDerivedBlock* blk = (VmoDerivedBlock*)PhysicalAllocator.PhysToVirt(derBlkPhys);
                    if (blk->ChargedQuotaGroupId != 0u)
                    {
                        uint bQg = blk->ChargedQuotaGroupId;
                        if (TryGetGroupLocked(bQg) == null)
                        {
                            violations++;
                        }
                        else
                        {
                            scratch[bQg - 1u].ExpectedRefs++;
                            PropagateAuditTotals(scratch, bQg, 1UL, 0u, 0u, ref violations);
                        }
                    }
                    derBlkPhys = blk->NextBlockPhys;
                }
            }

            for (uint d = 1u; d <= (uint)IommuDomainStore.MaxDevices; d++)
            {
                DeviceDescriptor* dev = IommuDomainStore.GetDevicePtr(d);
                if (dev != null && dev->Active != 0u && dev->SlptRootPhys != 0UL && dev->SlptQuotaGroupId != 0u)
                {
                    uint sQg = dev->SlptQuotaGroupId;
                    if (TryGetGroupLocked(sQg) == null)
                    {
                        violations++;
                    }
                    else
                    {
                        scratch[sQg - 1u].ExpectedRefs++;
                        PropagateAuditTotals(scratch, sQg, 1UL + dev->SlptFrameCount, 0u, 0u, ref violations);
                    }
                }
            }

            for (int i = 0; i < MaxGroups; i++)
            {
                TaskQuotaGroup* g = groups + i;
                TaskQuotaAuditSlot* s = scratch + i;
                if (g->GroupId == 0u)
                {
                    if (s->ExpectedRefs != 0u || s->ExpectedFrames != 0UL || s->ExpectedHandles != 0u || s->ExpectedThreads != 0u)
                    {
                        violations++;
                    }
                    continue;
                }
                if (g->LiveRefCount != s->ExpectedRefs ||
                    g->UsedFrames != s->ExpectedFrames ||
                    g->UsedHandles != s->ExpectedHandles ||
                    g->UsedThreads != s->ExpectedThreads)
                {
                    violations++;
                }
                if ((g->MaxFrames != 0UL && g->UsedFrames > g->MaxFrames) ||
                    (g->MaxHandles != 0u && g->UsedHandles > g->MaxHandles) ||
                    (g->MaxThreads != 0u && g->UsedThreads > g->MaxThreads))
                {
                    violations++;
                }
            }

            return violations;
        }
    }
}
