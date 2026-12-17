using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Tasks;

namespace Basalt.Kernel.Capabilities
{
    /// <summary>Represents one 16-byte directory entry inside a demand-paged 4 KB L1 handle directory (256 entries per directory page).</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct HandleDirEntry
    {
        /// <summary>4 KB-aligned physical address of the backing 256-slot <see cref="CapabilitySlot"/> leaf page, or 0 when unallocated.</summary>
        internal ulong LeafPhys;

        /// <summary>Number of currently occupied capability slots inside this leaf page (0 to 256).</summary>
        internal uint LiveCount;

        /// <summary>Monotonic minimum generation counter preserved across leaf reclamation to prevent ABA handle aliasing.</summary>
        internal uint FloorGeneration;
    }

    /// <summary>Represents a demand-paged 2-level capability handle table scaling from 256 direct slots up to 1,048,576 (2^20) handles per task.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct TaskHandleTable
    {
        /// <summary>Direct fast-path 4 KB physical page holding capability slots 0 through 255 for the entire task lifetime.</summary>
        internal ulong Leaf0Phys;

        /// <summary>Physical addresses of up to 16 lazily allocated 4 KB L1 directory pages covering 65,536 slots each.</summary>
        internal fixed ulong DirPhys[16];

        /// <summary>Monotonic floor generation preserved per L1 directory whenever an empty directory page is reclaimed.</summary>
        internal fixed uint DirFloorGen[16];

        /// <summary>Count of currently allocated non-zero leaf pages inside each L1 directory.</summary>
        internal fixed ushort DirLiveLeaves[16];

        /// <summary>Number of occupied capability slots in <see cref="Leaf0Phys"/> (0 to 256).</summary>
        internal uint Leaf0LiveCount;

        /// <summary>Exact count of 4 KB physical frames currently owned by this table (<see cref="Leaf0Phys"/> plus all active L1 dirs and leaves).</summary>
        internal uint OwnedPageCount;

        /// <summary>Exclusive upper bound of allocated slot indices enabling O(allocated) iteration.</summary>
        internal uint HighestAllocatedSlotExclusive;

        /// <summary>Explicit 8-byte alignment padding.</summary>
        internal uint TablePad;
    }

    /// <summary>Provides shared dual-target 2-level demand-paged capability table allocation, O(1) resolution, immediate reclamation, and ABA-safe generation tracking.</summary>
    internal static unsafe class CapabilityTableOps
    {
        /// <summary>Number of 16-byte <see cref="CapabilitySlot"/> entries packed into one 4 KB leaf page.</summary>
        internal const int SlotsPerLeaf = 256;

        /// <summary>Number of 16-byte <see cref="HandleDirEntry"/> entries packed into one 4 KB L1 directory page.</summary>
        internal const int LeavesPerDir = 256;

        /// <summary>Maximum number of L1 directories per task handle table.</summary>
        internal const int MaxDirs = 16;

        /// <summary>Maximum number of capability handle slots addressable per task (2^20 = 1,048,576).</summary>
        internal const int MaxHandlesPerTask = MaxDirs * LeavesPerDir * SlotsPerLeaf;

        /// <summary>Initializes <paramref name="table"/> for a newly created task by allocating its direct 256-slot Leaf0 page.</summary>
        /// <param name="table">Target task handle table header.</param>
        /// <param name="allowEmergencyReserve">True for root tasks permitted to consume the emergency frame reserve.</param>
        /// <returns>True when Leaf0 was allocated and initialized.</returns>
        internal static bool InitializeTable(TaskHandleTable* table, bool allowEmergencyReserve)
        {
            *table = default;
            if (!allowEmergencyReserve && !PhysicalAllocator.HasUnprivilegedHeadroom(1UL))
            {
                return false;
            }
            ulong leaf0 = PhysicalAllocator.AllocZeroFrame4K();
            if (leaf0 == 0UL)
            {
                return false;
            }
            CapabilitySlot* slots = (CapabilitySlot*)PhysicalAllocator.PhysToVirt(leaf0);
            for (int i = 0; i < SlotsPerLeaf; i++)
            {
                slots[i].Generation = 1u;
            }
            for (int d = 0; d < MaxDirs; d++)
            {
                table->DirFloorGen[d] = 1u;
            }
            table->Leaf0Phys = leaf0;
            table->Leaf0LiveCount = 0u;
            table->OwnedPageCount = 1u;
            table->HighestAllocatedSlotExclusive = SlotsPerLeaf;
            return true;
        }

        /// <summary>Frees every 4 KB physical page owned by <paramref name="table"/> and zeroes the header.</summary>
        /// <param name="table">Task handle table to destroy.</param>
        internal static void DestroyTable(TaskHandleTable* table)
        {
            if (table == null)
            {
                return;
            }
            for (int d = 0; d < MaxDirs; d++)
            {
                ulong dirPhys = table->DirPhys[d];
                if (dirPhys == 0UL)
                {
                    continue;
                }
                HandleDirEntry* dir = (HandleDirEntry*)PhysicalAllocator.PhysToVirt(dirPhys);
                int startLeaf = d == 0 ? 1 : 0;
                for (int l = startLeaf; l < LeavesPerDir; l++)
                {
                    if (dir[l].LeafPhys != 0UL)
                    {
                        PhysicalAllocator.FreeFrame4K(dir[l].LeafPhys);
                        dir[l].LeafPhys = 0UL;
                    }
                }
                PhysicalAllocator.FreeFrame4K(dirPhys);
                table->DirPhys[d] = 0UL;
            }
            if (table->Leaf0Phys != 0UL)
            {
                PhysicalAllocator.FreeFrame4K(table->Leaf0Phys);
                table->Leaf0Phys = 0UL;
            }
            *table = default;
        }

        /// <summary>Returns a pointer to the allocated <see cref="CapabilitySlot"/> at <paramref name="slotIndex"/>, or null if the leaf is not allocated.</summary>
        /// <param name="table">Task handle table header.</param>
        /// <param name="slotIndex">Zero-based slot index (0 to <see cref="MaxHandlesPerTask"/> - 1).</param>
        /// <returns>Pointer to the slot when backed by an active leaf page, or null otherwise.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static CapabilitySlot* TryGetSlotPtr(TaskHandleTable* table, uint slotIndex)
        {
            if (table == null || slotIndex >= (uint)MaxHandlesPerTask)
            {
                return null;
            }
            if (slotIndex < (uint)SlotsPerLeaf)
            {
                ulong leaf0 = table->Leaf0Phys;
                if (leaf0 == 0UL)
                {
                    return null;
                }
                return ((CapabilitySlot*)PhysicalAllocator.PhysToVirt(leaf0)) + slotIndex;
            }
            uint dirIdx = slotIndex >> 16;
            ulong dirPhys = table->DirPhys[dirIdx];
            if (dirPhys == 0UL)
            {
                return null;
            }
            uint leafIdx = (slotIndex >> 8) & 0xFFu;
            HandleDirEntry* entry = ((HandleDirEntry*)PhysicalAllocator.PhysToVirt(dirPhys)) + leafIdx;
            if (entry->LeafPhys == 0UL)
            {
                return null;
            }
            return ((CapabilitySlot*)PhysicalAllocator.PhysToVirt(entry->LeafPhys)) + (slotIndex & 0xFFu);
        }

        /// <summary>Allocates the lowest unused capability slot starting from <paramref name="firstFreeSlot"/>, lazily paging L1 directories and leaves as needed.</summary>
        /// <param name="table">Task handle table header.</param>
        /// <param name="firstFreeSlot">Maintained lower-bound hint of the first unoccupied capability slot.</param>
        /// <param name="allowEmergencyReserve">True for root tasks permitted to consume the emergency frame reserve.</param>
        /// <param name="kind">Kernel object kind bound to the slot.</param>
        /// <param name="rights">Effective rights bitmask for the handle.</param>
        /// <param name="objectId">Kernel object identifier.</param>
        /// <param name="targetGeneration">Expected object generation counter for task or thread targets, or 0 otherwise.</param>
        /// <param name="isDerivedGrant">Non-zero when the handle was derived via attenuation.</param>
        /// <param name="handle">Receives the packed 64-bit capability handle.</param>
        /// <param name="slotIndex">Receives the allocated zero-based slot index.</param>
        /// <param name="quotaGroupId">Optional one-based hierarchical quota group charged for lazily allocated directory and leaf frames.</param>
        /// <returns>True when a free slot was found and populated.</returns>
        internal static bool TryInsertSlot(
            TaskHandleTable* table,
            ref uint firstFreeSlot,
            bool allowEmergencyReserve,
            ObjectKind kind,
            RightsMask rights,
            uint objectId,
            uint targetGeneration,
            byte isDerivedGrant,
            out ulong handle,
            out uint slotIndex,
            uint quotaGroupId = 0u)
        {
            handle = 0;
            slotIndex = 0;
            if (table == null || table->Leaf0Phys == 0UL)
            {
                return false;
            }

            uint cursor = firstFreeSlot < (uint)MaxHandlesPerTask ? firstFreeSlot : (uint)MaxHandlesPerTask;
            while (cursor < (uint)MaxHandlesPerTask)
            {
                if (cursor < (uint)SlotsPerLeaf)
                {
                    if (table->Leaf0LiveCount >= (uint)SlotsPerLeaf)
                    {
                        cursor = (uint)SlotsPerLeaf;
                        continue;
                    }
                    CapabilitySlot* leaf0 = (CapabilitySlot*)PhysicalAllocator.PhysToVirt(table->Leaf0Phys);
                    for (uint i = cursor; i < (uint)SlotsPerLeaf; i++)
                    {
                        if (leaf0[i].Kind == ObjectKind.None)
                        {
                            if (leaf0[i].Generation == 0u)
                            {
                                leaf0[i].Generation = 1u;
                            }
                            leaf0[i].ObjectId = objectId;
                            leaf0[i].Kind = kind;
                            leaf0[i].Rights = rights;
                            leaf0[i].IsDerivedGrant = isDerivedGrant;
                            leaf0[i].InFlightInbox = 0;
                            leaf0[i].TargetGeneration = targetGeneration;
                            table->Leaf0LiveCount++;
                            slotIndex = i;
                            firstFreeSlot = i + 1u;
                            handle = HandleCodec.Pack(leaf0[i].Generation, rights, kind, i);
                            return true;
                        }
                    }
                    cursor = (uint)SlotsPerLeaf;
                    continue;
                }

                uint dirIdx = cursor >> 16;
                uint leafIdx = (cursor >> 8) & 0xFFu;
                uint inLeaf = cursor & 0xFFu;

                ulong dirPhys = table->DirPhys[dirIdx];
                if (dirPhys == 0UL)
                {
                    if (!allowEmergencyReserve && !PhysicalAllocator.HasUnprivilegedHeadroom(2UL))
                    {
                        return false;
                    }
                    if (quotaGroupId != 0u && !TaskQuotaStore.TryChargeFramesLocked(quotaGroupId, 1UL))
                    {
                        return false;
                    }
                    dirPhys = PhysicalAllocator.AllocZeroFrame4K();
                    if (dirPhys == 0UL)
                    {
                        if (quotaGroupId != 0u)
                        {
                            TaskQuotaStore.RefundFramesLocked(quotaGroupId, 1UL);
                        }
                        return false;
                    }
                    uint dirFloor = table->DirFloorGen[dirIdx] == 0u ? 1u : table->DirFloorGen[dirIdx];
                    HandleDirEntry* newDir = (HandleDirEntry*)PhysicalAllocator.PhysToVirt(dirPhys);
                    for (int l = 0; l < LeavesPerDir; l++)
                    {
                        newDir[l].FloorGeneration = dirFloor;
                    }
                    table->DirPhys[dirIdx] = dirPhys;
                    table->DirLiveLeaves[dirIdx] = 0;
                    table->OwnedPageCount++;
                }

                HandleDirEntry* entry = ((HandleDirEntry*)PhysicalAllocator.PhysToVirt(dirPhys)) + leafIdx;
                if (entry->LiveCount >= (uint)SlotsPerLeaf)
                {
                    cursor = ((cursor >> 8) + 1u) << 8;
                    continue;
                }

                if (entry->LeafPhys == 0UL)
                {
                    if (!allowEmergencyReserve && !PhysicalAllocator.HasUnprivilegedHeadroom(1UL))
                    {
                        if (table->DirLiveLeaves[dirIdx] == 0)
                        {
                            PhysicalAllocator.FreeFrame4K(dirPhys);
                            table->DirPhys[dirIdx] = 0UL;
                            if (table->OwnedPageCount > 0u)
                            {
                                table->OwnedPageCount--;
                            }
                            if (quotaGroupId != 0u)
                            {
                                TaskQuotaStore.RefundFramesLocked(quotaGroupId, 1UL);
                            }
                        }
                        return false;
                    }
                    if (quotaGroupId != 0u && !TaskQuotaStore.TryChargeFramesLocked(quotaGroupId, 1UL))
                    {
                        if (table->DirLiveLeaves[dirIdx] == 0)
                        {
                            PhysicalAllocator.FreeFrame4K(dirPhys);
                            table->DirPhys[dirIdx] = 0UL;
                            if (table->OwnedPageCount > 0u)
                            {
                                table->OwnedPageCount--;
                            }
                            TaskQuotaStore.RefundFramesLocked(quotaGroupId, 1UL);
                        }
                        return false;
                    }
                    ulong newLeafPhys = PhysicalAllocator.AllocZeroFrame4K();
                    if (newLeafPhys == 0UL)
                    {
                        if (quotaGroupId != 0u)
                        {
                            TaskQuotaStore.RefundFramesLocked(quotaGroupId, 1UL);
                        }
                        if (table->DirLiveLeaves[dirIdx] == 0)
                        {
                            PhysicalAllocator.FreeFrame4K(dirPhys);
                            table->DirPhys[dirIdx] = 0UL;
                            if (table->OwnedPageCount > 0u)
                            {
                                table->OwnedPageCount--;
                            }
                            if (quotaGroupId != 0u)
                            {
                                TaskQuotaStore.RefundFramesLocked(quotaGroupId, 1UL);
                            }
                        }
                        return false;
                    }
                    uint leafFloor = entry->FloorGeneration == 0u ? 1u : entry->FloorGeneration;
                    CapabilitySlot* newSlots = (CapabilitySlot*)PhysicalAllocator.PhysToVirt(newLeafPhys);
                    for (int s = 0; s < SlotsPerLeaf; s++)
                    {
                        newSlots[s].Generation = leafFloor;
                    }
                    entry->LeafPhys = newLeafPhys;
                    entry->LiveCount = 0u;
                    table->DirLiveLeaves[dirIdx]++;
                    table->OwnedPageCount++;
                    uint leafEnd = ((cursor >> 8) + 1u) << 8;
                    if (leafEnd > table->HighestAllocatedSlotExclusive)
                    {
                        table->HighestAllocatedSlotExclusive = leafEnd;
                    }
                }

                CapabilitySlot* slots = (CapabilitySlot*)PhysicalAllocator.PhysToVirt(entry->LeafPhys);
                uint baseSlot = cursor & ~0xFFu;
                for (uint i = inLeaf; i < (uint)SlotsPerLeaf; i++)
                {
                    if (slots[i].Kind == ObjectKind.None)
                    {
                        if (slots[i].Generation == 0u)
                        {
                            slots[i].Generation = 1u;
                        }
                        slots[i].ObjectId = objectId;
                        slots[i].Kind = kind;
                        slots[i].Rights = rights;
                        slots[i].IsDerivedGrant = isDerivedGrant;
                        slots[i].InFlightInbox = 0;
                        slots[i].TargetGeneration = targetGeneration;
                        entry->LiveCount++;
                        slotIndex = baseSlot + i;
                        firstFreeSlot = slotIndex + 1u;
                        handle = HandleCodec.Pack(slots[i].Generation, rights, kind, slotIndex);
                        return true;
                    }
                }

                cursor = baseSlot + (uint)SlotsPerLeaf;
            }

            firstFreeSlot = (uint)MaxHandlesPerTask;
            return false;
        }

        /// <summary>Validates a packed 64-bit capability handle of any non-None object kind against <paramref name="table"/>.</summary>
        /// <param name="table">Task handle table header.</param>
        /// <param name="handle">Packed 64-bit handle presented by Ring 3.</param>
        /// <param name="outSlot">Receives the matching <see cref="CapabilitySlot"/> pointer.</param>
        /// <returns>True when slot index, kind, generation, and rights match an occupied slot.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static bool TryResolveAnySlot(
            TaskHandleTable* table,
            ulong handle,
            out CapabilitySlot* outSlot)
        {
            outSlot = null;
            if (handle == 0UL || table == null)
            {
                return false;
            }
            uint slotIdx = HandleCodec.GetSlotIndex(handle);
            ObjectKind handleKind = HandleCodec.GetKind(handle);
            if (handleKind == ObjectKind.None)
            {
                return false;
            }
            CapabilitySlot* slot = TryGetSlotPtr(table, slotIdx);
            if (slot == null ||
                slot->Kind != handleKind ||
                slot->InFlightInbox != 0 ||
                slot->Generation != HandleCodec.GetGeneration(handle) ||
                slot->Rights != HandleCodec.GetRights(handle))
            {
                return false;
            }
            outSlot = slot;
            return true;
        }

        /// <summary>Validates a packed 64-bit capability handle queued in a transfer inbox regardless of its in-flight seal flag.</summary>
        /// <param name="table">Task handle table header.</param>
        /// <param name="handle">Packed 64-bit handle stored in an endpoint transfer ring.</param>
        /// <param name="outSlot">Receives the matching <see cref="CapabilitySlot"/> pointer.</param>
        /// <returns>True when slot index, kind, generation, and rights match an occupied slot.</returns>
        internal static bool TryResolveInFlightSlot(
            TaskHandleTable* table,
            ulong handle,
            out CapabilitySlot* outSlot)
        {
            outSlot = null;
            if (handle == 0UL || table == null)
            {
                return false;
            }
            uint slotIdx = HandleCodec.GetSlotIndex(handle);
            ObjectKind handleKind = HandleCodec.GetKind(handle);
            if (handleKind == ObjectKind.None)
            {
                return false;
            }
            CapabilitySlot* slot = TryGetSlotPtr(table, slotIdx);
            if (slot == null ||
                slot->Kind != handleKind ||
                slot->Generation != HandleCodec.GetGeneration(handle) ||
                slot->Rights != HandleCodec.GetRights(handle))
            {
                return false;
            }
            outSlot = slot;
            return true;
        }

        /// <summary>Validates a packed 64-bit capability handle expecting a specific <see cref="ObjectKind"/>.</summary>
        /// <param name="table">Task handle table header.</param>
        /// <param name="handle">Packed 64-bit handle presented by Ring 3.</param>
        /// <param name="expectedKind">Required object kind.</param>
        /// <param name="outSlot">Receives the matching <see cref="CapabilitySlot"/> pointer.</param>
        /// <returns>True when slot index, expected kind, generation, and rights match.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static bool TryResolveSlot(
            TaskHandleTable* table,
            ulong handle,
            ObjectKind expectedKind,
            out CapabilitySlot* outSlot)
        {
            if (!TryResolveAnySlot(table, handle, out outSlot))
            {
                return false;
            }
            if (outSlot->Kind != expectedKind)
            {
                outSlot = null;
                return false;
            }
            return true;
        }

        /// <summary>Clears a capability slot, bumps its generation monotonically, and immediately reclaims empty non-zero leaves and L1 directories while preserving ABA floor generations.</summary>
        /// <param name="table">Task handle table header.</param>
        /// <param name="slotIndex">Zero-based slot index to clear.</param>
        /// <param name="quotaGroupId">Optional one-based hierarchical quota group refunded when empty leaf or directory frames are reclaimed.</param>
        internal static void ClearSlotAndBumpGeneration(TaskHandleTable* table, uint slotIndex, uint quotaGroupId = 0u)
        {
            if (table == null || slotIndex >= (uint)MaxHandlesPerTask)
            {
                return;
            }

            if (slotIndex < (uint)SlotsPerLeaf)
            {
                if (table->Leaf0Phys == 0UL)
                {
                    return;
                }
                CapabilitySlot* slot = ((CapabilitySlot*)PhysicalAllocator.PhysToVirt(table->Leaf0Phys)) + slotIndex;
                bool wasOccupied = slot->Kind != ObjectKind.None;
                slot->Kind = ObjectKind.None;
                slot->Rights = RightsMask.None;
                slot->ObjectId = 0;
                slot->IsDerivedGrant = 0;
                slot->InFlightInbox = 0;
                slot->TargetGeneration = 0;
                slot->Generation++;
                if (slot->Generation == 0u)
                {
                    slot->Generation = 1u;
                }
                if (wasOccupied && table->Leaf0LiveCount > 0u)
                {
                    table->Leaf0LiveCount--;
                }
                return;
            }

            uint dirIdx = slotIndex >> 16;
            ulong dirPhys = table->DirPhys[dirIdx];
            if (dirPhys == 0UL)
            {
                return;
            }
            uint leafIdx = (slotIndex >> 8) & 0xFFu;
            HandleDirEntry* dir = (HandleDirEntry*)PhysicalAllocator.PhysToVirt(dirPhys);
            HandleDirEntry* entry = dir + leafIdx;
            if (entry->LeafPhys == 0UL)
            {
                return;
            }
            CapabilitySlot* leafSlots = (CapabilitySlot*)PhysicalAllocator.PhysToVirt(entry->LeafPhys);
            CapabilitySlot* target = leafSlots + (slotIndex & 0xFFu);
            bool occupied = target->Kind != ObjectKind.None;
            target->Kind = ObjectKind.None;
            target->Rights = RightsMask.None;
            target->ObjectId = 0;
            target->IsDerivedGrant = 0;
            target->InFlightInbox = 0;
            target->TargetGeneration = 0;
            target->Generation++;
            if (target->Generation == 0u)
            {
                target->Generation = 1u;
            }

            if (occupied && entry->LiveCount > 0u)
            {
                entry->LiveCount--;
                if (entry->LiveCount == 0u)
                {
                    uint maxGen = entry->FloorGeneration;
                    for (int s = 0; s < SlotsPerLeaf; s++)
                    {
                        if (leafSlots[s].Generation > maxGen)
                        {
                            maxGen = leafSlots[s].Generation;
                        }
                    }
                    uint nextFloor = maxGen + 1u;
                    if (nextFloor == 0u)
                    {
                        nextFloor = 1u;
                    }
                    entry->FloorGeneration = nextFloor;
                    PhysicalAllocator.FreeFrame4K(entry->LeafPhys);
                    entry->LeafPhys = 0UL;
                    if (table->OwnedPageCount > 0u)
                    {
                        table->OwnedPageCount--;
                    }
                    if (quotaGroupId != 0u)
                    {
                        TaskQuotaStore.RefundFramesLocked(quotaGroupId, 1UL);
                    }
                    if (table->DirLiveLeaves[dirIdx] > 0)
                    {
                        table->DirLiveLeaves[dirIdx]--;
                        if (table->DirLiveLeaves[dirIdx] == 0)
                        {
                            uint maxDirGen = table->DirFloorGen[dirIdx];
                            int startL = dirIdx == 0u ? 1 : 0;
                            for (int l = startL; l < LeavesPerDir; l++)
                            {
                                if (dir[l].FloorGeneration > maxDirGen)
                                {
                                    maxDirGen = dir[l].FloorGeneration;
                                }
                            }
                            table->DirFloorGen[dirIdx] = maxDirGen == 0u ? 1u : maxDirGen;
                            PhysicalAllocator.FreeFrame4K(dirPhys);
                            table->DirPhys[dirIdx] = 0UL;
                            if (table->OwnedPageCount > 0u)
                            {
                                table->OwnedPageCount--;
                            }
                            if (quotaGroupId != 0u)
                            {
                                TaskQuotaStore.RefundFramesLocked(quotaGroupId, 1UL);
                            }
                        }
                    }
                }
            }
        }

        /// <summary>Finds the lowest occupied slot index at or above <paramref name="startSlot"/> skipping unallocated directories and leaves in O(1).</summary>
        /// <param name="table">Task handle table header.</param>
        /// <param name="startSlot">Inclusive starting slot index.</param>
        /// <param name="foundSlot">Receives the located occupied slot index.</param>
        /// <returns>True when an occupied slot was found.</returns>
        internal static bool TryFindNextOccupiedSlot(TaskHandleTable* table, uint startSlot, out uint foundSlot)
        {
            foundSlot = 0;
            if (table == null || table->Leaf0Phys == 0UL)
            {
                return false;
            }
            uint limit = table->HighestAllocatedSlotExclusive;
            if (limit > (uint)MaxHandlesPerTask)
            {
                limit = (uint)MaxHandlesPerTask;
            }
            uint cursor = startSlot;
            while (cursor < limit)
            {
                if (cursor < (uint)SlotsPerLeaf)
                {
                    if (table->Leaf0LiveCount == 0u)
                    {
                        cursor = (uint)SlotsPerLeaf;
                        continue;
                    }
                    CapabilitySlot* leaf0 = (CapabilitySlot*)PhysicalAllocator.PhysToVirt(table->Leaf0Phys);
                    for (uint i = cursor; i < (uint)SlotsPerLeaf; i++)
                    {
                        if (leaf0[i].Kind != ObjectKind.None)
                        {
                            foundSlot = i;
                            return true;
                        }
                    }
                    cursor = (uint)SlotsPerLeaf;
                    continue;
                }

                uint dirIdx = cursor >> 16;
                ulong dirPhys = table->DirPhys[dirIdx];
                if (dirPhys == 0UL)
                {
                    cursor = (dirIdx + 1u) << 16;
                    continue;
                }
                uint leafIdx = (cursor >> 8) & 0xFFu;
                HandleDirEntry* entry = ((HandleDirEntry*)PhysicalAllocator.PhysToVirt(dirPhys)) + leafIdx;
                if (entry->LeafPhys == 0UL || entry->LiveCount == 0u)
                {
                    cursor = ((cursor >> 8) + 1u) << 8;
                    continue;
                }
                CapabilitySlot* slots = (CapabilitySlot*)PhysicalAllocator.PhysToVirt(entry->LeafPhys);
                uint baseSlot = cursor & ~0xFFu;
                for (uint i = cursor & 0xFFu; i < (uint)SlotsPerLeaf; i++)
                {
                    if (slots[i].Kind != ObjectKind.None)
                    {
                        foundSlot = baseSlot + i;
                        return true;
                    }
                }
                cursor = baseSlot + (uint)SlotsPerLeaf;
            }
            return false;
        }
    }
}
