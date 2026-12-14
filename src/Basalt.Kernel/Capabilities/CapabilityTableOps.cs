using System.Runtime.CompilerServices;

namespace Basalt.Kernel.Capabilities
{
    /// <summary>Provides shared dual-target capability slot initialization, insertion, resolution, and generational invalidation.</summary>
    internal static unsafe class CapabilityTableOps
    {
        /// <summary>Zeroes every slot in a task capability table and initializes all slot generation counters to 1.</summary>
        /// <param name="slots">Pointer to the first <see cref="CapabilitySlot"/> in the table.</param>
        /// <param name="maxHandles">Number of slots in the table.</param>
        internal static void ResetSlots(CapabilitySlot* slots, int maxHandles)
        {
            for (int i = 0; i < maxHandles; i++)
            {
                slots[i] = default;
                slots[i].Generation = 1u;
            }
        }

        /// <summary>Clears slot bindings for a freshly allocated task while preserving monotonic slot generation counters.</summary>
        /// <param name="slots">Pointer to the first <see cref="CapabilitySlot"/> in the table.</param>
        /// <param name="maxHandles">Number of slots in the table.</param>
        internal static void PrepareTaskSlots(CapabilitySlot* slots, int maxHandles)
        {
            for (int i = 0; i < maxHandles; i++)
            {
                uint gen = slots[i].Generation;
                if (gen == 0u)
                {
                    gen = 1u;
                }
                slots[i] = default;
                slots[i].Generation = gen;
            }
        }

        /// <summary>Allocates the lowest unused capability slot starting from <paramref name="firstFreeSlot"/> and packs a 64-bit generational capability handle.</summary>
        /// <param name="slots">Pointer to the task capability table.</param>
        /// <param name="maxHandles">Total number of slots in the table.</param>
        /// <param name="firstFreeSlot">Maintained lower-bound hint of the first unoccupied capability slot.</param>
        /// <param name="kind">Kernel object kind bound to the slot.</param>
        /// <param name="rights">Effective rights bitmask for the handle.</param>
        /// <param name="objectId">Kernel object identifier.</param>
        /// <param name="targetGeneration">Expected object generation counter for task or thread targets, or 0 otherwise.</param>
        /// <param name="isDerivedGrant">Non-zero when the handle was derived via attenuation.</param>
        /// <param name="handle">Receives the packed 64-bit capability handle.</param>
        /// <param name="slotIndex">Receives the allocated zero-based slot index.</param>
        /// <returns>True when a free slot was found and populated.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static bool TryInsertSlot(
            CapabilitySlot* slots,
            int maxHandles,
            ref uint firstFreeSlot,
            ObjectKind kind,
            RightsMask rights,
            uint objectId,
            uint targetGeneration,
            byte isDerivedGrant,
            out ulong handle,
            out uint slotIndex)
        {
            handle = 0;
            slotIndex = 0;
            uint start = firstFreeSlot < (uint)maxHandles ? firstFreeSlot : (uint)maxHandles;
            for (uint i = start; i < (uint)maxHandles; i++)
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
                    slotIndex = i;
                    firstFreeSlot = i + 1u;
                    handle = HandleCodec.Pack(slots[i].Generation, rights, kind, i);
                    return true;
                }
            }
            firstFreeSlot = (uint)maxHandles;
            return false;
        }

        /// <summary>Allocates the first unused capability slot and packs a 64-bit generational capability handle.</summary>
        /// <param name="slots">Pointer to the task capability table.</param>
        /// <param name="maxHandles">Total number of slots in the table.</param>
        /// <param name="kind">Kernel object kind bound to the slot.</param>
        /// <param name="rights">Effective rights bitmask for the handle.</param>
        /// <param name="objectId">Kernel object identifier.</param>
        /// <param name="targetGeneration">Expected object generation counter for task or thread targets, or 0 otherwise.</param>
        /// <param name="isDerivedGrant">Non-zero when the handle was derived via attenuation.</param>
        /// <param name="handle">Receives the packed 64-bit capability handle.</param>
        /// <param name="slotIndex">Receives the allocated zero-based slot index.</param>
        /// <returns>True when a free slot was found and populated.</returns>
        internal static bool TryInsertSlot(
            CapabilitySlot* slots,
            int maxHandles,
            ObjectKind kind,
            RightsMask rights,
            uint objectId,
            uint targetGeneration,
            byte isDerivedGrant,
            out ulong handle,
            out uint slotIndex)
        {
            uint start = 0u;
            return TryInsertSlot(slots, maxHandles, ref start, kind, rights, objectId, targetGeneration, isDerivedGrant, out handle, out slotIndex);
        }

        /// <summary>Validates a packed 64-bit capability handle of any non-None object kind against a task slot table.</summary>
        /// <param name="slots">Pointer to the task capability table.</param>
        /// <param name="maxHandles">Total number of slots in the table.</param>
        /// <param name="handle">Packed 64-bit handle presented by Ring 3.</param>
        /// <param name="outSlot">Receives the matching <see cref="CapabilitySlot"/> pointer.</param>
        /// <returns>True when slot index, kind, generation, and rights match an occupied slot.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static bool TryResolveAnySlot(
            CapabilitySlot* slots,
            int maxHandles,
            ulong handle,
            out CapabilitySlot* outSlot)
        {
            outSlot = null;
            if (handle == 0)
            {
                return false;
            }
            uint slotIdx = HandleCodec.GetSlotIndex(handle);
            if (slotIdx >= (uint)maxHandles)
            {
                return false;
            }
            ObjectKind handleKind = HandleCodec.GetKind(handle);
            if (handleKind == ObjectKind.None)
            {
                return false;
            }
            CapabilitySlot* slot = slots + slotIdx;
            if (slot->Kind != handleKind ||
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
        /// <param name="slots">Pointer to the task capability table.</param>
        /// <param name="maxHandles">Total number of slots in the table.</param>
        /// <param name="handle">Packed 64-bit handle stored in an endpoint transfer ring.</param>
        /// <param name="outSlot">Receives the matching <see cref="CapabilitySlot"/> pointer.</param>
        /// <returns>True when slot index, kind, generation, and rights match an occupied slot.</returns>
        internal static bool TryResolveInFlightSlot(
            CapabilitySlot* slots,
            int maxHandles,
            ulong handle,
            out CapabilitySlot* outSlot)
        {
            outSlot = null;
            if (handle == 0)
            {
                return false;
            }
            uint slotIdx = HandleCodec.GetSlotIndex(handle);
            if (slotIdx >= (uint)maxHandles)
            {
                return false;
            }
            ObjectKind handleKind = HandleCodec.GetKind(handle);
            if (handleKind == ObjectKind.None)
            {
                return false;
            }
            CapabilitySlot* slot = slots + slotIdx;
            if (slot->Kind != handleKind ||
                slot->Generation != HandleCodec.GetGeneration(handle) ||
                slot->Rights != HandleCodec.GetRights(handle))
            {
                return false;
            }
            outSlot = slot;
            return true;
        }

        /// <summary>Validates a packed 64-bit capability handle expecting a specific <see cref="ObjectKind"/>.</summary>
        /// <param name="slots">Pointer to the task capability table.</param>
        /// <param name="maxHandles">Total number of slots in the table.</param>
        /// <param name="handle">Packed 64-bit handle presented by Ring 3.</param>
        /// <param name="expectedKind">Required object kind.</param>
        /// <param name="outSlot">Receives the matching <see cref="CapabilitySlot"/> pointer.</param>
        /// <returns>True when slot index, expected kind, generation, and rights match.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static bool TryResolveSlot(
            CapabilitySlot* slots,
            int maxHandles,
            ulong handle,
            ObjectKind expectedKind,
            out CapabilitySlot* outSlot)
        {
            if (!TryResolveAnySlot(slots, maxHandles, handle, out outSlot))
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

        /// <summary>Clears a capability slot and monotonically increments its generation counter (skipping 0).</summary>
        /// <param name="slots">Pointer to the task capability table.</param>
        /// <param name="maxHandles">Total number of slots in the table.</param>
        /// <param name="slotIndex">Zero-based slot index to clear.</param>
        internal static void ClearSlotAndBumpGeneration(CapabilitySlot* slots, int maxHandles, uint slotIndex)
        {
            if (slotIndex >= (uint)maxHandles)
            {
                return;
            }
            slots[slotIndex].Kind = ObjectKind.None;
            slots[slotIndex].Rights = RightsMask.None;
            slots[slotIndex].ObjectId = 0;
            slots[slotIndex].IsDerivedGrant = 0;
            slots[slotIndex].InFlightInbox = 0;
            slots[slotIndex].TargetGeneration = 0;
            slots[slotIndex].Generation++;
            if (slots[slotIndex].Generation == 0u)
            {
                slots[slotIndex].Generation = 1u;
            }
        }
    }
}
