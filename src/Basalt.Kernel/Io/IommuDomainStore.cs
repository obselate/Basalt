using System.Runtime.CompilerServices;
using Basalt.Kernel.Arch;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Sync;
using Basalt.Kernel.Tasks;

namespace Basalt.Kernel.Io
{
    /// <summary>Implements dual-target IOMMU device registry, capability leases, Calls 12..13 DMA and BAR mapping, and synchronous DMA teardown.</summary>
    internal static unsafe partial class IommuDomainStore
    {
        /// <summary>Dynamic boot-proportional capacity of PCIe endpoint devices tracked in kernel storage.</summary>
        internal static int MaxDevices;

        /// <summary>Number of 64-byte <see cref="DmaBindingEntry"/> slots packed into each demand-allocated 4 KB binding block page.</summary>
        private const uint BindingsPerBlock = 64u;

        /// <summary>Number of 4 KB binding block physical pointers stored per directory page (511 pointers plus 1 next-directory pointer).</summary>
        private const uint BlocksPerDirPage = 511u;

        /// <summary>Active hardware IOMMU backend kind (<see cref="IommuBackendKind.None"/> when absent).</summary>
        internal static IommuBackendKind BackendKind;

        /// <summary>True only when hardware DMA and interrupt remapping are active and default-deny enforced.</summary>
        internal static bool IsHardwareActive;

        /// <summary>True when hardware IOMMU page walks snoop CPU caches without requiring CLFLUSH.</summary>
        internal static bool IsPageWalkCoherent;

        /// <summary>True when all active hardware IOMMU units support 2 MB Second-Level Page Table superpage leaves.</summary>
        internal static bool SupportsSuperpage2M;

        /// <summary>Number of Second-Level Page Table levels (3 for 39-bit AGAW, 4 for 48-bit AGAW, 5 for 57-bit AGAW).</summary>
        internal static int SlptLevels;

        /// <summary>VT-d Context Entry AW field code (1 for 39-bit 3-level, 2 for 48-bit 4-level, 3 for 57-bit 5-level).</summary>
        internal static byte AgawCode;

        /// <summary>Exclusive maximum IOVA supported by the active IOMMU domain width.</summary>
        internal static ulong MaxIovaAddress;

        /// <summary>Count of discovered PCIe endpoints stored in the dynamic device table.</summary>
        internal static uint DeviceCount;

        /// <summary>Physical base address of the permanently carved <see cref="DeviceDescriptor"/> table.</summary>
        private static ulong _devicesPhys;

        /// <summary>Physical address of the head 4 KB binding block directory page.</summary>
        private static ulong _bindDirHeadPhys;

        /// <summary>Physical address of the tail 4 KB binding block directory page.</summary>
        private static ulong _bindDirTailPhys;

        /// <summary>Number of populated block pointers inside <see cref="_bindDirTailPhys"/> (0..511).</summary>
        private static uint _bindDirTailCount;

        /// <summary>Total number of demand-allocated 4 KB binding block pages currently owned by the binding pool.</summary>
        private static uint _bindBlockCount;

        /// <summary>One-based head ID of the global intrusive free list of <see cref="DmaBindingEntry"/> slots, or 0 when empty.</summary>
        private static uint _freeBindingHead;

        /// <summary>Exact count of currently active DMA bindings across all devices.</summary>
        private static uint _activeBindingCount;

        /// <summary>Binding state indicating a committed, hardware-confirmed DMA mapping.</summary>
        private const byte BindingStateBound = 0;

        /// <summary>Binding state indicating a DMA mapping whose IOTLB invalidation is executing outside locks.</summary>
        private const byte BindingStateBinding = 1;

        /// <summary>Binding state indicating an unmapped DMA entry whose IOTLB invalidation is executing outside locks.</summary>
        private const byte BindingStateUnbinding = 2;

        /// <summary>Monotonic non-zero sequence counter identifying in-flight detached IOTLB bind and unbind operations.</summary>
        private static uint _nextBindingOpSeq = 1u;

        /// <summary>Reserved Call 13 barIndex sentinel mapping a device's 4 KB PCIe ECAM config page read-only, uncacheable, and non-executable.</summary>
        internal const uint EcamConfigBarSelect = 0x8000_0000u;

        /// <summary>PhysicalAllocator initialization epoch for which IOMMU tables were carved.</summary>
        private static ulong _allocatedEpoch;

        /// <summary>Returns the next non-zero operation sequence number while holding TaskLock and VmoLock.</summary>
        /// <returns>Non-zero monotonic sequence counter.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static uint NextBindingOpSeqLocked()
        {
            uint seq = _nextBindingOpSeq++;
            if (seq == 0u)
            {
                seq = _nextBindingOpSeq++;
            }
            return seq;
        }

        /// <summary>Ensures boot-proportional device and IRQ event tables are carved for the active <see cref="PhysicalAllocator.InitEpoch"/>.</summary>
        private static void EnsureInitialized()
        {
            ulong epoch = PhysicalAllocator.InitEpoch;
            if (_allocatedEpoch == epoch && _devicesPhys != 0UL && _irqEventsPhys != 0UL)
            {
                return;
            }
            ulong ramMB = (PhysicalAllocator.TotalFrameCount + 255UL) >> 8;
            int devices = 64;
            if (ramMB >= 128UL)
            {
                devices = 256;
                while (devices < 4096 && (ulong)(devices * 4) <= ramMB)
                {
                    devices *= 2;
                }
            }
            int irqEvents = ramMB >= 8192UL ? 1024 : (ramMB >= 2048UL ? 512 : 256);

            ulong devPhys = PhysicalAllocator.CarvePermanentArenaBytes((ulong)(uint)devices * (ulong)sizeof(DeviceDescriptor));
            ulong irqPhys = PhysicalAllocator.CarvePermanentArenaBytes((ulong)(uint)irqEvents * (ulong)sizeof(IrqEventEntry));
            if (devPhys == 0UL || irqPhys == 0UL)
            {
                KernelPlatform.Panic("IommuDomainStore arena carve failed");
                return;
            }

            _devicesPhys = devPhys;
            _irqEventsPhys = irqPhys;
            MaxDevices = devices;
            MaxIrqEvents = irqEvents;
            _allocatedEpoch = epoch;
        }

        /// <summary>Returns a pointer to the <see cref="DeviceDescriptor"/> for one-based <paramref name="deviceId"/>.</summary>
        /// <param name="deviceId">One-based device identifier (1..MaxDevices).</param>
        /// <returns>Pointer to the descriptor, or null if out of range.</returns>
        internal static DeviceDescriptor* GetDevicePtr(uint deviceId)
        {
            if (deviceId == 0 || deviceId > (uint)MaxDevices || _devicesPhys == 0UL)
            {
                return null;
            }
            return ((DeviceDescriptor*)PhysicalAllocator.PhysToVirt(_devicesPhys)) + (deviceId - 1u);
        }

        /// <summary>Returns a pointer to the <see cref="DmaBindingEntry"/> for one-based <paramref name="bindingId"/>.</summary>
        /// <param name="bindingId">One-based binding identifier.</param>
        /// <returns>Pointer to the binding slot, or null if invalid.</returns>
        internal static DmaBindingEntry* GetBindingPtr(uint bindingId)
        {
            if (bindingId == 0u || _bindDirHeadPhys == 0UL)
            {
                return null;
            }
            uint zeroBased = bindingId - 1u;
            uint blockIdx = zeroBased >> 6;
            if (blockIdx >= _bindBlockCount)
            {
                return null;
            }
            uint slotIdx = zeroBased & 63u;
            ulong dirPhys = _bindDirHeadPhys;
            while (blockIdx >= BlocksPerDirPage)
            {
                ulong* dir = (ulong*)PhysicalAllocator.PhysToVirt(dirPhys);
                dirPhys = dir[BlocksPerDirPage];
                if (dirPhys == 0UL)
                {
                    return null;
                }
                blockIdx -= BlocksPerDirPage;
            }
            ulong blockPhys = ((ulong*)PhysicalAllocator.PhysToVirt(dirPhys))[blockIdx];
            if (blockPhys == 0UL)
            {
                return null;
            }
            return ((DmaBindingEntry*)PhysicalAllocator.PhysToVirt(blockPhys)) + slotIdx;
        }

        /// <summary>Allocates one <see cref="DmaBindingEntry"/> slot in O(1) time from the intrusive free list, demand-allocating 4 KB binding blocks as needed.</summary>
        /// <param name="outPtr">Receives a pointer to the allocated zeroed slot.</param>
        /// <returns>One-based binding ID, or 0 on out-of-memory.</returns>
        private static uint AllocBindingSlotLocked(out DmaBindingEntry* outPtr)
        {
            outPtr = null;
            if (_freeBindingHead != 0u)
            {
                uint id = _freeBindingHead;
                DmaBindingEntry* slot = GetBindingPtr(id);
                _freeBindingHead = slot->NextFreeOrDevId;
                slot->Active = 0u;
                slot->State = BindingStateBound;
                slot->OpSeq = 0u;
                slot->LeftId = 0u;
                slot->RightId = 0u;
                slot->ParentId = 0u;
                slot->Height = 0;
                slot->NextFreeOrDevId = 0u;
                slot->PrevOnDevId = 0u;
                outPtr = slot;
                return id;
            }

            ulong blockPhys = PhysicalAllocator.AllocZeroFrame4K();
            if (blockPhys == 0UL)
            {
                return 0u;
            }
            if (_bindDirTailPhys == 0UL || _bindDirTailCount >= BlocksPerDirPage)
            {
                ulong newDirPhys = PhysicalAllocator.AllocZeroFrame4K();
                if (newDirPhys == 0UL)
                {
                    PhysicalAllocator.FreeFrame4K(blockPhys);
                    return 0u;
                }
                if (_bindDirHeadPhys == 0UL)
                {
                    _bindDirHeadPhys = newDirPhys;
                }
                else
                {
                    ulong* oldTail = (ulong*)PhysicalAllocator.PhysToVirt(_bindDirTailPhys);
                    oldTail[BlocksPerDirPage] = newDirPhys;
                }
                _bindDirTailPhys = newDirPhys;
                _bindDirTailCount = 0u;
                AllocatedFrameCount++;
            }

            ulong* tailDir = (ulong*)PhysicalAllocator.PhysToVirt(_bindDirTailPhys);
            tailDir[_bindDirTailCount++] = blockPhys;
            uint blockIdx = _bindBlockCount++;
            AllocatedFrameCount++;

            uint baseId = (blockIdx << 6) + 1u;
            DmaBindingEntry* entries = (DmaBindingEntry*)PhysicalAllocator.PhysToVirt(blockPhys);
            for (uint s = BindingsPerBlock - 1u; s >= 1u; s--)
            {
                entries[s].NextFreeOrDevId = _freeBindingHead;
                _freeBindingHead = baseId + s;
            }
            outPtr = entries;
            return baseId;
        }

        /// <summary>Returns a binding slot to the global O(1) intrusive free list and releases all binding block and directory pages when the active binding count reaches zero.</summary>
        /// <param name="bindingId">One-based binding identifier.</param>
        /// <param name="b">Pointer to the binding slot.</param>
        private static void FreeBindingSlotLocked(uint bindingId, DmaBindingEntry* b)
        {
            bool wasActive = b->Active != 0u;
            b->Active = 0u;
            b->State = BindingStateBound;
            b->OpSeq = 0u;
            b->DeviceId = 0u;
            b->VmoId = 0u;
            b->TaskId = 0u;
            b->PageCount = 0u;
            b->IovaBase = 0UL;
            b->LeftId = 0u;
            b->RightId = 0u;
            b->ParentId = 0u;
            b->Height = 0;
            b->PrevOnDevId = 0u;
            b->NextFreeOrDevId = _freeBindingHead;
            _freeBindingHead = bindingId;
            if (wasActive && _activeBindingCount > 0u)
            {
                _activeBindingCount--;
            }
            if (_activeBindingCount == 0u && _bindDirHeadPhys != 0UL)
            {
                ReleaseAllBindingBlocksLocked(freeFrames: true, decrementAllocated: true);
            }
        }

        /// <summary>Releases all demand-allocated binding block and directory pages and resets pool pointers.</summary>
        /// <param name="freeFrames">True to return the 4 KB pages to <see cref="PhysicalAllocator"/>.</param>
        /// <param name="decrementAllocated">True to decrement <see cref="AllocatedFrameCount"/> for each freed page.</param>
        private static void ReleaseAllBindingBlocksLocked(bool freeFrames, bool decrementAllocated)
        {
            if (freeFrames && _bindDirHeadPhys != 0UL)
            {
                ulong dirPhys = _bindDirHeadPhys;
                while (dirPhys != 0UL)
                {
                    ulong* dir = (ulong*)PhysicalAllocator.PhysToVirt(dirPhys);
                    ulong nextDir = dir[BlocksPerDirPage];
                    uint limit = dirPhys == _bindDirTailPhys ? _bindDirTailCount : BlocksPerDirPage;
                    for (uint i = 0u; i < limit; i++)
                    {
                        if (dir[i] != 0UL)
                        {
                            PhysicalAllocator.FreeFrame4K(dir[i]);
                            if (decrementAllocated && AllocatedFrameCount > 0UL)
                            {
                                AllocatedFrameCount--;
                            }
                        }
                    }
                    PhysicalAllocator.FreeFrame4K(dirPhys);
                    if (decrementAllocated && AllocatedFrameCount > 0UL)
                    {
                        AllocatedFrameCount--;
                    }
                    dirPhys = nextDir;
                }
            }
            _bindDirHeadPhys = 0UL;
            _bindDirTailPhys = 0UL;
            _bindDirTailCount = 0u;
            _bindBlockCount = 0u;
            _freeBindingHead = 0u;
            _activeBindingCount = 0u;
        }

        /// <summary>Walks every demand-allocated binding directory and block page, marking each unique in <see cref="Audit.KernelAudit"/>.</summary>
        /// <param name="seenWords">Audit uniqueness bitmap words.</param>
        /// <param name="freeWords">Physical allocator free bitmap words.</param>
        /// <param name="usedWords">Active word count in the bitmaps.</param>
        /// <param name="violations">Violation counter incremented on collisions or invalid addresses.</param>
        /// <returns>Exact count of binding directory and block 4 KB pages visited.</returns>
        internal static ulong WalkBindingBlockUniqueFrames(
            ulong* seenWords,
            ulong* freeWords,
            int usedWords,
            ref ulong violations)
        {
            ulong count = 0UL;
            ulong dirPhys = _bindDirHeadPhys;
            while (dirPhys != 0UL)
            {
                MarkSlptFrameUnique(dirPhys, seenWords, freeWords, usedWords, ref violations);
                count++;
                ulong* dir = (ulong*)PhysicalAllocator.PhysToVirt(dirPhys);
                ulong nextDir = dir[BlocksPerDirPage];
                uint limit = dirPhys == _bindDirTailPhys ? _bindDirTailCount : BlocksPerDirPage;
                for (uint i = 0u; i < limit; i++)
                {
                    MarkSlptFrameUnique(dir[i], seenWords, freeWords, usedWords, ref violations);
                    count++;
                }
                dirPhys = nextDir;
            }
            return count;
        }

        /// <summary>Returns the AVL height of <paramref name="nodeId"/> (0 when null).</summary>
        /// <param name="nodeId">One-based binding ID, or 0.</param>
        /// <returns>Subtree height.</returns>
        private static int AvlHeight(uint nodeId)
        {
            return nodeId == 0u ? 0 : GetBindingPtr(nodeId)->Height;
        }

        /// <summary>Recomputes the cached AVL height of <paramref name="node"/> from its children.</summary>
        /// <param name="node">Target binding node.</param>
        private static void AvlUpdateHeight(DmaBindingEntry* node)
        {
            int hl = AvlHeight(node->LeftId);
            int hr = AvlHeight(node->RightId);
            node->Height = (hl > hr ? hl : hr) + 1;
        }

        /// <summary>Replaces child pointer <paramref name="oldChildId"/> with <paramref name="newChildId"/> in its parent or the device tree root.</summary>
        /// <param name="dev">Device owning the AVL tree.</param>
        /// <param name="parentId">Parent node ID, or 0 for root.</param>
        /// <param name="oldChildId">Previous child node ID.</param>
        /// <param name="newChildId">Replacement child node ID, or 0.</param>
        private static void AvlReplaceChild(DeviceDescriptor* dev, uint parentId, uint oldChildId, uint newChildId)
        {
            if (parentId == 0u)
            {
                dev->IovaTreeRoot = newChildId;
            }
            else
            {
                DmaBindingEntry* p = GetBindingPtr(parentId);
                if (p->LeftId == oldChildId)
                {
                    p->LeftId = newChildId;
                }
                else
                {
                    p->RightId = newChildId;
                }
            }
            if (newChildId != 0u)
            {
                GetBindingPtr(newChildId)->ParentId = parentId;
            }
        }

        /// <summary>Performs a left AVL rotation around <paramref name="xId"/>.</summary>
        /// <param name="dev">Device owning the AVL tree.</param>
        /// <param name="xId">Unbalanced node ID.</param>
        /// <returns>New subtree root ID.</returns>
        private static uint AvlRotateLeft(DeviceDescriptor* dev, uint xId)
        {
            DmaBindingEntry* x = GetBindingPtr(xId);
            uint yId = x->RightId;
            DmaBindingEntry* y = GetBindingPtr(yId);
            uint t2Id = y->LeftId;
            uint parentId = x->ParentId;

            y->LeftId = xId;
            x->RightId = t2Id;
            if (t2Id != 0u)
            {
                GetBindingPtr(t2Id)->ParentId = xId;
            }
            x->ParentId = yId;
            AvlReplaceChild(dev, parentId, xId, yId);
            AvlUpdateHeight(x);
            AvlUpdateHeight(y);
            return yId;
        }

        /// <summary>Performs a right AVL rotation around <paramref name="yId"/>.</summary>
        /// <param name="dev">Device owning the AVL tree.</param>
        /// <param name="yId">Unbalanced node ID.</param>
        /// <returns>New subtree root ID.</returns>
        private static uint AvlRotateRight(DeviceDescriptor* dev, uint yId)
        {
            DmaBindingEntry* y = GetBindingPtr(yId);
            uint xId = y->LeftId;
            DmaBindingEntry* x = GetBindingPtr(xId);
            uint t2Id = x->RightId;
            uint parentId = y->ParentId;

            x->RightId = yId;
            y->LeftId = t2Id;
            if (t2Id != 0u)
            {
                GetBindingPtr(t2Id)->ParentId = yId;
            }
            y->ParentId = xId;
            AvlReplaceChild(dev, parentId, yId, xId);
            AvlUpdateHeight(y);
            AvlUpdateHeight(x);
            return xId;
        }

        /// <summary>Walks upward from <paramref name="curId"/> restoring strict AVL height balance.</summary>
        /// <param name="dev">Device owning the AVL tree.</param>
        /// <param name="curId">Starting ancestor node ID.</param>
        private static void AvlRebalanceUp(DeviceDescriptor* dev, uint curId)
        {
            while (curId != 0u)
            {
                DmaBindingEntry* cur = GetBindingPtr(curId);
                AvlUpdateHeight(cur);
                int bal = AvlHeight(cur->LeftId) - AvlHeight(cur->RightId);
                if (bal > 1)
                {
                    DmaBindingEntry* left = GetBindingPtr(cur->LeftId);
                    if (AvlHeight(left->LeftId) < AvlHeight(left->RightId))
                    {
                        _ = AvlRotateLeft(dev, cur->LeftId);
                    }
                    curId = AvlRotateRight(dev, curId);
                }
                else if (bal < -1)
                {
                    DmaBindingEntry* right = GetBindingPtr(cur->RightId);
                    if (AvlHeight(right->RightId) < AvlHeight(right->LeftId))
                    {
                        _ = AvlRotateRight(dev, cur->RightId);
                    }
                    curId = AvlRotateLeft(dev, curId);
                }
                curId = GetBindingPtr(curId)->ParentId;
            }
        }

        /// <summary>Checks in O(log n) time whether [<paramref name="reqStart"/>, <paramref name="reqEnd"/>) overlaps any existing disjoint IOVA interval on <paramref name="dev"/>.</summary>
        /// <param name="dev">Target device descriptor.</param>
        /// <param name="reqStart">Requested starting IOVA.</param>
        /// <param name="reqEnd">Requested exclusive ending IOVA.</param>
        /// <returns>True when an overlapping binding exists.</returns>
        private static bool HasIovaOverlapLocked(DeviceDescriptor* dev, ulong reqStart, ulong reqEnd)
        {
            uint curId = dev->IovaTreeRoot;
            while (curId != 0u)
            {
                DmaBindingEntry* b = GetBindingPtr(curId);
                ulong bStart = b->IovaBase;
                ulong bEnd = bStart + ((ulong)b->PageCount * PageTables.Page4K);
                if (reqStart < bEnd && bStart < reqEnd)
                {
                    return true;
                }
                curId = reqEnd <= bStart ? b->LeftId : b->RightId;
            }
            return false;
        }

        /// <summary>Finds an active binding matching (<paramref name="dev"/>, <paramref name="iova"/>) in O(log n) time.</summary>
        /// <param name="dev">Target device descriptor.</param>
        /// <param name="iova">Exact starting IOVA.</param>
        /// <param name="outPtr">Receives pointer to the matched binding entry.</param>
        /// <returns>One-based binding ID, or 0 if not found.</returns>
        private static uint FindBindingByIovaLocked(DeviceDescriptor* dev, ulong iova, out DmaBindingEntry* outPtr)
        {
            outPtr = null;
            uint curId = dev->IovaTreeRoot;
            while (curId != 0u)
            {
                DmaBindingEntry* b = GetBindingPtr(curId);
                if (b->IovaBase == iova)
                {
                    outPtr = b;
                    return curId;
                }
                curId = iova < b->IovaBase ? b->LeftId : b->RightId;
            }
            return 0u;
        }

        /// <summary>Inserts a newly populated binding into both <paramref name="dev"/>'s AVL IOVA tree and per-device active linked list.</summary>
        /// <param name="dev">Target device descriptor.</param>
        /// <param name="nodeId">One-based binding ID.</param>
        /// <param name="node">Pointer to the populated binding slot.</param>
        private static void LinkBindingLocked(DeviceDescriptor* dev, uint nodeId, DmaBindingEntry* node)
        {
            node->LeftId = 0u;
            node->RightId = 0u;
            node->ParentId = 0u;
            node->Height = 1;
            if (dev->IovaTreeRoot == 0u)
            {
                dev->IovaTreeRoot = nodeId;
            }
            else
            {
                uint curId = dev->IovaTreeRoot;
                while (true)
                {
                    DmaBindingEntry* cur = GetBindingPtr(curId);
                    if (node->IovaBase < cur->IovaBase)
                    {
                        if (cur->LeftId == 0u)
                        {
                            cur->LeftId = nodeId;
                            node->ParentId = curId;
                            AvlRebalanceUp(dev, curId);
                            break;
                        }
                        curId = cur->LeftId;
                    }
                    else
                    {
                        if (cur->RightId == 0u)
                        {
                            cur->RightId = nodeId;
                            node->ParentId = curId;
                            AvlRebalanceUp(dev, curId);
                            break;
                        }
                        curId = cur->RightId;
                    }
                }
            }

            node->PrevOnDevId = 0u;
            node->NextFreeOrDevId = dev->FirstBindingId;
            if (dev->FirstBindingId != 0u)
            {
                GetBindingPtr(dev->FirstBindingId)->PrevOnDevId = nodeId;
            }
            dev->FirstBindingId = nodeId;
            dev->BoundVmoCount++;
            _activeBindingCount++;
        }

        /// <summary>Removes a binding from <paramref name="dev"/>'s AVL tree and per-device linked list and returns it to the free list.</summary>
        /// <param name="dev">Target device descriptor.</param>
        /// <param name="nodeId">One-based binding ID.</param>
        /// <param name="node">Pointer to the binding slot.</param>
        private static void UnlinkAndFreeBindingLocked(DeviceDescriptor* dev, uint nodeId, DmaBindingEntry* node)
        {
            if (node->LeftId != 0u && node->RightId != 0u)
            {
                uint succId = node->RightId;
                DmaBindingEntry* succ = GetBindingPtr(succId);
                while (succ->LeftId != 0u)
                {
                    succId = succ->LeftId;
                    succ = GetBindingPtr(succId);
                }

                uint origParent = node->ParentId;
                uint origLeft = node->LeftId;
                uint origRight = node->RightId;
                int origHeight = node->Height;

                if (succId == origRight)
                {
                    uint succRight = succ->RightId;
                    node->ParentId = succId;
                    node->LeftId = 0u;
                    node->RightId = succRight;
                    node->Height = succ->Height;
                    if (succRight != 0u)
                    {
                        GetBindingPtr(succRight)->ParentId = nodeId;
                    }
                    succ->LeftId = origLeft;
                    GetBindingPtr(origLeft)->ParentId = succId;
                    succ->RightId = nodeId;
                    succ->Height = origHeight;
                    AvlReplaceChild(dev, origParent, nodeId, succId);
                }
                else
                {
                    uint succParent = succ->ParentId;
                    uint succRight = succ->RightId;
                    succ->LeftId = origLeft;
                    GetBindingPtr(origLeft)->ParentId = succId;
                    succ->RightId = origRight;
                    GetBindingPtr(origRight)->ParentId = succId;
                    succ->Height = origHeight;
                    AvlReplaceChild(dev, origParent, nodeId, succId);

                    node->LeftId = 0u;
                    node->RightId = succRight;
                    node->ParentId = succParent;
                    GetBindingPtr(succParent)->LeftId = nodeId;
                    if (succRight != 0u)
                    {
                        GetBindingPtr(succRight)->ParentId = nodeId;
                    }
                }
            }

            uint childId = node->LeftId != 0u ? node->LeftId : node->RightId;
            uint rebStart = node->ParentId;
            AvlReplaceChild(dev, rebStart, nodeId, childId);
            if (rebStart != 0u)
            {
                AvlRebalanceUp(dev, rebStart);
            }

            if (node->PrevOnDevId != 0u)
            {
                GetBindingPtr(node->PrevOnDevId)->NextFreeOrDevId = node->NextFreeOrDevId;
            }
            else
            {
                dev->FirstBindingId = node->NextFreeOrDevId;
            }
            if (node->NextFreeOrDevId != 0u)
            {
                GetBindingPtr(node->NextFreeOrDevId)->PrevOnDevId = node->PrevOnDevId;
            }
            if (dev->BoundVmoCount > 0u)
            {
                dev->BoundVmoCount--;
            }
            FreeBindingSlotLocked(nodeId, node);
        }

        /// <summary>Resets all devices, bindings, IRQ events, and IOMMU hardware state for boot or host test initialization.</summary>
        internal static void ResetAllForTests()
        {
            bool sameEpoch = _allocatedEpoch == PhysicalAllocator.InitEpoch && _devicesPhys != 0UL;
            EnsureInitialized();

            ReleaseAllBindingBlocksLocked(freeFrames: sameEpoch, decrementAllocated: false);

            BackendKind = IommuBackendKind.None;
            IsHardwareActive = false;
            IsPageWalkCoherent = true;
            SupportsSuperpage2M = false;
            SlptLevels = 4;
            AgawCode = 2;
            MaxIovaAddress = 1UL << 48;
            DeviceCount = 0;

            byte* devBytes = (byte*)PhysicalAllocator.PhysToVirt(_devicesPhys);
            ulong devTotalBytes = (ulong)(uint)MaxDevices * (ulong)sizeof(DeviceDescriptor);
            for (ulong i = 0; i < devTotalBytes; i++)
            {
                devBytes[i] = 0;
            }
            for (uint id = 1u; id <= (uint)MaxDevices; id++)
            {
                DeviceDescriptor* dev = GetDevicePtr(id);
                dev->ObjectGeneration = 1u;
                dev->AuthorityGeneration = 1u;
                dev->DomainId = (ushort)id;
            }
            ResetIrqEventTable();
            ResetPageTableLedgers(freePermanentFrames: sameEpoch);
        }

        /// <summary>Updates PCIe Command flags via ECAM only when the desired Memory, BusMaster, or INTx state differs from cache.</summary>
        /// <param name="dev">Target device descriptor.</param>
        /// <param name="enableMemory">True to set PCI_COMMAND.MemorySpace.</param>
        /// <param name="enableBusMaster">True to set PCI_COMMAND.BusMaster.</param>
        /// <param name="disableIntx">True to set PCI_COMMAND.IntxDisable.</param>
        private static void SyncDeviceCommandFlagsLocked(DeviceDescriptor* dev, bool enableMemory, bool enableBusMaster, bool disableIntx)
        {
            if (dev->EcamPhys == 0)
            {
                return;
            }
            if (!enableBusMaster && dev->HasRmrr != 0 && dev->Quarantined == 0 && dev->PermanentlyQuarantined == 0)
            {
                enableBusMaster = true;
            }
            byte desiredCmd = (byte)(0x01 | (enableMemory ? 0x02 : 0) | (enableBusMaster ? 0x04 : 0) | (disableIntx ? 0x08 : 0));
            if ((dev->CachedCommandState & 0x0F) == desiredCmd)
            {
                return;
            }
            PciConfig.UpdateCommandFlags(
                dev->EcamPhys,
                ref dev->CachedPciCommand,
                (dev->CachedCommandState & 0x01) != 0,
                enableMemory,
                enableBusMaster,
                disableIntx);
            dev->CachedCommandState = (byte)((dev->CachedCommandState & 0xF0) | desiredCmd);
        }

        /// <summary>Updates PCIe MSI-X enable state via ECAM only when it differs from <see cref="DeviceDescriptor.CachedCommandState"/>.</summary>
        /// <param name="dev">Target device descriptor.</param>
        /// <param name="enable">True to enable MSI-X and mask legacy MSI, false to disable both.</param>
        private static void SyncDeviceMsixStateLocked(DeviceDescriptor* dev, bool enable)
        {
            if (dev->EcamPhys == 0)
            {
                return;
            }
            byte desiredMsix = (byte)(0x10 | (enable ? 0x20 : 0));
            if ((dev->CachedCommandState & 0x30) == desiredMsix)
            {
                return;
            }
            PciConfig.SetMsixState(dev->EcamPhys, dev->MsixCapOffset, dev->MsiCapOffset, enable);
            dev->CachedCommandState = (byte)((dev->CachedCommandState & 0xCF) | desiredMsix);
        }

        /// <summary>Clears all runtime task/VMO/IRQ bindings while preserving discovered hardware devices and boot IOMMU tables.</summary>
        internal static void ResetRuntimeBindings()
        {
            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                _nextBindingOpSeq = 1u;

                for (uint id = 1u; id <= MaxDevices; id++)
                {
                    DeviceDescriptor* dev = GetDevicePtr(id);
                    if (dev->Active == 0)
                    {
                        continue;
                    }
                    dev->CachedCommandState = 0;
                    if (dev->OwnerTaskId != 0 || dev->AuthorityTaskId != 0 || dev->SlptRootPhys != 0 || dev->BoundVmoCount != 0 || dev->Quarantined != 0)
                    {
                        ReleaseDeviceInternalLocked(TaskManager.GetTaskById(dev->OwnerTaskId), dev, quarantine: false, releaseAuthority: true);
                    }
                }

                for (uint q = 1u; q <= MaxIrqEvents; q++)
                {
                    IrqEventEntry* ev = GetIrqEventPtr(q);
                    if (ev->Active != 0)
                    {
                        DisableIrqEventLocked(ev);
                    }
                }

                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
            }
        }

        /// <summary>Activates the IOMMU capability layer with verified DMA and interrupt remapping parameters.</summary>
        /// <param name="kind">Active hardware backend kind (Intel VT-d, AMD-Vi, or ARM SMMUv3).</param>
        /// <param name="slptLevels">Number of SLPT page-table levels (3 for 39-bit, 4 for 48-bit, 5 for 57-bit).</param>
        /// <param name="agawCode">VT-d Context Entry AW code (1, 2, or 3).</param>
        /// <param name="coherent">True when hardware IOMMU page walks snoop CPU caches.</param>
        /// <param name="maxIovaOverride">Optional exclusive maximum IOVA ceiling when heterogeneous units mix widths, or 0 for default.</param>
        /// <param name="supportsSuperpage2M">True when every active IOMMU unit supports verified 2 MB SLPT superpage leaves.</param>
        internal static void ActivateHardware(
            IommuBackendKind kind,
            int slptLevels,
            byte agawCode,
            bool coherent,
            ulong maxIovaOverride = 0UL,
            bool supportsSuperpage2M = true)
        {
            BackendKind = (kind == IommuBackendKind.IntelVtd || kind == IommuBackendKind.AmdVi || kind == IommuBackendKind.ArmSmmuV3)
                ? kind
                : IommuBackendKind.None;
            IsHardwareActive = BackendKind != IommuBackendKind.None;
            IsPageWalkCoherent = coherent;
            SupportsSuperpage2M = IsHardwareActive && supportsSuperpage2M;
            SlptLevels = slptLevels == 3 ? 3 : (slptLevels == 5 ? 5 : 4);
            AgawCode = agawCode;
            MaxIovaAddress = maxIovaOverride != 0UL
                ? maxIovaOverride
                : (SlptLevels == 3 ? (1UL << 39) : (1UL << 48));
        }

        /// <summary>Registers a discovered PCIe endpoint descriptor and returns its one-based device identifier.</summary>
        /// <param name="desc">Populated endpoint descriptor.</param>
        /// <returns>One-based device identifier (1..64), or 0 if the device table is full.</returns>
        internal static uint RegisterDiscoveredDevice(in DeviceDescriptor desc)
        {
            for (uint id = 1u; id <= MaxDevices; id++)
            {
                DeviceDescriptor* slot = GetDevicePtr(id);
                if (slot->Active == 0)
                {
                    uint gen = slot->ObjectGeneration == 0 ? 1u : slot->ObjectGeneration;
                    uint authGen = slot->AuthorityGeneration == 0 ? 1u : slot->AuthorityGeneration;
                    *slot = desc;
                    slot->Active = 1u;
                    slot->DomainId = (ushort)id;
                    slot->ObjectGeneration = gen;
                    slot->AuthorityGeneration = authGen;
                    slot->OwnerTaskId = 0;
                    slot->HolderSlotIndex = 0;
                    slot->AuthorityTaskId = 0;
                    slot->AuthoritySlotIndex = 0;
                    slot->BoundVmoCount = 0;
                    slot->Quarantined = 0;
                    slot->PermanentlyQuarantined = 0;
                    slot->SlptRootPhys = 0;
                    slot->SlptFrameCount = 0;
                    slot->SlptQuotaGroupId = 0;
                    slot->RmrrSlptRootPhys = 0;
                    for (int b = 0; b < 6; b++)
                    {
                        slot->BarMappedVirt[b] = 0;
                        slot->BarMappedBytes[b] = 0;
                    }
                    slot->EcamMappedVirt = 0UL;
                    DeviceCount++;
                    return id;
                }
            }
            return 0;
        }

        /// <summary>Finds the first discovered PCIe endpoint matching PCI class, subclass, and programming interface.</summary>
        /// <param name="classCode">PCI base class code (such as 0x01 Mass Storage).</param>
        /// <param name="subclass">PCI subclass code (such as 0x08 NVM).</param>
        /// <param name="progIf">PCI programming interface (such as 0x02 NVMe).</param>
        /// <returns>One-based device identifier, or 0 if no matching endpoint was discovered.</returns>
        internal static uint FindDeviceByClass(byte classCode, byte subclass, byte progIf)
        {
            for (uint id = 1u; id <= MaxDevices; id++)
            {
                DeviceDescriptor* dev = GetDevicePtr(id);
                if (dev->Active == 0)
                {
                    continue;
                }
                byte c = (byte)(dev->ClassRev >> 24);
                byte s = (byte)((dev->ClassRev >> 16) & 0xFFu);
                byte p = (byte)((dev->ClassRev >> 8) & 0xFFu);
                if (c == classCode && s == subclass && p == progIf)
                {
                    return id;
                }
            }
            return 0;
        }

        /// <summary>Finds a discovered PCIe endpoint by segment and 16-bit Bus/Device/Function identifier.</summary>
        /// <param name="segment">PCI segment group number.</param>
        /// <param name="bdf">16-bit PCI Bus/Device/Function identifier.</param>
        /// <returns>One-based device identifier, or 0 if not found.</returns>
        internal static uint FindDeviceByBdf(ushort segment, ushort bdf)
        {
            for (uint id = 1u; id <= MaxDevices; id++)
            {
                DeviceDescriptor* dev = GetDevicePtr(id);
                if (dev->Active != 0 && dev->Segment == segment && dev->Bdf == bdf)
                {
                    return id;
                }
            }
            return 0;
        }

        /// <summary>Resolves the 16-bit PCI BDF of an AMD-Vi Event Log record, falling back to hardware DomainId matching when bus bits are omitted.</summary>
        /// <param name="segment">PCI segment group number of the reporting AMD-Vi unit.</param>
        /// <param name="eventCode">4-bit AMD-Vi event code from bits 63..60 of event word 0.</param>
        /// <param name="ev0">Low 64-bit word of the 128-bit AMD-Vi Event Log entry.</param>
        /// <returns>Resolved 16-bit PCI Bus/Device/Function identifier.</returns>
        internal static ushort ResolveAmdViFaultSourceBdf(ushort segment, byte eventCode, ulong ev0)
        {
            ushort sid = (ushort)(ev0 & 0xFFFFUL);
            if (FindDeviceByBdf(segment, sid) != 0u)
            {
                return sid;
            }
            if (eventCode == 2)
            {
                ushort evDomId = (ushort)((ev0 >> 32) & 0xFFFFUL);
                if (evDomId >= 1 && evDomId <= MaxDevices)
                {
                    DeviceDescriptor* domDev = GetDevicePtr(evDomId);
                    if (domDev != null &&
                        domDev->Active != 0 &&
                        domDev->Segment == segment &&
                        domDev->DomainId == evDomId &&
                        (domDev->Bdf & 0xFFu) == (sid & 0xFFu))
                    {
                        return domDev->Bdf;
                    }
                }
            }
            return sid;
        }

        /// <summary>Grants exclusive ownership of PCIe endpoint <paramref name="deviceId"/> into <paramref name="targetTask"/>.</summary>
        /// <param name="targetTask">Driver or supervisor task receiving the DeviceCap capability.</param>
        /// <param name="deviceId">One-based device identifier.</param>
        /// <param name="outDeviceHandle">Receives the packed 64-bit DeviceCap capability handle.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus GrantDeviceToTask(TaskControlBlock* targetTask, uint deviceId, out ulong outDeviceHandle)
        {
            outDeviceHandle = 0;
            if (targetTask == null || deviceId == 0 || deviceId > MaxDevices)
            {
                return KernelStatus.InvalidArgument;
            }

            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);

                DeviceDescriptor* dev = GetDevicePtr(deviceId);
                KernelStatus status;
                if (dev == null || dev->Active == 0)
                {
                    status = KernelStatus.InvalidHandle;
                }
                else if (dev->PermanentlyQuarantined != 0)
                {
                    status = KernelStatus.HardwareError;
                }
                else if (dev->AuthorityTaskId != 0 || dev->OwnerTaskId != 0)
                {
                    status = KernelStatus.Busy;
                }
                else
                {
                    dev->Quarantined = 0;
                    if (dev->AuthorityGeneration == 0u)
                    {
                        dev->AuthorityGeneration = 1u;
                    }
                    dev->ObjectGeneration = dev->AuthorityGeneration;
                    if (!TaskManager.TryInsertHandleWithTargetGenLocked(
                        targetTask,
                        ObjectKind.DeviceCap,
                        RightsMask.AllDeviceCap,
                        deviceId,
                        dev->AuthorityGeneration,
                        0,
                        incrementThreadRef: false,
                        out outDeviceHandle,
                        out uint slotIdx))
                    {
                        status = KernelStatus.OutOfMemory;
                    }
                    else
                    {
                        dev->AuthorityTaskId = targetTask->TaskId;
                        dev->AuthoritySlotIndex = slotIdx;
                        dev->OwnerTaskId = targetTask->TaskId;
                        dev->HolderSlotIndex = slotIdx;
                        status = KernelStatus.Ok;
                    }
                }

                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
                return status;
            }
        }

        /// <summary>Derives an exclusive revocable driver DeviceCap lease from a root DeviceCap authority handle (Call 2).</summary>
        /// <param name="caller">Supervisor task holding the root DeviceCap handle with <see cref="RightsMask.Grant"/>.</param>
        /// <param name="rootDeviceHandle">Non-derived root DeviceCap handle.</param>
        /// <param name="restrictedRights">Requested non-zero attenuated rights subset excluding <see cref="RightsMask.Grant"/>.</param>
        /// <param name="outLeaseHandle">Receives the derived DeviceCap lease handle on success.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, or an explicit negative error code.</returns>
        internal static KernelStatus GrantLease(
            TaskControlBlock* caller,
            ulong rootDeviceHandle,
            RightsMask restrictedRights,
            out ulong outLeaseHandle)
        {
            outLeaseHandle = 0;
            if (caller == null || restrictedRights == RightsMask.None)
            {
                return KernelStatus.InvalidArgument;
            }

            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                KernelStatus status = GrantLeaseLocked(caller, rootDeviceHandle, restrictedRights, out outLeaseHandle);
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
                return status;
            }
        }

        /// <summary>Derives an exclusive revocable driver DeviceCap lease while holding TaskLock and VmoLock.</summary>
        /// <param name="caller">Supervisor task holding the root DeviceCap.</param>
        /// <param name="rootDeviceHandle">Root DeviceCap handle.</param>
        /// <param name="restrictedRights">Attenuated rights bitmask for the lease.</param>
        /// <param name="outLeaseHandle">Receives the derived lease handle.</param>
        /// <returns><see cref="KernelStatus.Ok"/> or an explicit negative error code.</returns>
        private static KernelStatus GrantLeaseLocked(
            TaskControlBlock* caller,
            ulong rootDeviceHandle,
            RightsMask restrictedRights,
            out ulong outLeaseHandle)
        {
            outLeaseHandle = 0;
            if (!TaskManager.IsTaskAliveLocked(caller))
            {
                return KernelStatus.InvalidHandle;
            }
            if (!TaskManager.TryResolveHandleLocked(caller, rootDeviceHandle, ObjectKind.DeviceCap, out CapabilitySlot* sourceSlot))
            {
                return KernelStatus.InvalidHandle;
            }
            if (sourceSlot->IsDerivedGrant != 0 || (sourceSlot->Rights & RightsMask.Grant) == 0)
            {
                return KernelStatus.AccessDenied;
            }
            if (((byte)restrictedRights & ~(byte)sourceSlot->Rights) != 0 || (restrictedRights & RightsMask.Grant) != 0)
            {
                return KernelStatus.AccessDenied;
            }

            uint deviceId = sourceSlot->ObjectId;
            DeviceDescriptor* dev = GetDevicePtr(deviceId);
            if (dev == null ||
                dev->Active == 0 ||
                dev->AuthorityTaskId != caller->TaskId ||
                dev->AuthoritySlotIndex != HandleCodec.GetSlotIndex(rootDeviceHandle) ||
                dev->AuthorityGeneration != sourceSlot->TargetGeneration)
            {
                return KernelStatus.InvalidHandle;
            }
            if (dev->PermanentlyQuarantined != 0)
            {
                return KernelStatus.HardwareError;
            }

            bool ownerIsRootItself = dev->OwnerTaskId == caller->TaskId && dev->HolderSlotIndex == dev->AuthoritySlotIndex;
            if (dev->OwnerTaskId != 0 && !ownerIsRootItself)
            {
                return KernelStatus.Busy;
            }
            if (HasActiveDeviceBindingsLocked(dev, deviceId))
            {
                return KernelStatus.Busy;
            }

            uint nextLeaseGen = dev->ObjectGeneration + 1u;
            if (nextLeaseGen == 0u)
            {
                nextLeaseGen = 1u;
            }
            if (!TaskManager.TryInsertHandleWithTargetGenLocked(
                caller,
                ObjectKind.DeviceCap,
                restrictedRights,
                deviceId,
                nextLeaseGen,
                isDerivedGrant: 1,
                incrementThreadRef: false,
                out outLeaseHandle,
                out uint leaseSlotIdx))
            {
                return KernelStatus.OutOfMemory;
            }

            dev->ObjectGeneration = nextLeaseGen;
            dev->OwnerTaskId = caller->TaskId;
            dev->HolderSlotIndex = leaseSlotIdx;
            dev->Quarantined = 0;
            return KernelStatus.Ok;
        }

        /// <summary>Checks whether <paramref name="dev"/> currently holds any active DMA bindings, mapped BARs, or bound IRQ events.</summary>
        /// <param name="dev">Active device descriptor.</param>
        /// <param name="deviceId">One-based device identifier.</param>
        /// <returns>True when any hardware resource is still active on the device.</returns>
        private static bool HasActiveDeviceBindingsLocked(DeviceDescriptor* dev, uint deviceId)
        {
            if (dev->BoundVmoCount != 0 || dev->ActiveIrqCount != 0)
            {
                return true;
            }
            for (int b = 0; b < 6; b++)
            {
                if (dev->BarMappedVirt[b] != 0)
                {
                    return true;
                }
            }
            return dev->EcamMappedVirt != 0UL;
        }

        /// <summary>Validates that <paramref name="caller"/> holds active exclusive operational ownership of <paramref name="deviceCapHandle"/>.</summary>
        /// <param name="caller">Task invoking a device operation.</param>
        /// <param name="deviceCapHandle">Presented DeviceCap handle.</param>
        /// <param name="requiredRight">Required permission bit.</param>
        /// <param name="outDevSlot">Receives the validated capability slot.</param>
        /// <param name="outDev">Receives the validated device descriptor.</param>
        /// <returns><see cref="KernelStatus.Ok"/> when authorized, or an explicit negative error code.</returns>
        private static KernelStatus ResolveActiveDeviceOwnerLocked(
            TaskControlBlock* caller,
            ulong deviceCapHandle,
            RightsMask requiredRight,
            out CapabilitySlot* outDevSlot,
            out DeviceDescriptor* outDev)
        {
            outDevSlot = null;
            outDev = null;
            if (!TaskManager.IsTaskAliveLocked(caller))
            {
                return KernelStatus.InvalidHandle;
            }
            if (!TaskManager.TryResolveHandleLocked(caller, deviceCapHandle, ObjectKind.DeviceCap, out CapabilitySlot* devSlot))
            {
                return KernelStatus.InvalidHandle;
            }
            if ((devSlot->Rights & requiredRight) != requiredRight)
            {
                return KernelStatus.AccessDenied;
            }
            DeviceDescriptor* dev = GetDevicePtr(devSlot->ObjectId);
            if (dev == null || dev->Active == 0)
            {
                return KernelStatus.InvalidHandle;
            }
            uint slotIdx = HandleCodec.GetSlotIndex(deviceCapHandle);
            if (devSlot->IsDerivedGrant == 0)
            {
                if (dev->AuthorityTaskId != caller->TaskId ||
                    dev->AuthoritySlotIndex != slotIdx ||
                    dev->AuthorityGeneration != devSlot->TargetGeneration)
                {
                    return KernelStatus.InvalidHandle;
                }
                if (dev->PermanentlyQuarantined != 0)
                {
                    return KernelStatus.HardwareError;
                }
                if (dev->OwnerTaskId != 0 && !(dev->OwnerTaskId == caller->TaskId && dev->HolderSlotIndex == slotIdx))
                {
                    return KernelStatus.Busy;
                }
                if (dev->OwnerTaskId == 0)
                {
                    dev->OwnerTaskId = caller->TaskId;
                    dev->HolderSlotIndex = slotIdx;
                    dev->ObjectGeneration = dev->AuthorityGeneration;
                }
            }
            else
            {
                if (dev->OwnerTaskId != caller->TaskId ||
                    dev->HolderSlotIndex != slotIdx ||
                    dev->ObjectGeneration != devSlot->TargetGeneration)
                {
                    return KernelStatus.InvalidHandle;
                }
                if (dev->PermanentlyQuarantined != 0)
                {
                    return KernelStatus.HardwareError;
                }
            }
            if (dev->Quarantined != 0)
            {
                return KernelStatus.Revoked;
            }
            outDevSlot = devSlot;
            outDev = dev;
            return KernelStatus.Ok;
        }

        /// <summary>Returns the current object generation counter for <paramref name="deviceId"/> while holding TaskLock.</summary>
        /// <param name="deviceId">One-based device identifier.</param>
        /// <returns>Current generation counter, or 0 if invalid.</returns>
        internal static uint GetDeviceGenerationLocked(uint deviceId)
        {
            DeviceDescriptor* dev = GetDevicePtr(deviceId);
            return dev != null && dev->Active != 0 ? dev->ObjectGeneration : 0u;
        }

        /// <summary>Executes a detached hardware IOMMU IOTLB invalidation strictly outside TaskLock and VmoLock.</summary>
        /// <param name="op">Captured hardware invalidation parameters.</param>
        /// <returns>True once hardware confirmed completion.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static bool ExecutePendingIotlbOp(in PendingIotlbOp op)
        {
            return op.FullDomainFlush != 0
                ? KernelPlatform.IommuSyncIotlb(op.UnitIndex, op.DomainId)
                : KernelPlatform.IommuSyncIotlbRange(op.UnitIndex, op.DomainId, op.Iova, op.PageCount, wasPresent: op.IsBind == 0);
        }

        /// <summary>Maps or unmaps a VMO in a device's IOMMU domain, executing steady-state IOTLB flushes outside TaskLock and VmoLock (Call 12).</summary>
        /// <param name="caller">Task invoking IommuBindVmo.</param>
        /// <param name="deviceCapHandle">Exclusive DeviceCap handle with Map rights.</param>
        /// <param name="vmoHandle">VMO capability handle with Map and matching Read/Write rights.</param>
        /// <param name="iova">4 KB-aligned non-zero target I/O virtual address.</param>
        /// <param name="rights">Requested hardware DMA Read/Write permissions, or <see cref="DmaRights.None"/> to unbind.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, <see cref="KernelStatus.IommuRequired"/> when no IOMMU is active, or another error code.</returns>
        internal static KernelStatus BindVmo(
            TaskControlBlock* caller,
            ulong deviceCapHandle,
            ulong vmoHandle,
            ulong iova,
            DmaRights rights)
        {
            if (!IsHardwareActive)
            {
                return KernelStatus.IommuRequired;
            }
            if (caller == null ||
                (rights & ~DmaRights.ReadWrite) != 0 ||
                iova < PageTables.Page4K ||
                (iova & (PageTables.Page4K - 1UL)) != 0 ||
                iova >= MaxIovaAddress)
            {
                return KernelStatus.InvalidArgument;
            }

            PendingIotlbOp pendingOp = default;
            KernelStatus status;
            bool needsFlush;

            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                needsFlush = rights == DmaRights.None
                    ? TryBeginUnbindLocked(caller, deviceCapHandle, vmoHandle, iova, allowLeafReclaim: true, out pendingOp, out status)
                    : TryBeginBindLocked(caller, deviceCapHandle, vmoHandle, iova, rights, out pendingOp, out status);
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
            }

            if (!needsFlush)
            {
                return status;
            }

            bool synced = ExecutePendingIotlbOp(in pendingOp);

            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                status = pendingOp.IsBind != 0
                    ? CompleteBindLocked(in pendingOp, synced)
                    : CompleteUnbindLocked(in pendingOp, synced);
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
            }
            return status;
        }

        /// <summary>Phase 1 of selective DMA unbind under TaskLock and VmoLock: unmaps SLPT entries and transitions the binding to Unbinding for an out-of-lock IOTLB flush.</summary>
        /// <param name="caller">Calling task.</param>
        /// <param name="deviceCapHandle">Active DeviceCap handle with Map rights.</param>
        /// <param name="vmoHandle">VMO capability handle previously bound at <paramref name="iova"/>.</param>
        /// <param name="iova">4 KB-aligned IOVA base address of the binding to remove.</param>
        /// <param name="allowLeafReclaim">True on slow path to run synchronous SLPT leaf reclaim when frame count exceeds 64, or false on fast path to signal slow fallback.</param>
        /// <param name="pendingOp">Receives out-of-lock IOTLB flush parameters when returning true.</param>
        /// <param name="immediateStatus">Receives final status when returning false (or <see cref="KernelStatus.Ok"/> when <paramref name="allowLeafReclaim"/> is false and slow fallback is required).</param>
        /// <returns>True when the caller must release locks, run <see cref="ExecutePendingIotlbOp"/>, and call <see cref="CompleteUnbindLocked"/>.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static bool TryBeginUnbindLocked(
            TaskControlBlock* caller,
            ulong deviceCapHandle,
            ulong vmoHandle,
            ulong iova,
            bool allowLeafReclaim,
            out PendingIotlbOp pendingOp,
            out KernelStatus immediateStatus)
        {
            pendingOp = default;
            KernelStatus devSt = ResolveActiveDeviceOwnerLocked(caller, deviceCapHandle, RightsMask.Map, out CapabilitySlot* devSlot, out DeviceDescriptor* dev);
            if (devSt != KernelStatus.Ok)
            {
                immediateStatus = devSt;
                return false;
            }
            if (!TaskManager.TryResolveHandleLocked(caller, vmoHandle, ObjectKind.Vmo, out CapabilitySlot* vmoSlot))
            {
                immediateStatus = KernelStatus.InvalidHandle;
                return false;
            }
            if ((vmoSlot->Rights & RightsMask.Map) == 0)
            {
                immediateStatus = KernelStatus.AccessDenied;
                return false;
            }

            uint vmoId = vmoSlot->ObjectId;
            if (!VmoStore.IsVmoActive(vmoId))
            {
                immediateStatus = KernelStatus.InvalidHandle;
                return false;
            }

            uint matchId = FindBindingByIovaLocked(dev, iova, out DmaBindingEntry* match);
            if (matchId == 0u || match == null || match->VmoId != vmoId)
            {
                immediateStatus = KernelStatus.InvalidArgument;
                return false;
            }
            if (match->State != BindingStateBound)
            {
                immediateStatus = KernelStatus.Busy;
                return false;
            }
            if (vmoSlot->IsDerivedGrant != 0 && match->IsDerivedGrant == 0)
            {
                immediateStatus = KernelStatus.AccessDenied;
                return false;
            }

            uint unbindPages = match->PageCount;
            if (dev->SlptRootPhys != 0 && dev->SlptFrameCount > 64u)
            {
                immediateStatus = allowLeafReclaim
                    ? FinishUnbindWithLeafReclaimLocked(dev, matchId, match, vmoId, iova, unbindPages)
                    : KernelStatus.Ok;
                return false;
            }

            bool touched2M = false;
            if (dev->SlptRootPhys != 0)
            {
                UnmapSlptRange(dev->SlptRootPhys, iova, unbindPages, &dev->SlptFrameCount, dev->SlptQuotaGroupId, out touched2M);
            }
            uint seq = NextBindingOpSeqLocked();
            match->State = BindingStateUnbinding;
            match->OpSeq = seq;

            pendingOp.UnitIndex = dev->UnitIndex;
            pendingOp.FullDomainFlush = touched2M ? (byte)1 : (byte)0;
            pendingOp.IsBind = 0;
            pendingOp.DomainId = dev->DomainId;
            pendingOp.Iova = iova;
            pendingOp.PageCount = unbindPages;
            pendingOp.DeviceId = devSlot->ObjectId;
            pendingOp.DeviceGen = dev->ObjectGeneration;
            pendingOp.BindingId = matchId;
            pendingOp.OpSeq = seq;
            pendingOp.VmoId = vmoId;
            immediateStatus = KernelStatus.Ok;
            return true;
        }

        /// <summary>Phase 3 of selective DMA unbind under TaskLock and VmoLock: retires the binding after out-of-lock IOTLB flush completion or quarantines on failure.</summary>
        /// <param name="op">Pending operation descriptor returned by <see cref="TryBeginUnbindLocked"/>.</param>
        /// <param name="synced">True when <see cref="ExecutePendingIotlbOp"/> succeeded.</param>
        /// <returns><see cref="KernelStatus.Ok"/> or <see cref="KernelStatus.HardwareError"/>.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static KernelStatus CompleteUnbindLocked(in PendingIotlbOp op, bool synced)
        {
            DeviceDescriptor* dev = GetDevicePtr(op.DeviceId);
            DmaBindingEntry* b = GetBindingPtr(op.BindingId);
            if (b != null &&
                b->Active != 0 &&
                b->State == BindingStateUnbinding &&
                b->OpSeq == op.OpSeq &&
                b->DeviceId == op.DeviceId &&
                dev != null &&
                dev->Active != 0)
            {
                UnlinkAndFreeBindingLocked(dev, op.BindingId, b);
                VmoStore.OnDmaUnboundLocked(op.VmoId);
                if (!synced)
                {
                    QuarantineDeviceOnUnbindSyncFailureLocked(dev, op.VmoId);
                    return KernelStatus.HardwareError;
                }
                return KernelStatus.Ok;
            }
            if (!synced && dev != null && dev->Active != 0 && dev->ObjectGeneration == op.DeviceGen)
            {
                QuarantineDeviceOnUnbindSyncFailureLocked(dev, op.VmoId);
                return KernelStatus.HardwareError;
            }
            return KernelStatus.Ok;
        }

        /// <summary>Unmaps SLPT entries, reclaims empty leaf tables when frame usage exceeds 64 frames, and flushes the hardware IOTLB synchronously.</summary>
        /// <param name="dev">Active device descriptor owning the SLPT.</param>
        /// <param name="matchId">One-based ID of the matched active DMA binding entry.</param>
        /// <param name="match">Matched active DMA binding entry to clear.</param>
        /// <param name="vmoId">Target VMO identifier.</param>
        /// <param name="iova">4 KB-aligned starting IOVA.</param>
        /// <param name="unbindPages">Number of 4 KB pages to unmap.</param>
        /// <returns><see cref="KernelStatus.Ok"/> or <see cref="KernelStatus.HardwareError"/> on IOTLB timeout.</returns>
        [MethodImpl(MethodImplOptions.NoInlining)]
        private static KernelStatus FinishUnbindWithLeafReclaimLocked(
            DeviceDescriptor* dev,
            uint matchId,
            DmaBindingEntry* match,
            uint vmoId,
            ulong iova,
            uint unbindPages)
        {
            ulong* unlinkedSlpt = stackalloc ulong[16];
            UnmapSlptRange(dev->SlptRootPhys, iova, unbindPages, &dev->SlptFrameCount, dev->SlptQuotaGroupId, out bool touched2M);
            uint unlinkedSlptCount = UnlinkEmptySlptLeafTablesInRange(
                dev->SlptRootPhys,
                iova,
                unbindPages,
                &dev->SlptFrameCount,
                unlinkedSlpt,
                16u);
            UnlinkAndFreeBindingLocked(dev, matchId, match);
            VmoStore.OnDmaUnboundLocked(vmoId);

            bool synced = (touched2M || unlinkedSlptCount > 0u)
                ? KernelPlatform.IommuSyncIotlb(dev->UnitIndex, dev->DomainId)
                : KernelPlatform.IommuSyncIotlbRange(dev->UnitIndex, dev->DomainId, iova, unbindPages, wasPresent: true);
            if (!synced)
            {
                for (uint f = 0; f < unlinkedSlptCount; f++)
                {
                    QuarantineFrameInternal(unlinkedSlpt[f], alreadyCountedInAllocated: true);
                    TaskQuotaStore.RecordQuarantinedFramesLocked(dev->SlptQuotaGroupId, 1UL);
                }
                QuarantineDeviceOnUnbindSyncFailureLocked(dev, vmoId);
                return KernelStatus.HardwareError;
            }
            for (uint f = 0; f < unlinkedSlptCount; f++)
            {
                FreeSlptFrame(unlinkedSlpt[f], dev->SlptQuotaGroupId);
            }
            return KernelStatus.Ok;
        }

        /// <summary>Quarantines a device and its remaining SLPT state when synchronous hardware IOTLB invalidation times out during unbind.</summary>
        /// <param name="dev">Device descriptor that failed IOTLB invalidation.</param>
        /// <param name="vmoId">VMO identifier whose DMA unbind could not be hardware-confirmed.</param>
        [MethodImpl(MethodImplOptions.NoInlining)]
        private static void QuarantineDeviceOnUnbindSyncFailureLocked(DeviceDescriptor* dev, uint vmoId)
        {
            VmoStore.MarkUnconfirmedDmaLocked(vmoId);
            SyncDeviceCommandFlagsLocked(dev, enableMemory: true, enableBusMaster: false, disableIntx: true);
            SyncDeviceMsixStateLocked(dev, enable: false);
            if (dev->BoundVmoCount == 0 && dev->SlptRootPhys != 0)
            {
                uint slptQg = dev->SlptQuotaGroupId;
                QuarantineSlptTree(dev->SlptRootPhys, SlptLevels, slptQg);
                dev->SlptRootPhys = 0;
                dev->SlptFrameCount = 0;
                dev->SlptQuotaGroupId = 0;
                TaskQuotaStore.ReleaseReferenceLocked(slptQg);
            }
            dev->Quarantined = 1u;
            dev->PermanentlyQuarantined = 1u;
        }

        /// <summary>Phase 1 of DMA bind under TaskLock and VmoLock: maps SLPT entries and detaches steady-state IOTLB invalidations while keeping first-time domain root programming synchronous.</summary>
        /// <param name="caller">Calling task.</param>
        /// <param name="deviceCapHandle">Device capability handle.</param>
        /// <param name="vmoHandle">VMO capability handle.</param>
        /// <param name="iova">Validated 4 KB-aligned IOVA.</param>
        /// <param name="rights">Validated DMA rights.</param>
        /// <param name="pendingOp">Receives out-of-lock IOTLB flush parameters when returning true.</param>
        /// <param name="immediateStatus">Receives final status when returning false.</param>
        /// <returns>True when the caller must release locks, run <see cref="ExecutePendingIotlbOp"/>, and call <see cref="CompleteBindLocked"/>.</returns>
        private static bool TryBeginBindLocked(
            TaskControlBlock* caller,
            ulong deviceCapHandle,
            ulong vmoHandle,
            ulong iova,
            DmaRights rights,
            out PendingIotlbOp pendingOp,
            out KernelStatus immediateStatus)
        {
            pendingOp = default;
            KernelStatus devSt = ResolveActiveDeviceOwnerLocked(caller, deviceCapHandle, RightsMask.Map, out CapabilitySlot* devSlot, out DeviceDescriptor* dev);
            if (devSt != KernelStatus.Ok)
            {
                immediateStatus = devSt;
                return false;
            }

            if (!TaskManager.TryResolveHandleLocked(caller, vmoHandle, ObjectKind.Vmo, out CapabilitySlot* vmoSlot))
            {
                immediateStatus = KernelStatus.InvalidHandle;
                return false;
            }
            if ((vmoSlot->Rights & RightsMask.Map) == 0)
            {
                immediateStatus = KernelStatus.AccessDenied;
                return false;
            }
            if ((rights & DmaRights.Read) != 0 && (vmoSlot->Rights & RightsMask.Read) == 0)
            {
                immediateStatus = KernelStatus.AccessDenied;
                return false;
            }
            if ((rights & DmaRights.Write) != 0 && (vmoSlot->Rights & RightsMask.Write) == 0)
            {
                immediateStatus = KernelStatus.AccessDenied;
                return false;
            }

            uint vmoId = vmoSlot->ObjectId;
            if (!VmoStore.IsVmoActive(vmoId))
            {
                immediateStatus = KernelStatus.InvalidHandle;
                return false;
            }
            VmoObject* vmo = VmoStore.GetVmoPtr(vmoId);
            if (vmo->MmioPhysBase != 0UL)
            {
                immediateStatus = KernelStatus.AccessDenied;
                return false;
            }
            if (vmo->Revoked != 0 && vmoSlot->IsDerivedGrant != 0)
            {
                immediateStatus = KernelStatus.Revoked;
                return false;
            }
            if (vmo->ByteSize == 0 || vmo->ByteSize > MaxIovaAddress - iova)
            {
                immediateStatus = KernelStatus.InvalidArgument;
                return false;
            }

            ulong reqEnd = iova + vmo->ByteSize;
            const ulong X86MsiWindowStart = 0xFEE0_0000UL;
            const ulong X86MsiWindowEnd = 0xFEF0_0000UL;
            const ulong AmdHtMsiWindowStart = 0x00FD_0000_0000UL;
            const ulong AmdHtMsiWindowEnd = 0x0100_0000_0000UL;
            if ((iova < X86MsiWindowEnd && reqEnd > X86MsiWindowStart) ||
                (iova < AmdHtMsiWindowEnd && reqEnd > AmdHtMsiWindowStart))
            {
                immediateStatus = KernelStatus.InvalidArgument;
                return false;
            }
            if (dev->HasRmrr != 0 && AcpiIommu.DoesIovaOverlapRmrr(dev->Segment, dev->Bdf, iova, reqEnd))
            {
                immediateStatus = KernelStatus.Busy;
                return false;
            }
            if (HasIovaOverlapLocked(dev, iova, reqEnd))
            {
                immediateStatus = KernelStatus.Busy;
                return false;
            }
            uint freeBindId = AllocBindingSlotLocked(out DmaBindingEntry* binding);
            if (freeBindId == 0u || binding == null)
            {
                immediateStatus = KernelStatus.OutOfMemory;
                return false;
            }

            if (dev->SlptRootPhys != 0 && dev->BoundVmoCount == 0 && dev->SlptQuotaGroupId != caller->QuotaGroupId)
            {
                ulong warmFrames = 1UL + dev->SlptFrameCount;
                uint newQg = caller->QuotaGroupId;
                uint oldQg = dev->SlptQuotaGroupId;
                if (newQg != 0u)
                {
                    if (!TaskQuotaStore.AddReferenceLocked(newQg))
                    {
                        FreeBindingSlotLocked(freeBindId, binding);
                        immediateStatus = KernelStatus.OutOfMemory;
                        return false;
                    }
                    if (!TaskQuotaStore.TryChargeFramesLocked(newQg, warmFrames))
                    {
                        TaskQuotaStore.ReleaseReferenceLocked(newQg);
                        FreeBindingSlotLocked(freeBindId, binding);
                        immediateStatus = KernelStatus.OutOfMemory;
                        return false;
                    }
                }
                if (oldQg != 0u)
                {
                    TaskQuotaStore.RefundFramesLocked(oldQg, warmFrames);
                    TaskQuotaStore.ReleaseReferenceLocked(oldQg);
                }
                dev->SlptQuotaGroupId = newQg;
            }

            bool createdRoot = false;
            if (dev->SlptRootPhys == 0)
            {
                uint slptQg = caller->QuotaGroupId;
                if (!TaskQuotaStore.AddReferenceLocked(slptQg))
                {
                    FreeBindingSlotLocked(freeBindId, binding);
                    immediateStatus = KernelStatus.OutOfMemory;
                    return false;
                }
                ulong rootPhys = AllocSlptFrame(slptQg);
                if (rootPhys == 0)
                {
                    TaskQuotaStore.ReleaseReferenceLocked(slptQg);
                    FreeBindingSlotLocked(freeBindId, binding);
                    immediateStatus = KernelStatus.OutOfMemory;
                    return false;
                }
                dev->SlptRootPhys = rootPhys;
                dev->SlptFrameCount = 0u;
                dev->SlptQuotaGroupId = slptQg;
                if (dev->HasRmrr != 0 && !SeedActiveSlptRmrrMappings(dev, rootPhys, slptQg))
                {
                    DestroySlptTree(rootPhys, SlptLevels, slptQg);
                    dev->SlptRootPhys = 0;
                    dev->SlptFrameCount = 0u;
                    dev->SlptQuotaGroupId = 0u;
                    TaskQuotaStore.ReleaseReferenceLocked(slptQg);
                    FreeBindingSlotLocked(freeBindId, binding);
                    immediateStatus = KernelStatus.OutOfMemory;
                    return false;
                }
                createdRoot = true;
            }

            uint p = 0u;
            while (p < vmo->PageCount)
            {
                ulong pageIova = iova + ((ulong)p * PageTables.Page4K);
                if (SupportsSuperpage2M &&
                    (pageIova & (PageTables.Page2M - 1UL)) == 0UL &&
                    (vmo->PageCount - p) >= 512u &&
                    TryVerifyContiguous2MRun(vmo, p, out ulong basePhys2M) &&
                    MapSlpt2M(dev->SlptRootPhys, pageIova, basePhys2M, rights, &dev->SlptFrameCount, quotaGroupId: dev->SlptQuotaGroupId))
                {
                    p += 512u;
                    continue;
                }

                ulong framePhys = VmoStore.GetBackingFramePhys(vmo, p);
                if (!MapSlpt4K(dev->SlptRootPhys, pageIova, framePhys, rights, &dev->SlptFrameCount, isDeviceMmio: false, quotaGroupId: dev->SlptQuotaGroupId))
                {
                    if (p > 0u)
                    {
                        UnmapSlptRange(dev->SlptRootPhys, iova, p, &dev->SlptFrameCount, dev->SlptQuotaGroupId, out _);
                    }
                    if (createdRoot)
                    {
                        uint slptQg = dev->SlptQuotaGroupId;
                        DestroySlptTree(dev->SlptRootPhys, SlptLevels, slptQg);
                        dev->SlptRootPhys = 0;
                        dev->SlptFrameCount = 0u;
                        dev->SlptQuotaGroupId = 0u;
                        TaskQuotaStore.ReleaseReferenceLocked(slptQg);
                    }
                    FreeBindingSlotLocked(freeBindId, binding);
                    immediateStatus = KernelStatus.OutOfMemory;
                    return false;
                }
                p++;
            }

            binding->Active = 1u;
            binding->DeviceId = devSlot->ObjectId;
            binding->VmoId = vmoId;
            binding->TaskId = caller->TaskId;
            binding->PageCount = vmo->PageCount;
            binding->Rights = rights;
            binding->IsDerivedGrant = vmoSlot->IsDerivedGrant;
            binding->IovaBase = iova;
            if (createdRoot)
            {
                binding->State = BindingStateBound;
                binding->OpSeq = 0u;
                LinkBindingLocked(dev, freeBindId, binding);
                VmoStore.OnDmaBoundLocked(vmoId);

                bool syncOk = KernelPlatform.IommuSyncDomain(dev->UnitIndex, dev->Bdf, dev->DomainId, dev->SlptRootPhys, AgawCode, present: true);
                if (!syncOk)
                {
                    VmoStore.MarkUnconfirmedDmaLocked(vmoId);
                    SyncDeviceCommandFlagsLocked(dev, enableMemory: true, enableBusMaster: false, disableIntx: true);
                    SyncDeviceMsixStateLocked(dev, enable: false);
                    UnmapSlptRange(dev->SlptRootPhys, iova, vmo->PageCount, &dev->SlptFrameCount, dev->SlptQuotaGroupId, out _);
                    UnlinkAndFreeBindingLocked(dev, freeBindId, binding);
                    VmoStore.OnDmaUnboundLocked(vmoId);
                    if (dev->SlptRootPhys != 0)
                    {
                        uint slptQg = dev->SlptQuotaGroupId;
                        QuarantineSlptTree(dev->SlptRootPhys, SlptLevels, slptQg);
                        dev->SlptRootPhys = 0;
                        dev->SlptFrameCount = 0u;
                        dev->SlptQuotaGroupId = 0u;
                        TaskQuotaStore.ReleaseReferenceLocked(slptQg);
                    }
                    dev->Quarantined = 1u;
                    dev->PermanentlyQuarantined = 1u;
                    immediateStatus = KernelStatus.HardwareError;
                    return false;
                }
                SyncDeviceCommandFlagsLocked(dev, enableMemory: true, enableBusMaster: true, disableIntx: true);
                immediateStatus = KernelStatus.Ok;
                return false;
            }

            uint seq = NextBindingOpSeqLocked();
            binding->State = BindingStateBinding;
            binding->OpSeq = seq;
            LinkBindingLocked(dev, freeBindId, binding);
            VmoStore.OnDmaBoundLocked(vmoId);

            pendingOp.UnitIndex = dev->UnitIndex;
            pendingOp.FullDomainFlush = 0;
            pendingOp.IsBind = 1;
            pendingOp.DomainId = dev->DomainId;
            pendingOp.Iova = iova;
            pendingOp.PageCount = vmo->PageCount;
            pendingOp.DeviceId = devSlot->ObjectId;
            pendingOp.DeviceGen = dev->ObjectGeneration;
            pendingOp.BindingId = freeBindId;
            pendingOp.OpSeq = seq;
            pendingOp.VmoId = vmoId;
            immediateStatus = KernelStatus.Ok;
            return true;
        }

        /// <summary>Phase 3 of steady-state DMA bind under TaskLock and VmoLock: commits the binding or rolls back and quarantines on IOTLB failure.</summary>
        /// <param name="op">Pending operation descriptor returned by <see cref="TryBeginBindLocked"/>.</param>
        /// <param name="synced">True when <see cref="ExecutePendingIotlbOp"/> succeeded.</param>
        /// <returns><see cref="KernelStatus.Ok"/>, <see cref="KernelStatus.Revoked"/>, or <see cref="KernelStatus.HardwareError"/>.</returns>
        private static KernelStatus CompleteBindLocked(in PendingIotlbOp op, bool synced)
        {
            DeviceDescriptor* dev = GetDevicePtr(op.DeviceId);
            DmaBindingEntry* b = GetBindingPtr(op.BindingId);
            bool matches = b != null &&
                           b->Active != 0 &&
                           b->State == BindingStateBinding &&
                           b->OpSeq == op.OpSeq &&
                           b->DeviceId == op.DeviceId &&
                           dev != null &&
                           dev->Active != 0;
            if (!synced)
            {
                if (matches)
                {
                    if (dev->SlptRootPhys != 0)
                    {
                        UnmapSlptRange(dev->SlptRootPhys, op.Iova, op.PageCount, &dev->SlptFrameCount, dev->SlptQuotaGroupId, out _);
                    }
                    UnlinkAndFreeBindingLocked(dev, op.BindingId, b);
                    VmoStore.OnDmaUnboundLocked(op.VmoId);
                    QuarantineDeviceOnUnbindSyncFailureLocked(dev, op.VmoId);
                }
                else if (dev != null && dev->Active != 0 && dev->ObjectGeneration == op.DeviceGen)
                {
                    QuarantineDeviceOnUnbindSyncFailureLocked(dev, op.VmoId);
                }
                return KernelStatus.HardwareError;
            }
            if (matches)
            {
                b->State = BindingStateBound;
                b->OpSeq = 0u;
                SyncDeviceCommandFlagsLocked(dev, enableMemory: true, enableBusMaster: true, disableIntx: true);
                return KernelStatus.Ok;
            }
            return KernelStatus.Revoked;
        }

        /// <summary>Maps non-MSI-X pages of PCIe <paramref name="barIndex"/> into <paramref name="caller"/> as uncacheable RW+NX (Call 13).</summary>
        /// <param name="caller">Task invoking MmioMapBar.</param>
        /// <param name="deviceCapHandle">Exclusive DeviceCap handle with Map rights.</param>
        /// <param name="barIndex">PCI BAR index (0..5).</param>
        /// <param name="targetVaddr">4 KB-aligned Ring-3 virtual destination base address.</param>
        /// <param name="outMappedVaddr">Receives the mapped Ring-3 virtual base address on success.</param>
        /// <returns><see cref="KernelStatus.Ok"/> on success, <see cref="KernelStatus.IommuRequired"/> when no IOMMU is active, or another error code.</returns>
        internal static KernelStatus MapMmioBar(
            TaskControlBlock* caller,
            ulong deviceCapHandle,
            uint barIndex,
            ulong targetVaddr,
            out ulong outMappedVaddr)
        {
            outMappedVaddr = 0;
            if (!IsHardwareActive)
            {
                return KernelStatus.IommuRequired;
            }
            if (caller == null ||
                (barIndex >= 6u && barIndex != EcamConfigBarSelect) ||
                (targetVaddr & (PageTables.Page4K - 1UL)) != 0 ||
                targetVaddr < PageTables.UserVirtMin ||
                targetVaddr >= VmoStore.UserMapMax)
            {
                return KernelStatus.InvalidArgument;
            }

            fixed (TicketSpinLock* tlk = &TaskManager.TaskLock)
            fixed (TicketSpinLock* vlk = &VmoStore.VmoLock)
            {
                SpinLockToken tTok = IrqSpinLock.Acquire(tlk, LockRank.TaskTable);
                SpinLockToken vTok = IrqSpinLock.Acquire(vlk, LockRank.VmoTable);
                KernelStatus status = MapMmioBarLocked(caller, deviceCapHandle, barIndex, targetVaddr, out outMappedVaddr);
                IrqSpinLock.Release(vlk, vTok);
                IrqSpinLock.Release(tlk, tTok);
                return status;
            }
        }

        /// <summary>Maps non-MSI-X BAR pages while holding TaskLock and VmoLock.</summary>
        /// <param name="caller">Calling task.</param>
        /// <param name="deviceCapHandle">Device capability handle.</param>
        /// <param name="barIndex">PCI BAR index (0..5).</param>
        /// <param name="targetVaddr">Validated Ring-3 virtual address.</param>
        /// <param name="outMappedVaddr">Receives mapped base virtual address.</param>
        /// <returns><see cref="KernelStatus.Ok"/> or an error code.</returns>
        private static KernelStatus MapMmioBarLocked(
            TaskControlBlock* caller,
            ulong deviceCapHandle,
            uint barIndex,
            ulong targetVaddr,
            out ulong outMappedVaddr)
        {
            outMappedVaddr = 0;
            if (barIndex == EcamConfigBarSelect)
            {
                KernelStatus ecamDevSt = ResolveActiveDeviceOwnerLocked(caller, deviceCapHandle, RightsMask.Map | RightsMask.Read, out _, out DeviceDescriptor* ecamDev);
                if (ecamDevSt != KernelStatus.Ok)
                {
                    return ecamDevSt;
                }
                if (ecamDev->EcamPhys == 0UL ||
                    (ecamDev->EcamPhys & (PageTables.Page4K - 1UL)) != 0UL ||
                    targetVaddr + PageTables.Page4K > VmoStore.UserMapMax ||
                    targetVaddr + PageTables.Page4K < targetVaddr)
                {
                    return KernelStatus.InvalidArgument;
                }
                if (ecamDev->EcamMappedVirt != 0UL || PageTables.TryLookupUserPte(caller->Pml4Physical, targetVaddr, out _))
                {
                    return KernelStatus.Busy;
                }
                caller->TrampolineOnlyPt = 0;
                if (!PageTables.MapUserMmio4K(
                    caller->Pml4Physical,
                    targetVaddr,
                    ecamDev->EcamPhys,
                    writable: false,
                    flushLocalTlb: false,
                    mutationEpoch: &caller->Pml4MutationEpoch,
                    userTableFrameCount: &caller->UserTableFrameCount,
                    quotaGroupId: caller->QuotaGroupId))
                {
                    return KernelStatus.OutOfMemory;
                }
                ecamDev->EcamMappedVirt = targetVaddr;
                outMappedVaddr = targetVaddr;
                return KernelStatus.Ok;
            }
            KernelStatus devSt = ResolveActiveDeviceOwnerLocked(caller, deviceCapHandle, RightsMask.Map, out _, out DeviceDescriptor* dev);
            if (devSt != KernelStatus.Ok)
            {
                return devSt;
            }

            ulong barPhys = dev->BarBasePhys[barIndex];
            ulong barSize = dev->BarByteSize[barIndex];
            if (barPhys == 0 || barSize == 0 || barSize > PciConfig.MaxBarByteSize)
            {
                return KernelStatus.InvalidArgument;
            }
            ulong mapBytes = barSize;
            if (targetVaddr + mapBytes > VmoStore.UserMapMax || targetVaddr + mapBytes < targetVaddr)
            {
                return KernelStatus.InvalidArgument;
            }
            if (dev->BarMappedVirt[barIndex] != 0)
            {
                return KernelStatus.Busy;
            }

            bool hasMsixOnBar = dev->MsixCapOffset != 0 &&
                dev->MsixTableCount > 0 &&
                (dev->MsixTableBir == barIndex || dev->MsixPbaBir == barIndex);
            bool useWriteCombining = !hasMsixOnBar && (dev->BarPrefetchableMask & (byte)(1u << (int)barIndex)) != 0;

            ulong mappableBytes = 0UL;
            for (ulong off = 0UL; off < mapBytes; off += PageTables.Page4K)
            {
                if (PageTables.TryLookupUserPte(caller->Pml4Physical, targetVaddr + off, out _))
                {
                    return KernelStatus.Busy;
                }
                if (!PciConfig.DoesPageOverlapMsix(in *dev, barIndex, off))
                {
                    mappableBytes += PageTables.Page4K;
                }
            }
            if (mappableBytes == 0UL)
            {
                return KernelStatus.AccessDenied;
            }

            caller->TrampolineOnlyPt = 0;
            ulong curOff = 0UL;
            while (curOff < mapBytes)
            {
                if (useWriteCombining &&
                    ((targetVaddr + curOff) & (PageTables.Page2M - 1UL)) == 0UL &&
                    ((barPhys + curOff) & (PageTables.Page2M - 1UL)) == 0UL &&
                    (mapBytes - curOff) >= PageTables.Page2M)
                {
                    if (!PageTables.MapUserWc2M(
                        caller->Pml4Physical,
                        targetVaddr + curOff,
                        barPhys + curOff,
                        writable: true,
                        flushLocalTlb: false,
                        mutationEpoch: &caller->Pml4MutationEpoch,
                        userTableFrameCount: &caller->UserTableFrameCount,
                        quotaGroupId: caller->QuotaGroupId))
                    {
                        UnmapBarRangeLocked(caller, dev, barIndex, targetVaddr, curOff);
                        return KernelStatus.OutOfMemory;
                    }
                    curOff += PageTables.Page2M;
                    continue;
                }

                if (PciConfig.DoesPageOverlapMsix(in *dev, barIndex, curOff))
                {
                    curOff += PageTables.Page4K;
                    continue;
                }
                bool mappedPage = useWriteCombining
                    ? PageTables.MapUserWc4K(caller->Pml4Physical, targetVaddr + curOff, barPhys + curOff, writable: true, flushLocalTlb: false, mutationEpoch: &caller->Pml4MutationEpoch, userTableFrameCount: &caller->UserTableFrameCount, quotaGroupId: caller->QuotaGroupId)
                    : PageTables.MapUserMmio4K(caller->Pml4Physical, targetVaddr + curOff, barPhys + curOff, writable: true, flushLocalTlb: false, mutationEpoch: &caller->Pml4MutationEpoch, userTableFrameCount: &caller->UserTableFrameCount, quotaGroupId: caller->QuotaGroupId);
                if (!mappedPage)
                {
                    UnmapBarRangeLocked(caller, dev, barIndex, targetVaddr, curOff);
                    return KernelStatus.OutOfMemory;
                }
                curOff += PageTables.Page4K;
            }

            SyncDeviceCommandFlagsLocked(dev, enableMemory: true, enableBusMaster: dev->BoundVmoCount > 0, disableIntx: true);
            dev->BarMappedVirt[barIndex] = targetVaddr;
            dev->BarMappedBytes[barIndex] = mapBytes;
            outMappedVaddr = targetVaddr;
            return KernelStatus.Ok;
        }

        /// <summary>Unmaps 2 MB huge and 4 KB BAR pages covering [<paramref name="mappedVirt"/>, <paramref name="mappedVirt"/> + <paramref name="mappedLen"/>).</summary>
        /// <param name="owner">Task owning the virtual address space.</param>
        /// <param name="dev">Device descriptor owning the BAR.</param>
        /// <param name="barIndex">PCI BAR index (0..5).</param>
        /// <param name="mappedVirt">Base Ring-3 virtual address of the BAR mapping.</param>
        /// <param name="mappedLen">Byte length to unmap.</param>
        /// <returns>True when at least one mapping entry was cleared.</returns>
        private static bool UnmapBarRangeLocked(TaskControlBlock* owner, DeviceDescriptor* dev, uint barIndex, ulong mappedVirt, ulong mappedLen)
        {
            bool unmappedAny = false;
            ulong off = 0UL;
            while (off < mappedLen)
            {
                if (((mappedVirt + off) & (PageTables.Page2M - 1UL)) == 0UL &&
                    (mappedLen - off) >= PageTables.Page2M &&
                    PageTables.UnmapUser2M(owner->Pml4Physical, mappedVirt + off, flushLocalTlb: true, mutationEpoch: &owner->Pml4MutationEpoch))
                {
                    unmappedAny = true;
                    off += PageTables.Page2M;
                    continue;
                }
                if (!PciConfig.DoesPageOverlapMsix(in *dev, barIndex, off))
                {
                    PageTables.UnmapUser4K(owner->Pml4Physical, mappedVirt + off, flushLocalTlb: true, mutationEpoch: &owner->Pml4MutationEpoch);
                    unmappedAny = true;
                }
                off += PageTables.Page4K;
            }
            return unmappedAny;
        }

        /// <summary>Checks whether a root or derived DeviceCap can be linearly transferred via HandleTransfer (must have zero active BAR/DMA/IRQ bindings).</summary>
        /// <param name="deviceId">One-based device identifier.</param>
        /// <param name="expectedGen">Expected authority or lease generation.</param>
        /// <param name="isDerivedGrant">Zero for root DeviceCap authority, or non-zero for a derived driver lease.</param>
        /// <returns><see cref="KernelStatus.Ok"/> when transferable, <see cref="KernelStatus.Busy"/> if active bindings or lease exist, or an error code.</returns>
        internal static KernelStatus ValidateDeviceTransferLocked(uint deviceId, uint expectedGen, byte isDerivedGrant)
        {
            DeviceDescriptor* dev = GetDevicePtr(deviceId);
            if (dev == null || dev->Active == 0)
            {
                return KernelStatus.InvalidHandle;
            }
            if (dev->PermanentlyQuarantined != 0)
            {
                return KernelStatus.HardwareError;
            }
            if (isDerivedGrant == 0)
            {
                if (dev->AuthorityGeneration != expectedGen)
                {
                    return KernelStatus.InvalidHandle;
                }
                bool ownerIsRoot = dev->OwnerTaskId == dev->AuthorityTaskId && dev->HolderSlotIndex == dev->AuthoritySlotIndex;
                if (dev->OwnerTaskId != 0 && !ownerIsRoot)
                {
                    return KernelStatus.Busy;
                }
            }
            else if (dev->ObjectGeneration != expectedGen)
            {
                return KernelStatus.InvalidHandle;
            }
            if (dev->Quarantined != 0 || HasActiveDeviceBindingsLocked(dev, deviceId))
            {
                return KernelStatus.Busy;
            }
            return KernelStatus.Ok;
        }

        /// <summary>Updates DeviceCap (root authority or derived lease) or IrqEvent holder ownership atomically during a linear IPC HandleTransfer move.</summary>
        /// <param name="kind">Moved capability kind (DeviceCap or IrqEvent).</param>
        /// <param name="objectId">One-based object identifier.</param>
        /// <param name="toTaskId">One-based receiving task identifier.</param>
        /// <param name="toSlotIndex">Destination handle table slot index.</param>
        /// <param name="isDerivedGrant">Zero for root DeviceCap authority, non-zero for a derived lease.</param>
        internal static void OnHandleTransferredLocked(ObjectKind kind, uint objectId, uint toTaskId, uint toSlotIndex, byte isDerivedGrant)
        {
            if (kind == ObjectKind.DeviceCap)
            {
                DeviceDescriptor* dev = GetDevicePtr(objectId);
                if (dev != null && dev->Active != 0)
                {
                    if (isDerivedGrant == 0)
                    {
                        bool ownerWasRoot = dev->OwnerTaskId == dev->AuthorityTaskId && dev->HolderSlotIndex == dev->AuthoritySlotIndex;
                        dev->AuthorityTaskId = toTaskId;
                        dev->AuthoritySlotIndex = toSlotIndex;
                        if (ownerWasRoot)
                        {
                            dev->OwnerTaskId = toTaskId;
                            dev->HolderSlotIndex = toSlotIndex;
                        }
                    }
                    else
                    {
                        dev->OwnerTaskId = toTaskId;
                        dev->HolderSlotIndex = toSlotIndex;
                    }
                }
            }
            else if (kind == ObjectKind.IrqEvent)
            {
                IrqEventEntry* ev = GetIrqEventPtr(objectId);
                if (ev != null && ev->Active != 0)
                {
                    ev->HolderTaskId = toTaskId;
                    ev->HolderSlotIndex = toSlotIndex;
                }
            }
        }

        /// <summary>Verifies that 512 consecutive 4 KB pages in <paramref name="vmo"/> starting at <paramref name="startPage"/> form a single 2 MB-aligned contiguous physical run.</summary>
        /// <param name="vmo">Active RAM-backed VMO descriptor.</param>
        /// <param name="startPage">Zero-based starting page index inside <paramref name="vmo"/>.</param>
        /// <param name="basePhys">Receives the 2 MB-aligned physical base address when contiguous.</param>
        /// <returns>True only when all 512 pages are physically contiguous and 2 MB-aligned within <paramref name="vmo"/>.</returns>
        private static bool TryVerifyContiguous2MRun(VmoObject* vmo, uint startPage, out ulong basePhys)
        {
            basePhys = 0UL;
            if (vmo == null || startPage > vmo->PageCount || (vmo->PageCount - startPage) < 512u)
            {
                return false;
            }
            ulong first = VmoStore.GetBackingFramePhys(vmo, startPage);
            if (first == 0UL || (first & (PageTables.Page2M - 1UL)) != 0UL)
            {
                return false;
            }
            for (uint k = 1u; k < 512u; k++)
            {
                if (VmoStore.GetBackingFramePhys(vmo, startPage + k) != first + ((ulong)k * PageTables.Page4K))
                {
                    return false;
                }
            }
            basePhys = first;
            return true;
        }

        /// <summary>Unbinds all IOMMU DMA mappings referencing <paramref name="vmoId"/> and confirms synchronous IOTLB invalidation BEFORE frame release.</summary>
        /// <param name="vmoId">Zero-based VMO descriptor identifier being revoked or destroyed.</param>
        /// <param name="derivedOnly">True on VmoRevoke (unbinding derived DMA grants only), or false on VMO destruction.</param>
        /// <returns>True when every touched hardware IOMMU unit confirmed invalidation, or false if any timeout occurred.</returns>
        internal static bool UnbindVmoDmaLocked(uint vmoId, bool derivedOnly)
        {
            return UnbindVmoDmaLocked(vmoId, derivedOnly, allowDeferredFlush: false, out _);
        }

        /// <summary>Unbinds all IOMMU DMA mappings referencing <paramref name="vmoId"/>, optionally deferring IOTLB flush into the 256-frame holding pen strictly for destroyed zero-handle VMOs.</summary>
        /// <param name="vmoId">Zero-based VMO descriptor identifier being revoked or destroyed.</param>
        /// <param name="derivedOnly">True on CapRevoke (always 100% synchronous), or false on VMO destruction.</param>
        /// <param name="allowDeferredFlush">True only when destroying a zero-handle VMO eligible for bounded 256-frame holding-pen batching.</param>
        /// <param name="deferredDeviceId">Receives the dirty one-based device identifier when caller must enqueue backing frames into the holding pen, or 0 when flushed synchronously.</param>
        /// <returns>True when hardware invalidation succeeded or was safely queued in the holding pen, or false if any synchronous invalidation timed out.</returns>
        internal static bool UnbindVmoDmaLocked(uint vmoId, bool derivedOnly, bool allowDeferredFlush, out uint deferredDeviceId)
        {
            deferredDeviceId = 0u;
            uint* touchedIds = stackalloc uint[(int)MaxPendingFlushDevices];
            uint touchedCount = 0u;
            bool touchedOverflow = false;
            uint remainingActive = _activeBindingCount;
            for (uint devId = 1u; devId <= (uint)MaxDevices && remainingActive > 0u; devId++)
            {
                DeviceDescriptor* dev = GetDevicePtr(devId);
                if (dev == null || dev->Active == 0 || dev->FirstBindingId == 0u)
                {
                    continue;
                }
                uint curId = dev->FirstBindingId;
                while (curId != 0u)
                {
                    DmaBindingEntry* b = GetBindingPtr(curId);
                    uint nextId = b->NextFreeOrDevId;
                    if (b->Active != 0 && b->VmoId == vmoId && (!derivedOnly || b->IsDerivedGrant != 0))
                    {
                        if (b->State != BindingStateBound)
                        {
                            allowDeferredFlush = false;
                        }
                        if (dev->SlptRootPhys != 0)
                        {
                            UnmapSlptRange(dev->SlptRootPhys, b->IovaBase, b->PageCount, &dev->SlptFrameCount, dev->SlptQuotaGroupId, out _);
                            bool recorded = false;
                            for (uint t = 0; t < touchedCount; t++)
                            {
                                if (touchedIds[t] == devId)
                                {
                                    recorded = true;
                                    break;
                                }
                            }
                            if (!recorded)
                            {
                                if (touchedCount < MaxPendingFlushDevices)
                                {
                                    touchedIds[touchedCount++] = devId;
                                }
                                else
                                {
                                    touchedOverflow = true;
                                }
                            }
                        }
                        UnlinkAndFreeBindingLocked(dev, curId, b);
                        VmoStore.OnDmaUnboundLocked(vmoId);
                        if (remainingActive > 0u)
                        {
                            remainingActive--;
                        }
                    }
                    curId = nextId;
                }
            }

            if (touchedCount == 0u && !touchedOverflow)
            {
                return true;
            }

            if (!derivedOnly && allowDeferredFlush && touchedCount == 1u && !touchedOverflow)
            {
                uint singleDevId = touchedIds[0];
                DeviceDescriptor* singleDev = GetDevicePtr(singleDevId);
                VmoObject* vmo = VmoStore.GetVmoPtr(vmoId);
                if (singleDev != null &&
                    singleDev->Active != 0 &&
                    singleDev->SlptRootPhys != 0UL &&
                    singleDev->BoundVmoCount > 0u &&
                    vmo != null &&
                    vmo->Active != 0 &&
                    vmo->PageCount > 0u &&
                    vmo->PageCount <= MaxPendingFlushFrames)
                {
                    if (!CanAcceptPendingFlushLocked(vmo->PageCount, singleDevId))
                    {
                        _ = DrainPendingDestroyedVmoFlushesLocked();
                    }
                    if (singleDev->Active != 0 &&
                        singleDev->Quarantined == 0u &&
                        singleDev->PermanentlyQuarantined == 0u &&
                        singleDev->SlptRootPhys != 0UL &&
                        CanAcceptPendingFlushLocked(vmo->PageCount, singleDevId) &&
                        RecordPendingFlushDirtyDeviceLocked(singleDevId))
                    {
                        deferredDeviceId = singleDevId;
                        return true;
                    }
                }
            }

            bool allConfirmed = true;
            if (PendingFlushFrameCount > 0u)
            {
                if (!DrainPendingDestroyedVmoFlushesLocked())
                {
                    allConfirmed = false;
                }
            }

            uint scanLimit = touchedOverflow ? (uint)MaxDevices : touchedCount;
            for (uint idx = 0u; idx < scanLimit; idx++)
            {
                uint id = touchedOverflow ? (idx + 1u) : touchedIds[idx];
                DeviceDescriptor* dev = GetDevicePtr(id);
                if (dev == null || dev->Active == 0 || (touchedOverflow && dev->SlptRootPhys == 0UL))
                {
                    continue;
                }
                bool synced;
                if (dev->BoundVmoCount == 0)
                {
                    SyncDeviceCommandFlagsLocked(dev, enableMemory: true, enableBusMaster: false, disableIntx: true);
                    synced = KernelPlatform.IommuSyncDomain(dev->UnitIndex, dev->Bdf, dev->DomainId, 0UL, AgawCode, present: false);
                    if (dev->SlptRootPhys != 0)
                    {
                        uint slptQg = dev->SlptQuotaGroupId;
                        if (synced)
                        {
                            DestroySlptTree(dev->SlptRootPhys, SlptLevels, slptQg);
                        }
                        else
                        {
                            QuarantineSlptTree(dev->SlptRootPhys, SlptLevels, slptQg);
                        }
                        dev->SlptRootPhys = 0;
                        dev->SlptFrameCount = 0;
                        dev->SlptQuotaGroupId = 0;
                        TaskQuotaStore.ReleaseReferenceLocked(slptQg);
                    }
                }
                else
                {
                    synced = KernelPlatform.IommuSyncIotlb(dev->UnitIndex, dev->DomainId);
                }
                if (!synced)
                {
                    VmoStore.MarkUnconfirmedDmaLocked(vmoId);
                    SyncDeviceCommandFlagsLocked(dev, enableMemory: true, enableBusMaster: false, disableIntx: true);
                    SyncDeviceMsixStateLocked(dev, enable: false);
                    dev->Quarantined = 1u;
                    dev->PermanentlyQuarantined = 1u;
                    allConfirmed = false;
                }
            }
            return allConfirmed;
        }

        /// <summary>Synchronously disables DMA, flushes IOTLB/IEC, unmaps BARs, and releases all devices and IRQs owned by <paramref name="taskId"/>.</summary>
        /// <param name="taskId">One-based identifier of the task being torn down.</param>
        /// <returns>True when every hardware IOMMU domain, IOTLB, and IEC invalidation succeeded, or false if any timed out.</returns>
        internal static bool OnTaskDestroyedLocked(uint taskId)
        {
            bool allSynced = true;
            if (PendingFlushFrameCount > 0u && !DrainPendingDestroyedVmoFlushesLocked())
            {
                allSynced = false;
            }
            TaskControlBlock* task = TaskManager.GetTaskById(taskId);
            for (uint id = 1u; id <= MaxDevices; id++)
            {
                DeviceDescriptor* dev = GetDevicePtr(id);
                if (dev->Active == 0)
                {
                    continue;
                }
                if (dev->AuthorityTaskId == taskId)
                {
                    TaskControlBlock* leaseOwner = dev->OwnerTaskId != 0 ? TaskManager.GetTaskById(dev->OwnerTaskId) : null;
                    if (!ReleaseDeviceInternalLocked(leaseOwner, dev, quarantine: false, releaseAuthority: true))
                    {
                        allSynced = false;
                    }
                }
                else if (dev->OwnerTaskId == taskId)
                {
                    if (!ReleaseDeviceInternalLocked(task, dev, quarantine: false, releaseAuthority: false))
                    {
                        allSynced = false;
                    }
                }
            }

            for (uint q = 1u; q <= MaxIrqEvents; q++)
            {
                IrqEventEntry* ev = GetIrqEventPtr(q);
                if (ev->Active != 0 && ev->HolderTaskId == taskId)
                {
                    if (!DisableIrqEventLocked(ev))
                    {
                        allSynced = false;
                    }
                }
            }
            return allSynced;
        }

        /// <summary>Authoritatively revokes any active derived DeviceCap lease while keeping the caller's root DeviceCap authority intact (Call 3 flags=0).</summary>
        /// <param name="caller">Supervisor task holding the root DeviceCap.</param>
        /// <param name="deviceId">One-based device identifier.</param>
        /// <param name="expectedAuthorityGen">Expected root authority generation.</param>
        /// <returns><see cref="KernelStatus.Ok"/>, <see cref="KernelStatus.HardwareError"/> if invalidation timed out, or <see cref="KernelStatus.InvalidHandle"/>.</returns>
        internal static KernelStatus RevokeDeviceLeaseLocked(TaskControlBlock* caller, uint deviceId, uint expectedAuthorityGen)
        {
            DeviceDescriptor* dev = GetDevicePtr(deviceId);
            if (dev == null ||
                dev->Active == 0 ||
                dev->AuthorityTaskId != caller->TaskId ||
                dev->AuthorityGeneration != expectedAuthorityGen)
            {
                return KernelStatus.InvalidHandle;
            }
            TaskControlBlock* leaseOwner = dev->OwnerTaskId != 0 ? TaskManager.GetTaskById(dev->OwnerTaskId) : null;
            bool ok = ReleaseDeviceInternalLocked(leaseOwner, dev, quarantine: false, releaseAuthority: false);
            return ok ? KernelStatus.Ok : KernelStatus.HardwareError;
        }

        /// <summary>Handles explicit CapRevoke close or unread-inbox closure for a root or derived DeviceCap handle while holding TaskLock and VmoLock.</summary>
        /// <param name="owner">Task closing the DeviceCap handle.</param>
        /// <param name="deviceId">One-based device identifier.</param>
        /// <param name="expectedGen">Expected authority or lease generation.</param>
        /// <param name="isDerivedGrant">Zero for root authority handle, non-zero for derived driver lease.</param>
        /// <returns>True when hardware IOMMU teardown completed cleanly, or false on invalidation timeout.</returns>
        internal static bool OnDeviceCapClosedLocked(TaskControlBlock* owner, uint deviceId, uint expectedGen, byte isDerivedGrant)
        {
            DeviceDescriptor* dev = GetDevicePtr(deviceId);
            if (dev == null || dev->Active == 0)
            {
                return true;
            }
            if (isDerivedGrant == 0)
            {
                if (dev->AuthorityGeneration != expectedGen)
                {
                    return true;
                }
                if (owner != null && dev->AuthorityTaskId != owner->TaskId)
                {
                    return true;
                }
                TaskControlBlock* leaseOwner = dev->OwnerTaskId != 0 ? TaskManager.GetTaskById(dev->OwnerTaskId) : null;
                return ReleaseDeviceInternalLocked(leaseOwner, dev, quarantine: false, releaseAuthority: true);
            }
            else
            {
                if (dev->ObjectGeneration != expectedGen)
                {
                    return true;
                }
                if (owner != null && dev->OwnerTaskId != owner->TaskId)
                {
                    return true;
                }
                return ReleaseDeviceInternalLocked(owner, dev, quarantine: false, releaseAuthority: false);
            }
        }

        /// <summary>Quarantines a faulting PCIe endpoint by BDF and returns its owning task ID and generation while holding TaskLock and VmoLock.</summary>
        /// <param name="segment">PCI segment group.</param>
        /// <param name="bdf">16-bit faulting PCI Bus/Device/Function requester identifier.</param>
        /// <param name="ownerTaskId">Receives the owning one-based task identifier, or 0 if unassigned.</param>
        /// <param name="ownerTaskGen">Receives the owning task object generation, or 0 if unassigned.</param>
        /// <param name="isrFlushTimedOut">True when the fault ISR context or IOTLB invalidation timed out and bound frames must be quarantined.</param>
        /// <returns>True when an active owned device matched <paramref name="bdf"/>.</returns>
        internal static bool QuarantineFaultingDeviceByBdfLocked(ushort segment, ushort bdf, out uint ownerTaskId, out uint ownerTaskGen, bool isrFlushTimedOut = false)
        {
            ownerTaskId = 0;
            ownerTaskGen = 0;
            uint devId = FindDeviceByBdf(segment, bdf);
            if (devId == 0)
            {
                return false;
            }
            DeviceDescriptor* dev = GetDevicePtr(devId);
            if (dev == null || dev->Active == 0 || dev->OwnerTaskId == 0)
            {
                return false;
            }
            ownerTaskId = dev->OwnerTaskId;
            TaskControlBlock* owner = TaskManager.GetTaskById(ownerTaskId);
            ownerTaskGen = owner != null ? owner->ObjectGeneration : 0u;
            if (PendingFlushFrameCount > 0u)
            {
                _ = DrainPendingDestroyedVmoFlushesLocked();
            }
            dev->Quarantined = 1u;
            dev->CachedCommandState = 0;
            SyncDeviceCommandFlagsLocked(dev, enableMemory: true, enableBusMaster: false, disableIntx: true);
            bool syncOk = !isrFlushTimedOut && KernelPlatform.IommuSyncDomain(dev->UnitIndex, dev->Bdf, dev->DomainId, 0UL, AgawCode, present: false);
            if (!syncOk)
            {
                dev->PermanentlyQuarantined = 1u;
                while (dev->FirstBindingId != 0u)
                {
                    uint curId = dev->FirstBindingId;
                    DmaBindingEntry* b = GetBindingPtr(curId);
                    uint boundVmoId = b->VmoId;
                    UnlinkAndFreeBindingLocked(dev, curId, b);
                    VmoStore.MarkUnconfirmedDmaLocked(boundVmoId);
                    VmoStore.OnDmaUnboundLocked(boundVmoId);
                }
                if (dev->SlptRootPhys != 0)
                {
                    uint slptQg = dev->SlptQuotaGroupId;
                    QuarantineSlptTree(dev->SlptRootPhys, SlptLevels, slptQg);
                    dev->SlptRootPhys = 0;
                    dev->SlptFrameCount = 0;
                    dev->SlptQuotaGroupId = 0;
                    TaskQuotaStore.ReleaseReferenceLocked(slptQg);
                }
            }
            return true;
        }

        /// <summary>Immediately revokes all active hardware DMA bindings for a task entering FreezeOnFault while keeping DeviceCap ownership intact for later termination.</summary>
        /// <param name="taskId">One-based identifier of the task being frozen.</param>
        /// <returns>Count of active DMA bindings revoked synchronously across all owned devices.</returns>
        internal static uint RevokeTaskDmaOnFreezeLocked(uint taskId)
        {
            if (PendingFlushFrameCount > 0u)
            {
                _ = DrainPendingDestroyedVmoFlushesLocked();
            }
            uint revokedBindings = 0;
            for (uint id = 1u; id <= MaxDevices; id++)
            {
                DeviceDescriptor* dev = GetDevicePtr(id);
                if (dev->Active == 0 || dev->OwnerTaskId != taskId)
                {
                    continue;
                }
                if (dev->BoundVmoCount == 0 && dev->SlptRootPhys == 0)
                {
                    continue;
                }

                SyncDeviceCommandFlagsLocked(dev, enableMemory: true, enableBusMaster: false, disableIntx: true);
                SyncDeviceMsixStateLocked(dev, enable: false);
                QuiesceDeviceWithFlrLocked(dev);
                bool synced = KernelPlatform.IommuSyncDomain(dev->UnitIndex, dev->Bdf, dev->DomainId, 0UL, AgawCode, present: false);

                while (dev->FirstBindingId != 0u)
                {
                    uint curId = dev->FirstBindingId;
                    DmaBindingEntry* b = GetBindingPtr(curId);
                    uint boundVmoId = b->VmoId;
                    UnlinkAndFreeBindingLocked(dev, curId, b);
                    if (!synced)
                    {
                        VmoStore.MarkUnconfirmedDmaLocked(boundVmoId);
                    }
                    VmoStore.OnDmaUnboundLocked(boundVmoId);
                    revokedBindings++;
                }
                if (!synced)
                {
                    dev->Quarantined = 1u;
                    dev->PermanentlyQuarantined = 1u;
                }

                if (dev->SlptRootPhys != 0)
                {
                    uint slptQg = dev->SlptQuotaGroupId;
                    if (synced)
                    {
                        DestroySlptTree(dev->SlptRootPhys, SlptLevels, slptQg);
                    }
                    else
                    {
                        QuarantineSlptTree(dev->SlptRootPhys, SlptLevels, slptQg);
                    }
                    dev->SlptRootPhys = 0;
                    dev->SlptFrameCount = 0;
                    dev->SlptQuotaGroupId = 0;
                    TaskQuotaStore.ReleaseReferenceLocked(slptQg);
                }
            }
            return revokedBindings;
        }

        /// <summary>Executes PCIe Function Level Reset on <paramref name="dev"/> when supported without RMRR continuity and clears cached MSI-X table state.</summary>
        /// <param name="dev">Target device descriptor being quiesced prior to IOMMU domain teardown.</param>
        private static void QuiesceDeviceWithFlrLocked(DeviceDescriptor* dev)
        {
            if (dev == null || dev->HasPcieFlr == 0 || dev->HasRmrr != 0 || dev->EcamPhys == 0UL)
            {
                return;
            }
            _ = PciConfig.PerformFunctionLevelReset(dev);
            uint devId = dev->DomainId;
            ulong barStart = 0UL;
            ulong barEnd = 0UL;
            if (dev->MsixCapOffset != 0 && dev->MsixTableBir < 6)
            {
                barStart = dev->BarBasePhys[dev->MsixTableBir];
                barEnd = barStart + dev->BarByteSize[dev->MsixTableBir];
            }
            for (uint q = 1u; q <= (uint)MaxIrqEvents; q++)
            {
                IrqEventEntry* ev = GetIrqEventPtr(q);
                if (ev != null && (ev->DeviceId == devId || (barStart != 0UL && ev->LastMsixEntryPhys >= barStart && ev->LastMsixEntryPhys < barEnd)))
                {
                    ev->LastMsixEntryPhys = 0UL;
                    ev->MsixUnmasked = 0;
                }
            }
        }

        /// <summary>Disables DMA, IRQs, BAR mappings, and SLPT frames for <paramref name="dev"/> following strict synchronous teardown ordering.</summary>
        /// <param name="owner">Active operational owner task control block, if still live.</param>
        /// <param name="dev">Target device descriptor.</param>
        /// <param name="quarantine">True to retain quarantine flag instead of clearing lease ownership.</param>
        /// <param name="releaseAuthority">True to also clear root DeviceCap reassignment authority.</param>
        /// <returns>True when hardware IOMMU invalidations confirmed cleanly, or false on timeout.</returns>
        private static bool ReleaseDeviceInternalLocked(TaskControlBlock* owner, DeviceDescriptor* dev, bool quarantine, bool releaseAuthority)
        {
            uint devId = dev->DomainId;
            bool allSynced = true;
            if (PendingFlushFrameCount > 0u && !DrainPendingDestroyedVmoFlushesLocked())
            {
                allSynced = false;
            }
            SyncDeviceCommandFlagsLocked(dev, enableMemory: true, enableBusMaster: false, disableIntx: true);
            if (quarantine || releaseAuthority)
            {
                SyncDeviceMsixStateLocked(dev, enable: false);
            }

            bool hadBindings = dev->SlptRootPhys != 0 || dev->BoundVmoCount != 0;

            if (dev->ActiveIrqCount != 0)
            {
                for (uint q = 1u; q <= MaxIrqEvents && dev->ActiveIrqCount != 0; q++)
                {
                    IrqEventEntry* ev = GetIrqEventPtr(q);
                    if (ev->Active != 0 && ev->DeviceId == devId)
                    {
                        if (ev->HolderTaskId != 0)
                        {
                            TaskControlBlock* irqHolder = TaskManager.GetTaskById(ev->HolderTaskId);
                            if (irqHolder != null && ev->HolderSlotIndex < TaskManager.MaxHandlesPerTask)
                            {
                                TaskManager.ClearSlotForLinearMoveLocked(irqHolder, ev->HolderSlotIndex);
                            }
                        }
                        if (!DisableIrqEventLocked(ev))
                        {
                            allSynced = false;
                        }
                    }
                }
            }

            bool domainSynced = true;
            if (IsHardwareActive && hadBindings)
            {
                QuiesceDeviceWithFlrLocked(dev);
                domainSynced = KernelPlatform.IommuSyncDomain(dev->UnitIndex, dev->Bdf, dev->DomainId, 0UL, AgawCode, present: false);
                if (!domainSynced)
                {
                    allSynced = false;
                }
            }

            while (dev->FirstBindingId != 0u)
            {
                uint curId = dev->FirstBindingId;
                DmaBindingEntry* b = GetBindingPtr(curId);
                uint boundVmoId = b->VmoId;
                UnlinkAndFreeBindingLocked(dev, curId, b);
                if (!domainSynced)
                {
                    VmoStore.MarkUnconfirmedDmaLocked(boundVmoId);
                }
                VmoStore.OnDmaUnboundLocked(boundVmoId);
            }

            if (dev->SlptRootPhys != 0)
            {
                uint slptQg = dev->SlptQuotaGroupId;
                if (domainSynced)
                {
                    DestroySlptTree(dev->SlptRootPhys, SlptLevels, slptQg);
                }
                else
                {
                    QuarantineSlptTree(dev->SlptRootPhys, SlptLevels, slptQg);
                }
                dev->SlptRootPhys = 0;
                dev->SlptFrameCount = 0;
                dev->SlptQuotaGroupId = 0;
                TaskQuotaStore.ReleaseReferenceLocked(slptQg);
            }

            bool unmappedAnyBar = false;
            if (owner != null && owner->Pml4Physical != 0)
            {
                for (int b = 0; b < 6; b++)
                {
                    ulong mappedVirt = dev->BarMappedVirt[b];
                    ulong mappedLen = dev->BarMappedBytes[b];
                    if (mappedVirt != 0 && mappedLen != 0)
                    {
                        if (UnmapBarRangeLocked(owner, dev, (uint)b, mappedVirt, mappedLen))
                        {
                            unmappedAnyBar = true;
                        }
                    }
                    dev->BarMappedVirt[b] = 0;
                    dev->BarMappedBytes[b] = 0;
                }
                if (dev->EcamMappedVirt != 0UL)
                {
                    if (PageTables.UnmapUser4K(owner->Pml4Physical, dev->EcamMappedVirt, flushLocalTlb: true, mutationEpoch: &owner->Pml4MutationEpoch))
                    {
                        unmappedAnyBar = true;
                    }
                    dev->EcamMappedVirt = 0UL;
                }
                if (unmappedAnyBar)
                {
                    int cpuWords = CpuMask.ActiveWordCount(KernelPlatform.GetOnlineCpuCount());
                    CpuMask mask;
                    CpuMask.Clear(&mask, cpuWords);
                    CpuMask.OrFencedInto(&mask, &owner->ActiveCpuMask, cpuWords);
                    if (CpuMask.IsAnySet(&mask, cpuWords))
                    {
                        KernelPlatform.ShootdownTlb(&mask, 0, fullFlush: true);
                    }
                }
            }
            else
            {
                for (int b = 0; b < 6; b++)
                {
                    dev->BarMappedVirt[b] = 0;
                    dev->BarMappedBytes[b] = 0;
                }
                dev->EcamMappedVirt = 0UL;
            }

            if (!allSynced)
            {
                SyncDeviceMsixStateLocked(dev, enable: false);
                dev->PermanentlyQuarantined = 1u;
            }

            if (quarantine)
            {
                dev->Quarantined = 1u;
            }
            else
            {
                if (owner != null && dev->OwnerTaskId == owner->TaskId && dev->HolderSlotIndex < (uint)TaskManager.MaxHandlesPerTask)
                {
                    CapabilitySlot* leaseSlot = TaskManager.TryGetHandleSlotLocked(owner, dev->HolderSlotIndex);
                    if (leaseSlot != null && leaseSlot->Kind == ObjectKind.DeviceCap && leaseSlot->ObjectId == devId && leaseSlot->IsDerivedGrant != 0)
                    {
                        TaskManager.ClearSlotForLinearMoveLocked(owner, dev->HolderSlotIndex);
                    }
                }
                uint nextGen = dev->ObjectGeneration + 1u;
                if (nextGen == 0u)
                {
                    nextGen = 1u;
                }
                dev->ObjectGeneration = nextGen;
                uint wasQuarantined = dev->Quarantined;
                dev->OwnerTaskId = 0;
                dev->HolderSlotIndex = 0;
                dev->Quarantined = dev->PermanentlyQuarantined;
                if (IsHardwareActive && wasQuarantined != 0 && dev->Quarantined == 0 && dev->HasRmrr != 0 && dev->RmrrSlptRootPhys != 0)
                {
                    if (!KernelPlatform.IommuSyncDomain(dev->UnitIndex, dev->Bdf, dev->DomainId, 0UL, AgawCode, present: false))
                    {
                        dev->Quarantined = 1u;
                        dev->PermanentlyQuarantined = 1u;
                        allSynced = false;
                    }
                }
            }

            if (releaseAuthority)
            {
                uint nextAuthGen = dev->AuthorityGeneration + 1u;
                if (nextAuthGen == 0u)
                {
                    nextAuthGen = 1u;
                }
                dev->AuthorityGeneration = nextAuthGen;
                dev->AuthorityTaskId = 0;
                dev->AuthoritySlotIndex = 0;
            }
            return allSynced;
        }

        /// <summary>Audits device handles, IRQ event handles, DMA bindings, and SLPT leaf mappings while holding TaskLock, VmoLock, and AllocLock.</summary>
        /// <returns>Count of integrity violations detected.</returns>
        internal static ulong AuditLocked()
        {
            ulong violations = 0;

            for (uint id = 1u; id <= MaxDevices; id++)
            {
                DeviceDescriptor* dev = GetDevicePtr(id);
                if (dev->Active == 0)
                {
                    continue;
                }
                if (dev->ObjectGeneration == 0 || dev->AuthorityGeneration == 0)
                {
                    violations++;
                }
                if (dev->AuthorityTaskId != 0)
                {
                    TaskControlBlock* auth = TaskManager.GetTaskById(dev->AuthorityTaskId);
                    if (auth == null || auth->State == TaskState.Free || dev->AuthoritySlotIndex >= TaskManager.MaxHandlesPerTask)
                    {
                        violations++;
                    }
                    else
                    {
                        CapabilitySlot* authSlot = TaskManager.TryGetHandleSlotLocked(auth, dev->AuthoritySlotIndex);
                        if (authSlot == null ||
                            authSlot->Kind != ObjectKind.DeviceCap ||
                            authSlot->ObjectId != id ||
                            authSlot->IsDerivedGrant != 0 ||
                            authSlot->TargetGeneration != dev->AuthorityGeneration)
                        {
                            violations++;
                        }
                    }
                }
                if (dev->OwnerTaskId != 0)
                {
                    bool ownerIsRoot = dev->OwnerTaskId == dev->AuthorityTaskId && dev->HolderSlotIndex == dev->AuthoritySlotIndex;
                    if (!ownerIsRoot)
                    {
                        TaskControlBlock* owner = TaskManager.GetTaskById(dev->OwnerTaskId);
                        if (owner == null || owner->State == TaskState.Free || dev->HolderSlotIndex >= (uint)TaskManager.MaxHandlesPerTask)
                        {
                            violations++;
                        }
                        else
                        {
                            CapabilitySlot* slot = TaskManager.TryGetHandleSlotLocked(owner, dev->HolderSlotIndex);
                            if (slot == null ||
                                slot->Kind != ObjectKind.DeviceCap ||
                                slot->ObjectId != id ||
                                slot->IsDerivedGrant == 0 ||
                                slot->TargetGeneration != dev->ObjectGeneration)
                            {
                                violations++;
                            }
                        }
                    }
                }
                else if (dev->SlptRootPhys != 0 || dev->BoundVmoCount != 0)
                {
                    violations++;
                }
            }

            uint auditedActive = 0u;
            for (uint id = 1u; id <= MaxDevices; id++)
            {
                DeviceDescriptor* dev = GetDevicePtr(id);
                if (dev == null || dev->Active == 0)
                {
                    continue;
                }
                uint devCount = 0u;
                uint curId = dev->FirstBindingId;
                while (curId != 0u)
                {
                    DmaBindingEntry* b = GetBindingPtr(curId);
                    if (b == null || b->Active == 0 || b->DeviceId != id || dev->SlptRootPhys == 0 || !VmoStore.IsVmoActive(b->VmoId))
                    {
                        violations++;
                        break;
                    }
                    VmoObject* vmo = VmoStore.GetVmoPtr(b->VmoId);
                    if (b->State == BindingStateUnbinding)
                    {
                        for (uint p = 0; p < b->PageCount; p++)
                        {
                            if (TryLookupSlptLeaf(dev->SlptRootPhys, b->IovaBase + ((ulong)p * PageTables.Page4K), out _))
                            {
                                violations++;
                            }
                        }
                    }
                    else
                    {
                        for (uint p = 0; p < b->PageCount; p++)
                        {
                            ulong expectedPhys = VmoStore.GetBackingFramePhys(vmo, p);
                            if (!TryLookupSlptLeaf(dev->SlptRootPhys, b->IovaBase + ((ulong)p * PageTables.Page4K), out ulong leaf) ||
                                (leaf & PageTables.AddrMask) != expectedPhys)
                            {
                                violations++;
                            }
                        }
                    }
                    devCount++;
                    auditedActive++;
                    curId = b->NextFreeOrDevId;
                }
                if (devCount != dev->BoundVmoCount)
                {
                    violations++;
                }
            }
            if (auditedActive != _activeBindingCount)
            {
                violations++;
            }

            for (uint q = 1u; q <= MaxIrqEvents; q++)
            {
                IrqEventEntry* ev = GetIrqEventPtr(q);
                if (ev->Active == 0)
                {
                    continue;
                }
                TaskControlBlock* holder = TaskManager.GetTaskById(ev->HolderTaskId);
                if (holder == null || holder->State == TaskState.Free || ev->HolderSlotIndex >= TaskManager.MaxHandlesPerTask)
                {
                    violations++;
                    continue;
                }
                CapabilitySlot* slot = TaskManager.TryGetHandleSlotLocked(holder, ev->HolderSlotIndex);
                if (slot == null || slot->Kind != ObjectKind.IrqEvent || slot->ObjectId != q || slot->TargetGeneration != ev->ObjectGeneration)
                {
                    violations++;
                }
            }

            return violations;
        }

        /// <summary>Verifies that a root or derived DeviceCap handle slot is back-referenced by an active device descriptor.</summary>
        /// <param name="deviceId">One-based device identifier.</param>
        /// <param name="taskId">Expected holding task identifier.</param>
        /// <param name="slotIndex">Expected handle slot index.</param>
        /// <param name="targetGen">Expected authority or lease generation.</param>
        /// <param name="isDerivedGrant">Zero for root authority handle, non-zero for derived lease handle.</param>
        /// <returns>True when the device descriptor matches the slot exactly.</returns>
        internal static bool IsDeviceHeldByLocked(uint deviceId, uint taskId, uint slotIndex, uint targetGen, byte isDerivedGrant)
        {
            DeviceDescriptor* dev = GetDevicePtr(deviceId);
            if (dev == null || dev->Active == 0)
            {
                return false;
            }
            if (isDerivedGrant == 0)
            {
                return dev->AuthorityTaskId == taskId &&
                    dev->AuthoritySlotIndex == slotIndex &&
                    dev->AuthorityGeneration == targetGen;
            }
            return dev->OwnerTaskId == taskId &&
                dev->HolderSlotIndex == slotIndex &&
                dev->ObjectGeneration == targetGen;
        }
    }
}
