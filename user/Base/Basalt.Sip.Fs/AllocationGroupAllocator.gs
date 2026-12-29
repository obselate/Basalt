package Basalt.Sip.Fs

import Basalt.Sip.Common
import Basalt.Sip.Heap

/// Demand-paged 128 MB Copy-on-Write allocation group block allocator scaling uniformly up to 16 TB with deferred-free commit safety.
public class AllocationGroupAllocator {
    /// Number of 4 KB data blocks managed by one 4 KB allocation group bitmap block (32,768 blocks = 128 MB).
    public const BlocksPerGroup uint64 = 32768UL

    /// Number of 16-byte group descriptors stored inside one 4 KB group descriptor leaf page.
    public const DescsPerLeaf uint64 = 256UL

    /// Maximum group descriptor leaves indexed by the 4 KB GroupDescRootBlk (512 leaves x 256 groups = 131,072 groups = 16 TB).
    public const MaxDescLeaves uint64 = 512UL

    /// Maximum addressable allocation groups (131,072 groups = 16 TB).
    public const MaxGroups uint64 = 131072UL

    /// Initial capacity of the dynamically growable deferred-free extent arrays.
    private const InitialDeferredCap int32 = 256

    /// Shared Copy-on-Write metadata block cache.
    private let _cache MetadataBlockCache

    /// Total 4 KB blocks available on the mounted volume.
    public var TotalBlocks4K uint64

    /// Number of 128 MB allocation groups covering <see cref="TotalBlocks4K"/>.
    public var GroupCount uint64

    /// On-disk 4 KB block index of the 2-level CoW Group Descriptor Tree root.
    public var GroupDescRootBlk uint64

    /// Exact count of allocated 4 KB blocks on the volume (including superblocks 0..1 and all live metadata and file data).
    public var AllocatedBlocks4K uint64

    /// Roving group index hint for amortized O(1) extent allocation.
    private var _nextGroup uint64

    /// Starting 4 KB disk block indices of extents deferred for freeing at commit time.
    private var _deferStart[]uint64

    /// Block lengths of extents deferred for freeing at commit time.
    private var _deferCount[]uint64

    /// Current allocated capacity of <see cref="_deferStart"/> and <see cref="_deferCount"/>.
    private var _deferCap int32

    /// Current entry count stored in <see cref="_deferStart"/> and <see cref="_deferCount"/>.
    private var _deferLen int32

    /// Reusable 4-slot scratch array for self-contained CoW bootstrap bit carving.
    private let _tmpPickedBits[]uint64

    /// True while PrepareCommitBitmaps is materializing CoW group bitmaps so newly deferred extents are appended without mutating already-visited entries.
    private var _preparingCommit bool

    /// Initializes a new allocation group allocator bound to <paramref name="cache"/>.
    /// @param cache Resident zero-copy metadata block cache.
    public init(cache MetadataBlockCache) {
        _cache = cache
        TotalBlocks4K = 0UL
        GroupCount = 0UL
        GroupDescRootBlk = 0UL
        AllocatedBlocks4K = 0UL
        _nextGroup = 0UL
        _deferCap = InitialDeferredCap
        _deferStart = [256]uint64{}
        _deferCount = [256]uint64{}
        _deferLen = 0
        _tmpPickedBits = [4]uint64{}
        _preparingCommit = false
    }

    /// Initializes a fresh volume's 2-level group descriptor tree and Group 0 bitmap in 5 blocks (blocks 0..4), leaving groups 1..N-1 lazy.
    /// @param totalBlocks4K Total 4 KB blocks on the target volume (must be >= 32).
    /// @returns True when initial bootstrap metadata blocks were initialized in cache.
    public func FormatInitial(totalBlocks4K uint64) bool {
        if totalBlocks4K < 32UL {
            return false
        }
        var groups = (totalBlocks4K + (BlocksPerGroup - 1UL)) >> 15
        if groups == 0UL {
            groups = 1UL
        }
        if groups > MaxGroups {
            groups = MaxGroups
            TotalBlocks4K = MaxGroups * BlocksPerGroup
        } else {
            TotalBlocks4K = totalBlocks4K
        }
        GroupCount = groups
        GroupDescRootBlk = 2UL
        AllocatedBlocks4K = 5UL
        _nextGroup = 0UL
        _deferLen = 0
        _preparingCommit = false

        var rootSlot int32 = -1
        var leafSlot int32 = -1
        var bmpSlot int32 = -1
        if !_cache.AllocZeroCowBlock(2UL, out rootSlot) {
            return false
        }
        _cache.Pin(rootSlot)
        if !_cache.AllocZeroCowBlock(3UL, out leafSlot) {
            _cache.Unpin(rootSlot)
            return false
        }
        _cache.Pin(leafSlot)
        if !_cache.AllocZeroCowBlock(4UL, out bmpSlot) {
            _cache.Unpin(leafSlot)
            _cache.Unpin(rootSlot)
            return false
        }

        let rootVaddr = _cache.SlotVaddr(rootSlot)
        SipAbi.WriteU64(rootVaddr + 0x00UL, 3UL)

        let leafVaddr = _cache.SlotVaddr(leafSlot)
        let leafGroups = if GroupCount < DescsPerLeaf {
            GroupCount
        } else {
            DescsPerLeaf
        }
        var g uint64 = 0UL
        while g < leafGroups {
            let cap = ComputeGroupCapacity(g)
            let descOff = g * 16UL
            if g == 0UL {
                SipAbi.WriteU64(leafVaddr + descOff + 0x00UL, 4UL)
                SipAbi.WriteU32(leafVaddr + descOff + 0x08UL, uint32(cap - 5UL))
            } else {
                SipAbi.WriteU64(leafVaddr + descOff + 0x00UL, 0UL)
                SipAbi.WriteU32(leafVaddr + descOff + 0x08UL, uint32(cap))
            }
            g = g + 1UL
        }

        let bmpVaddr = _cache.SlotVaddr(bmpSlot)
        SipAbi.WriteU8(bmpVaddr + 0x00UL, 0x1FU)

        _cache.Unpin(leafSlot)
        _cache.Unpin(rootSlot)
        return true
    }

    /// Loads existing allocator geometry from a validated mounted BasaltFS superblock.
    /// @param totalBlocks4K Total 4 KB blocks recorded in the superblock.
    /// @param groupCount Number of allocation groups recorded in the superblock.
    /// @param groupDescRootBlk Root 4 KB block index of the 2-level group descriptor tree.
    /// @param allocatedBlocks4K Live allocated 4 KB block count recorded in the superblock.
    public func MountExisting(
        totalBlocks4K uint64,
        groupCount uint64,
        groupDescRootBlk uint64,
        allocatedBlocks4K uint64
    ) void {
        TotalBlocks4K = totalBlocks4K
        GroupCount = groupCount
        GroupDescRootBlk = groupDescRootBlk
        AllocatedBlocks4K = allocatedBlocks4K
        _nextGroup = 0UL
        _deferLen = 0
        _preparingCommit = false
    }

    /// Records a freed disk extent so its bits are cleared only inside new CoW bitmaps at transaction commit time, growing storage dynamically with zero drops.
    /// @param startBlk Starting 4 KB disk block index (must be >= 2).
    /// @param count Number of contiguous 4 KB blocks to free on commit.
    public func DeferFreeExtent(startBlk uint64, count uint64) void {
        if startBlk < 2UL || count == 0UL {
            return
        }
        if !_preparingCommit && _deferLen > 0 {
            let prevIdx = _deferLen - 1
            if (_deferStart[prevIdx] + _deferCount[prevIdx]) == startBlk {
                _deferCount[prevIdx] = _deferCount[prevIdx] + count
                return
            }
        }
        if _deferLen >= _deferCap {
            let nextCap = _deferCap * 2
            let nextStart = [nextCap]uint64{}
            let nextCount = [nextCap]uint64{}
            var i int32 = 0
            while i < _deferLen {
                nextStart[i] = _deferStart[i]
                nextCount[i] = _deferCount[i]
                i = i + 1
            }
            let oldStart = _deferStart
            let oldCount = _deferCount
            _deferStart = nextStart
            _deferCount = nextCount
            _deferCap = nextCap
            SipHeap.Release(oldStart)
            SipHeap.Release(oldCount)
        }
        _deferStart[_deferLen] = startBlk
        _deferCount[_deferLen] = count
        _deferLen = _deferLen + 1
    }

    /// Sorts deferred-free extents by starting block using iterative Shell sort and merges adjacent or overlapping ranges in place.
    private func SortAndCoalesceDeferred() void {
        if _deferLen <= 1 {
            return
        }
        var gap = _deferLen >> 1
        while gap > 0 {
            var i = gap
            while i < _deferLen {
                let s = _deferStart[i]
                let c = _deferCount[i]
                var j = i
                while j >= gap && _deferStart[j - gap] > s {
                    _deferStart[j] = _deferStart[j - gap]
                    _deferCount[j] = _deferCount[j - gap]
                    j = j - gap
                }
                _deferStart[j] = s
                _deferCount[j] = c
                i = i + 1
            }
            gap = gap >> 1
        }
        var outIdx int32 = 0
        var k int32 = 1
        while k < _deferLen {
            let curEnd = _deferStart[outIdx] + _deferCount[outIdx]
            let nextStart = _deferStart[k]
            let nextEnd = nextStart + _deferCount[k]
            if nextStart <= curEnd {
                if nextEnd > curEnd {
                    _deferCount[outIdx] = nextEnd - _deferStart[outIdx]
                }
            } else {
                outIdx = outIdx + 1
                _deferStart[outIdx] = nextStart
                _deferCount[outIdx] = _deferCount[k]
            }
            k = k + 1
        }
        _deferLen = outIdx + 1
    }

    /// Returns true when the transaction deferred-free list is approaching capacity and should commit at the RPC boundary.
    /// @returns True when deferred-free entries exceed 3072.
    public func NeedsDeferredCheckpoint() bool -> _deferLen >= 3072

    /// Clears the uncommitted deferred-free list (used when discarding uncommitted state on remount or tear).
    public func ClearDeferred() void {
        _deferLen = 0
        _preparingCommit = false
    }

    /// Updates the roving allocation group hint to <paramref name="groupIdx"/> when in bounds, or resets to group 0.
    /// @param groupIdx Target zero-based allocation group index.
    public func SetNextGroupHint(groupIdx uint64) void {
        _nextGroup = if groupIdx < GroupCount {
            groupIdx
        } else {
            0UL
        }
    }

    /// Ensures <paramref name="oldBlk"/> is mutable in the current CoW transaction: reuses in place if born in current tx, or allocates a CoW copy and defers <paramref name="oldBlk"/>.
    /// @param oldBlk Existing committed 4 KB block index, or 0 to allocate a new zeroed CoW block.
    /// @param outNewBlk Receives the mutable 4 KB block index in the current transaction.
    /// @param outSlot Receives the resident dirty cache slot index for <paramref name="outNewBlk"/>.
    /// @returns True when the CoW block is allocated and resident in cache.
    public func EnsureBlockCow(oldBlk uint64, out outNewBlk uint64, out outSlot int32) bool {
        outNewBlk = 0UL
        outSlot = -1
        if oldBlk != 0UL && _cache.IsBornInCurrentTx(oldBlk) {
            if !_cache.ReadBlock(oldBlk, out outSlot) {
                return false
            }
            _cache.MarkDirty(outSlot)
            outNewBlk = oldBlk
            return true
        }
        var newBlk uint64 = 0UL
        if !AllocateSingleMetaBlock(out newBlk) {
            return false
        }
        if oldBlk == 0UL {
            if !_cache.AllocZeroCowBlock(newBlk, out outSlot) {
                DeferFreeExtent(newBlk, 1UL)
                return false
            }
            outNewBlk = newBlk
            return true
        }
        var oldSlot int32 = -1
        if !_cache.ReadBlock(oldBlk, out oldSlot) {
            DeferFreeExtent(newBlk, 1UL)
            return false
        }
        _cache.Pin(oldSlot)
        let ok = _cache.AllocCopyCowBlock(newBlk, _cache.SlotVaddr(oldSlot), out outSlot)
        _cache.Unpin(oldSlot)
        if !ok {
            DeferFreeExtent(newBlk, 1UL)
            return false
        }
        DeferFreeExtent(oldBlk, 1UL)
        outNewBlk = newBlk
        return true
    }

    /// Allocates one free 4 KB block for Copy-on-Write metadata structures.
    /// @param outBlk Receives the allocated 4 KB disk block index.
    /// @returns True when a free block was allocated.
    public func AllocateSingleMetaBlock(out outBlk uint64) bool {
        var got uint64 = 0UL
        return AllocateDataRun(1UL, 1UL, out outBlk, out got)
    }

    /// Allocates up to <paramref name="wantBlocks"/> contiguous free 4 KB blocks (capped by <paramref name="maxRun"/>), falling back to the largest available run in any group with free space.
    /// @param wantBlocks Desired contiguous block count.
    /// @param maxRun Upper bound on a single returned run.
    /// @param outStartBlk Receives the starting 4 KB disk block index.
    /// @param outRunLen Receives the exact allocated block count (1..min(wantBlocks, maxRun)).
    /// @returns True when at least one free block was allocated.
    public func AllocateDataRun(wantBlocks uint64, maxRun uint64, out outStartBlk uint64, out outRunLen uint64) bool {
        outStartBlk = 0UL
        outRunLen = 0UL
        if wantBlocks == 0UL || GroupCount == 0UL {
            return false
        }
        let target = if wantBlocks > maxRun {
            maxRun
        } else {
            wantBlocks
        }
        var checked uint64 = 0UL
        var g = _nextGroup
        if g >= GroupCount {
            g = 0UL
        }
        while checked < GroupCount {
            let freeCnt = PeekGroupFreeCount(g)
            if freeCnt > 0UL {
                if TryAllocateFromGroup(g, target, out outStartBlk, out outRunLen) {
                    _nextGroup = g
                    return true
                }
            }
            g = g + 1UL
            if g >= GroupCount {
                g = 0UL
            }
            checked = checked + 1UL
        }
        return false
    }

    /// Materializes CoW bitmaps for every group touched by deferred frees, then clears all deferred extents in place with zero circular allocations.
    /// @returns True when all deferred-free bits were applied cleanly to current-transaction CoW bitmaps.
    public func PrepareCommitBitmaps() bool {
        if _deferLen == 0 {
            return true
        }
        _preparingCommit = true
        var i int32 = 0
        while i < _deferLen {
            let start = _deferStart[i]
            let cnt = _deferCount[i]
            if cnt > 0UL && start < TotalBlocks4K {
                let endBlk = start + cnt - 1UL
                var g = start >> 15
                let endG = endBlk >> 15
                while g <= endG && g < GroupCount {
                    var bmpSlot int32 = -1
                    var leafSlot int32 = -1
                    if !EnsureGroupBitmapCow(g, out leafSlot, out bmpSlot) {
                        _preparingCommit = false
                        return false
                    }
                    g = g + 1UL
                }
            }
            i = i + 1
        }
        _preparingCommit = false
        SortAndCoalesceDeferred()

        i = 0
        while i < _deferLen {
            let start = _deferStart[i]
            let cnt = _deferCount[i]
            var b uint64 = 0UL
            while b < cnt {
                let blk = start + b
                if blk >= 2UL && blk < TotalBlocks4K {
                    let g = blk >> 15
                    let localBit = blk & 32767UL
                    var leafSlot int32 = -1
                    var bmpSlot int32 = -1
                    if !LocateGroupBitmapSlot(g, out leafSlot, out bmpSlot) {
                        return false
                    }
                    let bmpVaddr = _cache.SlotVaddr(bmpSlot)
                    let byteAddr = bmpVaddr + (localBit >> 3)
                    let mask = uint8(1U << int32(localBit & 7UL))
                    let cur = SipAbi.ReadU8(byteAddr)
                    if (cur & mask) != 0U {
                        SipAbi.WriteU8(byteAddr, cur & (mask ^ 0xFFU))
                        _cache.MarkDirty(bmpSlot)
                        let descOff = (g & (DescsPerLeaf - 1UL)) * 16UL
                        let leafVaddr = _cache.SlotVaddr(leafSlot)
                        let prevFree = SipAbi.ReadU32(leafVaddr + descOff + 0x08UL)
                        SipAbi.WriteU32(leafVaddr + descOff + 0x08UL, prevFree + 1U)
                        _cache.MarkDirty(leafSlot)
                        if AllocatedBlocks4K > 0UL {
                            AllocatedBlocks4K = AllocatedBlocks4K - 1UL
                        }
                    }
                }
                b = b + 1UL
            }
            i = i + 1
        }

        _deferLen = 0
        return true
    }

    /// Releases heap arrays owned by this allocator.
    public func Release() void {
        SipHeap.Release(_deferStart)
        SipHeap.Release(_deferCount)
        SipHeap.Release(_tmpPickedBits)
    }

    /// Returns the number of valid 4 KB blocks belonging to allocation group <paramref name="groupIdx"/>.
    /// @param groupIdx Zero-based allocation group index.
    /// @returns Block capacity in the range 1..32768.
    private func ComputeGroupCapacity(groupIdx uint64) uint64 {
        let baseBlk = groupIdx << 15
        if baseBlk >= TotalBlocks4K {
            return 0UL
        }
        let rem = TotalBlocks4K - baseBlk
        return if rem > BlocksPerGroup {
            BlocksPerGroup
        } else {
            rem
        }
    }

    /// Reads the cached free-block count of allocation group <paramref name="groupIdx"/> without performing any CoW writes.
    /// @param groupIdx Zero-based allocation group index.
    /// @returns Number of currently free 4 KB blocks in the group.
    private func PeekGroupFreeCount(groupIdx uint64) uint64 {
        if groupIdx >= GroupCount {
            return 0UL
        }
        let leafIdx = groupIdx >> 8
        let descIdx = groupIdx & (DescsPerLeaf - 1UL)
        var rootSlot int32 = -1
        if !_cache.ReadBlock(GroupDescRootBlk, out rootSlot) {
            return 0UL
        }
        let leafBlk = SipAbi.ReadU64(_cache.SlotVaddr(rootSlot) + (leafIdx * 8UL))
        if leafBlk == 0UL {
            return ComputeGroupCapacity(groupIdx)
        }
        var leafSlot int32 = -1
        if !_cache.ReadBlock(leafBlk, out leafSlot) {
            return 0UL
        }
        return uint64(SipAbi.ReadU32(_cache.SlotVaddr(leafSlot) + (descIdx * 16UL) + 0x08UL))
    }

    /// Ensures GroupDescRootBlk, the group descriptor leaf, and the bitmap block for <paramref name="groupIdx"/> are CoW-mutable in the current transaction.
    /// @param groupIdx Zero-based allocation group index.
    /// @param outLeafSlot Receives the resident dirty cache slot for the group descriptor leaf.
    /// @param outBmpSlot Receives the resident dirty cache slot for the group bitmap block.
    /// @returns True when all three levels are born in the current transaction and resident in cache.
    private func EnsureGroupBitmapCow(groupIdx uint64, out outLeafSlot int32, out outBmpSlot int32) bool {
        outLeafSlot = -1
        outBmpSlot = -1
        if groupIdx >= GroupCount {
            return false
        }
        let leafIdx = groupIdx >> 8
        let descIdx = groupIdx & (DescsPerLeaf - 1UL)

        if !_cache.IsBornInCurrentTx(GroupDescRootBlk) {
            var newRootBlk uint64 = 0UL
            if !AllocateBootstrapBlockRaw(groupIdx, out newRootBlk) {
                return false
            }
            if _cache.IsBornInCurrentTx(GroupDescRootBlk) {
                DeferFreeExtent(newRootBlk, 1UL)
            } else {
                let oldRoot = GroupDescRootBlk
                var oldSlot int32 = -1
                if !_cache.ReadBlock(oldRoot, out oldSlot) {
                    DeferFreeExtent(newRootBlk, 1UL)
                    return false
                }
                _cache.Pin(oldSlot)
                var newSlot int32 = -1
                let ok = _cache.AllocCopyCowBlock(newRootBlk, _cache.SlotVaddr(oldSlot), out newSlot)
                _cache.Unpin(oldSlot)
                if !ok {
                    DeferFreeExtent(newRootBlk, 1UL)
                    return false
                }
                GroupDescRootBlk = newRootBlk
                DeferFreeExtent(oldRoot, 1UL)
            }
        }

        var rootSlot int32 = -1
        if !_cache.ReadBlock(GroupDescRootBlk, out rootSlot) {
            return false
        }
        var leafBlk = SipAbi.ReadU64(_cache.SlotVaddr(rootSlot) + (leafIdx * 8UL))
        if leafBlk == 0UL || !_cache.IsBornInCurrentTx(leafBlk) {
            var newLeafBlk uint64 = 0UL
            if !AllocateBootstrapBlockRaw(groupIdx, out newLeafBlk) {
                return false
            }
            if !_cache.ReadBlock(GroupDescRootBlk, out rootSlot) {
                DeferFreeExtent(newLeafBlk, 1UL)
                return false
            }
            leafBlk = SipAbi.ReadU64(_cache.SlotVaddr(rootSlot) + (leafIdx * 8UL))
            if leafBlk != 0UL && _cache.IsBornInCurrentTx(leafBlk) {
                DeferFreeExtent(newLeafBlk, 1UL)
            } else {
                var newSlot int32 = -1
                if leafBlk == 0UL {
                    if !_cache.AllocZeroCowBlock(newLeafBlk, out newSlot) {
                        DeferFreeExtent(newLeafBlk, 1UL)
                        return false
                    }
                    let lv = _cache.SlotVaddr(newSlot)
                    let baseG = leafIdx << 8
                    var j uint64 = 0UL
                    while j < DescsPerLeaf && (baseG + j) < GroupCount {
                        SipAbi.WriteU32(lv + (j * 16UL) + 0x08UL, uint32(ComputeGroupCapacity(baseG + j)))
                        j = j + 1UL
                    }
                } else {
                    var oldSlot int32 = -1
                    if !_cache.ReadBlock(leafBlk, out oldSlot) {
                        DeferFreeExtent(newLeafBlk, 1UL)
                        return false
                    }
                    _cache.Pin(oldSlot)
                    let ok = _cache.AllocCopyCowBlock(newLeafBlk, _cache.SlotVaddr(oldSlot), out newSlot)
                    _cache.Unpin(oldSlot)
                    if !ok {
                        DeferFreeExtent(newLeafBlk, 1UL)
                        return false
                    }
                    DeferFreeExtent(leafBlk, 1UL)
                }
                if !_cache.ReadBlock(GroupDescRootBlk, out rootSlot) {
                    return false
                }
                SipAbi.WriteU64(_cache.SlotVaddr(rootSlot) + (leafIdx * 8UL), newLeafBlk)
                _cache.MarkDirty(rootSlot)
                leafBlk = newLeafBlk
            }
        }

        var tmpLeafSlot int32 = -1
        if !_cache.ReadBlock(leafBlk, out tmpLeafSlot) {
            return false
        }
        var bmpBlk = SipAbi.ReadU64(_cache.SlotVaddr(tmpLeafSlot) + (descIdx * 16UL))
        if bmpBlk == 0UL || !_cache.IsBornInCurrentTx(bmpBlk) {
            var newBmpBlk uint64 = 0UL
            if !AllocateBootstrapBlockRaw(groupIdx, out newBmpBlk) {
                return false
            }
            if !_cache.ReadBlock(GroupDescRootBlk, out rootSlot) {
                DeferFreeExtent(newBmpBlk, 1UL)
                return false
            }
            leafBlk = SipAbi.ReadU64(_cache.SlotVaddr(rootSlot) + (leafIdx * 8UL))
            if !_cache.ReadBlock(leafBlk, out tmpLeafSlot) {
                DeferFreeExtent(newBmpBlk, 1UL)
                return false
            }
            bmpBlk = SipAbi.ReadU64(_cache.SlotVaddr(tmpLeafSlot) + (descIdx * 16UL))
            if bmpBlk != 0UL && _cache.IsBornInCurrentTx(bmpBlk) {
                DeferFreeExtent(newBmpBlk, 1UL)
            } else {
                var newSlot int32 = -1
                if bmpBlk == 0UL {
                    if !_cache.AllocZeroCowBlock(newBmpBlk, out newSlot) {
                        DeferFreeExtent(newBmpBlk, 1UL)
                        return false
                    }
                } else {
                    var oldSlot int32 = -1
                    if !_cache.ReadBlock(bmpBlk, out oldSlot) {
                        DeferFreeExtent(newBmpBlk, 1UL)
                        return false
                    }
                    _cache.Pin(oldSlot)
                    let ok = _cache.AllocCopyCowBlock(newBmpBlk, _cache.SlotVaddr(oldSlot), out newSlot)
                    _cache.Unpin(oldSlot)
                    if !ok {
                        DeferFreeExtent(newBmpBlk, 1UL)
                        return false
                    }
                    DeferFreeExtent(bmpBlk, 1UL)
                }
                if !_cache.ReadBlock(leafBlk, out tmpLeafSlot) {
                    return false
                }
                SipAbi.WriteU64(_cache.SlotVaddr(tmpLeafSlot) + (descIdx * 16UL) + 0x00UL, newBmpBlk)
                _cache.MarkDirty(tmpLeafSlot)
                bmpBlk = newBmpBlk
            }
        }

        if !_cache.ReadBlock(leafBlk, out outLeafSlot) {
            return false
        }
        _cache.Pin(outLeafSlot)
        let okFinal = _cache.ReadBlock(bmpBlk, out outBmpSlot)
        _cache.Unpin(outLeafSlot)
        return okFinal
    }

    /// Allocates one single free 4 KB block from any available group for internal bitmap or group-descriptor CoW transitions without recursing into EnsureGroupBitmapCow.
    /// @param preferGroup Preferred allocation group index to inspect first.
    /// @param outBlk Receives the allocated 4 KB disk block index.
    /// @returns True when a free block was claimed.
    private func AllocateBootstrapBlockRaw(preferGroup uint64, out outBlk uint64) bool {
        outBlk = 0UL
        var pass int32 = 0
        while pass < 2 {
            var checked uint64 = 0UL
            var g = if preferGroup < GroupCount {
                preferGroup
            } else {
                0UL
            }
            while checked < GroupCount {
                let leafIdx = g >> 8
                let descIdx = g & (DescsPerLeaf - 1UL)
                var rootSlot int32 = -1
                if _cache.ReadBlock(GroupDescRootBlk, out rootSlot) {
                    let leafBlk = SipAbi.ReadU64(_cache.SlotVaddr(rootSlot) + (leafIdx * 8UL))
                    var bmpBlk uint64 = 0UL
                    var freeCnt uint64 = 0UL
                    if leafBlk == 0UL {
                        freeCnt = ComputeGroupCapacity(g)
                    } else {
                        var leafSlot int32 = -1
                        if _cache.ReadBlock(leafBlk, out leafSlot) {
                            let lv = _cache.SlotVaddr(leafSlot)
                            bmpBlk = SipAbi.ReadU64(lv + (descIdx * 16UL))
                            freeCnt = uint64(SipAbi.ReadU32(lv + (descIdx * 16UL) + 0x08UL))
                        }
                    }
                    let alreadyCow = _cache.IsBornInCurrentTx(GroupDescRootBlk) &&
                        leafBlk != 0UL &&
                        _cache.IsBornInCurrentTx(leafBlk) && bmpBlk != 0UL && _cache.IsBornInCurrentTx(bmpBlk)
                    if freeCnt > 0UL && (pass == 1 || alreadyCow) {
                        if alreadyCow {
                            var lSlot int32 = -1
                            var bSlot int32 = -1
                            if _cache.ReadBlock(leafBlk, out lSlot) {
                                _cache.Pin(lSlot)
                                if _cache.ReadBlock(bmpBlk, out bSlot) {
                                    let bit = FindAndClaimSingleFreeBit(
                                        _cache.SlotVaddr(bSlot),
                                        ComputeGroupCapacity(g)
                                    )
                                    if bit < BlocksPerGroup {
                                        _cache.MarkDirty(bSlot)
                                        let lv = _cache.SlotVaddr(lSlot)
                                        let pf = SipAbi.ReadU32(lv + (descIdx * 16UL) + 0x08UL)
                                        if pf > 0U {
                                            SipAbi.WriteU32(lv + (descIdx * 16UL) + 0x08UL, pf - 1U)
                                        }
                                        _cache.MarkDirty(lSlot)
                                        AllocatedBlocks4K = AllocatedBlocks4K + 1UL
                                        outBlk = (g << 15) + bit
                                        _cache.Unpin(lSlot)
                                        return true
                                    }
                                }
                                _cache.Unpin(lSlot)
                            }
                        } else if bmpBlk != 0UL {
                            var bSlot int32 = -1
                            if _cache.ReadBlock(bmpBlk, out bSlot) {
                                let bit = FindFirstFreeBitReadOnly(_cache.SlotVaddr(bSlot), ComputeGroupCapacity(g))
                                if bit < BlocksPerGroup {
                                    let claimedBlk = (g << 15) + bit
                                    if ClaimSpecificBitWithSelfCow(g, claimedBlk) {
                                        outBlk = claimedBlk
                                        return true
                                    }
                                }
                            }
                        } else {
                            let claimedBlk = g << 15
                            if ClaimSpecificBitWithSelfCow(g, claimedBlk) {
                                outBlk = claimedBlk
                                return true
                            }
                        }
                    }
                }
                g = g + 1UL
                if g >= GroupCount {
                    g = 0UL
                }
                checked = checked + 1UL
            }
            pass = pass + 1
        }
        return false
    }

    /// Performs a direct self-contained CoW transition of GroupDescRootBlk, leaf, and bitmap for <paramref name="groupIdx"/> by carving consecutive free bits from the same group.
    /// @param groupIdx Target allocation group index.
    /// @param reservedOutBlk The first free block reserved for the caller.
    /// @returns True when the group metadata transitioned cleanly to current-tx CoW blocks and marked <paramref name="reservedOutBlk"/> allocated.
    private func ClaimSpecificBitWithSelfCow(groupIdx uint64, reservedOutBlk uint64) bool {
        let leafIdx = groupIdx >> 8
        let descIdx = groupIdx & (DescsPerLeaf - 1UL)
        let cap = ComputeGroupCapacity(groupIdx)
        let groupBase = groupIdx << 15

        var rootSlot int32 = -1
        if !_cache.ReadBlock(GroupDescRootBlk, out rootSlot) {
            return false
        }
        let oldRoot = GroupDescRootBlk
        let oldLeaf = SipAbi.ReadU64(_cache.SlotVaddr(rootSlot) + (leafIdx * 8UL))
        var oldBmp uint64 = 0UL
        if oldLeaf != 0UL {
            var tmpL int32 = -1
            if !_cache.ReadBlock(oldLeaf, out tmpL) {
                return false
            }
            oldBmp = SipAbi.ReadU64(_cache.SlotVaddr(tmpL) + (descIdx * 16UL))
        }

        let needRoot = !_cache.IsBornInCurrentTx(oldRoot)
        let needLeaf = oldLeaf == 0UL || !_cache.IsBornInCurrentTx(oldLeaf)
        let needBmp = oldBmp == 0UL || !_cache.IsBornInCurrentTx(oldBmp)
        let extraCount = (
            if needRoot {
                1
            } else {
                0
            }
        ) +
            (
            if needLeaf {
                1
            } else {
                0
            }
        ) +
            (
            if needBmp {
                1
            } else {
                0
            }
        )

        _tmpPickedBits[0] = reservedOutBlk - groupBase
        var picked int32 = 1
        var bmpReadSlot int32 = -1
        if oldBmp != 0UL {
            if !_cache.ReadBlock(oldBmp, out bmpReadSlot) {
                return false
            }
            _cache.Pin(bmpReadSlot)
        }
        var bit uint64 = 0UL
        while bit < cap && picked < (1 + extraCount) {
            if bit != _tmpPickedBits[0] {
                let isFree = if oldBmp == 0UL {
                    true
                } else {
                    let b = SipAbi.ReadU8(_cache.SlotVaddr(bmpReadSlot) + (bit >> 3))
                    (b & uint8(1U << int32(bit & 7UL))) == 0U
                }
                if isFree {
                    _tmpPickedBits[picked] = bit
                    picked = picked + 1
                }
            }
            bit = bit + 1UL
        }
        if picked < (1 + extraCount) {
            if bmpReadSlot >= 0 {
                _cache.Unpin(bmpReadSlot)
            }
            return false
        }

        var pIdx int32 = 1
        var newRoot = oldRoot
        var newLeaf = oldLeaf
        var newBmp = oldBmp

        if needRoot {
            newRoot = groupBase + _tmpPickedBits[pIdx]
            pIdx = pIdx + 1
            var rOld int32 = -1
            if !_cache.ReadBlock(oldRoot, out rOld) {
                if bmpReadSlot >= 0 {
                    _cache.Unpin(bmpReadSlot)
                }
                return false
            }
            _cache.Pin(rOld)
            var rNew int32 = -1
            let ok = _cache.AllocCopyCowBlock(newRoot, _cache.SlotVaddr(rOld), out rNew)
            _cache.Unpin(rOld)
            if !ok {
                if bmpReadSlot >= 0 {
                    _cache.Unpin(bmpReadSlot)
                }
                return false
            }
            GroupDescRootBlk = newRoot
            DeferFreeExtent(oldRoot, 1UL)
        }

        if needLeaf {
            newLeaf = groupBase + _tmpPickedBits[pIdx]
            pIdx = pIdx + 1
            var lNew int32 = -1
            if oldLeaf == 0UL {
                if !_cache.AllocZeroCowBlock(newLeaf, out lNew) {
                    if bmpReadSlot >= 0 {
                        _cache.Unpin(bmpReadSlot)
                    }
                    return false
                }
                let lv = _cache.SlotVaddr(lNew)
                let baseG = leafIdx << 8
                var j uint64 = 0UL
                while j < DescsPerLeaf && (baseG + j) < GroupCount {
                    SipAbi.WriteU32(lv + (j * 16UL) + 0x08UL, uint32(ComputeGroupCapacity(baseG + j)))
                    j = j + 1UL
                }
            } else {
                var lOld int32 = -1
                if !_cache.ReadBlock(oldLeaf, out lOld) {
                    if bmpReadSlot >= 0 {
                        _cache.Unpin(bmpReadSlot)
                    }
                    return false
                }
                _cache.Pin(lOld)
                let ok = _cache.AllocCopyCowBlock(newLeaf, _cache.SlotVaddr(lOld), out lNew)
                _cache.Unpin(lOld)
                if !ok {
                    if bmpReadSlot >= 0 {
                        _cache.Unpin(bmpReadSlot)
                    }
                    return false
                }
                DeferFreeExtent(oldLeaf, 1UL)
            }
            var rCur int32 = -1
            if !_cache.ReadBlock(newRoot, out rCur) {
                if bmpReadSlot >= 0 {
                    _cache.Unpin(bmpReadSlot)
                }
                return false
            }
            SipAbi.WriteU64(_cache.SlotVaddr(rCur) + (leafIdx * 8UL), newLeaf)
            _cache.MarkDirty(rCur)
        }

        var bNewSlot int32 = -1
        if needBmp {
            newBmp = groupBase + _tmpPickedBits[pIdx]
            if oldBmp == 0UL {
                if !_cache.AllocZeroCowBlock(newBmp, out bNewSlot) {
                    return false
                }
            } else {
                let ok = _cache.AllocCopyCowBlock(newBmp, _cache.SlotVaddr(bmpReadSlot), out bNewSlot)
                _cache.Unpin(bmpReadSlot)
                bmpReadSlot = -1
                if !ok {
                    return false
                }
                DeferFreeExtent(oldBmp, 1UL)
            }
            var lCur int32 = -1
            if !_cache.ReadBlock(newLeaf, out lCur) {
                return false
            }
            SipAbi.WriteU64(_cache.SlotVaddr(lCur) + (descIdx * 16UL) + 0x00UL, newBmp)
            _cache.MarkDirty(lCur)
        } else {
            if bmpReadSlot >= 0 {
                _cache.Unpin(bmpReadSlot)
                bmpReadSlot = -1
            }
            if !_cache.ReadBlock(newBmp, out bNewSlot) {
                return false
            }
        }

        let bv = _cache.SlotVaddr(bNewSlot)
        var c int32 = 0
        while c < (1 + extraCount) {
            let bIdx = _tmpPickedBits[c]
            let bAddr = bv + (bIdx >> 3)
            SipAbi.WriteU8(bAddr, SipAbi.ReadU8(bAddr) | uint8(1U << int32(bIdx & 7UL)))
            c = c + 1
        }
        _cache.MarkDirty(bNewSlot)

        var lFinal int32 = -1
        if !_cache.ReadBlock(newLeaf, out lFinal) {
            return false
        }
        let lfv = _cache.SlotVaddr(lFinal)
        let pf = SipAbi.ReadU32(lfv + (descIdx * 16UL) + 0x08UL)
        let delta = uint32(1 + extraCount)
        SipAbi.WriteU32(
            lfv + (descIdx * 16UL) + 0x08UL,
            if pf >= delta {
                pf - delta
            } else {
                0U
            }
        )
        _cache.MarkDirty(lFinal)
        AllocatedBlocks4K = AllocatedBlocks4K + uint64(delta)
        return true
    }

    /// Locates already-born CoW leaf and bitmap cache slots for <paramref name="groupIdx"/>.
    /// @param groupIdx Zero-based allocation group index.
    /// @param outLeafSlot Receives the resident group descriptor leaf cache slot.
    /// @param outBmpSlot Receives the resident group bitmap cache slot.
    /// @returns True when both slots were located in cache.
    private func LocateGroupBitmapSlot(groupIdx uint64, out outLeafSlot int32, out outBmpSlot int32) bool {
        outLeafSlot = -1
        outBmpSlot = -1
        let leafIdx = groupIdx >> 8
        let descIdx = groupIdx & (DescsPerLeaf - 1UL)
        var rootSlot int32 = -1
        if !_cache.ReadBlock(GroupDescRootBlk, out rootSlot) {
            return false
        }
        let leafBlk = SipAbi.ReadU64(_cache.SlotVaddr(rootSlot) + (leafIdx * 8UL))
        if leafBlk == 0UL || !_cache.ReadBlock(leafBlk, out outLeafSlot) {
            return false
        }
        _cache.Pin(outLeafSlot)
        let bmpBlk = SipAbi.ReadU64(_cache.SlotVaddr(outLeafSlot) + (descIdx * 16UL))
        let ok = bmpBlk != 0UL && _cache.ReadBlock(bmpBlk, out outBmpSlot)
        _cache.Unpin(outLeafSlot)
        return ok
    }

    /// Allocates 1..target contiguous free blocks inside allocation group <paramref name="groupIdx"/>.
    /// @param groupIdx Target allocation group index.
    /// @param target Maximum desired contiguous blocks.
    /// @param outStartBlk Receives the starting global 4 KB block index.
    /// @param outRunLen Receives the exact allocated block count.
    /// @returns True when at least 1 block was allocated from the group.
    private func TryAllocateFromGroup(
        groupIdx uint64,
        target uint64,
        out outStartBlk uint64,
        out outRunLen uint64
    ) bool {
        outStartBlk = 0UL
        outRunLen = 0UL
        var leafSlot int32 = -1
        var bmpSlot int32 = -1
        if !EnsureGroupBitmapCow(groupIdx, out leafSlot, out bmpSlot) {
            return false
        }
        _cache.Pin(leafSlot)
        let cap = ComputeGroupCapacity(groupIdx)
        let bmpVaddr = _cache.SlotVaddr(bmpSlot)
        var bit uint64 = 0UL
        while bit < cap {
            if (bit & 63UL) == 0UL && (bit + 64UL) <= cap {
                if SipAbi.ReadU64(bmpVaddr + (bit >> 3)) == 0xFFFFFFFFFFFFFFFFUL {
                    bit = bit + 64UL
                    continue
                }
            }
            let bAddr = bmpVaddr + (bit >> 3)
            let mask = uint8(1U << int32(bit & 7UL))
            if (SipAbi.ReadU8(bAddr) & mask) == 0U {
                var run uint64 = 1UL
                while run < target && (bit + run) < cap {
                    let nb = bit + run
                    let nbAddr = bmpVaddr + (nb >> 3)
                    let nbMask = uint8(1U << int32(nb & 7UL))
                    if (SipAbi.ReadU8(nbAddr) & nbMask) != 0U {
                        break
                    }
                    run = run + 1UL
                }
                var k uint64 = 0UL
                while k < run {
                    let cb = bit + k
                    let cbAddr = bmpVaddr + (cb >> 3)
                    SipAbi.WriteU8(cbAddr, SipAbi.ReadU8(cbAddr) | uint8(1U << int32(cb & 7UL)))
                    k = k + 1UL
                }
                _cache.MarkDirty(bmpSlot)
                let descOff = (groupIdx & (DescsPerLeaf - 1UL)) * 16UL
                let leafVaddr = _cache.SlotVaddr(leafSlot)
                let pf = SipAbi.ReadU32(leafVaddr + descOff + 0x08UL)
                SipAbi.WriteU32(
                    leafVaddr + descOff + 0x08UL,
                    if uint64(pf) >= run {
                        pf - uint32(run)
                    } else {
                        0U
                    }
                )
                _cache.MarkDirty(leafSlot)
                _cache.Unpin(leafSlot)
                AllocatedBlocks4K = AllocatedBlocks4K + run
                outStartBlk = (groupIdx << 15) + bit
                outRunLen = run
                return true
            }
            bit = bit + 1UL
        }
        _cache.Unpin(leafSlot)
        return false
    }

    /// Scans a 4 KB bitmap read-only for the first zero bit below <paramref name="cap"/>.
    /// @param bmpVaddr Mapped 4 KB bitmap virtual base address.
    /// @param cap Valid block count in this group.
    /// @returns First zero bit index, or BlocksPerGroup if full.
    private func FindFirstFreeBitReadOnly(bmpVaddr uint64, cap uint64) uint64 {
        var bit uint64 = 0UL
        while bit < cap {
            if (bit & 63UL) == 0UL && (bit + 64UL) <= cap {
                if SipAbi.ReadU64(bmpVaddr + (bit >> 3)) == 0xFFFFFFFFFFFFFFFFUL {
                    bit = bit + 64UL
                    continue
                }
            }
            if (SipAbi.ReadU8(bmpVaddr + (bit >> 3)) & uint8(1U << int32(bit & 7UL))) == 0U {
                return bit
            }
            bit = bit + 1UL
        }
        return BlocksPerGroup
    }

    /// Finds the first zero bit in a writable 4 KB bitmap below <paramref name="cap"/> and marks it allocated.
    /// @param bmpVaddr Mapped writable 4 KB bitmap virtual base address.
    /// @param cap Valid block count in this group.
    /// @returns Claimed bit index, or BlocksPerGroup if full.
    private func FindAndClaimSingleFreeBit(bmpVaddr uint64, cap uint64) uint64 {
        let bit = FindFirstFreeBitReadOnly(bmpVaddr, cap)
        if bit < cap {
            let addr = bmpVaddr + (bit >> 3)
            SipAbi.WriteU8(addr, SipAbi.ReadU8(addr) | uint8(1U << int32(bit & 7UL)))
        }
        return bit
    }
}
