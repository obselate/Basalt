package Basalt.Sip.Fs

import Basalt.Sip.Common
import Basalt.Sip.Heap

/// Zero-copy 382-slot DMA-resident Copy-on-Write metadata block cache mapped inside pages 130..511 of DmaStagingBase.
public class MetadataBlockCache {
    /// Starting 4 KB page index inside DmaStagingBase reserved for cached metadata blocks.
    public const StartStagingPage uint64 = 130UL

    /// Number of 4 KB metadata block slots hosted inside the 2 MB DMA staging VMO (512 - 130 = 382).
    public const SlotCapacity int32 = 382

    /// Dirty metadata block count threshold that triggers an automatic Copy-on-Write transaction checkpoint at an RPC boundary.
    public const AutoCheckpointDirtyThreshold int32 = 160

    /// Open-addressed hash table bucket count (power of two, load factor <= 0.38).
    private const HashCapacity int32 = 1024

    /// Bitmask for wrapping hash bucket indices.
    private const HashMask int32 = 1023

    /// Sentinel stored in deleted hash buckets so linear probing remains intact.
    private const HashTombstone int32 = -1

    /// Backing volume instance providing zero-copy block reads and writes.
    private let _volume BasaltFsVolume

    /// Virtual base address of the 2 MB DMA staging VMO.
    private let _dmaBase uint64

    /// Disk 4 KB block index currently resident in each cache slot (0 means unused).
    private let _slotDiskBlk[]uint64

    /// Non-zero when the cache slot holds modified metadata pending flush.
    private let _slotDirty[]uint8

    /// Non-zero when the block was allocated during the current uncommitted CoW transaction and may be mutated in place.
    private let _slotBornCurrentTx[]uint8

    /// Active pin depth preventing eviction while a caller holds a slot reference across nested loads.
    private let _slotPinDepth[]uint16

    /// Monotonic access tick used for LRU eviction among clean unpinned slots.
    private let _slotLastTick[]uint64

    /// Open-addressed hash table mapping disk block numbers to (slot + 1), 0 for empty, or -1 for tombstone.
    private let _hashBuckets[]int32

    /// Sorted dynamically growing list of current-transaction CoW blocks evicted before commit so reload preserves BornCurrentTx status.
    private var _evictedCow[]uint64

    /// Active entry count inside <see cref="_evictedCow"/>.
    private var _evictedCowCount int32

    /// Allocated capacity of <see cref="_evictedCow"/> (0 until a CoW block is evicted).
    private var _evictedCowCap int32

    /// Reusable sorted disk block array for coalescing dirty metadata writes.
    private let _flushBlks[]uint64

    /// Reusable cache slot array paired with <see cref="_flushBlks"/> for coalesced metadata flushes.
    private let _flushSlots[]int32

    /// Monotonic access clock counter.
    private var _clock uint64

    /// Exact count of currently dirty metadata cache slots.
    public var DirtyCount int32

    /// Initializes a new zero-copy metadata block cache backed by <paramref name="volume"/>.
    /// @param volume Volume transport providing ReadBlocks4K and WriteBlocks4K.
    /// @param dmaBase Mapped virtual base address of the 2 MB DMA staging VMO.
    public init(volume BasaltFsVolume, dmaBase uint64) {
        _volume = volume
        _dmaBase = dmaBase
        _slotDiskBlk = [382]uint64{}
        _slotDirty = [382]uint8{}
        _slotBornCurrentTx = [382]uint8{}
        _slotPinDepth = [382]uint16{}
        _slotLastTick = [382]uint64{}
        _hashBuckets = [1024]int32{}
        _evictedCow = [1]uint64{}
        _evictedCowCount = 0
        _evictedCowCap = 0
        _flushBlks = [382]uint64{}
        _flushSlots = [382]int32{}
        _clock = 1UL
        DirtyCount = 0
    }

    /// Discards all cached metadata blocks and resets hash and dirty state.
    public func Reset() void {
        var i int32 = 0
        while i < SlotCapacity {
            _slotDiskBlk[i] = 0UL
            _slotDirty[i] = 0U
            _slotBornCurrentTx[i] = 0U
            _slotPinDepth[i] = 0U
            _slotLastTick[i] = 0UL
            i = i + 1
        }
        i = 0
        while i < HashCapacity {
            _hashBuckets[i] = 0
            i = i + 1
        }
        _evictedCowCount = 0
        _clock = 1UL
        DirtyCount = 0
    }

    /// Returns the mapped virtual base address of 4 KB metadata cache slot <paramref name="slot"/>.
    /// @param slot Zero-based cache slot index (0..381).
    /// @returns Mapped 4 KB virtual address inside DmaStagingBase.
    public func SlotVaddr(slot int32) uint64 -> _dmaBase + ((StartStagingPage + uint64(slot)) * 4096UL)

    /// Returns the DMA staging page index corresponding to cache slot <paramref name="slot"/>.
    /// @param slot Zero-based cache slot index (0..381).
    /// @returns 4 KB page index inside DmaStagingBase (130..511).
    public func SlotStagingPage(slot int32) uint64 -> StartStagingPage + uint64(slot)

    /// Increments the pin count on cache slot <paramref name="slot"/> to prevent eviction during nested block loads.
    /// @param slot Zero-based cache slot index.
    public func Pin(slot int32) void {
        if slot >= 0 && slot < SlotCapacity {
            _slotPinDepth[slot] = _slotPinDepth[slot] + 1U
        }
    }

    /// Decrements the pin count on cache slot <paramref name="slot"/>.
    /// @param slot Zero-based cache slot index.
    public func Unpin(slot int32) void {
        if slot >= 0 && slot < SlotCapacity && _slotPinDepth[slot] > 0U {
            _slotPinDepth[slot] = _slotPinDepth[slot] - 1U
        }
    }

    /// Returns true when <paramref name="diskBlk"/> was allocated during the current uncommitted CoW transaction (including blocks flushed and evicted early).
    /// @param diskBlk On-disk 4 KB block index.
    /// @returns True when <paramref name="diskBlk"/> is safe for in-place CoW mutation within the active transaction.
    public func IsBornInCurrentTx(diskBlk uint64) bool {
        let slot = FindSlot(diskBlk)
        if slot >= 0 {
            return _slotBornCurrentTx[slot] != 0U
        }
        return IsEvictedCowBlock(diskBlk)
    }

    /// Marks cache slot <paramref name="slot"/> dirty so it will be flushed before the next superblock commit.
    /// @param slot Zero-based cache slot index.
    public func MarkDirty(slot int32) void {
        if slot >= 0 && slot < SlotCapacity && _slotDirty[slot] == 0U {
            _slotDirty[slot] = 1U
            DirtyCount = DirtyCount + 1
        }
    }

    /// Loads on-disk 4 KB metadata block <paramref name="diskBlk"/> into cache on a miss and returns its slot index.
    /// @param diskBlk On-disk 4 KB block index (must be >= 2).
    /// @param outSlot Receives the zero-based resident cache slot index.
    /// @returns True when the block is resident and valid in cache.
    public func ReadBlock(diskBlk uint64, out outSlot int32) bool {
        outSlot = -1
        if diskBlk < 2UL {
            return false
        }
        let existing = FindSlot(diskBlk)
        if existing >= 0 {
            _clock = _clock + 1UL
            _slotLastTick[existing] = _clock
            outSlot = existing
            return true
        }
        let slot = SelectVictimSlot()
        if slot < 0 {
            return false
        }
        if _slotDiskBlk[slot] != 0UL {
            if _slotBornCurrentTx[slot] != 0U {
                RecordEvictedCow(_slotDiskBlk[slot])
            }
            HashRemove(_slotDiskBlk[slot], slot)
        }
        _slotDiskBlk[slot] = 0UL
        _slotDirty[slot] = 0U
        _slotBornCurrentTx[slot] = 0U
        if !_volume.ReadBlocks4K(SlotStagingPage(slot), diskBlk, 1U) {
            return false
        }
        _slotDiskBlk[slot] = diskBlk
        _slotBornCurrentTx[slot] = if IsEvictedCowBlock(diskBlk) {
            1U
        } else {
            0U
        }
        _clock = _clock + 1UL
        _slotLastTick[slot] = _clock
        HashInsert(diskBlk, slot)
        outSlot = slot
        return true
    }

    /// Initializes a brand-new zeroed Copy-on-Write metadata block at <paramref name="newDiskBlk"/> in cache and marks it dirty and born in the current transaction.
    /// @param newDiskBlk Newly allocated free 4 KB disk block index (must be >= 2).
    /// @param outSlot Receives the resident cache slot index.
    /// @returns True when a cache slot was allocated and zeroed.
    public func AllocZeroCowBlock(newDiskBlk uint64, out outSlot int32) bool {
        outSlot = -1
        if newDiskBlk < 2UL {
            return false
        }
        var slot = FindSlot(newDiskBlk)
        if slot < 0 {
            slot = SelectVictimSlot()
            if slot < 0 {
                return false
            }
            if _slotDiskBlk[slot] != 0UL {
                if _slotBornCurrentTx[slot] != 0U {
                    RecordEvictedCow(_slotDiskBlk[slot])
                }
                HashRemove(_slotDiskBlk[slot], slot)
            }
            _slotDiskBlk[slot] = newDiskBlk
            _slotDirty[slot] = 0U
            HashInsert(newDiskBlk, slot)
        }
        SipAbi.MemZero(SlotVaddr(slot), 4096UL)
        _slotBornCurrentTx[slot] = 1U
        if _slotDirty[slot] == 0U {
            _slotDirty[slot] = 1U
            DirtyCount = DirtyCount + 1
        }
        _clock = _clock + 1UL
        _slotLastTick[slot] = _clock
        outSlot = slot
        return true
    }

    /// Initializes a brand-new Copy-on-Write metadata block at <paramref name="newDiskBlk"/> copied from <paramref name="srcVaddr"/> and marks it dirty and born in the current transaction.
    /// @param newDiskBlk Newly allocated free 4 KB disk block index (must be >= 2).
    /// @param srcVaddr Mapped 4 KB source virtual address to copy.
    /// @param outSlot Receives the resident cache slot index.
    /// @returns True when a cache slot was allocated and copied.
    public func AllocCopyCowBlock(newDiskBlk uint64, srcVaddr uint64, out outSlot int32) bool {
        outSlot = -1
        if newDiskBlk < 2UL {
            return false
        }
        var slot = FindSlot(newDiskBlk)
        if slot < 0 {
            slot = SelectVictimSlot()
            if slot < 0 {
                return false
            }
            if _slotDiskBlk[slot] != 0UL {
                if _slotBornCurrentTx[slot] != 0U {
                    RecordEvictedCow(_slotDiskBlk[slot])
                }
                HashRemove(_slotDiskBlk[slot], slot)
            }
            _slotDiskBlk[slot] = newDiskBlk
            _slotDirty[slot] = 0U
            HashInsert(newDiskBlk, slot)
        }
        SipAbi.MemCopy(SlotVaddr(slot), srcVaddr, 4096UL)
        _slotBornCurrentTx[slot] = 1U
        if _slotDirty[slot] == 0U {
            _slotDirty[slot] = 1U
            DirtyCount = DirtyCount + 1
        }
        _clock = _clock + 1UL
        _slotLastTick[slot] = _clock
        outSlot = slot
        return true
    }

    /// Writes all dirty metadata cache blocks to the block device (or stops halfway when <paramref name="tearHalfway"/> is true for power-loss verification).
    /// @param tearHalfway True to abort midway after writing half of the dirty blocks without touching the superblock.
    /// @returns True when all scheduled metadata block writes completed cleanly.
    public func FlushDirtyBlocks(tearHalfway bool) bool {
        if DirtyCount <= 0 {
            return true
        }
        if tearHalfway {
            let maxWrites = (DirtyCount + 1) >> 1
            var written int32 = 0
            var i int32 = 0
            while i < SlotCapacity {
                if _slotDiskBlk[i] != 0UL && _slotDirty[i] != 0U {
                    SipAbi.MemoryFence()
                    if !_volume.WriteBlocks4K(SlotStagingPage(i), _slotDiskBlk[i], 1U) {
                        return false
                    }
                    written = written + 1
                    if written >= maxWrites {
                        return true
                    }
                }
                i = i + 1
            }
            return true
        }

        var count int32 = 0
        var i int32 = 0
        while i < SlotCapacity {
            if _slotDiskBlk[i] != 0UL && _slotDirty[i] != 0U {
                _flushBlks[count] = _slotDiskBlk[i]
                _flushSlots[count] = i
                count = count + 1
            }
            i = i + 1
        }
        if count <= 0 {
            return true
        }

        var a int32 = 1
        while a < count {
            let blk = _flushBlks[a]
            let sl = _flushSlots[a]
            var b = a - 1
            while b >= 0 && _flushBlks[b] > blk {
                _flushBlks[b + 1] = _flushBlks[b]
                _flushSlots[b + 1] = _flushSlots[b]
                b = b - 1
            }
            _flushBlks[b + 1] = blk
            _flushSlots[b + 1] = sl
            a = a + 1
        }

        SipAbi.MemoryFence()
        var pos int32 = 0
        while pos < count {
            let runStart = _flushBlks[pos]
            var runLen int32 = 1
            var slotsContig = (_flushSlots[pos] >= 0)
            while (pos + runLen) < count && runLen < 128 && _flushBlks[pos + runLen] == (runStart + uint64(runLen)) {
                if _flushSlots[pos + runLen] != (_flushSlots[pos] + runLen) {
                    slotsContig = false
                }
                runLen = runLen + 1
            }
            if runLen == 1 {
                if !_volume.WriteBlocks4K(SlotStagingPage(_flushSlots[pos]), runStart, 1U) {
                    return false
                }
            } else if slotsContig {
                if !_volume.WriteBlocks4K(SlotStagingPage(_flushSlots[pos]), runStart, uint32(runLen)) {
                    return false
                }
            } else {
                var j int32 = 0
                while j < runLen {
                    SipAbi.MemCopy(_dmaBase + ((2UL + uint64(j)) * 4096UL), SlotVaddr(_flushSlots[pos + j]), 4096UL)
                    j = j + 1
                }
                SipAbi.MemoryFence()
                if !_volume.WriteBlocks4K(2UL, runStart, uint32(runLen)) {
                    return false
                }
            }
            pos = pos + runLen
        }
        return true
    }

    /// Clears dirty and current-transaction CoW ownership flags on all cache slots after the new superblock commits durably.
    public func MarkAllCommitted() void {
        var i int32 = 0
        while i < SlotCapacity {
            _slotDirty[i] = 0U
            _slotBornCurrentTx[i] = 0U
            i = i + 1
        }
        _evictedCowCount = 0
        DirtyCount = 0
    }

    /// Releases all heap-allocated arrays owned by this cache instance.
    public func Release() void {
        SipHeap.Release(_slotDiskBlk)
        SipHeap.Release(_slotDirty)
        SipHeap.Release(_slotBornCurrentTx)
        SipHeap.Release(_slotPinDepth)
        SipHeap.Release(_slotLastTick)
        SipHeap.Release(_hashBuckets)
        SipHeap.Release(_evictedCow)
        SipHeap.Release(_flushBlks)
        SipHeap.Release(_flushSlots)
    }

    /// Looks up the resident slot index for <paramref name="diskBlk"/> in O(1) expected time.
    /// @param diskBlk On-disk 4 KB block index.
    /// @returns Zero-based slot index, or -1 if absent.
    private func FindSlot(diskBlk uint64) int32 {
        var idx = HashBlock(diskBlk)
        var step int32 = 0
        while step < HashCapacity {
            let v = _hashBuckets[idx]
            if v == 0 {
                return -1
            }
            if v != HashTombstone {
                let s = v - 1
                if _slotDiskBlk[s] == diskBlk {
                    return s
                }
            }
            idx = (idx + 1) & HashMask
            step = step + 1
        }
        return -1
    }

    /// Selects an unused slot, LRU clean unpinned slot, or incrementally flushes and reuses an LRU dirty unpinned current-tx CoW slot.
    /// @returns Zero-based slot index, or -1 if every slot is pinned or dirty writeback failed.
    private func SelectVictimSlot() int32 {
        var bestCleanSlot int32 = -1
        var bestCleanTick uint64 = 0xFFFFFFFFFFFFFFFFUL
        var bestDirtyCowSlot int32 = -1
        var bestDirtyCowTick uint64 = 0xFFFFFFFFFFFFFFFFUL
        var i int32 = 0
        while i < SlotCapacity {
            if _slotDiskBlk[i] == 0UL && _slotPinDepth[i] == 0U {
                return i
            }
            if _slotPinDepth[i] == 0U {
                if _slotDirty[i] == 0U {
                    if _slotLastTick[i] < bestCleanTick {
                        bestCleanTick = _slotLastTick[i]
                        bestCleanSlot = i
                    }
                } else if _slotBornCurrentTx[i] != 0U && _slotLastTick[i] < bestDirtyCowTick {
                    bestDirtyCowTick = _slotLastTick[i]
                    bestDirtyCowSlot = i
                }
            }
            i = i + 1
        }
        if bestCleanSlot >= 0 {
            return bestCleanSlot
        }
        if bestDirtyCowSlot >= 0 {
            SipAbi.MemoryFence()
            if !_volume.WriteBlocks4K(SlotStagingPage(bestDirtyCowSlot), _slotDiskBlk[bestDirtyCowSlot], 1U) {
                return -1
            }
            _slotDirty[bestDirtyCowSlot] = 0U
            if DirtyCount > 0 {
                DirtyCount = DirtyCount - 1
            }
            return bestDirtyCowSlot
        }
        return -1
    }

    /// Checks whether <paramref name="diskBlk"/> was recorded as an evicted current-transaction CoW block.
    /// @param diskBlk On-disk 4 KB block index.
    /// @returns True when <paramref name="diskBlk"/> belongs to the active uncommitted CoW transaction.
    private func IsEvictedCowBlock(diskBlk uint64) bool {
        var lo int32 = 0
        var hi = _evictedCowCount - 1
        while lo <= hi {
            let mid = (lo + hi) >> 1
            let v = _evictedCow[mid]
            if v == diskBlk {
                return true
            }
            if v < diskBlk {
                lo = mid + 1
            } else {
                hi = mid - 1
            }
        }
        return false
    }

    /// Inserts <paramref name="diskBlk"/> into the sorted evicted-CoW tracking array, growing capacity dynamically.
    /// @param diskBlk On-disk 4 KB block index born in the current transaction.
    private func RecordEvictedCow(diskBlk uint64) void {
        var lo int32 = 0
        var hi = _evictedCowCount - 1
        while lo <= hi {
            let mid = (lo + hi) >> 1
            let v = _evictedCow[mid]
            if v == diskBlk {
                return
            }
            if v < diskBlk {
                lo = mid + 1
            } else {
                hi = mid - 1
            }
        }
        if _evictedCowCount >= _evictedCowCap {
            let nextCap = if _evictedCowCap == 0 {
                64
            } else {
                _evictedCowCap * 2
            }
            let next = [nextCap]uint64{}
            var i int32 = 0
            while i < _evictedCowCount {
                next[i] = _evictedCow[i]
                i = i + 1
            }
            let old = _evictedCow
            _evictedCow = next
            _evictedCowCap = nextCap
            SipHeap.Release(old)
        }
        var j = _evictedCowCount
        while j > lo {
            _evictedCow[j] = _evictedCow[j - 1]
            j = j - 1
        }
        _evictedCow[lo] = diskBlk
        _evictedCowCount = _evictedCowCount + 1
    }

    /// Inserts (<paramref name="diskBlk"/>, <paramref name="slot"/>) into the open-addressed lookup table.
    /// @param diskBlk On-disk 4 KB block index.
    /// @param slot Zero-based cache slot index.
    private func HashInsert(diskBlk uint64, slot int32) void {
        var idx = HashBlock(diskBlk)
        var step int32 = 0
        while step < HashCapacity {
            let v = _hashBuckets[idx]
            if v == 0 || v == HashTombstone {
                _hashBuckets[idx] = slot + 1
                return
            }
            idx = (idx + 1) & HashMask
            step = step + 1
        }
    }

    /// Removes (<paramref name="diskBlk"/>, <paramref name="slot"/>) from the open-addressed lookup table using a tombstone.
    /// @param diskBlk On-disk 4 KB block index.
    /// @param slot Zero-based cache slot index.
    private func HashRemove(diskBlk uint64, slot int32) void {
        var idx = HashBlock(diskBlk)
        var step int32 = 0
        while step < HashCapacity {
            let v = _hashBuckets[idx]
            if v == 0 {
                return
            }
            if v == (slot + 1) {
                _hashBuckets[idx] = HashTombstone
                return
            }
            idx = (idx + 1) & HashMask
            step = step + 1
        }
    }

    /// Computes a well-mixed hash bucket index for <paramref name="diskBlk"/>.
    /// @param diskBlk On-disk 4 KB block index.
    /// @returns Bucket index in 0..1023.
    private func HashBlock(diskBlk uint64) int32 {
        let x = (diskBlk ^ (diskBlk >> 30)) * 0xBF58476D1CE4E5B9UL
        let y = (x ^ (x >> 27)) * 0x94D049BB133111EBUL
        return int32((y ^ (y >> 31)) & uint64(HashMask))
    }
}
