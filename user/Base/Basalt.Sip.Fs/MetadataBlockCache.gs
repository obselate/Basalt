package Basalt.Sip.Fs

import Basalt.Sip.Common
import Basalt.Sip.Heap

/// Zero-copy 382-slot DMA-resident Copy-on-Write metadata block cache mapped inside pages 130..511 of DmaStagingBase.
public class MetadataBlockCache {
    /// Starting 4 KiB page index inside DmaStagingBase reserved for cached metadata blocks.
    public const StartStagingPage uint64 = 130UL

    /// Number of 4 KiB metadata block slots hosted inside the 2 MiB DMA staging VMO (512 - 130 = 382).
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

    /// Virtual base address of the 2 MiB DMA staging VMO.
    private let _dmaBase uint64

    /// Disk 4 KiB block index currently resident in each cache slot (0 means unused).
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

    /// Monotonic access clock counter.
    private var _clock uint64

    /// Exact count of currently dirty metadata cache slots.
    public var DirtyCount int32

    /// Initializes a new zero-copy metadata block cache backed by <paramref name="volume"/>.
    /// @param volume Volume transport providing ReadBlocks4K and WriteBlocks4K.
    /// @param dmaBase Mapped virtual base address of the 2 MiB DMA staging VMO.
    public init(volume BasaltFsVolume, dmaBase uint64) {
        _volume = volume
        _dmaBase = dmaBase
        _slotDiskBlk = [382]uint64{}
        _slotDirty = [382]uint8{}
        _slotBornCurrentTx = [382]uint8{}
        _slotPinDepth = [382]uint16{}
        _slotLastTick = [382]uint64{}
        _hashBuckets = [1024]int32{}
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
        _clock = 1UL
        DirtyCount = 0
    }

    /// Returns the mapped virtual base address of 4 KiB metadata cache slot <paramref name="slot"/>.
    /// @param slot Zero-based cache slot index (0..381).
    /// @returns Mapped 4 KiB virtual address inside DmaStagingBase.
    public func SlotVaddr(slot int32) uint64 -> _dmaBase + ((StartStagingPage + uint64(slot)) * 4096UL)

    /// Returns the DMA staging page index corresponding to cache slot <paramref name="slot"/>.
    /// @param slot Zero-based cache slot index (0..381).
    /// @returns 4 KiB page index inside DmaStagingBase (130..511).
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

    /// Returns true when <paramref name="diskBlk"/> was allocated during the current uncommitted CoW transaction.
    /// @param diskBlk On-disk 4 KiB block index.
    /// @returns True when <paramref name="diskBlk"/> is resident and safe for in-place CoW mutation within the active transaction.
    public func IsBornInCurrentTx(diskBlk uint64) bool {
        let slot = FindSlot(diskBlk)
        return slot >= 0 && _slotBornCurrentTx[slot] != 0U
    }

    /// Marks cache slot <paramref name="slot"/> dirty so it will be flushed before the next superblock commit.
    /// @param slot Zero-based cache slot index.
    public func MarkDirty(slot int32) void {
        if slot >= 0 && slot < SlotCapacity && _slotDirty[slot] == 0U {
            _slotDirty[slot] = 1U
            DirtyCount = DirtyCount + 1
        }
    }

    /// Loads on-disk 4 KiB metadata block <paramref name="diskBlk"/> into cache on a miss and returns its slot index.
    /// @param diskBlk On-disk 4 KiB block index (must be >= 2).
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
            HashRemove(_slotDiskBlk[slot], slot)
        }
        _slotDiskBlk[slot] = 0UL
        _slotDirty[slot] = 0U
        _slotBornCurrentTx[slot] = 0U
        if !_volume.ReadBlocks4K(SlotStagingPage(slot), diskBlk, 1U) {
            return false
        }
        _slotDiskBlk[slot] = diskBlk
        _clock = _clock + 1UL
        _slotLastTick[slot] = _clock
        HashInsert(diskBlk, slot)
        outSlot = slot
        return true
    }

    /// Initializes a brand-new zeroed Copy-on-Write metadata block at <paramref name="newDiskBlk"/> in cache and marks it dirty and born in the current transaction.
    /// @param newDiskBlk Newly allocated free 4 KiB disk block index (must be >= 2).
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
    /// @param newDiskBlk Newly allocated free 4 KiB disk block index (must be >= 2).
    /// @param srcVaddr Mapped 4 KiB source virtual address to copy.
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
        let maxWrites = if tearHalfway {
            (DirtyCount + 1) >> 1
        } else {
            SlotCapacity
        }
        var written int32 = 0
        var i int32 = 0
        while i < SlotCapacity {
            if _slotDiskBlk[i] != 0UL && _slotDirty[i] != 0U {
                SipAbi.MemoryFence()
                if !_volume.WriteBlocks4K(SlotStagingPage(i), _slotDiskBlk[i], 1U) {
                    return false
                }
                written = written + 1
                if tearHalfway && written >= maxWrites {
                    return true
                }
            }
            i = i + 1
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
    }

    /// Looks up the resident slot index for <paramref name="diskBlk"/> in O(1) expected time.
    /// @param diskBlk On-disk 4 KiB block index.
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

    /// Selects an unused slot or the least-recently-used clean unpinned slot for eviction.
    /// @returns Zero-based slot index, or -1 if every slot is dirty or pinned.
    private func SelectVictimSlot() int32 {
        var bestSlot int32 = -1
        var bestTick uint64 = 0xFFFFFFFFFFFFFFFFUL
        var i int32 = 0
        while i < SlotCapacity {
            if _slotDiskBlk[i] == 0UL && _slotPinDepth[i] == 0U {
                return i
            }
            if _slotDirty[i] == 0U && _slotPinDepth[i] == 0U && _slotLastTick[i] < bestTick {
                bestTick = _slotLastTick[i]
                bestSlot = i
            }
            i = i + 1
        }
        return bestSlot
    }

    /// Inserts (<paramref name="diskBlk"/>, <paramref name="slot"/>) into the open-addressed lookup table.
    /// @param diskBlk On-disk 4 KiB block index.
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
    /// @param diskBlk On-disk 4 KiB block index.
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
    /// @param diskBlk On-disk 4 KiB block index.
    /// @returns Bucket index in 0..1023.
    private func HashBlock(diskBlk uint64) int32 {
        let x = (diskBlk ^ (diskBlk >> 30)) * 0xBF58476D1CE4E5B9UL
        let y = (x ^ (x >> 27)) * 0x94D049BB133111EBUL
        return int32((y ^ (y >> 31)) & uint64(HashMask))
    }
}
