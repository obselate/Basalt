package Basalt.Sip.Fs

import Basalt.Sip.Common

/// Copy-on-Write file extent map managing 4 inline extents inside each 128-byte inode record plus a 2-level CoW Extent Tree (up to 131,076 extents per file).
public shared class ExtentMap {
    /// Number of (PhysStartBlk4K, BlockCount4K) extents stored inline inside an inode record (+0x40..+0x7F).
    public const InlineCapacity uint32 = 4U

    /// Number of 16-byte extents stored inside one 4 KiB extent-tree leaf page.
    public const ExtentsPerLeaf uint32 = 256U

    /// Maximum total extents supported per file (4 inline + 512 leaves x 256 extents = 131,076).
    public const MaxExtents uint32 = 131076U

    /// Appends (<paramref name="physStart"/>, <paramref name="blockCount"/>) to an inode's extent map, coalescing adjacent physical runs and spilling cleanly past 4 inline extents into a 2-level CoW Extent Tree.
    /// @param cache Shared metadata block cache.
    /// @param alloc Shared Copy-on-Write block allocator.
    /// @param rec16 In-memory 16-qword copy of the 128-byte inode record updated in place.
    /// @param physStart Starting physical 4 KiB disk block index.
    /// @param blockCount Contiguous 4 KiB block count (> 0).
    /// @returns True when the extent was coalesced or appended cleanly.
    public func AppendExtent(
        cache MetadataBlockCache,
        alloc AllocationGroupAllocator,
        rec16[]uint64,
        physStart uint64,
        blockCount uint64
    ) bool {
        if blockCount == 0UL || physStart < 2UL {
            return false
        }
        let extCount = uint32(rec16[6] & 0xFFFFFFFFUL)
        let extRoot = rec16[7]

        if extCount > 0U {
            let lastIdx = extCount - 1U
            if lastIdx < InlineCapacity {
                let qBase = 8 + int32(lastIdx * 2U)
                let prevStart = rec16[qBase]
                let prevLen = rec16[qBase + 1]
                if (prevStart + prevLen) == physStart {
                    rec16[qBase + 1] = prevLen + blockCount
                    return true
                }
            } else if extRoot != 0UL {
                let treeIdx = lastIdx - InlineCapacity
                let leafIdx = uint64(treeIdx >> 8)
                let slotInLeaf = uint64(treeIdx & 255U)
                var rSlot int32 = -1
                if cache.ReadBlock(extRoot, out rSlot) {
                    let leafBlk = SipAbi.ReadU64(cache.SlotVaddr(rSlot) + (leafIdx * 8UL))
                    var lSlot int32 = -1
                    if leafBlk != 0UL && cache.ReadBlock(leafBlk, out lSlot) {
                        let eOff = slotInLeaf * 16UL
                        let prevStart = SipAbi.ReadU64(cache.SlotVaddr(lSlot) + eOff)
                        let prevLen = SipAbi.ReadU64(cache.SlotVaddr(lSlot) + eOff + 8UL)
                        if (prevStart + prevLen) == physStart {
                            var newRoot uint64 = 0UL
                            var cowR int32 = -1
                            if !alloc.EnsureBlockCow(extRoot, out newRoot, out cowR) {
                                return false
                            }
                            rec16[7] = newRoot
                            var newLeaf uint64 = 0UL
                            var cowL int32 = -1
                            if !alloc.EnsureBlockCow(leafBlk, out newLeaf, out cowL) {
                                return false
                            }
                            if newLeaf != leafBlk {
                                if !cache.ReadBlock(newRoot, out cowR) {
                                    return false
                                }
                                SipAbi.WriteU64(cache.SlotVaddr(cowR) + (leafIdx * 8UL), newLeaf)
                                cache.MarkDirty(cowR)
                            }
                            if !cache.ReadBlock(newLeaf, out cowL) {
                                return false
                            }
                            SipAbi.WriteU64(cache.SlotVaddr(cowL) + eOff + 8UL, prevLen + blockCount)
                            cache.MarkDirty(cowL)
                            return true
                        }
                    }
                }
            }
        }

        if extCount >= MaxExtents {
            return false
        }
        if extCount < InlineCapacity {
            let qBase = 8 + int32(extCount * 2U)
            rec16[qBase] = physStart
            rec16[qBase + 1] = blockCount
            rec16[6] = (rec16[6] & 0xFFFFFFFF00000000UL) | uint64(extCount + 1U)
            return true
        }

        let treeIdx = extCount - InlineCapacity
        let leafIdx = uint64(treeIdx >> 8)
        let slotInLeaf = uint64(treeIdx & 255U)

        var newRoot uint64 = 0UL
        var rootSlot int32 = -1
        if !alloc.EnsureBlockCow(extRoot, out newRoot, out rootSlot) {
            return false
        }
        rec16[7] = newRoot
        let oldLeaf = SipAbi.ReadU64(cache.SlotVaddr(rootSlot) + (leafIdx * 8UL))

        var newLeaf uint64 = 0UL
        var leafSlot int32 = -1
        if !alloc.EnsureBlockCow(oldLeaf, out newLeaf, out leafSlot) {
            return false
        }
        if newLeaf != oldLeaf {
            if !cache.ReadBlock(newRoot, out rootSlot) {
                return false
            }
            SipAbi.WriteU64(cache.SlotVaddr(rootSlot) + (leafIdx * 8UL), newLeaf)
            cache.MarkDirty(rootSlot)
        }
        if !cache.ReadBlock(newLeaf, out leafSlot) {
            return false
        }
        let eOff = slotInLeaf * 16UL
        SipAbi.WriteU64(cache.SlotVaddr(leafSlot) + eOff + 0UL, physStart)
        SipAbi.WriteU64(cache.SlotVaddr(leafSlot) + eOff + 8UL, blockCount)
        cache.MarkDirty(leafSlot)
        rec16[6] = (rec16[6] & 0xFFFFFFFF00000000UL) | uint64(extCount + 1U)
        return true
    }

    /// Resolves logical 4 KiB file block <paramref name="logicalBlk"/> to its physical disk block and remaining contiguous run length.
    /// @param cache Shared metadata block cache.
    /// @param rec16 In-memory 16-qword copy of the file's 128-byte inode record.
    /// @param logicalBlk Zero-based logical 4 KiB block index inside the file.
    /// @param outPhysBlk Receives the matching physical 4 KiB disk block index.
    /// @param outRunBlocks Receives the remaining contiguous blocks available from <paramref name="outPhysBlk"/>.
    /// @returns True when <paramref name="logicalBlk"/> fell within the file's extent list.
    public func ResolveLogicalBlock(
        cache MetadataBlockCache,
        rec16[]uint64,
        logicalBlk uint64,
        out outPhysBlk uint64,
        out outRunBlocks uint64
    ) bool {
        outPhysBlk = 0UL
        outRunBlocks = 0UL
        let extCount = uint32(rec16[6] & 0xFFFFFFFFUL)
        let extRoot = rec16[7]
        var curLogical uint64 = 0UL

        let inlineLim = if extCount < InlineCapacity {
            extCount
        } else {
            InlineCapacity
        }
        var i uint32 = 0U
        while i < inlineLim {
            let qBase = 8 + int32(i * 2U)
            let pStart = rec16[qBase]
            let pLen = rec16[qBase + 1]
            if logicalBlk >= curLogical && logicalBlk < (curLogical + pLen) {
                let delta = logicalBlk - curLogical
                outPhysBlk = pStart + delta
                outRunBlocks = pLen - delta
                return true
            }
            curLogical = curLogical + pLen
            i = i + 1U
        }

        if extCount <= InlineCapacity || extRoot == 0UL {
            return false
        }
        let treeCount = extCount - InlineCapacity
        let leafCount = (treeCount + ExtentsPerLeaf - 1U) >> 8
        var leafIdx uint32 = 0U
        while leafIdx < leafCount {
            var rSlot int32 = -1
            if !cache.ReadBlock(extRoot, out rSlot) {
                return false
            }
            let leafBlk = SipAbi.ReadU64(cache.SlotVaddr(rSlot) + (uint64(leafIdx) * 8UL))
            if leafBlk == 0UL {
                return false
            }
            var lSlot int32 = -1
            if !cache.ReadBlock(leafBlk, out lSlot) {
                return false
            }
            let lv = cache.SlotVaddr(lSlot)
            let rem = treeCount - (leafIdx * ExtentsPerLeaf)
            let inLeaf = if rem > ExtentsPerLeaf {
                ExtentsPerLeaf
            } else {
                rem
            }
            var j uint32 = 0U
            while j < inLeaf {
                let eOff = uint64(j) * 16UL
                let pStart = SipAbi.ReadU64(lv + eOff)
                let pLen = SipAbi.ReadU64(lv + eOff + 8UL)
                if logicalBlk >= curLogical && logicalBlk < (curLogical + pLen) {
                    let delta = logicalBlk - curLogical
                    outPhysBlk = pStart + delta
                    outRunBlocks = pLen - delta
                    return true
                }
                curLogical = curLogical + pLen
                j = j + 1U
            }
            leafIdx = leafIdx + 1U
        }
        return false
    }

    /// Enqueues all file data extents and extent-tree metadata blocks onto <paramref name="alloc"/>'s deferred-free list.
    /// @param cache Shared metadata block cache.
    /// @param alloc Shared Copy-on-Write block allocator.
    /// @param rec16 In-memory 16-qword copy of the file's 128-byte inode record.
    public func DeferFreeAll(cache MetadataBlockCache, alloc AllocationGroupAllocator, rec16[]uint64) void {
        let extCount = uint32(rec16[6] & 0xFFFFFFFFUL)
        let extRoot = rec16[7]

        let inlineLim = if extCount < InlineCapacity {
            extCount
        } else {
            InlineCapacity
        }
        var i uint32 = 0U
        while i < inlineLim {
            let qBase = 8 + int32(i * 2U)
            alloc.DeferFreeExtent(rec16[qBase], rec16[qBase + 1])
            i = i + 1U
        }

        if extCount > InlineCapacity && extRoot != 0UL {
            let treeCount = extCount - InlineCapacity
            let leafCount = (treeCount + ExtentsPerLeaf - 1U) >> 8
            var leafIdx uint32 = 0U
            while leafIdx < leafCount {
                var rSlot int32 = -1
                if cache.ReadBlock(extRoot, out rSlot) {
                    let leafBlk = SipAbi.ReadU64(cache.SlotVaddr(rSlot) + (uint64(leafIdx) * 8UL))
                    if leafBlk != 0UL {
                        var lSlot int32 = -1
                        if cache.ReadBlock(leafBlk, out lSlot) {
                            let lv = cache.SlotVaddr(lSlot)
                            let rem = treeCount - (leafIdx * ExtentsPerLeaf)
                            let inLeaf = if rem > ExtentsPerLeaf {
                                ExtentsPerLeaf
                            } else {
                                rem
                            }
                            var j uint32 = 0U
                            while j < inLeaf {
                                let eOff = uint64(j) * 16UL
                                alloc.DeferFreeExtent(SipAbi.ReadU64(lv + eOff), SipAbi.ReadU64(lv + eOff + 8UL))
                                j = j + 1U
                            }
                        }
                        alloc.DeferFreeExtent(leafBlk, 1UL)
                    }
                }
                leafIdx = leafIdx + 1U
            }
            alloc.DeferFreeExtent(extRoot, 1UL)
        }
    }
}
