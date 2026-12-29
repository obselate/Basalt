package Basalt.Sip.Fs

import Basalt.Sip.Common
import Basalt.Sip.Heap

/// Copy-on-Write 1-or-2-level 510-bucket hashed UTF-8 directory tree supporting 1..255 byte validated names, O(1) lookup, legacy 64-byte listings, and paginated UTF-8 listings.
public class DirectoryTree {
    /// Magic header identifying a 4 KB packed directory leaf block ("DLF2").
    public const LeafMagic uint32 = 0x444C4632U

    /// Magic header identifying a 4 KB 510-bucket hashed directory root block ("DIR2").
    public const RootMagic uint32 = 0x44495232U

    /// Byte size of the 16-byte leaf header ([Magic:4, EntryCount:2, UsedBytes:2, NextOverflowBlk:8]).
    private const LeafHeaderBytes uint32 = 16U

    /// Number of hash bucket pointers stored inside a 4 KB "DIR2" root block ((4096 - 16) / 8 = 510).
    private const BucketCount uint64 = 510UL

    /// Fixed byte header size of one variable-length directory entry before UTF-8 name bytes.
    private const EntryHeaderBytes uint32 = 24U

    /// Shared metadata block cache.
    private let _cache MetadataBlockCache

    /// Shared Copy-on-Write allocation group block allocator.
    private let _alloc AllocationGroupAllocator

    /// Reusable leaf-chain ancestor scratch array avoiding per-unlink heap allocations.
    private let _tmpChainBlks[]uint64

    /// Initializes a new Copy-on-Write directory tree manager.
    /// @param cache Shared metadata block cache.
    /// @param alloc Shared Copy-on-Write block allocator.
    public init(cache MetadataBlockCache, alloc AllocationGroupAllocator) {
        _cache = cache
        _alloc = alloc
        _tmpChainBlks = [128]uint64{}
    }

    /// Releases heap arrays owned by this directory tree manager.
    public func Release() void {
        SipHeap.Release(_tmpChainBlks)
    }

    /// Searches directory tree <paramref name="dirRootBlk"/> for an exact UTF-8 match of (<paramref name="nameVaddr"/>, <paramref name="nameLen"/>).
    /// @param dirRootBlk On-disk 4 KB root block of the directory (0 means empty).
    /// @param nameVaddr Readable virtual base address of the validated UTF-8 filename.
    /// @param nameLen Byte length of the filename (1..255).
    /// @param outChildInode Receives the matching child inode identifier, or 0 if absent.
    /// @param outKind Receives the matching child inode kind, or 0 if absent.
    /// @returns True when a matching entry was found.
    public func FindChild(
        dirRootBlk uint64,
        nameVaddr uint64,
        nameLen uint32,
        out outChildInode uint32,
        out outKind uint32
    ) bool {
        outChildInode = 0U
        outKind = 0U
        if dirRootBlk == 0UL || nameLen == 0U || nameLen > SipServiceProtocol.MaxUtf8NameBytes {
            return false
        }
        let nameHash = SipServiceProtocol.ComputeFnv1a64(nameVaddr, uint64(nameLen))
        var rootSlot int32 = -1
        if !_cache.ReadBlock(dirRootBlk, out rootSlot) {
            return false
        }
        let magic = SipAbi.ReadU32(_cache.SlotVaddr(rootSlot))
        if magic == LeafMagic {
            return FindInLeafChain(dirRootBlk, nameHash, nameVaddr, nameLen, out outChildInode, out outKind)
        }
        if magic == RootMagic {
            let bucketIdx = nameHash % BucketCount
            let bucketBlk = SipAbi.ReadU64(_cache.SlotVaddr(rootSlot) + 16UL + (bucketIdx * 8UL))
            if bucketBlk == 0UL {
                return false
            }
            return FindInLeafChain(bucketBlk, nameHash, nameVaddr, nameLen, out outChildInode, out outKind)
        }
        return false
    }

    /// Inserts a new unique UTF-8 directory entry into <paramref name="dirRootBlk"/>, automatically promoting a full single leaf to a 510-bucket "DIR2" hash root.
    /// @param dirRootBlk Directory tree root block updated in place after Copy-on-Write mutation.
    /// @param nameVaddr Readable virtual base address of the validated UTF-8 filename.
    /// @param nameLen Byte length of the filename (1..255).
    /// @param childInode Child inode identifier to store.
    /// @param childKind Child inode kind (KindDirectory or KindFile).
    /// @returns True when the entry was inserted cleanly.
    public func InsertChild(
        ref dirRootBlk uint64,
        nameVaddr uint64,
        nameLen uint32,
        childInode uint32,
        childKind uint32
    ) bool {
        if nameLen == 0U || nameLen > SipServiceProtocol.MaxUtf8NameBytes || childInode == 0U {
            return false
        }
        let nameHash = SipServiceProtocol.ComputeFnv1a64(nameVaddr, uint64(nameLen))
        let recLen = ComputeRecLen(nameLen)

        if dirRootBlk == 0UL {
            var leafBlk uint64 = 0UL
            var leafSlot int32 = -1
            if !_alloc.EnsureBlockCow(0UL, out leafBlk, out leafSlot) {
                return false
            }
            InitEmptyLeaf(_cache.SlotVaddr(leafSlot), 0UL)
            AppendRecordToLeaf(_cache.SlotVaddr(leafSlot), childInode, nameHash, childKind, nameVaddr, nameLen, recLen)
            _cache.MarkDirty(leafSlot)
            dirRootBlk = leafBlk
            return true
        }

        var rootSlot int32 = -1
        if !_cache.ReadBlock(dirRootBlk, out rootSlot) {
            return false
        }
        let magic = SipAbi.ReadU32(_cache.SlotVaddr(rootSlot))
        if magic == LeafMagic {
            let used = uint32(SipAbi.ReadU16(_cache.SlotVaddr(rootSlot) + 6UL))
            if (used + recLen) <= 4096U {
                var newLeafBlk uint64 = 0UL
                var newLeafSlot int32 = -1
                if !_alloc.EnsureBlockCow(dirRootBlk, out newLeafBlk, out newLeafSlot) {
                    return false
                }
                AppendRecordToLeaf(
                    _cache.SlotVaddr(newLeafSlot),
                    childInode,
                    nameHash,
                    childKind,
                    nameVaddr,
                    nameLen,
                    recLen
                )
                _cache.MarkDirty(newLeafSlot)
                dirRootBlk = newLeafBlk
                return true
            }
            if !PromoteSingleLeafToHashRoot(ref dirRootBlk) {
                return false
            }
        }

        return InsertIntoHashRoot(ref dirRootBlk, childInode, nameHash, childKind, nameVaddr, nameLen, recLen)
    }

    /// Removes the matching UTF-8 entry from <paramref name="dirRootBlk"/> via Copy-on-Write and defers any emptied leaf blocks.
    /// @param dirRootBlk Directory tree root block updated in place after Copy-on-Write mutation.
    /// @param nameVaddr Readable virtual base address of the validated UTF-8 filename.
    /// @param nameLen Byte length of the filename (1..255).
    /// @param outRemovedInode Receives the removed child inode identifier.
    /// @returns True when the entry existed and was removed cleanly.
    public func RemoveChild(ref dirRootBlk uint64, nameVaddr uint64, nameLen uint32, out outRemovedInode uint32) bool {
        outRemovedInode = 0U
        if dirRootBlk == 0UL || nameLen == 0U || nameLen > SipServiceProtocol.MaxUtf8NameBytes {
            return false
        }
        let nameHash = SipServiceProtocol.ComputeFnv1a64(nameVaddr, uint64(nameLen))
        var rootSlot int32 = -1
        if !_cache.ReadBlock(dirRootBlk, out rootSlot) {
            return false
        }
        let magic = SipAbi.ReadU32(_cache.SlotVaddr(rootSlot))
        if magic == LeafMagic {
            var newHead = dirRootBlk
            if !RemoveFromLeafChain(ref newHead, nameHash, nameVaddr, nameLen, out outRemovedInode) {
                return false
            }
            dirRootBlk = newHead
            return true
        }
        if magic == RootMagic {
            let bucketIdx = nameHash % BucketCount
            let oldBucket = SipAbi.ReadU64(_cache.SlotVaddr(rootSlot) + 16UL + (bucketIdx * 8UL))
            if oldBucket == 0UL {
                return false
            }
            var newBucket = oldBucket
            if !RemoveFromLeafChain(ref newBucket, nameHash, nameVaddr, nameLen, out outRemovedInode) {
                return false
            }
            var newRoot uint64 = 0UL
            var cowRootSlot int32 = -1
            if !_alloc.EnsureBlockCow(dirRootBlk, out newRoot, out cowRootSlot) {
                return false
            }
            SipAbi.WriteU64(_cache.SlotVaddr(cowRootSlot) + 16UL + (bucketIdx * 8UL), newBucket)
            _cache.MarkDirty(cowRootSlot)
            dirRootBlk = newRoot
            return true
        }
        return false
    }

    /// Removes the directory entry referencing <paramref name="targetInode"/> from <paramref name="dirRootBlk"/> via Copy-on-Write without requiring the old filename.
    /// @param dirRootBlk Directory tree root block updated in place after Copy-on-Write mutation.
    /// @param targetInode Child inode identifier to detach from this directory.
    /// @returns True when a matching entry was located and removed cleanly.
    public func RemoveChildByInode(ref dirRootBlk uint64, targetInode uint32) bool {
        if dirRootBlk == 0UL || targetInode == 0U {
            return false
        }
        var rootSlot int32 = -1
        if !_cache.ReadBlock(dirRootBlk, out rootSlot) {
            return false
        }
        let magic = SipAbi.ReadU32(_cache.SlotVaddr(rootSlot))
        if magic == LeafMagic {
            var newHead = dirRootBlk
            if !RemoveByInodeFromLeafChain(ref newHead, targetInode) {
                return false
            }
            dirRootBlk = newHead
            return true
        }
        if magic == RootMagic {
            var b uint64 = 0UL
            while b < BucketCount {
                if !_cache.ReadBlock(dirRootBlk, out rootSlot) {
                    return false
                }
                let oldBucket = SipAbi.ReadU64(_cache.SlotVaddr(rootSlot) + 16UL + (b * 8UL))
                if oldBucket != 0UL {
                    var newBucket = oldBucket
                    if RemoveByInodeFromLeafChain(ref newBucket, targetInode) {
                        var newRoot uint64 = 0UL
                        var cowRootSlot int32 = -1
                        if !_alloc.EnsureBlockCow(dirRootBlk, out newRoot, out cowRootSlot) {
                            return false
                        }
                        SipAbi.WriteU64(_cache.SlotVaddr(cowRootSlot) + 16UL + (b * 8UL), newBucket)
                        _cache.MarkDirty(cowRootSlot)
                        dirRootBlk = newRoot
                        return true
                    }
                }
                b = b + 1UL
            }
        }
        return false
    }

    /// Scans a "DLF2" leaf chain for <paramref name="targetInode"/> and removes its record via Copy-on-Write.
    /// @param headBlk Chain head disk block index updated in place.
    /// @param targetInode Child inode identifier to remove.
    /// @returns True when the entry existed in this chain and was removed cleanly.
    private func RemoveByInodeFromLeafChain(ref headBlk uint64, targetInode uint32) bool {
        var depth int32 = 0
        var curBlk = headBlk
        var matchDepth int32 = -1
        var matchOff uint32 = 0U
        var matchRecLen uint32 = 0U

        while curBlk != 0UL && depth < 128 {
            _tmpChainBlks[depth] = curBlk
            var slot int32 = -1
            if !_cache.ReadBlock(curBlk, out slot) {
                return false
            }
            let lv = _cache.SlotVaddr(slot)
            let used = uint32(SipAbi.ReadU16(lv + 6UL))
            var off = LeafHeaderBytes
            while off < used && off <= 4096U {
                let rec = lv + uint64(off)
                let recLen = uint32(SipAbi.ReadU16(rec + 0x10UL))
                if recLen < EntryHeaderBytes || (off + recLen) > 4096U {
                    break
                }
                if uint32(SipAbi.ReadU64(rec + 0x00UL)) == targetInode {
                    matchDepth = depth
                    matchOff = off
                    matchRecLen = recLen
                    break
                }
                off = off + recLen
            }
            if matchDepth >= 0 {
                break
            }
            curBlk = SipAbi.ReadU64(lv + 8UL)
            depth = depth + 1
        }
        if matchDepth < 0 {
            return false
        }

        let targetBlk = _tmpChainBlks[matchDepth]
        var tSlot int32 = -1
        if !_cache.ReadBlock(targetBlk, out tSlot) {
            return false
        }
        let oldCount = SipAbi.ReadU16(_cache.SlotVaddr(tSlot) + 4UL)
        let nextBlk = SipAbi.ReadU64(_cache.SlotVaddr(tSlot) + 8UL)

        var childPtr uint64 = 0UL
        if oldCount <= 1U {
            _alloc.DeferFreeExtent(targetBlk, 1UL)
            childPtr = nextBlk
        } else {
            var newLeaf uint64 = 0UL
            var cowSlot int32 = -1
            if !_alloc.EnsureBlockCow(targetBlk, out newLeaf, out cowSlot) {
                return false
            }
            let lv = _cache.SlotVaddr(cowSlot)
            let used = uint32(SipAbi.ReadU16(lv + 6UL))
            let tailStart = matchOff + matchRecLen
            if tailStart < used {
                let tailBytes = used - tailStart
                var k uint32 = 0U
                while k < tailBytes {
                    SipAbi.WriteU8(lv + uint64(matchOff + k), SipAbi.ReadU8(lv + uint64(tailStart + k)))
                    k = k + 1U
                }
            }
            SipAbi.WriteU16(lv + 4UL, oldCount - 1U)
            SipAbi.WriteU16(lv + 6UL, uint16(used - matchRecLen))
            _cache.MarkDirty(cowSlot)
            childPtr = newLeaf
        }

        var d = matchDepth - 1
        while d >= 0 {
            var newPrev uint64 = 0UL
            var prevSlot int32 = -1
            if !_alloc.EnsureBlockCow(_tmpChainBlks[d], out newPrev, out prevSlot) {
                return false
            }
            SipAbi.WriteU64(_cache.SlotVaddr(prevSlot) + 8UL, childPtr)
            _cache.MarkDirty(prevSlot)
            childPtr = newPrev
            d = d - 1
        }
        headBlk = childPtr
        return true
    }

    /// Releases any remaining empty directory root or leaf blocks onto the deferred-free list when an empty directory is removed.
    /// @param dirRootBlk Directory tree root block index (0 if already empty).
    public func DeferFreeDirectoryTree(dirRootBlk uint64) void {
        if dirRootBlk == 0UL {
            return
        }
        var rootSlot int32 = -1
        if !_cache.ReadBlock(dirRootBlk, out rootSlot) {
            _alloc.DeferFreeExtent(dirRootBlk, 1UL)
            return
        }
        let magic = SipAbi.ReadU32(_cache.SlotVaddr(rootSlot))
        if magic == RootMagic {
            _cache.Pin(rootSlot)
            let rv = _cache.SlotVaddr(rootSlot)
            var b uint64 = 0UL
            while b < BucketCount {
                let chainHead = SipAbi.ReadU64(rv + 16UL + (b * 8UL))
                if chainHead != 0UL {
                    DeferFreeLeafChain(chainHead)
                }
                b = b + 1UL
            }
            _cache.Unpin(rootSlot)
            _alloc.DeferFreeExtent(dirRootBlk, 1UL)
        } else {
            DeferFreeLeafChain(dirRootBlk)
        }
    }

    /// Writes up to 64 legacy 64-byte directory entry records into <paramref name="dstVaddr"/> for backward-compatible FsOpListDir callers.
    /// @param dirRootBlk Directory tree root block index.
    /// @param parentInode Parent directory inode identifier stored in each record.
    /// @param inodeTree Inode tree used to populate file sizes, block counts, and hashes.
    /// @param dstVaddr Writable 4 KB destination buffer address.
    /// @param outCount Receives the number of 64-byte records written (0..64).
    public func ListLegacy64(
        dirRootBlk uint64,
        parentInode uint32,
        inodeTree InodeTree,
        dstVaddr uint64,
        out outCount uint64
    ) void {
        var truncated = false
        ListLegacy64Checked(dirRootBlk, parentInode, inodeTree, dstVaddr, out outCount, out truncated)
    }

    /// Writes up to 64 legacy 64-byte directory entry records into <paramref name="dstVaddr"/> and reports whether additional entries were truncated.
    /// @param dirRootBlk Directory tree root block index.
    /// @param parentInode Parent directory inode identifier stored in each record.
    /// @param inodeTree Inode tree used to populate file sizes, block counts, and hashes.
    /// @param dstVaddr Writable 4 KB destination buffer address.
    /// @param outCount Receives the number of 64-byte records written (0..64).
    /// @param outTruncated Receives true when more than 64 entries existed in the directory.
    public func ListLegacy64Checked(
        dirRootBlk uint64,
        parentInode uint32,
        inodeTree InodeTree,
        dstVaddr uint64,
        out outCount uint64,
        out outTruncated bool
    ) void {
        outCount = 0UL
        outTruncated = false
        SipAbi.MemZero(dstVaddr, 4096UL)
        if dirRootBlk == 0UL {
            return
        }
        var rootSlot int32 = -1
        if !_cache.ReadBlock(dirRootBlk, out rootSlot) {
            return
        }
        let magic = SipAbi.ReadU32(_cache.SlotVaddr(rootSlot))
        var count uint64 = 0UL
        var truncated = false
        if magic == LeafMagic {
            CollectLegacyLeafChain(dirRootBlk, parentInode, inodeTree, dstVaddr, ref count, ref truncated)
        } else if magic == RootMagic {
            var b uint64 = 0UL
            while b < BucketCount && !truncated {
                if !_cache.ReadBlock(dirRootBlk, out rootSlot) {
                    break
                }
                let chainHead = SipAbi.ReadU64(_cache.SlotVaddr(rootSlot) + 16UL + (b * 8UL))
                if chainHead != 0UL {
                    CollectLegacyLeafChain(chainHead, parentInode, inodeTree, dstVaddr, ref count, ref truncated)
                }
                b = b + 1UL
            }
        }
        outCount = count
        outTruncated = truncated
    }

    /// Writes paginated variable-length 8-byte-aligned UTF-8 directory records starting at linear entry index <paramref name="startCursor"/>.
    /// @param dirRootBlk Directory tree root block index.
    /// @param startCursor Zero-based linear entry cursor to resume from.
    /// @param inodeTree Inode tree used to populate byte lengths and content hashes.
    /// @param dstVaddr Writable output VMO virtual base address.
    /// @param dstBytes Total writable byte capacity of <paramref name="dstVaddr"/>.
    /// @param outCount Receives the number of entries written into this page.
    /// @param outNextCursor Receives the next cursor index, or 0 when the directory end has been reached.
    public func ListUtf8(
        dirRootBlk uint64,
        startCursor uint64,
        inodeTree InodeTree,
        dstVaddr uint64,
        dstBytes uint64,
        out outCount uint64,
        out outNextCursor uint64
    ) void {
        outCount = 0UL
        outNextCursor = 0UL
        if dirRootBlk == 0UL || dstBytes < 64UL {
            return
        }
        var rootSlot int32 = -1
        if !_cache.ReadBlock(dirRootBlk, out rootSlot) {
            return
        }
        let magic = SipAbi.ReadU32(_cache.SlotVaddr(rootSlot))
        var seen uint64 = 0UL
        var written uint64 = 0UL
        var usedBytes uint64 = 0UL
        var hitLimit = false

        if magic == LeafMagic {
            CollectUtf8LeafChain(
                dirRootBlk,
                startCursor,
                inodeTree,
                dstVaddr,
                dstBytes,
                ref seen,
                ref written,
                ref usedBytes,
                ref hitLimit
            )
        } else if magic == RootMagic {
            var b uint64 = 0UL
            while b < BucketCount && !hitLimit {
                if !_cache.ReadBlock(dirRootBlk, out rootSlot) {
                    break
                }
                let chainHead = SipAbi.ReadU64(_cache.SlotVaddr(rootSlot) + 16UL + (b * 8UL))
                if chainHead != 0UL {
                    CollectUtf8LeafChain(
                        chainHead,
                        startCursor,
                        inodeTree,
                        dstVaddr,
                        dstBytes,
                        ref seen,
                        ref written,
                        ref usedBytes,
                        ref hitLimit
                    )
                }
                b = b + 1UL
            }
        }
        outCount = written
        outNextCursor = if hitLimit {
            startCursor + written
        } else {
            0UL
        }
    }

    /// Computes the 8-byte-aligned record byte length for a UTF-8 filename of <paramref name="nameLen"/> bytes.
    /// @param nameLen Filename byte length (1..255).
    /// @returns Record byte size aligned to 8 bytes.
    private func ComputeRecLen(nameLen uint32) uint32 -> (EntryHeaderBytes + nameLen + 7U) & 0xFFFFFFF8U

    /// Initializes a 4 KB block as an empty "DLF2" directory leaf.
    /// @param vaddr Mapped 4 KB destination address.
    /// @param nextOverflow Next overflow leaf block index, or 0.
    private func InitEmptyLeaf(vaddr uint64, nextOverflow uint64) void {
        SipAbi.MemZero(vaddr, 4096UL)
        SipAbi.WriteU32(vaddr + 0UL, LeafMagic)
        SipAbi.WriteU16(vaddr + 4UL, 0U)
        SipAbi.WriteU16(vaddr + 6UL, uint16(LeafHeaderBytes))
        SipAbi.WriteU64(vaddr + 8UL, nextOverflow)
    }

    /// Appends one directory entry record to a "DLF2" leaf with verified remaining space.
    /// @param leafVaddr Mapped writable 4 KB leaf virtual base address.
    /// @param childInode Child inode identifier.
    /// @param nameHash 64-bit FNV-1a hash of the UTF-8 filename.
    /// @param childKind Child inode kind.
    /// @param nameVaddr Readable source virtual base address of the filename.
    /// @param nameLen Filename byte length.
    /// @param recLen Precomputed 8-byte-aligned record length.
    private func AppendRecordToLeaf(
        leafVaddr uint64,
        childInode uint32,
        nameHash uint64,
        childKind uint32,
        nameVaddr uint64,
        nameLen uint32,
        recLen uint32
    ) void {
        let used = uint32(SipAbi.ReadU16(leafVaddr + 6UL))
        let dst = leafVaddr + uint64(used)
        SipAbi.MemZero(dst, uint64(recLen))
        SipAbi.WriteU64(dst + 0x00UL, uint64(childInode))
        SipAbi.WriteU64(dst + 0x08UL, nameHash)
        SipAbi.WriteU16(dst + 0x10UL, uint16(recLen))
        SipAbi.WriteU8(dst + 0x12UL, uint8(childKind))
        SipAbi.WriteU8(dst + 0x13UL, uint8(nameLen))
        SipAbi.MemCopy(dst + uint64(EntryHeaderBytes), nameVaddr, uint64(nameLen))
        let count = SipAbi.ReadU16(leafVaddr + 4UL)
        SipAbi.WriteU16(leafVaddr + 4UL, count + 1U)
        SipAbi.WriteU16(leafVaddr + 6UL, uint16(used + recLen))
    }

    /// Scans a "DLF2" leaf overflow chain for an exact (hash, length, bytes) match.
    /// @param headBlk Starting leaf disk block index.
    /// @param nameHash 64-bit FNV-1a hash of the target filename.
    /// @param nameVaddr Target filename virtual base address.
    /// @param nameLen Target filename byte length.
    /// @param outChildInode Receives matching child inode identifier.
    /// @param outKind Receives matching child kind.
    /// @returns True when a matching entry was found.
    private func FindInLeafChain(
        headBlk uint64,
        nameHash uint64,
        nameVaddr uint64,
        nameLen uint32,
        out outChildInode uint32,
        out outKind uint32
    ) bool {
        outChildInode = 0U
        outKind = 0U
        var curBlk = headBlk
        var hops int32 = 0
        while curBlk != 0UL && uint64(hops) < _alloc.TotalBlocks4K {
            var slot int32 = -1
            if !_cache.ReadBlock(curBlk, out slot) {
                return false
            }
            let lv = _cache.SlotVaddr(slot)
            if SipAbi.ReadU32(lv) != LeafMagic {
                return false
            }
            let used = uint32(SipAbi.ReadU16(lv + 6UL))
            var off = LeafHeaderBytes
            while off < used && off <= 4096U {
                let rec = lv + uint64(off)
                let recLen = uint32(SipAbi.ReadU16(rec + 0x10UL))
                if recLen < EntryHeaderBytes || (off + recLen) > 4096U {
                    break
                }
                let eLen = uint32(SipAbi.ReadU8(rec + 0x13UL))
                if eLen == nameLen && SipAbi.ReadU64(rec + 0x08UL) == nameHash {
                    if BytesEqual(rec + uint64(EntryHeaderBytes), nameVaddr, nameLen) {
                        outChildInode = uint32(SipAbi.ReadU64(rec + 0x00UL))
                        outKind = uint32(SipAbi.ReadU8(rec + 0x12UL))
                        return true
                    }
                }
                off = off + recLen
            }
            curBlk = SipAbi.ReadU64(lv + 8UL)
            hops = hops + 1
        }
        return false
    }

    /// Promotes a full single "DLF2" leaf directory into a 2-level 510-bucket "DIR2" hash root via Copy-on-Write.
    /// @param dirRootBlk Single-leaf block updated in place to the new "DIR2" root block.
    /// @returns True when all existing entries were redistributed cleanly.
    private func PromoteSingleLeafToHashRoot(ref dirRootBlk uint64) bool {
        let oldLeafBlk = dirRootBlk
        var oldSlot int32 = -1
        if !_cache.ReadBlock(oldLeafBlk, out oldSlot) {
            return false
        }
        _cache.Pin(oldSlot)

        var newRootBlk uint64 = 0UL
        var newRootSlot int32 = -1
        if !_alloc.EnsureBlockCow(0UL, out newRootBlk, out newRootSlot) {
            _cache.Unpin(oldSlot)
            return false
        }
        let rv = _cache.SlotVaddr(newRootSlot)
        SipAbi.WriteU32(rv + 0UL, RootMagic)
        SipAbi.WriteU32(rv + 4UL, uint32(BucketCount))
        _cache.MarkDirty(newRootSlot)

        var rootCur = newRootBlk
        let oldVaddr = _cache.SlotVaddr(oldSlot)
        let used = uint32(SipAbi.ReadU16(oldVaddr + 6UL))
        var off = LeafHeaderBytes
        while off < used && off <= 4096U {
            let rec = oldVaddr + uint64(off)
            let recLen = uint32(SipAbi.ReadU16(rec + 0x10UL))
            if recLen < EntryHeaderBytes || (off + recLen) > 4096U {
                break
            }
            let cIno = uint32(SipAbi.ReadU64(rec + 0x00UL))
            let cHash = SipAbi.ReadU64(rec + 0x08UL)
            let cKind = uint32(SipAbi.ReadU8(rec + 0x12UL))
            let cLen = uint32(SipAbi.ReadU8(rec + 0x13UL))
            if !InsertIntoHashRoot(ref rootCur, cIno, cHash, cKind, rec + uint64(EntryHeaderBytes), cLen, recLen) {
                _cache.Unpin(oldSlot)
                return false
            }
            off = off + recLen
        }

        _cache.Unpin(oldSlot)
        _alloc.DeferFreeExtent(oldLeafBlk, 1UL)
        dirRootBlk = rootCur
        return true
    }

    /// Inserts one entry into the appropriate bucket leaf chain of a "DIR2" hash root via Copy-on-Write.
    /// @param dirRootBlk "DIR2" root block index updated in place.
    /// @param childInode Child inode identifier.
    /// @param nameHash 64-bit FNV-1a hash of the UTF-8 filename.
    /// @param childKind Child inode kind.
    /// @param nameVaddr Readable source virtual base address of the filename.
    /// @param nameLen Filename byte length.
    /// @param recLen Precomputed 8-byte-aligned record length.
    /// @returns True when the entry was inserted cleanly.
    private func InsertIntoHashRoot(
        ref dirRootBlk uint64,
        childInode uint32,
        nameHash uint64,
        childKind uint32,
        nameVaddr uint64,
        nameLen uint32,
        recLen uint32
    ) bool {
        let bucketIdx = nameHash % BucketCount
        var newRoot uint64 = 0UL
        var rootSlot int32 = -1
        if !_alloc.EnsureBlockCow(dirRootBlk, out newRoot, out rootSlot) {
            return false
        }
        dirRootBlk = newRoot
        let oldHead = SipAbi.ReadU64(_cache.SlotVaddr(rootSlot) + 16UL + (bucketIdx * 8UL))

        var newHead uint64 = 0UL
        var headSlot int32 = -1
        if oldHead == 0UL {
            if !_alloc.EnsureBlockCow(0UL, out newHead, out headSlot) {
                return false
            }
            InitEmptyLeaf(_cache.SlotVaddr(headSlot), 0UL)
            AppendRecordToLeaf(_cache.SlotVaddr(headSlot), childInode, nameHash, childKind, nameVaddr, nameLen, recLen)
            _cache.MarkDirty(headSlot)
        } else {
            var oldHeadSlot int32 = -1
            if !_cache.ReadBlock(oldHead, out oldHeadSlot) {
                return false
            }
            let used = uint32(SipAbi.ReadU16(_cache.SlotVaddr(oldHeadSlot) + 6UL))
            if (used + recLen) <= 4096U {
                if !_alloc.EnsureBlockCow(oldHead, out newHead, out headSlot) {
                    return false
                }
                AppendRecordToLeaf(
                    _cache.SlotVaddr(headSlot),
                    childInode,
                    nameHash,
                    childKind,
                    nameVaddr,
                    nameLen,
                    recLen
                )
                _cache.MarkDirty(headSlot)
            } else {
                if !_alloc.EnsureBlockCow(0UL, out newHead, out headSlot) {
                    return false
                }
                InitEmptyLeaf(_cache.SlotVaddr(headSlot), oldHead)
                AppendRecordToLeaf(
                    _cache.SlotVaddr(headSlot),
                    childInode,
                    nameHash,
                    childKind,
                    nameVaddr,
                    nameLen,
                    recLen
                )
                _cache.MarkDirty(headSlot)
            }
        }

        if !_cache.ReadBlock(dirRootBlk, out rootSlot) {
            return false
        }
        SipAbi.WriteU64(_cache.SlotVaddr(rootSlot) + 16UL + (bucketIdx * 8UL), newHead)
        _cache.MarkDirty(rootSlot)
        return true
    }

    /// Removes one matching entry from a "DLF2" leaf chain via Copy-on-Write, unlinking any leaf that becomes empty.
    /// @param headBlk Chain head disk block index updated in place (may become 0 if the chain becomes empty).
    /// @param nameHash 64-bit FNV-1a hash of the target filename.
    /// @param nameVaddr Readable source virtual base address of the target filename.
    /// @param nameLen Target filename byte length.
    /// @param outRemovedInode Receives the removed child inode identifier.
    /// @returns True when the entry was found and removed cleanly.
    private func RemoveFromLeafChain(
        ref headBlk uint64,
        nameHash uint64,
        nameVaddr uint64,
        nameLen uint32,
        out outRemovedInode uint32
    ) bool {
        outRemovedInode = 0U
        var depth int32 = 0
        var curBlk = headBlk
        var matchDepth int32 = -1
        var matchOff uint32 = 0U
        var matchRecLen uint32 = 0U

        while curBlk != 0UL && depth < 128 {
            _tmpChainBlks[depth] = curBlk
            var slot int32 = -1
            if !_cache.ReadBlock(curBlk, out slot) {
                return false
            }
            let lv = _cache.SlotVaddr(slot)
            let used = uint32(SipAbi.ReadU16(lv + 6UL))
            var off = LeafHeaderBytes
            while off < used && off <= 4096U {
                let rec = lv + uint64(off)
                let recLen = uint32(SipAbi.ReadU16(rec + 0x10UL))
                if recLen < EntryHeaderBytes || (off + recLen) > 4096U {
                    break
                }
                let eLen = uint32(SipAbi.ReadU8(rec + 0x13UL))
                if eLen == nameLen && SipAbi.ReadU64(rec + 0x08UL) == nameHash {
                    if BytesEqual(rec + uint64(EntryHeaderBytes), nameVaddr, nameLen) {
                        outRemovedInode = uint32(SipAbi.ReadU64(rec + 0x00UL))
                        matchDepth = depth
                        matchOff = off
                        matchRecLen = recLen
                        break
                    }
                }
                off = off + recLen
            }
            if matchDepth >= 0 {
                break
            }
            curBlk = SipAbi.ReadU64(lv + 8UL)
            depth = depth + 1
        }
        if matchDepth < 0 {
            return false
        }

        let targetBlk = _tmpChainBlks[matchDepth]
        var tSlot int32 = -1
        if !_cache.ReadBlock(targetBlk, out tSlot) {
            return false
        }
        let oldCount = SipAbi.ReadU16(_cache.SlotVaddr(tSlot) + 4UL)
        let nextBlk = SipAbi.ReadU64(_cache.SlotVaddr(tSlot) + 8UL)

        var childPtr uint64 = 0UL
        if oldCount <= 1U {
            _alloc.DeferFreeExtent(targetBlk, 1UL)
            childPtr = nextBlk
        } else {
            var newLeaf uint64 = 0UL
            var cowSlot int32 = -1
            if !_alloc.EnsureBlockCow(targetBlk, out newLeaf, out cowSlot) {
                return false
            }
            let lv = _cache.SlotVaddr(cowSlot)
            let used = uint32(SipAbi.ReadU16(lv + 6UL))
            let tailStart = matchOff + matchRecLen
            if tailStart < used {
                let tailBytes = used - tailStart
                var k uint32 = 0U
                while k < tailBytes {
                    SipAbi.WriteU8(lv + uint64(matchOff + k), SipAbi.ReadU8(lv + uint64(tailStart + k)))
                    k = k + 1U
                }
            }
            SipAbi.WriteU16(lv + 4UL, oldCount - 1U)
            SipAbi.WriteU16(lv + 6UL, uint16(used - matchRecLen))
            _cache.MarkDirty(cowSlot)
            childPtr = newLeaf
        }

        var d = matchDepth - 1
        while d >= 0 {
            var newPrev uint64 = 0UL
            var prevSlot int32 = -1
            if !_alloc.EnsureBlockCow(_tmpChainBlks[d], out newPrev, out prevSlot) {
                return false
            }
            SipAbi.WriteU64(_cache.SlotVaddr(prevSlot) + 8UL, childPtr)
            _cache.MarkDirty(prevSlot)
            childPtr = newPrev
            d = d - 1
        }
        headBlk = childPtr
        return true
    }

    /// Defers all blocks in a "DLF2" leaf chain onto the allocator's deferred-free list.
    /// @param headBlk Starting leaf block index.
    private func DeferFreeLeafChain(headBlk uint64) void {
        var cur = headBlk
        var hops int32 = 0
        while cur != 0UL && uint64(hops) < _alloc.TotalBlocks4K {
            var nextBlk uint64 = 0UL
            var slot int32 = -1
            if _cache.ReadBlock(cur, out slot) {
                nextBlk = SipAbi.ReadU64(_cache.SlotVaddr(slot) + 8UL)
            }
            _alloc.DeferFreeExtent(cur, 1UL)
            cur = nextBlk
            hops = hops + 1
        }
    }

    /// Collects up to 64 legacy 64-byte directory entry records from one "DLF2" leaf chain and reports truncation past 64 entries.
    /// @param headBlk Chain head disk block index.
    /// @param parentInode Parent directory inode identifier.
    /// @param inodeTree Inode tree for reading child metadata.
    /// @param dstVaddr Writable 4 KB destination buffer.
    /// @param count Running count of records written.
    /// @param truncated Set true when an additional entry exists beyond 64 records.
    private func CollectLegacyLeafChain(
        headBlk uint64,
        parentInode uint32,
        inodeTree InodeTree,
        dstVaddr uint64,
        ref count uint64,
        ref truncated bool
    ) void {
        var cur = headBlk
        var hops int32 = 0
        while cur != 0UL && !truncated && uint64(hops) < _alloc.TotalBlocks4K {
            var slot int32 = -1
            if !_cache.ReadBlock(cur, out slot) {
                return
            }
            _cache.Pin(slot)
            let lv = _cache.SlotVaddr(slot)
            let used = uint32(SipAbi.ReadU16(lv + 6UL))
            let nextBlk = SipAbi.ReadU64(lv + 8UL)
            var off = LeafHeaderBytes
            while off < used && off <= 4096U {
                let rec = lv + uint64(off)
                let recLen = uint32(SipAbi.ReadU16(rec + 0x10UL))
                if recLen < EntryHeaderBytes || (off + recLen) > 4096U {
                    break
                }
                if count >= 64UL {
                    truncated = true
                    break
                }
                let id = uint32(SipAbi.ReadU64(rec + 0x00UL))
                let kind = uint32(SipAbi.ReadU8(rec + 0x12UL))
                let nLen = uint32(SipAbi.ReadU8(rec + 0x13UL))
                var byteLen uint64 = 0UL
                var allocBlks uint32 = 0U
                var hash64 uint64 = 0UL
                var modUtc uint64 = 0UL
                var iSlot int32 = -1
                var iVaddr uint64 = 0UL
                if inodeTree.ReadInode(id, out iSlot, out iVaddr) {
                    modUtc = inodeTree.ReadModifiedUtc(iVaddr)
                    if kind == InodeTree.KindFile {
                        byteLen = SipAbi.ReadU64(iVaddr + 0x18UL)
                        allocBlks = uint32(SipAbi.ReadU64(iVaddr + 0x20UL))
                        hash64 = SipAbi.ReadU64(iVaddr + 0x28UL)
                    }
                }
                let dst = dstVaddr + (count * 64UL)
                SipAbi.WriteU32(dst + 0x00UL, id)
                SipAbi.WriteU32(dst + 0x04UL, kind)
                SipAbi.WriteU32(dst + 0x08UL, parentInode)
                SipAbi.WriteU32(dst + 0x0CUL, nLen)
                SipAbi.WriteU64(dst + 0x10UL, byteLen)
                SipAbi.WriteU32(dst + 0x18UL, allocBlks)
                SipAbi.WriteU32(dst + 0x1CUL, 0U)
                SipAbi.WriteU64(dst + 0x20UL, hash64)
                let copyN = if nLen > 16U {
                    16U
                } else {
                    nLen
                }
                SipAbi.WriteU64(dst + 0x28UL, 0UL)
                SipAbi.WriteU64(dst + 0x30UL, 0UL)
                SipAbi.MemCopy(dst + 0x28UL, rec + uint64(EntryHeaderBytes), uint64(copyN))
                SipAbi.WriteU64(dst + 0x38UL, modUtc)
                count = count + 1UL
                off = off + recLen
            }
            _cache.Unpin(slot)
            cur = nextBlk
            hops = hops + 1
        }
    }

    /// Collects paginated variable-length UTF-8 directory records from one "DLF2" leaf chain.
    /// @param headBlk Chain head disk block index.
    /// @param startCursor Linear entry index to begin emitting from.
    /// @param inodeTree Inode tree for child sizes and hashes.
    /// @param dstVaddr Writable output buffer virtual base address.
    /// @param dstBytes Output buffer byte capacity.
    /// @param seen Total entries walked so far across buckets.
    /// @param written Entries written into <paramref name="dstVaddr"/>.
    /// @param usedBytes Bytes consumed inside <paramref name="dstVaddr"/>.
    /// @param hitLimit Set true once the output buffer cannot fit the next entry.
    private func CollectUtf8LeafChain(
        headBlk uint64,
        startCursor uint64,
        inodeTree InodeTree,
        dstVaddr uint64,
        dstBytes uint64,
        ref seen uint64,
        ref written uint64,
        ref usedBytes uint64,
        ref hitLimit bool
    ) void {
        var cur = headBlk
        var hops int32 = 0
        while cur != 0UL && !hitLimit && uint64(hops) < _alloc.TotalBlocks4K {
            var slot int32 = -1
            if !_cache.ReadBlock(cur, out slot) {
                return
            }
            _cache.Pin(slot)
            let lv = _cache.SlotVaddr(slot)
            let used = uint32(SipAbi.ReadU16(lv + 6UL))
            let nextBlk = SipAbi.ReadU64(lv + 8UL)
            var off = LeafHeaderBytes
            while off < used && off <= 4096U {
                let rec = lv + uint64(off)
                let recLen = uint32(SipAbi.ReadU16(rec + 0x10UL))
                if recLen < EntryHeaderBytes || (off + recLen) > 4096U {
                    break
                }
                if seen >= startCursor {
                    let nLen = uint32(SipAbi.ReadU8(rec + 0x13UL))
                    let outRecLen = uint64((32U + nLen + 7U) & 0xFFFFFFF8U)
                    if (usedBytes + outRecLen) > dstBytes {
                        hitLimit = true
                        break
                    }
                    let id = uint32(SipAbi.ReadU64(rec + 0x00UL))
                    let kind = uint32(SipAbi.ReadU8(rec + 0x12UL))
                    var byteLen uint64 = 0UL
                    var hash64 uint64 = 0UL
                    var iSlot int32 = -1
                    var iVaddr uint64 = 0UL
                    if inodeTree.ReadInode(id, out iSlot, out iVaddr) {
                        if kind == InodeTree.KindFile {
                            byteLen = SipAbi.ReadU64(iVaddr + 0x18UL)
                            hash64 = SipAbi.ReadU64(iVaddr + 0x28UL)
                        }
                    }
                    let dst = dstVaddr + usedBytes
                    SipAbi.MemZero(dst, outRecLen)
                    SipAbi.WriteU32(dst + 0x00UL, id)
                    SipAbi.WriteU32(dst + 0x04UL, kind)
                    SipAbi.WriteU64(dst + 0x08UL, byteLen)
                    SipAbi.WriteU64(dst + 0x10UL, hash64)
                    SipAbi.WriteU16(dst + 0x18UL, uint16(outRecLen))
                    SipAbi.WriteU16(dst + 0x1AUL, uint16(nLen))
                    SipAbi.MemCopy(dst + 0x20UL, rec + uint64(EntryHeaderBytes), uint64(nLen))
                    usedBytes = usedBytes + outRecLen
                    written = written + 1UL
                }
                seen = seen + 1UL
                off = off + recLen
            }
            _cache.Unpin(slot)
            cur = nextBlk
            hops = hops + 1
        }
    }

    /// Compares <paramref name="len"/> bytes at <paramref name="a"/> and <paramref name="b"/> for exact equality.
    /// @param a First readable address.
    /// @param b Second readable address.
    /// @param len Byte length to compare.
    /// @returns True when all bytes match identically.
    private func BytesEqual(a uint64, b uint64, len uint32) bool {
        var i uint32 = 0U
        while i < len {
            if SipAbi.ReadU8(a + uint64(i)) != SipAbi.ReadU8(b + uint64(i)) {
                return false
            }
            i = i + 1U
        }
        return true
    }
}
