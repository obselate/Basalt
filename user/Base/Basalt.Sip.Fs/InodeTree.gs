package Basalt.Sip.Fs

import Basalt.Sip.Common
import Basalt.Sip.Heap

/// Uniform 3-level Copy-on-Write Inode Radix Tree supporting up to 8,388,608 dynamic 128-byte inodes with O(1) lookup and subtree containment checks.
public class InodeTree {
    /// Inode kind value indicating an unused slot.
    public const KindFree uint32 = 0U

    /// Inode kind value indicating a directory.
    public const KindDirectory uint32 = 1U

    /// Inode kind value indicating a regular file.
    public const KindFile uint32 = 2U

    /// Inode flag marking one of the pinned top-level directories that cannot be unlinked, removed, or renamed.
    public const FlagSystemProtected uint32 = 1U

    /// Byte size of one on-disk inode record (32 inodes per 4 KB leaf page).
    public const RecordSize uint64 = 128UL

    /// Maximum supported dynamic inode identifier (512 L1 x 512 leaves x 32 inodes - 1).
    public const MaxInodeId uint32 = 8388607U

    /// Initial capacity of the dynamically growable inode recycling stack.
    private const InitialFreeStackCap int32 = 2048

    /// Shared zero-copy Copy-on-Write metadata block cache.
    private let _cache MetadataBlockCache

    /// Shared Copy-on-Write allocation group block allocator.
    private let _alloc AllocationGroupAllocator

    /// On-disk 4 KB block index of the Level-2 inode radix root page.
    public var RootBlk uint64

    /// Next monotonic inode identifier to issue when the free-inode recycle stack is empty.
    public var NextInodeId uint64

    /// Exact count of active directory and regular-file inodes on the volume.
    public var LiveInodeCount uint64

    /// Dynamically growable recycle stack of freed user inode identifiers (> 6) for O(1) reuse.
    private var _freeStack[]uint32

    /// Allocated capacity of <see cref="_freeStack"/>.
    private var _freeCap int32

    /// Current entry count stored in <see cref="_freeStack"/>.
    private var _freeTop int32

    /// Roving inode ID cursor used when scanning the radix tree after <see cref="NextInodeId"/> reaches <see cref="MaxInodeId"/>.
    private var _scanCursor uint32

    /// Initializes a new dynamic Copy-on-Write inode tree bound to <paramref name="cache"/> and <paramref name="alloc"/>.
    /// @param cache Metadata block cache.
    /// @param alloc Allocation group block allocator.
    public init(cache MetadataBlockCache, alloc AllocationGroupAllocator) {
        _cache = cache
        _alloc = alloc
        RootBlk = 0UL
        NextInodeId = 1UL
        LiveInodeCount = 0UL
        _freeCap = InitialFreeStackCap
        _freeStack = [2048]uint32{}
        _freeTop = 0
        _scanCursor = 7U
    }

    /// Allocates an empty Level-2 inode radix root block for a freshly formatted volume.
    /// @returns True when the root page was allocated cleanly.
    public func FormatRoot() bool {
        var newRoot uint64 = 0UL
        var slot int32 = -1
        if !_alloc.EnsureBlockCow(0UL, out newRoot, out slot) {
            return false
        }
        RootBlk = newRoot
        NextInodeId = 1UL
        LiveInodeCount = 0UL
        _freeTop = 0
        return true
    }

    /// Loads existing inode tree state from a validated mounted BasaltFS superblock.
    /// @param rootBlk Level-2 inode radix root block index.
    /// @param nextInodeId Next monotonic inode identifier recorded in the superblock.
    /// @param liveInodeCount Live inode count recorded in the superblock.
    public func MountExisting(rootBlk uint64, nextInodeId uint64, liveInodeCount uint64) void {
        RootBlk = rootBlk
        NextInodeId = nextInodeId
        LiveInodeCount = liveInodeCount
        _freeTop = 0
    }

    /// Allocates the next available inode identifier, reusing recently unlinked IDs before advancing <see cref="NextInodeId"/> or scanning the radix tree.
    /// @returns Allocated one-based inode identifier, or 0 if exhausted or an I/O error occurred.
    public func AllocateInodeId() uint32 {
        while _freeTop > 0 {
            _freeTop = _freeTop - 1
            let cand = _freeStack[_freeTop]
            if cand > 6U && cand <= MaxInodeId {
                var kind uint32 = 0U
                if !TryReadInodeKind(cand, out kind) {
                    return 0U
                }
                if kind == KindFree {
                    return cand
                }
            }
        }
        if NextInodeId <= uint64(MaxInodeId) {
            let id = uint32(NextInodeId)
            NextInodeId = NextInodeId + 1UL
            return id
        }
        return ScanForFreeInode()
    }

    /// Scans the inode radix tree starting from <see cref="_scanCursor"/> to reclaim any free inode slot once <see cref="NextInodeId"/> reaches <see cref="MaxInodeId"/>.
    /// @returns Available inode identifier (> 6), or 0 when every slot is occupied or an I/O error occurred.
    private func ScanForFreeInode() uint32 {
        var scanned uint32 = 0U
        let total = MaxInodeId - 6U
        var cur = if _scanCursor < 7U || _scanCursor > MaxInodeId {
            7U
        } else {
            _scanCursor
        }
        while scanned < total {
            var kind uint32 = 0U
            if !TryReadInodeKind(cur, out kind) {
                return 0U
            }
            if kind == KindFree {
                _scanCursor = if cur >= MaxInodeId {
                    7U
                } else {
                    cur + 1U
                }
                return cur
            }
            cur = if cur >= MaxInodeId {
                7U
            } else {
                cur + 1U
            }
            scanned = scanned + 1U
        }
        return 0U
    }

    /// Returns a freed inode identifier (> 6) to the dynamically growing recycle stack without dropping entries.
    /// @param inodeId Freed inode identifier.
    public func RecycleInodeId(inodeId uint32) void {
        if inodeId <= 6U || inodeId > MaxInodeId {
            return
        }
        if _freeTop >= _freeCap {
            let nextCap = _freeCap * 2
            let next = [nextCap]uint32{}
            var i int32 = 0
            while i < _freeTop {
                next[i] = _freeStack[i]
                i = i + 1
            }
            let old = _freeStack
            _freeStack = next
            _freeCap = nextCap
            SipHeap.Release(old)
        }
        _freeStack[_freeTop] = inodeId
        _freeTop = _freeTop + 1
    }

    /// Resolves <paramref name="inodeId"/> read-only through the 3-level inode radix tree without allocating blocks.
    /// @param inodeId One-based inode identifier.
    /// @param outSlot Receives the resident cache slot of the leaf page.
    /// @param outRecVaddr Receives the mapped virtual address of the 128-byte inode record.
    /// @returns True when the leaf page exists and was loaded into cache.
    public func ReadInode(inodeId uint32, out outSlot int32, out outRecVaddr uint64) bool {
        outSlot = -1
        outRecVaddr = 0UL
        if inodeId == 0U || inodeId > MaxInodeId || RootBlk == 0UL {
            return false
        }
        let idx2 = uint64(inodeId >> 14)
        let idx1 = uint64((inodeId >> 5) & 511U)
        let idx0 = uint64(inodeId & 31U)

        var l2Slot int32 = -1
        if !_cache.ReadBlock(RootBlk, out l2Slot) {
            return false
        }
        let l1Blk = SipAbi.ReadU64(_cache.SlotVaddr(l2Slot) + (idx2 * 8UL))
        if l1Blk == 0UL {
            return false
        }
        var l1Slot int32 = -1
        if !_cache.ReadBlock(l1Blk, out l1Slot) {
            return false
        }
        let leafBlk = SipAbi.ReadU64(_cache.SlotVaddr(l1Slot) + (idx1 * 8UL))
        if leafBlk == 0UL {
            return false
        }
        if !_cache.ReadBlock(leafBlk, out outSlot) {
            return false
        }
        outRecVaddr = _cache.SlotVaddr(outSlot) + (idx0 * RecordSize)
        return true
    }

    /// Reads the kind field of <paramref name="inodeId"/>, distinguishing genuine sparse free slots from metadata I/O read failures.
    /// @param inodeId One-based inode identifier.
    /// @param outKind Receives the inode kind (KindFree, KindDirectory, or KindFile) when returning true.
    /// @returns True when the inode kind was determined without I/O error, or false on invalid input or read failure.
    private func TryReadInodeKind(inodeId uint32, out outKind uint32) bool {
        outKind = KindFree
        if inodeId == 0U || inodeId > MaxInodeId || RootBlk == 0UL {
            return false
        }
        let idx2 = uint64(inodeId >> 14)
        let idx1 = uint64((inodeId >> 5) & 511U)
        let idx0 = uint64(inodeId & 31U)

        var l2Slot int32 = -1
        if !_cache.ReadBlock(RootBlk, out l2Slot) {
            return false
        }
        let l1Blk = SipAbi.ReadU64(_cache.SlotVaddr(l2Slot) + (idx2 * 8UL))
        if l1Blk == 0UL {
            outKind = KindFree
            return true
        }
        var l1Slot int32 = -1
        if !_cache.ReadBlock(l1Blk, out l1Slot) {
            return false
        }
        let leafBlk = SipAbi.ReadU64(_cache.SlotVaddr(l1Slot) + (idx1 * 8UL))
        if leafBlk == 0UL {
            outKind = KindFree
            return true
        }
        var leafSlot int32 = -1
        if !_cache.ReadBlock(leafBlk, out leafSlot) {
            return false
        }
        let recVaddr = _cache.SlotVaddr(leafSlot) + (idx0 * RecordSize)
        outKind = SipAbi.ReadU32(recVaddr + 0x08UL)
        return true
    }

    /// Reads the kind field of <paramref name="inodeId"/> without modifying any blocks.
    /// @param inodeId One-based inode identifier.
    /// @returns Inode kind (KindFree, KindDirectory, or KindFile).
    public func ReadInodeKind(inodeId uint32) uint32 {
        var slot int32 = -1
        var recVaddr uint64 = 0UL
        if !ReadInode(inodeId, out slot, out recVaddr) {
            return KindFree
        }
        return SipAbi.ReadU32(recVaddr + 0x08UL)
    }

    /// Checks whether <paramref name="inodeId"/> refers to an active directory inode.
    /// @param inodeId One-based inode identifier.
    /// @returns True when the inode is an active directory.
    public func IsLiveDirectory(inodeId uint32) bool -> ReadInodeKind(inodeId) == KindDirectory

    /// Reads the parent inode of a live non-self-parented inode, or returns 0 when absent, freed, or root-terminated.
    /// @param inodeId One-based inode identifier.
    /// @returns Parent inode identifier, or 0 if traversal stops.
    private func ReadLiveParent(inodeId uint32) uint32 {
        var slot int32 = -1
        var recVaddr uint64 = 0UL
        if !ReadInode(inodeId, out slot, out recVaddr) {
            return 0U
        }
        if SipAbi.ReadU32(recVaddr + 0x08UL) == KindFree {
            return 0U
        }
        let parent = uint32(SipAbi.ReadU64(recVaddr + 0x10UL))
        if parent == 0U || parent == inodeId {
            return 0U
        }
        return parent
    }

    /// Checks whether <paramref name="targetInode"/> lies within the directory subtree rooted at <paramref name="scopedRootInode"/> using Floyd cycle detection with no arbitrary depth limit.
    /// @param targetInode Target file or directory inode identifier.
    /// @param scopedRootInode Allowed subtree root directory inode identifier.
    /// @returns True when <paramref name="targetInode"/> equals or descends from <paramref name="scopedRootInode"/>.
    public func IsWithinSubtree(targetInode uint32, scopedRootInode uint32) bool {
        if targetInode == 0U || scopedRootInode == 0U {
            return false
        }
        if scopedRootInode == 1U || targetInode == scopedRootInode {
            return true
        }
        var slow = targetInode
        var fast = targetInode
        while true {
            let f1 = ReadLiveParent(fast)
            if f1 == 0U {
                return false
            }
            if f1 == scopedRootInode {
                return true
            }
            let f2 = ReadLiveParent(f1)
            if f2 == 0U {
                return false
            }
            if f2 == scopedRootInode {
                return true
            }
            let s1 = ReadLiveParent(slow)
            if s1 == 0U {
                return false
            }
            if s1 == scopedRootInode {
                return true
            }
            if s1 == f2 {
                return false
            }
            slow = s1
            fast = f2
        }
        return false
    }

    /// Copies the 128-byte inode record of <paramref name="inodeId"/> into a 16-qword local array so callers never hold cache pointers across nested allocations.
    /// @param inodeId One-based inode identifier.
    /// @param dst16 Destination 16-qword array receiving the 128-byte record.
    /// @returns True when the inode record was found and copied.
    public func CopyInodeOut(inodeId uint32, dst16[]uint64) bool {
        var slot int32 = -1
        var recVaddr uint64 = 0UL
        if !ReadInode(inodeId, out slot, out recVaddr) {
            return false
        }
        var i int32 = 0
        while i < 16 {
            dst16[i] = SipAbi.ReadU64(recVaddr + (uint64(i) * 8UL))
            i = i + 1
        }
        return true
    }

    /// Writes a 16-qword (128-byte) inode record into the 3-level Copy-on-Write inode radix tree, updating <see cref="LiveInodeCount"/> automatically.
    /// @param inodeId One-based inode identifier.
    /// @param src16 Source 16-qword array holding the complete 128-byte inode record.
    /// @returns True when the CoW path update succeeded cleanly.
    public func WriteInodeCow(inodeId uint32, src16[]uint64) bool {
        if inodeId == 0U || inodeId > MaxInodeId || RootBlk == 0UL {
            return false
        }
        let idx2 = uint64(inodeId >> 14)
        let idx1 = uint64((inodeId >> 5) & 511U)
        let idx0 = uint64(inodeId & 31U)

        var newRoot uint64 = 0UL
        var l2Slot int32 = -1
        if !_alloc.EnsureBlockCow(RootBlk, out newRoot, out l2Slot) {
            return false
        }
        RootBlk = newRoot
        let oldL1 = SipAbi.ReadU64(_cache.SlotVaddr(l2Slot) + (idx2 * 8UL))

        var newL1 uint64 = 0UL
        var l1Slot int32 = -1
        if !_alloc.EnsureBlockCow(oldL1, out newL1, out l1Slot) {
            return false
        }
        if newL1 != oldL1 {
            if !_cache.ReadBlock(RootBlk, out l2Slot) {
                return false
            }
            SipAbi.WriteU64(_cache.SlotVaddr(l2Slot) + (idx2 * 8UL), newL1)
            _cache.MarkDirty(l2Slot)
        }
        if !_cache.ReadBlock(newL1, out l1Slot) {
            return false
        }
        let oldLeaf = SipAbi.ReadU64(_cache.SlotVaddr(l1Slot) + (idx1 * 8UL))

        var newLeaf uint64 = 0UL
        var leafSlot int32 = -1
        if !_alloc.EnsureBlockCow(oldLeaf, out newLeaf, out leafSlot) {
            return false
        }
        if newLeaf != oldLeaf {
            if !_cache.ReadBlock(newL1, out l1Slot) {
                return false
            }
            SipAbi.WriteU64(_cache.SlotVaddr(l1Slot) + (idx1 * 8UL), newLeaf)
            _cache.MarkDirty(l1Slot)
        }
        if !_cache.ReadBlock(newLeaf, out leafSlot) {
            return false
        }

        let recVaddr = _cache.SlotVaddr(leafSlot) + (idx0 * RecordSize)
        let oldKind = SipAbi.ReadU32(recVaddr + 0x08UL)
        let newKind = uint32(src16[1] & 0xFFFFFFFFUL)
        if oldKind == KindFree && newKind != KindFree {
            LiveInodeCount = LiveInodeCount + 1UL
        } else if oldKind != KindFree && newKind == KindFree && LiveInodeCount > 0UL {
            LiveInodeCount = LiveInodeCount - 1UL
        }

        var i int32 = 0
        while i < 16 {
            SipAbi.WriteU64(recVaddr + (uint64(i) * 8UL), src16[i])
            i = i + 1
        }
        _cache.MarkDirty(leafSlot)
        return true
    }

    /// Releases heap arrays owned by this inode tree.
    public func Release() void {
        SipHeap.Release(_freeStack)
    }

    /// Encodes a 24-bit inode identifier, 40-bit created UTC timestamp, and 40-bit modified UTC timestamp into <paramref name="rec16"/>.
    /// @param rec16 Mutable 16-qword inode record array.
    /// @param inodeId One-based inode identifier (1..8,388,607).
    /// @param createdUtc Unix UTC creation timestamp (low 40 bits stored).
    /// @param modifiedUtc Unix UTC modification timestamp (low 40 bits stored).
    public func SetTimestamps(rec16[]uint64, inodeId uint32, createdUtc uint64, modifiedUtc uint64) void {
        let c40 = createdUtc & 0xFFFFFFFFFFUL
        rec16[0] = uint64(inodeId & 0xFFFFFFU) | (c40 << 24)
        SetModifiedUtc(rec16, modifiedUtc)
    }

    /// Updates only the 40-bit modified UTC timestamp inside <paramref name="rec16"/> without disturbing kind, flags, or extent count.
    /// @param rec16 Mutable 16-qword inode record array.
    /// @param modifiedUtc Unix UTC modification timestamp (low 40 bits stored).
    public func SetModifiedUtc(rec16[]uint64, modifiedUtc uint64) void {
        let m40 = modifiedUtc & 0xFFFFFFFFFFUL
        rec16[6] = (rec16[6] & 0xFFFFFFFFUL) | ((m40 & 0xFFFFFFFFUL) << 32)
        rec16[1] = (rec16[1] & 0xFF00FFFFFFFFFFFFUL) | (((m40 >> 32) & 0xFFUL) << 48)
    }

    /// Extracts the 40-bit created UTC timestamp from a 16-qword inode record.
    /// @param rec16 Source 16-qword inode record array.
    /// @returns 40-bit Unix UTC creation seconds.
    public func GetCreatedUtc(rec16[]uint64) uint64 -> (rec16[0] >> 24) & 0xFFFFFFFFFFUL

    /// Extracts the 40-bit modified UTC timestamp from a 16-qword inode record.
    /// @param rec16 Source 16-qword inode record array.
    /// @returns 40-bit Unix UTC modification seconds.
    public func GetModifiedUtc(rec16[]uint64) uint64 {
        let lo = (rec16[6] >> 32) & 0xFFFFFFFFUL
        let hi = (rec16[1] >> 48) & 0xFFUL
        return lo | (hi << 32)
    }

    /// Extracts the 40-bit modified UTC timestamp directly from a mapped on-disk 128-byte inode record.
    /// @param recVaddr Mapped readable virtual address of the 128-byte inode record.
    /// @returns 40-bit Unix UTC modification seconds.
    public func ReadModifiedUtc(recVaddr uint64) uint64 {
        let w1 = SipAbi.ReadU64(recVaddr + 0x08UL)
        let w6 = SipAbi.ReadU64(recVaddr + 0x30UL)
        return ((w6 >> 32) & 0xFFFFFFFFUL) | (((w1 >> 48) & 0xFFUL) << 32)
    }
}
