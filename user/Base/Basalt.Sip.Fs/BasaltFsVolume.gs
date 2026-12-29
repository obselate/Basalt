package Basalt.Sip.Fs

import Basalt.Sip.Common
import Basalt.Sip.Heap

/// Crash-consistent BasaltFS volume manager with A/B Copy-on-Write superblocks, 128 MB allocation groups up to 16 TB, 3-level CoW inode radix trees, inline+tree extents, 255-byte UTF-8 directories, scoped directory containment, bounded VMO page cache, and multi-GB chunked streaming I/O.
public class BasaltFsVolume {
    /// Magic signature identifying a formatted BasaltFS superblock.
    public const SuperblockMagic uint64 = SipServiceProtocol.BasaltFsSuperblockMagic

    /// Pinned root directory inode identifier ("/").
    public const InodeRoot uint32 = 1U

    /// Pinned protected "/system" directory inode identifier.
    public const InodeSystem uint32 = 2U

    /// Pinned protected "/pkgs" directory inode identifier.
    public const InodePkgs uint32 = 3U

    /// Pinned protected "/apps" directory inode identifier.
    public const InodeApps uint32 = 4U

    /// Pinned protected "/users" directory inode identifier.
    public const InodeUsers uint32 = 5U

    /// Pinned protected "/volumes" directory inode identifier.
    public const InodeVolumes uint32 = 6U

    /// Virtual base address for the client-owned 4 KB block-service session ring.
    private let BlkRingBase uint64

    /// Virtual base address for the 4 KB internal UTF-8 path and name scratch VMO.
    private let PathScratchBase uint64

    /// Virtual base address for the 2 MB DMA staging and metadata cache VMO (512 pages).
    private let DmaStagingBase uint64

    /// Total byte length of the DMA staging and metadata cache VMO (2 MB = 512 pages).
    private const DmaStagingBytes uint64 = 2097152UL

    /// Starting 4 KB page index inside <see cref="DmaStagingBase"/> reserved for bulk file data DMA transfers (pages 2..129).
    private const DataTransferStagingPage uint64 = 2UL

    /// Byte offset inside <see cref="DmaStagingBase"/> reserved for bulk file data DMA transfers (+8 KB).
    private const DataTransferByteOffset uint64 = 0x2000UL

    /// Maximum 4 KB blocks transferred in a single NVMe/AHCI/USB block RPC chunk (128 blocks = 512 KB).
    private const MaxTransferChunkBlocks4K uint32 = 128U

    /// Virtual scratch window for mapping caller file/list/stream VMOs (64 MB window).
    private let ClientScratchBase uint64

    /// Virtual base address for an optional RAM-backed block device VMO mapping (up to 16 MB).
    private let _ramMapBase uint64

    /// Optional caller-transferred RAM block device VMO handle for secondary RAM mounts, or 0 for `BLK.*`.
    private var _ramVmo uint64

    /// Byte length of <see cref="_ramVmo"/> when non-zero (4 KB-aligned).
    private var _ramBytes uint64

    /// True when an unrecognized physical BasaltFS volume was left untouched and temporary RAM storage is active.
    private var _heldUnrecognizedDisk bool

    /// Physical block service tag remembered while <see cref="_heldUnrecognizedDisk"/> is active.
    private var _heldBackendTag uint64

    /// Mount format policy never formatting an unrecognized volume.
    private const FormatModeNever uint32 = 0U

    /// Mount format policy formatting only when both superblock blocks (0 and 1) are entirely zero.
    private const FormatModeOnlyIfBlank uint32 = 1U

    /// Mount format policy always formatting after explicit caller confirmation.
    private const FormatModeAlways uint32 = 2U

    /// Primary temporary RAM volume size used when a physical BasaltFS partition is unrecognized (16 MB).
    private const HeldRamPrimaryBytes uint64 = 16777216UL

    /// Fallback temporary RAM volume size if task quota rejects 16 MB (4 MB).
    private const HeldRamFallbackBytes uint64 = 4194304UL

    /// True when this mounted volume enforces strict read-only access.
    private let _readOnly bool

    /// Maximum single-VMO whole-file byte size supported by FsOpWriteFile and FsOpReadFileRoVmo (64 MB).
    private const MaxWholeFileBytes uint64 = 67108864UL

    /// Maximum single streaming read or write chunk VMO byte size (4 MB).
    private const MaxStreamChunkBytes uint64 = 4194304UL

    /// Maximum simultaneously cached root file VMOs retained by FS.EXE to stay well below the task handle ceiling.
    private const MaxCachedFiles int32 = 128

    /// Hash table bucket count for O(1) inode-to-cache-slot lookup across arbitrary 23-bit inode IDs.
    private const VmoCacheHashCap int32 = 256

    /// Bitmask for wrapping VMO cache hash bucket indices.
    private const VmoCacheHashMask int32 = 255

    /// Supervisor directory channel endpoint handle for connecting to BLK.*.
    private let _dirEp uint64

    /// Mapped virtual base address of the 4 KB Supervisor directory session ring.
    private let _dirRingVaddr uint64

    /// Running client RPC correlation counter.
    private var _nextReqId uint64

    /// Active client endpoint handle connected to the block storage service.
    private var _blkEp uint64

    /// Client-owned root VMO backing the block service session ring.
    private var _blkRingVmo uint64

    /// Root 2 MB DMA staging and metadata cache VMO handle.
    private var _dmaVmo uint64

    /// Internal 4 KB UTF-8 path staging scratch VMO handle.
    private var _pathScratchVmo uint64

    /// Registered buffer slot index on the block service for <see cref="_dmaVmo"/>.
    private var _dmaBufSlot uint64

    /// Total 4 KB blocks reported by the connected block backend.
    private var _backendBlocks4K uint64

    /// Committed A/B superblock generation counter.
    private var _generation uint64

    /// Active block backend service tag (BLK.NVME, BLK.AHCI, or BLK.USB).
    private var _backendServiceTag uint64

    /// 8-byte ASCII serial identifier reported by the active block backend.
    private var _backendSerial uint64

    /// Zero-copy DMA-resident Copy-on-Write metadata block cache.
    private let _metaCache MetadataBlockCache

    /// Demand-paged 128 MB Copy-on-Write allocation group block allocator.
    private let _alloc AllocationGroupAllocator

    /// Uniform 3-level Copy-on-Write inode radix tree.
    private let _inodes InodeTree

    /// Copy-on-Write 1-or-2-level hashed UTF-8 directory tree manager.
    private let _dirs DirectoryTree

    /// Concurrent chunked write-stream state table.
    private let _streams FsWriteStreamTable

    /// Associative FIFO VMO cache inode identifiers (128 slots).
    private let _cacheInode[]uint32

    /// Associative FIFO VMO cache root VMO handles (128 slots).
    private let _cacheVmo[]uint64

    /// Associative FIFO VMO cache hash index storing (slot + 1), 0 for empty, or -1 for tombstone.
    private let _cacheHash[]int32

    /// Next circular FIFO eviction cursor inside <see cref="_cacheInode"/>.
    private var _cacheFifoNext int32

    /// Reusable 128-byte inode record scratch buffer 0 eliminating per-RPC heap churn.
    private let _scratchRec0[]uint64

    /// Reusable 128-byte inode record scratch buffer 1 eliminating per-RPC heap churn.
    private let _scratchRec1[]uint64

    /// Reusable 128-byte inode record scratch buffer 2 eliminating per-RPC heap churn.
    private let _scratchRec2[]uint64

    /// Initializes a new unmounted root BasaltFS volume manager bound to the Supervisor directory channel.
    /// @param dirEp Supervisor directory channel endpoint handle.
    /// @param dirRingVaddr Mapped virtual base address of the Supervisor directory ring.
    /// @param preferredBackendTag Preferred block service tag (BLK.AHCI, BLK.USB, or 0 for BLK.NVME).
    public init(dirEp uint64, dirRingVaddr uint64, preferredBackendTag uint64) {
        BlkRingBase = 0x0000008003030000UL
        PathScratchBase = 0x0000008003040000UL
        DmaStagingBase = 0x0000008003400000UL
        ClientScratchBase = 0x0000008004000000UL
        _ramMapBase = 0x0000008008000000UL
        _ramVmo = 0UL
        _ramBytes = 0UL
        _heldUnrecognizedDisk = false
        _heldBackendTag = 0UL
        _readOnly = false
        _dirEp = dirEp
        _dirRingVaddr = dirRingVaddr
        _backendServiceTag = if preferredBackendTag != 0UL {
            preferredBackendTag
        } else {
            SipServiceProtocol.ServiceTagBlockNvme
        }
        _backendSerial = 0UL
        _nextReqId = 1UL
        _blkEp = 0UL
        _blkRingVmo = 0UL
        _dmaVmo = 0UL
        _pathScratchVmo = 0UL
        _dmaBufSlot = 0UL
        _backendBlocks4K = 0UL
        _generation = 0UL
        _metaCache = MetadataBlockCache(this, DmaStagingBase)
        _alloc = AllocationGroupAllocator(_metaCache)
        _inodes = InodeTree(_metaCache, _alloc)
        _dirs = DirectoryTree(_metaCache, _alloc)
        _streams = FsWriteStreamTable()
        _cacheInode = [128]uint32{}
        _cacheVmo = [128]uint64{}
        _cacheHash = [256]int32{}
        _cacheFifoNext = 0
        _scratchRec0 = [16]uint64{}
        _scratchRec1 = [16]uint64{}
        _scratchRec2 = [16]uint64{}
    }

    /// Initializes a secondary mounted BasaltFS volume manager isolated at slot offset <paramref name="slotIndex"/> (`1..4`).
    /// @param dirEp Supervisor directory channel endpoint handle.
    /// @param dirRingVaddr Mapped virtual base address of the Supervisor directory ring.
    /// @param preferredBackendTag Preferred block service tag (BLK.NVME, BLK.AHCI, BLK.USB, or 0 for RAM VMO).
    /// @param slotIndex Disjoint virtual-address slot index (`1..4`).
    /// @param ramVmo Optional caller-transferred RAM block device VMO handle, or 0 for `BLK.*`.
    /// @param ramBytes Byte length of <paramref name="ramVmo"/> (4 KB-aligned), or 0.
    /// @param readOnly True to enforce strict read-only mount semantics.
    public init(
        dirEp uint64,
        dirRingVaddr uint64,
        preferredBackendTag uint64,
        slotIndex int32,
        ramVmo uint64,
        ramBytes uint64,
        readOnly bool
    ) {
        let slotOff = uint64(slotIndex) * 0x10000000UL
        BlkRingBase = 0x0000008003030000UL + slotOff
        PathScratchBase = 0x0000008003040000UL + slotOff
        DmaStagingBase = 0x0000008003400000UL + slotOff
        ClientScratchBase = 0x0000008004000000UL + slotOff
        _ramMapBase = 0x0000008008000000UL + slotOff
        _ramVmo = ramVmo
        _ramBytes = ramBytes
        _heldUnrecognizedDisk = false
        _heldBackendTag = 0UL
        _readOnly = readOnly
        _dirEp = dirEp
        _dirRingVaddr = dirRingVaddr
        _backendServiceTag = if preferredBackendTag != 0UL {
            preferredBackendTag
        } else {
            SipServiceProtocol.ServiceTagBlockNvme
        }
        _backendSerial = 0UL
        _nextReqId = 1UL
        _blkEp = 0UL
        _blkRingVmo = 0UL
        _dmaVmo = 0UL
        _pathScratchVmo = 0UL
        _dmaBufSlot = 0UL
        _backendBlocks4K = 0UL
        _generation = 0UL
        _metaCache = MetadataBlockCache(this, DmaStagingBase)
        _alloc = AllocationGroupAllocator(_metaCache)
        _inodes = InodeTree(_metaCache, _alloc)
        _dirs = DirectoryTree(_metaCache, _alloc)
        _streams = FsWriteStreamTable()
        _cacheInode = [128]uint32{}
        _cacheVmo = [128]uint64{}
        _cacheHash = [256]int32{}
        _cacheFifoNext = 0
        _scratchRec0 = [16]uint64{}
        _scratchRec1 = [16]uint64{}
        _scratchRec2 = [16]uint64{}
    }

    /// Allocates internal VMOs, connects to the authorized block driver, and mounts BasaltFS, auto-formatting only if blocks 0 and 1 are entirely zero or falling back to temporary RAM storage without modifying an unrecognized physical partition.
    /// @returns True when either the physical volume or temporary storage fallback is mounted and ready.
    public func InitializeAndMount() bool {
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(DmaStagingBytes, out _dmaVmo) != 0L || SipAbi.VmoMap(
            0UL,
            _dmaVmo,
            DmaStagingBase,
            0UL,
            DmaStagingBytes,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            return false
        }
        if SipAbi.VmoCreate(4096UL, out _pathScratchVmo) != 0L || SipAbi.VmoMap(
            0UL,
            _pathScratchVmo,
            PathScratchBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            return false
        }
        if !ConnectBlockService() {
            return false
        }
        return MountOrFormatInternal(FormatModeOnlyIfBlank, true)
    }

    /// Allocates internal VMOs, attaches the block backend or RAM VMO, and mounts BasaltFS with optional explicit initial format.
    /// @param allowFormat True when the caller supplied FormatConfirmMagic to authorize formatting an unformatted writable secondary mount.
    /// @returns True when the volume is mounted and ready for filesystem operations.
    public func InitializeSecondaryMount(allowFormat bool) bool {
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(DmaStagingBytes, out _dmaVmo) != 0L || SipAbi.VmoMap(
            0UL,
            _dmaVmo,
            DmaStagingBase,
            0UL,
            DmaStagingBytes,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            CleanupInitHandles()
            return false
        }
        if SipAbi.VmoCreate(4096UL, out _pathScratchVmo) != 0L || SipAbi.VmoMap(
            0UL,
            _pathScratchVmo,
            PathScratchBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            CleanupInitHandles()
            return false
        }
        if !ConnectBlockService() {
            CleanupInitHandles()
            return false
        }
        let mode = if allowFormat && !_readOnly {
            FormatModeAlways
        } else {
            FormatModeNever
        }
        if !MountOrFormatInternal(mode, false) {
            CleanupInitHandles()
            return false
        }
        return true
    }

    /// Unmaps and revokes DMA, path-scratch, and block session handles allocated during mount initialization.
    private func CleanupInitHandles() void {
        if _blkEp != 0UL {
            DisconnectBlockSession()
        }
        if _pathScratchVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _pathScratchVmo, PathScratchBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_pathScratchVmo, 1UL)
            _pathScratchVmo = 0UL
        }
        if _dmaVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _dmaVmo, DmaStagingBase, 0UL, DmaStagingBytes)
            let _ = SipAbi.CapRevoke(_dmaVmo, 1UL)
            _dmaVmo = 0UL
        }
    }

    /// Returns true when this volume was mounted read-only.
    /// @returns True if read-only.
    public func IsReadOnly() bool -> _readOnly

    /// Returns the active block service tag backing this volume.
    /// @returns 8-byte ASCII block service tag.
    public func GetBackendTag() uint64 -> _backendServiceTag

    /// Returns true when at least one uncommitted write stream is open on this volume.
    /// @returns True if any write stream slot is active.
    public func HasActiveStreams() bool {
        var i int32 = 0
        while i < FsWriteStreamTable.MaxStreams {
            if _streams.Active[i] != 0U {
                return true
            }
            i = i + 1
        }
        return false
    }

    /// Checks whether <paramref name="inodeId"/> is an active directory inside <paramref name="scopedRootInode"/>.
    /// @param inodeId Candidate directory inode identifier.
    /// @param scopedRootInode Caller's allowed subtree root directory inode.
    /// @returns True when <paramref name="inodeId"/> is a live directory within the allowed subtree.
    public func IsLiveDirectoryInSubtree(inodeId uint32, scopedRootInode uint32) bool ->
    _inodes.IsLiveDirectory(inodeId) && _inodes.IsWithinSubtree(inodeId, scopedRootInode)

    /// Checks whether <paramref name="inodeId"/> lies within <paramref name="scopedRootInode"/>.
    /// @param inodeId Target inode identifier.
    /// @param scopedRootInode Allowed subtree root directory inode.
    /// @returns True when <paramref name="inodeId"/> equals or descends from <paramref name="scopedRootInode"/>.
    public func IsInSubtree(inodeId uint32, scopedRootInode uint32) bool ->
    _inodes.IsWithinSubtree(inodeId, scopedRootInode)

    /// Flushes any pending deferred-sync Copy-on-Write transaction atomically to disk.
    /// @returns RpcOk on success, or RpcErrIo if flush failed.
    public func SyncVolume() int32 {
        if _metaCache.DirtyCount == 0 && !_alloc.NeedsDeferredCheckpoint() {
            return SipServiceProtocol.RpcOk
        }
        if !CommitMetadataAtomic() {
            let _ = RemountFromDisk()
            return SipServiceProtocol.RpcErrIo
        }
        return SipServiceProtocol.RpcOk
    }

    /// Aborts any uncommitted write streams belonging to disconnected session <paramref name="clientSlot"/>.
    /// @param clientSlot Zero-based client session slot index.
    public func OnClientDisconnected(clientSlot int32) void {
        if _streams.AbortClientStreams(clientSlot, _metaCache, _alloc) {
            if !CommitMetadataAtomic() {
                let _ = RemountFromDisk()
            }
        }
    }

    /// Aborts one uncommitted write stream owned by <paramref name="clientSlot"/> and reclaims its deferred extents.
    /// @param clientSlot Calling client session slot index.
    /// @param streamId One-based write stream identifier.
    /// @returns RpcOk when aborted cleanly, RpcErrInvalid when the stream is not owned by the caller, or RpcErrIo on commit failure.
    public func AbortWriteStream(clientSlot int32, streamId uint64) int32 {
        let s = _streams.ValidateOwner(streamId, clientSlot)
        if s < 0 {
            return SipServiceProtocol.RpcErrInvalid
        }
        _streams.AbortSlot(s, _metaCache, _alloc)
        if !CommitMetadataAtomic() {
            let _ = RemountFromDisk()
            return SipServiceProtocol.RpcErrIo
        }
        return SipServiceProtocol.RpcOk
    }

    /// Discards all cached VMOs and metadata cache blocks, aborts uncommitted streams, and remounts strictly from disk.
    /// @returns RpcOk on success, or RpcErrIo.
    public func RemountFromDisk() int32 {
        InvalidateAllCaches()
        _streams.ClearAll()
        _metaCache.Reset()
        _alloc.ClearDeferred()
        if !MountOrFormatInternal(FormatModeNever, false) {
            return SipServiceProtocol.RpcErrIo
        }
        return SipServiceProtocol.RpcOk
    }

    /// Returns total 4 KB blocks, allocated 4 KB blocks, live inode count, and committed superblock generation.
    /// @param outTotalBlocks Receives total 4 KB blocks.
    /// @param outUsedBlocks Receives allocated 4 KB blocks.
    /// @param outLiveInodes Receives live directory and regular-file inode count.
    /// @param outGeneration Receives current committed superblock generation.
    public func StatVolume(
        out outTotalBlocks uint64,
        out outUsedBlocks uint64,
        out outLiveInodes uint64,
        out outGeneration uint64
    ) void {
        outTotalBlocks = _alloc.TotalBlocks4K
        outUsedBlocks = _alloc.AllocatedBlocks4K
        outLiveInodes = _inodes.LiveInodeCount
        outGeneration = _generation
    }

    /// Updates the allocation group rover hint for subsequent allocations and returns the mounted allocation group count.
    /// @param groupIdx Target zero-based allocation group index (out-of-range values reset the rover to 0).
    /// @param outGroupCount Receives the mounted volume allocation group count.
    public func SetAllocGroupHint(groupIdx uint64, out outGroupCount uint64) void {
        _alloc.SetNextGroupHint(groupIdx)
        outGroupCount = _alloc.GroupCount
    }

    /// Returns active block backend tag, total blocks, used blocks, and 8-byte ASCII serial identifier.
    /// @param outBackendTag Receives BLK.NVME, BLK.AHCI, or BLK.USB.
    /// @param outTotalBlocks Receives total 4 KB volume blocks.
    /// @param outUsedBlocks Receives allocated 4 KB volume blocks.
    /// @param outSerial Receives the 8-byte ASCII serial word.
    public func QueryBackend(
        out outBackendTag uint64,
        out outTotalBlocks uint64,
        out outUsedBlocks uint64,
        out outSerial uint64
    ) void {
        outBackendTag = if _heldUnrecognizedDisk {
            _heldBackendTag
        } else {
            _backendServiceTag
        }
        outTotalBlocks = _alloc.TotalBlocks4K
        outUsedBlocks = _alloc.AllocatedBlocks4K
        outSerial = if _heldUnrecognizedDisk {
            SipServiceProtocol.HeldVolumeSerialMagic
        } else {
            _backendSerial
        }
    }

    /// Formats a clean BasaltFS volume with the 5 protected root directories after verifying confirmation magic, reconnecting a held unrecognized physical disk when active.
    /// @param confirmMagic Must equal SipServiceProtocol.FormatConfirmMagic.
    /// @returns RpcOk on success, or a negative RPC error code.
    public func FormatVolume(confirmMagic uint64) int32 {
        if confirmMagic != SipServiceProtocol.FormatConfirmMagic {
            return SipServiceProtocol.RpcErrDenied
        }
        InvalidateAllCaches()
        _streams.ClearAll()
        _metaCache.Reset()
        _alloc.ClearDeferred()
        if _heldUnrecognizedDisk {
            if _ramVmo != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, _ramVmo, _ramMapBase, 0UL, _ramBytes)
                let _ = SipAbi.CapRevoke(_ramVmo, 1UL)
                _ramVmo = 0UL
                _ramBytes = 0UL
            }
            _heldUnrecognizedDisk = false
            _backendServiceTag = _heldBackendTag
            if !ConnectBlockService() {
                return SipServiceProtocol.RpcErrIo
            }
        }
        if !FormatFreshVolume() {
            return SipServiceProtocol.RpcErrIo
        }
        return SipServiceProtocol.RpcOk
    }

    /// Resolves a relative or absolute UTF-8 path inside <paramref name="scopedRoot"/> into parent inode, leaf inode (0 if absent), leaf span, kind, and byte length.
    /// @param scopedRoot Caller's allowed subtree root directory inode.
    /// @param baseDirInode Starting directory inode for relative paths.
    /// @param flags Request flags (FsFlagRingPath when reading path from client ring).
    /// @param ringVaddr Mapped 4 KB client session ring virtual base address.
    /// @param name0 Inline chunk 0 or ring byte offset.
    /// @param name1 Inline chunk 1 or ring byte length.
    /// @param outInode Receives resolved target inode (0 if leaf does not yet exist).
    /// @param outParent Receives parent directory inode.
    /// @param outMeta Receives packed (leafOff << 32) | (leafLen << 16) | kind.
    /// @param outByteLen Receives file byte length (or directory child count).
    /// @returns RpcOk when all intermediate directories existed and leaf syntax is valid, or negative RPC status.
    public func LookupPath(
        scopedRoot uint32,
        baseDirInode uint32,
        flags uint32,
        ringVaddr uint64,
        name0 uint64,
        name1 uint64,
        out outInode uint64,
        out outParent uint64,
        out outMeta uint64,
        out outByteLen uint64
    ) int32 {
        outInode = 0UL
        outParent = uint64(scopedRoot)
        outMeta = 0UL
        outByteLen = 0UL

        var pathLen uint32 = 0U
        if !ExtractPathToScratch(flags, ringVaddr, name0, name1, out pathLen) {
            return SipServiceProtocol.RpcErrInvalid
        }
        var curDir = if SipAbi.ReadU8(PathScratchBase) == 0x2FU {
            scopedRoot
        } else if baseDirInode != 0U {
            baseDirInode
        } else {
            scopedRoot
        }
        if !_inodes.IsWithinSubtree(curDir, scopedRoot) || !_inodes.IsLiveDirectory(curDir) {
            return SipServiceProtocol.RpcErrDenied
        }

        var pos uint32 = 0U
        if SipAbi.ReadU8(PathScratchBase) == 0x2FU {
            pos = 1U
            if pathLen == 1U {
                outInode = uint64(scopedRoot)
                outParent = uint64(scopedRoot)
                outMeta = uint64(InodeTree.KindDirectory)
                return SipServiceProtocol.RpcOk
            }
        }

        while pos < pathLen {
            while pos < pathLen && SipAbi.ReadU8(PathScratchBase + uint64(pos)) == 0x2FU {
                pos = pos + 1U
            }
            if pos >= pathLen {
                break
            }
            let segStart = pos
            while pos < pathLen && SipAbi.ReadU8(PathScratchBase + uint64(pos)) != 0x2FU {
                pos = pos + 1U
            }
            let segLen = pos - segStart
            var nextPos = pos
            while nextPos < pathLen && SipAbi.ReadU8(PathScratchBase + uint64(nextPos)) == 0x2FU {
                nextPos = nextPos + 1U
            }
            let isLast = nextPos >= pathLen

            if segLen == 1U && SipAbi.ReadU8(PathScratchBase + uint64(segStart)) == 0x2EU {
                if isLast {
                    outInode = uint64(curDir)
                    outParent = uint64(GetParentInode(curDir, scopedRoot))
                    outMeta = uint64(InodeTree.KindDirectory)
                    return SipServiceProtocol.RpcOk
                }
                continue
            }
            if segLen == 2U && SipAbi.ReadU8(PathScratchBase + uint64(segStart)) == 0x2EU && SipAbi.ReadU8(
                PathScratchBase + uint64(segStart + 1U)
            ) == 0x2EU {
                if curDir != scopedRoot {
                    let parent = GetParentInode(curDir, scopedRoot)
                    if _inodes.IsWithinSubtree(parent, scopedRoot) {
                        curDir = parent
                    }
                }
                if isLast {
                    outInode = uint64(curDir)
                    outParent = uint64(GetParentInode(curDir, scopedRoot))
                    outMeta = uint64(InodeTree.KindDirectory)
                    return SipServiceProtocol.RpcOk
                }
                continue
            }

            let segVaddr = PathScratchBase + uint64(segStart)
            if !SipServiceProtocol.IsValidUtf8Name(segVaddr, segLen) {
                return SipServiceProtocol.RpcErrInvalid
            }
            let dirRec = [16]uint64{}
            if !_inodes.CopyInodeOut(curDir, dirRec) {
                SipHeap.Release(dirRec)
                return SipServiceProtocol.RpcErrNotFound
            }
            let dirTreeRoot = dirRec[5]
            SipHeap.Release(dirRec)

            var childIno uint32 = 0U
            var childKind uint32 = 0U
            let exists = _dirs.FindChild(dirTreeRoot, segVaddr, segLen, out childIno, out childKind)
            if isLast {
                outParent = uint64(curDir)
                outMeta = (uint64(segStart) << 32) | (uint64(segLen) << 16) | uint64(childKind)
                if exists {
                    outInode = uint64(childIno)
                    let cRec = [16]uint64{}
                    if _inodes.CopyInodeOut(childIno, cRec) {
                        outByteLen = cRec[3]
                    }
                    SipHeap.Release(cRec)
                }
                return SipServiceProtocol.RpcOk
            }
            if !exists || childKind != InodeTree.KindDirectory {
                return SipServiceProtocol.RpcErrNotFound
            }
            curDir = childIno
        }

        outInode = uint64(curDir)
        outParent = uint64(GetParentInode(curDir, scopedRoot))
        outMeta = uint64(InodeTree.KindDirectory)
        return SipServiceProtocol.RpcOk
    }

    /// Queries metadata fields for <paramref name="inodeId"/> inside <paramref name="scopedRoot"/>.
    /// @param scopedRoot Caller's allowed subtree root directory inode.
    /// @param inodeId Target inode identifier.
    /// @param outKind Receives inode kind.
    /// @param outByteLen Receives file byte length or directory child count.
    /// @param outHash Receives file FNV-1a content hash (or 0 for directories).
    /// @param outParent Receives parent inode identifier (clamped to scopedRoot if at root).
    /// @returns RpcOk on success, or negative RPC status.
    public func StatEntry(
        scopedRoot uint32,
        inodeId uint32,
        out outKind uint64,
        out outByteLen uint64,
        out outHash uint64,
        out outParent uint64
    ) int32 {
        outKind = 0UL
        outByteLen = 0UL
        outHash = 0UL
        outParent = 0UL
        if !_inodes.IsWithinSubtree(inodeId, scopedRoot) {
            return SipServiceProtocol.RpcErrDenied
        }
        let rec = [16]uint64{}
        if !_inodes.CopyInodeOut(inodeId, rec) {
            SipHeap.Release(rec)
            return SipServiceProtocol.RpcErrNotFound
        }
        let kind = uint32(rec[1] & 0xFFFFFFFFUL)
        if kind == InodeTree.KindFree {
            SipHeap.Release(rec)
            return SipServiceProtocol.RpcErrNotFound
        }
        outKind = uint64(kind)
        outByteLen = rec[3]
        outHash = if kind == InodeTree.KindFile {
            rec[5]
        } else {
            0UL
        }
        outParent = if inodeId == scopedRoot {
            uint64(scopedRoot)
        } else {
            rec[2]
        }
        SipHeap.Release(rec)
        return SipServiceProtocol.RpcOk
    }

    /// Queries the 40-bit created and modified UTC timestamps, inode kind, and byte length for <paramref name="inodeId"/> inside <paramref name="scopedRoot"/>.
    /// @param scopedRoot Caller's allowed subtree root directory inode.
    /// @param inodeId Target inode identifier.
    /// @param outCreatedUtc Receives 40-bit created Unix UTC seconds.
    /// @param outModifiedUtc Receives 40-bit modified Unix UTC seconds.
    /// @param outKind Receives inode kind (KindDirectory or KindFile).
    /// @param outByteLen Receives byte length (file size or directory child count).
    /// @returns RpcOk on success, RpcErrDenied outside subtree, or RpcErrNotFound if free.
    public func QueryTimestamps(
        scopedRoot uint32,
        inodeId uint32,
        out outCreatedUtc uint64,
        out outModifiedUtc uint64,
        out outKind uint64,
        out outByteLen uint64
    ) int32 {
        outCreatedUtc = 0UL
        outModifiedUtc = 0UL
        outKind = 0UL
        outByteLen = 0UL
        if !_inodes.IsWithinSubtree(inodeId, scopedRoot) {
            return SipServiceProtocol.RpcErrDenied
        }
        let rec = [16]uint64{}
        if !_inodes.CopyInodeOut(inodeId, rec) {
            SipHeap.Release(rec)
            return SipServiceProtocol.RpcErrNotFound
        }
        let kind = uint32(rec[1] & 0xFFFFFFFFUL)
        if kind == InodeTree.KindFree {
            SipHeap.Release(rec)
            return SipServiceProtocol.RpcErrNotFound
        }
        outCreatedUtc = _inodes.GetCreatedUtc(rec)
        outModifiedUtc = _inodes.GetModifiedUtc(rec)
        outKind = uint64(kind)
        outByteLen = rec[3]
        SipHeap.Release(rec)
        return SipServiceProtocol.RpcOk
    }

    /// Creates a new subdirectory under <paramref name="parentInodeId"/> and commits via Copy-on-Write.
    /// @param parentInodeId Parent directory inode identifier.
    /// @param flags Request flags (FsFlagRingPath, FsFlagNoSync).
    /// @param ringVaddr Mapped 4 KB client session ring virtual base address.
    /// @param name0 Inline chunk 0 or ring byte offset.
    /// @param name1 Inline chunk 1 or ring byte length.
    /// @param outInodeId Receives the newly allocated directory inode identifier.
    /// @param outGeneration Receives the committed (or current) superblock generation.
    /// @returns RpcOk on success, or negative RPC status.
    public func MakeDirectory(
        parentInodeId uint32,
        flags uint32,
        ringVaddr uint64,
        name0 uint64,
        name1 uint64,
        out outInodeId uint64,
        out outGeneration uint64
    ) int32 {
        outInodeId = 0UL
        outGeneration = _generation
        var nameLen uint32 = 0U
        if !ExtractLeafNameToScratch(flags, ringVaddr, name0, name1, out nameLen) || !_inodes.IsLiveDirectory(
            parentInodeId
        ) {
            return SipServiceProtocol.RpcErrInvalid
        }
        let st = CreateDirectoryInternal(parentInodeId, PathScratchBase, nameLen, 0U, out outInodeId)
        if st != SipServiceProtocol.RpcOk {
            if st == SipServiceProtocol.RpcErrIo {
                let _ = RemountFromDisk()
            }
            return st
        }
        if !FinishMutationCommit(flags) {
            let _ = RemountFromDisk()
            return SipServiceProtocol.RpcErrIo
        }
        outGeneration = _generation
        return SipServiceProtocol.RpcOk
    }

    /// Creates or atomically replaces a regular file (0..64 MB) from a caller-transferred VMO grant via Copy-on-Write.
    /// @param parentInodeId Parent directory inode identifier.
    /// @param byteLen Exact file payload byte length (0..64 MB).
    /// @param flags Request flags (FsFlagRingPath, FsFlagNoSync, FsFlagCreateExclusive).
    /// @param ringVaddr Mapped 4 KB client session ring virtual base address.
    /// @param name0 Inline chunk 0 or ring byte offset.
    /// @param name1 Inline chunk 1 or ring byte length.
    /// @param srcVmoGrant Caller-transferred VMO grant carrying file payload bytes.
    /// @param outInodeId Receives committed file inode identifier.
    /// @param outGeneration Receives committed superblock generation.
    /// @param outHash Receives 64-bit FNV-1a content digest.
    /// @returns RpcOk on success, or negative RPC status.
    public func WriteFileFromVmo(
        parentInodeId uint32,
        byteLen uint64,
        flags uint32,
        ringVaddr uint64,
        name0 uint64,
        name1 uint64,
        srcVmoGrant uint64,
        out outInodeId uint64,
        out outGeneration uint64,
        out outHash uint64
    ) int32 {
        outInodeId = 0UL
        outGeneration = _generation
        outHash = 0UL

        var nameLen uint32 = 0U
        if !ExtractLeafNameToScratch(flags, ringVaddr, name0, name1, out nameLen) ||
            byteLen > MaxWholeFileBytes ||
            !_inodes.IsLiveDirectory(parentInodeId) {
            let _ = SipAbi.CapRevoke(srcVmoGrant, 1UL)
            return SipServiceProtocol.RpcErrInvalid
        }

        let parentRec = _scratchRec0
        var rIdx int32 = 0
        while rIdx < 16 {
            parentRec[rIdx] = 0UL
            rIdx = rIdx + 1
        }
        if !_inodes.CopyInodeOut(parentInodeId, parentRec) {
            let _ = SipAbi.CapRevoke(srcVmoGrant, 1UL)
            return SipServiceProtocol.RpcErrNotFound
        }
        var existingId uint32 = 0U
        var existingKind uint32 = 0U
        let exists = _dirs.FindChild(parentRec[5], PathScratchBase, nameLen, out existingId, out existingKind)
        if exists {
            if existingKind != InodeTree.KindFile || (flags & SipServiceProtocol.FsFlagCreateExclusive) != 0U {
                let _ = SipAbi.CapRevoke(srcVmoGrant, 1UL)
                return SipServiceProtocol.RpcErrExists
            }
            let protCheck = _scratchRec2
            rIdx = 0
            while rIdx < 16 {
                protCheck[rIdx] = 0UL
                rIdx = rIdx + 1
            }
            let isProtected = _inodes.CopyInodeOut(existingId, protCheck) &&
                (uint32(protCheck[1] >> 32) & InodeTree.FlagSystemProtected) != 0U
            if isProtected {
                let _ = SipAbi.CapRevoke(srcVmoGrant, 1UL)
                return SipServiceProtocol.RpcErrDenied
            }
        }

        let mapBytes = if byteLen == 0UL {
            4096UL
        } else {
            (byteLen + 4095UL) & 0xFFFFFFFFFFFFF000UL
        }
        let blocksNeeded = if byteLen == 0UL {
            0UL
        } else {
            mapBytes >> 12
        }
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, srcVmoGrant, ClientScratchBase, 0UL, mapBytes, SipAbi.ProtRead, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(srcVmoGrant, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }

        let contentHash = SipServiceProtocol.ComputeFnv1a64(ClientScratchBase, byteLen)
        let newRec = _scratchRec1
        rIdx = 0
        while rIdx < 16 {
            newRec[rIdx] = 0UL
            rIdx = rIdx + 1
        }
        var doneBlocks uint64 = 0UL
        var writeOk = true
        while doneBlocks < blocksNeeded {
            let rem = blocksNeeded - doneBlocks
            var runStart uint64 = 0UL
            var runLen uint64 = 0UL
            if !_alloc.AllocateDataRun(rem, uint64(MaxTransferChunkBlocks4K), out runStart, out runLen) {
                writeOk = false
                break
            }
            let chunkBytes = runLen * 4096UL
            let srcOff = doneBlocks * 4096UL
            SipAbi.MemCopy(DmaStagingBase + DataTransferByteOffset, ClientScratchBase + srcOff, chunkBytes)
            SipAbi.MemoryFence()
            if !WriteBlocks4K(DataTransferStagingPage, runStart, uint32(runLen)) {
                _alloc.DeferFreeExtent(runStart, runLen)
                writeOk = false
                break
            }
            if !ExtentMap.AppendExtent(_metaCache, _alloc, newRec, runStart, runLen) {
                _alloc.DeferFreeExtent(runStart, runLen)
                writeOk = false
                break
            }
            doneBlocks = doneBlocks + runLen
        }

        let _ = SipAbi.VmoUnmap(0UL, srcVmoGrant, ClientScratchBase, 0UL, mapBytes)
        let _ = SipAbi.CapRevoke(srcVmoGrant, 1UL)

        if !writeOk {
            ExtentMap.DeferFreeAll(_metaCache, _alloc, newRec)
            let _ = FinishMutationCommit(0U)
            return SipServiceProtocol.RpcErrNoSpace
        }

        var targetId = existingId
        var prevCreatedUtc uint64 = 0UL
        if exists {
            InvalidateCachedInode(existingId)
            let oldRec = _scratchRec2
            rIdx = 0
            while rIdx < 16 {
                oldRec[rIdx] = 0UL
                rIdx = rIdx + 1
            }
            if _inodes.CopyInodeOut(existingId, oldRec) {
                prevCreatedUtc = _inodes.GetCreatedUtc(oldRec)
                ExtentMap.DeferFreeAll(_metaCache, _alloc, oldRec)
            }
        } else {
            targetId = _inodes.AllocateInodeId()
            if targetId == 0U {
                ExtentMap.DeferFreeAll(_metaCache, _alloc, newRec)
                return SipServiceProtocol.RpcErrNoSpace
            }
        }

        let nowUtc = UtcWallClock.NowUnixSeconds()
        let createdUtc = if exists && prevCreatedUtc > 0UL {
            prevCreatedUtc
        } else {
            nowUtc
        }
        newRec[1] = uint64(InodeTree.KindFile)
        newRec[2] = uint64(parentInodeId)
        newRec[3] = byteLen
        newRec[4] = blocksNeeded
        newRec[5] = contentHash
        _inodes.SetTimestamps(newRec, targetId, createdUtc, nowUtc)

        if !_inodes.WriteInodeCow(targetId, newRec) {
            ExtentMap.DeferFreeAll(_metaCache, _alloc, newRec)
            let _ = RemountFromDisk()
            return SipServiceProtocol.RpcErrIo
        }

        if !exists {
            var dirRoot = parentRec[5]
            if !_dirs.InsertChild(ref dirRoot, PathScratchBase, nameLen, targetId, InodeTree.KindFile) {
                let _ = RemountFromDisk()
                return SipServiceProtocol.RpcErrIo
            }
            parentRec[3] = parentRec[3] + 1UL
            parentRec[5] = dirRoot
            _inodes.SetModifiedUtc(parentRec, nowUtc)
            if !_inodes.WriteInodeCow(parentInodeId, parentRec) {
                let _ = RemountFromDisk()
                return SipServiceProtocol.RpcErrIo
            }
        }

        if !FinishMutationCommit(flags) {
            let _ = RemountFromDisk()
            return SipServiceProtocol.RpcErrIo
        }

        outInodeId = uint64(targetId)
        outGeneration = _generation
        outHash = contentHash
        return SipServiceProtocol.RpcOk
    }

    /// Opens a chunked write stream for a multi-GB file under <paramref name="parentInodeId"/>.
    /// @param clientSlot Owning client session slot index.
    /// @param parentInodeId Parent directory inode identifier.
    /// @param flags Request flags (FsFlagRingPath, FsFlagCreateExclusive, FsFlagNoSync).
    /// @param ringVaddr Mapped 4 KB client session ring virtual base address.
    /// @param name0 Inline chunk 0 or ring byte offset.
    /// @param name1 Inline chunk 1 or ring byte length.
    /// @param outStreamId Receives the one-based stream handle (1..8).
    /// @returns RpcOk on success, or negative RPC status.
    public func OpenWriteStream(
        clientSlot int32,
        parentInodeId uint32,
        flags uint32,
        ringVaddr uint64,
        name0 uint64,
        name1 uint64,
        out outStreamId uint64
    ) int32 {
        outStreamId = 0UL
        var nameLen uint32 = 0U
        if !ExtractLeafNameToScratch(flags, ringVaddr, name0, name1, out nameLen) || !_inodes.IsLiveDirectory(
            parentInodeId
        ) {
            return SipServiceProtocol.RpcErrInvalid
        }
        let parentRec = [16]uint64{}
        if !_inodes.CopyInodeOut(parentInodeId, parentRec) {
            SipHeap.Release(parentRec)
            return SipServiceProtocol.RpcErrNotFound
        }
        var existId uint32 = 0U
        var existKind uint32 = 0U
        let exists = _dirs.FindChild(parentRec[5], PathScratchBase, nameLen, out existId, out existKind)
        SipHeap.Release(parentRec)
        if exists && (existKind != InodeTree.KindFile || (flags & SipServiceProtocol.FsFlagCreateExclusive) != 0U) {
            return SipServiceProtocol.RpcErrExists
        }
        if !_streams.OpenStream(clientSlot, parentInodeId, flags, PathScratchBase, nameLen, out outStreamId) {
            return SipServiceProtocol.RpcErrNoSpace
        }
        return SipServiceProtocol.RpcOk
    }

    /// Appends up to 4 MB of chunk data from <paramref name="chunkVmoGrant"/> onto open write stream <paramref name="streamId"/>.
    /// @param clientSlot Caller client session slot index.
    /// @param streamId One-based stream identifier returned by OpenWriteStream.
    /// @param chunkBytes Exact valid byte length inside <paramref name="chunkVmoGrant"/> (1..4 MB).
    /// @param chunkVmoGrant Caller-transferred readable chunk VMO grant.
    /// @param outCumulativeBytes Receives total bytes written to the stream so far.
    /// @returns RpcOk on success, or negative RPC status.
    public func WriteStreamChunk(
        clientSlot int32,
        streamId uint64,
        chunkBytes uint64,
        chunkVmoGrant uint64,
        out outCumulativeBytes uint64
    ) int32 {
        outCumulativeBytes = 0UL
        let slot = _streams.ValidateOwner(streamId, clientSlot)
        if slot < 0 || chunkBytes == 0UL || chunkBytes > MaxStreamChunkBytes {
            let _ = SipAbi.CapRevoke(chunkVmoGrant, 1UL)
            return SipServiceProtocol.RpcErrInvalid
        }
        let prevBytes = _streams.TotalBytes[slot]
        if (prevBytes & 4095UL) != 0UL {
            let _ = SipAbi.CapRevoke(chunkVmoGrant, 1UL)
            return SipServiceProtocol.RpcErrInvalid
        }
        let mapBytes = (chunkBytes + 4095UL) & 0xFFFFFFFFFFFFF000UL
        let blocksNeeded = mapBytes >> 12
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, chunkVmoGrant, ClientScratchBase, 0UL, mapBytes, SipAbi.ProtRead, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(chunkVmoGrant, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }

        let newHash = SipServiceProtocol.ComputeFnv1a64Continue(
            _streams.RunningHash[slot],
            ClientScratchBase,
            chunkBytes
        )
        let rec16 = [16]uint64{}
        _streams.CopyRecOut(slot, rec16)

        var doneBlocks uint64 = 0UL
        var ok = true
        while doneBlocks < blocksNeeded {
            let rem = blocksNeeded - doneBlocks
            var runStart uint64 = 0UL
            var runLen uint64 = 0UL
            if !_alloc.AllocateDataRun(rem, uint64(MaxTransferChunkBlocks4K), out runStart, out runLen) {
                ok = false
                break
            }
            let copyBytes = runLen * 4096UL
            let srcOff = doneBlocks * 4096UL
            SipAbi.MemCopy(DmaStagingBase + DataTransferByteOffset, ClientScratchBase + srcOff, copyBytes)
            SipAbi.MemoryFence()
            if !WriteBlocks4K(DataTransferStagingPage, runStart, uint32(runLen)) {
                _alloc.DeferFreeExtent(runStart, runLen)
                ok = false
                break
            }
            if !ExtentMap.AppendExtent(_metaCache, _alloc, rec16, runStart, runLen) {
                _alloc.DeferFreeExtent(runStart, runLen)
                ok = false
                break
            }
            doneBlocks = doneBlocks + runLen
        }

        let _ = SipAbi.VmoUnmap(0UL, chunkVmoGrant, ClientScratchBase, 0UL, mapBytes)
        let _ = SipAbi.CapRevoke(chunkVmoGrant, 1UL)

        if !ok {
            _streams.CopyRecIn(slot, rec16)
            SipHeap.Release(rec16)
            _streams.AbortSlot(slot, _metaCache, _alloc)
            return SipServiceProtocol.RpcErrNoSpace
        }

        rec16[4] = rec16[4] + blocksNeeded
        _streams.CopyRecIn(slot, rec16)
        SipHeap.Release(rec16)
        _streams.TotalBytes[slot] = prevBytes + chunkBytes
        _streams.RunningHash[slot] = newHash
        outCumulativeBytes = _streams.TotalBytes[slot]
        return SipServiceProtocol.RpcOk
    }

    /// Atomically links and commits an open write stream into its target directory via Copy-on-Write.
    /// @param clientSlot Caller client session slot index.
    /// @param streamId One-based stream identifier.
    /// @param outInodeId Receives the committed file inode identifier.
    /// @param outGeneration Receives the committed superblock generation.
    /// @param outHash Receives the final 64-bit FNV-1a content digest.
    /// @returns RpcOk on success, or negative RPC status.
    public func CommitWriteStream(
        clientSlot int32,
        streamId uint64,
        out outInodeId uint64,
        out outGeneration uint64,
        out outHash uint64
    ) int32 {
        outInodeId = 0UL
        outGeneration = _generation
        outHash = 0UL
        let slot = _streams.ValidateOwner(streamId, clientSlot)
        if slot < 0 {
            return SipServiceProtocol.RpcErrInvalid
        }

        let parentInodeId = _streams.ParentInode[slot]
        let flags = _streams.Flags[slot]
        let nameLen = _streams.NameLen[slot]
        let nameBase = slot * 256
        var i uint32 = 0U
        while i < nameLen {
            SipAbi.WriteU8(PathScratchBase + uint64(i), _streams.NameBuf[nameBase + int32(i)])
            i = i + 1U
        }

        let parentRec = [16]uint64{}
        let parentOk = _inodes.CopyInodeOut(parentInodeId, parentRec)
        if !parentOk || uint32(parentRec[1] & 0xFFFFFFFFUL) != InodeTree.KindDirectory {
            SipHeap.Release(parentRec)
            _streams.AbortSlot(slot, _metaCache, _alloc)
            return SipServiceProtocol.RpcErrNotFound
        }

        var existingId uint32 = 0U
        var existingKind uint32 = 0U
        let exists = _dirs.FindChild(parentRec[5], PathScratchBase, nameLen, out existingId, out existingKind)
        if exists && (existingKind != InodeTree.KindFile || (flags & SipServiceProtocol.FsFlagCreateExclusive) != 0U) {
            SipHeap.Release(parentRec)
            _streams.AbortSlot(slot, _metaCache, _alloc)
            return SipServiceProtocol.RpcErrExists
        }

        let newRec = [16]uint64{}
        _streams.CopyRecOut(slot, newRec)
        let totalBytes = _streams.TotalBytes[slot]
        let contentHash = _streams.RunningHash[slot]

        var targetId = existingId
        var prevCreatedUtc uint64 = 0UL
        if exists {
            InvalidateCachedInode(existingId)
            let oldRec = [16]uint64{}
            if _inodes.CopyInodeOut(existingId, oldRec) {
                prevCreatedUtc = _inodes.GetCreatedUtc(oldRec)
                ExtentMap.DeferFreeAll(_metaCache, _alloc, oldRec)
            }
            SipHeap.Release(oldRec)
        } else {
            targetId = _inodes.AllocateInodeId()
            if targetId == 0U {
                SipHeap.Release(newRec)
                SipHeap.Release(parentRec)
                _streams.AbortSlot(slot, _metaCache, _alloc)
                return SipServiceProtocol.RpcErrNoSpace
            }
        }

        let nowUtc = UtcWallClock.NowUnixSeconds()
        let createdUtc = if exists && prevCreatedUtc > 0UL {
            prevCreatedUtc
        } else {
            nowUtc
        }
        newRec[1] = uint64(InodeTree.KindFile)
        newRec[2] = uint64(parentInodeId)
        newRec[3] = totalBytes
        newRec[5] = contentHash
        _inodes.SetTimestamps(newRec, targetId, createdUtc, nowUtc)

        if !_inodes.WriteInodeCow(targetId, newRec) {
            SipHeap.Release(newRec)
            SipHeap.Release(parentRec)
            let _ = RemountFromDisk()
            return SipServiceProtocol.RpcErrIo
        }

        if !exists {
            var dirRoot = parentRec[5]
            if !_dirs.InsertChild(ref dirRoot, PathScratchBase, nameLen, targetId, InodeTree.KindFile) {
                SipHeap.Release(newRec)
                SipHeap.Release(parentRec)
                let _ = RemountFromDisk()
                return SipServiceProtocol.RpcErrIo
            }
            parentRec[3] = parentRec[3] + 1UL
            parentRec[5] = dirRoot
            _inodes.SetModifiedUtc(parentRec, nowUtc)
            if !_inodes.WriteInodeCow(parentInodeId, parentRec) {
                SipHeap.Release(newRec)
                SipHeap.Release(parentRec)
                let _ = RemountFromDisk()
                return SipServiceProtocol.RpcErrIo
            }
        }

        _streams.Active[slot] = 0U
        SipHeap.Release(newRec)
        SipHeap.Release(parentRec)

        if !FinishMutationCommit(flags) {
            let _ = RemountFromDisk()
            return SipServiceProtocol.RpcErrIo
        }

        outInodeId = uint64(targetId)
        outGeneration = _generation
        outHash = contentHash
        return SipServiceProtocol.RpcOk
    }

    /// Reads up to 4 MB starting at arbitrary byte offset <paramref name="byteOffset"/> from regular file <paramref name="fileInodeId"/> into a caller writable VMO grant.
    /// @param scopedRoot Caller's allowed subtree root directory inode.
    /// @param fileInodeId Target regular file inode identifier.
    /// @param byteOffset Starting byte offset inside the file.
    /// @param byteCount Desired byte length to read (1..4 MB).
    /// @param outVmoGrant Caller-transferred writable output VMO grant.
    /// @param outBytesRead Receives actual bytes copied into <paramref name="outVmoGrant"/>.
    /// @param outTotalBytes Receives exact total file byte length.
    /// @param outHash Receives the file's 64-bit FNV-1a content digest.
    /// @returns RpcOk on success, or negative RPC status.
    public func ReadFileRange(
        scopedRoot uint32,
        fileInodeId uint32,
        byteOffset uint64,
        byteCount uint64,
        outVmoGrant uint64,
        out outBytesRead uint64,
        out outTotalBytes uint64,
        out outHash uint64
    ) int32 {
        outBytesRead = 0UL
        outTotalBytes = 0UL
        outHash = 0UL
        if byteCount == 0UL || byteCount > MaxStreamChunkBytes {
            let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
            return SipServiceProtocol.RpcErrInvalid
        }
        if !_inodes.IsWithinSubtree(fileInodeId, scopedRoot) {
            let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }
        let rec = [16]uint64{}
        if !_inodes.CopyInodeOut(fileInodeId, rec) || uint32(rec[1] & 0xFFFFFFFFUL) != InodeTree.KindFile {
            SipHeap.Release(rec)
            let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
            return SipServiceProtocol.RpcErrNotFound
        }
        let fileLen = rec[3]
        let fileHash = rec[5]
        outTotalBytes = fileLen
        outHash = fileHash
        if byteOffset >= fileLen {
            SipHeap.Release(rec)
            let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
            return SipServiceProtocol.RpcOk
        }

        let remAvail = fileLen - byteOffset
        let toRead = if byteCount < remAvail {
            byteCount
        } else {
            remAvail
        }
        let mapBytes = (toRead + 4095UL) & 0xFFFFFFFFFFFFF000UL
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, outVmoGrant, ClientScratchBase, 0UL, mapBytes, SipAbi.ProtReadWrite, out mapped) != 0L {
            SipHeap.Release(rec)
            let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }

        var copied uint64 = 0UL
        var readOk = true
        while copied < toRead {
            let curPos = byteOffset + copied
            let logicalBlk = curPos >> 12
            let inBlkOff = curPos & 4095UL
            var physBlk uint64 = 0UL
            var availBlks uint64 = 0UL
            if !ExtentMap.ResolveLogicalBlock(_metaCache, rec, logicalBlk, out physBlk, out availBlks) {
                readOk = false
                break
            }
            let remBytes = toRead - copied
            let maxBlocksForRem = (inBlkOff + remBytes + 4095UL) >> 12
            var takeBlks = if availBlks < maxBlocksForRem {
                availBlks
            } else {
                maxBlocksForRem
            }
            if takeBlks > uint64(MaxTransferChunkBlocks4K) {
                takeBlks = uint64(MaxTransferChunkBlocks4K)
            }
            if !ReadBlocks4K(DataTransferStagingPage, physBlk, uint32(takeBlks)) {
                readOk = false
                break
            }
            let availBytesInChunk = (takeBlks * 4096UL) - inBlkOff
            let copyNow = if remBytes < availBytesInChunk {
                remBytes
            } else {
                availBytesInChunk
            }
            SipAbi.MemCopy(ClientScratchBase + copied, DmaStagingBase + DataTransferByteOffset + inBlkOff, copyNow)
            copied = copied + copyNow
        }

        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, outVmoGrant, ClientScratchBase, 0UL, mapBytes)
        let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
        SipHeap.Release(rec)
        if !readOk {
            return SipServiceProtocol.RpcErrIo
        }
        outBytesRead = copied
        return SipServiceProtocol.RpcOk
    }

    /// Deletes a regular file under <paramref name="parentInodeId"/>, defers its extents and extent tree, invalidates its cache VMO, and commits via Copy-on-Write.
    /// @param parentInodeId Parent directory inode identifier.
    /// @param flags Request flags (FsFlagRingPath, FsFlagNoSync).
    /// @param ringVaddr Mapped 4 KB client session ring virtual base address.
    /// @param name0 Inline chunk 0 or ring byte offset.
    /// @param name1 Inline chunk 1 or ring byte length.
    /// @param outInodeId Receives the unlinked file inode identifier.
    /// @param outGeneration Receives committed superblock generation.
    /// @returns RpcOk on success, or negative RPC status.
    public func UnlinkFile(
        parentInodeId uint32,
        flags uint32,
        ringVaddr uint64,
        name0 uint64,
        name1 uint64,
        out outInodeId uint64,
        out outGeneration uint64
    ) int32 {
        outInodeId = 0UL
        outGeneration = _generation
        var nameLen uint32 = 0U
        if !ExtractLeafNameToScratch(flags, ringVaddr, name0, name1, out nameLen) || !_inodes.IsLiveDirectory(
            parentInodeId
        ) {
            return SipServiceProtocol.RpcErrInvalid
        }
        let parentRec = [16]uint64{}
        if !_inodes.CopyInodeOut(parentInodeId, parentRec) {
            SipHeap.Release(parentRec)
            return SipServiceProtocol.RpcErrNotFound
        }
        var fileId uint32 = 0U
        var fileKind uint32 = 0U
        if !_dirs.FindChild(parentRec[5], PathScratchBase, nameLen, out fileId, out fileKind) ||
            fileKind != InodeTree.KindFile {
            SipHeap.Release(parentRec)
            return SipServiceProtocol.RpcErrNotFound
        }

        let fileRec = [16]uint64{}
        if !_inodes.CopyInodeOut(fileId, fileRec) {
            SipHeap.Release(fileRec)
            SipHeap.Release(parentRec)
            return SipServiceProtocol.RpcErrNotFound
        }
        if (uint32(fileRec[1] >> 32) & InodeTree.FlagSystemProtected) != 0U {
            SipHeap.Release(fileRec)
            SipHeap.Release(parentRec)
            return SipServiceProtocol.RpcErrDenied
        }

        InvalidateCachedInode(fileId)
        ExtentMap.DeferFreeAll(_metaCache, _alloc, fileRec)

        var dirRoot = parentRec[5]
        var removedId uint32 = 0U
        if !_dirs.RemoveChild(ref dirRoot, PathScratchBase, nameLen, out removedId) {
            SipHeap.Release(fileRec)
            SipHeap.Release(parentRec)
            let _ = RemountFromDisk()
            return SipServiceProtocol.RpcErrIo
        }
        if parentRec[3] > 0UL {
            parentRec[3] = parentRec[3] - 1UL
        }
        parentRec[5] = dirRoot
        if !_inodes.WriteInodeCow(parentInodeId, parentRec) {
            SipHeap.Release(fileRec)
            SipHeap.Release(parentRec)
            let _ = RemountFromDisk()
            return SipServiceProtocol.RpcErrIo
        }

        var q int32 = 0
        while q < 16 {
            fileRec[q] = 0UL
            q = q + 1
        }
        if !_inodes.WriteInodeCow(fileId, fileRec) {
            SipHeap.Release(fileRec)
            SipHeap.Release(parentRec)
            let _ = RemountFromDisk()
            return SipServiceProtocol.RpcErrIo
        }
        _inodes.RecycleInodeId(fileId)
        SipHeap.Release(fileRec)
        SipHeap.Release(parentRec)

        if !FinishMutationCommit(flags) {
            let _ = RemountFromDisk()
            return SipServiceProtocol.RpcErrIo
        }
        outInodeId = uint64(fileId)
        outGeneration = _generation
        return SipServiceProtocol.RpcOk
    }

    /// Removes an empty non-protected subdirectory under <paramref name="parentInodeId"/> in O(1) using ChildCount and commits via Copy-on-Write.
    /// @param parentInodeId Parent directory inode identifier.
    /// @param flags Request flags (FsFlagRingPath, FsFlagNoSync).
    /// @param ringVaddr Mapped 4 KB client session ring virtual base address.
    /// @param name0 Inline chunk 0 or ring byte offset.
    /// @param name1 Inline chunk 1 or ring byte length.
    /// @param outInodeId Receives the removed directory inode identifier.
    /// @param outGeneration Receives committed superblock generation.
    /// @returns RpcOk on success, or negative RPC status.
    public func RemoveDirectory(
        parentInodeId uint32,
        flags uint32,
        ringVaddr uint64,
        name0 uint64,
        name1 uint64,
        out outInodeId uint64,
        out outGeneration uint64
    ) int32 {
        outInodeId = 0UL
        outGeneration = _generation
        var nameLen uint32 = 0U
        if !ExtractLeafNameToScratch(flags, ringVaddr, name0, name1, out nameLen) || !_inodes.IsLiveDirectory(
            parentInodeId
        ) {
            return SipServiceProtocol.RpcErrInvalid
        }
        let parentRec = [16]uint64{}
        if !_inodes.CopyInodeOut(parentInodeId, parentRec) {
            SipHeap.Release(parentRec)
            return SipServiceProtocol.RpcErrNotFound
        }
        var dirId uint32 = 0U
        var dirKind uint32 = 0U
        if !_dirs.FindChild(parentRec[5], PathScratchBase, nameLen, out dirId, out dirKind) {
            SipHeap.Release(parentRec)
            return SipServiceProtocol.RpcErrNotFound
        }
        if dirKind != InodeTree.KindDirectory {
            SipHeap.Release(parentRec)
            return SipServiceProtocol.RpcErrInvalid
        }

        let dirRec = [16]uint64{}
        if !_inodes.CopyInodeOut(dirId, dirRec) {
            SipHeap.Release(dirRec)
            SipHeap.Release(parentRec)
            return SipServiceProtocol.RpcErrNotFound
        }
        if (uint32(dirRec[1] >> 32) & InodeTree.FlagSystemProtected) != 0U {
            SipHeap.Release(dirRec)
            SipHeap.Release(parentRec)
            return SipServiceProtocol.RpcErrDenied
        }
        if dirRec[3] != 0UL {
            SipHeap.Release(dirRec)
            SipHeap.Release(parentRec)
            return SipServiceProtocol.RpcErrExists
        }

        _dirs.DeferFreeDirectoryTree(dirRec[5])

        var parentRoot = parentRec[5]
        var removedId uint32 = 0U
        if !_dirs.RemoveChild(ref parentRoot, PathScratchBase, nameLen, out removedId) {
            SipHeap.Release(dirRec)
            SipHeap.Release(parentRec)
            let _ = RemountFromDisk()
            return SipServiceProtocol.RpcErrIo
        }
        if parentRec[3] > 0UL {
            parentRec[3] = parentRec[3] - 1UL
        }
        parentRec[5] = parentRoot
        if !_inodes.WriteInodeCow(parentInodeId, parentRec) {
            SipHeap.Release(dirRec)
            SipHeap.Release(parentRec)
            let _ = RemountFromDisk()
            return SipServiceProtocol.RpcErrIo
        }

        var q int32 = 0
        while q < 16 {
            dirRec[q] = 0UL
            q = q + 1
        }
        if !_inodes.WriteInodeCow(dirId, dirRec) {
            SipHeap.Release(dirRec)
            SipHeap.Release(parentRec)
            let _ = RemountFromDisk()
            return SipServiceProtocol.RpcErrIo
        }
        _inodes.RecycleInodeId(dirId)
        SipHeap.Release(dirRec)
        SipHeap.Release(parentRec)

        if !FinishMutationCommit(flags) {
            let _ = RemountFromDisk()
            return SipServiceProtocol.RpcErrIo
        }
        outInodeId = uint64(dirId)
        outGeneration = _generation
        return SipServiceProtocol.RpcOk
    }

    /// Atomically moves or renames an existing file or directory inode into <paramref name="dstParentId"/> with cycle protection and optional regular-file replacement.
    /// @param targetInodeId Existing file or directory inode identifier.
    /// @param dstParentId Destination parent directory inode identifier.
    /// @param flags Request flags (FsFlagRingPath, FsFlagNoSync, FsFlagReplaceExisting).
    /// @param ringVaddr Mapped 4 KB client session ring virtual base address.
    /// @param name0 Inline chunk 0 or ring byte offset.
    /// @param name1 Inline chunk 1 or ring byte length.
    /// @param outGeneration Receives committed superblock generation.
    /// @returns RpcOk on success, or negative RPC status.
    public func RenameEntry(
        targetInodeId uint32,
        dstParentId uint32,
        flags uint32,
        ringVaddr uint64,
        name0 uint64,
        name1 uint64,
        out outGeneration uint64
    ) int32 {
        outGeneration = _generation
        var nameLen uint32 = 0U
        if targetInodeId <= 1U ||
            targetInodeId == dstParentId ||
            !ExtractLeafNameToScratch(flags, ringVaddr, name0, name1, out nameLen) ||
            !_inodes.IsLiveDirectory(dstParentId) {
            return SipServiceProtocol.RpcErrInvalid
        }

        let targetRec = [16]uint64{}
        if !_inodes.CopyInodeOut(targetInodeId, targetRec) {
            SipHeap.Release(targetRec)
            return SipServiceProtocol.RpcErrNotFound
        }
        let kind = uint32(targetRec[1] & 0xFFFFFFFFUL)
        if kind == InodeTree.KindFree {
            SipHeap.Release(targetRec)
            return SipServiceProtocol.RpcErrNotFound
        }
        if (uint32(targetRec[1] >> 32) & InodeTree.FlagSystemProtected) != 0U {
            SipHeap.Release(targetRec)
            return SipServiceProtocol.RpcErrDenied
        }
        if kind == InodeTree.KindDirectory && _inodes.IsWithinSubtree(dstParentId, targetInodeId) {
            SipHeap.Release(targetRec)
            return SipServiceProtocol.RpcErrInvalid
        }

        let oldParentId = uint32(targetRec[2])
        let dstRec = [16]uint64{}
        if !_inodes.CopyInodeOut(dstParentId, dstRec) {
            SipHeap.Release(dstRec)
            SipHeap.Release(targetRec)
            return SipServiceProtocol.RpcErrNotFound
        }

        var existId uint32 = 0U
        var existKind uint32 = 0U
        if _dirs.FindChild(dstRec[5], PathScratchBase, nameLen, out existId, out existKind) {
            if existId == targetInodeId {
                SipHeap.Release(dstRec)
                SipHeap.Release(targetRec)
                outGeneration = _generation
                return SipServiceProtocol.RpcOk
            }
            if (flags & SipServiceProtocol.FsFlagReplaceExisting) == 0U ||
                existKind != InodeTree.KindFile ||
                kind != InodeTree.KindFile {
                SipHeap.Release(dstRec)
                SipHeap.Release(targetRec)
                return SipServiceProtocol.RpcErrExists
            }
            let repRec = [16]uint64{}
            if _inodes.CopyInodeOut(existId, repRec) {
                if (uint32(repRec[1] >> 32) & InodeTree.FlagSystemProtected) != 0U {
                    SipHeap.Release(repRec)
                    SipHeap.Release(dstRec)
                    SipHeap.Release(targetRec)
                    return SipServiceProtocol.RpcErrDenied
                }
                InvalidateCachedInode(existId)
                ExtentMap.DeferFreeAll(_metaCache, _alloc, repRec)
            } else {
                InvalidateCachedInode(existId)
            }
            var q int32 = 0
            while q < 16 {
                repRec[q] = 0UL
                q = q + 1
            }
            if !_inodes.WriteInodeCow(existId, repRec) {
                SipHeap.Release(repRec)
                SipHeap.Release(dstRec)
                SipHeap.Release(targetRec)
                let _ = RemountFromDisk()
                return SipServiceProtocol.RpcErrIo
            }
            _inodes.RecycleInodeId(existId)
            SipHeap.Release(repRec)
            var dstDirRootRep = dstRec[5]
            var rmRep uint32 = 0U
            if !_dirs.RemoveChild(ref dstDirRootRep, PathScratchBase, nameLen, out rmRep) {
                SipHeap.Release(dstRec)
                SipHeap.Release(targetRec)
                let _ = RemountFromDisk()
                return SipServiceProtocol.RpcErrIo
            }
            dstRec[5] = dstDirRootRep
            if dstRec[3] > 0UL {
                dstRec[3] = dstRec[3] - 1UL
            }
            if !_inodes.WriteInodeCow(dstParentId, dstRec) {
                SipHeap.Release(dstRec)
                SipHeap.Release(targetRec)
                let _ = RemountFromDisk()
                return SipServiceProtocol.RpcErrIo
            }
        }

        let oldRec = [16]uint64{}
        if oldParentId == dstParentId {
            var dirRoot = dstRec[5]
            if !_dirs.RemoveChildByInode(ref dirRoot, targetInodeId) || !_dirs.InsertChild(
                ref dirRoot,
                PathScratchBase,
                nameLen,
                targetInodeId,
                kind
            ) {
                SipHeap.Release(oldRec)
                SipHeap.Release(dstRec)
                SipHeap.Release(targetRec)
                let _ = RemountFromDisk()
                return SipServiceProtocol.RpcErrIo
            }
            dstRec[5] = dirRoot
            if !_inodes.WriteInodeCow(dstParentId, dstRec) {
                SipHeap.Release(oldRec)
                SipHeap.Release(dstRec)
                SipHeap.Release(targetRec)
                let _ = RemountFromDisk()
                return SipServiceProtocol.RpcErrIo
            }
        } else {
            if !_inodes.CopyInodeOut(oldParentId, oldRec) {
                SipHeap.Release(oldRec)
                SipHeap.Release(dstRec)
                SipHeap.Release(targetRec)
                return SipServiceProtocol.RpcErrIo
            }
            var oldRoot = oldRec[5]
            if !_dirs.RemoveChildByInode(ref oldRoot, targetInodeId) {
                SipHeap.Release(oldRec)
                SipHeap.Release(dstRec)
                SipHeap.Release(targetRec)
                let _ = RemountFromDisk()
                return SipServiceProtocol.RpcErrIo
            }
            if oldRec[3] > 0UL {
                oldRec[3] = oldRec[3] - 1UL
            }
            oldRec[5] = oldRoot
            if !_inodes.WriteInodeCow(oldParentId, oldRec) {
                SipHeap.Release(oldRec)
                SipHeap.Release(dstRec)
                SipHeap.Release(targetRec)
                let _ = RemountFromDisk()
                return SipServiceProtocol.RpcErrIo
            }

            var newRoot = dstRec[5]
            if !_dirs.InsertChild(ref newRoot, PathScratchBase, nameLen, targetInodeId, kind) {
                SipHeap.Release(oldRec)
                SipHeap.Release(dstRec)
                SipHeap.Release(targetRec)
                let _ = RemountFromDisk()
                return SipServiceProtocol.RpcErrIo
            }
            dstRec[3] = dstRec[3] + 1UL
            dstRec[5] = newRoot
            if !_inodes.WriteInodeCow(dstParentId, dstRec) {
                SipHeap.Release(oldRec)
                SipHeap.Release(dstRec)
                SipHeap.Release(targetRec)
                let _ = RemountFromDisk()
                return SipServiceProtocol.RpcErrIo
            }

            targetRec[2] = uint64(dstParentId)
            if !_inodes.WriteInodeCow(targetInodeId, targetRec) {
                SipHeap.Release(oldRec)
                SipHeap.Release(dstRec)
                SipHeap.Release(targetRec)
                let _ = RemountFromDisk()
                return SipServiceProtocol.RpcErrIo
            }
        }

        SipHeap.Release(oldRec)
        SipHeap.Release(dstRec)
        SipHeap.Release(targetRec)

        if !FinishMutationCommit(flags) {
            let _ = RemountFromDisk()
            return SipServiceProtocol.RpcErrIo
        }
        outGeneration = _generation
        return SipServiceProtocol.RpcOk
    }

    /// Opens a file (<= 64 MB) by inode or (parent, name) and derives a zero-copy attenuated read-only VMO capability from the associative FIFO page cache.
    /// @param scopedRoot Caller's allowed subtree root directory inode.
    /// @param parentOrInode Parent directory inode when a name is supplied, or direct file inode when name0 == 0 and FsFlagRingPath is clear.
    /// @param flags Request flags (FsFlagRingPath for 1..255 byte UTF-8 leaf lookup).
    /// @param ringVaddr Mapped 4 KB client session ring virtual base address.
    /// @param name0 Inline chunk 0 or ring byte offset (0 for direct inode open).
    /// @param name1 Inline chunk 1 or ring byte length.
    /// @param outRoGrant Receives the attenuated read-only VMO handle.
    /// @param outInodeId Receives the opened file inode identifier.
    /// @param outByteLen Receives exact file byte length.
    /// @param outHash Receives verified 64-bit FNV-1a digest.
    /// @returns RpcOk on success, RpcErrTooLarge if file > 64 MB, or negative RPC status.
    public func OpenFileReadOnlyVmo(
        scopedRoot uint32,
        parentOrInode uint32,
        flags uint32,
        ringVaddr uint64,
        name0 uint64,
        name1 uint64,
        out outRoGrant uint64,
        out outInodeId uint64,
        out outByteLen uint64,
        out outHash uint64
    ) int32 {
        outRoGrant = 0UL
        outInodeId = 0UL
        outByteLen = 0UL
        outHash = 0UL

        var fileId = parentOrInode
        let hasName = (flags & SipServiceProtocol.FsFlagRingPath) != 0U || name0 != 0UL
        if hasName {
            var nameLen uint32 = 0U
            if !ExtractLeafNameToScratch(flags, ringVaddr, name0, name1, out nameLen) {
                return SipServiceProtocol.RpcErrInvalid
            }
            if !_inodes.IsWithinSubtree(parentOrInode, scopedRoot) {
                return SipServiceProtocol.RpcErrDenied
            }
            let pRec = [16]uint64{}
            if !_inodes.CopyInodeOut(parentOrInode, pRec) || uint32(pRec[1] & 0xFFFFFFFFUL) != InodeTree.KindDirectory {
                SipHeap.Release(pRec)
                return SipServiceProtocol.RpcErrNotFound
            }
            var foundKind uint32 = 0U
            let found = _dirs.FindChild(pRec[5], PathScratchBase, nameLen, out fileId, out foundKind)
            SipHeap.Release(pRec)
            if !found || foundKind != InodeTree.KindFile {
                return SipServiceProtocol.RpcErrNotFound
            }
        } else {
            if !_inodes.IsWithinSubtree(fileId, scopedRoot) {
                return SipServiceProtocol.RpcErrDenied
            }
        }

        let rec = [16]uint64{}
        if !_inodes.CopyInodeOut(fileId, rec) || uint32(rec[1] & 0xFFFFFFFFUL) != InodeTree.KindFile {
            SipHeap.Release(rec)
            return SipServiceProtocol.RpcErrNotFound
        }
        let byteLen = rec[3]
        let allocBlocks = rec[4]
        let expectedHash = rec[5]
        if byteLen > MaxWholeFileBytes {
            SipHeap.Release(rec)
            return SipServiceProtocol.RpcErrTooLarge
        }

        var cachedVmo = FindCachedVmo(fileId)
        if cachedVmo == 0UL {
            let mapBytes = if allocBlocks == 0UL {
                4096UL
            } else {
                allocBlocks * 4096UL
            }
            var rootVmo uint64 = 0UL
            var mapped uint64 = 0UL
            if SipAbi.VmoCreate(mapBytes, out rootVmo) != 0L || SipAbi.VmoMap(
                0UL,
                rootVmo,
                ClientScratchBase,
                0UL,
                mapBytes,
                SipAbi.ProtReadWrite,
                out mapped
            ) != 0L {
                if rootVmo != 0UL {
                    let _ = SipAbi.CapRevoke(rootVmo, 1UL)
                }
                SipHeap.Release(rec)
                return SipServiceProtocol.RpcErrNoSpace
            }

            var doneBlocks uint64 = 0UL
            var readOk = true
            while doneBlocks < allocBlocks {
                var physBlk uint64 = 0UL
                var runBlks uint64 = 0UL
                if !ExtentMap.ResolveLogicalBlock(_metaCache, rec, doneBlocks, out physBlk, out runBlks) {
                    readOk = false
                    break
                }
                let rem = allocBlocks - doneBlocks
                var chunk = if runBlks < rem {
                    runBlks
                } else {
                    rem
                }
                if chunk > uint64(MaxTransferChunkBlocks4K) {
                    chunk = uint64(MaxTransferChunkBlocks4K)
                }
                if !ReadBlocks4K(DataTransferStagingPage, physBlk, uint32(chunk)) {
                    readOk = false
                    break
                }
                SipAbi.MemCopy(
                    ClientScratchBase + (doneBlocks * 4096UL),
                    DmaStagingBase + DataTransferByteOffset,
                    chunk * 4096UL
                )
                doneBlocks = doneBlocks + chunk
            }
            SipAbi.MemoryFence()
            let actualHash = if readOk {
                SipServiceProtocol.ComputeFnv1a64(ClientScratchBase, byteLen)
            } else {
                0UL
            }
            let _ = SipAbi.VmoUnmap(0UL, rootVmo, ClientScratchBase, 0UL, mapBytes)
            if !readOk || actualHash != expectedHash {
                let _ = SipAbi.CapRevoke(rootVmo, 1UL)
                SipHeap.Release(rec)
                return SipServiceProtocol.RpcErrIo
            }
            InsertCachedInode(fileId, rootVmo)
            cachedVmo = rootVmo
        }

        SipHeap.Release(rec)
        let roRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsGrant | SipAbi.RightsTransfer
        if SipAbi.VmoGrant(cachedVmo, roRights, out outRoGrant) != 0L {
            return SipServiceProtocol.RpcErrNoSpace
        }
        outInodeId = uint64(fileId)
        outByteLen = byteLen
        outHash = expectedHash
        return SipServiceProtocol.RpcOk
    }

    /// Writes up to 64 legacy 64-byte directory entry records for <paramref name="dirInodeId"/> into a caller-transferred 4 KB output VMO.
    /// @param scopedRoot Caller's allowed subtree root directory inode.
    /// @param dirInodeId Target directory inode identifier.
    /// @param outVmoGrant Caller-transferred writable 4 KB output VMO grant.
    /// @param outCount Receives number of 64-byte records written.
    /// @returns RpcOk on success, or negative RPC status.
    public func ListDirectoryLegacy(
        scopedRoot uint32,
        dirInodeId uint32,
        outVmoGrant uint64,
        out outCount uint64
    ) int32 {
        outCount = 0UL
        if !_inodes.IsWithinSubtree(dirInodeId, scopedRoot) {
            let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }
        let rec = [16]uint64{}
        if !_inodes.CopyInodeOut(dirInodeId, rec) || uint32(rec[1] & 0xFFFFFFFFUL) != InodeTree.KindDirectory {
            SipHeap.Release(rec)
            let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
            return SipServiceProtocol.RpcErrNotFound
        }
        let dirRoot = rec[5]
        SipHeap.Release(rec)

        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, outVmoGrant, ClientScratchBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }
        var truncated = false
        _dirs.ListLegacy64Checked(dirRoot, dirInodeId, _inodes, ClientScratchBase, out outCount, out truncated)
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, outVmoGrant, ClientScratchBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
        return SipServiceProtocol.RpcOk
    }

    /// Writes paginated variable-length 8-byte-aligned UTF-8 directory records for <paramref name="dirInodeId"/> into a caller-transferred output VMO (4..64 KB).
    /// @param scopedRoot Caller's allowed subtree root directory inode.
    /// @param dirInodeId Target directory inode identifier.
    /// @param startCursor Zero-based linear entry cursor to resume from.
    /// @param vmoBytes Byte capacity of <paramref name="outVmoGrant"/> (4096..65536).
    /// @param outVmoGrant Caller-transferred writable output VMO grant.
    /// @param outCount Receives entry count written in this page.
    /// @param outNextCursor Receives next cursor to continue pagination, or 0 when complete.
    /// @returns RpcOk on success, or negative RPC status.
    public func ListDirectoryUtf8(
        scopedRoot uint32,
        dirInodeId uint32,
        startCursor uint64,
        vmoBytes uint64,
        outVmoGrant uint64,
        out outCount uint64,
        out outNextCursor uint64
    ) int32 {
        outCount = 0UL
        outNextCursor = 0UL
        let clampedBytes = if vmoBytes < 4096UL {
            4096UL
        } else if vmoBytes > 65536UL {
            65536UL
        } else {
            vmoBytes & 0xFFFFFFFFFFFFF000UL
        }
        if !_inodes.IsWithinSubtree(dirInodeId, scopedRoot) {
            let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }
        let rec = [16]uint64{}
        if !_inodes.CopyInodeOut(dirInodeId, rec) || uint32(rec[1] & 0xFFFFFFFFUL) != InodeTree.KindDirectory {
            SipHeap.Release(rec)
            let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
            return SipServiceProtocol.RpcErrNotFound
        }
        let dirRoot = rec[5]
        SipHeap.Release(rec)

        var mapped uint64 = 0UL
        if SipAbi.VmoMap(
            0UL,
            outVmoGrant,
            ClientScratchBase,
            0UL,
            clampedBytes,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }
        SipAbi.MemZero(ClientScratchBase, clampedBytes)
        _dirs.ListUtf8(dirRoot, startCursor, _inodes, ClientScratchBase, clampedBytes, out outCount, out outNextCursor)
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, outVmoGrant, ClientScratchBase, 0UL, clampedBytes)
        let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
        return SipServiceProtocol.RpcOk
    }

    /// Controlled admin-only power-loss crash-consistency verification hook simulating torn CoW metadata writes (mode 1) or a torn inactive superblock checksum (mode 2) followed by a cold disk remount.
    /// @param guardMagic Must equal SipServiceProtocol.CrashInjectMagic.
    /// @param tearMode 1 for torn uncommitted CoW metadata flush before superblock write, 2 for corrupted inactive superblock checksum.
    /// @param parentInodeId Live directory inode used for mode 1 uncommitted test file creation.
    /// @param outGen Receives mounted generation after cold disk recovery.
    /// @param outUsed Receives allocated block count after cold disk recovery.
    /// @param outLive Receives live inode count after cold disk recovery.
    /// @returns RpcOk when recovery succeeded cleanly.
    public func SimulatePowerLossAndRecover(
        guardMagic uint64,
        tearMode uint64,
        parentInodeId uint32,
        out outGen uint64,
        out outUsed uint64,
        out outLive uint64
    ) int32 {
        outGen = 0UL
        outUsed = 0UL
        outLive = 0UL
        if guardMagic != SipServiceProtocol.CrashInjectMagic {
            return SipServiceProtocol.RpcErrDenied
        }
        if SyncVolume() != SipServiceProtocol.RpcOk {
            return SipServiceProtocol.RpcErrIo
        }

        if tearMode == 1UL {
            if !_inodes.IsLiveDirectory(parentInodeId) {
                return SipServiceProtocol.RpcErrInvalid
            }
            let tmpName = PathScratchBase + 0x400UL
            let tmpLen = WriteLiteralBytes(tmpName, "__cow_tear_uncommitted.bin")
            var dataBlk uint64 = 0UL
            var dataRun uint64 = 0UL
            if !_alloc.AllocateDataRun(4UL, 4UL, out dataBlk, out dataRun) {
                return SipServiceProtocol.RpcErrNoSpace
            }
            SipAbi.MemZero(DmaStagingBase + DataTransferByteOffset, dataRun * 4096UL)
            SipAbi.WriteU64(DmaStagingBase + DataTransferByteOffset, 0xBAD0C0DEFACEB00CUL)
            SipAbi.MemoryFence()
            if !WriteBlocks4K(DataTransferStagingPage, dataBlk, uint32(dataRun)) {
                let _ = RemountFromDisk()
                return SipServiceProtocol.RpcErrIo
            }
            let parentRec = [16]uint64{}
            let fakeRec = [16]uint64{}
            let fakeId = _inodes.AllocateInodeId()
            if fakeId != 0U && _inodes.CopyInodeOut(parentInodeId, parentRec) {
                fakeRec[0] = uint64(fakeId)
                fakeRec[1] = uint64(InodeTree.KindFile)
                fakeRec[2] = uint64(parentInodeId)
                fakeRec[3] = dataRun * 4096UL
                fakeRec[4] = dataRun
                fakeRec[5] = 0x123456789ABCDEF0UL
                let _ = ExtentMap.AppendExtent(_metaCache, _alloc, fakeRec, dataBlk, dataRun)
                let _ = _inodes.WriteInodeCow(fakeId, fakeRec)
                var dRoot = parentRec[5]
                let _ = _dirs.InsertChild(ref dRoot, tmpName, tmpLen, fakeId, InodeTree.KindFile)
                parentRec[3] = parentRec[3] + 1UL
                parentRec[5] = dRoot
                let _ = _inodes.WriteInodeCow(parentInodeId, parentRec)
            }
            SipHeap.Release(fakeRec)
            SipHeap.Release(parentRec)
            let _ = _alloc.PrepareCommitBitmaps()
            let _ = _metaCache.FlushDirtyBlocks(true)
            let _ = FlushDisk()
        } else if tearMode == 2UL {
            let tornGen = _generation + 1UL
            let targetBlock = tornGen & 1UL
            let sbVaddr = DmaStagingBase + (targetBlock * 4096UL)
            SipAbi.MemZero(sbVaddr, 4096UL)
            SipAbi.WriteU64(sbVaddr + 0x00UL, SuperblockMagic)
            SipAbi.WriteU64(sbVaddr + 0x08UL, tornGen)
            SipAbi.WriteU64(sbVaddr + 0x10UL, _alloc.TotalBlocks4K)
            let badHash = SipServiceProtocol.ComputeFnv1a64(sbVaddr, 4088UL) ^ 0xDEAD0000BEEF1234UL
            SipAbi.WriteU64(sbVaddr + 0xFF8UL, badHash)
            SipAbi.MemoryFence()
            if !WriteBlocks4K(targetBlock, targetBlock, 1U) || !FlushDisk() {
                return SipServiceProtocol.RpcErrIo
            }
        } else {
            return SipServiceProtocol.RpcErrInvalid
        }

        let rSt = RemountFromDisk()
        if rSt != SipServiceProtocol.RpcOk {
            return rSt
        }
        outGen = _generation
        outUsed = _alloc.AllocatedBlocks4K
        outLive = _inodes.LiveInodeCount
        return SipServiceProtocol.RpcOk
    }

    /// Reads <paramref name="blockCount"/> 4 KB blocks from disk into <see cref="DmaStagingBase"/> page <paramref name="stagingPage"/> with automatic reconnect on block driver respawn.
    /// @param stagingPage Starting 4 KB page index inside the 2 MB DMA staging VMO.
    /// @param startBlock4K Starting 64-bit 4 KB filesystem block index on disk.
    /// @param blockCount Number of contiguous 4 KB blocks to read.
    /// @returns True when the zero-copy block read succeeded.
    public func ReadBlocks4K(stagingPage uint64, startBlock4K uint64, blockCount uint32) bool ->
    ExecuteBlockIoWithRetry(SipServiceProtocol.BlkOpReadBlocks, stagingPage, startBlock4K, blockCount)

    /// Writes <paramref name="blockCount"/> 4 KB blocks from <see cref="DmaStagingBase"/> page <paramref name="stagingPage"/> to disk with automatic reconnect on block driver respawn.
    /// @param stagingPage Starting 4 KB page index inside the 2 MB DMA staging VMO.
    /// @param startBlock4K Starting 64-bit 4 KB filesystem block index on disk.
    /// @param blockCount Number of contiguous 4 KB blocks to write.
    /// @returns True when the zero-copy block write succeeded.
    public func WriteBlocks4K(stagingPage uint64, startBlock4K uint64, blockCount uint32) bool ->
    ExecuteBlockIoWithRetry(SipServiceProtocol.BlkOpWriteBlocks, stagingPage, startBlock4K, blockCount)

    /// Flushes any pending writes, closes cached VMOs, disconnects the block driver, and releases internal resources cleanly.
    public func Shutdown() void {
        if !_readOnly && _dmaVmo != 0UL {
            let _ = SyncVolume()
        }
        InvalidateAllCaches()
        if _ramVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _ramVmo, _ramMapBase, 0UL, _ramBytes)
            let _ = SipAbi.CapRevoke(_ramVmo, 1UL)
            _ramVmo = 0UL
        }
        if _blkEp != 0UL {
            var r0 uint64 = 0UL
            var r1 uint64 = 0UL
            var r2 uint64 = 0UL
            var r3 uint64 = 0UL
            let _ = SipServiceProtocol.CallSessionBlocking(
                _blkEp,
                BlkRingBase,
                SipServiceProtocol.BlkOpUnregisterBuffer,
                0U,
                NextReqId(),
                _dmaBufSlot,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            )
            DisconnectBlockSession()
        }
        if _pathScratchVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _pathScratchVmo, PathScratchBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_pathScratchVmo, 1UL)
            _pathScratchVmo = 0UL
        }
        if _dmaVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _dmaVmo, DmaStagingBase, 0UL, DmaStagingBytes)
            let _ = SipAbi.CapRevoke(_dmaVmo, 1UL)
            _dmaVmo = 0UL
        }
        _metaCache.Release()
        _alloc.Release()
        _inodes.Release()
        _dirs.Release()
        _streams.Release()
        SipHeap.Release(_metaCache)
        SipHeap.Release(_alloc)
        SipHeap.Release(_inodes)
        SipHeap.Release(_dirs)
        SipHeap.Release(_streams)
        SipHeap.Release(_cacheInode)
        SipHeap.Release(_cacheVmo)
        SipHeap.Release(_cacheHash)
        SipHeap.Release(_scratchRec0)
        SipHeap.Release(_scratchRec1)
        SipHeap.Release(_scratchRec2)
    }

    /// Reads Superblocks A and B, mounts the highest valid BasaltFS generation, formats only according to <paramref name="formatMode"/>, or enters temporary RAM storage without writing to an unrecognized physical disk.
    /// @param formatMode FormatModeNever, FormatModeOnlyIfBlank, or FormatModeAlways.
    /// @param allowHeldFallback True on the root boot mount to fall back to private temporary RAM storage when a physical partition is unrecognized or unreadable.
    /// @returns True when the volume is mounted cleanly.
    private func MountOrFormatInternal(formatMode uint32, allowHeldFallback bool) bool {
        if !ReadBlocks4K(0UL, 0UL, 2U) {
            if allowHeldFallback && _ramVmo == 0UL && !_readOnly {
                return EnterHeldTemporaryStorageMode()
            }
            return false
        }
        let validA = IsValidSuperblock(DmaStagingBase + 0x0000UL)
        let validB = IsValidSuperblock(DmaStagingBase + 0x1000UL)
        let genA = if validA {
            SipAbi.ReadU64(DmaStagingBase + 0x0008UL)
        } else {
            0UL
        }
        let genB = if validB {
            SipAbi.ReadU64(DmaStagingBase + 0x1008UL)
        } else {
            0UL
        }

        if validA || validB {
            let sb = if validB && genB > genA {
                DmaStagingBase + 0x1000UL
            } else {
                DmaStagingBase + 0x0000UL
            }
            _generation = SipAbi.ReadU64(sb + 0x08UL)
            let totalBlks = SipAbi.ReadU64(sb + 0x10UL)
            let allocBlks = SipAbi.ReadU64(sb + 0x18UL)
            let liveInodes = SipAbi.ReadU64(sb + 0x20UL)
            let nextIno = SipAbi.ReadU64(sb + 0x28UL)
            let inodeRoot = SipAbi.ReadU64(sb + 0x30UL)
            let groupRoot = SipAbi.ReadU64(sb + 0x38UL)
            let groupCount = SipAbi.ReadU64(sb + 0x40UL)
            _metaCache.Reset()
            _alloc.MountExisting(totalBlks, groupCount, groupRoot, allocBlks)
            _inodes.MountExisting(inodeRoot, nextIno, liveInodes)
            return true
        }
        if formatMode == FormatModeNever {
            return false
        }
        if formatMode == FormatModeOnlyIfBlank {
            var anyNonZero uint64 = 0UL
            var off uint64 = 0UL
            while off < 8192UL {
                anyNonZero = anyNonZero | SipAbi.ReadU64(DmaStagingBase + off)
                off = off + 8UL
            }
            if anyNonZero != 0UL {
                if allowHeldFallback && _ramVmo == 0UL && !_readOnly {
                    return EnterHeldTemporaryStorageMode()
                }
                return false
            }
        }
        return FormatFreshVolume()
    }

    /// Disconnects an unrecognized physical disk without writing to it, allocates a private temporary RAM VMO, and formats temporary storage so the console boots safely.
    /// @returns True when temporary memory storage was initialized and formatted cleanly.
    private func EnterHeldTemporaryStorageMode() bool {
        DisconnectBlockSession()
        _heldUnrecognizedDisk = true
        _heldBackendTag = _backendServiceTag
        _backendSerial = SipServiceProtocol.HeldVolumeSerialMagic

        var allocBytes = HeldRamPrimaryBytes
        var ramVmo uint64 = 0UL
        if SipAbi.VmoCreate(allocBytes, out ramVmo) != 0L {
            allocBytes = HeldRamFallbackBytes
            if SipAbi.VmoCreate(allocBytes, out ramVmo) != 0L {
                return false
            }
        }
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, ramVmo, _ramMapBase, 0UL, allocBytes, SipAbi.ProtReadWrite, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(ramVmo, 1UL)
            return false
        }
        _ramVmo = ramVmo
        _ramBytes = allocBytes
        _backendBlocks4K = allocBytes >> 12
        return FormatFreshVolume()
    }

    /// Initializes a clean BasaltFS volume with the 5 protected top-level directories (/system, /pkgs, /apps, /users, /volumes) plus standard bootstrap subdirectories and commits Generation 1.
    /// @returns True when the formatted volume committed durably to disk.
    private func FormatFreshVolume() bool {
        _metaCache.Reset()
        _generation = 0UL
        if !_alloc.FormatInitial(_backendBlocks4K) {
            return false
        }
        if !_inodes.FormatRoot() {
            return false
        }

        let rootRec = [16]uint64{}
        let fmtNowUtc = UtcWallClock.NowUnixSeconds()
        rootRec[1] = (uint64(InodeTree.FlagSystemProtected) << 32) | uint64(InodeTree.KindDirectory)
        rootRec[2] = uint64(InodeRoot)
        _inodes.SetTimestamps(rootRec, InodeRoot, fmtNowUtc, fmtNowUtc)
        if !_inodes.WriteInodeCow(InodeRoot, rootRec) {
            SipHeap.Release(rootRec)
            return false
        }
        SipHeap.Release(rootRec)
        _inodes.NextInodeId = 2UL

        let nameScratch = PathScratchBase + 0x400UL
        var sysId uint64 = 0UL
        var pkgsId uint64 = 0UL
        var appsId uint64 = 0UL
        var usersId uint64 = 0UL
        var volsId uint64 = 0UL
        if CreateDirectoryInternal(
            InodeRoot,
            nameScratch,
            WriteLiteralBytes(nameScratch, "system"),
            InodeTree.FlagSystemProtected,
            out sysId
        ) != SipServiceProtocol.RpcOk ||
            CreateDirectoryInternal(
            InodeRoot,
            nameScratch,
            WriteLiteralBytes(nameScratch, "pkgs"),
            InodeTree.FlagSystemProtected,
            out pkgsId
        ) != SipServiceProtocol.RpcOk ||
            CreateDirectoryInternal(
            InodeRoot,
            nameScratch,
            WriteLiteralBytes(nameScratch, "apps"),
            InodeTree.FlagSystemProtected,
            out appsId
        ) != SipServiceProtocol.RpcOk ||
            CreateDirectoryInternal(
            InodeRoot,
            nameScratch,
            WriteLiteralBytes(nameScratch, "users"),
            InodeTree.FlagSystemProtected,
            out usersId
        ) != SipServiceProtocol.RpcOk ||
            CreateDirectoryInternal(
            InodeRoot,
            nameScratch,
            WriteLiteralBytes(nameScratch, "volumes"),
            InodeTree.FlagSystemProtected,
            out volsId
        ) != SipServiceProtocol.RpcOk {
            return false
        }

        var subId uint64 = 0UL
        let _ = CreateDirectoryInternal(
            uint32(sysId),
            nameScratch,
            WriteLiteralBytes(nameScratch, "boot"),
            0U,
            out subId
        )
        let _ = CreateDirectoryInternal(
            uint32(sysId),
            nameScratch,
            WriteLiteralBytes(nameScratch, "keys"),
            0U,
            out subId
        )
        let _ = CreateDirectoryInternal(
            uint32(sysId),
            nameScratch,
            WriteLiteralBytes(nameScratch, "services"),
            0U,
            out subId
        )
        let _ = CreateDirectoryInternal(
            uint32(sysId),
            nameScratch,
            WriteLiteralBytes(nameScratch, "logs"),
            0U,
            out subId
        )

        var defUserId uint64 = 0UL
        if CreateDirectoryInternal(
            uint32(usersId),
            nameScratch,
            WriteLiteralBytes(nameScratch, "default"),
            0U,
            out defUserId
        ) ==
        SipServiceProtocol.RpcOk {
            let _ = CreateDirectoryInternal(
                uint32(defUserId),
                nameScratch,
                WriteLiteralBytes(nameScratch, "work"),
                0U,
                out subId
            )
        }

        return CommitMetadataAtomic()
    }

    /// Creates one directory entry inside <paramref name="parentInodeId"/> without committing the superblock yet.
    /// @param parentInodeId Live parent directory inode identifier.
    /// @param nameVaddr Validated UTF-8 directory name virtual base address.
    /// @param nameLen Filename byte length (1..255).
    /// @param flagsBits Inode flags bitmask (e.g. FlagSystemProtected).
    /// @param outNewId Receives newly allocated directory inode identifier.
    /// @returns RpcOk on success, or negative RPC status.
    private func CreateDirectoryInternal(
        parentInodeId uint32,
        nameVaddr uint64,
        nameLen uint32,
        flagsBits uint32,
        out outNewId uint64
    ) int32 {
        outNewId = 0UL
        let parentRec = [16]uint64{}
        if !_inodes.CopyInodeOut(parentInodeId, parentRec) {
            SipHeap.Release(parentRec)
            return SipServiceProtocol.RpcErrNotFound
        }
        var existId uint32 = 0U
        var existKind uint32 = 0U
        if _dirs.FindChild(parentRec[5], nameVaddr, nameLen, out existId, out existKind) {
            SipHeap.Release(parentRec)
            return SipServiceProtocol.RpcErrExists
        }

        let newId = _inodes.AllocateInodeId()
        if newId == 0U {
            SipHeap.Release(parentRec)
            return SipServiceProtocol.RpcErrNoSpace
        }

        let newRec = [16]uint64{}
        let dirNowUtc = UtcWallClock.NowUnixSeconds()
        newRec[1] = (uint64(flagsBits) << 32) | uint64(InodeTree.KindDirectory)
        newRec[2] = uint64(parentInodeId)
        _inodes.SetTimestamps(newRec, newId, dirNowUtc, dirNowUtc)
        if !_inodes.WriteInodeCow(newId, newRec) {
            SipHeap.Release(newRec)
            SipHeap.Release(parentRec)
            return SipServiceProtocol.RpcErrIo
        }
        SipHeap.Release(newRec)

        var dirRoot = parentRec[5]
        if !_dirs.InsertChild(ref dirRoot, nameVaddr, nameLen, newId, InodeTree.KindDirectory) {
            SipHeap.Release(parentRec)
            return SipServiceProtocol.RpcErrIo
        }
        parentRec[3] = parentRec[3] + 1UL
        parentRec[5] = dirRoot
        _inodes.SetModifiedUtc(parentRec, dirNowUtc)
        if !_inodes.WriteInodeCow(parentInodeId, parentRec) {
            SipHeap.Release(parentRec)
            return SipServiceProtocol.RpcErrIo
        }
        SipHeap.Release(parentRec)
        outNewId = uint64(newId)
        return SipServiceProtocol.RpcOk
    }

    /// Commits immediately for synchronous mutations or automatically checkpoints deferred-sync batches when dirty metadata exceeds threshold.
    /// @param flags Request flags bitmask.
    /// @returns True when durability or checkpoint criteria succeeded.
    private func FinishMutationCommit(flags uint32) bool {
        let noSync = (flags & SipServiceProtocol.FsFlagNoSync) != 0U
        if !noSync ||
            _metaCache.DirtyCount >= MetadataBlockCache.AutoCheckpointDirtyThreshold ||
            _alloc.NeedsDeferredCheckpoint() {
            return CommitMetadataAtomic()
        }
        return true
    }

    /// Drains deferred frees into CoW bitmaps, flushes all dirty CoW metadata blocks, issues disk flush, writes the inactive A/B superblock, and issues final disk flush.
    /// @returns True when the new superblock generation persisted durably.
    private func CommitMetadataAtomic() bool {
        if !_alloc.PrepareCommitBitmaps() {
            return false
        }
        if !_metaCache.FlushDirtyBlocks(false) {
            return false
        }
        if !FlushDisk() {
            return false
        }

        let nextGen = _generation + 1UL
        let targetBlock = nextGen & 1UL
        let sbVaddr = DmaStagingBase + (targetBlock * 4096UL)
        SipAbi.MemZero(sbVaddr, 4096UL)
        SipAbi.WriteU64(sbVaddr + 0x00UL, SuperblockMagic)
        SipAbi.WriteU64(sbVaddr + 0x08UL, nextGen)
        SipAbi.WriteU64(sbVaddr + 0x10UL, _alloc.TotalBlocks4K)
        SipAbi.WriteU64(sbVaddr + 0x18UL, _alloc.AllocatedBlocks4K)
        SipAbi.WriteU64(sbVaddr + 0x20UL, _inodes.LiveInodeCount)
        SipAbi.WriteU64(sbVaddr + 0x28UL, _inodes.NextInodeId)
        SipAbi.WriteU64(sbVaddr + 0x30UL, _inodes.RootBlk)
        SipAbi.WriteU64(sbVaddr + 0x38UL, _alloc.GroupDescRootBlk)
        SipAbi.WriteU64(sbVaddr + 0x40UL, _alloc.GroupCount)
        SipAbi.WriteU64(sbVaddr + 0x48UL, uint64(InodeRoot))
        SipAbi.WriteU64(sbVaddr + 0x50UL, uint64(InodeSystem))
        SipAbi.WriteU64(sbVaddr + 0x58UL, uint64(InodePkgs))
        SipAbi.WriteU64(sbVaddr + 0x60UL, uint64(InodeApps))
        SipAbi.WriteU64(sbVaddr + 0x68UL, uint64(InodeUsers))
        SipAbi.WriteU64(sbVaddr + 0x70UL, uint64(InodeVolumes))
        let checksum = SipServiceProtocol.ComputeFnv1a64(sbVaddr, 4088UL)
        SipAbi.WriteU64(sbVaddr + 0xFF8UL, checksum)
        SipAbi.MemoryFence()

        if !WriteBlocks4K(targetBlock, targetBlock, 1U) {
            return false
        }
        if !FlushDisk() {
            return false
        }
        _metaCache.MarkAllCommitted()
        _generation = nextGen
        return true
    }

    /// Validates magic, generation, geometry, root pointers, and 64-bit FNV-1a checksum of a 4 KB BasaltFS superblock page.
    /// @param sbVaddr Mapped virtual base address of the 4 KB superblock page.
    /// @returns True when the superblock is intact and valid.
    private func IsValidSuperblock(sbVaddr uint64) bool {
        if SipAbi.ReadU64(sbVaddr + 0x00UL) != SuperblockMagic {
            return false
        }
        let gen = SipAbi.ReadU64(sbVaddr + 0x08UL)
        let total = SipAbi.ReadU64(sbVaddr + 0x10UL)
        let allocated = SipAbi.ReadU64(sbVaddr + 0x18UL)
        let nextInodeId = SipAbi.ReadU64(sbVaddr + 0x28UL)
        let inodeRoot = SipAbi.ReadU64(sbVaddr + 0x30UL)
        let groupRoot = SipAbi.ReadU64(sbVaddr + 0x38UL)
        let groups = SipAbi.ReadU64(sbVaddr + 0x40UL)
        let stored = SipAbi.ReadU64(sbVaddr + 0xFF8UL)
        if gen == 0UL ||
            total < 32UL ||
            (_backendBlocks4K > 0UL && total > _backendBlocks4K) ||
            allocated > total ||
            nextInodeId < 2UL ||
            inodeRoot < 2UL ||
            inodeRoot >= total ||
            groupRoot < 2UL ||
            groupRoot >= total ||
            groups == 0UL ||
            groups > AllocationGroupAllocator.MaxGroups {
            return false
        }
        return SipServiceProtocol.ComputeFnv1a64(sbVaddr, 4088UL) == stored
    }

    /// Copies a full relative or absolute UTF-8 path (1..1024 bytes) from inline chunks or client ring into <see cref="PathScratchBase"/>.
    /// @param flags Request flags bitmask.
    /// @param ringVaddr Client 4 KB session ring virtual base address.
    /// @param name0 Inline chunk 0 or ring byte offset.
    /// @param name1 Inline chunk 1 or ring byte length.
    /// @param outLen Receives copied byte length.
    /// @returns True when a non-empty bounded path was extracted.
    private func ExtractPathToScratch(
        flags uint32,
        ringVaddr uint64,
        name0 uint64,
        name1 uint64,
        out outLen uint32
    ) bool {
        outLen = 0U
        if (flags & SipServiceProtocol.FsFlagRingPath) != 0U {
            if name0 < SipServiceProtocol.RingPathOffset ||
                name0 >= 4096UL ||
                name1 == 0UL ||
                name1 > uint64(SipServiceProtocol.RingPathMaxBytes) ||
                name1 > (4096UL - name0) {
                return false
            }
            SipAbi.MemCopy(PathScratchBase, ringVaddr + name0, name1)
            outLen = uint32(name1)
            return true
        }
        let inlineLen = SipServiceProtocol.MeasureInlineName16(name0, name1)
        if inlineLen == 0U {
            return false
        }
        SipServiceProtocol.WriteInlineName16(PathScratchBase, name0, name1)
        outLen = inlineLen
        return true
    }

    /// Copies and validates a single UTF-8 leaf filename (1..255 bytes) into <see cref="PathScratchBase"/>.
    /// @param flags Request flags bitmask.
    /// @param ringVaddr Client 4 KB session ring virtual base address.
    /// @param name0 Inline chunk 0 or ring byte offset.
    /// @param name1 Inline chunk 1 or ring byte length.
    /// @param outLen Receives validated byte length (1..255).
    /// @returns True when the extracted leaf name passed strict UTF-8 component validation.
    private func ExtractLeafNameToScratch(
        flags uint32,
        ringVaddr uint64,
        name0 uint64,
        name1 uint64,
        out outLen uint32
    ) bool {
        if !ExtractPathToScratch(flags, ringVaddr, name0, name1, out outLen) {
            return false
        }
        return SipServiceProtocol.IsValidUtf8Name(PathScratchBase, outLen)
    }

    /// Returns the parent directory inode identifier of <paramref name="inodeId"/>, clamping to <paramref name="fallback"/> if absent.
    /// @param inodeId Target inode identifier.
    /// @param fallback Fallback inode identifier.
    /// @returns Parent inode identifier.
    private func GetParentInode(inodeId uint32, fallback uint32) uint32 {
        var slot int32 = -1
        var recVaddr uint64 = 0UL
        if !_inodes.ReadInode(inodeId, out slot, out recVaddr) {
            return fallback
        }
        let p = uint32(SipAbi.ReadU64(recVaddr + 0x10UL))
        return if p != 0U {
            p
        } else {
            fallback
        }
    }

    /// Writes an ASCII literal string into <paramref name="dstVaddr"/> and returns its byte length.
    /// @param dstVaddr Writable destination address.
    /// @param lit ASCII literal string.
    /// @returns Byte length written.
    private func WriteLiteralBytes(dstVaddr uint64, lit string) uint32 {
        var i int32 = 0
        while i < lit.Length {
            SipAbi.WriteU8(dstVaddr + uint64(i), uint8(lit[i]))
            i = i + 1
        }
        return uint32(lit.Length)
    }

    /// Connects to the authorized block driver via Supervisor and registers the 2 MB DMA staging VMO.
    /// @returns True when connected, geometry queried, and DMA VMO registered.
    private func ConnectBlockService() bool {
        if _ramVmo != 0UL {
            if _ramBytes < 65536UL || _ramBytes > 16777216UL || (_ramBytes & 4095UL) != 0UL {
                return false
            }
            let prot = if _readOnly {
                SipAbi.ProtRead
            } else {
                SipAbi.ProtReadWrite
            }
            var mapped uint64 = 0UL
            if SipAbi.VmoMap(0UL, _ramVmo, _ramMapBase, 0UL, _ramBytes, prot, out mapped) != 0L {
                return false
            }
            _backendBlocks4K = _ramBytes / 4096UL
            _backendSerial = SipServiceProtocol.RamDiskSerialMagic
            return true
        }
        var attempt int32 = 0
        while attempt < 32 {
            DisconnectBlockSession()

            var ringVmo uint64 = 0UL
            var mapped uint64 = 0UL
            var clientEp uint64 = 0UL
            var serverEp uint64 = 0UL
            var clientRingGrant uint64 = 0UL
            let clientRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap
            if SipAbi.VmoCreate(4096UL, out ringVmo) != 0L || SipAbi.VmoGrant(
                ringVmo,
                clientRights,
                out clientRingGrant
            ) != 0L ||
                SipAbi.VmoMap(0UL, clientRingGrant, BlkRingBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
                SipAbi.ChannelCreate(ringVmo, 16UL, out clientEp, out serverEp) != 0L {
                if serverEp != 0UL {
                    let _ = SipAbi.CapRevoke(serverEp, 0UL)
                }
                if clientEp != 0UL {
                    let _ = SipAbi.CapRevoke(clientEp, 0UL)
                }
                if clientRingGrant != 0UL {
                    let _ = SipAbi.VmoUnmap(0UL, clientRingGrant, BlkRingBase, 0UL, 4096UL)
                    let _ = SipAbi.CapRevoke(clientRingGrant, 1UL)
                }
                if ringVmo != 0UL {
                    let _ = SipAbi.CapRevoke(ringVmo, 1UL)
                }
                return false
            }

            SipServiceProtocol.InitSessionRing(BlkRingBase, 1U)
            if !SipServiceProtocol.SendHandleBlocking(_dirEp, serverEp) {
                let _ = SipAbi.CapRevoke(serverEp, 0UL)
                let _ = SipAbi.CapRevoke(clientEp, 0UL)
                let _ = SipAbi.VmoUnmap(0UL, clientRingGrant, BlkRingBase, 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(clientRingGrant, 1UL)
                let _ = SipAbi.CapRevoke(ringVmo, 1UL)
                return false
            }
            if !SipServiceProtocol.SendHandleBlocking(_dirEp, ringVmo) {
                let _ = SipAbi.CapRevoke(clientEp, 0UL)
                let _ = SipAbi.VmoUnmap(0UL, clientRingGrant, BlkRingBase, 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(clientRingGrant, 1UL)
                let _ = SipAbi.CapRevoke(ringVmo, 1UL)
                return false
            }

            var r0 uint64 = 0UL
            var r1 uint64 = 0UL
            var r2 uint64 = 0UL
            var r3 uint64 = 0UL
            let connSt = SipServiceProtocol.CallSessionBlocking(
                _dirEp,
                _dirRingVaddr,
                SipServiceProtocol.DirOpConnect,
                0U,
                NextReqId(),
                _backendServiceTag,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            )
            if connSt != SipServiceProtocol.RpcOk {
                let _ = SipAbi.CapRevoke(clientEp, 0UL)
                let _ = SipAbi.VmoUnmap(0UL, clientRingGrant, BlkRingBase, 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(clientRingGrant, 1UL)
                if _backendServiceTag == SipServiceProtocol.ServiceTagBlockUsb && attempt >= 2 {
                    _backendServiceTag = SipServiceProtocol.ServiceTagBlockNvme
                }
                let _ = SipAbi.ThreadYield()
                attempt = attempt + 1
                continue
            }

            _blkEp = clientEp
            _blkRingVmo = clientRingGrant

            let geoSt = SipServiceProtocol.CallSessionBlocking(
                _blkEp,
                BlkRingBase,
                SipServiceProtocol.BlkOpQueryGeometry,
                0U,
                NextReqId(),
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            )
            if geoSt != SipServiceProtocol.RpcOk || r0 < 256UL {
                let _ = SipAbi.ThreadYield()
                attempt = attempt + 1
                continue
            }
            _backendSerial = r3
            _backendBlocks4K = r0 >> 3

            let dmaRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
            var dmaGrant uint64 = 0UL
            if SipAbi.VmoGrant(_dmaVmo, dmaRights, out dmaGrant) != 0L || !SipServiceProtocol.SendHandleBlocking(
                _blkEp,
                dmaGrant
            ) {
                attempt = attempt + 1
                continue
            }
            let regSt = SipServiceProtocol.CallSessionBlocking(
                _blkEp,
                BlkRingBase,
                SipServiceProtocol.BlkOpRegisterBuffer,
                0U,
                NextReqId(),
                DmaStagingBytes,
                SipAbi.DmaReadWrite,
                0UL,
                0UL,
                0UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            )
            if regSt == SipServiceProtocol.RpcOk {
                _dmaBufSlot = r0
                return true
            }
            let _ = SipAbi.ThreadYield()
            attempt = attempt + 1
        }
        return false
    }

    /// Closes the active block backend session endpoint and unmaps its 4 KB session ring VMO.
    private func DisconnectBlockSession() void {
        if _blkEp != 0UL {
            let _ = SipAbi.CapRevoke(_blkEp, 0UL)
            _blkEp = 0UL
        }
        if _blkRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _blkRingVmo, BlkRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_blkRingVmo, 1UL)
            _blkRingVmo = 0UL
        }
    }

    /// Executes one zero-copy 64-bit LBA block read or write over the connected block driver with transparent crash/respawn reconnect.
    /// @param opCode BlkOpReadBlocks or BlkOpWriteBlocks.
    /// @param stagingPage Starting 4 KB page index inside the 2 MB DMA staging VMO.
    /// @param startBlock4K Starting 64-bit 4 KB block index on disk.
    /// @param blockCount Number of contiguous 4 KB blocks to transfer.
    /// @returns True when the block operation completed cleanly.
    private func ExecuteBlockIoWithRetry(
        opCode uint32,
        stagingPage uint64,
        startBlock4K uint64,
        blockCount uint32
    ) bool {
        if _ramVmo != 0UL {
            if blockCount == 0U {
                return true
            }
            let byteOff = startBlock4K * 4096UL
            let byteLen = uint64(blockCount) * 4096UL
            if byteOff > _ramBytes || byteLen > (_ramBytes - byteOff) {
                return false
            }
            let stagingAddr = DmaStagingBase + (stagingPage * 4096UL)
            if opCode == SipServiceProtocol.BlkOpReadBlocks {
                SipAbi.MemCopy(stagingAddr, _ramMapBase + byteOff, byteLen)
                return true
            }
            if opCode == SipServiceProtocol.BlkOpWriteBlocks {
                if _readOnly {
                    return false
                }
                SipAbi.MemCopy(_ramMapBase + byteOff, stagingAddr, byteLen)
                return true
            }
            return false
        }
        var attempt int32 = 0
        while attempt < 4 {
            if _blkEp == 0UL && !ConnectBlockService() {
                return false
            }
            var r0 uint64 = 0UL
            var r1 uint64 = 0UL
            var r2 uint64 = 0UL
            var r3 uint64 = 0UL
            let st = SipServiceProtocol.CallSessionBlocking(
                _blkEp,
                BlkRingBase,
                opCode,
                0U,
                NextReqId(),
                _dmaBufSlot,
                stagingPage,
                startBlock4K * 8UL,
                uint64(blockCount) * 8UL,
                0UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            )
            if st == SipServiceProtocol.RpcOk {
                return true
            }
            if st == SipServiceProtocol.RpcErrPeerClosed {
                DisconnectBlockSession()
                if !ConnectBlockService() {
                    return false
                }
                attempt = attempt + 1
                continue
            }
            return false
        }
        return false
    }

    /// Issues BlkOpFlush to the connected block driver with automatic reconnect on driver respawn.
    /// @returns True when flush completed cleanly.
    private func FlushDisk() bool {
        if _ramVmo != 0UL {
            SipAbi.MemoryFence()
            return true
        }
        var attempt int32 = 0
        while attempt < 3 {
            if _blkEp == 0UL && !ConnectBlockService() {
                return false
            }
            var r0 uint64 = 0UL
            var r1 uint64 = 0UL
            var r2 uint64 = 0UL
            var r3 uint64 = 0UL
            let st = SipServiceProtocol.CallSessionBlocking(
                _blkEp,
                BlkRingBase,
                SipServiceProtocol.BlkOpFlush,
                0U,
                NextReqId(),
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            )
            if st == SipServiceProtocol.RpcOk {
                return true
            }
            if st == SipServiceProtocol.RpcErrPeerClosed {
                DisconnectBlockSession()
                if !ConnectBlockService() {
                    return false
                }
                attempt = attempt + 1
                continue
            }
            return false
        }
        return false
    }

    /// Invalidates and revokes every cached read-only file VMO and clears the associative lookup table.
    private func InvalidateAllCaches() void {
        var i int32 = 0
        while i < MaxCachedFiles {
            if _cacheVmo[i] != 0UL {
                let _ = SipAbi.CapRevoke(_cacheVmo[i], 1UL)
                _cacheVmo[i] = 0UL
            }
            _cacheInode[i] = 0U
            i = i + 1
        }
        i = 0
        while i < VmoCacheHashCap {
            _cacheHash[i] = 0
            i = i + 1
        }
        _cacheFifoNext = 0
    }

    /// Looks up a cached root file VMO for <paramref name="inodeId"/> in O(1) expected time.
    /// @param inodeId One-based file inode identifier.
    /// @returns Cached root VMO handle, or 0 on miss.
    private func FindCachedVmo(inodeId uint32) uint64 {
        if inodeId == 0U {
            return 0UL
        }
        var b = int32((uint64(inodeId) * 0x9E3779B9UL) & uint64(VmoCacheHashMask))
        var step int32 = 0
        while step < VmoCacheHashCap {
            let v = _cacheHash[b]
            if v == 0 {
                return 0UL
            }
            if v > 0 {
                let s = v - 1
                if _cacheInode[s] == inodeId {
                    return _cacheVmo[s]
                }
            }
            b = (b + 1) & VmoCacheHashMask
            step = step + 1
        }
        return 0UL
    }

    /// Invalidates and revokes the cached root file VMO for <paramref name="inodeId"/> if present.
    /// @param inodeId One-based file inode identifier.
    private func InvalidateCachedInode(inodeId uint32) void {
        if inodeId == 0U {
            return
        }
        var b = int32((uint64(inodeId) * 0x9E3779B9UL) & uint64(VmoCacheHashMask))
        var step int32 = 0
        while step < VmoCacheHashCap {
            let v = _cacheHash[b]
            if v == 0 {
                return
            }
            if v > 0 {
                let s = v - 1
                if _cacheInode[s] == inodeId {
                    if _cacheVmo[s] != 0UL {
                        let _ = SipAbi.CapRevoke(_cacheVmo[s], 1UL)
                        _cacheVmo[s] = 0UL
                    }
                    _cacheInode[s] = 0U
                    _cacheHash[b] = -1
                    return
                }
            }
            b = (b + 1) & VmoCacheHashMask
            step = step + 1
        }
    }

    /// Inserts (<paramref name="inodeId"/>, <paramref name="rootVmo"/>) into the bounded 128-slot associative FIFO VMO page cache.
    /// @param inodeId One-based file inode identifier.
    /// @param rootVmo Verified root VMO handle holding file bytes.
    private func InsertCachedInode(inodeId uint32, rootVmo uint64) void {
        let slot = _cacheFifoNext
        _cacheFifoNext = (_cacheFifoNext + 1) & 127
        if _cacheInode[slot] != 0U {
            InvalidateCachedInode(_cacheInode[slot])
        }
        _cacheInode[slot] = inodeId
        _cacheVmo[slot] = rootVmo
        var b = int32((uint64(inodeId) * 0x9E3779B9UL) & uint64(VmoCacheHashMask))
        var step int32 = 0
        while step < VmoCacheHashCap {
            let v = _cacheHash[b]
            if v == 0 || v == -1 {
                _cacheHash[b] = slot + 1
                return
            }
            b = (b + 1) & VmoCacheHashMask
            step = step + 1
        }
    }

    /// Allocates the next monotonic client RPC correlation identifier.
    /// @returns Unique non-zero request identifier.
    private func NextReqId() uint64 {
        let id = _nextReqId
        _nextReqId = _nextReqId + 1UL
        return id
    }
}
