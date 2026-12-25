package Basalt.Sip.Fs

import Basalt.Sip.Common
import Basalt.Sip.Heap

/// Zero-GC read-only FAT32 mounted volume reader with lazy on-demand directory cluster traversal, Floyd cycle detection, strict >= 65,525 cluster spec validation, and full UTF-16 VFAT LFN decoding.
public class Fat32MountedVolume {
    /// Minimum cluster count required by the Microsoft FAT32 specification.
    public const MinFat32Clusters uint64 = 65525UL

    /// Maximum UTF-8 byte length permitted for a decoded 255-code-unit VFAT LFN filename.
    private const MaxUtf8NameBytes int32 = 1020

    /// Initial capacity of the dynamically growable registered-inode handle table.
    private const InitialNodeCap int32 = 64

    /// Initial capacity of the dynamically growable filename byte pool.
    private const InitialNamePoolCap int32 = 4096

    /// Size of the internal DMA staging VMO in bytes (64 KB = 16 pages).
    private const DmaBytes uint64 = 65536UL

    /// Maximum cached read-only file VMOs held per mounted FAT32 volume.
    private const MaxCachedFiles int32 = 16

    /// Maximum RAM-backed block device VMO size accepted for mounted FAT32 volumes (64 MB).
    private const MaxRamVmoBytes uint64 = 67108864UL

    /// Disjoint virtual base address for this mount's block session ring VMO.
    private let _blkRingBase uint64

    /// Disjoint virtual base address for this mount's 4 KB path scratch VMO.
    private let _pathScratchBase uint64

    /// Disjoint virtual base address for this mount's 64 KB DMA staging VMO.
    private let _dmaBase uint64

    /// Disjoint virtual base address for mapping caller output/file VMOs.
    private let _clientScratchBase uint64

    /// Disjoint virtual base address for mapping an optional RAM block VMO.
    private let _ramMapBase uint64

    /// Supervisor directory channel endpoint handle for connecting to `BLK.*`.
    private let _dirEp uint64

    /// Mapped virtual base address of the Supervisor directory session ring.
    private let _dirRingVaddr uint64

    /// Preferred block service tag (`BLK.USB`, `BLK.AHCI`, `BLK.NVME`), or 0 for RAM VMO.
    private let _backendTag uint64

    /// Optional caller-transferred RAM block device VMO handle, or 0 for `BLK.*`.
    private var _ramVmo uint64

    /// Byte length of <see cref="_ramVmo"/> when non-zero.
    private let _ramBytes uint64

    /// Running RPC correlation counter for outbound `BLK.*` calls.
    private var _nextReqId uint64

    /// Connected block service client endpoint handle, or 0.
    private var _blkEp uint64

    /// Client-owned 4 KB block session ring VMO handle, or 0.
    private var _blkRingVmo uint64

    /// Internal 64 KB DMA staging VMO handle, or 0.
    private var _dmaVmo uint64

    /// Internal 4 KB path scratch VMO handle, or 0.
    private var _pathScratchVmo uint64

    /// Registered DMA buffer slot on the connected block service.
    private var _dmaBufSlot uint64

    /// Total 512-byte sectors reported by the backing block device.
    private var _totalSectors512 uint64

    /// Hardware serial word reported by the backing block device.
    private var _backendSerial uint64

    /// Starting 512-byte LBA of the FAT32 partition (0 for superfloppy or MBR partition offset).
    private var _partStartLba uint64

    /// Sectors per FAT32 cluster (power of two `1..128`).
    private var _secPerClus uint32

    /// Reserved sector count preceding FAT 0.
    private var _rsvdSecCnt uint32

    /// Number of FAT copies.
    private var _numFats uint32

    /// Sectors per FAT32 allocation table.
    private var _fatSz32 uint32

    /// First cluster of the root directory (`>= 2`).
    private var _rootClus uint32

    /// First data sector relative to <see cref="_partStartLba"/>.
    private var _firstDataSec uint64

    /// Total number of valid clusters in the FAT32 data area.
    private var _totalClusters uint32

    /// Number of lazily registered inode handles (`>= 1`, index 0 = inode 1 root).
    private var _nodeCount int32

    /// Allocated slot capacity of the registered inode handle arrays.
    private var _nodeCap int32

    /// Per-node parent local inode ID (`1` for root).
    private var _nodeParent[]uint32

    /// Per-node kind (`1` = directory, `2` = regular file).
    private var _nodeKind[]uint32

    /// Per-node starting FAT32 cluster number.
    private var _nodeCluster[]uint32

    /// Per-node file byte length (0 for directories).
    private var _nodeSize[]uint64

    /// Per-node modified Unix UTC seconds decoded from FAT directory timestamps.
    private var _nodeModUtc[]uint64

    /// Per-node starting byte offset inside <see cref="_namePool"/>.
    private var _nodeNameOff[]int32

    /// Per-node UTF-8 filename byte length.
    private var _nodeNameLen[]uint16

    /// Dynamically growable UTF-8 filename pool backing lazily registered nodes.
    private var _namePool[]uint8

    /// Allocated byte capacity of <see cref="_namePool"/>.
    private var _namePoolCap int32

    /// Current used byte length inside <see cref="_namePool"/>.
    private var _namePoolLen int32

    /// Local inode IDs cached in the bounded FIFO read-only file VMO cache.
    private let _cacheInode[]uint32

    /// Root read-only file VMO handles held in the bounded FIFO cache.
    private let _cacheVmo[]uint64

    /// Cached 64-bit FNV-1a hashes for entries in <see cref="_cacheVmo"/>.
    private let _cacheHash[]uint64

    /// Next FIFO eviction slot index (`0..15`) in the read-only file VMO cache.
    private var _cacheNext int32

    /// Initializes a new unmounted read-only FAT32 volume reader at disjoint virtual slot <paramref name="slotIndex"/>.
    /// @param dirEp Supervisor directory channel endpoint handle.
    /// @param dirRingVaddr Mapped virtual base address of the Supervisor directory ring.
    /// @param backendTag Block service tag (`BLK.USB`, `BLK.AHCI`, `BLK.NVME`), or 0 for RAM VMO.
    /// @param slotIndex Disjoint virtual-address slot index (`1..4`).
    /// @param ramVmo Optional caller-transferred RAM block VMO handle, or 0.
    /// @param ramBytes Byte length of <paramref name="ramVmo"/>, or 0.
    public init(dirEp uint64, dirRingVaddr uint64, backendTag uint64, slotIndex int32, ramVmo uint64, ramBytes uint64) {
        let slotOff = uint64(slotIndex) * 0x10000000UL
        _blkRingBase = 0x0000008003030000UL + slotOff
        _pathScratchBase = 0x0000008003040000UL + slotOff
        _dmaBase = 0x0000008003400000UL + slotOff
        _clientScratchBase = 0x0000008004000000UL + slotOff
        _ramMapBase = 0x0000008008000000UL + slotOff
        _dirEp = dirEp
        _dirRingVaddr = dirRingVaddr
        _backendTag = if backendTag != 0UL {
            backendTag
        } else {
            SipServiceProtocol.ServiceTagBlockUsb
        }
        _ramVmo = ramVmo
        _ramBytes = ramBytes
        _nextReqId = 1UL
        _blkEp = 0UL
        _blkRingVmo = 0UL
        _dmaVmo = 0UL
        _pathScratchVmo = 0UL
        _dmaBufSlot = 0UL
        _totalSectors512 = 0UL
        _backendSerial = 0UL
        _partStartLba = 0UL
        _secPerClus = 0U
        _rsvdSecCnt = 0U
        _numFats = 0U
        _fatSz32 = 0U
        _rootClus = 0U
        _firstDataSec = 0UL
        _totalClusters = 0U
        _nodeCount = 0
        _nodeCap = InitialNodeCap
        _nodeParent = [64]uint32{}
        _nodeKind = [64]uint32{}
        _nodeCluster = [64]uint32{}
        _nodeSize = [64]uint64{}
        _nodeModUtc = [64]uint64{}
        _nodeNameOff = [64]int32{}
        _nodeNameLen = [64]uint16{}
        _namePool = [4096]uint8{}
        _namePoolCap = InitialNamePoolCap
        _namePoolLen = 0
        _cacheInode = [16]uint32{}
        _cacheVmo = [16]uint64{}
        _cacheHash = [16]uint64{}
        _cacheNext = 0
    }

    /// Connects the block backend or RAM VMO, validates the FAT32 BPB, and registers only root inode 1 for lazy on-demand directory traversal.
    /// @returns True when a valid FAT32 volume was mounted cleanly.
    public func InitializeAndMount() bool {
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(DmaBytes, out _dmaVmo) != 0L {
            return false
        }
        if SipAbi.VmoMap(0UL, _dmaVmo, _dmaBase, 0UL, DmaBytes, SipAbi.ProtReadWrite, out mapped) != 0L {
            CleanupInitHandles()
            return false
        }
        if SipAbi.VmoCreate(4096UL, out _pathScratchVmo) != 0L {
            CleanupInitHandles()
            return false
        }
        if SipAbi.VmoMap(0UL, _pathScratchVmo, _pathScratchBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            CleanupInitHandles()
            return false
        }
        if !AttachBackend() {
            CleanupInitHandles()
            return false
        }
        if !ProbeFat32Bpb() {
            CleanupInitHandles()
            return false
        }

        _nodeCount = 1
        _nodeParent[0] = 1U
        _nodeKind[0] = InodeTree.KindDirectory
        _nodeCluster[0] = _rootClus
        _nodeSize[0] = 0UL
        _nodeModUtc[0] = 0UL
        _nodeNameOff[0] = 0
        _nodeNameLen[0] = 0U
        _namePoolLen = 0
        return true
    }

    /// Returns total 4 KB blocks, approximate used blocks, registered live node count, and generation 1.
    /// @param outTotalBlocks Receives total 4 KB blocks.
    /// @param outUsedBlocks Receives approximate allocated 4 KB blocks.
    /// @param outLiveInodes Receives lazily registered directory and file handle count.
    /// @param outGeneration Receives fixed generation 1 for read-only FAT32.
    public func StatVolume(
        out outTotalBlocks uint64,
        out outUsedBlocks uint64,
        out outLiveInodes uint64,
        out outGeneration uint64
    ) void {
        outTotalBlocks = _totalSectors512 / 8UL
        outUsedBlocks = (_firstDataSec + 7UL) / 8UL
        outLiveInodes = uint64(_nodeCount)
        outGeneration = 1UL
    }

    /// Returns the backing block service tag.
    /// @returns 8-byte ASCII block service tag.
    public func GetBackendTag() uint64 -> _backendTag

    /// Checks whether <paramref name="inodeId"/> is an active directory inside <paramref name="scopedRoot"/>.
    /// @param inodeId Local inode ID.
    /// @param scopedRoot Allowed local subtree root inode ID.
    /// @returns True when <paramref name="inodeId"/> is a live directory inside <paramref name="scopedRoot"/>.
    public func IsLiveDirectoryInSubtree(inodeId uint32, scopedRoot uint32) bool {
        if inodeId == 0U || int32(inodeId) > _nodeCount {
            return false
        }
        return _nodeKind[int32(inodeId - 1U)] == InodeTree.KindDirectory && IsInSubtree(inodeId, scopedRoot)
    }

    /// Checks whether <paramref name="inodeId"/> equals or descends from <paramref name="scopedRoot"/> using Floyd cycle detection.
    /// @param inodeId Target local inode ID.
    /// @param scopedRoot Subtree root local inode ID.
    /// @returns True when <paramref name="inodeId"/> lies within <paramref name="scopedRoot"/>.
    public func IsInSubtree(inodeId uint32, scopedRoot uint32) bool {
        if inodeId == 0U || scopedRoot == 0U || int32(inodeId) > _nodeCount || int32(scopedRoot) > _nodeCount {
            return false
        }
        if inodeId == scopedRoot {
            return true
        }
        var slow = inodeId
        var fast = inodeId
        while true {
            if fast == 1U {
                return false
            }
            let f1 = _nodeParent[int32(fast - 1U)]
            if f1 == scopedRoot {
                return true
            }
            if f1 == 1U || f1 == 0U || int32(f1) > _nodeCount {
                return false
            }
            let f2 = _nodeParent[int32(f1 - 1U)]
            if f2 == scopedRoot {
                return true
            }
            if f2 == 1U || f2 == 0U || int32(f2) > _nodeCount {
                return false
            }
            let s1 = _nodeParent[int32(slow - 1U)]
            if s1 == scopedRoot {
                return true
            }
            if s1 == 0U || int32(s1) > _nodeCount || s1 == f2 {
                return false
            }
            slow = s1
            fast = f2
        }
        return false
    }

    /// Resolves a relative or absolute UTF-8 path inside this read-only FAT32 volume.
    /// @param scopedRoot Caller's allowed local subtree root directory inode.
    /// @param baseInodeId Relative base directory inode (0 defaults to <paramref name="scopedRoot"/>).
    /// @param flags Request flags (`FsFlagRingPath`).
    /// @param ringVaddr Mapped 4 KB client session ring base address.
    /// @param name0 Inline chunk 0 or ring path byte offset.
    /// @param name1 Inline chunk 1 or ring path byte length.
    /// @param outInode Receives resolved local inode ID, or 0 if final component is missing.
    /// @param outParent Receives parent directory local inode ID.
    /// @param outMeta Receives packed `(leafOff << 32) | (leafLen << 16) | kind`.
    /// @param outByteLen Receives regular file byte length.
    /// @returns RpcOk on valid lookup, or negative RPC status.
    public func LookupPath(
        scopedRoot uint32,
        baseInodeId uint32,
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
        outParent = 0UL
        outMeta = 0UL
        outByteLen = 0UL

        var pathLen uint32 = 0U
        if !CopyPathIntoScratch(flags, ringVaddr, name0, name1, out pathLen) {
            return SipServiceProtocol.RpcErrInvalid
        }
        return LookupPathFromScratch(
            scopedRoot,
            baseInodeId,
            0U,
            pathLen,
            out outInode,
            out outParent,
            out outMeta,
            out outByteLen
        )
    }

    /// Resolves a path slice directly from readable memory <paramref name="srcAddr"/> (length <paramref name="pathLen"/>).
    /// @param scopedRoot Allowed local subtree root inode.
    /// @param baseInodeId Base directory local inode (0 for <paramref name="scopedRoot"/>).
    /// @param srcAddr Readable virtual address of UTF-8 path bytes.
    /// @param pathLen Path byte length (`0..1024`).
    /// @param outInode Receives resolved local inode ID, or 0 if missing.
    /// @param outParent Receives parent directory local inode ID.
    /// @param outMeta Receives packed kind/leaf metadata.
    /// @param outByteLen Receives file byte length.
    /// @returns RpcOk or negative RPC status.
    public func LookupPathDirect(
        scopedRoot uint32,
        baseInodeId uint32,
        srcAddr uint64,
        pathLen uint32,
        out outInode uint64,
        out outParent uint64,
        out outMeta uint64,
        out outByteLen uint64
    ) int32 {
        outInode = 0UL
        outParent = 0UL
        outMeta = 0UL
        outByteLen = 0UL
        if pathLen > SipServiceProtocol.RingPathMaxBytes {
            return SipServiceProtocol.RpcErrInvalid
        }
        if pathLen > 0U {
            SipAbi.MemCopy(_pathScratchBase, srcAddr, uint64(pathLen))
        }
        return LookupPathFromScratch(
            scopedRoot,
            baseInodeId,
            0U,
            pathLen,
            out outInode,
            out outParent,
            out outMeta,
            out outByteLen
        )
    }

    /// Queries metadata for local <paramref name="inodeId"/> inside <paramref name="scopedRoot"/>.
    /// @param scopedRoot Allowed local subtree root inode.
    /// @param inodeId Target local inode ID.
    /// @param outKind Receives kind (1=dir, 2=file).
    /// @param outByteLen Receives file byte length or 0 for directories.
    /// @param outHash Receives 0.
    /// @param outParent Receives parent local inode ID.
    /// @returns RpcOk or negative RPC status.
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
        if !IsInSubtree(inodeId, scopedRoot) {
            return SipServiceProtocol.RpcErrDenied
        }
        let idx = int32(inodeId - 1U)
        outKind = uint64(_nodeKind[idx])
        outByteLen = _nodeSize[idx]
        outParent = if inodeId == scopedRoot {
            uint64(scopedRoot)
        } else {
            uint64(_nodeParent[idx])
        }
        return SipServiceProtocol.RpcOk
    }

    /// Queries UTC timestamps for local <paramref name="inodeId"/> inside <paramref name="scopedRoot"/>.
    /// @param scopedRoot Allowed local subtree root inode.
    /// @param inodeId Target local inode ID.
    /// @param outCreatedUtc Receives modified/created UTC seconds.
    /// @param outModifiedUtc Receives modified UTC seconds.
    /// @param outKind Receives kind.
    /// @param outByteLen Receives byte length.
    /// @returns RpcOk or negative RPC status.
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
        if !IsInSubtree(inodeId, scopedRoot) {
            return SipServiceProtocol.RpcErrDenied
        }
        let idx = int32(inodeId - 1U)
        outCreatedUtc = _nodeModUtc[idx]
        outModifiedUtc = _nodeModUtc[idx]
        outKind = uint64(_nodeKind[idx])
        outByteLen = _nodeSize[idx]
        return SipServiceProtocol.RpcOk
    }

    /// Lists up to 64 direct children of <paramref name="dirInodeId"/> on demand in 64-byte legacy records.
    /// @param scopedRoot Allowed local subtree root inode.
    /// @param dirInodeId Target local directory inode ID.
    /// @param outVmoGrant Caller writable 4 KB output VMO grant.
    /// @param outCount Receives number of records written.
    /// @returns RpcOk or negative RPC status.
    public func ListDirectoryLegacy(
        scopedRoot uint32,
        dirInodeId uint32,
        outVmoGrant uint64,
        out outCount uint64
    ) int32 {
        outCount = 0UL
        let targetDir = if dirInodeId == 0U {
            scopedRoot
        } else {
            dirInodeId
        }
        if !IsLiveDirectoryInSubtree(targetDir, scopedRoot) {
            let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, outVmoGrant, _clientScratchBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }
        SipAbi.MemZero(_clientScratchBase, 4096UL)
        var written uint64 = 0UL
        var seen uint64 = 0UL
        var used uint64 = 0UL
        var hitLimit = false
        TraverseDirectory(
            targetDir,
            0UL,
            true,
            _clientScratchBase,
            4096UL,
            0UL,
            0U,
            ref seen,
            ref written,
            ref used,
            ref hitLimit
        )
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, outVmoGrant, _clientScratchBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
        outCount = written
        return SipServiceProtocol.RpcOk
    }

    /// Lists paginated variable-length UTF-8 directory records on demand matching `DirectoryTree.ListUtf8`.
    /// @param scopedRoot Allowed local subtree root inode.
    /// @param dirInodeId Target local directory inode ID.
    /// @param startCursor Zero-based linear child cursor.
    /// @param outBufBytes Byte capacity of <paramref name="outVmoGrant"/>.
    /// @param outVmoGrant Caller writable output VMO grant.
    /// @param outCount Receives number of records written.
    /// @param outNextCursor Receives next pagination cursor, or 0 at end.
    /// @returns RpcOk or negative RPC status.
    public func ListDirectoryUtf8(
        scopedRoot uint32,
        dirInodeId uint32,
        startCursor uint64,
        outBufBytes uint64,
        outVmoGrant uint64,
        out outCount uint64,
        out outNextCursor uint64
    ) int32 {
        outCount = 0UL
        outNextCursor = 0UL
        let targetDir = if dirInodeId == 0U {
            scopedRoot
        } else {
            dirInodeId
        }
        if !IsLiveDirectoryInSubtree(targetDir, scopedRoot) {
            let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }
        let clamped = if outBufBytes < 4096UL {
            4096UL
        } else if outBufBytes > 65536UL {
            65536UL
        } else {
            (outBufBytes + 4095UL) & 0xFFFFFFFFFFFFF000UL
        }
        var mapped uint64 = 0UL
        let mapSt = SipAbi.VmoMap(0UL, outVmoGrant, _clientScratchBase, 0UL, clamped, SipAbi.ProtReadWrite, out mapped)
        if mapSt != 0L {
            let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }
        SipAbi.MemZero(_clientScratchBase, clamped)
        var seen uint64 = 0UL
        var written uint64 = 0UL
        var used uint64 = 0UL
        var hitLimit = false
        TraverseDirectory(
            targetDir,
            startCursor,
            false,
            _clientScratchBase,
            clamped,
            0UL,
            0U,
            ref seen,
            ref written,
            ref used,
            ref hitLimit
        )
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, outVmoGrant, _clientScratchBase, 0UL, clamped)
        let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
        outCount = written
        outNextCursor = if hitLimit {
            seen
        } else {
            0UL
        }
        return SipServiceProtocol.RpcOk
    }

    /// Reads a FAT32 regular file into a freshly allocated read-only VMO grant matching `BasaltFsVolume.OpenFileReadOnlyVmo`.
    /// @param scopedRoot Allowed local subtree root inode.
    /// @param parentOrInode Target file local inode (when name1 == 0) or parent directory inode.
    /// @param flags Request flags (`FsFlagRingPath`).
    /// @param ringVaddr Mapped 4 KB client session ring base address.
    /// @param name0 Inline chunk 0 or ring byte offset.
    /// @param name1 Inline chunk 1 or ring byte length (0 to open by inode).
    /// @param outRoGrant Receives attenuated read-only VMO grant.
    /// @param outInodeId Receives local file inode ID.
    /// @param outByteLen Receives exact file byte length.
    /// @param outHash Receives 64-bit FNV-1a content digest.
    /// @returns RpcOk or negative RPC status.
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

        var fileIno = parentOrInode
        if name1 != 0UL || (name0 != 0UL && (flags & SipServiceProtocol.FsFlagRingPath) == 0U) {
            if !IsLiveDirectoryInSubtree(parentOrInode, scopedRoot) {
                return SipServiceProtocol.RpcErrDenied
            }
            var nameLen uint32 = 0U
            if !CopyPathIntoScratch(flags, ringVaddr, name0, name1, out nameLen) || nameLen == 0U {
                return SipServiceProtocol.RpcErrInvalid
            }
            fileIno = FindDirectChild(parentOrInode, _pathScratchBase, nameLen)
            if fileIno == 0U {
                return SipServiceProtocol.RpcErrNotFound
            }
        }
        if !IsInSubtree(fileIno, scopedRoot) {
            return SipServiceProtocol.RpcErrDenied
        }
        let idx = int32(fileIno - 1U)
        if _nodeKind[idx] != InodeTree.KindFile {
            return SipServiceProtocol.RpcErrInvalid
        }
        let byteLen = _nodeSize[idx]
        if byteLen > 4194304UL {
            return SipServiceProtocol.RpcErrTooLarge
        }
        var cachedVmo uint64 = 0UL
        var cachedHash uint64 = 0UL
        var ci int32 = 0
        while ci < MaxCachedFiles {
            if _cacheInode[ci] == fileIno && _cacheVmo[ci] != 0UL {
                cachedVmo = _cacheVmo[ci]
                cachedHash = _cacheHash[ci]
                break
            }
            ci = ci + 1
        }
        if cachedVmo == 0UL {
            let mapBytes = if byteLen == 0UL {
                4096UL
            } else {
                (byteLen + 4095UL) & 0xFFFFFFFFFFFFF000UL
            }
            var fileVmo uint64 = 0UL
            var mapped uint64 = 0UL
            if SipAbi.VmoCreate(mapBytes, out fileVmo) != 0L {
                return SipServiceProtocol.RpcErrNoSpace
            }
            let mapSt = SipAbi.VmoMap(0UL, fileVmo, _clientScratchBase, 0UL, mapBytes, SipAbi.ProtReadWrite, out mapped)
            if mapSt != 0L {
                let _ = SipAbi.CapRevoke(fileVmo, 1UL)
                return SipServiceProtocol.RpcErrDenied
            }
            SipAbi.MemZero(_clientScratchBase, mapBytes)
            if byteLen > 0UL && !ReadFileBytesInto(_nodeCluster[idx], 0UL, byteLen, _clientScratchBase) {
                let _ = SipAbi.VmoUnmap(0UL, fileVmo, _clientScratchBase, 0UL, mapBytes)
                let _ = SipAbi.CapRevoke(fileVmo, 1UL)
                return SipServiceProtocol.RpcErrIo
            }
            let hash = SipServiceProtocol.ComputeFnv1a64(_clientScratchBase, byteLen)
            SipAbi.MemoryFence()
            let _ = SipAbi.VmoUnmap(0UL, fileVmo, _clientScratchBase, 0UL, mapBytes)

            let slot = _cacheNext
            _cacheNext = (_cacheNext + 1) & 15
            if _cacheVmo[slot] != 0UL {
                let _ = SipAbi.CapRevoke(_cacheVmo[slot], 1UL)
            }
            _cacheInode[slot] = fileIno
            _cacheVmo[slot] = fileVmo
            _cacheHash[slot] = hash
            cachedVmo = fileVmo
            cachedHash = hash
        }

        let roRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsGrant | SipAbi.RightsTransfer
        if SipAbi.VmoGrant(cachedVmo, roRights, out outRoGrant) != 0L {
            return SipServiceProtocol.RpcErrDenied
        }
        outInodeId = uint64(fileIno)
        outByteLen = byteLen
        outHash = cachedHash
        return SipServiceProtocol.RpcOk
    }

    /// Reads an arbitrary byte range from a FAT32 regular file into a caller writable VMO grant.
    /// @param scopedRoot Allowed local subtree root inode.
    /// @param fileInodeId Local file inode ID.
    /// @param byteOffset Starting byte offset in file.
    /// @param reqBytes Requested byte count.
    /// @param outVmoGrant Caller writable destination VMO grant.
    /// @param outReadBytes Receives exact bytes copied.
    /// @param outFileLen Receives total file byte length.
    /// @param outFileHash Receives 0.
    /// @returns RpcOk or negative RPC status.
    public func ReadFileRange(
        scopedRoot uint32,
        fileInodeId uint32,
        byteOffset uint64,
        reqBytes uint64,
        outVmoGrant uint64,
        out outReadBytes uint64,
        out outFileLen uint64,
        out outFileHash uint64
    ) int32 {
        outReadBytes = 0UL
        outFileLen = 0UL
        outFileHash = 0UL
        if !IsInSubtree(fileInodeId, scopedRoot) {
            let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }
        let idx = int32(fileInodeId - 1U)
        if _nodeKind[idx] != InodeTree.KindFile {
            let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
            return SipServiceProtocol.RpcErrInvalid
        }
        let totalLen = _nodeSize[idx]
        outFileLen = totalLen
        if byteOffset >= totalLen || reqBytes == 0UL {
            let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
            return SipServiceProtocol.RpcOk
        }
        var toRead = totalLen - byteOffset
        if toRead > reqBytes {
            toRead = reqBytes
        }
        if toRead > 4194304UL {
            toRead = 4194304UL
        }
        let mapBytes = (toRead + 4095UL) & 0xFFFFFFFFFFFFF000UL
        var mapped uint64 = 0UL
        let mapSt = SipAbi.VmoMap(0UL, outVmoGrant, _clientScratchBase, 0UL, mapBytes, SipAbi.ProtReadWrite, out mapped)
        if mapSt != 0L {
            let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }
        let ok = ReadFileBytesInto(_nodeCluster[idx], byteOffset, toRead, _clientScratchBase)
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, outVmoGrant, _clientScratchBase, 0UL, mapBytes)
        let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
        if !ok {
            return SipServiceProtocol.RpcErrIo
        }
        outReadBytes = toRead
        return SipServiceProtocol.RpcOk
    }

    /// Unmaps and revokes all block channel handles, DMA/RAM VMOs, and SipHeap node tables cleanly.
    public func Shutdown() void {
        CleanupInitHandles()
        var ci int32 = 0
        while ci < MaxCachedFiles {
            if _cacheVmo[ci] != 0UL {
                let _ = SipAbi.CapRevoke(_cacheVmo[ci], 1UL)
                _cacheVmo[ci] = 0UL
            }
            _cacheInode[ci] = 0U
            ci = ci + 1
        }
        SipHeap.Release(_cacheInode)
        SipHeap.Release(_cacheVmo)
        SipHeap.Release(_cacheHash)
        SipHeap.Release(_nodeParent)
        SipHeap.Release(_nodeKind)
        SipHeap.Release(_nodeCluster)
        SipHeap.Release(_nodeSize)
        SipHeap.Release(_nodeModUtc)
        SipHeap.Release(_nodeNameOff)
        SipHeap.Release(_nodeNameLen)
        SipHeap.Release(_namePool)
    }

    /// Unmaps and revokes RAM, block session, path scratch, and DMA staging handles allocated during initialization.
    private func CleanupInitHandles() void {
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
                _blkRingBase,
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
            let _ = SipAbi.CapRevoke(_blkEp, 0UL)
            _blkEp = 0UL
        }
        if _blkRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _blkRingVmo, _blkRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_blkRingVmo, 1UL)
            _blkRingVmo = 0UL
        }
        if _pathScratchVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _pathScratchVmo, _pathScratchBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_pathScratchVmo, 1UL)
            _pathScratchVmo = 0UL
        }
        if _dmaVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _dmaVmo, _dmaBase, 0UL, DmaBytes)
            let _ = SipAbi.CapRevoke(_dmaVmo, 1UL)
            _dmaVmo = 0UL
        }
    }

    /// Resolves a path stored inside <see cref="_pathScratchBase"/> starting at <paramref name="startOff"/>.
    /// @param scopedRoot Allowed local subtree root inode.
    /// @param baseInodeId Relative base directory local inode (0 defaults to <paramref name="scopedRoot"/>).
    /// @param startOff Byte offset inside <see cref="_pathScratchBase"/>.
    /// @param pathLen Path byte length.
    /// @param outInode Receives resolved local inode ID, or 0 if final component is absent.
    /// @param outParent Receives parent directory local inode ID.
    /// @param outMeta Receives packed kind/leaf metadata.
    /// @param outByteLen Receives regular file byte length.
    /// @returns RpcOk or negative RPC status.
    private func LookupPathFromScratch(
        scopedRoot uint32,
        baseInodeId uint32,
        startOff uint32,
        pathLen uint32,
        out outInode uint64,
        out outParent uint64,
        out outMeta uint64,
        out outByteLen uint64
    ) int32 {
        outInode = 0UL
        outParent = 0UL
        outMeta = 0UL
        outByteLen = 0UL

        if pathLen == 0U {
            let startDir = if baseInodeId == 0U {
                scopedRoot
            } else {
                baseInodeId
            }
            if !IsLiveDirectoryInSubtree(startDir, scopedRoot) {
                return SipServiceProtocol.RpcErrDenied
            }
            outInode = uint64(startDir)
            outParent = uint64(_nodeParent[int32(startDir - 1U)])
            outMeta = uint64(InodeTree.KindDirectory)
            return SipServiceProtocol.RpcOk
        }

        let isAbs = SipAbi.ReadU8(_pathScratchBase + uint64(startOff)) == 0x2FU
        var curDir = if isAbs || baseInodeId == 0U {
            scopedRoot
        } else {
            baseInodeId
        }
        if !IsLiveDirectoryInSubtree(curDir, scopedRoot) {
            return SipServiceProtocol.RpcErrDenied
        }

        var pos = startOff
        let end = startOff + pathLen
        while pos < end {
            while pos < end && SipAbi.ReadU8(_pathScratchBase + uint64(pos)) == 0x2FU {
                pos = pos + 1U
            }
            if pos >= end {
                break
            }
            let segStart = pos
            while pos < end && SipAbi.ReadU8(_pathScratchBase + uint64(pos)) != 0x2FU {
                pos = pos + 1U
            }
            let segLen = pos - segStart
            var nextPos = pos
            while nextPos < end && SipAbi.ReadU8(_pathScratchBase + uint64(nextPos)) == 0x2FU {
                nextPos = nextPos + 1U
            }
            let isLast = nextPos >= end
            let segAddr = _pathScratchBase + uint64(segStart)

            if segLen == 1U && SipAbi.ReadU8(segAddr) == 0x2EU {
                if isLast {
                    outInode = uint64(curDir)
                    outParent = uint64(_nodeParent[int32(curDir - 1U)])
                    outMeta = uint64(InodeTree.KindDirectory)
                    return SipServiceProtocol.RpcOk
                }
                continue
            }
            if segLen == 2U && SipAbi.ReadU8(segAddr) == 0x2EU && SipAbi.ReadU8(segAddr + 1UL) == 0x2EU {
                if curDir != scopedRoot {
                    curDir = _nodeParent[int32(curDir - 1U)]
                }
                if isLast {
                    outInode = uint64(curDir)
                    outParent = uint64(_nodeParent[int32(curDir - 1U)])
                    outMeta = uint64(InodeTree.KindDirectory)
                    return SipServiceProtocol.RpcOk
                }
                continue
            }

            let childIno = FindDirectChild(curDir, segAddr, segLen)
            if isLast {
                outParent = uint64(curDir)
                let childKind = if childIno != 0U {
                    _nodeKind[int32(childIno - 1U)]
                } else {
                    0U
                }
                outMeta = (uint64(segStart - startOff) << 32) | (uint64(segLen) << 16) | uint64(childKind)
                if childIno != 0U {
                    outInode = uint64(childIno)
                    outByteLen = _nodeSize[int32(childIno - 1U)]
                }
                return SipServiceProtocol.RpcOk
            }
            if childIno == 0U || _nodeKind[int32(childIno - 1U)] != InodeTree.KindDirectory {
                return SipServiceProtocol.RpcErrNotFound
            }
            curDir = childIno
        }

        outInode = uint64(curDir)
        outParent = uint64(_nodeParent[int32(curDir - 1U)])
        outMeta = uint64(InodeTree.KindDirectory)
        return SipServiceProtocol.RpcOk
    }

    /// Finds a direct child of <paramref name="parentIno"/> by lazily scanning its FAT32 cluster chain with Floyd cycle detection.
    /// @param parentIno Parent directory local inode ID.
    /// @param nameAddr Readable virtual base address of the UTF-8 target name.
    /// @param nameLen Byte length of the target name.
    /// @returns Matching registered local inode ID, or 0 if not found.
    private func FindDirectChild(parentIno uint32, nameAddr uint64, nameLen uint32) uint32 {
        if nameLen == 0U || nameLen > uint32(MaxUtf8NameBytes) || parentIno == 0U || int32(parentIno) > _nodeCount {
            return 0U
        }
        var seen uint64 = 0UL
        var matched uint64 = 0UL
        var used uint64 = 0UL
        var hitLimit = false
        TraverseDirectory(
            parentIno,
            0UL,
            false,
            0UL,
            0UL,
            nameAddr,
            nameLen,
            ref seen,
            ref matched,
            ref used,
            ref hitLimit
        )
        return uint32(matched)
    }

    /// Streams one FAT32 directory cluster chain using Floyd cycle detection and full UTF-16 LFN decoding for listing or lookup.
    /// @param dirIno Parent directory local inode ID.
    /// @param startCursor Zero-based entry index to begin emitting during listing.
    /// @param legacy64 True to emit 64-byte legacy records, false for variable-length UTF-8 records.
    /// @param dstVaddr Writable output buffer base (0 when performing lookup).
    /// @param dstBytes Output buffer byte capacity (0 when performing lookup).
    /// @param matchAddr Readable UTF-8 target name address when non-zero (lookup mode).
    /// @param matchLen Byte length of target name when <paramref name="matchAddr"/> is non-zero.
    /// @param seen Total valid entries scanned.
    /// @param outVal Emitted entry count (list mode) or matched inode ID (lookup mode).
    /// @param used Bytes consumed in <paramref name="dstVaddr"/> (list mode).
    /// @param hitLimit Set true when output buffer cannot fit the next record (list mode).
    private func TraverseDirectory(
        dirIno uint32,
        startCursor uint64,
        legacy64 bool,
        dstVaddr uint64,
        dstBytes uint64,
        matchAddr uint64,
        matchLen uint32,
        ref seen uint64,
        ref outVal uint64,
        ref used uint64,
        ref hitLimit bool
    ) void {
        let dirIdx = int32(dirIno - 1U)
        let startCluster = _nodeCluster[dirIdx]
        if !IsValidDataCluster(startCluster) {
            return
        }
        let lookupMode = matchAddr != 0UL
        let lfnUtf16 = [260]uint16{}
        let utf8Buf = [1024]uint8{}
        var lfnValid = false
        var lfnChecksum uint8 = 0U
        var lfnChars int32 = 0
        let secBuf = _dmaBase + 8192UL

        var clus = startCluster
        var hare = startCluster
        var reachedEnd = false
        while IsValidDataCluster(clus) && !reachedEnd && !hitLimit {
            let clusLba = _partStartLba + _firstDataSec + (uint64(clus - 2U) * uint64(_secPerClus))
            var s uint32 = 0U
            while s < _secPerClus && !reachedEnd && !hitLimit {
                if !ReadSector512(clusLba + uint64(s), secBuf) {
                    reachedEnd = true
                    break
                }
                var entOff uint64 = 0UL
                while entOff < 512UL && !hitLimit {
                    let ent = secBuf + entOff
                    let firstByte = SipAbi.ReadU8(ent + 0UL)
                    if firstByte == 0x00U {
                        reachedEnd = true
                        break
                    }
                    if firstByte == 0xE5U {
                        lfnValid = false
                        lfnChars = 0
                        entOff = entOff + 32UL
                        continue
                    }
                    let attr = SipAbi.ReadU8(ent + 11UL)
                    if attr == 0x0FU {
                        let seq = firstByte & 0x1FU
                        let isLastLfn = (firstByte & 0x40U) != 0U
                        let csum = SipAbi.ReadU8(ent + 13UL)
                        if seq >= 1U && seq <= 20U {
                            if isLastLfn {
                                var z int32 = 0
                                while z < 260 {
                                    lfnUtf16[z] = 0U
                                    z = z + 1
                                }
                                lfnValid = true
                                lfnChecksum = csum
                                lfnChars = int32(seq) * 13
                            } else if !lfnValid || csum != lfnChecksum {
                                lfnValid = false
                            }
                            if lfnValid {
                                DecodeLfnUtf16Slot(ent, lfnUtf16, int32(seq - 1U) * 13)
                            }
                        } else {
                            lfnValid = false
                        }
                        entOff = entOff + 32UL
                        continue
                    }
                    if (attr & 0x08U) != 0U {
                        lfnValid = false
                        lfnChars = 0
                        entOff = entOff + 32UL
                        continue
                    }

                    if firstByte != 46U {
                        let shortCsum = ComputeShortNameChecksum(ent)
                        let useLfn = lfnValid && shortCsum == lfnChecksum
                        var nameLen int32 = 0
                        if useLfn {
                            nameLen = EncodeUtf16ToUtf8(lfnUtf16, lfnChars, utf8Buf, MaxUtf8NameBytes)
                        }
                        if nameLen == 0 {
                            nameLen = DecodeShort83Name(ent, utf8Buf, 0)
                        }
                        if nameLen > 0 && IsSafeFatEntryName(utf8Buf, 0, nameLen) {
                            let isDir = (attr & 0x10U) != 0U
                            let hiClus = uint32(SipAbi.ReadU16(ent + 20UL))
                            let loClus = uint32(SipAbi.ReadU16(ent + 26UL))
                            let entryClus = (hiClus << 16) | loClus
                            let fSize = if isDir {
                                0UL
                            } else {
                                uint64(SipAbi.ReadU32(ent + 28UL))
                            }
                            let modUtc = DecodeFatTimestampUtc(SipAbi.ReadU16(ent + 24UL), SipAbi.ReadU16(ent + 22UL))
                            let kind = if isDir {
                                InodeTree.KindDirectory
                            } else {
                                InodeTree.KindFile
                            }

                            if lookupMode {
                                if uint32(nameLen) == matchLen &&
                                    NamesEqualCaseInsensitive(utf8Buf, 0, matchAddr, nameLen) {
                                    outVal = uint64(
                                        GetOrRegisterChild(dirIno, kind, entryClus, fSize, modUtc, utf8Buf, nameLen)
                                    )
                                    reachedEnd = true
                                    break
                                }
                            } else if legacy64 {
                                if outVal >= 64UL {
                                    hitLimit = true
                                    break
                                }
                                let childIno = GetOrRegisterChild(
                                    dirIno,
                                    kind,
                                    entryClus,
                                    fSize,
                                    modUtc,
                                    utf8Buf,
                                    nameLen
                                )
                                let dst = dstVaddr + (outVal * 64UL)
                                SipAbi.WriteU32(dst + 0x00UL, childIno)
                                SipAbi.WriteU32(dst + 0x04UL, kind)
                                SipAbi.WriteU32(dst + 0x08UL, dirIno)
                                SipAbi.WriteU32(dst + 0x0CUL, uint32(nameLen))
                                SipAbi.WriteU64(dst + 0x10UL, fSize)
                                let copyN = if nameLen > 16 {
                                    16
                                } else {
                                    nameLen
                                }
                                var c int32 = 0
                                while c < copyN {
                                    SipAbi.WriteU8(dst + 0x28UL + uint64(c), utf8Buf[c])
                                    c = c + 1
                                }
                                SipAbi.WriteU64(dst + 0x38UL, modUtc)
                                outVal = outVal + 1UL
                                seen = seen + 1UL
                            } else {
                                if seen >= startCursor {
                                    let recLen = uint64((32 + nameLen + 7) & 0xFFFFFFF8)
                                    if (used + recLen) > dstBytes {
                                        hitLimit = true
                                        break
                                    }
                                    let childIno = GetOrRegisterChild(
                                        dirIno,
                                        kind,
                                        entryClus,
                                        fSize,
                                        modUtc,
                                        utf8Buf,
                                        nameLen
                                    )
                                    let dst = dstVaddr + used
                                    SipAbi.WriteU32(dst + 0x00UL, childIno)
                                    SipAbi.WriteU32(dst + 0x04UL, kind)
                                    SipAbi.WriteU64(dst + 0x08UL, fSize)
                                    SipAbi.WriteU64(dst + 0x10UL, 0UL)
                                    SipAbi.WriteU16(dst + 0x18UL, uint16(recLen))
                                    SipAbi.WriteU16(dst + 0x1AUL, uint16(nameLen))
                                    var c int32 = 0
                                    while c < nameLen {
                                        SipAbi.WriteU8(dst + 0x20UL + uint64(c), utf8Buf[c])
                                        c = c + 1
                                    }
                                    used = used + recLen
                                    outVal = outVal + 1UL
                                }
                                seen = seen + 1UL
                            }
                        }
                    }
                    lfnValid = false
                    lfnChars = 0
                    entOff = entOff + 32UL
                }
                s = s + 1U
            }
            if !reachedEnd && !hitLimit {
                clus = ReadNextCluster(clus)
                if IsValidDataCluster(hare) {
                    hare = ReadNextCluster(hare)
                    if IsValidDataCluster(hare) {
                        hare = ReadNextCluster(hare)
                    }
                }
                if IsValidDataCluster(clus) && hare == clus {
                    break
                }
            }
        }
        SipHeap.Release(utf8Buf)
        SipHeap.Release(lfnUtf16)
    }

    /// Reuses an already-registered child inode handle matching `(parentIno, name)` or allocates a new slot dynamically.
    /// @param parentIno Parent directory local inode ID.
    /// @param kind Node kind (directory or regular file).
    /// @param startCluster Starting FAT32 cluster number.
    /// @param byteSize File byte length (0 for directories).
    /// @param modUtc Modified Unix UTC seconds.
    /// @param nameBuf UTF-8 filename buffer.
    /// @param nameLen Byte length of <paramref name="nameBuf"/>.
    /// @returns One-based local inode ID.
    private func GetOrRegisterChild(
        parentIno uint32,
        kind uint32,
        startCluster uint32,
        byteSize uint64,
        modUtc uint64,
        nameBuf[]uint8,
        nameLen int32
    ) uint32 {
        var i int32 = 1
        while i < _nodeCount {
            if _nodeParent[i] == parentIno && int32(_nodeNameLen[i]) == nameLen {
                let nOff = _nodeNameOff[i]
                var match = true
                var c int32 = 0
                while c < nameLen {
                    if ToLowerAscii(_namePool[nOff + c]) != ToLowerAscii(nameBuf[c]) {
                        match = false
                        break
                    }
                    c = c + 1
                }
                if match {
                    _nodeKind[i] = kind
                    _nodeCluster[i] = startCluster
                    _nodeSize[i] = byteSize
                    _nodeModUtc[i] = modUtc
                    return uint32(i + 1)
                }
            }
            i = i + 1
        }
        if _nodeCount >= _nodeCap {
            GrowNodeTable()
        }
        if (_namePoolLen + nameLen) > _namePoolCap {
            GrowNamePool(nameLen)
        }
        let idx = _nodeCount
        let off = _namePoolLen
        var b int32 = 0
        while b < nameLen {
            _namePool[off + b] = nameBuf[b]
            b = b + 1
        }
        _namePoolLen = _namePoolLen + nameLen
        _nodeParent[idx] = parentIno
        _nodeKind[idx] = kind
        _nodeCluster[idx] = startCluster
        _nodeSize[idx] = byteSize
        _nodeModUtc[idx] = modUtc
        _nodeNameOff[idx] = off
        _nodeNameLen[idx] = uint16(nameLen)
        _nodeCount = idx + 1
        return uint32(idx + 1)
    }

    /// Doubles the capacity of the lazily registered node handle arrays.
    private func GrowNodeTable() void {
        let nextCap = _nodeCap * 2
        let nParent = [nextCap]uint32{}
        let nKind = [nextCap]uint32{}
        let nCluster = [nextCap]uint32{}
        let nSize = [nextCap]uint64{}
        let nModUtc = [nextCap]uint64{}
        let nOff = [nextCap]int32{}
        let nLen = [nextCap]uint16{}
        var i int32 = 0
        while i < _nodeCount {
            nParent[i] = _nodeParent[i]
            nKind[i] = _nodeKind[i]
            nCluster[i] = _nodeCluster[i]
            nSize[i] = _nodeSize[i]
            nModUtc[i] = _nodeModUtc[i]
            nOff[i] = _nodeNameOff[i]
            nLen[i] = _nodeNameLen[i]
            i = i + 1
        }
        let oParent = _nodeParent
        let oKind = _nodeKind
        let oCluster = _nodeCluster
        let oSize = _nodeSize
        let oModUtc = _nodeModUtc
        let oOff = _nodeNameOff
        let oLen = _nodeNameLen
        _nodeParent = nParent
        _nodeKind = nKind
        _nodeCluster = nCluster
        _nodeSize = nSize
        _nodeModUtc = nModUtc
        _nodeNameOff = nOff
        _nodeNameLen = nLen
        _nodeCap = nextCap
        SipHeap.Release(oParent)
        SipHeap.Release(oKind)
        SipHeap.Release(oCluster)
        SipHeap.Release(oSize)
        SipHeap.Release(oModUtc)
        SipHeap.Release(oOff)
        SipHeap.Release(oLen)
    }

    /// Doubles the capacity of <see cref="_namePool"/> until at least <paramref name="extraBytes"/> fit.
    /// @param extraBytes Minimum additional bytes required.
    private func GrowNamePool(extraBytes int32) void {
        var nextCap = _namePoolCap * 2
        while (_namePoolLen + extraBytes) > nextCap {
            nextCap = nextCap * 2
        }
        let nPool = [nextCap]uint8{}
        var i int32 = 0
        while i < _namePoolLen {
            nPool[i] = _namePool[i]
            i = i + 1
        }
        let oPool = _namePool
        _namePool = nPool
        _namePoolCap = nextCap
        SipHeap.Release(oPool)
    }

    /// Returns true when <paramref name="cluster"/> is a valid addressable FAT32 data cluster.
    /// @param cluster Candidate cluster number.
    /// @returns True when inside `[2, 2 + _totalClusters)`.
    private func IsValidDataCluster(cluster uint32) bool ->
    cluster >= 2U && (cluster - 2U) < _totalClusters && cluster < 0x0FFFFFF8U

    /// Compares a byte array UTF-8 filename with a mapped byte slice case-insensitively on ASCII letters.
    /// @param buf UTF-8 filename array.
    /// @param off Starting offset inside <paramref name="buf"/>.
    /// @param targetAddr Mapped readable address of target name bytes.
    /// @param len Byte length to compare.
    /// @returns True when all bytes match.
    private func NamesEqualCaseInsensitive(buf[]uint8, off int32, targetAddr uint64, len int32) bool {
        var i int32 = 0
        while i < len {
            if ToLowerAscii(buf[off + i]) != ToLowerAscii(SipAbi.ReadU8(targetAddr + uint64(i))) {
                return false
            }
            i = i + 1
        }
        return true
    }

    /// Attaches either the transferred RAM block VMO or a `BLK.*` session via Supervisor.
    /// @returns True when the backing storage is ready.
    private func AttachBackend() bool {
        if _ramVmo != 0UL {
            if _ramBytes < 65536UL || _ramBytes > MaxRamVmoBytes || (_ramBytes & 4095UL) != 0UL {
                return false
            }
            var mapped uint64 = 0UL
            if SipAbi.VmoMap(0UL, _ramVmo, _ramMapBase, 0UL, _ramBytes, SipAbi.ProtRead, out mapped) != 0L {
                return false
            }
            _totalSectors512 = _ramBytes / 512UL
            _backendSerial = SipServiceProtocol.RamDiskSerialMagic
            return true
        }

        var ringVmo uint64 = 0UL
        var mapped uint64 = 0UL
        var cliEp uint64 = 0UL
        var srvEp uint64 = 0UL
        var cliGrant uint64 = 0UL
        let cliRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap
        if SipAbi.VmoCreate(4096UL, out ringVmo) != 0L {
            return false
        }
        let gSt = SipAbi.VmoGrant(ringVmo, cliRights, out cliGrant)
        let mSt = if gSt == 0L {
            SipAbi.VmoMap(0UL, cliGrant, _blkRingBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped)
        } else {
            -1L
        }
        if mSt != 0L || SipAbi.ChannelCreate(ringVmo, 16UL, out cliEp, out srvEp) != 0L {
            if srvEp != 0UL {
                let _ = SipAbi.CapRevoke(srvEp, 0UL)
            }
            if cliEp != 0UL {
                let _ = SipAbi.CapRevoke(cliEp, 0UL)
            }
            if cliGrant != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, cliGrant, _blkRingBase, 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(cliGrant, 1UL)
            }
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return false
        }
        SipServiceProtocol.InitSessionRing(_blkRingBase, 1U)
        if !SipServiceProtocol.SendHandleBlocking(_dirEp, srvEp) {
            let _ = SipAbi.CapRevoke(srvEp, 0UL)
            let _ = SipAbi.CapRevoke(cliEp, 0UL)
            let _ = SipAbi.VmoUnmap(0UL, cliGrant, _blkRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(cliGrant, 1UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return false
        }
        if !SipServiceProtocol.SendHandleBlocking(_dirEp, ringVmo) {
            let _ = SipAbi.CapRevoke(cliEp, 0UL)
            let _ = SipAbi.VmoUnmap(0UL, cliGrant, _blkRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(cliGrant, 1UL)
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
            _backendTag,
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
            let _ = SipAbi.CapRevoke(cliEp, 0UL)
            let _ = SipAbi.VmoUnmap(0UL, cliGrant, _blkRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(cliGrant, 1UL)
            return false
        }
        _blkEp = cliEp
        _blkRingVmo = cliGrant

        let geoSt = SipServiceProtocol.CallSessionBlocking(
            _blkEp,
            _blkRingBase,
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
        if geoSt != SipServiceProtocol.RpcOk || r0 < 128UL {
            return false
        }
        _totalSectors512 = r0
        _backendSerial = r3

        let dmaRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        var dmaGrant uint64 = 0UL
        if SipAbi.VmoGrant(_dmaVmo, dmaRights, out dmaGrant) != 0L || !SipServiceProtocol.SendHandleBlocking(
            _blkEp,
            dmaGrant
        ) {
            if dmaGrant != 0UL {
                let _ = SipAbi.CapRevoke(dmaGrant, 1UL)
            }
            return false
        }
        let regSt = SipServiceProtocol.CallSessionBlocking(
            _blkEp,
            _blkRingBase,
            SipServiceProtocol.BlkOpRegisterBuffer,
            0U,
            NextReqId(),
            DmaBytes,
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
        if regSt != SipServiceProtocol.RpcOk {
            return false
        }
        _dmaBufSlot = r0
        return true
    }

    /// Probes LBA 0 (or MBR partition 0 offset) for a valid FAT32 BIOS Parameter Block.
    /// @returns True when a valid FAT32 BPB was parsed.
    private func ProbeFat32Bpb() bool {
        let secBuf = _dmaBase + 4096UL
        if !ReadSector512(0UL, secBuf) {
            return false
        }
        if TryParseBpbAt(0UL, secBuf) {
            return true
        }
        let sig = SipAbi.ReadU16(secBuf + 510UL)
        if sig == 0xAA55U {
            let pType = SipAbi.ReadU8(secBuf + 446UL + 4UL)
            let pStart = uint64(SipAbi.ReadU32(secBuf + 446UL + 8UL))
            if (pType == 0x0BU || pType == 0x0CU || pType == 0xEFU) && pStart > 0UL && pStart < _totalSectors512 {
                if ReadSector512(pStart, secBuf) && TryParseBpbAt(pStart, secBuf) {
                    return true
                }
            }
        }
        return false
    }

    /// Validates a 512-byte FAT32 BPB buffer loaded from <paramref name="partLba"/> including the strict >= 65,525 cluster minimum.
    /// @param partLba Partition start LBA in 512-byte sectors.
    /// @param bpbAddr Readable virtual address of the 512-byte BPB sector.
    /// @returns True when all FAT32 geometry invariants hold.
    private func TryParseBpbAt(partLba uint64, bpbAddr uint64) bool {
        if SipAbi.ReadU16(bpbAddr + 510UL) != 0xAA55U {
            return false
        }
        let bytesPerSec = SipAbi.ReadU16(bpbAddr + 11UL)
        let secPerClus = uint32(SipAbi.ReadU8(bpbAddr + 13UL))
        let rsvd = uint32(SipAbi.ReadU16(bpbAddr + 14UL))
        let numFats = uint32(SipAbi.ReadU8(bpbAddr + 16UL))
        let rootEntCnt = SipAbi.ReadU16(bpbAddr + 17UL)
        let fatSz16 = SipAbi.ReadU16(bpbAddr + 22UL)
        let totSec32 = uint64(SipAbi.ReadU32(bpbAddr + 32UL))
        let fatSz32 = SipAbi.ReadU32(bpbAddr + 36UL)
        let rootClus = SipAbi.ReadU32(bpbAddr + 44UL)

        if bytesPerSec != 512U ||
            secPerClus == 0U ||
            secPerClus > 128U ||
            (secPerClus & (secPerClus - 1U)) != 0U ||
            rsvd == 0U ||
            numFats == 0U ||
            rootEntCnt != 0U ||
            fatSz16 != 0U ||
            fatSz32 == 0U ||
            rootClus < 2U {
            return false
        }
        let firstData = uint64(rsvd) + (uint64(numFats) * uint64(fatSz32))
        let maxPartSecs = _totalSectors512 - partLba
        let effectiveTot = if totSec32 > 0UL {
            totSec32
        } else {
            maxPartSecs
        }
        if effectiveTot > maxPartSecs || firstData >= effectiveTot || (partLba + firstData) >= _totalSectors512 {
            return false
        }
        let dataSecs = effectiveTot - firstData
        let clusCount = dataSecs / uint64(secPerClus)
        if clusCount < MinFat32Clusters || clusCount > 0x0FFFFFF0UL || uint64(rootClus - 2U) >= clusCount {
            return false
        }

        _partStartLba = partLba
        _secPerClus = secPerClus
        _rsvdSecCnt = rsvd
        _numFats = numFats
        _fatSz32 = fatSz32
        _rootClus = rootClus
        _firstDataSec = firstData
        _totalClusters = uint32(clusCount)
        return true
    }

    /// Reads <paramref name="length"/> bytes starting at <paramref name="byteOffset"/> from a FAT32 cluster chain using Floyd cycle detection.
    /// @param startCluster Starting FAT32 cluster number.
    /// @param byteOffset Starting byte offset inside the file.
    /// @param length Exact byte count to copy.
    /// @param dstVaddr Writable destination virtual address.
    /// @returns True when all requested bytes were read cleanly.
    private func ReadFileBytesInto(startCluster uint32, byteOffset uint64, length uint64, dstVaddr uint64) bool {
        if length == 0UL {
            return true
        }
        if !IsValidDataCluster(startCluster) {
            return false
        }
        let clusBytes = uint64(_secPerClus) * 512UL
        let secBuf = _dmaBase + 12288UL
        var skipClusters = byteOffset / clusBytes
        var inClusOff = byteOffset % clusBytes
        var clus = startCluster
        var hare = startCluster
        while skipClusters > 0UL && IsValidDataCluster(clus) {
            clus = ReadNextCluster(clus)
            if IsValidDataCluster(hare) {
                hare = ReadNextCluster(hare)
                if IsValidDataCluster(hare) {
                    hare = ReadNextCluster(hare)
                }
            }
            if IsValidDataCluster(clus) && hare == clus {
                return false
            }
            skipClusters = skipClusters - 1UL
        }
        if skipClusters > 0UL || !IsValidDataCluster(clus) {
            return false
        }

        var copied uint64 = 0UL
        while copied < length && IsValidDataCluster(clus) {
            let clusLba = _partStartLba + _firstDataSec + (uint64(clus - 2U) * uint64(_secPerClus))
            var secIdx = uint32(inClusOff / 512UL)
            var inSecOff = inClusOff % 512UL
            while secIdx < _secPerClus && copied < length {
                if !ReadSector512(clusLba + uint64(secIdx), secBuf) {
                    return false
                }
                var chunk = 512UL - inSecOff
                if chunk > (length - copied) {
                    chunk = length - copied
                }
                SipAbi.MemCopy(dstVaddr + copied, secBuf + inSecOff, chunk)
                copied = copied + chunk
                inSecOff = 0UL
                secIdx = secIdx + 1U
            }
            inClusOff = 0UL
            if copied < length {
                clus = ReadNextCluster(clus)
                if IsValidDataCluster(hare) {
                    hare = ReadNextCluster(hare)
                    if IsValidDataCluster(hare) {
                        hare = ReadNextCluster(hare)
                    }
                }
                if IsValidDataCluster(clus) && hare == clus {
                    return false
                }
            }
        }
        return copied == length
    }

    /// Reads the next FAT32 cluster number from FAT 0 for <paramref name="cluster"/>.
    /// @param cluster Current cluster number (`>= 2`).
    /// @returns Next cluster number, or `0x0FFFFFFFU` at end-of-chain or I/O error.
    private func ReadNextCluster(cluster uint32) uint32 {
        if !IsValidDataCluster(cluster) {
            return 0x0FFFFFFFU
        }
        let fatByteOff = uint64(cluster) * 4UL
        let fatSecOff = fatByteOff / 512UL
        if fatSecOff >= uint64(_fatSz32) {
            return 0x0FFFFFFFU
        }
        let fatSec = _partStartLba + uint64(_rsvdSecCnt) + fatSecOff
        let inSec = fatByteOff % 512UL
        let fatBuf = _dmaBase + 16384UL
        if !ReadSector512(fatSec, fatBuf) {
            return 0x0FFFFFFFU
        }
        return SipAbi.ReadU32(fatBuf + inSec) & 0x0FFFFFFFU
    }

    /// Validates that a decoded FAT32 entry filename contains no path separators, control bytes, or dot-traversal names.
    /// @param buf UTF-8 filename buffer.
    /// @param off Starting offset inside <paramref name="buf"/>.
    /// @param len Decoded filename byte length.
    /// @returns True when the filename is safe to expose in the mount index.
    private func IsSafeFatEntryName(buf[]uint8, off int32, len int32) bool {
        if len <= 0 || len > MaxUtf8NameBytes {
            return false
        }
        if (len == 1 && buf[off] == 46U) || (len == 2 && buf[off] == 46U && buf[off + 1] == 46U) {
            return false
        }
        var i int32 = 0
        while i < len {
            let b = buf[off + i]
            if b < 32U || b == 47U || b == 92U {
                return false
            }
            i = i + 1
        }
        return true
    }

    /// Reads a single 512-byte sector at <paramref name="lba512"/> into <paramref name="dstVaddr"/>.
    /// @param lba512 Zero-based 512-byte sector LBA on the backing block device.
    /// @param dstVaddr Writable 512-byte destination address.
    /// @returns True when the sector was read cleanly.
    private func ReadSector512(lba512 uint64, dstVaddr uint64) bool {
        if lba512 >= _totalSectors512 {
            return false
        }
        if _ramVmo != 0UL {
            SipAbi.MemCopy(dstVaddr, _ramMapBase + (lba512 * 512UL), 512UL)
            return true
        }
        if _blkEp == 0UL {
            return false
        }
        let alignedLba = lba512 & 0xFFFFFFFFFFFFFFF8UL
        let inBlockOff = (lba512 & 7UL) * 512UL
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _blkEp,
            _blkRingBase,
            SipServiceProtocol.BlkOpReadBlocks,
            0U,
            NextReqId(),
            _dmaBufSlot,
            0UL,
            alignedLba,
            8UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if st != SipServiceProtocol.RpcOk {
            return false
        }
        SipAbi.MemCopy(dstVaddr, _dmaBase + inBlockOff, 512UL)
        return true
    }

    /// Decodes one 13-unit VFAT LFN entry into raw UTF-16 code units at <paramref name="baseIdx"/> in <paramref name="dst"/>.
    /// @param ent Readable virtual address of the 32-byte LFN directory entry.
    /// @param dst Destination 260-unit UTF-16 staging buffer.
    /// @param baseIdx Starting character offset (`(seq - 1) * 13`).
    private func DecodeLfnUtf16Slot(ent uint64, dst[]uint16, baseIdx int32) void {
        var k int32 = 0
        while k < 13 {
            let off = if k < 5 {
                1UL + (uint64(k) * 2UL)
            } else if k < 11 {
                14UL + (uint64(k - 5) * 2UL)
            } else {
                28UL + (uint64(k - 11) * 2UL)
            }
            if (baseIdx + k) < 260 {
                dst[baseIdx + k] = SipAbi.ReadU16(ent + off)
            }
            k = k + 1
        }
    }

    /// Encodes a NUL-or-0xFFFF-terminated UTF-16 code-unit array into valid UTF-8 bytes including surrogate pairs.
    /// @param src Source UTF-16 code-unit buffer.
    /// @param maxUnits Maximum number of UTF-16 code units to inspect.
    /// @param dst Destination UTF-8 byte buffer.
    /// @param maxBytes Maximum writable UTF-8 bytes.
    /// @returns Number of UTF-8 bytes written.
    private func EncodeUtf16ToUtf8(src[]uint16, maxUnits int32, dst[]uint8, maxBytes int32) int32 {
        var i int32 = 0
        var outLen int32 = 0
        while i < maxUnits && i < 260 {
            let u = src[i]
            if u == 0x0000U || u == 0xFFFFU {
                break
            }
            var cp = uint32(u)
            if u >= 0xD800U && u <= 0xDBFFU {
                if (i + 1) < maxUnits && (i + 1) < 260 {
                    let lo = src[i + 1]
                    if lo >= 0xDC00U && lo <= 0xDFFFU {
                        cp = 0x10000U + ((uint32(u - 0xD800U) << 10) | uint32(lo - 0xDC00U))
                        i = i + 1
                    } else {
                        cp = 0xFFFDU
                    }
                } else {
                    cp = 0xFFFDU
                }
            } else if u >= 0xDC00U && u <= 0xDFFFU {
                cp = 0xFFFDU
            }
            if cp <= 0x7FU {
                if (outLen + 1) > maxBytes {
                    break
                }
                dst[outLen] = uint8(cp)
                outLen = outLen + 1
            } else if cp <= 0x7FFU {
                if (outLen + 2) > maxBytes {
                    break
                }
                dst[outLen] = uint8(0xC0U | (cp >> 6))
                dst[outLen + 1] = uint8(0x80U | (cp & 0x3FU))
                outLen = outLen + 2
            } else if cp <= 0xFFFFU {
                if (outLen + 3) > maxBytes {
                    break
                }
                dst[outLen] = uint8(0xE0U | (cp >> 12))
                dst[outLen + 1] = uint8(0x80U | ((cp >> 6) & 0x3FU))
                dst[outLen + 2] = uint8(0x80U | (cp & 0x3FU))
                outLen = outLen + 3
            } else {
                if (outLen + 4) > maxBytes {
                    break
                }
                dst[outLen] = uint8(0xF0U | (cp >> 18))
                dst[outLen + 1] = uint8(0x80U | ((cp >> 12) & 0x3FU))
                dst[outLen + 2] = uint8(0x80U | ((cp >> 6) & 0x3FU))
                dst[outLen + 3] = uint8(0x80U | (cp & 0x3FU))
                outLen = outLen + 4
            }
            i = i + 1
        }
        return outLen
    }

    /// Computes the standard VFAT 8.3 short-name checksum over the 11-byte name field at <paramref name="ent"/>.
    /// @param ent Readable virtual address of the 32-byte 8.3 directory entry.
    /// @returns 8-bit VFAT checksum.
    private func ComputeShortNameChecksum(ent uint64) uint8 {
        var sum uint8 = 0U
        var i uint64 = 0UL
        while i < 11UL {
            let rot = ((sum & 1U) << 7) | (sum >> 1)
            sum = rot + SipAbi.ReadU8(ent + i)
            i = i + 1UL
        }
        return sum
    }

    /// Decodes a standard 8.3 directory entry name into <paramref name="dst"/> at <paramref name="dstOff"/>.
    /// @param ent Readable virtual address of the 32-byte directory entry.
    /// @param dst Destination byte array.
    /// @param dstOff Starting offset inside <paramref name="dst"/>.
    /// @returns Byte length written.
    private func DecodeShort83Name(ent uint64, dst[]uint8, dstOff int32) int32 {
        var baseEnd int32 = 8
        while baseEnd > 0 && SipAbi.ReadU8(ent + uint64(baseEnd - 1)) == 32U {
            baseEnd = baseEnd - 1
        }
        var extEnd int32 = 3
        while extEnd > 0 && SipAbi.ReadU8(ent + 8UL + uint64(extEnd - 1)) == 32U {
            extEnd = extEnd - 1
        }
        var len int32 = 0
        var i int32 = 0
        while i < baseEnd && len < MaxUtf8NameBytes {
            dst[dstOff + len] = SipAbi.ReadU8(ent + uint64(i))
            len = len + 1
            i = i + 1
        }
        if extEnd > 0 && len < MaxUtf8NameBytes {
            dst[dstOff + len] = 46U
            len = len + 1
            var e int32 = 0
            while e < extEnd && len < MaxUtf8NameBytes {
                dst[dstOff + len] = SipAbi.ReadU8(ent + 8UL + uint64(e))
                len = len + 1
                e = e + 1
            }
        }
        return len
    }

    /// Decodes packed FAT32 16-bit date and time fields into Unix UTC seconds.
    /// @param fatDate Packed FAT date (`bits 15..9 = year-1980, 8..5 = month, 4..0 = day`).
    /// @param fatTime Packed FAT time (`bits 15..11 = hour, 10..5 = minute, 4..0 = sec/2`).
    /// @returns Unix UTC seconds, or 0 if date is zero.
    private func DecodeFatTimestampUtc(fatDate uint16, fatTime uint16) uint64 {
        if fatDate == 0U {
            return 0UL
        }
        let year = uint32((fatDate >> 9) & 0x7FU) + 1980U
        let month = uint32((fatDate >> 5) & 0x0FU)
        let day = uint32(fatDate & 0x1FU)
        let hour = uint32((fatTime >> 11) & 0x1FU)
        let min = uint32((fatTime >> 5) & 0x3FU)
        let sec = uint32(fatTime & 0x1FU) * 2U
        var unixSec uint64 = 0UL
        let _ = UtcWallClock.TryCalendarToUnixSeconds(year, month, day, hour, min, sec, out unixSec)
        return unixSec
    }

    /// Copies a path argument from either the upper session ring path slot or inline 16-byte chunks into <see cref="_pathScratchBase"/>.
    /// @param flags Request flags bitmask.
    /// @param ringVaddr Mapped 4 KB client session ring base address.
    /// @param name0 Inline chunk 0 or ring offset.
    /// @param name1 Inline chunk 1 or byte length.
    /// @param outLen Receives copied byte length.
    /// @returns True when valid.
    private func CopyPathIntoScratch(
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
                name1 > uint64(SipServiceProtocol.RingPathMaxBytes) ||
                name1 > (4096UL - name0) {
                return false
            }
            if name1 > 0UL {
                SipAbi.MemCopy(_pathScratchBase, ringVaddr + name0, name1)
            }
            outLen = uint32(name1)
            return true
        }
        SipServiceProtocol.WriteInlineName16(_pathScratchBase, name0, name1)
        outLen = SipServiceProtocol.MeasureInlineName16(name0, name1)
        return true
    }

    /// Lowercases an ASCII letter `A..Z` for FAT case-insensitive lookup.
    /// @param c Input byte.
    /// @returns Lowercased ASCII byte.
    private func ToLowerAscii(c uint8) uint8 -> if c >= 65U && c <= 90U {
        c + 32U
    } else {
        c
    }

    /// Allocates the next monotonic outbound block RPC request ID.
    /// @returns Non-zero 64-bit request ID.
    private func NextReqId() uint64 {
        let id = _nextReqId
        _nextReqId = _nextReqId + 1UL
        return id
    }
}
