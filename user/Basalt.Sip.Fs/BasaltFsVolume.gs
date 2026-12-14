package Basalt.Sip.Fs

import Basalt.Sip.Common

/// Crash-consistent persistent BasaltFS v1 volume manager over zero-copy NVMe block rings with A/B atomic superblocks and read-only VMO page cache.
public class BasaltFsVolume {
    /// Magic signature identifying a formatted BasaltFS v1 superblock.
    public const SuperblockMagic uint64 = 0xBA5A174653563031UL

    /// Maximum inodes in the fixed 16 KiB on-disk inode table (blocks 2..5).
    public const MaxInodes int32 = 64

    /// First 4 KiB filesystem block allocated to file data extents.
    public const DataStartBlock4K uint32 = 8U

    /// Inode kind value for an unused slot.
    public const KindFree uint32 = 0U

    /// Inode kind value for a directory.
    public const KindDirectory uint32 = 1U

    /// Inode kind value for a regular file.
    public const KindFile uint32 = 2U

    /// Virtual base address for the client-owned 4 KiB block-service session ring.
    private const BlkRingBase uint64 = 0x0000008003030000UL

    /// Virtual base address for the 64 KiB DMA staging and metadata cache VMO (16 pages).
    private const DmaStagingBase uint64 = 0x0000008003100000UL

    /// Virtual scratch window for mapping client write/list VMOs and populating page-cache VMOs.
    private const ClientScratchBase uint64 = 0x0000008003300000UL

    /// Maximum single file size supported by the BasaltFS v1 scratch window (4 MiB).
    private const MaxFileBytes uint64 = 4194304UL

    /// Supervisor directory channel endpoint handle for connecting to BLK.NVME.
    private var _dirEp uint64

    /// Mapped virtual base address of the 4 KiB Supervisor directory session ring.
    private var _dirRingVaddr uint64

    /// Running client RPC correlation counter.
    private var _nextReqId uint64

    /// Active client endpoint handle connected to BLK.NVME.
    private var _blkEp uint64

    /// Client-owned root VMO backing the BLK.NVME session ring.
    private var _blkRingVmo uint64

    /// Root 64 KiB DMA staging and metadata cache VMO handle.
    private var _dmaVmo uint64

    /// Registered buffer slot index on BLK.NVME for <see cref="_dmaVmo"/>.
    private var _dmaBufSlot uint64

    /// Total 4 KiB filesystem blocks available on the mounted NVMe namespace.
    private var _totalBlocks4K uint32

    /// Committed A/B superblock generation counter.
    private var _generation uint64

    /// Next candidate 4 KiB data block index for extent allocation.
    private var _nextFreeBlock4K uint32

    /// Bounded inode-indexed root VMO page cache (64 slots) deriving read-only shared views.
    private let _cacheVmo[]uint64

    /// Initializes a new unmounted BasaltFS v1 volume manager bound to the Supervisor directory channel.
    /// @param dirEp Supervisor directory channel endpoint handle.
    /// @param dirRingVaddr Mapped virtual base address of the Supervisor directory ring.
    public init(dirEp uint64, dirRingVaddr uint64) {
        _dirEp = dirEp
        _dirRingVaddr = dirRingVaddr
        _nextReqId = 1UL
        _blkEp = 0UL
        _blkRingVmo = 0UL
        _dmaVmo = 0UL
        _dmaBufSlot = 0UL
        _totalBlocks4K = 0U
        _generation = 0UL
        _nextFreeBlock4K = DataStartBlock4K
        _cacheVmo = [64]uint64{}
    }

    /// Allocates the 64 KiB DMA staging VMO, connects to BLK.NVME, and mounts or auto-formats BasaltFS v1.
    /// @returns True when the volume is mounted and ready for filesystem operations.
    public func InitializeAndMount() bool {
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(65536UL, out _dmaVmo) != 0L || SipAbi.VmoMap(
            0UL,
            _dmaVmo,
            DmaStagingBase,
            0UL,
            65536UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            return false
        }
        if !ConnectBlockService() {
            return false
        }
        return MountOrFormatInternal(true)
    }

    /// Discards all cached read-only page VMOs, ensures connection to BLK.NVME, and remounts metadata strictly from NVMe disk.
    /// @returns RpcOk on success, or an explicit negative RPC error code.
    public func RemountFromDisk() int32 {
        InvalidateAllCaches()
        if !MountOrFormatInternal(false) {
            return SipServiceProtocol.RpcErrIo
        }
        return SipServiceProtocol.RpcOk
    }

    /// Returns volume block capacity, used blocks, live inode count, and committed A/B superblock generation.
    /// @param outTotalBlocks Receives total 4 KiB blocks.
    /// @param outUsedBlocks Receives allocated 4 KiB blocks.
    /// @param outLiveInodes Receives count of active directory and file inodes.
    /// @param outGeneration Receives current committed superblock generation.
    public func StatVolume(
        out outTotalBlocks uint64,
        out outUsedBlocks uint64,
        out outLiveInodes uint64,
        out outGeneration uint64
    ) void {
        outTotalBlocks = uint64(_totalBlocks4K)
        outUsedBlocks = CountAllocatedBlocks()
        outLiveInodes = CountLiveInodes()
        outGeneration = _generation
    }

    /// Creates a new subdirectory under <paramref name="parentInodeId"/> and atomically commits metadata to NVMe.
    /// @param parentInodeId One-based parent directory inode identifier (1 for root).
    /// @param name0 First 8-byte inline ASCII name chunk.
    /// @param name1 Second 8-byte inline ASCII name chunk.
    /// @param outInodeId Receives the newly allocated directory inode identifier.
    /// @param outGeneration Receives the newly committed superblock generation.
    /// @returns RpcOk on success, or an explicit negative RPC error code.
    public func MakeDirectory(
        parentInodeId uint32,
        name0 uint64,
        name1 uint64,
        out outInodeId uint64,
        out outGeneration uint64
    ) int32 {
        outInodeId = 0UL
        outGeneration = _generation

        let nameLen = SipServiceProtocol.MeasureInlineName16(name0, name1)
        if nameLen == 0U || !IsLiveDirectory(parentInodeId) {
            return SipServiceProtocol.RpcErrInvalid
        }
        if FindChildInode(parentInodeId, name0, name1) != 0U {
            return SipServiceProtocol.RpcErrExists
        }
        let newId = AllocateFreeInode()
        if newId == 0U {
            return SipServiceProtocol.RpcErrNoSpace
        }

        WriteInodeRecord(newId, KindDirectory, parentInodeId, nameLen, 0UL, 0U, 0U, 0UL, name0, name1)
        if !CommitMetadataAtomic() {
            WriteInodeRecord(newId, KindFree, 0U, 0U, 0UL, 0U, 0U, 0UL, 0UL, 0UL)
            return SipServiceProtocol.RpcErrIo
        }

        outInodeId = uint64(newId)
        outGeneration = _generation
        return SipServiceProtocol.RpcOk
    }

    /// Creates or overwrites a regular file from a caller-transferred VMO grant, persists blocks via NVMe DMA, and commits A/B superblock.
    /// @param parentInodeId One-based parent directory inode identifier.
    /// @param byteLen Exact file payload byte length (1..4194304).
    /// @param name0 First 8-byte inline ASCII filename chunk.
    /// @param name1 Second 8-byte inline ASCII filename chunk.
    /// @param srcVmoGrant Caller-transferred VMO grant carrying file payload bytes.
    /// @param outInodeId Receives the committed file inode identifier.
    /// @param outGeneration Receives the committed superblock generation.
    /// @param outHash Receives the 64-bit FNV-1a content digest.
    /// @returns RpcOk on success, or an explicit negative RPC error code.
    public func WriteFileFromVmo(
        parentInodeId uint32,
        byteLen uint64,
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

        let nameLen = SipServiceProtocol.MeasureInlineName16(name0, name1)
        if nameLen == 0U || byteLen == 0UL || byteLen > MaxFileBytes || !IsLiveDirectory(parentInodeId) {
            let _ = SipAbi.CapRevoke(srcVmoGrant, 1UL)
            return SipServiceProtocol.RpcErrInvalid
        }

        let mapBytes = (byteLen + 4095UL) & 0xFFFFFFFFFFFFF000UL
        let blocksNeeded = uint32(mapBytes >> 12)
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, srcVmoGrant, ClientScratchBase, 0UL, mapBytes, SipAbi.ProtRead, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(srcVmoGrant, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }

        let contentHash = SipServiceProtocol.ComputeFnv1a64(ClientScratchBase, byteLen)
        let existingId = FindChildInode(parentInodeId, name0, name1)
        var targetId = existingId
        if targetId != 0U {
            let existingAddr = GetInodeAddr(targetId)
            if SipAbi.ReadU32(existingAddr + 0x04UL) != KindFile {
                let _ = SipAbi.VmoUnmap(0UL, srcVmoGrant, ClientScratchBase, 0UL, mapBytes)
                let _ = SipAbi.CapRevoke(srcVmoGrant, 1UL)
                return SipServiceProtocol.RpcErrExists
            }
            InvalidateCachedInode(targetId)
            let oldStart = SipAbi.ReadU32(existingAddr + 0x18UL)
            let oldCount = SipAbi.ReadU32(existingAddr + 0x1CUL)
            if oldStart >= DataStartBlock4K && oldCount > 0U {
                FreeBlockExtent(oldStart, oldCount)
            }
        } else {
            targetId = AllocateFreeInode()
            if targetId == 0U {
                let _ = SipAbi.VmoUnmap(0UL, srcVmoGrant, ClientScratchBase, 0UL, mapBytes)
                let _ = SipAbi.CapRevoke(srcVmoGrant, 1UL)
                return SipServiceProtocol.RpcErrNoSpace
            }
        }

        let startBlock = AllocateBlockExtent(blocksNeeded)
        if startBlock == 0U {
            let _ = SipAbi.VmoUnmap(0UL, srcVmoGrant, ClientScratchBase, 0UL, mapBytes)
            let _ = SipAbi.CapRevoke(srcVmoGrant, 1UL)
            return SipServiceProtocol.RpcErrNoSpace
        }

        var doneBlocks uint32 = 0U
        var writeOk = true
        while doneBlocks < blocksNeeded {
            let rem = blocksNeeded - doneBlocks
            let chunk = if rem > 8U {
                8U
            } else {
                rem
            }
            let chunkBytes = uint64(chunk) * 4096UL
            let srcOff = uint64(doneBlocks) * 4096UL
            SipAbi.MemCopy(DmaStagingBase + 0x8000UL, ClientScratchBase + srcOff, chunkBytes)
            SipAbi.MemoryFence()
            if !WriteBlocks4K(8UL, startBlock + doneBlocks, chunk) {
                writeOk = false
                break
            }
            doneBlocks = doneBlocks + chunk
        }

        let _ = SipAbi.VmoUnmap(0UL, srcVmoGrant, ClientScratchBase, 0UL, mapBytes)
        let _ = SipAbi.CapRevoke(srcVmoGrant, 1UL)

        if !writeOk {
            FreeBlockExtent(startBlock, blocksNeeded)
            return SipServiceProtocol.RpcErrIo
        }

        WriteInodeRecord(
            targetId,
            KindFile,
            parentInodeId,
            nameLen,
            byteLen,
            startBlock,
            blocksNeeded,
            contentHash,
            name0,
            name1
        )
        if !CommitMetadataAtomic() {
            FreeBlockExtent(startBlock, blocksNeeded)
            return SipServiceProtocol.RpcErrIo
        }

        outInodeId = uint64(targetId)
        outGeneration = _generation
        outHash = contentHash
        return SipServiceProtocol.RpcOk
    }

    /// Deletes a regular file under <paramref name="parentInodeId"/>, frees its data block extent, invalidates its cache VMO, and commits A/B metadata.
    /// @param parentInodeId One-based parent directory inode identifier.
    /// @param name0 First 8-byte inline ASCII filename chunk.
    /// @param name1 Second 8-byte inline ASCII filename chunk.
    /// @param outInodeId Receives the deleted file inode identifier.
    /// @param outGeneration Receives the committed superblock generation.
    /// @returns RpcOk on success, or an explicit negative RPC error code.
    public func UnlinkFile(
        parentInodeId uint32,
        name0 uint64,
        name1 uint64,
        out outInodeId uint64,
        out outGeneration uint64
    ) int32 {
        outInodeId = 0UL
        outGeneration = _generation

        let nameLen = SipServiceProtocol.MeasureInlineName16(name0, name1)
        if nameLen == 0U || !IsLiveDirectory(parentInodeId) {
            return SipServiceProtocol.RpcErrInvalid
        }
        let fileId = FindChildInode(parentInodeId, name0, name1)
        if fileId == 0U || fileId > uint32(MaxInodes) {
            return SipServiceProtocol.RpcErrNotFound
        }
        let addr = GetInodeAddr(fileId)
        if SipAbi.ReadU32(addr + 0x04UL) != KindFile {
            return SipServiceProtocol.RpcErrNotFound
        }

        InvalidateCachedInode(fileId)
        let oldStart = SipAbi.ReadU32(addr + 0x18UL)
        let oldCount = SipAbi.ReadU32(addr + 0x1CUL)
        if oldStart >= DataStartBlock4K && oldCount > 0U {
            FreeBlockExtent(oldStart, oldCount)
        }
        WriteInodeRecord(fileId, KindFree, 0U, 0U, 0UL, 0U, 0U, 0UL, 0UL, 0UL)
        if !CommitMetadataAtomic() {
            return SipServiceProtocol.RpcErrIo
        }

        outInodeId = uint64(fileId)
        outGeneration = _generation
        return SipServiceProtocol.RpcOk
    }

    /// Opens a file by inode or (parent, name) and derives a zero-copy attenuated read-only VMO capability from the inode page cache.
    /// @param parentOrInode Parent directory inode when <paramref name="name0"/> is non-zero, or direct file inode identifier when zero.
    /// @param name0 First 8-byte inline ASCII filename chunk, or 0 for direct inode lookup.
    /// @param name1 Second 8-byte inline ASCII filename chunk.
    /// @param outRoGrant Receives the attenuated read-only VMO handle (Read, Map, Grant, Transfer without Write).
    /// @param outInodeId Receives the opened file inode identifier.
    /// @param outByteLen Receives the exact file byte length.
    /// @param outHash Receives the verified 64-bit FNV-1a content digest.
    /// @returns RpcOk on success, or an explicit negative RPC error code.
    public func OpenFileReadOnlyVmo(
        parentOrInode uint32,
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

        let fileId = if name0 != 0UL {
            FindChildInode(parentOrInode, name0, name1)
        } else {
            parentOrInode
        }
        if fileId == 0U || fileId > uint32(MaxInodes) {
            return SipServiceProtocol.RpcErrNotFound
        }

        let addr = GetInodeAddr(fileId)
        if SipAbi.ReadU32(addr + 0x04UL) != KindFile {
            return SipServiceProtocol.RpcErrNotFound
        }
        let byteLen = SipAbi.ReadU64(addr + 0x10UL)
        let startBlock = SipAbi.ReadU32(addr + 0x18UL)
        let allocBlocks = SipAbi.ReadU32(addr + 0x1CUL)
        let expectedHash = SipAbi.ReadU64(addr + 0x20UL)
        if byteLen == 0UL || byteLen > MaxFileBytes || allocBlocks == 0U || startBlock < DataStartBlock4K {
            return SipServiceProtocol.RpcErrIo
        }

        let cacheIdx = int32(fileId - 1U)
        if _cacheVmo[cacheIdx] == 0UL {
            let mapBytes = uint64(allocBlocks) * 4096UL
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
                return SipServiceProtocol.RpcErrNoSpace
            }

            var doneBlocks uint32 = 0U
            var readOk = true
            while doneBlocks < allocBlocks {
                let rem = allocBlocks - doneBlocks
                let chunk = if rem > 8U {
                    8U
                } else {
                    rem
                }
                if !ReadBlocks4K(8UL, startBlock + doneBlocks, chunk) {
                    readOk = false
                    break
                }
                let chunkBytes = uint64(chunk) * 4096UL
                let dstOff = uint64(doneBlocks) * 4096UL
                SipAbi.MemCopy(ClientScratchBase + dstOff, DmaStagingBase + 0x8000UL, chunkBytes)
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
                return SipServiceProtocol.RpcErrIo
            }
            _cacheVmo[cacheIdx] = rootVmo
        }

        let roRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsGrant | SipAbi.RightsTransfer
        if SipAbi.VmoGrant(_cacheVmo[cacheIdx], roRights, out outRoGrant) != 0L {
            return SipServiceProtocol.RpcErrNoSpace
        }

        outInodeId = uint64(fileId)
        outByteLen = byteLen
        outHash = expectedHash
        return SipServiceProtocol.RpcOk
    }

    /// Writes 64-byte typed directory entry records for <paramref name="dirInodeId"/> into a caller-transferred output VMO grant.
    /// @param dirInodeId One-based directory inode identifier (1 for root).
    /// @param outVmoGrant Caller-transferred 4 KiB writable output VMO grant.
    /// @param outCount Receives the number of 64-byte entry records written.
    /// @returns RpcOk on success, or an explicit negative RPC error code.
    public func ListDirectory(dirInodeId uint32, outVmoGrant uint64, out outCount uint64) int32 {
        outCount = 0UL
        if !IsLiveDirectory(dirInodeId) {
            let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
            return SipServiceProtocol.RpcErrNotFound
        }

        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, outVmoGrant, ClientScratchBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }

        SipAbi.MemZero(ClientScratchBase, 4096UL)
        var count uint64 = 0UL
        var id uint32 = 1U
        while id <= uint32(MaxInodes) {
            let addr = GetInodeAddr(id)
            let kind = SipAbi.ReadU32(addr + 0x04UL)
            let parent = SipAbi.ReadU32(addr + 0x08UL)
            if kind != KindFree && parent == dirInodeId && id != dirInodeId && count < 64UL {
                let dst = ClientScratchBase + (count * 64UL)
                SipAbi.WriteU32(dst + 0x00UL, id)
                SipAbi.WriteU32(dst + 0x04UL, kind)
                SipAbi.WriteU32(dst + 0x08UL, parent)
                SipAbi.WriteU32(dst + 0x0CUL, SipAbi.ReadU32(addr + 0x0CUL))
                SipAbi.WriteU64(dst + 0x10UL, SipAbi.ReadU64(addr + 0x10UL))
                SipAbi.WriteU32(dst + 0x18UL, SipAbi.ReadU32(addr + 0x1CUL))
                SipAbi.WriteU32(dst + 0x1CUL, 0U)
                SipAbi.WriteU64(dst + 0x20UL, SipAbi.ReadU64(addr + 0x20UL))
                SipAbi.WriteU64(dst + 0x28UL, SipAbi.ReadU64(addr + 0x28UL))
                SipAbi.WriteU64(dst + 0x30UL, SipAbi.ReadU64(addr + 0x30UL))
                SipAbi.WriteU64(dst + 0x38UL, 0UL)
                count = count + 1UL
            }
            id = id + 1U
        }
        SipAbi.MemoryFence()

        let _ = SipAbi.VmoUnmap(0UL, outVmoGrant, ClientScratchBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
        outCount = count
        return SipServiceProtocol.RpcOk
    }

    /// Closes all cached read-only page VMOs, disconnects BLK.NVME cleanly, and destroys the DMA staging VMO.
    public func Shutdown() void {
        InvalidateAllCaches()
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
        if _dmaVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _dmaVmo, DmaStagingBase, 0UL, 65536UL)
            let _ = SipAbi.CapRevoke(_dmaVmo, 1UL)
            _dmaVmo = 0UL
        }
    }

    /// Reads Superblocks A and B from disk, mounts the highest valid generation, or formats a fresh volume when <paramref name="allowFormat"/> is true.
    /// @param allowFormat True to initialize an empty BasaltFS v1 volume if neither superblock is valid.
    /// @returns True when volume metadata is loaded cleanly into DmaStagingBase pages 0..7.
    private func MountOrFormatInternal(allowFormat bool) bool {
        if !ReadBlocks4K(0UL, 0U, 2U) {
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
            let activeSb = if validB && genB > genA {
                DmaStagingBase + 0x1000UL
            } else {
                DmaStagingBase + 0x0000UL
            }
            _generation = SipAbi.ReadU64(activeSb + 0x08UL)
            _totalBlocks4K = SipAbi.ReadU32(activeSb + 0x10UL)
            _nextFreeBlock4K = SipAbi.ReadU32(activeSb + 0x1CUL)
            return ReadBlocks4K(2UL, 2U, 6U)
        }

        if !allowFormat {
            return false
        }

        SipAbi.MemZero(DmaStagingBase, 32768UL)
        _generation = 0UL
        _nextFreeBlock4K = DataStartBlock4K
        var metaBlk uint32 = 0U
        while metaBlk < DataStartBlock4K {
            SetBlockBit(metaBlk, true)
            metaBlk = metaBlk + 1U
        }
        WriteInodeRecord(1U, KindDirectory, 1U, 1U, 0UL, 0U, 0U, 0UL, 0x2FUL, 0UL)
        return CommitMetadataAtomic()
    }

    /// Writes the inode table and bitmap blocks (2..7) to NVMe, then atomically commits the inactive A/B superblock slot.
    /// @returns True when all metadata blocks and the new superblock generation persisted cleanly.
    private func CommitMetadataAtomic() bool {
        if !WriteBlocks4K(2UL, 2U, 6U) {
            return false
        }
        let nextGen = _generation + 1UL
        let targetBlock = uint32(nextGen & 1UL)
        let sbVaddr = DmaStagingBase + (uint64(targetBlock) * 4096UL)
        SipAbi.MemZero(sbVaddr, 4096UL)
        SipAbi.WriteU64(sbVaddr + 0x00UL, SuperblockMagic)
        SipAbi.WriteU64(sbVaddr + 0x08UL, nextGen)
        SipAbi.WriteU32(sbVaddr + 0x10UL, _totalBlocks4K)
        SipAbi.WriteU32(sbVaddr + 0x14UL, uint32(MaxInodes))
        SipAbi.WriteU32(sbVaddr + 0x18UL, DataStartBlock4K)
        SipAbi.WriteU32(sbVaddr + 0x1CUL, _nextFreeBlock4K)
        let checksum = SipServiceProtocol.ComputeFnv1a64(sbVaddr, 4088UL)
        SipAbi.WriteU64(sbVaddr + 0xFF8UL, checksum)
        SipAbi.MemoryFence()
        if !WriteBlocks4K(uint64(targetBlock), targetBlock, 1U) {
            return false
        }
        if !FlushDisk() {
            return false
        }
        _generation = nextGen
        return true
    }

    /// Validates magic, generation, geometry, and 64-bit FNV-1a checksum of a 4 KiB superblock page.
    /// @param sbVaddr Virtual base address of the 4 KiB superblock page.
    /// @returns True when the superblock is valid.
    private func IsValidSuperblock(sbVaddr uint64) bool {
        if SipAbi.ReadU64(sbVaddr + 0x00UL) != SuperblockMagic {
            return false
        }
        let gen = SipAbi.ReadU64(sbVaddr + 0x08UL)
        let total = SipAbi.ReadU32(sbVaddr + 0x10UL)
        let stored = SipAbi.ReadU64(sbVaddr + 0xFF8UL)
        if gen == 0UL || total < 16U {
            return false
        }
        return SipServiceProtocol.ComputeFnv1a64(sbVaddr, 4088UL) == stored
    }

    /// Connects to BLK.NVME through the Supervisor capability directory using a client-owned session ring and registers the 64 KiB DMA staging VMO.
    /// @returns True when connected, geometry queried, and DMA staging VMO bound.
    private func ConnectBlockService() bool {
        var attempt int32 = 0
        while attempt < 32 {
            DisconnectBlockSession()

            var ringVmo uint64 = 0UL
            var mapped uint64 = 0UL
            var clientEp uint64 = 0UL
            var serverEp uint64 = 0UL
            var serverRingGrant uint64 = 0UL
            let ringRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
            if SipAbi.VmoCreate(4096UL, out ringVmo) != 0L || SipAbi.VmoMap(
                0UL,
                ringVmo,
                BlkRingBase,
                0UL,
                4096UL,
                SipAbi.ProtReadWrite,
                out mapped
            ) != 0L ||
                SipAbi.ChannelCreate(ringVmo, 16UL, out clientEp, out serverEp) != 0L || SipAbi.VmoGrant(
                ringVmo,
                ringRights,
                out serverRingGrant
            ) != 0L {
                if serverEp != 0UL {
                    let _ = SipAbi.CapRevoke(serverEp, 0UL)
                }
                if clientEp != 0UL {
                    let _ = SipAbi.CapRevoke(clientEp, 0UL)
                }
                if ringVmo != 0UL {
                    let _ = SipAbi.VmoUnmap(0UL, ringVmo, BlkRingBase, 0UL, 4096UL)
                    let _ = SipAbi.CapRevoke(ringVmo, 1UL)
                }
                return false
            }

            SipServiceProtocol.InitSessionRing(BlkRingBase, 1U)
            if !SipServiceProtocol.SendHandleBlocking(_dirEp, serverEp) || !SipServiceProtocol.SendHandleBlocking(
                _dirEp,
                serverRingGrant
            ) {
                let _ = SipAbi.CapRevoke(clientEp, 0UL)
                let _ = SipAbi.VmoUnmap(0UL, ringVmo, BlkRingBase, 0UL, 4096UL)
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
                SipServiceProtocol.ServiceTagBlockNvme,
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
                let _ = SipAbi.VmoUnmap(0UL, ringVmo, BlkRingBase, 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(ringVmo, 1UL)
                let _ = SipAbi.ThreadYield()
                attempt = attempt + 1
                continue
            }

            _blkEp = clientEp
            _blkRingVmo = ringVmo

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
            if geoSt != SipServiceProtocol.RpcOk || r0 < 128UL {
                let _ = SipAbi.ThreadYield()
                attempt = attempt + 1
                continue
            }
            _totalBlocks4K = uint32(r0 >> 3)

            var dmaGrant uint64 = 0UL
            if SipAbi.VmoGrant(_dmaVmo, ringRights, out dmaGrant) != 0L || !SipServiceProtocol.SendHandleBlocking(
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
                65536UL,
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

    /// Closes the active BLK.NVME client endpoint and destroys its client-owned 4 KiB session ring VMO.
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

    /// Reads <paramref name="blockCount"/> 4 KiB blocks from disk into <see cref="DmaStagingBase"/> page <paramref name="stagingPage"/> with automatic reconnect on NVMe driver respawn.
    /// @param stagingPage Starting 4 KiB page index inside the 64 KiB DMA staging VMO.
    /// @param startBlock4K Starting 4 KiB filesystem block index on disk.
    /// @param blockCount Number of contiguous 4 KiB blocks to read.
    /// @returns True when the zero-copy NVMe read succeeded.
    private func ReadBlocks4K(stagingPage uint64, startBlock4K uint32, blockCount uint32) bool ->
    ExecuteBlockIoWithRetry(SipServiceProtocol.BlkOpReadBlocks, stagingPage, startBlock4K, blockCount)

    /// Writes <paramref name="blockCount"/> 4 KiB blocks from <see cref="DmaStagingBase"/> page <paramref name="stagingPage"/> to disk with automatic reconnect on NVMe driver respawn.
    /// @param stagingPage Starting 4 KiB page index inside the 64 KiB DMA staging VMO.
    /// @param startBlock4K Starting 4 KiB filesystem block index on disk.
    /// @param blockCount Number of contiguous 4 KiB blocks to write.
    /// @returns True when the zero-copy NVMe write succeeded.
    private func WriteBlocks4K(stagingPage uint64, startBlock4K uint32, blockCount uint32) bool ->
    ExecuteBlockIoWithRetry(SipServiceProtocol.BlkOpWriteBlocks, stagingPage, startBlock4K, blockCount)

    /// Executes one NVMe block read or write over BLK.NVME, transparently reconnecting if the driver faulted and was respawned.
    /// @param opCode BlkOpReadBlocks or BlkOpWriteBlocks.
    /// @param stagingPage Starting 4 KiB page index inside the registered DMA VMO.
    /// @param startBlock4K Starting 4 KiB filesystem block index on disk.
    /// @param blockCount Number of 4 KiB blocks to transfer.
    /// @returns True when the block operation completed with RpcOk.
    private func ExecuteBlockIoWithRetry(
        opCode uint32,
        stagingPage uint64,
        startBlock4K uint32,
        blockCount uint32
    ) bool {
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
                uint64(startBlock4K) * 8UL,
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

    /// Issues BlkOpFlush over BLK.NVME with automatic reconnect on driver respawn.
    /// @returns True when flush completed cleanly.
    private func FlushDisk() bool {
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

    /// Invalidates and destroys every cached root file VMO in <see cref="_cacheVmo"/>.
    private func InvalidateAllCaches() void {
        var i int32 = 0
        while i < MaxInodes {
            if _cacheVmo[i] != 0UL {
                let _ = SipAbi.CapRevoke(_cacheVmo[i], 1UL)
                _cacheVmo[i] = 0UL
            }
            i = i + 1
        }
    }

    /// Invalidates and destroys the cached root file VMO for one inode.
    /// @param inodeId One-based inode identifier.
    private func InvalidateCachedInode(inodeId uint32) void {
        if inodeId >= 1U && inodeId <= uint32(MaxInodes) {
            let idx = int32(inodeId - 1U)
            if _cacheVmo[idx] != 0UL {
                let _ = SipAbi.CapRevoke(_cacheVmo[idx], 1UL)
                _cacheVmo[idx] = 0UL
            }
        }
    }

    /// Returns the virtual address of inode <paramref name="inodeId"/> inside the cached inode table.
    /// @param inodeId One-based inode identifier (1..64).
    /// @returns Virtual address of the 256-byte inode slot.
    private func GetInodeAddr(inodeId uint32) uint64 -> DmaStagingBase + 0x2000UL + (uint64(inodeId - 1U) * 256UL)

    /// Writes all fields of one 256-byte BasaltFS v1 inode record.
    /// @param inodeId One-based inode identifier.
    /// @param kind Inode kind (Free, Directory, File).
    /// @param parentId Parent directory inode identifier.
    /// @param nameLen ASCII filename byte length.
    /// @param byteLen File payload length in bytes.
    /// @param startBlk Starting 4 KiB data block index.
    /// @param allocBlks Count of allocated 4 KiB blocks.
    /// @param hash64 64-bit FNV-1a digest of file bytes.
    /// @param name0 First 8-byte inline ASCII name chunk.
    /// @param name1 Second 8-byte inline ASCII name chunk.
    private func WriteInodeRecord(
        inodeId uint32,
        kind uint32,
        parentId uint32,
        nameLen uint32,
        byteLen uint64,
        startBlk uint32,
        allocBlks uint32,
        hash64 uint64,
        name0 uint64,
        name1 uint64
    ) void {
        let addr = GetInodeAddr(inodeId)
        SipAbi.MemZero(addr, 256UL)
        SipAbi.WriteU32(addr + 0x00UL, inodeId)
        SipAbi.WriteU32(addr + 0x04UL, kind)
        SipAbi.WriteU32(addr + 0x08UL, parentId)
        SipAbi.WriteU32(addr + 0x0CUL, nameLen)
        SipAbi.WriteU64(addr + 0x10UL, byteLen)
        SipAbi.WriteU32(addr + 0x18UL, startBlk)
        SipAbi.WriteU32(addr + 0x1CUL, allocBlks)
        SipAbi.WriteU64(addr + 0x20UL, hash64)
        SipAbi.WriteU64(addr + 0x28UL, name0)
        SipAbi.WriteU64(addr + 0x30UL, name1)
    }

    /// Checks whether <paramref name="inodeId"/> refers to an active directory inode.
    /// @param inodeId One-based inode identifier.
    /// @returns True when the inode is an active directory.
    private func IsLiveDirectory(inodeId uint32) bool {
        if inodeId == 0U || inodeId > uint32(MaxInodes) {
            return false
        }
        return SipAbi.ReadU32(GetInodeAddr(inodeId) + 0x04UL) == KindDirectory
    }

    /// Locates an active child inode inside <paramref name="parentInodeId"/> matching (<paramref name="name0"/>, <paramref name="name1"/>).
    /// @param parentInodeId Parent directory inode identifier.
    /// @param name0 First 8-byte inline ASCII name chunk.
    /// @param name1 Second 8-byte inline ASCII name chunk.
    /// @returns Matching one-based inode identifier, or 0 if absent.
    private func FindChildInode(parentInodeId uint32, name0 uint64, name1 uint64) uint32 {
        var id uint32 = 1U
        while id <= uint32(MaxInodes) {
            let addr = GetInodeAddr(id)
            if SipAbi.ReadU32(addr + 0x04UL) != KindFree && SipAbi.ReadU32(addr + 0x08UL) == parentInodeId &&
                SipAbi.ReadU64(addr + 0x28UL) == name0 && SipAbi.ReadU64(addr + 0x30UL) == name1 {
                return id
            }
            id = id + 1U
        }
        return 0U
    }

    /// Allocates the lowest unused inode slot (2..64).
    /// @returns Allocated one-based inode identifier, or 0 if full.
    private func AllocateFreeInode() uint32 {
        var id uint32 = 2U
        while id <= uint32(MaxInodes) {
            if SipAbi.ReadU32(GetInodeAddr(id) + 0x04UL) == KindFree {
                return id
            }
            id = id + 1U
        }
        return 0U
    }

    /// Allocates <paramref name="count"/> contiguous free 4 KiB data blocks in the on-disk allocation bitmap.
    /// @param count Number of contiguous 4 KiB blocks required.
    /// @returns Starting 4 KiB block index, or 0 if insufficient contiguous space exists.
    private func AllocateBlockExtent(count uint32) uint32 {
        if count == 0U || _totalBlocks4K <= DataStartBlock4K {
            return 0U
        }
        var runStart = DataStartBlock4K
        var runLen uint32 = 0U
        var blk = DataStartBlock4K
        while blk < _totalBlocks4K {
            if !GetBlockBit(blk) {
                if runLen == 0U {
                    runStart = blk
                }
                runLen = runLen + 1U
                if runLen == count {
                    var i uint32 = 0U
                    while i < count {
                        SetBlockBit(runStart + i, true)
                        i = i + 1U
                    }
                    _nextFreeBlock4K = runStart + count
                    return runStart
                }
            } else {
                runLen = 0U
            }
            blk = blk + 1U
        }
        return 0U
    }

    /// Marks <paramref name="count"/> contiguous 4 KiB blocks starting at <paramref name="startBlk"/> free in the allocation bitmap.
    /// @param startBlk First 4 KiB block index to free.
    /// @param count Number of blocks to clear.
    private func FreeBlockExtent(startBlk uint32, count uint32) void {
        var i uint32 = 0U
        while i < count {
            SetBlockBit(startBlk + i, false)
            i = i + 1U
        }
    }

    /// Reads one bit from the 8 KiB on-disk block allocation bitmap.
    /// @param blk Zero-based 4 KiB block index.
    /// @returns True when the block is marked allocated.
    private func GetBlockBit(blk uint32) bool {
        if blk >= 65536U {
            return true
        }
        let byteOff = uint64(blk >> 3)
        let bitMask = uint8(1U << int32(blk & 7U))
        return (SipAbi.ReadU8(DmaStagingBase + 0x6000UL + byteOff) & bitMask) != 0U
    }

    /// Updates one bit in the 8 KiB on-disk block allocation bitmap.
    /// @param blk Zero-based 4 KiB block index.
    /// @param allocated True to mark allocated, false to mark free.
    private func SetBlockBit(blk uint32, allocated bool) void {
        if blk >= 65536U {
            return
        }
        let addr = DmaStagingBase + 0x6000UL + uint64(blk >> 3)
        let bitMask = uint8(1U << int32(blk & 7U))
        let cur = SipAbi.ReadU8(addr)
        let next = if allocated {
            cur | bitMask
        } else {
            cur & uint8(0xFFU ^ uint32(bitMask))
        }
        SipAbi.WriteU8(addr, next)
    }

    /// Counts all allocated 4 KiB blocks recorded in the allocation bitmap.
    /// @returns Number of allocated 4 KiB blocks.
    private func CountAllocatedBlocks() uint64 {
        var count uint64 = 0UL
        var blk uint32 = 0U
        while blk < _totalBlocks4K {
            if GetBlockBit(blk) {
                count = count + 1UL
            }
            blk = blk + 1U
        }
        return count
    }

    /// Counts all live directory and file inodes in the inode table.
    /// @returns Number of active inodes.
    private func CountLiveInodes() uint64 {
        var count uint64 = 0UL
        var id uint32 = 1U
        while id <= uint32(MaxInodes) {
            if SipAbi.ReadU32(GetInodeAddr(id) + 0x04UL) != KindFree {
                count = count + 1UL
            }
            id = id + 1U
        }
        return count
    }

    /// Returns the next monotonic client RPC correlation identifier.
    /// @returns Non-zero 64-bit correlation identifier.
    private func NextReqId() uint64 {
        let id = _nextReqId
        _nextReqId = _nextReqId + 1UL
        return id
    }
}
