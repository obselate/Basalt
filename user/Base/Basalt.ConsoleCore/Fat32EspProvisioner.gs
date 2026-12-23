package Basalt.ConsoleCore

import Basalt.Sip.Common

/// Pure-G# non-destructive GPT partition provisioner and FAT32 EFI System Partition reader/writer operating over an admin BLK.* session.
public class Fat32EspProvisioner {
    /// Virtual base address of the 512 KB DMA staging VMO registered with the target block driver.
    public const DmaStagingBase uint64 = 0x0000008012100000UL

    /// Total byte size of the DMA staging VMO (512 KB = 128 pages = 1,024 sectors).
    public const DmaStagingBytes uint64 = 524288UL

    /// Byte offset inside DmaStagingBase reserved for raw sector and GPT transfers (0..128 KB).
    private const WorkBufOff uint64 = 0x00000UL

    /// Byte offset inside DmaStagingBase reserved for FAT sector read/modify/write cache (128 KB..132 KB).
    private const FatCacheOff uint64 = 0x20000UL

    /// Byte offset inside DmaStagingBase reserved for directory cluster manipulation (132 KB..164 KB).
    private const DirBufOff uint64 = 0x21000UL

    /// Byte offset inside DmaStagingBase reserved for bulk file payload transfers (192 KB..448 KB = 256 KB).
    private const FileChunkOff uint64 = 0x30000UL

    /// Maximum bytes transferred per bulk file cluster batch (256 KB = 512 sectors).
    private const FileChunkMaxBytes uint64 = 262144UL

    /// FAT32 end-of-cluster-chain marker.
    private const FatEoc uint32 = 0x0FFFFFFFU

    /// Deterministic DOS calendar date representing 2026-01-01.
    private const FixedDosDate uint16 = 0x5C21U

    /// Provisioner error code indicating no error.
    public const ErrNone uint32 = 0U

    /// Provisioner error code indicating an unreadable disk or unsupported logical sector size.
    public const ErrIoOrUnreadable uint32 = 1U

    /// Provisioner error code indicating an MBR partition table that requires explicit erase confirmation.
    public const ErrMbr uint32 = 2U

    /// Provisioner error code indicating a damaged or unsupported GPT layout.
    public const ErrGptBad uint32 = 3U

    /// Provisioner error code indicating non-zero unpartitioned data on disk.
    public const ErrData uint32 = 4U

    /// Provisioner error code indicating insufficient contiguous free space or GPT slots.
    public const ErrNoSpace uint32 = 5U

    /// Provisioner error code indicating an existing EFI System Partition is not mountable FAT32.
    public const ErrEspNotFat32 uint32 = 6U

    /// Provisioner error code indicating a failure after disk writes began.
    public const ErrWriteAfterStart uint32 = 7U

    /// Provisioner error code indicating an existing .OLD backup loader points at different clusters.
    public const ErrBackupConflict uint32 = 8U

    /// Fallback loader outcome indicating a fresh fallback loader was written where none existed.
    public const FallbackWritten uint32 = 0U

    /// Fallback loader outcome indicating an existing Basalt fallback loader was replaced.
    public const FallbackReplaced uint32 = 1U

    /// Fallback loader outcome indicating a foreign fallback loader was preserved as .OLD before installing ours.
    public const FallbackSavedBackup uint32 = 2U

    /// Active admin block channel endpoint handle.
    private let _blkEp uint64

    /// Mapped 4 KB block session ring virtual base address.
    private let _blkRing uint64

    /// Registered DMA buffer slot index on the target block service.
    private let _bufSlot uint64

    /// Monotonic RPC correlation counter for block requests.
    private var _reqId uint64

    /// Total physical 512-byte sectors on the target disk.
    public var TotalSectors uint64

    /// Number of protected pre-existing foreign GPT partitions detected on the disk.
    public var ForeignPartCount uint32

    /// 1-based GPT partition number of the active EFI System Partition.
    public var EspPartNumber uint32

    /// Starting 512-byte LBA of the active EFI System Partition.
    public var EspFirstLba uint64

    /// Sector count of the active EFI System Partition.
    public var EspSectorCount uint64

    /// 16-byte UniquePartitionGUID of the active EFI System Partition.
    public let EspUniqueGuid[]uint8

    /// Starting 512-byte LBA of the BasaltFS partition, or 0 if not yet provisioned.
    public var BasaltFirstLba uint64

    /// Sector count of the BasaltFS partition, or 0 if not yet provisioned.
    public var BasaltSectorCount uint64

    /// Largest contiguous 1 MB-aligned unallocated LBA gap size in sectors.
    public var FreeGapSectors uint64

    /// True when the disk already contains a valid GPT header.
    public var HasValidGpt bool

    /// True when the ESP was newly created and formatted during this provision run.
    public var FormattedFreshEsp bool

    /// True when the BasaltFS partition was newly created during this provision run.
    public var CreatedFreshBasalt bool

    /// True when the driver classified the disk as completely blank and total size is at least 128 MB.
    public var IsBlankDisk bool

    /// Driver-reported disk layout state (SipServiceProtocol.DiskLayout*).
    public var DriverLayoutState uint32

    /// Structured failure reason code from the last failed inspect or provision call.
    public var LastErrorReason uint32

    /// Contiguous space required in MB when <see cref="LastErrorReason"/> is <see cref="ErrNoSpace"/>.
    public var NeededMb uint64

    /// Largest available contiguous gap in MB when <see cref="LastErrorReason"/> is <see cref="ErrNoSpace"/>.
    public var AvailableMb uint64

    /// FAT32 BPB sectors per cluster.
    private var _secPerClus uint32

    /// FAT32 BPB reserved sector count before FAT1.
    private var _rsvdSecCnt uint32

    /// FAT32 BPB FAT copy count (typically 2).
    private var _numFats uint32

    /// FAT32 BPB sectors per FAT copy.
    private var _fatSz32 uint32

    /// FAT32 BPB root directory starting cluster.
    private var _rootClus uint32

    /// Starting sector offset (relative to EspFirstLba) of cluster 2 data region.
    private var _dataStartSec uint64

    /// Total addressable data clusters in the mounted FAT32 ESP.
    private var _totalClusters uint32

    /// Next free cluster search cursor.
    private var _nextFreeHint uint32

    /// Cached FAT sector index (relative to FAT1 start), or 0xFFFFFFFF if unloaded.
    private var _fatCacheSec uint32

    /// True when the cached FAT sector has dirty modifications pending write-back to FAT1 and FAT2.
    private var _fatCacheDirty bool

    /// Precomputed 256-entry IEEE CRC-32 lookup table.
    private let _crcTable[]uint32

    /// Initializes a non-destructive GPT and FAT32 ESP provisioner over an already connected admin block session.
    /// @param blkEp Admin block channel endpoint handle.
    /// @param blkRing Mapped 4 KB block session ring virtual base address.
    /// @param bufSlot Registered 512 KB DMA buffer slot index mapped at <see cref="DmaStagingBase"/>.
    /// @param totalSectors Total physical 512-byte sectors reported by BlkOpQueryDiskLayout.
    /// @param driverLayoutState Driver-classified disk layout state (SipServiceProtocol.DiskLayout*).
    /// @param startReqId Initial RPC correlation identifier.
    public init(
        blkEp uint64,
        blkRing uint64,
        bufSlot uint64,
        totalSectors uint64,
        driverLayoutState uint32,
        startReqId uint64
    ) {
        _blkEp = blkEp
        _blkRing = blkRing
        _bufSlot = bufSlot
        TotalSectors = totalSectors
        DriverLayoutState = driverLayoutState
        _reqId = startReqId
        ForeignPartCount = 0U
        EspPartNumber = 0U
        EspFirstLba = 0UL
        EspSectorCount = 0UL
        EspUniqueGuid = [16]uint8{}
        BasaltFirstLba = 0UL
        BasaltSectorCount = 0UL
        FreeGapSectors = 0UL
        HasValidGpt = false
        FormattedFreshEsp = false
        CreatedFreshBasalt = false
        IsBlankDisk = false
        LastErrorReason = ErrNone
        NeededMb = 0UL
        AvailableMb = 0UL
        _secPerClus = 1U
        _rsvdSecCnt = 32U
        _numFats = 2U
        _fatSz32 = 0U
        _rootClus = 2U
        _dataStartSec = 0UL
        _totalClusters = 0U
        _nextFreeHint = 2U
        _fatCacheSec = 0xFFFFFFFFU
        _fatCacheDirty = false
        _crcTable = [256]uint32{}
        InitCrc32Table()
    }

    /// Reads the target disk GPT read-only using the driver's layout classification to populate ESP, BasaltFS, foreign partition count, and free gap telemetry.
    /// @returns True when the disk is readable and raw LBA 0..33 was read cleanly.
    public func InspectDisk() bool {
        HasValidGpt = false
        IsBlankDisk = false
        ForeignPartCount = 0U
        EspPartNumber = 0U
        EspFirstLba = 0UL
        EspSectorCount = 0UL
        BasaltFirstLba = 0UL
        BasaltSectorCount = 0UL
        FreeGapSectors = 0UL
        LastErrorReason = ErrNone
        if DriverLayoutState == SipServiceProtocol.DiskLayoutUnreadable || TotalSectors < 131072UL {
            LastErrorReason = ErrIoOrUnreadable
            return false
        }
        if !ReadRawSectors(0UL, 34UL, WorkBufOff) {
            LastErrorReason = ErrIoOrUnreadable
            return false
        }

        IsBlankDisk = DriverLayoutState == SipServiceProtocol.DiskLayoutBlank && TotalSectors >= 262144UL
        if DriverLayoutState != SipServiceProtocol.DiskLayoutGpt {
            if DriverLayoutState == SipServiceProtocol.DiskLayoutBlank {
                FreeGapSectors = TotalSectors - 4096UL
            } else {
                FreeGapSectors = 0UL
            }
            return true
        }

        let hdrBase = DmaStagingBase + WorkBufOff + 512UL
        if SipAbi.ReadU64(hdrBase + 0UL) != SipServiceProtocol.GptHeaderMagic {
            FreeGapSectors = 0UL
            return true
        }
        let partLba = SipAbi.ReadU64(hdrBase + 72UL)
        let numEnt = SipAbi.ReadU32(hdrBase + 80UL)
        let entSize = SipAbi.ReadU32(hdrBase + 84UL)
        if partLba != 2UL || entSize != 128U || numEnt != 128U {
            FreeGapSectors = 0UL
            return true
        }

        HasValidGpt = true
        let entriesBase = DmaStagingBase + WorkBufOff + 1024UL
        let usedFirst = [128]uint64{}
        let usedLast = [128]uint64{}
        var usedCount int32 = 0

        var idx uint32 = 0U
        while idx < numEnt {
            let ent = entriesBase + (uint64(idx) * 128UL)
            let tLo = SipAbi.ReadU64(ent + 0UL)
            let tHi = SipAbi.ReadU64(ent + 8UL)
            let fLba = SipAbi.ReadU64(ent + 32UL)
            let lLba = SipAbi.ReadU64(ent + 40UL)
            if (tLo != 0UL || tHi != 0UL) && fLba >= 34UL && lLba >= fLba && lLba < TotalSectors {
                usedFirst[usedCount] = fLba
                usedLast[usedCount] = lLba
                usedCount = usedCount + 1
                if tLo == SipServiceProtocol.EspPartitionGuidLow && tHi == SipServiceProtocol.EspPartitionGuidHigh {
                    if EspPartNumber == 0U {
                        EspPartNumber = idx + 1U
                        EspFirstLba = fLba
                        EspSectorCount = (lLba - fLba) + 1UL
                        var g int32 = 0
                        while g < 16 {
                            EspUniqueGuid[g] = SipAbi.ReadU8(ent + 16UL + uint64(g))
                            g = g + 1
                        }
                    } else {
                        ForeignPartCount = ForeignPartCount + 1U
                    }
                } else if tLo == SipServiceProtocol.BasaltFsPartitionGuidLow &&
                    tHi == SipServiceProtocol
                    .BasaltFsPartitionGuidHigh {
                    if BasaltFirstLba == 0UL {
                        BasaltFirstLba = fLba
                        BasaltSectorCount = (lLba - fLba) + 1UL
                    } else {
                        ForeignPartCount = ForeignPartCount + 1U
                    }
                } else {
                    ForeignPartCount = ForeignPartCount + 1U
                }
            }
            idx = idx + 1U
        }

        var gapStart uint64 = 0UL
        var gapEnd uint64 = 0UL
        FindLargestFreeGap(usedFirst, usedLast, usedCount, TotalSectors - 34UL, out gapStart, out gapEnd)
        if gapEnd >= gapStart && gapStart > 0UL {
            FreeGapSectors = (gapEnd - gapStart) + 1UL
        }
        return true
    }

    /// Non-destructively provisions or reuses a GPT ESP and BasaltFS partition, rebinds the block driver, initializes a newly carved BasaltFS partition only, and mounts or formats the FAT32 ESP.
    /// @param eraseAuthorized True only when the admin explicitly authorized erasing a non-blank non-GPT disk via BlkOpAuthorizeErase.
    /// @returns True when GPT headers, FAT32 ESP, and BasaltFS partition bounds are ready for installation.
    public func EnsureGptAndMountEsp(eraseAuthorized bool) bool {
        LastErrorReason = ErrNone
        NeededMb = 0UL
        AvailableMb = 0UL
        FormattedFreshEsp = false
        CreatedFreshBasalt = false
        if !InspectDisk() {
            return false
        }
        let entriesBase = DmaStagingBase + WorkBufOff + 1024UL
        let mbrBase = DmaStagingBase + WorkBufOff
        let hdrBase = DmaStagingBase + WorkBufOff + 512UL
        let lastUsable = TotalSectors - 34UL
        var gptDirty = false

        if !HasValidGpt {
            if !eraseAuthorized && DriverLayoutState != SipServiceProtocol.DiskLayoutBlank {
                if DriverLayoutState == SipServiceProtocol.DiskLayoutMbr {
                    LastErrorReason = ErrMbr
                } else if DriverLayoutState == SipServiceProtocol.DiskLayoutGptBad {
                    LastErrorReason = ErrGptBad
                } else if DriverLayoutState == SipServiceProtocol.DiskLayoutData {
                    LastErrorReason = ErrData
                } else {
                    LastErrorReason = ErrIoOrUnreadable
                }
                return false
            }
            SipAbi.MemZero(DmaStagingBase + WorkBufOff, 34UL * 512UL)
            BuildProtectiveMbr(mbrBase, TotalSectors)
            HasValidGpt = true
            gptDirty = true
        }

        if EspPartNumber != 0U {
            if !MountExistingFat32Esp() {
                LastErrorReason = ErrEspNotFat32
                return false
            }
            if !ReadRawSectors(0UL, 34UL, WorkBufOff) {
                LastErrorReason = ErrIoOrUnreadable
                return false
            }
        }

        let usedFirst = [128]uint64{}
        let usedLast = [128]uint64{}
        var usedCount int32 = 0
        var i uint32 = 0U
        while i < 128U {
            let ent = entriesBase + (uint64(i) * 128UL)
            let tLo = SipAbi.ReadU64(ent + 0UL)
            let tHi = SipAbi.ReadU64(ent + 8UL)
            let fLba = SipAbi.ReadU64(ent + 32UL)
            let lLba = SipAbi.ReadU64(ent + 40UL)
            if (tLo != 0UL || tHi != 0UL) && fLba >= 34UL && lLba >= fLba && lLba < TotalSectors {
                usedFirst[usedCount] = fLba
                usedLast[usedCount] = lLba
                usedCount = usedCount + 1
            }
            i = i + 1U
        }

        let espSectors uint64 = 131072UL
        if EspPartNumber == 0U || BasaltFirstLba == 0UL {
            var gStart uint64 = 0UL
            var gEnd uint64 = 0UL
            FindLargestFreeGap(usedFirst, usedLast, usedCount, lastUsable, out gStart, out gEnd)
            let availSec = if gStart > 0UL && gEnd >= gStart {
                (gEnd - gStart) + 1UL
            } else {
                0UL
            }
            let minNeeded = if EspPartNumber == 0U && BasaltFirstLba == 0UL {
                espSectors + 32768UL
            } else if EspPartNumber == 0U {
                espSectors
            } else {
                32768UL
            }
            if availSec < minNeeded {
                LastErrorReason = ErrNoSpace
                NeededMb = minNeeded >> 11
                AvailableMb = availSec >> 11
                return false
            }
        }

        if EspPartNumber == 0U {
            var gStart uint64 = 0UL
            var gEnd uint64 = 0UL
            FindLargestFreeGap(usedFirst, usedLast, usedCount, lastUsable, out gStart, out gEnd)
            let minNeeded = if BasaltFirstLba == 0UL {
                espSectors + 32768UL
            } else {
                espSectors
            }
            if gStart == 0UL || gEnd < gStart || ((gEnd - gStart) + 1UL) < minNeeded {
                LastErrorReason = ErrNoSpace
                NeededMb = minNeeded >> 11
                AvailableMb = if gStart > 0UL && gEnd >= gStart {
                    ((gEnd - gStart) + 1UL) >> 11
                } else {
                    0UL
                }
                return false
            }
            let freeSlot = FindEmptyGptSlot(entriesBase)
            if freeSlot < 0 {
                LastErrorReason = ErrNoSpace
                NeededMb = minNeeded >> 11
                AvailableMb = 0UL
                return false
            }
            let eFirst = gStart
            let eLast = gStart + espSectors - 1UL
            WriteGptPartitionEntry(
                entriesBase + (uint64(freeSlot) * 128UL),
                SipServiceProtocol.EspPartitionGuidLow,
                SipServiceProtocol.EspPartitionGuidHigh,
                0x40000000B5A17002UL,
                0x020000175ABA0080UL,
                eFirst,
                eLast,
                "Basalt ESP"
            )
            EspPartNumber = uint32(freeSlot + 1)
            EspFirstLba = eFirst
            EspSectorCount = espSectors
            var g int32 = 0
            while g < 16 {
                EspUniqueGuid[g] = SipAbi.ReadU8(entriesBase + (uint64(freeSlot) * 128UL) + 16UL + uint64(g))
                g = g + 1
            }
            usedFirst[usedCount] = eFirst
            usedLast[usedCount] = eLast
            usedCount = usedCount + 1
            FormattedFreshEsp = true
            gptDirty = true
        }

        if BasaltFirstLba == 0UL {
            var gStart uint64 = 0UL
            var gEnd uint64 = 0UL
            FindLargestFreeGap(usedFirst, usedLast, usedCount, lastUsable, out gStart, out gEnd)
            if gStart == 0UL || gEnd < gStart {
                LastErrorReason = ErrNoSpace
                NeededMb = 16UL
                AvailableMb = 0UL
                return false
            }
            let alignedLen = ((gEnd - gStart) + 1UL) & ~7UL
            if alignedLen < 32768UL {
                LastErrorReason = ErrNoSpace
                NeededMb = 16UL
                AvailableMb = alignedLen >> 11
                return false
            }
            let freeSlot = FindEmptyGptSlot(entriesBase)
            if freeSlot < 0 {
                LastErrorReason = ErrNoSpace
                NeededMb = 16UL
                AvailableMb = 0UL
                return false
            }
            let bFirst = gStart
            let bLast = gStart + alignedLen - 1UL
            WriteGptPartitionEntry(
                entriesBase + (uint64(freeSlot) * 128UL),
                SipServiceProtocol.BasaltFsPartitionGuidLow,
                SipServiceProtocol.BasaltFsPartitionGuidHigh,
                0x40000000B5A17003UL,
                0x030000175ABA0080UL,
                bFirst,
                bLast,
                "BasaltFS"
            )
            BasaltFirstLba = bFirst
            BasaltSectorCount = alignedLen
            CreatedFreshBasalt = true
            gptDirty = true
        }

        if gptDirty {
            let entriesCrc = ComputeCrc32Mem(entriesBase, 16384UL)
            var diskGuidLo = SipAbi.ReadU64(hdrBase + 56UL)
            var diskGuidHi = SipAbi.ReadU64(hdrBase + 64UL)
            if diskGuidLo == 0UL && diskGuidHi == 0UL {
                diskGuidLo = 0x40000000B5A17001UL
                diskGuidHi = 0x010000175ABA0080UL
            }
            BuildGptHeader(hdrBase, 1UL, TotalSectors - 1UL, 2UL, lastUsable, diskGuidLo, diskGuidHi, entriesCrc)
            if !WriteProvisionSectors(0UL, 34UL, WorkBufOff) {
                LastErrorReason = ErrWriteAfterStart
                return false
            }

            let bakBase = DmaStagingBase + WorkBufOff + (34UL * 512UL)
            SipAbi.MemCopy(bakBase, entriesBase, 16384UL)
            BuildGptHeader(
                bakBase + 16384UL,
                TotalSectors - 1UL,
                1UL,
                TotalSectors - 33UL,
                lastUsable,
                diskGuidLo,
                diskGuidHi,
                entriesCrc
            )
            if !WriteProvisionSectors(TotalSectors - 33UL, 33UL, WorkBufOff + (34UL * 512UL)) {
                LastErrorReason = ErrWriteAfterStart
                return false
            }
        }

        if !RebindTargetBlockDriver() {
            LastErrorReason = ErrWriteAfterStart
            return false
        }

        if CreatedFreshBasalt {
            if !InitializeFreshBasaltPartition() {
                LastErrorReason = ErrWriteAfterStart
                return false
            }
        }

        if FormattedFreshEsp {
            if !FormatFreshFat32Esp() {
                LastErrorReason = ErrWriteAfterStart
                return false
            }
        }
        if !MountExistingFat32Esp() {
            LastErrorReason = ErrWriteAfterStart
            return false
        }
        return true
    }

    /// Mounts an already existing FAT32 EFI System Partition for non-destructive file updates or rollbacks.
    /// @returns True when a valid GPT ESP with a readable FAT32 BPB was mounted.
    public func MountExistingEspOnly() bool {
        if !InspectDisk() || EspPartNumber == 0U || EspFirstLba < 34UL || EspSectorCount < 16384UL {
            return false
        }
        return MountExistingFat32Esp()
    }

    /// Zeroes the initial 64 KB of the provisioned BasaltFS partition so first cold boot formats fresh A/B superblocks cleanly.
    /// @returns True when the BasaltFS superblock area was cleared cleanly.
    public func InitializeFreshBasaltPartition() bool {
        if BasaltFirstLba < 34UL || BasaltSectorCount < 32768UL {
            return false
        }
        SipAbi.MemZero(DmaStagingBase + WorkBufOff, 65536UL)
        return WriteProvisionSectors(BasaltFirstLba, 128UL, WorkBufOff)
    }

    /// Ensures a subdirectory exists under <paramref name="parentCluster"/> and returns its starting cluster.
    /// @param parentCluster Starting cluster of the parent directory.
    /// @param name Subdirectory name (ASCII, 8.3 or VFAT LFN).
    /// @param outSubCluster Receives the existing or newly allocated subdirectory starting cluster.
    /// @returns True when the subdirectory exists or was created cleanly.
    public func EnsureSubdirectory(parentCluster uint32, name string, out outSubCluster uint32) bool {
        outSubCluster = 0U
        var eCl uint32 = 0U
        var eOff uint32 = 0U
        var firstCl uint32 = 0U
        var fSize uint32 = 0U
        var isDir = false
        if FindEntryInDirectory(parentCluster, name, out eCl, out eOff, out firstCl, out fSize, out isDir) {
            if !isDir || firstCl < 2U {
                return false
            }
            outSubCluster = firstCl
            return true
        }

        var newCl uint32 = 0U
        if !AllocateClusterChain(1U, out newCl) {
            return false
        }
        let clBytes = uint64(_secPerClus) * 512UL
        let buf = DmaStagingBase + DirBufOff
        SipAbi.MemZero(buf, clBytes)
        let dotName = [11]uint8{46U, 32U, 32U, 32U, 32U, 32U, 32U, 32U, 32U, 32U, 32U}
        let dotDotName = [11]uint8{46U, 46U, 32U, 32U, 32U, 32U, 32U, 32U, 32U, 32U, 32U}
        WriteShortDirEntry(buf + 0UL, dotName, 0x10U, newCl, 0U)
        let parentRef = if parentCluster == _rootClus {
            0U
        } else {
            parentCluster
        }
        WriteShortDirEntry(buf + 32UL, dotDotName, 0x10U, parentRef, 0U)
        if !WriteCluster(newCl, DirBufOff) {
            return false
        }
        if !AppendDirectoryEntry(parentCluster, name, 0x10U, newCl, 0U) {
            return false
        }
        outSubCluster = newCl
        return FlushFatCache()
    }

    /// Writes or replaces a file inside <paramref name="dirCluster"/> from mapped memory at <paramref name="srcVaddr"/>.
    /// @param dirCluster Starting cluster of the target FAT32 directory.
    /// @param name Target filename (8.3 or VFAT LFN).
    /// @param srcVaddr Readable Ring-3 virtual address of file payload bytes.
    /// @param fileSize Exact file byte length.
    /// @returns True when all file clusters, FAT updates, and directory metadata were committed.
    public func WriteOrReplaceFile(dirCluster uint32, name string, srcVaddr uint64, fileSize uint32) bool {
        var eCl uint32 = 0U
        var eOff uint32 = 0U
        var oldFirstCl uint32 = 0U
        var oldSize uint32 = 0U
        var isDir = false
        let exists = FindEntryInDirectory(dirCluster, name, out eCl, out eOff, out oldFirstCl, out oldSize, out isDir)
        if exists && isDir {
            return false
        }
        if exists && oldFirstCl >= 2U {
            if !FreeClusterChain(oldFirstCl) {
                return false
            }
        }

        var firstCl uint32 = 0U
        if fileSize > 0U {
            let clBytes = uint64(_secPerClus) * 512UL
            let clCount = uint32((uint64(fileSize) + clBytes - 1UL) / clBytes)
            if !AllocateClusterChain(clCount, out firstCl) {
                return false
            }
            if !WritePayloadToChain(firstCl, srcVaddr, uint64(fileSize)) {
                return false
            }
        }

        if exists {
            if !ReadCluster(eCl, DirBufOff) {
                return false
            }
            let ent = DmaStagingBase + DirBufOff + uint64(eOff)
            SipAbi.WriteU16(ent + 20UL, uint16(firstCl >> 16))
            SipAbi.WriteU16(ent + 26UL, uint16(firstCl & 0xFFFFU))
            SipAbi.WriteU32(ent + 28UL, fileSize)
            if !WriteCluster(eCl, DirBufOff) {
                return false
            }
        } else {
            if !AppendDirectoryEntry(dirCluster, name, 0x20U, firstCl, fileSize) {
                return false
            }
        }
        return FlushFatCache()
    }

    /// Writes a new payload chain first, flushes FAT metadata, atomically swaps the directory entry, and only then releases the replaced cluster chain.
    /// @param dirCluster Starting cluster of the target FAT32 directory.
    /// @param name Target filename (8.3 or VFAT LFN).
    /// @param srcVaddr Readable Ring-3 virtual address of file payload bytes.
    /// @param fileSize Exact file byte length.
    /// @returns True when the new chain, directory pointer update, and old chain reclamation succeeded.
    public func WriteFileAtomicReplace(dirCluster uint32, name string, srcVaddr uint64, fileSize uint32) bool {
        var eCl uint32 = 0U
        var eOff uint32 = 0U
        var oldFirstCl uint32 = 0U
        var oldSize uint32 = 0U
        var isDir = false
        let exists = FindEntryInDirectory(dirCluster, name, out eCl, out eOff, out oldFirstCl, out oldSize, out isDir)
        if exists && isDir {
            return false
        }

        var firstCl uint32 = 0U
        if fileSize > 0U {
            let clBytes = uint64(_secPerClus) * 512UL
            let clCount = uint32((uint64(fileSize) + clBytes - 1UL) / clBytes)
            if !AllocateClusterChain(clCount, out firstCl) {
                return false
            }
            if !WritePayloadToChain(firstCl, srcVaddr, uint64(fileSize)) {
                let _ = FreeClusterChain(firstCl)
                let _ = FlushFatCache()
                return false
            }
            if !FlushFatCache() {
                return false
            }
        }

        if exists {
            if !ReadCluster(eCl, DirBufOff) {
                if firstCl >= 2U {
                    let _ = FreeClusterChain(firstCl)
                    let _ = FlushFatCache()
                }
                return false
            }
            let ent = DmaStagingBase + DirBufOff + uint64(eOff)
            SipAbi.WriteU16(ent + 20UL, uint16(firstCl >> 16))
            SipAbi.WriteU16(ent + 26UL, uint16(firstCl & 0xFFFFU))
            SipAbi.WriteU32(ent + 28UL, fileSize)
            if !WriteCluster(eCl, DirBufOff) {
                if firstCl >= 2U {
                    let _ = FreeClusterChain(firstCl)
                    let _ = FlushFatCache()
                }
                return false
            }
        } else {
            if !AppendDirectoryEntry(dirCluster, name, 0x20U, firstCl, fileSize) {
                if firstCl >= 2U {
                    let _ = FreeClusterChain(firstCl)
                    let _ = FlushFatCache()
                }
                return false
            }
        }

        if !FlushFatCache() {
            return false
        }
        if exists && oldFirstCl >= 2U && oldFirstCl != firstCl {
            if !FreeClusterChain(oldFirstCl) {
                return false
            }
            if !FlushFatCache() {
                return false
            }
        }
        return true
    }

    /// Looks up one entry in <paramref name="dirCluster"/> and returns its starting cluster, size, and directory flag.
    /// @param dirCluster Starting cluster of the FAT32 directory.
    /// @param name Target ASCII entry name.
    /// @param outFirstCluster Receives the starting data cluster.
    /// @param outFileSize Receives the file size in bytes.
    /// @param outIsDir Receives true when the entry is a subdirectory.
    /// @returns True when the entry exists.
    public func InspectDirectoryEntry(
        dirCluster uint32,
        name string,
        out outFirstCluster uint32,
        out outFileSize uint32,
        out outIsDir bool
    ) bool {
        var eCl uint32 = 0U
        var eOff uint32 = 0U
        return FindEntryInDirectory(
            dirCluster,
            name,
            out eCl,
            out eOff,
            out outFirstCluster,
            out outFileSize,
            out outIsDir
        )
    }

    /// Replaces <paramref name="name"/> in <paramref name="dirCluster"/>, preserving an unrecognized foreign file by pointing <paramref name="backupName"/> at its existing cluster chain without copying payload bytes.
    /// @param dirCluster Starting cluster of `\EFI\BOOT`.
    /// @param name Target loader filename (`BOOTX64.EFI` or `BOOTAA64.EFI`).
    /// @param backupName Backup filename (`BOOTX64.OLD` or `BOOTAA64.OLD`).
    /// @param isExistingOurs True when an existing <paramref name="name"/> has already been verified as a Basalt loader.
    /// @param srcVaddr Readable Ring-3 virtual address of our verified loader payload.
    /// @param fileSize Exact byte length of our verified loader payload.
    /// @param outResult Receives FallbackWritten, FallbackReplaced, or FallbackSavedBackup.
    /// @returns True when the replacement (and optional foreign cluster-chain backup) succeeded cleanly.
    public func ReplaceFileKeepingBackup(
        dirCluster uint32,
        name string,
        backupName string,
        isExistingOurs bool,
        srcVaddr uint64,
        fileSize uint32,
        out outResult uint32
    ) bool {
        outResult = FallbackWritten
        var eCl uint32 = 0U
        var eOff uint32 = 0U
        var oldFirstCl uint32 = 0U
        var oldSize uint32 = 0U
        var isDir = false
        let exists = FindEntryInDirectory(dirCluster, name, out eCl, out eOff, out oldFirstCl, out oldSize, out isDir)
        if !exists {
            outResult = FallbackWritten
            return WriteFileAtomicReplace(dirCluster, name, srcVaddr, fileSize)
        }
        if isDir {
            LastErrorReason = ErrWriteAfterStart
            return false
        }
        if isExistingOurs {
            outResult = FallbackReplaced
            return WriteFileAtomicReplace(dirCluster, name, srcVaddr, fileSize)
        }

        var bakECl uint32 = 0U
        var bakEOff uint32 = 0U
        var bakFirstCl uint32 = 0U
        var bakSize uint32 = 0U
        var bakIsDir = false
        let bakExists = FindEntryInDirectory(
            dirCluster,
            backupName,
            out bakECl,
            out bakEOff,
            out bakFirstCl,
            out bakSize,
            out bakIsDir
        )
        if bakExists {
            if bakIsDir || bakFirstCl != oldFirstCl {
                LastErrorReason = ErrBackupConflict
                return false
            }
        } else {
            if !AppendDirectoryEntry(dirCluster, backupName, 0x20U, oldFirstCl, oldSize) || !FlushFatCache() {
                LastErrorReason = ErrWriteAfterStart
                return false
            }
        }

        var newFirstCl uint32 = 0U
        if fileSize > 0U {
            let clBytes = uint64(_secPerClus) * 512UL
            let clCount = uint32((uint64(fileSize) + clBytes - 1UL) / clBytes)
            if !AllocateClusterChain(clCount, out newFirstCl) {
                LastErrorReason = ErrWriteAfterStart
                return false
            }
            if !WritePayloadToChain(newFirstCl, srcVaddr, uint64(fileSize)) {
                let _ = FreeClusterChain(newFirstCl)
                let _ = FlushFatCache()
                LastErrorReason = ErrWriteAfterStart
                return false
            }
            if !FlushFatCache() {
                LastErrorReason = ErrWriteAfterStart
                return false
            }
        }

        if !ReadCluster(eCl, DirBufOff) {
            if newFirstCl >= 2U {
                let _ = FreeClusterChain(newFirstCl)
                let _ = FlushFatCache()
            }
            LastErrorReason = ErrWriteAfterStart
            return false
        }
        let ent = DmaStagingBase + DirBufOff + uint64(eOff)
        SipAbi.WriteU16(ent + 20UL, uint16(newFirstCl >> 16))
        SipAbi.WriteU16(ent + 26UL, uint16(newFirstCl & 0xFFFFU))
        SipAbi.WriteU32(ent + 28UL, fileSize)
        if !WriteCluster(eCl, DirBufOff) || !FlushFatCache() {
            if newFirstCl >= 2U {
                let _ = FreeClusterChain(newFirstCl)
                let _ = FlushFatCache()
            }
            LastErrorReason = ErrWriteAfterStart
            return false
        }
        outResult = FallbackSavedBackup
        return true
    }

    /// Computes IEEE 802.3 CRC-32 over <paramref name="len"/> bytes at <paramref name="srcVaddr"/> using the initialized table.
    /// @param srcVaddr Readable Ring-3 virtual address.
    /// @param len Exact byte length to checksum.
    /// @returns Computed 32-bit CRC-32 value.
    public func ComputeCrc32Bytes(srcVaddr uint64, len uint64) uint32 -> ComputeCrc32Mem(srcVaddr, len)

    /// Reads an existing file from <paramref name="dirCluster"/> into <paramref name="dstVaddr"/>.
    /// @param dirCluster Starting cluster of the source FAT32 directory.
    /// @param name Source filename to look up.
    /// @param dstVaddr Writable Ring-3 destination buffer address.
    /// @param maxBytes Maximum byte capacity of <paramref name="dstVaddr"/>.
    /// @param outFileSize Receives exact bytes read.
    /// @returns True when the file existed, fit within <paramref name="maxBytes"/>, and was read cleanly.
    public func ReadFileFromDirectory(
        dirCluster uint32,
        name string,
        dstVaddr uint64,
        maxBytes uint64,
        out outFileSize uint32
    ) bool {
        outFileSize = 0U
        var eCl uint32 = 0U
        var eOff uint32 = 0U
        var firstCl uint32 = 0U
        var fSize uint32 = 0U
        var isDir = false
        if !FindEntryInDirectory(dirCluster, name, out eCl, out eOff, out firstCl, out fSize, out isDir) || isDir {
            return false
        }
        if uint64(fSize) > maxBytes {
            return false
        }
        outFileSize = fSize
        if fSize == 0U {
            return true
        }
        let clBytes = uint64(_secPerClus) * 512UL
        var rem = uint64(fSize)
        var dstOff uint64 = 0UL
        var curCl = firstCl
        while rem > 0UL {
            if curCl < 2U || curCl >= (_totalClusters + 2U) {
                return false
            }
            if !ReadCluster(curCl, FileChunkOff) {
                return false
            }
            let copyLen = if rem > clBytes {
                clBytes
            } else {
                rem
            }
            SipAbi.MemCopy(dstVaddr + dstOff, DmaStagingBase + FileChunkOff, copyLen)
            rem = rem - copyLen
            dstOff = dstOff + copyLen
            if rem > 0UL {
                var nextCl uint32 = 0U
                if !GetFatEntry(curCl, out nextCl) || nextCl >= 0x0FFFFFF8U {
                    return false
                }
                curCl = nextCl
            }
        }
        return true
    }

    /// Returns the root directory starting cluster of the mounted FAT32 ESP.
    /// @returns Root cluster index (typically 2).
    public func GetRootCluster() uint32 -> _rootClus

    /// Flushes cached FAT writes and issues BlkOpFlushDiskRaw to commit all provisioning writes to non-volatile media.
    /// @returns True when both FAT cache and device disk caches flushed cleanly.
    public func FlushDisk() bool {
        if !FlushFatCache() {
            return false
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _blkEp,
            _blkRing,
            SipServiceProtocol.BlkOpFlushDiskRaw,
            0U,
            AllocReq(),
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
        return st == SipServiceProtocol.RpcOk
    }

    /// Invokes BlkOpRebindBasaltPartition on the target block driver so newly carved ESP and BasaltFS extents become writable under DiskProvisionGuard.
    /// @returns True when the block driver rescanned GPT cleanly.
    private func RebindTargetBlockDriver() bool {
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _blkEp,
            _blkRing,
            SipServiceProtocol.BlkOpRebindBasaltPartition,
            0U,
            AllocReq(),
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
        return st == SipServiceProtocol.RpcOk
    }

    /// Formats a freshly carved 64 MB FAT32 EFI System Partition using 1 sector per cluster (>= 65,525 clusters).
    /// @returns True when boot sector, FSInfo, backups, FAT1, FAT2, and root cluster were written cleanly.
    private func FormatFreshFat32Esp() bool {
        if EspFirstLba < 34UL || EspSectorCount < 73728UL || EspSectorCount > 0xFFFFFFFFUL {
            return false
        }
        let totalSec = uint32(EspSectorCount)
        let secPerClus uint32 = 1U
        let rsvdSec uint32 = 32U
        let numFats uint32 = 2U
        let denom = (128U * secPerClus) + numFats
        let numer = (totalSec - rsvdSec) + (2U * secPerClus)
        let fatSz = (numer + denom - 1U) / denom
        let dataStart = uint64(rsvdSec + (numFats * fatSz))
        let totalClusters = uint32((EspSectorCount - dataStart) / uint64(secPerClus))
        if totalClusters < 65525U {
            return false
        }

        let work = DmaStagingBase + WorkBufOff
        SipAbi.MemZero(work, 32UL * 512UL)
        BuildFat32BootSector(work, uint32(EspFirstLba), totalSec, secPerClus, rsvdSec, numFats, fatSz)
        BuildFat32FsInfo(work + 512UL, totalClusters - 1U, 3U)
        SipAbi.MemCopy(work + (6UL * 512UL), work, 512UL)
        SipAbi.MemCopy(work + (7UL * 512UL), work + 512UL, 512UL)
        if !WriteProvisionSectors(EspFirstLba, 32UL, WorkBufOff) {
            return false
        }

        SipAbi.MemZero(DmaStagingBase + FileChunkOff, FileChunkMaxBytes)
        var copy uint32 = 0U
        while copy < numFats {
            let fatBaseLba = EspFirstLba + uint64(rsvdSec + (copy * fatSz))
            var written uint64 = 0UL
            while written < uint64(fatSz) {
                let rem = uint64(fatSz) - written
                let chunk = if rem > 512UL {
                    512UL
                } else {
                    rem
                }
                if written == 0UL {
                    SipAbi.WriteU32(DmaStagingBase + FileChunkOff + 0UL, 0x0FFFFFF8U)
                    SipAbi.WriteU32(DmaStagingBase + FileChunkOff + 4UL, FatEoc)
                    SipAbi.WriteU32(DmaStagingBase + FileChunkOff + 8UL, FatEoc)
                } else {
                    SipAbi.WriteU32(DmaStagingBase + FileChunkOff + 0UL, 0U)
                    SipAbi.WriteU32(DmaStagingBase + FileChunkOff + 4UL, 0U)
                    SipAbi.WriteU32(DmaStagingBase + FileChunkOff + 8UL, 0U)
                }
                if !WriteProvisionSectors(fatBaseLba + written, chunk, FileChunkOff) {
                    return false
                }
                written = written + chunk
            }
            copy = copy + 1U
        }

        SipAbi.MemZero(work, uint64(secPerClus) * 512UL)
        let volName = [11]uint8{66U, 65U, 83U, 65U, 76U, 84U, 32U, 69U, 83U, 80U, 32U}
        WriteShortDirEntry(work, volName, 0x08U, 0U, 0U)
        return WriteProvisionSectors(EspFirstLba + dataStart, uint64(secPerClus), WorkBufOff)
    }

    /// Reads and validates the BPB of an existing FAT32 EFI System Partition.
    /// @returns True when the ESP contains a valid FAT32 volume with 512-byte sectors.
    private func MountExistingFat32Esp() bool {
        if !ReadRawSectors(EspFirstLba, 1UL, WorkBufOff) {
            return false
        }
        let bpb = DmaStagingBase + WorkBufOff
        let bytesPerSec = SipAbi.ReadU16(bpb + 11UL)
        let secPerClus = uint32(SipAbi.ReadU8(bpb + 13UL))
        let rsvdSec = uint32(SipAbi.ReadU16(bpb + 14UL))
        let numFats = uint32(SipAbi.ReadU8(bpb + 16UL))
        let fatSz16 = SipAbi.ReadU16(bpb + 22UL)
        let fatSz32 = SipAbi.ReadU32(bpb + 36UL)
        let rootClus = SipAbi.ReadU32(bpb + 44UL)
        if bytesPerSec != 512U ||
            secPerClus == 0U ||
            secPerClus > 64U ||
            (secPerClus & (secPerClus - 1U)) != 0U ||
            rsvdSec == 0U ||
            numFats == 0U ||
            numFats > 2U ||
            fatSz16 != 0U ||
            fatSz32 == 0U ||
            rootClus < 2U {
            return false
        }
        let dataStart = uint64(rsvdSec) + (uint64(numFats) * uint64(fatSz32))
        if dataStart >= EspSectorCount {
            return false
        }
        _secPerClus = secPerClus
        _rsvdSecCnt = rsvdSec
        _numFats = numFats
        _fatSz32 = fatSz32
        _rootClus = rootClus
        _dataStartSec = dataStart
        let rawClusters = uint32((EspSectorCount - dataStart) / uint64(secPerClus))
        let maxFatEntries = uint64(fatSz32) * 128UL
        if maxFatEntries <= 2UL {
            return false
        }
        let fatCapClusters = uint32(maxFatEntries - 2UL)
        _totalClusters = if rawClusters > fatCapClusters {
            fatCapClusters
        } else {
            rawClusters
        }
        _nextFreeHint = 2U
        _fatCacheSec = 0xFFFFFFFFU
        _fatCacheDirty = false
        return _totalClusters >= 4096U
    }

    /// Locates a file or subdirectory in <paramref name="dirCluster"/> matching either VFAT LFN or 8.3 short names case-insensitively.
    /// @param dirCluster Starting cluster of the directory to search.
    /// @param targetName Target ASCII filename or directory name.
    /// @param outEntryCluster Receives the directory cluster containing the matching 8.3 entry.
    /// @param outEntryOffset Receives the byte offset inside <paramref name="outEntryCluster"/> of the matching 8.3 entry.
    /// @param outFirstCluster Receives the entry's starting data cluster.
    /// @param outFileSize Receives the entry's file byte length.
    /// @param outIsDir Receives true when the entry is a subdirectory.
    /// @returns True when a matching entry was found.
    private func FindEntryInDirectory(
        dirCluster uint32,
        targetName string,
        out outEntryCluster uint32,
        out outEntryOffset uint32,
        out outFirstCluster uint32,
        out outFileSize uint32,
        out outIsDir bool
    ) bool {
        outEntryCluster = 0U
        outEntryOffset = 0U
        outFirstCluster = 0U
        outFileSize = 0U
        outIsDir = false

        let clBytes = _secPerClus * 512U
        let lfnBuf = [64]uint8{}
        var lfnValid = false
        var lfnChecksum uint8 = 0U
        var curCl = dirCluster
        var hops int32 = 0
        while curCl >= 2U && curCl < (_totalClusters + 2U) && hops < 64 {
            if !ReadCluster(curCl, DirBufOff) {
                return false
            }
            var off uint32 = 0U
            while off < clBytes {
                let ent = DmaStagingBase + DirBufOff + uint64(off)
                let b0 = SipAbi.ReadU8(ent + 0UL)
                if b0 == 0x00U {
                    return false
                }
                if b0 == 0xE5U {
                    lfnValid = false
                    off = off + 32U
                    continue
                }
                let attr = SipAbi.ReadU8(ent + 11UL)
                if attr == 0x0FU {
                    let seq = b0 & 0x1FU
                    let isLast = (b0 & 0x40U) != 0U
                    if isLast {
                        var z int32 = 0
                        while z < 64 {
                            lfnBuf[z] = 0U
                            z = z + 1
                        }
                        lfnValid = true
                        lfnChecksum = SipAbi.ReadU8(ent + 13UL)
                    } else if SipAbi.ReadU8(ent + 13UL) != lfnChecksum {
                        lfnValid = false
                    }
                    if lfnValid && seq >= 1U && seq <= 4U {
                        let baseIdx = int32(seq - 1U) * 13
                        ExtractLfnChunk(ent, lfnBuf, baseIdx)
                    }
                    off = off + 32U
                    continue
                }
                if (attr & 0x08U) != 0U {
                    lfnValid = false
                    off = off + 32U
                    continue
                }

                let shortBuf = [11]uint8{}
                var s int32 = 0
                while s < 11 {
                    shortBuf[s] = SipAbi.ReadU8(ent + uint64(s))
                    s = s + 1
                }
                var matched = false
                if lfnValid && ComputeShortNameChecksum(shortBuf) == lfnChecksum {
                    var lLen int32 = 0
                    while lLen < 64 && lfnBuf[lLen] != 0U {
                        lLen = lLen + 1
                    }
                    if TextBuf.EqualsIgnoreCase(lfnBuf, 0, lLen, targetName) {
                        matched = true
                    }
                }
                if !matched {
                    let decBuf = [16]uint8{}
                    let decLen = DecodeShortName83(shortBuf, decBuf)
                    if TextBuf.EqualsIgnoreCase(decBuf, 0, decLen, targetName) {
                        matched = true
                    }
                }
                lfnValid = false
                if matched {
                    let hi = uint32(SipAbi.ReadU16(ent + 20UL))
                    let lo = uint32(SipAbi.ReadU16(ent + 26UL))
                    outEntryCluster = curCl
                    outEntryOffset = off
                    outFirstCluster = (hi << 16) | lo
                    outFileSize = SipAbi.ReadU32(ent + 28UL)
                    outIsDir = (attr & 0x10U) != 0U
                    return true
                }
                off = off + 32U
            }
            var nextCl uint32 = 0U
            if !GetFatEntry(curCl, out nextCl) || nextCl >= 0x0FFFFFF8U {
                break
            }
            curCl = nextCl
            hops = hops + 1
        }
        return false
    }

    /// Appends a new file or subdirectory entry (including VFAT LFN entries when needed) into <paramref name="dirCluster"/>.
    /// @param dirCluster Starting cluster of the target directory.
    /// @param name Entry name (ASCII).
    /// @param attr FAT attribute byte (0x10 for directory, 0x20 for regular file).
    /// @param firstCluster Starting cluster of the new entry.
    /// @param fileSize Byte length of the file, or 0 for directories.
    /// @returns True when the entry slots were written cleanly.
    private func AppendDirectoryEntry(
        dirCluster uint32,
        name string,
        attr uint8,
        firstCluster uint32,
        fileSize uint32
    ) bool {
        let short11 = [11]uint8{}
        let isPureShort = TryFormatPureShortName(name, short11)
        var lfnCount int32 = 0
        if !isPureShort {
            BuildNumericShortAlias(name, short11)
            lfnCount = (name.Length + 12) / 13
        }
        let neededSlots = lfnCount + 1
        let clBytes = _secPerClus * 512U
        let slotsPerCl = int32(clBytes / 32U)

        var curCl = dirCluster
        var prevCl uint32 = 0U
        var hops int32 = 0
        while curCl >= 2U && curCl < (_totalClusters + 2U) && hops < 64 {
            if !ReadCluster(curCl, DirBufOff) {
                return false
            }
            var runStart int32 = -1
            var runLen int32 = 0
            var s int32 = 0
            while s < slotsPerCl {
                let b0 = SipAbi.ReadU8(DmaStagingBase + DirBufOff + (uint64(s) * 32UL))
                if b0 == 0x00U || b0 == 0xE5U {
                    if runStart < 0 {
                        runStart = s
                    }
                    runLen = runLen + 1
                    if runLen >= neededSlots {
                        WriteEntrySequence(
                            DmaStagingBase + DirBufOff + (uint64(runStart) * 32UL),
                            name,
                            short11,
                            lfnCount,
                            attr,
                            firstCluster,
                            fileSize
                        )
                        return WriteCluster(curCl, DirBufOff)
                    }
                } else {
                    runStart = -1
                    runLen = 0
                }
                s = s + 1
            }
            prevCl = curCl
            var nextCl uint32 = 0U
            if !GetFatEntry(curCl, out nextCl) {
                return false
            }
            if nextCl >= 0x0FFFFFF8U {
                break
            }
            curCl = nextCl
            hops = hops + 1
        }

        var extraCl uint32 = 0U
        if !AllocateClusterChain(1U, out extraCl) {
            return false
        }
        if !SetFatEntry(prevCl, extraCl) {
            return false
        }
        SipAbi.MemZero(DmaStagingBase + DirBufOff, uint64(clBytes))
        WriteEntrySequence(DmaStagingBase + DirBufOff, name, short11, lfnCount, attr, firstCluster, fileSize)
        return WriteCluster(extraCl, DirBufOff)
    }

    /// Writes <paramref name="lfnCount"/> VFAT LFN entries followed by the 32-byte 8.3 short entry at <paramref name="dstAddr"/>.
    /// @param dstAddr Writable memory address inside the directory cluster buffer.
    /// @param name Original filename.
    /// @param short11 11-byte uppercase 8.3 short filename.
    /// @param lfnCount Number of preceding 32-byte VFAT LFN entries (0 when pure 8.3).
    /// @param attr FAT attribute byte.
    /// @param firstCluster Starting cluster index.
    /// @param fileSize Byte length of the file.
    private func WriteEntrySequence(
        dstAddr uint64,
        name string,
        short11[]uint8,
        lfnCount int32,
        attr uint8,
        firstCluster uint32,
        fileSize uint32
    ) void {
        var pos = dstAddr
        if lfnCount > 0 {
            let chk = ComputeShortNameChecksum(short11)
            var seq = lfnCount
            while seq >= 1 {
                let order = if seq == lfnCount {
                    uint8(seq) | 0x40U
                } else {
                    uint8(seq)
                }
                WriteLfnEntry(pos, name, (seq - 1) * 13, order, chk)
                pos = pos + 32UL
                seq = seq - 1
            }
        }
        WriteShortDirEntry(pos, short11, attr, firstCluster, fileSize)
    }

    /// Allocates <paramref name="clusterCount"/> free FAT32 clusters and links them into an EOC-terminated chain.
    /// @param clusterCount Number of clusters to allocate (must be >= 1).
    /// @param outFirstCluster Receives the first cluster index of the allocated chain.
    /// @returns True when all clusters were allocated cleanly.
    private func AllocateClusterChain(clusterCount uint32, out outFirstCluster uint32) bool {
        outFirstCluster = 0U
        if clusterCount == 0U || clusterCount > _totalClusters {
            return false
        }
        let maxCl = _totalClusters + 2U
        var firstCl uint32 = 0U
        var prevCl uint32 = 0U
        var allocated uint32 = 0U
        var scan = if _nextFreeHint >= 2U && _nextFreeHint < maxCl {
            _nextFreeHint
        } else {
            2U
        }
        var checked uint32 = 0U
        while allocated < clusterCount && checked < _totalClusters {
            var val uint32 = 0U
            if !GetFatEntry(scan, out val) {
                return false
            }
            if val == 0U {
                if !SetFatEntry(scan, FatEoc) {
                    return false
                }
                if firstCl == 0U {
                    firstCl = scan
                } else if !SetFatEntry(prevCl, scan) {
                    return false
                }
                prevCl = scan
                allocated = allocated + 1U
            }
            scan = scan + 1U
            if scan >= maxCl {
                scan = 2U
            }
            checked = checked + 1U
        }
        if allocated < clusterCount {
            if firstCl >= 2U {
                let _ = FreeClusterChain(firstCl)
            }
            return false
        }
        _nextFreeHint = scan
        outFirstCluster = firstCl
        return true
    }

    /// Marks every cluster in the chain starting at <paramref name="firstCluster"/> as free (0) in the FAT.
    /// @param firstCluster Starting cluster index to release.
    /// @returns True when all FAT entries were cleared cleanly.
    private func FreeClusterChain(firstCluster uint32) bool {
        var cur = firstCluster
        var limit uint32 = 0U
        while cur >= 2U && cur < (_totalClusters + 2U) && limit < _totalClusters {
            var next uint32 = 0U
            if !GetFatEntry(cur, out next) {
                return false
            }
            if !SetFatEntry(cur, 0U) {
                return false
            }
            if cur < _nextFreeHint {
                _nextFreeHint = cur
            }
            if next >= 0x0FFFFFF8U || next < 2U {
                break
            }
            cur = next
            limit = limit + 1U
        }
        return true
    }

    /// Writes <paramref name="byteLen"/> bytes from <paramref name="srcVaddr"/> across the FAT cluster chain starting at <paramref name="firstCluster"/>, batching contiguous clusters.
    /// @param firstCluster First allocated cluster of the destination file.
    /// @param srcVaddr Readable Ring-3 source virtual address.
    /// @param byteLen Exact payload length in bytes.
    /// @returns True when all sectors were written cleanly.
    private func WritePayloadToChain(firstCluster uint32, srcVaddr uint64, byteLen uint64) bool {
        let clBytes = uint64(_secPerClus) * 512UL
        let maxRunClusters = uint32(FileChunkMaxBytes / clBytes)
        var rem = byteLen
        var srcOff uint64 = 0UL
        var curCl = firstCluster

        while rem > 0UL {
            if curCl < 2U || curCl >= (_totalClusters + 2U) {
                return false
            }
            let runStart = curCl
            var runCount uint32 = 1U
            var nextCl uint32 = 0U
            while runCount < maxRunClusters && (uint64(runCount) * clBytes) < rem {
                if !GetFatEntry(curCl, out nextCl) {
                    return false
                }
                if nextCl != (curCl + 1U) || nextCl >= 0x0FFFFFF8U {
                    break
                }
                curCl = nextCl
                runCount = runCount + 1U
            }

            let runBytes = uint64(runCount) * clBytes
            let copyBytes = if rem < runBytes {
                rem
            } else {
                runBytes
            }
            let chunkDst = DmaStagingBase + FileChunkOff
            SipAbi.MemCopy(chunkDst, srcVaddr + srcOff, copyBytes)
            if copyBytes < runBytes {
                SipAbi.MemZero(chunkDst + copyBytes, runBytes - copyBytes)
            }
            let lba = EspFirstLba + _dataStartSec + (uint64(runStart - 2U) * uint64(_secPerClus))
            if !WriteProvisionSectors(lba, uint64(runCount) * uint64(_secPerClus), FileChunkOff) {
                return false
            }

            srcOff = srcOff + copyBytes
            rem = rem - copyBytes
            if rem > 0UL {
                if !GetFatEntry(curCl, out nextCl) || nextCl >= 0x0FFFFFF8U || nextCl < 2U {
                    return false
                }
                curCl = nextCl
            }
        }
        return true
    }

    /// Reads one 28-bit FAT32 entry for <paramref name="cluster"/> using the single-sector FAT cache.
    /// @param cluster Target cluster index.
    /// @param outValue Receives the 28-bit FAT entry value.
    /// @returns True when the FAT sector was loaded cleanly.
    private func GetFatEntry(cluster uint32, out outValue uint32) bool {
        outValue = 0U
        let fatSec = cluster / 128U
        let byteOff = uint64(cluster & 127U) * 4UL
        if !LoadFatSector(fatSec) {
            return false
        }
        outValue = SipAbi.ReadU32(DmaStagingBase + FatCacheOff + byteOff) & 0x0FFFFFFFU
        return true
    }

    /// Updates one 28-bit FAT32 entry for <paramref name="cluster"/> in the single-sector FAT cache, preserving the top 4 reserved bits.
    /// @param cluster Target cluster index.
    /// @param value New 28-bit FAT entry value.
    /// @returns True when the FAT sector was loaded and updated.
    private func SetFatEntry(cluster uint32, value uint32) bool {
        let fatSec = cluster / 128U
        let byteOff = uint64(cluster & 127U) * 4UL
        if !LoadFatSector(fatSec) {
            return false
        }
        let addr = DmaStagingBase + FatCacheOff + byteOff
        let oldVal = SipAbi.ReadU32(addr)
        SipAbi.WriteU32(addr, (oldVal & 0xF0000000U) | (value & 0x0FFFFFFFU))
        _fatCacheDirty = true
        return true
    }

    /// Ensures FAT sector <paramref name="fatSec"/> is loaded into <see cref="FatCacheOff"/>, flushing any dirty prior sector first.
    /// @param fatSec Zero-based sector index inside FAT1.
    /// @returns True when the requested FAT sector is resident in cache.
    private func LoadFatSector(fatSec uint32) bool {
        if fatSec >= _fatSz32 {
            return false
        }
        if _fatCacheSec == fatSec {
            return true
        }
        if !FlushFatCache() {
            return false
        }
        if !ReadRawSectors(EspFirstLba + uint64(_rsvdSecCnt) + uint64(fatSec), 1UL, FatCacheOff) {
            return false
        }
        _fatCacheSec = fatSec
        _fatCacheDirty = false
        return true
    }

    /// Writes any dirty cached FAT sector identically to all FAT copies (FAT1 and FAT2).
    /// @returns True when no write error occurred.
    private func FlushFatCache() bool {
        if !_fatCacheDirty || _fatCacheSec == 0xFFFFFFFFU {
            return true
        }
        var copy uint32 = 0U
        while copy < _numFats {
            let lba = EspFirstLba + uint64(_rsvdSecCnt) + (uint64(copy) * uint64(_fatSz32)) + uint64(_fatCacheSec)
            if !WriteProvisionSectors(lba, 1UL, FatCacheOff) {
                return false
            }
            copy = copy + 1U
        }
        _fatCacheDirty = false
        return true
    }

    /// Reads one full FAT32 cluster into <paramref name="dmaOff"/> inside <see cref="DmaStagingBase"/>.
    /// @param cluster Cluster index (>= 2).
    /// @param dmaOff 4 KB-aligned byte offset inside <see cref="DmaStagingBase"/>.
    /// @returns True when the cluster read succeeded.
    private func ReadCluster(cluster uint32, dmaOff uint64) bool {
        if cluster < 2U || cluster >= (_totalClusters + 2U) {
            return false
        }
        let lba = EspFirstLba + _dataStartSec + (uint64(cluster - 2U) * uint64(_secPerClus))
        return ReadRawSectors(lba, uint64(_secPerClus), dmaOff)
    }

    /// Writes one full FAT32 cluster from <paramref name="dmaOff"/> inside <see cref="DmaStagingBase"/>.
    /// @param cluster Cluster index (>= 2).
    /// @param dmaOff 4 KB-aligned byte offset inside <see cref="DmaStagingBase"/>.
    /// @returns True when the cluster write succeeded.
    private func WriteCluster(cluster uint32, dmaOff uint64) bool {
        if cluster < 2U || cluster >= (_totalClusters + 2U) {
            return false
        }
        let lba = EspFirstLba + _dataStartSec + (uint64(cluster - 2U) * uint64(_secPerClus))
        return WriteProvisionSectors(lba, uint64(_secPerClus), dmaOff)
    }

    /// Issues BlkOpReadDiskRaw for <paramref name="count"/> sectors starting at <paramref name="rawLba"/> into <paramref name="dmaOff"/>.
    /// @param rawLba Starting physical 512-byte sector LBA.
    /// @param count Number of 512-byte sectors to read.
    /// @param dmaOff 4 KB-aligned byte offset inside <see cref="DmaStagingBase"/>.
    /// @returns True when the raw read RPC returned RpcOk.
    private func ReadRawSectors(rawLba uint64, count uint64, dmaOff uint64) bool {
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _blkEp,
            _blkRing,
            SipServiceProtocol.BlkOpReadDiskRaw,
            0U,
            AllocReq(),
            _bufSlot,
            dmaOff >> 12,
            rawLba,
            count,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        return st == SipServiceProtocol.RpcOk
    }

    /// Issues BlkOpWriteDiskProvision for <paramref name="count"/> sectors starting at <paramref name="rawLba"/> from <paramref name="dmaOff"/>.
    /// @param rawLba Starting physical 512-byte sector LBA.
    /// @param count Number of 512-byte sectors to write.
    /// @param dmaOff 4 KB-aligned byte offset inside <see cref="DmaStagingBase"/>.
    /// @returns True when the non-destructive provisioning write RPC returned RpcOk.
    private func WriteProvisionSectors(rawLba uint64, count uint64, dmaOff uint64) bool {
        SipAbi.MemoryFence()
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _blkEp,
            _blkRing,
            SipServiceProtocol.BlkOpWriteDiskProvision,
            0U,
            AllocReq(),
            _bufSlot,
            dmaOff >> 12,
            rawLba,
            count,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        return st == SipServiceProtocol.RpcOk
    }

    /// Finds the largest contiguous 1 MB-aligned unallocated LBA interval between existing GPT partitions.
    /// @param usedFirst Array of occupied partition starting LBAs.
    /// @param usedLast Array of occupied partition inclusive ending LBAs.
    /// @param usedCount Number of occupied partitions.
    /// @param lastUsable Inclusive last usable disk LBA.
    /// @param outBestStart Receives 1 MB-aligned starting LBA of the largest free gap, or 0 if none.
    /// @param outBestEnd Receives inclusive ending LBA of the largest free gap, or 0 if none.
    private func FindLargestFreeGap(
        usedFirst[]uint64,
        usedLast[]uint64,
        usedCount int32,
        lastUsable uint64,
        out outBestStart uint64,
        out outBestEnd uint64
    ) void {
        outBestStart = 0UL
        outBestEnd = 0UL
        let sFirst = [128]uint64{}
        let sLast = [128]uint64{}
        var i int32 = 0
        while i < usedCount {
            sFirst[i] = usedFirst[i]
            sLast[i] = usedLast[i]
            i = i + 1
        }
        i = 1
        while i < usedCount {
            let kf = sFirst[i]
            let kl = sLast[i]
            var j = i - 1
            while j >= 0 && sFirst[j] > kf {
                sFirst[j + 1] = sFirst[j]
                sLast[j + 1] = sLast[j]
                j = j - 1
            }
            sFirst[j + 1] = kf
            sLast[j + 1] = kl
            i = i + 1
        }

        var bestLen uint64 = 0UL
        var cursor uint64 = 2048UL
        i = 0
        while i < usedCount {
            let alignedStart = (cursor + 2047UL) & ~2047UL
            if sFirst[i] > alignedStart {
                let gEnd = sFirst[i] - 1UL
                let gLen = (gEnd - alignedStart) + 1UL
                if gLen > bestLen {
                    bestLen = gLen
                    outBestStart = alignedStart
                    outBestEnd = gEnd
                }
            }
            if sLast[i] + 1UL > cursor {
                cursor = sLast[i] + 1UL
            }
            i = i + 1
        }

        let tailStart = (cursor + 2047UL) & ~2047UL
        if lastUsable >= tailStart {
            let gLen = (lastUsable - tailStart) + 1UL
            if gLen > bestLen {
                outBestStart = tailStart
                outBestEnd = lastUsable
            }
        }
    }

    /// Finds the first unused 128-byte GPT partition entry slot in the 128-entry array.
    /// @param entriesBase Mapped base address of the 16 KB partition entry array.
    /// @returns Zero-based empty slot index (0..127), or -1 if full.
    private func FindEmptyGptSlot(entriesBase uint64) int32 {
        var i int32 = 0
        while i < 128 {
            let ent = entriesBase + (uint64(i) * 128UL)
            if SipAbi.ReadU64(ent + 0UL) == 0UL && SipAbi.ReadU64(ent + 8UL) == 0UL {
                return i
            }
            i = i + 1
        }
        return -1
    }

    /// Writes a 512-byte protective MBR containing one 0xEE GPT guard partition.
    /// @param dstAddr Writable 512-byte destination address.
    /// @param totalSectors Total physical 512-byte sectors on the disk.
    private func BuildProtectiveMbr(dstAddr uint64, totalSectors uint64) void {
        SipAbi.MemZero(dstAddr, 512UL)
        let off = dstAddr + 0x1BEUL
        SipAbi.WriteU8(off + 2UL, 0x02U)
        SipAbi.WriteU8(off + 4UL, 0xEEU)
        SipAbi.WriteU8(off + 5UL, 0xFFU)
        SipAbi.WriteU8(off + 6UL, 0xFFU)
        SipAbi.WriteU8(off + 7UL, 0xFFU)
        SipAbi.WriteU32(off + 8UL, 1U)
        let mbrSectors = if totalSectors - 1UL > 0xFFFFFFFFUL {
            0xFFFFFFFFU
        } else {
            uint32(totalSectors - 1UL)
        }
        SipAbi.WriteU32(off + 12UL, mbrSectors)
        SipAbi.WriteU8(dstAddr + 510UL, 0x55U)
        SipAbi.WriteU8(dstAddr + 511UL, 0xAAU)
    }

    /// Populates one 128-byte GPT partition entry record with type GUID, unique GUID, LBA span, and UTF-16LE label.
    /// @param dstAddr Writable 128-byte GPT entry address.
    /// @param typeLo Low 64 bits of partition type GUID.
    /// @param typeHi High 64 bits of partition type GUID.
    /// @param uniqLo Low 64 bits of unique partition GUID.
    /// @param uniqHi High 64 bits of unique partition GUID.
    /// @param firstLba Starting 512-byte sector LBA.
    /// @param lastLba Inclusive ending 512-byte sector LBA.
    /// @param label ASCII partition label written as UTF-16LE.
    private func WriteGptPartitionEntry(
        dstAddr uint64,
        typeLo uint64,
        typeHi uint64,
        uniqLo uint64,
        uniqHi uint64,
        firstLba uint64,
        lastLba uint64,
        label string
    ) void {
        SipAbi.MemZero(dstAddr, 128UL)
        SipAbi.WriteU64(dstAddr + 0UL, typeLo)
        SipAbi.WriteU64(dstAddr + 8UL, typeHi)
        SipAbi.WriteU64(dstAddr + 16UL, uniqLo)
        SipAbi.WriteU64(dstAddr + 24UL, uniqHi)
        SipAbi.WriteU64(dstAddr + 32UL, firstLba)
        SipAbi.WriteU64(dstAddr + 40UL, lastLba)
        SipAbi.WriteU64(dstAddr + 48UL, 0UL)
        var i int32 = 0
        while i < label.Length && i < 35 {
            SipAbi.WriteU16(dstAddr + 56UL + (uint64(i) * 2UL), uint16(label[i]))
            i = i + 1
        }
    }

    /// Builds a 512-byte primary or backup GPT header sector with a valid IEEE CRC-32 header checksum.
    /// @param dstAddr Writable 512-byte sector address.
    /// @param myLba LBA of this GPT header.
    /// @param altLba LBA of the mirror GPT header.
    /// @param entriesLba Starting LBA of the 128-entry partition array.
    /// @param lastUsable Inclusive last usable disk LBA.
    /// @param diskGuidLo Low 64 bits of disk GUID.
    /// @param diskGuidHi High 64 bits of disk GUID.
    /// @param entriesCrc IEEE CRC-32 of the 16 KB partition entry array.
    private func BuildGptHeader(
        dstAddr uint64,
        myLba uint64,
        altLba uint64,
        entriesLba uint64,
        lastUsable uint64,
        diskGuidLo uint64,
        diskGuidHi uint64,
        entriesCrc uint32
    ) void {
        SipAbi.MemZero(dstAddr, 512UL)
        SipAbi.WriteU64(dstAddr + 0UL, SipServiceProtocol.GptHeaderMagic)
        SipAbi.WriteU32(dstAddr + 8UL, 0x00010000U)
        SipAbi.WriteU32(dstAddr + 12UL, 92U)
        SipAbi.WriteU32(dstAddr + 16UL, 0U)
        SipAbi.WriteU32(dstAddr + 20UL, 0U)
        SipAbi.WriteU64(dstAddr + 24UL, myLba)
        SipAbi.WriteU64(dstAddr + 32UL, altLba)
        SipAbi.WriteU64(dstAddr + 40UL, 34UL)
        SipAbi.WriteU64(dstAddr + 48UL, lastUsable)
        SipAbi.WriteU64(dstAddr + 56UL, diskGuidLo)
        SipAbi.WriteU64(dstAddr + 64UL, diskGuidHi)
        SipAbi.WriteU64(dstAddr + 72UL, entriesLba)
        SipAbi.WriteU32(dstAddr + 80UL, 128U)
        SipAbi.WriteU32(dstAddr + 84UL, 128U)
        SipAbi.WriteU32(dstAddr + 88UL, entriesCrc)
        let hdrCrc = ComputeCrc32Mem(dstAddr, 92UL)
        SipAbi.WriteU32(dstAddr + 16UL, hdrCrc)
    }

    /// Writes a spec-compliant 512-byte FAT32 Volume Boot Record into <paramref name="dstAddr"/>.
    /// @param dstAddr Writable 512-byte destination address.
    /// @param hiddenSectors Starting LBA of the partition.
    /// @param totalSectors Total sectors in the FAT32 partition.
    /// @param secPerClus Sectors per cluster (1).
    /// @param rsvdSec Reserved sector count (32).
    /// @param numFats Number of FAT copies (2).
    /// @param fatSz Sectors per FAT copy.
    private func BuildFat32BootSector(
        dstAddr uint64,
        hiddenSectors uint32,
        totalSectors uint32,
        secPerClus uint32,
        rsvdSec uint32,
        numFats uint32,
        fatSz uint32
    ) void {
        SipAbi.MemZero(dstAddr, 512UL)
        SipAbi.WriteU8(dstAddr + 0UL, 0xEBU)
        SipAbi.WriteU8(dstAddr + 1UL, 0x58U)
        SipAbi.WriteU8(dstAddr + 2UL, 0x90U)
        WriteAsciiBytes(dstAddr + 3UL, "BASALT  ")
        SipAbi.WriteU16(dstAddr + 11UL, 512U)
        SipAbi.WriteU8(dstAddr + 13UL, uint8(secPerClus))
        SipAbi.WriteU16(dstAddr + 14UL, uint16(rsvdSec))
        SipAbi.WriteU8(dstAddr + 16UL, uint8(numFats))
        SipAbi.WriteU8(dstAddr + 21UL, 0xF8U)
        SipAbi.WriteU16(dstAddr + 24UL, 32U)
        SipAbi.WriteU16(dstAddr + 26UL, 64U)
        SipAbi.WriteU32(dstAddr + 28UL, hiddenSectors)
        SipAbi.WriteU32(dstAddr + 32UL, totalSectors)
        SipAbi.WriteU32(dstAddr + 36UL, fatSz)
        SipAbi.WriteU32(dstAddr + 44UL, 2U)
        SipAbi.WriteU16(dstAddr + 48UL, 1U)
        SipAbi.WriteU16(dstAddr + 50UL, 6U)
        SipAbi.WriteU8(dstAddr + 64UL, 0x80U)
        SipAbi.WriteU8(dstAddr + 66UL, 0x29U)
        SipAbi.WriteU32(dstAddr + 67UL, 0xBA5A1701U)
        WriteAsciiBytes(dstAddr + 71UL, "BASALT ESP ")
        WriteAsciiBytes(dstAddr + 82UL, "FAT32   ")
        SipAbi.WriteU8(dstAddr + 510UL, 0x55U)
        SipAbi.WriteU8(dstAddr + 511UL, 0xAAU)
    }

    /// Writes a 512-byte FAT32 FSInfo sector into <paramref name="dstAddr"/>.
    /// @param dstAddr Writable 512-byte destination address.
    /// @param freeClusters Approximate count of free clusters.
    /// @param nextFree First free cluster hint.
    private func BuildFat32FsInfo(dstAddr uint64, freeClusters uint32, nextFree uint32) void {
        SipAbi.MemZero(dstAddr, 512UL)
        SipAbi.WriteU32(dstAddr + 0UL, 0x41615252U)
        SipAbi.WriteU32(dstAddr + 484UL, 0x61417272U)
        SipAbi.WriteU32(dstAddr + 488UL, freeClusters)
        SipAbi.WriteU32(dstAddr + 492UL, nextFree)
        SipAbi.WriteU32(dstAddr + 508UL, 0xAA550000U)
    }

    /// Writes one 32-byte FAT32 8.3 directory entry at <paramref name="dstAddr"/>.
    /// @param dstAddr Writable 32-byte destination address.
    /// @param short11 11-byte space-padded uppercase 8.3 filename.
    /// @param attr FAT attribute mask.
    /// @param firstCluster Starting cluster number.
    /// @param fileSize File byte size, or 0 for directories.
    private func WriteShortDirEntry(
        dstAddr uint64,
        short11[]uint8,
        attr uint8,
        firstCluster uint32,
        fileSize uint32
    ) void {
        SipAbi.MemZero(dstAddr, 32UL)
        var i int32 = 0
        while i < 11 {
            SipAbi.WriteU8(dstAddr + uint64(i), short11[i])
            i = i + 1
        }
        SipAbi.WriteU8(dstAddr + 11UL, attr)
        SipAbi.WriteU16(dstAddr + 16UL, FixedDosDate)
        SipAbi.WriteU16(dstAddr + 18UL, FixedDosDate)
        SipAbi.WriteU16(dstAddr + 20UL, uint16(firstCluster >> 16))
        SipAbi.WriteU16(dstAddr + 24UL, FixedDosDate)
        SipAbi.WriteU16(dstAddr + 26UL, uint16(firstCluster & 0xFFFFU))
        SipAbi.WriteU32(dstAddr + 28UL, fileSize)
    }

    /// Writes one 32-byte VFAT LFN entry holding up to 13 UTF-16LE characters.
    /// @param dstAddr Writable 32-byte destination address.
    /// @param name Original filename string.
    /// @param startIdx Starting character index inside <paramref name="name"/>.
    /// @param order 1-based sequence byte with 0x40 set on the highest chunk.
    /// @param checksum 8-bit VFAT short-name checksum.
    private func WriteLfnEntry(dstAddr uint64, name string, startIdx int32, order uint8, checksum uint8) void {
        SipAbi.MemZero(dstAddr, 32UL)
        SipAbi.WriteU8(dstAddr + 0UL, order)
        SipAbi.WriteU8(dstAddr + 11UL, 0x0FU)
        SipAbi.WriteU8(dstAddr + 13UL, checksum)
        let offs = [13]uint64{1UL, 3UL, 5UL, 7UL, 9UL, 14UL, 16UL, 18UL, 20UL, 22UL, 24UL, 28UL, 30UL}
        var i int32 = 0
        while i < 13 {
            let idx = startIdx + i
            let ch uint16 = if idx < name.Length {
                uint16(name[idx])
            } else if idx == name.Length {
                0x0000U
            } else {
                0xFFFFU
            }
            SipAbi.WriteU16(dstAddr + offs[i], ch)
            i = i + 1
        }
    }

    /// Extracts up to 13 ASCII characters from one 32-byte VFAT LFN entry into <paramref name="dstBuf"/>.
    /// @param entAddr Readable 32-byte LFN entry address.
    /// @param dstBuf Destination 64-byte filename buffer.
    /// @param baseIdx Starting character index inside <paramref name="dstBuf"/>.
    private func ExtractLfnChunk(entAddr uint64, dstBuf[]uint8, baseIdx int32) void {
        let offs = [13]uint64{1UL, 3UL, 5UL, 7UL, 9UL, 14UL, 16UL, 18UL, 20UL, 22UL, 24UL, 28UL, 30UL}
        var i int32 = 0
        while i < 13 && (baseIdx + i) < 63 {
            let u = SipAbi.ReadU16(entAddr + offs[i])
            if u == 0x0000U || u == 0xFFFFU {
                dstBuf[baseIdx + i] = 0U
                return
            }
            dstBuf[baseIdx + i] = if u < 128U {
                uint8(u)
            } else {
                63U
            }
            i = i + 1
        }
    }

    /// Attempts to encode <paramref name="name"/> directly as an uppercase 11-byte FAT 8.3 name without LFN entries.
    /// @param name Input ASCII filename.
    /// @param outShort11 Destination 11-byte array.
    /// @returns True when <paramref name="name"/> fits strictly within uppercase 8.3 rules.
    private func TryFormatPureShortName(name string, outShort11[]uint8) bool {
        var i int32 = 0
        while i < 11 {
            outShort11[i] = 32U
            i = i + 1
        }
        if name.Length == 0 {
            return false
        }
        var dot int32 = -1
        i = 0
        while i < name.Length {
            if uint8(name[i]) == 46U {
                if dot >= 0 {
                    return false
                }
                dot = i
            }
            i = i + 1
        }
        let baseLen = if dot >= 0 {
            dot
        } else {
            name.Length
        }
        let extLen = if dot >= 0 {
            name.Length - dot - 1
        } else {
            0
        }
        if baseLen == 0 || baseLen > 8 || extLen > 3 {
            return false
        }
        i = 0
        while i < baseLen {
            let c = uint8(name[i])
            if !IsValidShortUpperByte(c) {
                return false
            }
            outShort11[i] = c
            i = i + 1
        }
        i = 0
        while i < extLen {
            let c = uint8(name[dot + 1 + i])
            if !IsValidShortUpperByte(c) {
                return false
            }
            outShort11[8 + i] = c
            i = i + 1
        }
        return true
    }

    /// Generates a deterministic 11-byte `STEM~1EXT` short alias for a VFAT long filename.
    /// @param name Original filename.
    /// @param outShort11 Destination 11-byte array.
    private func BuildNumericShortAlias(name string, outShort11[]uint8) void {
        var i int32 = 0
        while i < 11 {
            outShort11[i] = 32U
            i = i + 1
        }
        var lastDot int32 = -1
        i = 0
        while i < name.Length {
            if uint8(name[i]) == 46U {
                lastDot = i
            }
            i = i + 1
        }
        let baseEnd = if lastDot > 0 {
            lastDot
        } else {
            name.Length
        }
        var bOut int32 = 0
        i = 0
        while i < baseEnd && bOut < 6 {
            let c = ToUpperByte(uint8(name[i]))
            if IsValidShortUpperByte(c) {
                outShort11[bOut] = c
                bOut = bOut + 1
            }
            i = i + 1
        }
        if bOut == 0 {
            outShort11[0] = 70U
            bOut = 1
        }
        outShort11[bOut] = 126U
        outShort11[bOut + 1] = 49U
        if lastDot > 0 {
            var eOut int32 = 0
            i = lastDot + 1
            while i < name.Length && eOut < 3 {
                let c = ToUpperByte(uint8(name[i]))
                if IsValidShortUpperByte(c) {
                    outShort11[8 + eOut] = c
                    eOut = eOut + 1
                }
                i = i + 1
            }
        }
    }

    /// Decodes an 11-byte FAT 8.3 short name into a dotted ASCII filename inside <paramref name="dstBuf"/>.
    /// @param short11 11-byte raw directory entry name.
    /// @param dstBuf Destination buffer (at least 16 bytes).
    /// @returns Valid decoded ASCII byte length.
    private func DecodeShortName83(short11[]uint8, dstBuf[]uint8) int32 {
        var baseLen int32 = 8
        while baseLen > 0 && short11[baseLen - 1] == 32U {
            baseLen = baseLen - 1
        }
        var extLen int32 = 3
        while extLen > 0 && short11[8 + extLen - 1] == 32U {
            extLen = extLen - 1
        }
        var pos int32 = 0
        var i int32 = 0
        while i < baseLen {
            dstBuf[pos] = short11[i]
            pos = pos + 1
            i = i + 1
        }
        if extLen > 0 {
            dstBuf[pos] = 46U
            pos = pos + 1
            i = 0
            while i < extLen {
                dstBuf[pos] = short11[8 + i]
                pos = pos + 1
                i = i + 1
            }
        }
        return pos
    }

    /// Computes the standard 8-bit VFAT checksum over an 11-byte short filename.
    /// @param short11 11-byte space-padded short filename.
    /// @returns 8-bit VFAT checksum.
    private func ComputeShortNameChecksum(short11[]uint8) uint8 {
        var sum uint32 = 0U
        var i int32 = 0
        while i < 11 {
            let rot = ((sum & 1U) << 7) | (sum >> 1)
            sum = (rot + uint32(short11[i])) & 0xFFU
            i = i + 1
        }
        return uint8(sum)
    }

    /// Checks whether <paramref name="c"/> is an allowed uppercase FAT 8.3 character.
    /// @param c ASCII byte to validate.
    /// @returns True when permitted in a pure uppercase 8.3 entry.
    private func IsValidShortUpperByte(c uint8) bool ->
    (c >= 65U && c <= 90U) || (c >= 48U && c <= 57U) || c == 95U || c == 45U

    /// Converts a lowercase ASCII letter to uppercase while leaving other bytes unchanged.
    /// @param c Input ASCII byte.
    /// @returns Uppercased ASCII byte.
    private func ToUpperByte(c uint8) uint8 ->
    if c >= 97U && c <= 122U {
        c - 32U
    } else {
        c
    }

    /// Writes ASCII bytes of <paramref name="s"/> directly to <paramref name="dstAddr"/>.
    /// @param dstAddr Writable Ring-3 destination address.
    /// @param s Source ASCII string.
    private func WriteAsciiBytes(dstAddr uint64, s string) void {
        var i int32 = 0
        while i < s.Length {
            SipAbi.WriteU8(dstAddr + uint64(i), uint8(s[i]))
            i = i + 1
        }
    }

    /// Populates the 256-entry IEEE CRC-32 lookup table using reflected polynomial 0xEDB88320.
    private func InitCrc32Table() void {
        var i uint32 = 0U
        while i < 256U {
            var c = i
            var b int32 = 0
            while b < 8 {
                c = if (c & 1U) != 0U {
                    0xEDB88320U ^ (c >> 1)
                } else {
                    c >> 1
                }
                b = b + 1
            }
            _crcTable[int32(i)] = c
            i = i + 1U
        }
    }

    /// Computes standard IEEE CRC-32 over <paramref name="len"/> mapped bytes starting at <paramref name="vaddr"/>.
    /// @param vaddr Readable Ring-3 virtual base address.
    /// @param len Byte length to checksum.
    /// @returns 32-bit IEEE CRC-32 digest.
    private func ComputeCrc32Mem(vaddr uint64, len uint64) uint32 {
        var crc uint32 = 0xFFFFFFFFU
        var i uint64 = 0UL
        while i < len {
            let b = uint32(SipAbi.ReadU8(vaddr + i))
            crc = _crcTable[int32((crc ^ b) & 0xFFU)] ^ (crc >> 8)
            i = i + 1UL
        }
        return crc ^ 0xFFFFFFFFU
    }

    /// Allocates the next monotonic RPC correlation identifier for the block session.
    /// @returns Non-zero 64-bit correlation identifier.
    private func AllocReq() uint64 {
        let id = _reqId
        _reqId = _reqId + 1UL
        return id
    }
}
