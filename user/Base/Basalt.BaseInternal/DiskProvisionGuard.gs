package Basalt.Sip.Common

/// Non-destructive GPT provisioning guard enforcing disk layout classification, read-only lockouts over pre-existing foreign and BasaltFS partitions, and explicit erase authorization.
public class DiskProvisionGuard {
    /// Maximum pre-existing foreign GPT partitions tracked for permanent write protection.
    public const MaxForeignPartitions int32 = 32

    /// Starting 512-byte LBAs of pre-existing foreign GPT partitions captured at device discovery.
    public let ForeignFirst[]uint64

    /// Inclusive ending 512-byte LBAs of pre-existing foreign GPT partitions captured at device discovery.
    public let ForeignLast[]uint64

    /// Number of protected pre-existing foreign GPT partition intervals recorded in this guard.
    public var ForeignCount int32

    /// Starting 512-byte LBA of the active EFI System Partition, or 0 when none is present.
    public var EspFirst uint64

    /// Inclusive ending 512-byte LBA of the active EFI System Partition, or 0 when none is present.
    public var EspLast uint64

    /// Starting 512-byte LBA of the active BasaltFS partition, or 0 when none is present.
    public var BasaltFirst uint64

    /// Inclusive ending 512-byte LBA of the active BasaltFS partition, or 0 when none is present.
    public var BasaltLast uint64

    /// Driver-classified disk layout state (SipServiceProtocol.DiskLayout*).
    public var LayoutState uint32

    /// True when the block device advertises 512-byte logical sectors.
    public var SectorSizeOk bool

    /// True once pre-existing foreign partition intervals have been locked from initial discovery.
    private var _foreignLocked bool

    /// True once initial scan captured pre-existing BasaltFS partition bounds.
    private var _initialLockDone bool

    /// Starting 512-byte LBA of a BasaltFS partition present at initial scan (never raw-writable), or 0.
    private var _existingBasaltFirst uint64

    /// Inclusive ending 512-byte LBA of a BasaltFS partition present at initial scan, or 0.
    private var _existingBasaltLast uint64

    /// True when more than <see cref="MaxForeignPartitions"/> foreign partitions or an out-of-range entry were observed, failing closed on all writes.
    private var _foreignOverflow bool

    /// True after an explicit BlkOpAuthorizeErase call unlocked partition table writes until the next scan or rebind.
    private var _eraseAuthorized bool

    /// Precomputed 256-entry IEEE 802.3 CRC-32 lookup table.
    private let _crcTable[]uint32

    /// Initializes an empty provisioning guard prior to disk inspection.
    public init() {
        ForeignFirst = [32]uint64{}
        ForeignLast = [32]uint64{}
        ForeignCount = 0
        EspFirst = 0UL
        EspLast = 0UL
        BasaltFirst = 0UL
        BasaltLast = 0UL
        LayoutState = SipServiceProtocol.DiskLayoutUnreadable
        SectorSizeOk = true
        _foreignLocked = false
        _initialLockDone = false
        _existingBasaltFirst = 0UL
        _existingBasaltLast = 0UL
        _foreignOverflow = false
        _eraseAuthorized = false
        _crcTable = [256]uint32{}
        InitCrc32Table()
    }

    /// Resets mutable ESP, BasaltFS, layout, and erase-authorization state before a scan while preserving locked pre-existing intervals once discovered.
    public func BeginScan() void {
        EspFirst = 0UL
        EspLast = 0UL
        BasaltFirst = 0UL
        BasaltLast = 0UL
        LayoutState = SipServiceProtocol.DiskLayoutUnreadable
        _eraseAuthorized = false
        if !_foreignLocked {
            ForeignCount = 0
            _foreignOverflow = false
            _existingBasaltFirst = 0UL
            _existingBasaltLast = 0UL
        }
    }

    /// Freezes the discovered pre-existing foreign and BasaltFS partition intervals so later updates cannot unprotect them.
    public func LockForeignIntervals() void {
        if !_initialLockDone {
            _existingBasaltFirst = BasaltFirst
            _existingBasaltLast = BasaltLast
            _initialLockDone = true
        }
        _foreignLocked = true
    }

    /// Explicitly unlocks partition table writes and clears recorded foreign intervals until the next rebind after admin confirmation.
    public func AuthorizeErase() void {
        ForeignCount = 0
        _foreignOverflow = false
        _foreignLocked = false
        _initialLockDone = true
        _existingBasaltFirst = 0UL
        _existingBasaltLast = 0UL
        EspFirst = 0UL
        EspLast = 0UL
        BasaltFirst = 0UL
        BasaltLast = 0UL
        _eraseAuthorized = true
    }

    /// Returns true when a partition-table overflow or invalid entry forced fail-closed write lockout.
    /// @returns True when overflow lockout is active.
    public func HasForeignOverflow() bool -> _foreignOverflow

    /// Classifies one 128-byte GPT partition entry and records it as ESP, BasaltFS, or a write-protected foreign partition.
    /// @param typeLow Low 64 bits of the GPT partition type GUID.
    /// @param typeHigh High 64 bits of the GPT partition type GUID.
    /// @param firstLba Starting 512-byte sector LBA of the partition.
    /// @param lastLba Inclusive ending 512-byte sector LBA of the partition.
    /// @param totalSectors Total 512-byte sectors on the physical disk.
    public func RecordPartitionEntry(
        typeLow uint64,
        typeHigh uint64,
        firstLba uint64,
        lastLba uint64,
        totalSectors uint64
    ) void {
        if typeLow == 0UL && typeHigh == 0UL {
            return
        }
        if totalSectors < 68UL || firstLba < 34UL || lastLba < firstLba || lastLba > (totalSectors - 34UL) {
            _foreignOverflow = true
            return
        }
        if typeLow == SipServiceProtocol.EspPartitionGuidLow && typeHigh == SipServiceProtocol.EspPartitionGuidHigh {
            if EspFirst == 0UL {
                EspFirst = firstLba
                EspLast = lastLba
                return
            }
        } else if typeLow == SipServiceProtocol.BasaltFsPartitionGuidLow &&
            typeHigh == SipServiceProtocol.BasaltFsPartitionGuidHigh {
            if BasaltFirst == 0UL {
                BasaltFirst = firstLba
                BasaltLast = lastLba
                return
            }
        }
        if !_foreignLocked {
            if ForeignCount < MaxForeignPartitions {
                ForeignFirst[ForeignCount] = firstLba
                ForeignLast[ForeignCount] = lastLba
                ForeignCount = ForeignCount + 1
            } else {
                _foreignOverflow = true
            }
        }
    }

    /// Returns the initial running CRC-32 state prior to incremental updates.
    /// @returns Initial inverted CRC-32 accumulator (`0xFFFFFFFFU`).
    public func Crc32Init() uint32 -> 0xFFFFFFFFU

    /// Feeds <paramref name="len"/> bytes from <paramref name="vaddr"/> into an incremental IEEE 802.3 CRC-32 state.
    /// @param crc Current running CRC-32 accumulator.
    /// @param vaddr Readable Ring-3 virtual address of input bytes.
    /// @param len Byte length to hash.
    /// @returns Updated running CRC-32 accumulator.
    public func Crc32Update(crc uint32, vaddr uint64, len uint64) uint32 {
        var cur = crc
        var i uint64 = 0UL
        while i < len {
            let b = uint32(SipAbi.ReadU8(vaddr + i))
            cur = (cur >> 8) ^ _crcTable[int32((cur ^ b) & 0xFFU)]
            i = i + 1UL
        }
        return cur
    }

    /// Feeds one byte value into an incremental IEEE 802.3 CRC-32 state.
    /// @param crc Current running CRC-32 accumulator.
    /// @param value Byte value to hash.
    /// @returns Updated running CRC-32 accumulator.
    public func Crc32UpdateByte(crc uint32, value uint8) uint32 ->
    (crc >> 8) ^ _crcTable[int32((crc ^ uint32(value)) & 0xFFU)]

    /// Finalizes an incremental IEEE 802.3 CRC-32 accumulator.
    /// @param crc Running CRC-32 accumulator.
    /// @returns Final IEEE 802.3 CRC-32 checksum.
    public func Crc32Finish(crc uint32) uint32 -> crc ^ 0xFFFFFFFFU

    /// Inspects a 512-byte MBR sector at <paramref name="mbrVaddr"/> for the 0x55AA signature and any 0xEE protective partition entry.
    /// @param mbrVaddr Readable Ring-3 virtual address of LBA 0 (512 bytes).
    /// @param outHasSig Receives true when bytes 510..511 equal 0x55AA.
    /// @param outHasEe Receives true when any of the four MBR partition records has partition type 0xEE.
    public func InspectMbr(mbrVaddr uint64, out outHasSig bool, out outHasEe bool) void {
        outHasSig = SipAbi.ReadU16(mbrVaddr + 510UL) == 0xAA55U
        outHasEe = false
        var i uint64 = 0UL
        while i < 4UL {
            if SipAbi.ReadU8(mbrVaddr + 0x1BEUL + (i * 16UL) + 4UL) == 0xEEU {
                outHasEe = true
                return
            }
            i = i + 1UL
        }
    }

    /// Validates a 512-byte primary GPT header at <paramref name="hdrVaddr"/> including signature, header size, header CRC-32, MyLBA=1, entry layout (128 x 128 at LBA 2), and usable LBA bounds.
    /// @param hdrVaddr Readable Ring-3 virtual address of LBA 1 (512 bytes).
    /// @param totalSectors Total 512-byte sectors on the disk.
    /// @param outAltLba Receives AlternateLBA from the header.
    /// @param outFirstUsable Receives FirstUsableLBA from the header.
    /// @param outLastUsable Receives LastUsableLBA from the header.
    /// @param outEntriesCrc Receives expected CRC-32 of the 16 KB partition entry array.
    /// @returns True when the primary GPT header passes every structural and checksum check.
    public func VerifyPrimaryGptHeader(
        hdrVaddr uint64,
        totalSectors uint64,
        out outAltLba uint64,
        out outFirstUsable uint64,
        out outLastUsable uint64,
        out outEntriesCrc uint32
    ) bool {
        outAltLba = 0UL
        outFirstUsable = 0UL
        outLastUsable = 0UL
        outEntriesCrc = 0U
        if totalSectors < 68UL {
            return false
        }
        if SipAbi.ReadU64(hdrVaddr + 0UL) != SipServiceProtocol.GptHeaderMagic {
            return false
        }
        let hdrSize = SipAbi.ReadU32(hdrVaddr + 12UL)
        if hdrSize < 92U || hdrSize > 512U {
            return false
        }
        let expectedHdrCrc = SipAbi.ReadU32(hdrVaddr + 16UL)
        var crc = Crc32Init()
        crc = Crc32Update(crc, hdrVaddr, 16UL)
        crc = Crc32UpdateByte(crc, 0U)
        crc = Crc32UpdateByte(crc, 0U)
        crc = Crc32UpdateByte(crc, 0U)
        crc = Crc32UpdateByte(crc, 0U)
        crc = Crc32Update(crc, hdrVaddr + 20UL, uint64(hdrSize) - 20UL)
        if Crc32Finish(crc) != expectedHdrCrc {
            return false
        }

        let myLba = SipAbi.ReadU64(hdrVaddr + 24UL)
        let altLba = SipAbi.ReadU64(hdrVaddr + 32UL)
        let firstUsable = SipAbi.ReadU64(hdrVaddr + 40UL)
        let lastUsable = SipAbi.ReadU64(hdrVaddr + 48UL)
        let partLba = SipAbi.ReadU64(hdrVaddr + 72UL)
        let numEnt = SipAbi.ReadU32(hdrVaddr + 80UL)
        let entSize = SipAbi.ReadU32(hdrVaddr + 84UL)
        let entCrc = SipAbi.ReadU32(hdrVaddr + 88UL)
        if myLba != 1UL ||
            altLba < 34UL ||
            altLba >= totalSectors ||
            firstUsable < 34UL ||
            lastUsable < firstUsable ||
            lastUsable > (totalSectors - 34UL) ||
            partLba != 2UL ||
            numEnt != 128U ||
            entSize != 128U {
            return false
        }
        outAltLba = altLba
        outFirstUsable = firstUsable
        outLastUsable = lastUsable
        outEntriesCrc = entCrc
        return true
    }

    /// Computes the final SipServiceProtocol.DiskLayout* state from scanned disk observations and stores it in <see cref="LayoutState"/>.
    /// @param sectorSizeOk True when logical sector size is 512 bytes.
    /// @param readOk True when every required read succeeded.
    /// @param totalSectors Total physical 512-byte sectors on the disk.
    /// @param wholeDiskBasalt True when whole-disk BasaltFS or superfloppy filesystem contents were detected.
    /// @param hasMbrSig True when LBA 0 carries the 0x55AA signature.
    /// @param hasEe True when LBA 0 contains a 0xEE protective MBR entry.
    /// @param hasPrimaryGptSig True when LBA 1 starts with "EFI PART".
    /// @param primaryGptValid True when the primary GPT header, entries CRC-32, and all used entry bounds passed validation.
    /// @param altLba AlternateLBA reported by the primary GPT header.
    /// @param trailing33AllZero True when the last 33 sectors on disk are completely zero (grown virtual disk).
    /// @param hasBackupGptSig True when the final LBA starts with "EFI PART".
    /// @param headAndTail1MbAllZero True when every byte of the first 1 MB and last 1 MB is zero.
    /// @returns Classified SipServiceProtocol.DiskLayout* constant.
    public func ClassifyLayout(
        sectorSizeOk bool,
        readOk bool,
        totalSectors uint64,
        wholeDiskBasalt bool,
        hasMbrSig bool,
        hasEe bool,
        hasPrimaryGptSig bool,
        primaryGptValid bool,
        altLba uint64,
        trailing33AllZero bool,
        hasBackupGptSig bool,
        headAndTail1MbAllZero bool
    ) uint32 {
        var state = SipServiceProtocol.DiskLayoutData
        if !sectorSizeOk || !readOk || totalSectors < 68UL {
            state = SipServiceProtocol.DiskLayoutUnreadable
        } else if wholeDiskBasalt {
            state = SipServiceProtocol.DiskLayoutData
        } else if hasMbrSig && hasEe {
            let safeTail = altLba == (totalSectors - 1UL) || trailing33AllZero
            state = if primaryGptValid && !_foreignOverflow && safeTail {
                SipServiceProtocol.DiskLayoutGpt
            } else {
                SipServiceProtocol.DiskLayoutGptBad
            }
        } else if hasMbrSig {
            state = SipServiceProtocol.DiskLayoutMbr
        } else if hasEe || hasPrimaryGptSig || hasBackupGptSig {
            state = SipServiceProtocol.DiskLayoutGptBad
        } else if headAndTail1MbAllZero {
            state = SipServiceProtocol.DiskLayoutBlank
        } else {
            state = SipServiceProtocol.DiskLayoutData
        }
        LayoutState = state
        return state
    }

    /// Validates whether an admin provisioning write covering <paramref name="sectorCount"/> sectors from <paramref name="rawLba"/> is strictly non-destructive.
    /// @param rawLba Starting physical 512-byte sector LBA.
    /// @param sectorCount Number of 512-byte sectors to write.
    /// @param totalSectors Total physical 512-byte sectors on the disk.
    /// @returns True when the write does not overlap any foreign or pre-existing BasaltFS partition and is permitted by layout state or erase authorization.
    public func IsWriteRangeAllowed(rawLba uint64, sectorCount uint64, totalSectors uint64) bool {
        if _foreignOverflow ||
            !SectorSizeOk ||
            sectorCount == 0UL ||
            totalSectors < 68UL ||
            rawLba >= totalSectors ||
            sectorCount > (totalSectors - rawLba) {
            return false
        }
        let endLba = rawLba + sectorCount - 1UL

        var i int32 = 0
        while i < ForeignCount {
            if rawLba <= ForeignLast[i] && endLba >= ForeignFirst[i] {
                return false
            }
            i = i + 1
        }

        if _existingBasaltFirst >= 34UL && rawLba <= _existingBasaltLast && endLba >= _existingBasaltFirst {
            return false
        }

        if (rawLba <= 33UL && endLba <= 33UL) || (rawLba >= (totalSectors - 33UL) && endLba < totalSectors) {
            return LayoutState == SipServiceProtocol.DiskLayoutBlank ||
                LayoutState == SipServiceProtocol.DiskLayoutGpt ||
                _eraseAuthorized
        }
        if EspFirst >= 34UL && EspLast >= EspFirst && rawLba >= EspFirst && endLba <= EspLast {
            return true
        }
        if BasaltFirst >= 34UL && BasaltLast >= BasaltFirst && rawLba >= BasaltFirst && endLba <= BasaltLast {
            return true
        }
        return false
    }

    /// Populates the 256-entry IEEE 802.3 CRC-32 lookup table.
    private func InitCrc32Table() void {
        var i uint32 = 0U
        while i < 256U {
            var c = i
            var b int32 = 0
            while b < 8 {
                if (c & 1U) != 0U {
                    c = 0xEDB88320U ^ (c >> 1)
                } else {
                    c = c >> 1
                }
                b = b + 1
            }
            _crcTable[int32(i)] = c
            i = i + 1U
        }
    }
}
