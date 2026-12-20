package Basalt.Sip.Common

/// Non-destructive GPT provisioning guard enforcing read-only lockouts over pre-existing foreign partitions while permitting writes strictly to GPT tables, EFI System Partitions, and BasaltFS partitions.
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

    /// Starting 512-byte LBA of the active BasaltFS v2 partition, or 0 when none is present.
    public var BasaltFirst uint64

    /// Inclusive ending 512-byte LBA of the active BasaltFS v2 partition, or 0 when none is present.
    public var BasaltLast uint64

    /// True once pre-existing foreign partition intervals have been locked from initial discovery.
    private var _foreignLocked bool

    /// True when more than <see cref="MaxForeignPartitions"/> foreign partitions were observed, failing closed on all writes.
    private var _foreignOverflow bool

    /// Initializes an empty provisioning guard prior to GPT inspection.
    public init() {
        ForeignFirst = [32]uint64{}
        ForeignLast = [32]uint64{}
        ForeignCount = 0
        EspFirst = 0UL
        EspLast = 0UL
        BasaltFirst = 0UL
        BasaltLast = 0UL
        _foreignLocked = false
        _foreignOverflow = false
    }

    /// Resets mutable ESP and BasaltFS partition bounds before a GPT scan while preserving locked foreign intervals once discovered.
    public func BeginScan() void {
        EspFirst = 0UL
        EspLast = 0UL
        BasaltFirst = 0UL
        BasaltLast = 0UL
        if !_foreignLocked {
            ForeignCount = 0
            _foreignOverflow = false
        }
    }

    /// Freezes the discovered pre-existing foreign partition intervals so later GPT updates cannot unprotect them.
    public func LockForeignIntervals() void {
        _foreignLocked = true
    }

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
        if (typeLow == 0UL && typeHigh == 0UL) || firstLba < 34UL || lastLba < firstLba || lastLba >= totalSectors {
            return
        }
        if typeLow == SipServiceProtocol.EspPartitionGuidLow && typeHigh == SipServiceProtocol.EspPartitionGuidHigh {
            if EspFirst == 0UL {
                EspFirst = firstLba
                EspLast = lastLba
            }
            return
        }
        if typeLow == SipServiceProtocol.BasaltFsPartitionGuidLow &&
            typeHigh == SipServiceProtocol.BasaltFsPartitionGuidHigh {
            if BasaltFirst == 0UL {
                BasaltFirst = firstLba
                BasaltLast = lastLba
            }
            return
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

    /// Validates whether an admin provisioning write covering <paramref name="sectorCount"/> sectors from <paramref name="rawLba"/> is strictly non-destructive.
    /// @param rawLba Starting physical 512-byte sector LBA.
    /// @param sectorCount Number of 512-byte sectors to write.
    /// @param totalSectors Total physical 512-byte sectors on the disk.
    /// @returns True when the write does not overlap any foreign partition and falls inside GPT metadata, an ESP, or a BasaltFS partition.
    public func IsWriteRangeAllowed(rawLba uint64, sectorCount uint64, totalSectors uint64) bool {
        if _foreignOverflow ||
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

        if rawLba <= 33UL && endLba <= 33UL {
            return true
        }
        if rawLba >= (totalSectors - 33UL) && endLba < totalSectors {
            return true
        }
        if EspFirst >= 34UL && EspLast >= EspFirst && rawLba >= EspFirst && endLba <= EspLast {
            return true
        }
        if BasaltFirst >= 34UL && BasaltLast >= BasaltFirst && rawLba >= BasaltFirst && endLba <= BasaltLast {
            return true
        }
        return false
    }
}
