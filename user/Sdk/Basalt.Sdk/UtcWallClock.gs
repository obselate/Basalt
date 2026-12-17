package Basalt.Sip.Common

/// Monotonic Ring-3 UTC wall-clock tracker anchored to UEFI GetTime or RFC 4330 SNTPv4 with proleptic Gregorian calendar conversion and ISO-8601 UTC formatting.
public shared class UtcWallClock {
    /// Clock source bit indicating anchoring from pre-ExitBootServices UEFI GetTime RTC.
    public const SourceUefiRtc uint32 = 1U

    /// Clock source bit indicating anchoring from an authenticated RFC 4330 SNTPv4 network sync.
    public const SourceSntpSync uint32 = 2U

    /// Anchor Unix UTC epoch seconds.
    private var _anchorUtcSec uint64 = 0UL

    /// Hardware monotonic cycle counter paired with <see cref="_anchorUtcSec"/>.
    private var _anchorCycles uint64 = 0UL

    /// Calibrated hardware cycle counter frequency in Hertz.
    private var _tscHz uint64 = 2000000000UL

    /// Initial Unix UTC seconds captured at boot from UEFI GetTime, or 0 if unavailable.
    public var BootUtcSeconds uint64 = 0UL

    /// Active UTC clock source bitmask (SourceUefiRtc and/or SourceSntpSync).
    public var SourceFlags uint32 = 0U

    /// Initializes the monotonic UTC clock from a validated 128-byte BasaltBootPlatformExt block and calibrated cycle frequency.
    /// @param extVaddr Mapped readable virtual address of BasaltBootPlatformExt, or 0.
    /// @param tscHz Calibrated hardware cycle counter frequency in Hertz.
    public func InitializeFromPlatformExt(extVaddr uint64, tscHz uint64) void {
        _tscHz = if tscHz >= 1000000UL {
            tscHz
        } else {
            2000000000UL
        }
        _anchorUtcSec = 0UL
        _anchorCycles = 0UL
        BootUtcSeconds = 0UL
        SourceFlags = 0U
        if extVaddr == 0UL || SipAbi.ReadU64(extVaddr + 0x00UL) != HardwareCsprng.PlatformExtMagic {
            return
        }
        let bootUtc = SipAbi.ReadU64(extVaddr + 0x10UL)
        let bootCycles = SipAbi.ReadU64(extVaddr + 0x18UL)
        let utcFlags = SipAbi.ReadU32(extVaddr + 0x20UL)
        if bootUtc > 0UL && (utcFlags & SourceUefiRtc) != 0U {
            BootUtcSeconds = bootUtc
            _anchorUtcSec = bootUtc
            _anchorCycles = bootCycles
            SourceFlags = utcFlags
        }
    }

    /// Updates the UTC wall-clock anchor from an RFC 4330 SNTPv4 response or authorized admin sync.
    /// @param unixUtcSeconds Authoritative Unix UTC seconds since 1970-01-01T00:00:00Z.
    /// @param sampleCycles Hardware cycle counter captured alongside <paramref name="unixUtcSeconds"/>.
    public func UpdateFromSntp(unixUtcSeconds uint64, sampleCycles uint64) void {
        if unixUtcSeconds == 0UL {
            return
        }
        _anchorUtcSec = unixUtcSeconds
        _anchorCycles = sampleCycles
        SourceFlags = SourceFlags | SourceSntpSync
    }

    /// Reports whether the wall clock has been anchored to either UEFI RTC or SNTP.
    /// @returns True when <see cref="NowUnixSeconds"/> returns a valid UTC timestamp.
    public func IsAnchored() bool -> _anchorUtcSec > 0UL

    /// Returns the current Unix UTC epoch seconds computed monotonically from the active anchor and hardware cycle counter.
    /// @returns Current Unix UTC seconds, or 0 when no UTC anchor is active.
    public func NowUnixSeconds() uint64 {
        if _anchorUtcSec == 0UL {
            return 0UL
        }
        let nowCycles = SipAbi.ReadTsc()
        if nowCycles <= _anchorCycles {
            return _anchorUtcSec
        }
        let elapsedCycles = nowCycles - _anchorCycles
        return _anchorUtcSec + (elapsedCycles / _tscHz)
    }

    /// Converts a validated proleptic Gregorian UTC calendar date into Unix epoch seconds since 1970-01-01T00:00:00Z.
    /// @param year Gregorian year (1970..9999).
    /// @param month Month index (1..12).
    /// @param day Day of month (1..31).
    /// @param hour Hour (0..23).
    /// @param minute Minute (0..59).
    /// @param second Second (0..60).
    /// @param outUnixSec Receives Unix UTC seconds on success, or 0 on validation failure.
    /// @returns True when the calendar components are valid.
    public func TryCalendarToUnixSeconds(
        year uint32,
        month uint32,
        day uint32,
        hour uint32,
        minute uint32,
        second uint32,
        out outUnixSec uint64
    ) bool {
        outUnixSec = 0UL
        if year < 1970U || year > 9999U || month < 1U || month > 12U || hour > 23U || minute > 59U || second > 60U {
            return false
        }
        let maxDay = DaysInMonth(year, month)
        if day < 1U || day > maxDay {
            return false
        }
        let secClamped = if second == 60U {
            59UL
        } else {
            uint64(second)
        }
        let yAdj = if month <= 2U {
            1L
        } else {
            0L
        }
        let y = int64(year) - yAdj
        let eraNum = if y >= 0L {
            y
        } else {
            y - 399L
        }
        let era = eraNum / 400L
        let yoe = uint64(y - (era * 400L))
        let mAdj = if month > 2U {
            uint64(month - 3U)
        } else {
            uint64(month + 9U)
        }
        let doy = (((153UL * mAdj) + 2UL) / 5UL) + uint64(day - 1U)
        let doe = (yoe * 365UL) + (yoe / 4UL) - (yoe / 100UL) + doy
        let days = (era * 146097L) + int64(doe) - 719468L
        if days < 0L {
            return false
        }
        outUnixSec = (uint64(days) * 86400UL) + (uint64(hour) * 3600UL) + (uint64(minute) * 60UL) + secClamped
        return true
    }

    /// Formats <paramref name="unixSec"/> as a 20-byte ISO-8601 UTC string ("YYYY-MM-DDTHH:MM:SSZ") into <paramref name="dst"/>.
    /// @param unixSec Unix UTC epoch seconds.
    /// @param dst Destination ASCII byte buffer.
    /// @param offset Starting index inside <paramref name="dst"/> (must have at least 20 bytes available).
    /// @returns Number of bytes written (20 on success, or 0 if capacity is insufficient).
    public func FormatIso8601Utc(unixSec uint64, dst[]uint8, offset int32) int32 {
        if offset < 0 || (offset + 20) > dst.Length {
            return 0
        }
        let days = unixSec / 86400UL
        let rem = unixSec % 86400UL
        let hour = uint32(rem / 3600UL)
        let minute = uint32((rem % 3600UL) / 60UL)
        let second = uint32(rem % 60UL)

        let z = days + 719468UL
        let era = z / 146097UL
        let doe = z - (era * 146097UL)
        let yoe = (doe - (doe / 1460UL) + (doe / 36524UL) - (doe / 146096UL)) / 365UL
        let y = yoe + (era * 400UL)
        let doy = doe - ((365UL * yoe) + (yoe / 4UL) - (yoe / 100UL))
        let mp = ((5UL * doy) + 2UL) / 153UL
        let day = uint32(doy - (((153UL * mp) + 2UL) / 5UL) + 1UL)
        let monthU64 = if mp < 10UL {
            mp + 3UL
        } else {
            mp - 9UL
        }
        let month = uint32(monthU64)
        let yearU64 = if month <= 2U {
            y + 1UL
        } else {
            y
        }
        let year = uint32(yearU64)

        WriteDec4(dst, offset + 0, year)
        dst[offset + 4] = 0x2DU
        WriteDec2(dst, offset + 5, month)
        dst[offset + 7] = 0x2DU
        WriteDec2(dst, offset + 8, day)
        dst[offset + 10] = 0x54U
        WriteDec2(dst, offset + 11, hour)
        dst[offset + 13] = 0x3AU
        WriteDec2(dst, offset + 14, minute)
        dst[offset + 16] = 0x3AU
        WriteDec2(dst, offset + 17, second)
        dst[offset + 19] = 0x5AU
        return 20
    }

    /// Writes a 4-digit decimal number zero-padded into <paramref name="dst"/>.
    /// @param dst Destination ASCII byte array.
    /// @param pos Starting write offset.
    /// @param val Unsigned integer value (0..9999).
    private func WriteDec4(dst[]uint8, pos int32, val uint32) void {
        let clamped = val % 10000U
        dst[pos + 0] = uint8(0x30U + (clamped / 1000U))
        dst[pos + 1] = uint8(0x30U + ((clamped / 100U) % 10U))
        dst[pos + 2] = uint8(0x30U + ((clamped / 10U) % 10U))
        dst[pos + 3] = uint8(0x30U + (clamped % 10U))
    }

    /// Writes a 2-digit decimal number zero-padded into <paramref name="dst"/>.
    /// @param dst Destination ASCII byte array.
    /// @param pos Starting write offset.
    /// @param val Unsigned integer value (0..99).
    private func WriteDec2(dst[]uint8, pos int32, val uint32) void {
        let clamped = val % 100U
        dst[pos + 0] = uint8(0x30U + (clamped / 10U))
        dst[pos + 1] = uint8(0x30U + (clamped % 10U))
    }

    /// Returns the number of days in <paramref name="month"/> of Gregorian <paramref name="year"/>.
    /// @param year Gregorian year.
    /// @param month Month index (1..12).
    /// @returns Days in the specified month (28..31).
    private func DaysInMonth(year uint32, month uint32) uint32 {
        if month == 2U {
            let leap = ((year % 4U) == 0U && (year % 100U) != 0U) || ((year % 400U) == 0U)
            return if leap {
                29U
            } else {
                28U
            }
        }
        if month == 4U || month == 6U || month == 9U || month == 11U {
            return 30U
        }
        return 31U
    }
}
