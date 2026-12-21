namespace Basalt.Sip.Common
{
    /// <summary>Monotonic Ring-3 UTC wall-clock tracker anchored to UEFI GetTime or RFC 4330 SNTPv4 with proleptic Gregorian calendar conversion and ISO-8601 UTC formatting.</summary>
    public static class UtcWallClock
    {
        /// <summary>Clock source bit indicating anchoring from pre-ExitBootServices UEFI GetTime RTC.</summary>
        public const uint SourceUefiRtc = 1U;

        /// <summary>Clock source bit indicating anchoring from an authenticated RFC 4330 SNTPv4 network sync.</summary>
        public const uint SourceSntpSync = 2U;

        /// <summary>Anchor Unix UTC epoch seconds.</summary>
        private static ulong _anchorUtcSec;

        /// <summary>Hardware monotonic cycle counter paired with <see cref="_anchorUtcSec"/>.</summary>
        private static ulong _anchorCycles;

        /// <summary>Calibrated hardware cycle counter frequency in Hertz.</summary>
        private static ulong _tscHz = 2000000000UL;

        /// <summary>Initial Unix UTC seconds captured at boot from UEFI GetTime, or 0 if unavailable.</summary>
        public static ulong BootUtcSeconds;

        /// <summary>Active UTC clock source bitmask (SourceUefiRtc and/or SourceSntpSync).</summary>
        public static uint SourceFlags;

        /// <summary>Initializes the monotonic UTC clock from a validated 128-byte BasaltBootPlatformExt block and calibrated cycle frequency.</summary>
        /// <param name="extVaddr">Mapped readable virtual address of BasaltBootPlatformExt, or 0.</param>
        /// <param name="tscHz">Calibrated hardware cycle counter frequency in Hertz.</param>
        public static void InitializeFromPlatformExt(ulong extVaddr, ulong tscHz)
        {
            _tscHz = tscHz >= 1000000UL ? tscHz : 2000000000UL;
            _anchorUtcSec = 0UL;
            _anchorCycles = 0UL;
            BootUtcSeconds = 0UL;
            SourceFlags = 0U;
            if (extVaddr == 0UL || SipAbi.ReadU64(extVaddr + 0x00UL) != HardwareCsprng.PlatformExtMagic)
            {
                return;
            }
            ulong bootUtc = SipAbi.ReadU64(extVaddr + 0x10UL);
            ulong bootCycles = SipAbi.ReadU64(extVaddr + 0x18UL);
            uint utcFlags = SipAbi.ReadU32(extVaddr + 0x20UL);
            if (bootUtc > 0UL && (utcFlags & SourceUefiRtc) != 0U)
            {
                BootUtcSeconds = bootUtc;
                _anchorUtcSec = bootUtc;
                _anchorCycles = bootCycles;
                SourceFlags = utcFlags;
            }
        }

        /// <summary>Updates the UTC wall-clock anchor from an RFC 4330 SNTPv4 response or authorized admin sync.</summary>
        /// <param name="unixUtcSeconds">Authoritative Unix UTC seconds since 1970-01-01T00:00:00Z.</param>
        /// <param name="sampleCycles">Hardware cycle counter captured alongside <paramref name="unixUtcSeconds"/>.</param>
        public static void UpdateFromSntp(ulong unixUtcSeconds, ulong sampleCycles)
        {
            if (unixUtcSeconds == 0UL)
            {
                return;
            }
            _anchorUtcSec = unixUtcSeconds;
            _anchorCycles = sampleCycles;
            SourceFlags |= SourceSntpSync;
        }

        /// <summary>Anchors this process's monotonic UTC wall clock from Supervisor bootstrap metadata.</summary>
        /// <param name="unixUtcSeconds">Current Unix UTC seconds stamped by Supervisor at spawn.</param>
        /// <param name="sampleCycles">Hardware cycle counter captured alongside <paramref name="unixUtcSeconds"/>.</param>
        /// <param name="tscHz">Calibrated hardware cycle counter frequency in Hertz.</param>
        /// <param name="sourceFlags">Active clock source flags (`SourceUefiRtc` and/or `SourceSntpSync`).</param>
        public static void AnchorFromBootstrap(ulong unixUtcSeconds, ulong sampleCycles, ulong tscHz, uint sourceFlags)
        {
            if (unixUtcSeconds == 0UL)
            {
                return;
            }
            _tscHz = tscHz >= 1000000UL ? tscHz : 2000000000UL;
            BootUtcSeconds = unixUtcSeconds;
            _anchorUtcSec = unixUtcSeconds;
            _anchorCycles = sampleCycles;
            SourceFlags = sourceFlags;
        }

        /// <summary>Reports whether the wall clock has been anchored to either UEFI RTC or SNTP.</summary>
        /// <returns>True when <see cref="NowUnixSeconds"/> returns a valid UTC timestamp.</returns>
        public static bool IsAnchored() => _anchorUtcSec > 0UL;

        /// <summary>Returns the current Unix UTC epoch seconds computed monotonically from the active anchor and hardware cycle counter.</summary>
        /// <returns>Current Unix UTC seconds, or 0 when no UTC anchor is active.</returns>
        public static ulong NowUnixSeconds()
        {
            if (_anchorUtcSec == 0UL)
            {
                return 0UL;
            }
            ulong nowCycles = SipAbi.ReadTsc();
            if (nowCycles <= _anchorCycles)
            {
                return _anchorUtcSec;
            }
            ulong elapsedCycles = nowCycles - _anchorCycles;
            return _anchorUtcSec + (elapsedCycles / _tscHz);
        }

        /// <summary>Converts a validated proleptic Gregorian UTC calendar date into Unix epoch seconds since 1970-01-01T00:00:00Z.</summary>
        /// <param name="year">Gregorian year (1970..9999).</param>
        /// <param name="month">Month index (1..12).</param>
        /// <param name="day">Day of month (1..31).</param>
        /// <param name="hour">Hour (0..23).</param>
        /// <param name="minute">Minute (0..59).</param>
        /// <param name="second">Second (0..60).</param>
        /// <param name="outUnixSec">Receives Unix UTC seconds on success, or 0 on validation failure.</param>
        /// <returns>True when the calendar components are valid.</returns>
        public static bool TryCalendarToUnixSeconds(
            uint year,
            uint month,
            uint day,
            uint hour,
            uint minute,
            uint second,
            out ulong outUnixSec)
        {
            outUnixSec = 0UL;
            if (year < 1970U || year > 9999U || month < 1U || month > 12U || hour > 23U || minute > 59U || second > 60U)
            {
                return false;
            }
            uint maxDay = DaysInMonth(year, month);
            if (day < 1U || day > maxDay)
            {
                return false;
            }
            ulong secClamped = second == 60U ? 59UL : (ulong)second;
            long yAdj = month <= 2U ? 1L : 0L;
            long y = (long)year - yAdj;
            long eraNum = y >= 0L ? y : (y - 399L);
            long era = eraNum / 400L;
            ulong yoe = (ulong)(y - (era * 400L));
            ulong mAdj = month > 2U ? (ulong)(month - 3U) : (ulong)(month + 9U);
            ulong doy = (((153UL * mAdj) + 2UL) / 5UL) + (ulong)(day - 1U);
            ulong doe = (yoe * 365UL) + (yoe / 4UL) - (yoe / 100UL) + doy;
            long days = (era * 146097L) + (long)doe - 719468L;
            if (days < 0L)
            {
                return false;
            }
            outUnixSec = ((ulong)days * 86400UL) + ((ulong)hour * 3600UL) + ((ulong)minute * 60UL) + secClamped;
            return true;
        }

        /// <summary>Formats <paramref name="unixSec"/> as a 20-byte ISO-8601 UTC string ("YYYY-MM-DDTHH:MM:SSZ") into <paramref name="dst"/>.</summary>
        /// <param name="unixSec">Unix UTC epoch seconds.</param>
        /// <param name="dst">Destination ASCII byte buffer.</param>
        /// <param name="offset">Starting index inside <paramref name="dst"/> (must have at least 20 bytes available).</param>
        /// <returns>Number of bytes written (20 on success, or 0 if capacity is insufficient).</returns>
        public static int FormatIso8601Utc(ulong unixSec, byte[] dst, int offset)
        {
            if (dst == null || offset < 0 || (offset + 20) > dst.Length)
            {
                return 0;
            }
            ulong days = unixSec / 86400UL;
            ulong rem = unixSec % 86400UL;
            uint hour = (uint)(rem / 3600UL);
            uint minute = (uint)((rem % 3600UL) / 60UL);
            uint second = (uint)(rem % 60UL);

            ulong z = days + 719468UL;
            ulong era = z / 146097UL;
            ulong doe = z - (era * 146097UL);
            ulong yoe = (doe - (doe / 1460UL) + (doe / 36524UL) - (doe / 146096UL)) / 365UL;
            ulong y = yoe + (era * 400UL);
            ulong doy = doe - ((365UL * yoe) + (yoe / 4UL) - (yoe / 100UL));
            ulong mp = ((5UL * doy) + 2UL) / 153UL;
            uint day = (uint)(doy - (((153UL * mp) + 2UL) / 5UL) + 1UL);
            uint month = (uint)(mp < 10UL ? (mp + 3UL) : (mp - 9UL));
            uint year = (uint)(month <= 2U ? (y + 1UL) : y);

            WriteDec4(dst, offset + 0, year);
            dst[offset + 4] = 0x2D;
            WriteDec2(dst, offset + 5, month);
            dst[offset + 7] = 0x2D;
            WriteDec2(dst, offset + 8, day);
            dst[offset + 10] = 0x54;
            WriteDec2(dst, offset + 11, hour);
            dst[offset + 13] = 0x3A;
            WriteDec2(dst, offset + 14, minute);
            dst[offset + 16] = 0x3A;
            WriteDec2(dst, offset + 17, second);
            dst[offset + 19] = 0x5A;
            return 20;
        }

        /// <summary>Writes a 4-digit decimal number zero-padded into <paramref name="dst"/>.</summary>
        /// <param name="dst">Destination ASCII byte array.</param>
        /// <param name="pos">Starting write offset.</param>
        /// <param name="val">Unsigned integer value (0..9999).</param>
        private static void WriteDec4(byte[] dst, int pos, uint val)
        {
            uint clamped = val % 10000U;
            dst[pos + 0] = (byte)(0x30U + (clamped / 1000U));
            dst[pos + 1] = (byte)(0x30U + ((clamped / 100U) % 10U));
            dst[pos + 2] = (byte)(0x30U + ((clamped / 10U) % 10U));
            dst[pos + 3] = (byte)(0x30U + (clamped % 10U));
        }

        /// <summary>Writes a 2-digit decimal number zero-padded into <paramref name="dst"/>.</summary>
        /// <param name="dst">Destination ASCII byte array.</param>
        /// <param name="pos">Starting write offset.</param>
        /// <param name="val">Unsigned integer value (0..99).</param>
        private static void WriteDec2(byte[] dst, int pos, uint val)
        {
            uint clamped = val % 100U;
            dst[pos + 0] = (byte)(0x30U + (clamped / 10U));
            dst[pos + 1] = (byte)(0x30U + (clamped % 10U));
        }

        /// <summary>Returns the number of days in <paramref name="month"/> of Gregorian <paramref name="year"/>.</summary>
        /// <param name="year">Gregorian year.</param>
        /// <param name="month">Month index (1..12).</param>
        /// <returns>Days in the specified month (28..31).</returns>
        private static uint DaysInMonth(uint year, uint month)
        {
            if (month == 2U)
            {
                bool leap = ((year % 4U) == 0U && (year % 100U) != 0U) || ((year % 400U) == 0U);
                return leap ? 29U : 28U;
            }
            if (month == 4U || month == 6U || month == 9U || month == 11U)
            {
                return 30U;
            }
            return 31U;
        }
    }
}
