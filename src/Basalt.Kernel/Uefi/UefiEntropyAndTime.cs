namespace Basalt.Kernel.Uefi
{
    /// <summary>Captures pre-ExitBootServices UEFI EFI_RNG_PROTOCOL entropy and EFI_RUNTIME_SERVICES.GetTime UTC timestamps and converts Gregorian dates to Unix epoch seconds.</summary>
    internal static unsafe class UefiEntropyAndTime
    {
        /// <summary>Entropy source bit indicating 64 bytes of non-trivial entropy were captured from UEFI EFI_RNG_PROTOCOL.</summary>
        internal const uint EntropySourceUefiRng = 1u << 0;

        /// <summary>Entropy source bit indicating CPU RDRAND (x86_64) or FEAT_RNG RNDR (ARM64) is available.</summary>
        internal const uint EntropySourceCpuRng = 1u << 1;

        /// <summary>Entropy source bit indicating CPU RDSEED (x86_64) is available.</summary>
        internal const uint EntropySourceCpuRdSeed = 1u << 2;

        /// <summary>UTC clock source bit indicating UEFI EFI_RUNTIME_SERVICES.GetTime produced a valid calendar timestamp.</summary>
        internal const uint UtcSourceUefiRtc = 1u << 0;

        /// <summary>UEFI EFI_UNSPECIFIED_TIMEZONE sentinel (0x07FF) indicating the firmware timestamp is already in UTC.</summary>
        internal const short EfiUnspecifiedTimeZone = 0x07FF;

        /// <summary>Bitmask of hardware entropy sources captured during early boot.</summary>
        internal static uint EntropySourceFlags;

        /// <summary>Bitmask of UTC clock sources captured during early boot.</summary>
        internal static uint UtcSourceFlags;

        /// <summary>Unix UTC epoch seconds captured from UEFI GetTime prior to ExitBootServices, or 0 when unavailable.</summary>
        internal static ulong BootUtcSeconds;

        /// <summary>Monotonic hardware cycle counter value paired with <see cref="BootUtcSeconds"/>.</summary>
        internal static ulong BootCycleAnchor;

        /// <summary>Eight 64-bit hardware entropy seed words staged for BasaltBootPlatformExt.</summary>
        internal static ulong SeedWord0;

        /// <summary>Hardware entropy seed word 1.</summary>
        internal static ulong SeedWord1;

        /// <summary>Hardware entropy seed word 2.</summary>
        internal static ulong SeedWord2;

        /// <summary>Hardware entropy seed word 3.</summary>
        internal static ulong SeedWord3;

        /// <summary>Hardware entropy seed word 4.</summary>
        internal static ulong SeedWord4;

        /// <summary>Hardware entropy seed word 5.</summary>
        internal static ulong SeedWord5;

        /// <summary>Hardware entropy seed word 6.</summary>
        internal static ulong SeedWord6;

        /// <summary>Hardware entropy seed word 7.</summary>
        internal static ulong SeedWord7;

        /// <summary>Resets all captured boot entropy and UTC clock fields to zero.</summary>
        internal static void Reset()
        {
            EntropySourceFlags = 0u;
            UtcSourceFlags = 0u;
            BootUtcSeconds = 0UL;
            BootCycleAnchor = 0UL;
            SeedWord0 = 0UL;
            SeedWord1 = 0UL;
            SeedWord2 = 0UL;
            SeedWord3 = 0UL;
            SeedWord4 = 0UL;
            SeedWord5 = 0UL;
            SeedWord6 = 0UL;
            SeedWord7 = 0UL;
        }

        /// <summary>Captures UEFI RTC wall-clock UTC time and EFI_RNG_PROTOCOL entropy strictly before ExitBootServices.</summary>
        /// <param name="systemTable">UEFI System Table pointer.</param>
        /// <param name="bootCycleAnchor">Monotonic hardware cycle counter sampled alongside GetTime.</param>
        internal static void CapturePreExitBootServices(EfiSystemTable* systemTable, ulong bootCycleAnchor)
        {
            Reset();
            BootCycleAnchor = bootCycleAnchor;
            if (systemTable == null)
            {
                return;
            }

            if (systemTable->RuntimeServices != null && systemTable->RuntimeServices->GetTime != null)
            {
                EfiTime efiTime = default;
                ulong timeStatus = systemTable->RuntimeServices->GetTime(&efiTime, null);
                if (timeStatus == 0UL && TryEfiTimeToUnixUtcSeconds(in efiTime, out ulong unixSec))
                {
                    BootUtcSeconds = unixSec;
                    UtcSourceFlags |= UtcSourceUefiRtc;
                }
            }

            if (systemTable->BootServices != null && systemTable->BootServices->LocateProtocol != null)
            {
                EfiGuid rngGuid = EfiGuids.RngProtocol;
                void* rngIface = null;
                ulong locStatus = systemTable->BootServices->LocateProtocol(&rngGuid, null, &rngIface);
                if (locStatus == 0UL && rngIface != null)
                {
                    EfiRngProtocol* rng = (EfiRngProtocol*)rngIface;
                    if (rng->GetRng != null)
                    {
                        byte* raw = stackalloc byte[64];
                        for (int i = 0; i < 64; i++)
                        {
                            raw[i] = 0;
                        }
                        ulong rngStatus = rng->GetRng(rng, null, 64, raw);
                        if (rngStatus == 0UL && IsNonTrivialEntropy64(raw))
                        {
                            SeedWord0 = ReadLittleEndianU64(raw + 0);
                            SeedWord1 = ReadLittleEndianU64(raw + 8);
                            SeedWord2 = ReadLittleEndianU64(raw + 16);
                            SeedWord3 = ReadLittleEndianU64(raw + 24);
                            SeedWord4 = ReadLittleEndianU64(raw + 32);
                            SeedWord5 = ReadLittleEndianU64(raw + 40);
                            SeedWord6 = ReadLittleEndianU64(raw + 48);
                            SeedWord7 = ReadLittleEndianU64(raw + 56);
                            EntropySourceFlags |= EntropySourceUefiRng;
                        }
                    }
                }
            }
        }

        /// <summary>Mixes up to eight 64-bit CPU hardware random words and source flags into the captured boot seed pool.</summary>
        /// <param name="hwSourceFlags">Architecture hardware RNG capability bits (CPU RNG and optional RDSEED).</param>
        /// <param name="words">Pointer to <paramref name="wordCount"/> 64-bit hardware random words.</param>
        /// <param name="wordCount">Number of valid words at <paramref name="words"/> (0..8).</param>
        /// <param name="cycleSalt">Current monotonic cycle reading used only as auxiliary mixing salt.</param>
        internal static void MixHardwareEntropy(uint hwSourceFlags, ulong* words, int wordCount, ulong cycleSalt)
        {
            if (words != null && wordCount > 0)
            {
                EntropySourceFlags |= hwSourceFlags;
                int count = wordCount > 8 ? 8 : wordCount;
                ulong* pool = stackalloc ulong[8];
                CopySeedToBuffer(pool);
                for (int i = 0; i < count; i++)
                {
                    ulong mixed = SplitMix64(words[i] ^ RotateLeft64(cycleSalt, (i * 7) & 63));
                    pool[i] ^= mixed;
                    pool[(i + 3) & 7] ^= RotateLeft64(words[i], 19);
                }
                StoreSeedFromBuffer(pool);
            }
            else if (EntropySourceFlags == 0u)
            {
                ulong s = cycleSalt ^ BootUtcSeconds ^ 0x9E37_79B9_7F4A_7C15UL;
                SeedWord0 = SplitMix64(s + 0x1001UL);
                SeedWord1 = SplitMix64(s + 0x2002UL);
                SeedWord2 = SplitMix64(s + 0x3003UL);
                SeedWord3 = SplitMix64(s + 0x4004UL);
                SeedWord4 = SplitMix64(s + 0x5005UL);
                SeedWord5 = SplitMix64(s + 0x6006UL);
                SeedWord6 = SplitMix64(s + 0x7007UL);
                SeedWord7 = SplitMix64(s + 0x8008UL);
            }
        }

        /// <summary>Copies the 8 captured 64-bit boot seed words into <paramref name="dst8"/>.</summary>
        /// <param name="dst8">Destination buffer holding at least 8 64-bit unsigned integers.</param>
        internal static void CopySeedToBuffer(ulong* dst8)
        {
            if (dst8 == null)
            {
                return;
            }
            dst8[0] = SeedWord0;
            dst8[1] = SeedWord1;
            dst8[2] = SeedWord2;
            dst8[3] = SeedWord3;
            dst8[4] = SeedWord4;
            dst8[5] = SeedWord5;
            dst8[6] = SeedWord6;
            dst8[7] = SeedWord7;
        }

        /// <summary>Converts a validated UEFI <see cref="EfiTime"/> calendar record into Unix UTC seconds since 1970-01-01T00:00:00Z.</summary>
        /// <param name="time">UEFI firmware timestamp to validate and convert.</param>
        /// <param name="unixUtcSeconds">Receives Unix UTC seconds on success, or 0 on validation failure.</param>
        /// <returns>True when <paramref name="time"/> represents a valid proleptic Gregorian date on or after 1970-01-01.</returns>
        internal static bool TryEfiTimeToUnixUtcSeconds(in EfiTime time, out ulong unixUtcSeconds)
        {
            unixUtcSeconds = 0UL;
            if (time.Year < 1970 || time.Year > 9999)
            {
                return false;
            }
            if (time.Month < 1 || time.Month > 12)
            {
                return false;
            }
            uint maxDay = DaysInMonth(time.Year, time.Month);
            if (time.Day < 1 || time.Day > maxDay)
            {
                return false;
            }
            if (time.Hour > 23 || time.Minute > 59 || time.Second > 60)
            {
                return false;
            }

            ulong sec = time.Second == 60 ? 59UL : time.Second;
            ulong days = DaysSinceUnixEpoch(time.Year, time.Month, time.Day);
            long totalSec = (long)(days * 86400UL)
                + ((long)time.Hour * 3600L)
                + ((long)time.Minute * 60L)
                + (long)sec;

            if (time.TimeZone != EfiUnspecifiedTimeZone)
            {
                if (time.TimeZone < -1440 || time.TimeZone > 1440)
                {
                    return false;
                }
                totalSec += (long)time.TimeZone * 60L;
            }

            if (totalSec < 0L)
            {
                return false;
            }

            unixUtcSeconds = (ulong)totalSec;
            return true;
        }

        /// <summary>Checks that a 64-byte hardware entropy buffer is neither all-zero nor all-0xFF nor a single repeated byte.</summary>
        /// <param name="buf">Pointer to 64 bytes of raw entropy.</param>
        /// <returns>True when at least two distinct byte values appear in <paramref name="buf"/>.</returns>
        internal static bool IsNonTrivialEntropy64(byte* buf)
        {
            if (buf == null)
            {
                return false;
            }
            byte first = buf[0];
            for (int i = 1; i < 64; i++)
            {
                if (buf[i] != first)
                {
                    return true;
                }
            }
            return false;
        }

        /// <summary>Stores eight 64-bit seed words from <paramref name="src8"/> back into the static seed pool.</summary>
        /// <param name="src8">Source buffer holding 8 64-bit unsigned integers.</param>
        private static void StoreSeedFromBuffer(ulong* src8)
        {
            SeedWord0 = src8[0];
            SeedWord1 = src8[1];
            SeedWord2 = src8[2];
            SeedWord3 = src8[3];
            SeedWord4 = src8[4];
            SeedWord5 = src8[5];
            SeedWord6 = src8[6];
            SeedWord7 = src8[7];
        }

        /// <summary>Returns the number of calendar days in <paramref name="month"/> of Gregorian year <paramref name="year"/>.</summary>
        /// <param name="year">Gregorian year (1970..9999).</param>
        /// <param name="month">Month index (1..12).</param>
        /// <returns>Days in the specified month (28, 29, 30, or 31).</returns>
        private static uint DaysInMonth(uint year, uint month)
        {
            switch (month)
            {
                case 2u:
                    return IsLeapYear(year) ? 29u : 28u;
                case 4u:
                case 6u:
                case 9u:
                case 11u:
                    return 30u;
                default:
                    return 31u;
            }
        }

        /// <summary>Reports whether <paramref name="year"/> is a proleptic Gregorian leap year.</summary>
        /// <param name="year">Gregorian year.</param>
        /// <returns>True when <paramref name="year"/> has 366 days.</returns>
        private static bool IsLeapYear(uint year)
        {
            return ((year % 4u) == 0u && (year % 100u) != 0u) || ((year % 400u) == 0u);
        }

        /// <summary>Computes exact elapsed days from 1970-01-01 to the supplied Gregorian calendar date using Howard Hinnant's civil-from-days formula.</summary>
        /// <param name="year">Gregorian year (>= 1970).</param>
        /// <param name="month">Month index (1..12).</param>
        /// <param name="day">Day of month (1..31).</param>
        /// <returns>Non-negative count of days elapsed since 1970-01-01.</returns>
        private static ulong DaysSinceUnixEpoch(uint year, uint month, uint day)
        {
            long y = (long)year - (month <= 2u ? 1L : 0L);
            long era = (y >= 0L ? y : y - 399L) / 400L;
            ulong yoe = (ulong)(y - (era * 400L));
            ulong mAdj = month > 2u ? (ulong)(month - 3u) : (ulong)(month + 9u);
            ulong doy = (((153UL * mAdj) + 2UL) / 5UL) + (ulong)(day - 1u);
            ulong doe = (yoe * 365UL) + (yoe / 4UL) - (yoe / 100UL) + doy;
            long days = (era * 146097L) + (long)doe - 719468L;
            return days >= 0L ? (ulong)days : 0UL;
        }

        /// <summary>Reads an unaligned 64-bit little-endian unsigned integer from <paramref name="ptr"/>.</summary>
        /// <param name="ptr">Pointer to 8 readable bytes.</param>
        /// <returns>Decoded 64-bit unsigned integer.</returns>
        private static ulong ReadLittleEndianU64(byte* ptr)
        {
            ulong v = 0UL;
            for (int i = 0; i < 8; i++)
            {
                v |= (ulong)ptr[i] << (i * 8);
            }
            return v;
        }

        /// <summary>Evaluates one 64-bit SplitMix64 mixing avalanche permutation.</summary>
        /// <param name="x">Input state word.</param>
        /// <returns>Mixed 64-bit output word.</returns>
        private static ulong SplitMix64(ulong x)
        {
            ulong z = x + 0x9E37_79B9_7F4A_7C15UL;
            z = (z ^ (z >> 30)) * 0xBF58_476D_1CE4_E5B9UL;
            z = (z ^ (z >> 27)) * 0x94D0_49BB_1331_11EBUL;
            return z ^ (z >> 31);
        }

        /// <summary>Rotates <paramref name="value"/> left by <paramref name="bits"/> bit positions.</summary>
        /// <param name="value">64-bit unsigned integer to rotate.</param>
        /// <param name="bits">Rotation amount (0..63).</param>
        /// <returns>Rotated 64-bit value.</returns>
        private static ulong RotateLeft64(ulong value, int bits)
        {
            int shift = bits & 63;
            return shift == 0 ? value : ((value << shift) | (value >> (64 - shift)));
        }
    }
}
