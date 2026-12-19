using System;
using Basalt.Sdk.Abi;
using Basalt.Sip.Common;

namespace Basalt.Sdk
{
    /// <summary>Public Ring-3 monotonic cycle counter and UTC wall-clock formatting helper.</summary>
    public static class BasaltClock
    {
        /// <summary>Reads the serialized 64-bit monotonic hardware cycle counter.</summary>
        /// <returns>Current hardware counter ticks.</returns>
        public static ulong ReadTicks() => BasaltAbi.ReadTsc();

        /// <summary>Converts a hardware tick delta into whole microseconds using <paramref name="tscHz"/>.</summary>
        /// <param name="tickDelta">Elapsed hardware ticks.</param>
        /// <param name="tscHz">Calibrated hardware counter frequency in Hertz.</param>
        /// <returns>Elapsed microseconds, or 0 when <paramref name="tscHz"/> is below 1 MHz.</returns>
        public static ulong TicksToMicroseconds(ulong tickDelta, ulong tscHz)
        {
            if (tscHz < 1000000UL)
            {
                return 0UL;
            }
            return tickDelta / (tscHz / 1000000UL);
        }

        /// <summary>Returns the current Unix UTC epoch seconds from the process monotonic <see cref="UtcWallClock"/> anchor.</summary>
        /// <returns>Unix UTC seconds since 1970-01-01T00:00:00Z, or 0 if not anchored.</returns>
        public static ulong NowUtcSeconds() => UtcWallClock.NowUnixSeconds();

        /// <summary>Converts a proleptic Gregorian UTC calendar date into Unix epoch seconds.</summary>
        /// <param name="year">Gregorian year (1970..9999).</param>
        /// <param name="month">Month index (1..12).</param>
        /// <param name="day">Day of month (1..31).</param>
        /// <param name="hour">Hour (0..23).</param>
        /// <param name="minute">Minute (0..59).</param>
        /// <param name="second">Second (0..60).</param>
        /// <param name="unixSeconds">Receives Unix UTC seconds on success.</param>
        /// <returns>True when the calendar components are valid.</returns>
        public static bool TryCalendarToUnixSeconds(
            uint year,
            uint month,
            uint day,
            uint hour,
            uint minute,
            uint second,
            out ulong unixSeconds)
            => UtcWallClock.TryCalendarToUnixSeconds(year, month, day, hour, minute, second, out unixSeconds);

        /// <summary>Formats <paramref name="unixSeconds"/> as a 20-byte ISO-8601 UTC timestamp ("YYYY-MM-DDTHH:MM:SSZ") into <paramref name="destination"/> with zero heap allocation.</summary>
        /// <param name="unixSeconds">Unix UTC epoch seconds.</param>
        /// <param name="destination">Target mutable byte span (at least 20 bytes).</param>
        /// <returns>Number of bytes written (20 on success, or 0 if span is too small).</returns>
        public static int FormatIso8601Utc(ulong unixSeconds, Span<byte> destination)
        {
            if (destination.Length < 20)
            {
                return 0;
            }
            ulong days = unixSeconds / 86400UL;
            ulong rem = unixSeconds % 86400UL;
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

            uint yClamped = year % 10000U;
            destination[0] = (byte)(0x30U + (yClamped / 1000U));
            destination[1] = (byte)(0x30U + ((yClamped / 100U) % 10U));
            destination[2] = (byte)(0x30U + ((yClamped / 10U) % 10U));
            destination[3] = (byte)(0x30U + (yClamped % 10U));
            destination[4] = 0x2D;
            destination[5] = (byte)(0x30U + ((month % 100U) / 10U));
            destination[6] = (byte)(0x30U + (month % 10U));
            destination[7] = 0x2D;
            destination[8] = (byte)(0x30U + ((day % 100U) / 10U));
            destination[9] = (byte)(0x30U + (day % 10U));
            destination[10] = 0x54;
            destination[11] = (byte)(0x30U + ((hour % 100U) / 10U));
            destination[12] = (byte)(0x30U + (hour % 10U));
            destination[13] = 0x3A;
            destination[14] = (byte)(0x30U + ((minute % 100U) / 10U));
            destination[15] = (byte)(0x30U + (minute % 10U));
            destination[16] = 0x3A;
            destination[17] = (byte)(0x30U + ((second % 100U) / 10U));
            destination[18] = (byte)(0x30U + (second % 10U));
            destination[19] = 0x5A;
            return 20;
        }

        /// <summary>Formats <paramref name="unixSeconds"/> as a 20-byte ISO-8601 UTC timestamp directly into <paramref name="destination"/> with zero heap allocations.</summary>
        /// <param name="unixSeconds">Unix UTC epoch seconds.</param>
        /// <param name="destination">Target ASCII byte array.</param>
        /// <param name="offset">Starting write offset (must have at least 20 bytes available).</param>
        /// <returns>Number of bytes written (20 on success, or 0 if capacity is insufficient).</returns>
        public static int FormatIso8601Utc(ulong unixSeconds, byte[] destination, int offset)
            => UtcWallClock.FormatIso8601Utc(unixSeconds, destination, offset);
    }
}
