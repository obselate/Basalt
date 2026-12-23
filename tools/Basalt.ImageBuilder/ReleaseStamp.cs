using System;
using System.Globalization;

namespace Basalt.ImageBuilder
{
    /// <summary>Derives deterministic monotonic Base OS OTA anti-rollback timestamps from semantic release versions.</summary>
    internal static class ReleaseStamp
    {
        /// <summary>Base epoch (1,800,000,000) above current wall-clock time and strictly below Tier-1 certificate expiry (1,900,000,000).</summary>
        internal const ulong BaseEpoch = 1800000000UL;

        /// <summary>Upper exclusive bound matching the Tier-1 release signing certificate expiry.</summary>
        internal const ulong CertExpiryLimit = 1900000000UL;

        /// <summary>Computes the deterministic monotonic OTA timestamp for <paramref name="version"/> (`1800000000 + major*10000000 + minor*10000 + patch*10`).</summary>
        /// <param name="version">Semantic version string (`major.minor.patch`, optional leading `v`).</param>
        /// <param name="allowPrerelease">True only for non-release development builds, or false to refuse `-` and `+` suffixes.</param>
        /// <returns>Monotonic unsigned 64-bit timestamp strictly below <see cref="CertExpiryLimit"/>.</returns>
        internal static ulong FromVersion(string version, bool allowPrerelease = false)
        {
            if (string.IsNullOrWhiteSpace(version))
            {
                throw new ArgumentException("Release version must be non-empty", nameof(version));
            }
            string trimmed = version.Trim();
            if (trimmed.StartsWith('v') || trimmed.StartsWith('V'))
            {
                trimmed = trimmed.Substring(1);
            }

            int suffixIdx = trimmed.IndexOfAny(['-', '+']);
            if (suffixIdx >= 0)
            {
                if (!allowPrerelease)
                {
                    throw new ArgumentException($"Signed release version must not carry a prerelease or build suffix: '{version}'", nameof(version));
                }
                trimmed = trimmed.Substring(0, suffixIdx);
            }

            string[] parts = trimmed.Split('.');
            if (parts.Length != 3)
            {
                throw new ArgumentException($"Release version must have exactly three numeric components (major.minor.patch): '{version}'", nameof(version));
            }

            if (!ulong.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out ulong major) ||
                !ulong.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out ulong minor) ||
                !ulong.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out ulong patch))
            {
                throw new ArgumentException($"Release version components must be unsigned decimal integers: '{version}'", nameof(version));
            }

            if (major > 9UL || minor > 999UL || patch > 999UL)
            {
                throw new ArgumentOutOfRangeException(nameof(version), $"Release version '{version}' exceeds supported range (major<=9, minor<=999, patch<=999)");
            }

            ulong stamp = BaseEpoch + (major * 10000000UL) + (minor * 10000UL) + (patch * 10UL);
            if (stamp >= CertExpiryLimit)
            {
                throw new ArgumentOutOfRangeException(nameof(version), $"Derived stamp {stamp} must be below {CertExpiryLimit}");
            }
            return stamp;
        }
    }
}
