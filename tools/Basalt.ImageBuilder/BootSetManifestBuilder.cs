using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace Basalt.ImageBuilder
{
    /// <summary>Builds canonical RSA-2048 signed `BOOT.CFG` manifests binding kernel, 7 Base SIPs, architecture, version, and boot policy.</summary>
    public static class BootSetManifestBuilder
    {
        /// <summary>Default Base OS release version stamped into signed boot-set manifests.</summary>
        public const string DefaultBaseOsVersion = "1.0.0";

        /// <summary>Canonical sorted Base OS SIP filenames bound by every signed boot-set manifest.</summary>
        private static readonly string[] CanonicalSipNames =
        [
            "AHCI.EXE",
            "CONSOLE.EXE",
            "FS.EXE",
            "NET.EXE",
            "NVME.EXE",
            "SUPERVISOR.EXE",
            "XHCI.EXE"
        ];

        /// <summary>Builds a signed `BOOT.CFG` string from staged file paths on disk.</summary>
        /// <param name="isArm64">True for ARM64 (`arm64`), false for x86_64 (`x64`).</param>
        /// <param name="bootPolicyLine">Primary boot option line (for example `root=SUPERVISOR profile=default auto_halt=0`).</param>
        /// <param name="version">Base OS release version string (for example `1.0.0`).</param>
        /// <param name="kernelPath">Path to the staged kernel EFI binary.</param>
        /// <param name="basaltDir">Directory containing the 7 staged Base SIP executables.</param>
        /// <returns>Complete ASCII `BOOT.CFG` payload ending with a newline.</returns>
        public static string BuildSignedBootCfgFromPaths(
            bool isArm64,
            string bootPolicyLine,
            string version,
            string kernelPath,
            string basaltDir)
        {
            byte[] kernelBytes = File.ReadAllBytes(kernelPath);
            byte[][] sipBytes = new byte[CanonicalSipNames.Length][];
            for (int i = 0; i < CanonicalSipNames.Length; i++)
            {
                sipBytes[i] = File.ReadAllBytes(Path.Combine(basaltDir, CanonicalSipNames[i]));
            }
            return BuildSignedBootCfg(isArm64, bootPolicyLine, version, kernelBytes, sipBytes);
        }

        /// <summary>Builds a signed `BOOT.CFG` string from in-memory kernel and 7 Base SIP image byte arrays.</summary>
        /// <param name="isArm64">True for ARM64 (`arm64`), false for x86_64 (`x64`).</param>
        /// <param name="bootPolicyLine">Primary boot option line (for example `root=SUPERVISOR profile=default auto_halt=0`).</param>
        /// <param name="version">Base OS release version string (for example `1.0.0`).</param>
        /// <param name="kernelBytes">Raw bytes of the target kernel EFI binary.</param>
        /// <param name="sipBytesInCanonicalOrder">Raw bytes of the 7 Base SIPs matching `AHCI, CONSOLE, FS, NET, NVME, SUPERVISOR, XHCI`.</param>
        /// <returns>Complete ASCII `BOOT.CFG` payload ending with a newline.</returns>
        public static string BuildSignedBootCfg(
            bool isArm64,
            string bootPolicyLine,
            string version,
            byte[] kernelBytes,
            byte[][] sipBytesInCanonicalOrder)
        {
            if (sipBytesInCanonicalOrder == null || sipBytesInCanonicalOrder.Length != CanonicalSipNames.Length)
            {
                throw new ArgumentException("Expected exactly 7 Base SIP binaries in canonical order", nameof(sipBytesInCanonicalOrder));
            }
            string trimmedPolicy = (bootPolicyLine ?? string.Empty).Trim();
            string policyName = ResolvePolicyName(trimmedPolicy);
            string archName = isArm64 ? "arm64" : "x64";

            var sb = new StringBuilder(1536);
            sb.Append(trimmedPolicy).Append('\n');
            sb.Append("# BASALT-BOOTSET-V1\n");
            sb.Append("# arch=").Append(archName).Append('\n');
            sb.Append("# version=").Append(version).Append('\n');
            sb.Append("# policy=").Append(policyName).Append('\n');
            sb.Append("# kernel_sha256=").Append(ComputeSha256Hex(kernelBytes)).Append('\n');
            for (int i = 0; i < CanonicalSipNames.Length; i++)
            {
                sb.Append("# sip.").Append(CanonicalSipNames[i]).Append('=').Append(ComputeSha256Hex(sipBytesInCanonicalOrder[i])).Append('\n');
            }

            byte[] signedPrefix = Encoding.ASCII.GetBytes(sb.ToString());
            byte[] sigBytes = AuthenticodePeSigner.SignSha256Pkcs1v15(signedPrefix);
            sb.Append("# sig_rsa2048=").Append(Convert.ToHexString(sigBytes).ToLowerInvariant()).Append('\n');
            return sb.ToString();
        }

        /// <summary>Maps a Base OS boot option line to its canonical signed policy identifier.</summary>
        /// <param name="bootPolicyLine">Trimmed first line of `BOOT.CFG`.</param>
        /// <returns>`base-default` or `base-hwcheck`.</returns>
        private static string ResolvePolicyName(string bootPolicyLine)
        {
            if (bootPolicyLine.Contains("profile=hwcheck", StringComparison.OrdinalIgnoreCase))
            {
                return "base-hwcheck";
            }
            return "base-default";
        }

        /// <summary>Computes a 64-character lowercase hexadecimal SHA-256 digest of <paramref name="data"/>.</summary>
        /// <param name="data">Input bytes to hash.</param>
        /// <returns>Lowercase SHA-256 hexadecimal string.</returns>
        private static string ComputeSha256Hex(byte[] data)
        {
            byte[] hash = SHA256.HashData(data);
            return Convert.ToHexString(hash).ToLowerInvariant();
        }
    }
}
