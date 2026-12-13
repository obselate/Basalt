using System;
using System.IO;
using System.Text;

namespace Basalt.Verify
{
    /// <summary>Verifies PE32+ header integrity, W^X section flags, size budget, and /Brepro build determinism.</summary>
    internal static class PeImageAudit
    {
        /// <summary>Maximum allowed size of BOOTX64.EFI in bytes (256 KiB).</summary>
        internal const int MaxEfiBytes = 256 * 1024;

        /// <summary>Builds BOOTX64.EFI and Ring-3 G# SIP binaries twice (including a clean non-incremental rebuild) and requires matching SHA-256 digests.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="imageBuilderDll">Compiled Basalt.ImageBuilder.dll path.</param>
        /// <param name="bootEfi">Primary BOOTX64.EFI path.</param>
        /// <param name="reproEfi">Secondary clean-rebuild BOOTX64.repro.EFI path.</param>
        /// <param name="seedHex">Hexadecimal seed embedded in default BOOT.CFG.</param>
        /// <returns>The verified deterministic SHA-256 digest of BOOTX64.EFI.</returns>
        internal static string VerifyReproducibleBuild(
            string repoRoot,
            string imageBuilderDll,
            string bootEfi,
            string reproEfi,
            string seedHex)
        {
            ProcessRunner.RunChecked("dotnet", [
                imageBuilderDll,
                "--boot-cfg", $"mode=verify stage=2 seed={seedHex}"
            ], repoRoot);
            string hash1 = ProcessRunner.ComputeSha256(bootEfi);
            string supExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "SUPERVISOR.EXE");
            string benchExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "RINGBENCH.EXE");
            string supHash1 = ProcessRunner.ComputeSha256(supExe);
            string benchHash1 = ProcessRunner.ComputeSha256(benchExe);

            ProcessRunner.RunChecked("dotnet", [
                imageBuilderDll,
                "--no-incremental",
                "--out-efi", reproEfi
            ], repoRoot);
            string hash2 = ProcessRunner.ComputeSha256(reproEfi);
            string supRepro = Path.Combine(repoRoot, "artifacts", "obj", "SUPERVISOR.repro.EXE");
            string benchRepro = Path.Combine(repoRoot, "artifacts", "obj", "RINGBENCH.repro.EXE");
            string supHash2 = ProcessRunner.ComputeSha256(supRepro);
            string benchHash2 = ProcessRunner.ComputeSha256(benchRepro);

            if (!string.Equals(hash1, hash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible /Brepro BOOTX64.EFI mismatch: {hash1} != {hash2}");
            }
            if (!string.Equals(supHash1, supHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible /Brepro SUPERVISOR.EXE mismatch: {supHash1} != {supHash2}");
            }
            if (!string.Equals(benchHash1, benchHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible /Brepro RINGBENCH.EXE mismatch: {benchHash1} != {benchHash2}");
            }

            Console.WriteLine($"[VERIFY] Reproducible /Brepro builds ok (boot={hash1.Substring(0, 16)} sup={supHash1.Substring(0, 16)} bench={benchHash1.Substring(0, 16)})");
            return hash1;
        }

        /// <summary>Statically verifies PE32+ headers, 4 KiB section alignment, strict W^X, and binary size budget.</summary>
        /// <param name="efiPath">Path to a PE32+ binary.</param>
        /// <param name="maxBytes">Maximum permitted binary size in bytes.</param>
        internal static void VerifyPe32PlusWxAndSize(string efiPath, int maxBytes)
        {
            string fileName = Path.GetFileName(efiPath);
            byte[] bytes = File.ReadAllBytes(efiPath);
            if (bytes.Length > maxBytes)
            {
                throw new InvalidOperationException($"{fileName} size {bytes.Length} exceeds budget {maxBytes}");
            }
            if (BitConverter.ToUInt16(bytes, 0) != 0x5A4D)
            {
                throw new InvalidOperationException($"{fileName} missing MZ header");
            }
            int peOffset = BitConverter.ToInt32(bytes, 0x3C);
            if (BitConverter.ToUInt32(bytes, peOffset) != 0x00004550u)
            {
                throw new InvalidOperationException($"{fileName} missing PE signature");
            }
            ushort sectionCount = BitConverter.ToUInt16(bytes, peOffset + 6);
            ushort optHeaderSize = BitConverter.ToUInt16(bytes, peOffset + 20);
            uint sectionAlign = BitConverter.ToUInt32(bytes, peOffset + 24 + 32);
            if (sectionAlign < 4096)
            {
                throw new InvalidOperationException($"{fileName} SectionAlignment {sectionAlign} < 4096");
            }
            int secTable = peOffset + 24 + optHeaderSize;
            for (int i = 0; i < sectionCount; i++)
            {
                int off = secTable + (i * 40);
                string name = Encoding.ASCII.GetString(bytes, off, 8).TrimEnd('\0');
                uint chars = BitConverter.ToUInt32(bytes, off + 36);
                bool exec = (chars & 0x20000000u) != 0;
                bool write = (chars & 0x80000000u) != 0;
                if (exec && write)
                {
                    throw new InvalidOperationException($"{fileName} PE section {name} violates W^X (RWX)");
                }
            }
            Console.WriteLine($"[VERIFY] PE32+ W^X ok ({fileName}: {sectionCount} sections, align={sectionAlign}, size={bytes.Length} bytes)");
        }
    }
}
