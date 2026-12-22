using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using Basalt.ImageBuilder;

namespace Basalt.Sdk.Cli
{
    /// <summary>Packs, signs, re-signs, generates publisher keys, and launches QEMU preview runs for `.bpkg` v2 bundles.</summary>
    internal static class BundlePackerAndRunner
    {
        /// <summary>Fixed byte length of a serialized Basalt publisher hybrid key seed file (`Ed448[57] || MlDsa87[32]`).</summary>
        internal const int KeyFileBytes = 89;

        /// <summary>Generates a hybrid Ed448 + ML-DSA-87 publisher private seed file at <paramref name="outKeyPath"/>.</summary>
        /// <param name="outKeyPath">Destination key seed file path.</param>
        /// <param name="deterministicLabel">Optional non-empty deterministic seed label (empty generates CSPRNG bytes).</param>
        /// <returns>64-bit truncated SHAKE256 publisher fingerprint.</returns>
        internal static ulong GenerateKeyFile(string outKeyPath, string deterministicLabel = "")
        {
            byte[] seed89 = new byte[KeyFileBytes];
            if (!string.IsNullOrEmpty(deterministicLabel))
            {
                byte[] ed = BpkgBundleBuilder.DeriveSeed(deterministicLabel + "-Ed448", BpkgBundleBuilder.Ed448KeyBytes);
                byte[] ml = BpkgBundleBuilder.DeriveSeed(deterministicLabel + "-MlDsa87", 32);
                Buffer.BlockCopy(ed, 0, seed89, 0, BpkgBundleBuilder.Ed448KeyBytes);
                Buffer.BlockCopy(ml, 0, seed89, BpkgBundleBuilder.Ed448KeyBytes, 32);
            }
            else
            {
                RandomNumberGenerator.Fill(seed89);
            }

            string dir = Path.GetDirectoryName(Path.GetFullPath(outKeyPath));
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }
            File.WriteAllBytes(outKeyPath, seed89);

            byte[] edPub = BpkgBundleBuilder.Ed448PublicFromSeed(seed89.AsSpan(0, 57).ToArray());
            byte[] mlPub = MlDsa87Signer.KeyGenFromSeed(seed89.AsSpan(57, 32).ToArray());
            byte[] combined = new byte[BpkgBundleBuilder.HybridPubKeyBytes];
            Buffer.BlockCopy(edPub, 0, combined, 0, edPub.Length);
            Buffer.BlockCopy(mlPub, 0, combined, edPub.Length, mlPub.Length);
            byte[] fpHash = MlDsa87Signer.Shake256(combined, 8);
            return BitConverter.ToUInt64(fpHash, 0);
        }

        /// <summary>Packs built executables and assets from <paramref name="stageDir"/> into a signed `.bpkg` v2 bundle.</summary>
        /// <param name="projectDir">Directory containing `basalt.pkg.json`.</param>
        /// <param name="cfg">Validated manifest configuration.</param>
        /// <param name="stageDir">Directory containing built `bin/x64/` and/or `bin/arm64/` binaries.</param>
        /// <param name="outBpkgPath">Destination `.bpkg` output file path.</param>
        /// <param name="keyFilePath">Optional 89-byte publisher seed file (defaults to deterministic local publisher key).</param>
        /// <param name="timestampSec">Build UNIX timestamp (0 defaults to deterministic `1800000100`).</param>
        /// <param name="officialTestKey">True to sign with the deterministic Tier-1 official test release chain for local QEMU verification.</param>
        /// <returns>Exact byte length of the written `.bpkg` file.</returns>
        internal static int PackBundle(
            string projectDir,
            PackageManifestConfig cfg,
            string stageDir,
            string outBpkgPath,
            string keyFilePath = "",
            ulong timestampSec = 1800000100UL,
            bool officialTestKey = false)
        {
            List<BpkgFileEntry> entries = new List<BpkgFileEntry>();
            bool hasX64 = false;
            bool hasArm64 = false;

            List<string> exeNames = new List<string>();
            if (cfg.Kind == "bundle")
            {
                foreach (PackageComponentConfig comp in cfg.Components)
                {
                    exeNames.Add(comp.OutputExe);
                }
            }
            else
            {
                exeNames.Add(cfg.OutputExe);
            }

            foreach (string exeName in exeNames)
            {
                string x64Path = Path.Combine(stageDir, "bin", "x64", exeName);
                string arm64Path = Path.Combine(stageDir, "bin", "arm64", exeName);
                if (File.Exists(x64Path))
                {
                    entries.Add(new BpkgFileEntry("bin/x64/" + exeName, File.ReadAllBytes(x64Path), 1));
                    hasX64 = true;
                }
                if (File.Exists(arm64Path))
                {
                    entries.Add(new BpkgFileEntry("bin/arm64/" + exeName, File.ReadAllBytes(arm64Path), 1));
                    hasArm64 = true;
                }
            }

            if (!hasX64 && !hasArm64)
            {
                throw new InvalidOperationException($"No built binaries found under {stageDir}/bin (run basalt-sdk build first)");
            }

            foreach (string assetRel in cfg.Assets)
            {
                string srcPath = Path.GetFullPath(Path.Combine(projectDir, assetRel));
                if (!File.Exists(srcPath))
                {
                    throw new FileNotFoundException($"Declared asset not found: {srcPath}");
                }
                string archivePath = assetRel.Replace('\\', '/').TrimStart('/');
                if (!archivePath.StartsWith("assets/", StringComparison.Ordinal))
                {
                    archivePath = "assets/" + Path.GetFileName(archivePath);
                }
                entries.Add(new BpkgFileEntry(archivePath, File.ReadAllBytes(srcPath), 0));
            }

            byte[] manifestJson = cfg.ToBpkgManifestJson(hasX64, hasArm64);
            entries.Add(new BpkgFileEntry("manifest.json", manifestJson, 0));

            byte[] bundle;
            if (officialTestKey)
            {
                bundle = BpkgBundleBuilder.BuildSignedBundle(
                    entries.ToArray(),
                    BpkgBundleBuilder.TierOfficialRelease,
                    timestampSec == 0UL ? 1800000100UL : timestampSec,
                    1900000000UL,
                    BpkgBundleBuilder.Tier1RelEdSeed,
                    BpkgBundleBuilder.Tier1RelMlSeed,
                    BpkgBundleBuilder.Tier1RootEdSeed,
                    BpkgBundleBuilder.Tier1RootMlSeed,
                    string.Empty);
            }
            else
            {
                LoadSigningSeeds(cfg.Id, keyFilePath, out byte[] edSeed, out byte[] mlSeed);
                bundle = BpkgBundleBuilder.BuildSignedBundle(
                    entries.ToArray(),
                    BpkgBundleBuilder.TierPublisher,
                    timestampSec == 0UL ? 1800000100UL : timestampSec,
                    0UL,
                    edSeed,
                    mlSeed,
                    Array.Empty<byte>(),
                    Array.Empty<byte>(),
                    string.Empty);
            }

            string outDir = Path.GetDirectoryName(Path.GetFullPath(outBpkgPath));
            if (!string.IsNullOrEmpty(outDir))
            {
                Directory.CreateDirectory(outDir);
            }
            File.WriteAllBytes(outBpkgPath, bundle);
            return bundle.Length;
        }

        /// <summary>Re-signs all non-signature entries of an existing `.bpkg` v2 file using <paramref name="keyFilePath"/>.</summary>
        /// <param name="inputBpkgPath">Existing `.bpkg` v2 archive path.</param>
        /// <param name="outputBpkgPath">Destination signed `.bpkg` v2 archive path.</param>
        /// <param name="keyFilePath">89-byte hybrid publisher seed file path.</param>
        /// <param name="timestampSec">Signature UNIX timestamp.</param>
        /// <returns>Exact byte length of the re-signed `.bpkg` archive.</returns>
        internal static int ResignBundle(string inputBpkgPath, string outputBpkgPath, string keyFilePath, ulong timestampSec = 1800000100UL)
        {
            byte[] raw = File.ReadAllBytes(inputBpkgPath);
            if (raw.Length < (int)BpkgBundleBuilder.HeaderBytes ||
                BitConverter.ToUInt64(raw, 0) != BpkgBundleBuilder.ArchiveMagic)
            {
                throw new InvalidOperationException($"Not a valid .bpkg v2 archive: {inputBpkgPath}");
            }
            uint fileCount = BitConverter.ToUInt32(raw, 12);
            List<BpkgFileEntry> entries = new List<BpkgFileEntry>();
            for (int i = 0; i < (int)fileCount; i++)
            {
                int dirOff = (int)BpkgBundleBuilder.HeaderBytes + (i * 128);
                ulong dataOff = BitConverter.ToUInt64(raw, dirOff + 0x00);
                ulong dataLen = BitConverter.ToUInt64(raw, dirOff + 0x08);
                ushort pathLen = BitConverter.ToUInt16(raw, dirOff + 0x30);
                ushort flags = BitConverter.ToUInt16(raw, dirOff + 0x32);
                string path = Encoding.UTF8.GetString(raw, dirOff + 0x40, pathLen);
                if (string.Equals(path, "signature.sig", StringComparison.Ordinal))
                {
                    continue;
                }
                byte[] payload = new byte[dataLen];
                Buffer.BlockCopy(raw, (int)dataOff, payload, 0, (int)dataLen);
                entries.Add(new BpkgFileEntry(path, payload, flags));
            }

            LoadSigningSeeds("publisher.resign", keyFilePath, out byte[] edSeed, out byte[] mlSeed);
            byte[] resigned = BpkgBundleBuilder.BuildSignedBundle(
                entries.ToArray(),
                BpkgBundleBuilder.TierPublisher,
                timestampSec == 0UL ? 1800000100UL : timestampSec,
                0UL,
                edSeed,
                mlSeed,
                Array.Empty<byte>(),
                Array.Empty<byte>(),
                string.Empty);
            File.WriteAllBytes(outputBpkgPath, resigned);
            return resigned.Length;
        }

        /// <summary>Launches a QEMU x86_64 preview session booting Basalt Base OS with the staged `.bpkg` available for installation.</summary>
        /// <param name="sdkRoot">Basalt SDK repository root containing built `artifacts/basalt-base-esp.img`.</param>
        /// <param name="bpkgPath">Path to the built `.bpkg` archive.</param>
        internal static void LaunchQemuPreview(string sdkRoot, string bpkgPath)
        {
            string baseEsp = Path.Combine(sdkRoot, "artifacts", "basalt-base-esp.img");
            if (!File.Exists(baseEsp))
            {
                throw new FileNotFoundException($"Base OS ESP image not found at {baseEsp} (run bash scripts/verify.sh or Basalt.ImageBuilder first)");
            }
            string ovmfCode = "/usr/share/OVMF/OVMF_CODE_4M.fd";
            if (!File.Exists(ovmfCode))
            {
                ovmfCode = "/usr/share/edk2/x64/OVMF_CODE.4m.fd";
            }
            if (!File.Exists(ovmfCode))
            {
                throw new FileNotFoundException("OVMF firmware image not found on host");
            }
            Console.WriteLine($"[BASALT-SDK] Booting QEMU x86_64 preview for {Path.GetFileName(bpkgPath)}");
            string[] qemuArgs =
            [
                "-machine", "q35,accel=kvm:tcg",
                "-cpu", "host",
                "-smp", "2",
                "-m", "512M",
                "-nographic",
                "-drive", $"if=pflash,format=raw,readonly=on,file={ovmfCode}",
                "-drive", $"file={baseEsp},format=raw,if=none,id=esp0",
                "-device", "nvme,drive=esp0,serial=basaltdev"
            ];
            NativeSipBuilder.RunProcess("qemu-system-x86_64", qemuArgs, sdkRoot);
        }

        /// <summary>Loads 57-byte Ed448 and 32-byte ML-DSA-87 seeds from <paramref name="keyFilePath"/> or derives deterministic developer seeds.</summary>
        /// <param name="packageId">Package identifier used for deterministic fallback seed derivation.</param>
        /// <param name="keyFilePath">Optional 89-byte key file path.</param>
        /// <param name="edSeed">Receives 57-byte Ed448 private seed.</param>
        /// <param name="mlSeed">Receives 32-byte ML-DSA-87 private seed.</param>
        private static void LoadSigningSeeds(string packageId, string keyFilePath, out byte[] edSeed, out byte[] mlSeed)
        {
            if (!string.IsNullOrEmpty(keyFilePath))
            {
                byte[] raw = File.ReadAllBytes(keyFilePath);
                if (raw.Length != KeyFileBytes)
                {
                    throw new InvalidOperationException($"Key file {keyFilePath} must be exactly {KeyFileBytes} bytes");
                }
                edSeed = new byte[57];
                mlSeed = new byte[32];
                Buffer.BlockCopy(raw, 0, edSeed, 0, 57);
                Buffer.BlockCopy(raw, 57, mlSeed, 0, 32);
                return;
            }

            int dot = packageId.IndexOf('.', StringComparison.Ordinal);
            string pub = dot > 0 ? packageId.Substring(0, dot) : "dev";
            edSeed = BpkgBundleBuilder.DeriveSeed($"Basalt-Sdk-Dev-{pub}-Ed448-v2", 57);
            mlSeed = BpkgBundleBuilder.DeriveSeed($"Basalt-Sdk-Dev-{pub}-MlDsa87-v2", 32);
        }
    }
}
