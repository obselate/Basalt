using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Basalt.ImageBuilder;

namespace Basalt.Sdk.Cli
{
    /// <summary>Packs, signs, re-signs, generates publisher keys, and launches QEMU preview runs for `.bpkg` bundles.</summary>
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

        /// <summary>Packs built executables and assets from <paramref name="stageDir"/> into a signed `.bpkg` bundle.</summary>
        /// <param name="projectDir">Directory containing `basalt.pkg.json`.</param>
        /// <param name="cfg">Validated manifest configuration.</param>
        /// <param name="stageDir">Directory containing built `bin/x64/` and/or `bin/arm64/` binaries.</param>
        /// <param name="outBpkgPath">Destination `.bpkg` output file path.</param>
        /// <param name="keyFilePath">Optional 89-byte Tier-2 publisher seed file (defaults to deterministic local publisher key).</param>
        /// <param name="timestampSec">Optional signature UNIX timestamp (`0` uses `1800000100` for dev/Tier-2 or <see cref="ReleaseStamp.FromVersion"/> for offline Tier-1 keys).</param>
        /// <param name="officialTestKey">True to sign with the deterministic Tier-1 official test release chain for local QEMU verification.</param>
        /// <param name="releaseKeysDir">Optional offline directory holding production Tier-1 hybrid seeds (`tier1-root.*` and `tier1-rel.*`) strictly outside the repository.</param>
        /// <returns>Exact byte length of the written `.bpkg` file.</returns>
        internal static int PackBundle(
            string projectDir,
            PackageManifestConfig cfg,
            string stageDir,
            string outBpkgPath,
            string keyFilePath = "",
            ulong timestampSec = 0UL,
            bool officialTestKey = false,
            string releaseKeysDir = "")
        {
            ValidateSigningSelection(keyFilePath, officialTestKey, releaseKeysDir);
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
            if (!string.IsNullOrEmpty(releaseKeysDir))
            {
                LoadTier1ReleaseSeeds(releaseKeysDir, projectDir, out byte[] rootEd, out byte[] rootMl, out byte[] relEd, out byte[] relMl);
                ulong stamp = ResolveTier1Timestamp(timestampSec, cfg.Version);
                bundle = BpkgBundleBuilder.BuildSignedBundle(
                    entries.ToArray(),
                    BpkgBundleBuilder.TierOfficialRelease,
                    stamp,
                    ReleaseStamp.CertExpiryLimit,
                    relEd,
                    relMl,
                    rootEd,
                    rootMl,
                    string.Empty);
            }
            else if (officialTestKey)
            {
                bundle = BpkgBundleBuilder.BuildSignedBundle(
                    entries.ToArray(),
                    BpkgBundleBuilder.TierOfficialRelease,
                    timestampSec == 0UL ? 1800000100UL : timestampSec,
                    ReleaseStamp.CertExpiryLimit,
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

        /// <summary>Re-signs all non-signature entries of an existing `.bpkg` file using Tier-2 publisher keys, dev Tier-1 test keys, or an offline Tier-1 release key directory.</summary>
        /// <param name="inputBpkgPath">Existing `.bpkg` archive path.</param>
        /// <param name="outputBpkgPath">Destination signed `.bpkg` archive path.</param>
        /// <param name="keyFilePath">Optional 89-byte hybrid Tier-2 publisher seed file path.</param>
        /// <param name="timestampSec">Optional signature UNIX timestamp (`0` uses `1800000100` for Tier-2/test or derives from `manifest.json` version for offline Tier-1 keys).</param>
        /// <param name="releaseKeysDir">Optional offline directory holding production Tier-1 hybrid seeds strictly outside the repository.</param>
        /// <param name="officialTestKey">True to re-sign with deterministic dev Tier-1 test keys.</param>
        /// <returns>Exact byte length of the re-signed `.bpkg` archive.</returns>
        internal static int ResignBundle(
            string inputBpkgPath,
            string outputBpkgPath,
            string keyFilePath = "",
            ulong timestampSec = 0UL,
            string releaseKeysDir = "",
            bool officialTestKey = false)
        {
            ValidateSigningSelection(keyFilePath, officialTestKey, releaseKeysDir);
            if (string.IsNullOrEmpty(keyFilePath) && !officialTestKey && string.IsNullOrEmpty(releaseKeysDir))
            {
                throw new InvalidOperationException("basalt-sdk sign requires --key <keyfile>, --release-keys-dir <dir>, or --official-test-key");
            }

            byte[] raw = File.ReadAllBytes(inputBpkgPath);
            if (raw.Length < (int)BpkgBundleBuilder.HeaderBytes ||
                BitConverter.ToUInt64(raw, 0) != BpkgBundleBuilder.ArchiveMagic)
            {
                throw new InvalidOperationException($"Not a valid .bpkg archive: {inputBpkgPath}");
            }
            ulong rawLen = (ulong)raw.Length;
            uint fileCount = BitConverter.ToUInt32(raw, 12);
            ulong dirBytes = checked((ulong)fileCount * 128UL);
            if (dirBytes > rawLen - BpkgBundleBuilder.HeaderBytes)
            {
                throw new InvalidOperationException($"Invalid .bpkg v2 directory table size ({fileCount} entries) in {inputBpkgPath}");
            }
            List<BpkgFileEntry> entries = new List<BpkgFileEntry>();
            string manifestVersion = string.Empty;
            for (int i = 0; i < (int)fileCount; i++)
            {
                ulong dirOffU = BpkgBundleBuilder.HeaderBytes + ((ulong)i * 128UL);
                if (dirOffU + 128UL > rawLen)
                {
                    throw new InvalidOperationException($"Truncated .bpkg v2 directory entry {i} in {inputBpkgPath}");
                }
                int dirOff = (int)dirOffU;
                ulong dataOff = BitConverter.ToUInt64(raw, dirOff + 0x00);
                ulong dataLen = BitConverter.ToUInt64(raw, dirOff + 0x08);
                ushort pathLen = BitConverter.ToUInt16(raw, dirOff + 0x30);
                ushort flags = BitConverter.ToUInt16(raw, dirOff + 0x32);
                if (pathLen > 64 || dataOff > rawLen || dataLen > rawLen - dataOff)
                {
                    throw new InvalidOperationException($"Corrupt .bpkg v2 directory entry {i} bounds in {inputBpkgPath}");
                }
                string path = Encoding.UTF8.GetString(raw, dirOff + 0x40, pathLen);
                if (string.Equals(path, "signature.sig", StringComparison.Ordinal))
                {
                    continue;
                }
                byte[] payload = new byte[dataLen];
                Buffer.BlockCopy(raw, (int)dataOff, payload, 0, (int)dataLen);
                if (string.Equals(path, "manifest.json", StringComparison.Ordinal))
                {
                    manifestVersion = TryReadManifestVersion(payload);
                }
                entries.Add(new BpkgFileEntry(path, payload, flags));
            }

            byte[] resigned;
            if (!string.IsNullOrEmpty(releaseKeysDir))
            {
                string inputDir = Path.GetDirectoryName(Path.GetFullPath(inputBpkgPath)) ?? Directory.GetCurrentDirectory();
                LoadTier1ReleaseSeeds(releaseKeysDir, inputDir, out byte[] rootEd, out byte[] rootMl, out byte[] relEd, out byte[] relMl);
                ulong stamp = ResolveTier1Timestamp(timestampSec, manifestVersion);
                resigned = BpkgBundleBuilder.BuildSignedBundle(
                    entries.ToArray(),
                    BpkgBundleBuilder.TierOfficialRelease,
                    stamp,
                    ReleaseStamp.CertExpiryLimit,
                    relEd,
                    relMl,
                    rootEd,
                    rootMl,
                    string.Empty);
            }
            else if (officialTestKey)
            {
                resigned = BpkgBundleBuilder.BuildSignedBundle(
                    entries.ToArray(),
                    BpkgBundleBuilder.TierOfficialRelease,
                    timestampSec == 0UL ? 1800000100UL : timestampSec,
                    ReleaseStamp.CertExpiryLimit,
                    BpkgBundleBuilder.Tier1RelEdSeed,
                    BpkgBundleBuilder.Tier1RelMlSeed,
                    BpkgBundleBuilder.Tier1RootEdSeed,
                    BpkgBundleBuilder.Tier1RootMlSeed,
                    string.Empty);
            }
            else
            {
                LoadSigningSeeds("publisher.resign", keyFilePath, out byte[] edSeed, out byte[] mlSeed);
                resigned = BpkgBundleBuilder.BuildSignedBundle(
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

        /// <summary>Ensures at most one mutually exclusive signing option (`--key`, `--official-test-key`, or `--release-keys-dir`) is specified.</summary>
        /// <param name="keyFilePath">Optional Tier-2 publisher key path.</param>
        /// <param name="officialTestKey">True when dev Tier-1 test signing is requested.</param>
        /// <param name="releaseKeysDir">Optional offline Tier-1 release key directory path.</param>
        private static void ValidateSigningSelection(string keyFilePath, bool officialTestKey, string releaseKeysDir)
        {
            int count = (!string.IsNullOrEmpty(keyFilePath) ? 1 : 0) +
                        (officialTestKey ? 1 : 0) +
                        (!string.IsNullOrEmpty(releaseKeysDir) ? 1 : 0);
            if (count > 1)
            {
                throw new InvalidOperationException("Specify at most one of --key, --official-test-key, or --release-keys-dir");
            }
        }

        /// <summary>Loads and validates offline Tier-1 hybrid signing seeds strictly outside <paramref name="contextDir"/> and any enclosing Git repository, rejecting development test seeds.</summary>
        /// <param name="releaseKeysDir">External directory containing `tier1-root.{ed448,mldsa87}.seed` and `tier1-rel.{ed448,mldsa87}.seed`.</param>
        /// <param name="contextDir">Package or artifact directory used to enforce outside-repo isolation.</param>
        /// <param name="rootEd">Receives 57-byte Tier-1 root Ed448 private seed.</param>
        /// <param name="rootMl">Receives 32-byte Tier-1 root ML-DSA-87 private seed.</param>
        /// <param name="relEd">Receives 57-byte Tier-1 release Ed448 private seed.</param>
        /// <param name="relMl">Receives 32-byte Tier-1 release ML-DSA-87 private seed.</param>
        internal static void LoadTier1ReleaseSeeds(
            string releaseKeysDir,
            string contextDir,
            out byte[] rootEd,
            out byte[] rootMl,
            out byte[] relEd,
            out byte[] relMl)
        {
            string fullKeysDir = Path.GetFullPath(releaseKeysDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            string forbiddenRoot = FindEnclosingGitRoot(contextDir) ?? Path.GetFullPath(contextDir);
            ReleaseSigningProvider.AssertOutsideRepo(fullKeysDir, forbiddenRoot);
            if (!Directory.Exists(fullKeysDir))
            {
                throw new InvalidOperationException($"Release signing key directory does not exist: {fullKeysDir}");
            }

            rootEd = ReadExactSeedFile(Path.Combine(fullKeysDir, "tier1-root.ed448.seed"), BpkgBundleBuilder.Ed448KeyBytes);
            rootMl = ReadExactSeedFile(Path.Combine(fullKeysDir, "tier1-root.mldsa87.seed"), 32);
            relEd = ReadExactSeedFile(Path.Combine(fullKeysDir, "tier1-rel.ed448.seed"), BpkgBundleBuilder.Ed448KeyBytes);
            relMl = ReadExactSeedFile(Path.Combine(fullKeysDir, "tier1-rel.mldsa87.seed"), 32);

            if (rootEd.AsSpan().SequenceEqual(BpkgBundleBuilder.DevTier1RootEdSeed) ||
                rootMl.AsSpan().SequenceEqual(BpkgBundleBuilder.DevTier1RootMlSeed) ||
                relEd.AsSpan().SequenceEqual(BpkgBundleBuilder.DevTier1RelEdSeed) ||
                relMl.AsSpan().SequenceEqual(BpkgBundleBuilder.DevTier1RelMlSeed))
            {
                throw new InvalidOperationException("Release signing rejected development Tier-1 hybrid signing seeds");
            }
        }

        /// <summary>Resolves the monotonic Tier-1 signature timestamp from an explicit override or package semantic version.</summary>
        /// <param name="explicitTimestampSec">Explicit UNIX timestamp override (`0` derives from <paramref name="version"/>).</param>
        /// <param name="version">Package semantic version string.</param>
        /// <returns>Validated Tier-1 signature timestamp strictly below <see cref="ReleaseStamp.CertExpiryLimit"/>.</returns>
        private static ulong ResolveTier1Timestamp(ulong explicitTimestampSec, string version)
        {
            ulong stamp = explicitTimestampSec != 0UL
                ? explicitTimestampSec
                : (!string.IsNullOrWhiteSpace(version)
                    ? ReleaseStamp.FromVersion(version, allowPrerelease: true)
                    : 1800000100UL);
            if (stamp == 0UL || stamp >= ReleaseStamp.CertExpiryLimit)
            {
                throw new InvalidOperationException($"Tier-1 signature timestamp {stamp} must be between 1 and {ReleaseStamp.CertExpiryLimit - 1UL}");
            }
            return stamp;
        }

        /// <summary>Walks upward from <paramref name="startDir"/> to locate an enclosing Git repository root, if any.</summary>
        /// <param name="startDir">Starting directory path.</param>
        /// <returns>Enclosing repository root path or null when not inside a Git checkout.</returns>
        private static string FindEnclosingGitRoot(string startDir)
        {
            string cur = Path.GetFullPath(startDir);
            while (!string.IsNullOrEmpty(cur))
            {
                string gitPath = Path.Combine(cur, ".git");
                if (Directory.Exists(gitPath) || File.Exists(gitPath))
                {
                    return cur;
                }
                cur = Path.GetDirectoryName(cur);
            }
            return null;
        }

        /// <summary>Reads a required binary signing seed file and verifies its exact byte length.</summary>
        /// <param name="path">Full path to the seed file.</param>
        /// <param name="expectedLen">Exact required byte count.</param>
        /// <returns>Raw seed bytes.</returns>
        private static byte[] ReadExactSeedFile(string path, int expectedLen)
        {
            if (!File.Exists(path))
            {
                throw new InvalidOperationException($"Missing required Tier-1 release signing seed file: {path}");
            }
            byte[] bytes = File.ReadAllBytes(path);
            if (bytes.Length != expectedLen)
            {
                throw new InvalidOperationException($"Release seed '{path}' expected {expectedLen} bytes, got {bytes.Length}");
            }
            return bytes;
        }

        /// <summary>Extracts the `"version"` string from raw `manifest.json` bytes when present.</summary>
        /// <param name="manifestBytes">UTF-8 encoded `manifest.json` bytes.</param>
        /// <returns>Version string or empty string when absent.</returns>
        private static string TryReadManifestVersion(byte[] manifestBytes)
        {
            try
            {
                using JsonDocument doc = JsonDocument.Parse(manifestBytes);
                if (doc.RootElement.TryGetProperty("version", out JsonElement verEl) &&
                    verEl.ValueKind == JsonValueKind.String)
                {
                    return verEl.GetString() ?? string.Empty;
                }
            }
            catch (JsonException)
            {
            }
            return string.Empty;
        }
    }
}
