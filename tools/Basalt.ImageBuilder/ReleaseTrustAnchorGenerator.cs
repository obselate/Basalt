using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace Basalt.ImageBuilder
{
    /// <summary>Generates isolated external release key sets, validates public-only anchor bundles, and emits build-time C# and G# anchor sources.</summary>
    internal static class ReleaseTrustAnchorGenerator
    {
        /// <summary>Generates a fresh external PK, KEK, DB, and Tier-1 hybrid Ed448 + ML-DSA-87 release key set outside <paramref name="repoRoot"/> and exports public-only anchors.</summary>
        /// <param name="outKeysDir">External directory to create or populate (must be strictly outside the repository and contain no existing key files).</param>
        /// <param name="repoRoot">Absolute path to the repository root.</param>
        internal static void GenerateReleaseKeySet(string outKeysDir, string repoRoot)
        {
            string fullOutDir = Path.GetFullPath(outKeysDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            ReleaseSigningProvider.AssertOutsideRepo(fullOutDir, repoRoot);

            string[] privateFiles =
            [
                "pk.key.pem",
                "pk.cert.der",
                "kek.key.pem",
                "kek.cert.der",
                "db.key.pem",
                "db.cert.der",
                "tier1-root.ed448.seed",
                "tier1-root.mldsa87.seed",
                "tier1-rel.ed448.seed",
                "tier1-rel.mldsa87.seed"
            ];
            foreach (string name in privateFiles)
            {
                string existing = Path.Combine(fullOutDir, name);
                if (File.Exists(existing))
                {
                    throw new InvalidOperationException($"Refusing to overwrite existing release key file: {existing}");
                }
            }

            Directory.CreateDirectory(fullOutDir);
            string anchorsDir = Path.Combine(fullOutDir, "public-anchors");
            Directory.CreateDirectory(anchorsDir);

            try
            {
                using RSA pkRsa = RSA.Create(2048);
                using RSA kekRsa = RSA.Create(2048);
                using RSA dbRsa = RSA.Create(2048);

                RSAParameters pkParams = pkRsa.ExportParameters(includePrivateParameters: true);
                RSAParameters kekParams = kekRsa.ExportParameters(includePrivateParameters: true);
                RSAParameters dbParams = dbRsa.ExportParameters(includePrivateParameters: true);

                ulong pkSerial = RandomPositiveSerial63();
                ulong kekSerial = RandomPositiveSerial63();
                ulong dbSerial = RandomPositiveSerial63();

                byte[] pkCertDer = AuthenticodePeSigner.BuildReleaseX509CertDer(
                    "Basalt OS Release PK",
                    "Basalt OS Release PK",
                    pkSerial,
                    pkParams,
                    pkParams,
                    isCa: true,
                    codeSigning: false);
                byte[] kekCertDer = AuthenticodePeSigner.BuildReleaseX509CertDer(
                    "Basalt OS Release PK",
                    "Basalt OS Release KEK",
                    kekSerial,
                    kekParams,
                    pkParams,
                    isCa: true,
                    codeSigning: false);
                byte[] dbCertDer = AuthenticodePeSigner.BuildReleaseX509CertDer(
                    "Basalt OS Release DB",
                    "Basalt OS Release DB",
                    dbSerial,
                    dbParams,
                    dbParams,
                    isCa: false,
                    codeSigning: true);

                byte[] rootEdSeed = new byte[BpkgBundleBuilder.Ed448KeyBytes];
                byte[] rootMlSeed = new byte[32];
                byte[] relEdSeed = new byte[BpkgBundleBuilder.Ed448KeyBytes];
                byte[] relMlSeed = new byte[32];
                RandomNumberGenerator.Fill(rootEdSeed);
                RandomNumberGenerator.Fill(rootMlSeed);
                RandomNumberGenerator.Fill(relEdSeed);
                RandomNumberGenerator.Fill(relMlSeed);

                WritePrivateText(Path.Combine(fullOutDir, "pk.key.pem"), pkRsa.ExportPkcs8PrivateKeyPem());
                WritePrivateBytes(Path.Combine(fullOutDir, "pk.cert.der"), pkCertDer);
                WritePrivateText(Path.Combine(fullOutDir, "kek.key.pem"), kekRsa.ExportPkcs8PrivateKeyPem());
                WritePrivateBytes(Path.Combine(fullOutDir, "kek.cert.der"), kekCertDer);
                WritePrivateText(Path.Combine(fullOutDir, "db.key.pem"), dbRsa.ExportPkcs8PrivateKeyPem());
                WritePrivateBytes(Path.Combine(fullOutDir, "db.cert.der"), dbCertDer);
                WritePrivateBytes(Path.Combine(fullOutDir, "tier1-root.ed448.seed"), rootEdSeed);
                WritePrivateBytes(Path.Combine(fullOutDir, "tier1-root.mldsa87.seed"), rootMlSeed);
                WritePrivateBytes(Path.Combine(fullOutDir, "tier1-rel.ed448.seed"), relEdSeed);
                WritePrivateBytes(Path.Combine(fullOutDir, "tier1-rel.mldsa87.seed"), relMlSeed);

                AuthenticodePeSigner.SetActiveDbSigningKey(dbParams, dbCertDer);
                AuthenticodePeSigner.SetActivePkKekKeys(pkParams, pkCertDer, kekParams, kekCertDer);
                BpkgBundleBuilder.SetActiveTier1Seeds(rootEdSeed, rootMlSeed, relEdSeed, relMlSeed);

                byte[] dbModulus256 = AuthenticodePeSigner.GetDbPublicModulus256();
                byte[] tier1Pub2649 = BpkgBundleBuilder.ComputeTier1RootPublicKey2649();
                byte[] tier1Anchor64 = MlDsa87Signer.Shake256(tier1Pub2649, 64);

                File.WriteAllBytes(Path.Combine(anchorsDir, "db.modulus.bin"), dbModulus256);
                File.WriteAllBytes(Path.Combine(anchorsDir, "tier1-root.pub.bin"), tier1Pub2649);
                File.WriteAllBytes(Path.Combine(anchorsDir, "tier1-root.anchor.bin"), tier1Anchor64);
                AuthenticodePeSigner.EmitSecureBootArtifacts(anchorsDir);

                StringBuilder summary = new StringBuilder();
                summary.Append("db.modulus.bin sha256=").AppendLine(ComputeSha256Hex(dbModulus256));
                summary.Append("tier1-root.anchor.bin sha256=").AppendLine(ComputeSha256Hex(tier1Anchor64));
                summary.Append("db.cer sha256=").AppendLine(ComputeSha256Hex(dbCertDer));
                summary.Append("PK.cer sha256=").AppendLine(ComputeSha256Hex(pkCertDer));
                summary.Append("KEK.cer sha256=").AppendLine(ComputeSha256Hex(kekCertDer));
                File.WriteAllText(Path.Combine(anchorsDir, "ANCHORS.txt"), summary.ToString(), Encoding.ASCII);

                Console.WriteLine($"[KEYGEN] Generated external release keys in {fullOutDir}");
                Console.WriteLine($"[KEYGEN] Exported public anchors in {anchorsDir}");
                Console.Write(summary.ToString());
            }
            finally
            {
                ReleaseSigningProvider.ResetToDevSigning();
            }
        }

        /// <summary>Loads and validates public-only release anchor files (`db.modulus.bin` and `tier1-root.anchor.bin`), rejecting missing, malformed, or development values.</summary>
        /// <param name="anchorsDir">Directory containing `db.modulus.bin` and `tier1-root.anchor.bin`.</param>
        /// <param name="dbModulus256">Receives the validated 256-byte big-endian RSA-2048 DB modulus.</param>
        /// <param name="tier1Anchor64">Receives the validated 64-byte Tier-1 Offline Root SHAKE256-512 anchor.</param>
        internal static void ValidateAndReadPublicAnchors(string anchorsDir, out byte[] dbModulus256, out byte[] tier1Anchor64)
        {
            string fullDir = Path.GetFullPath(anchorsDir);
            if (!Directory.Exists(fullDir))
            {
                throw new InvalidOperationException($"Public anchors directory does not exist: {fullDir}");
            }

            string dbPath = Path.Combine(fullDir, "db.modulus.bin");
            string anchorPath = Path.Combine(fullDir, "tier1-root.anchor.bin");
            if (!File.Exists(dbPath))
            {
                throw new InvalidOperationException($"Missing required public anchor file: {dbPath}");
            }
            if (!File.Exists(anchorPath))
            {
                throw new InvalidOperationException($"Missing required public anchor file: {anchorPath}");
            }

            dbModulus256 = File.ReadAllBytes(dbPath);
            if (dbModulus256.Length != 256 || (dbModulus256[0] & 0x80) == 0 || (dbModulus256[255] & 1) == 0)
            {
                throw new InvalidOperationException("Invalid db.modulus.bin (expected 256-byte odd RSA-2048 big-endian modulus)");
            }
            if (dbModulus256.AsSpan().SequenceEqual(AuthenticodePeSigner.GetDevDbPublicModulus256()))
            {
                throw new InvalidOperationException("Release anchors rejected development DB RSA modulus");
            }

            tier1Anchor64 = File.ReadAllBytes(anchorPath);
            if (tier1Anchor64.Length != 64 || IsAllZero(tier1Anchor64))
            {
                throw new InvalidOperationException("Invalid tier1-root.anchor.bin (expected non-zero 64-byte SHAKE256-512 digest)");
            }
            if (tier1Anchor64.AsSpan().SequenceEqual(BpkgBundleBuilder.ComputeDevTier1RootAnchor()))
            {
                throw new InvalidOperationException("Release anchors rejected development Tier-1 Offline Root anchor");
            }
        }

        /// <summary>Emits generated C# and G# trust-anchor source files with 100% XML documentation for build-time injection.</summary>
        /// <param name="outDir">Intermediate generated-source output directory.</param>
        /// <param name="dbModulus256">Validated 256-byte big-endian RSA-2048 DB modulus.</param>
        /// <param name="tier1Anchor64">Validated 64-byte Tier-1 Offline Root SHAKE256-512 anchor.</param>
        /// <param name="kernelAnchorCsPath">Receives the absolute path to generated `BootTrustAnchor.g.cs`.</param>
        /// <param name="baseInternalAnchorGsPath">Receives the absolute path to generated `BaseTrustAnchors.g.gs`.</param>
        internal static void WriteGeneratedAnchorSources(
            string outDir,
            byte[] dbModulus256,
            byte[] tier1Anchor64,
            out string kernelAnchorCsPath,
            out string baseInternalAnchorGsPath)
        {
            if (dbModulus256.Length != 256 || tier1Anchor64.Length != 64)
            {
                throw new InvalidOperationException("Invalid trust anchor buffer lengths for source generation");
            }
            Directory.CreateDirectory(outDir);
            kernelAnchorCsPath = Path.Combine(outDir, "BootTrustAnchor.g.cs");
            baseInternalAnchorGsPath = Path.Combine(outDir, "BaseTrustAnchors.g.gs");

            StringBuilder cs = new StringBuilder();
            cs.Append("namespace Basalt.Kernel.Uefi\n");
            cs.Append("{\n");
            cs.Append("    /// <summary>Provides the injected 256-byte big-endian RSA-2048 DB modulus used for pre-execution boot-set authentication.</summary>\n");
            cs.Append("    internal static unsafe class BootTrustAnchor\n");
            cs.Append("    {\n");
            cs.Append("        /// <summary>Indicates whether unsigned verification boot sets are forbidden even when UEFI Secure Boot is disabled (true in release builds).</summary>\n");
            cs.Append("        internal const bool RequireStrictBootSetAuth = true;\n\n");
            cs.Append("        /// <summary>Populates the injected 256-byte big-endian RSA-2048 DB modulus matching `PeAuthenticodeVerifier.gs`.</summary>\n");
            cs.Append("        /// <param name=\"dst\">Destination 256-byte buffer.</param>\n");
            cs.Append("        internal static void PopulateDbModulusBytes(byte* dst)\n");
            cs.Append("        {\n");
            for (int off = 0; off < 256; off += 16)
            {
                ulong hi = ReadU64Be(dbModulus256, off);
                ulong lo = ReadU64Be(dbModulus256, off + 8);
                cs.Append($"            WriteMod16(dst, {off}, 0x{hi:X16}UL, 0x{lo:X16}UL);\n");
            }
            cs.Append("        }\n\n");
            cs.Append("        /// <summary>Writes 16 big-endian bytes into <paramref name=\"dst\"/> starting at <paramref name=\"off\"/>.</summary>\n");
            cs.Append("        /// <param name=\"dst\">Destination buffer.</param>\n");
            cs.Append("        /// <param name=\"off\">Starting byte offset.</param>\n");
            cs.Append("        /// <param name=\"hi\">First 8 big-endian bytes.</param>\n");
            cs.Append("        /// <param name=\"lo\">Second 8 big-endian bytes.</param>\n");
            cs.Append("        private static void WriteMod16(byte* dst, int off, ulong hi, ulong lo)\n");
            cs.Append("        {\n");
            cs.Append("            for (int i = 0; i < 8; i++)\n");
            cs.Append("            {\n");
            cs.Append("                int shift = (7 - i) * 8;\n");
            cs.Append("                dst[off + i] = (byte)((hi >> shift) & 0xFFUL);\n");
            cs.Append("                dst[off + 8 + i] = (byte)((lo >> shift) & 0xFFUL);\n");
            cs.Append("            }\n");
            cs.Append("        }\n");
            cs.Append("    }\n");
            cs.Append("}\n");
            File.WriteAllText(kernelAnchorCsPath, cs.ToString(), new UTF8Encoding(false));

            StringBuilder gs = new StringBuilder();
            gs.Append("package Basalt.Sip.Common\n\n");
            gs.Append("/// Provides the injected DB RSA-2048 modulus and Tier-1 Offline Root SHAKE256-512 trust anchor for Base OS verification.\n");
            gs.Append("public shared class BaseTrustAnchors {\n");
            gs.Append("    /// Populates the 256-byte big-endian RSA-2048 modulus N pinned to the active Basalt DB signing key.\n");
            gs.Append("    /// @param dst Destination byte array with at least 256 bytes.\n");
            gs.Append("    public func PopulateDbModulusBytes(dst[]uint8) void {\n");
            for (int off = 0; off < 256; off += 16)
            {
                ulong hi = ReadU64Be(dbModulus256, off);
                ulong lo = ReadU64Be(dbModulus256, off + 8);
                gs.Append($"        WriteMod16(dst, {off}, 0x{hi:X16}UL, 0x{lo:X16}UL)\n");
            }
            gs.Append("    }\n\n");
            gs.Append("    /// Writes the 64-byte Tier-1 Offline Root SHAKE256-512 trust anchor into <paramref name=\"dst\"/>.\n");
            gs.Append("    /// @param dst Destination byte array with at least 64 bytes.\n");
            gs.Append("    public func WriteTier1RootAnchor(dst[]uint8) void {\n");
            for (int off = 0; off < 64; off += 8)
            {
                ulong word = BitConverter.ToUInt64(tier1Anchor64, off);
                gs.Append($"        BpkgProtocol.WriteU64Le(dst, {off}, 0x{word:X16}UL)\n");
            }
            gs.Append("    }\n\n");
            gs.Append("    /// Writes 16 big-endian bytes into <paramref name=\"dst\"/> starting at <paramref name=\"off\"/>.\n");
            gs.Append("    /// @param dst Destination byte array with at least 256 bytes.\n");
            gs.Append("    /// @param off Starting byte index (0..240, multiple of 16).\n");
            gs.Append("    /// @param hi First 8 big-endian bytes packed as a 64-bit word.\n");
            gs.Append("    /// @param lo Next 8 big-endian bytes packed as a 64-bit word.\n");
            gs.Append("    private func WriteMod16(dst[]uint8, off int32, hi uint64, lo uint64) void {\n");
            gs.Append("        var i int32 = 0\n");
            gs.Append("        while i < 8 {\n");
            gs.Append("            let shift = (7 - i) * 8\n");
            gs.Append("            dst[off + i] = uint8((hi >> shift) & 0xFFUL)\n");
            gs.Append("            dst[off + 8 + i] = uint8((lo >> shift) & 0xFFUL)\n");
            gs.Append("            i = i + 1\n");
            gs.Append("        }\n");
            gs.Append("    }\n");
            gs.Append("}\n");
            File.WriteAllText(baseInternalAnchorGsPath, gs.ToString(), new UTF8Encoding(false));
        }

        /// <summary>Generates a random positive 63-bit integer suitable for an X.509 certificate serial number.</summary>
        /// <returns>Non-zero positive 63-bit unsigned serial value.</returns>
        private static ulong RandomPositiveSerial63()
        {
            byte[] raw = new byte[8];
            RandomNumberGenerator.Fill(raw);
            ulong serial = BitConverter.ToUInt64(raw, 0) & 0x7FFF_FFFF_FFFF_FFFFUL;
            return serial == 0UL ? 1UL : serial;
        }

        /// <summary>Reads an unsigned 64-bit big-endian word from <paramref name="src"/> at <paramref name="off"/>.</summary>
        /// <param name="src">Input byte buffer.</param>
        /// <param name="off">Starting byte offset.</param>
        /// <returns>Decoded 64-bit big-endian value.</returns>
        private static ulong ReadU64Be(byte[] src, int off) =>
            ((ulong)src[off + 0] << 56) |
            ((ulong)src[off + 1] << 48) |
            ((ulong)src[off + 2] << 40) |
            ((ulong)src[off + 3] << 32) |
            ((ulong)src[off + 4] << 24) |
            ((ulong)src[off + 5] << 16) |
            ((ulong)src[off + 6] << 8) |
            src[off + 7];

        /// <summary>Checks whether every byte in <paramref name="data"/> is zero.</summary>
        /// <param name="data">Buffer to inspect.</param>
        /// <returns>True when all bytes equal zero.</returns>
        private static bool IsAllZero(byte[] data)
        {
            byte acc = 0;
            for (int i = 0; i < data.Length; i++)
            {
                acc |= data[i];
            }
            return acc == 0;
        }

        /// <summary>Writes a UTF-8 private key PEM file with owner-only permissions on Unix hosts.</summary>
        /// <param name="path">Destination file path.</param>
        /// <param name="text">PEM text content.</param>
        private static void WritePrivateText(string path, string text)
        {
            File.WriteAllText(path, text, new UTF8Encoding(false));
            ApplyOwnerOnlyPermissions(path);
        }

        /// <summary>Writes a binary private key or seed file with owner-only permissions on Unix hosts.</summary>
        /// <param name="path">Destination file path.</param>
        /// <param name="bytes">Binary file content.</param>
        private static void WritePrivateBytes(string path, byte[] bytes)
        {
            File.WriteAllBytes(path, bytes);
            ApplyOwnerOnlyPermissions(path);
        }

        /// <summary>Applies mode 0600 permissions to sensitive files on non-Windows operating systems.</summary>
        /// <param name="path">File path to restrict.</param>
        private static void ApplyOwnerOnlyPermissions(string path)
        {
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }
        }

        /// <summary>Emits a generated `BaseBuildInfo.g.gs` file stamping validated version, commit, and monotonic release stamp literals into `Basalt.BaseInternal`.</summary>
        /// <param name="outDir">Intermediate generated-source output directory.</param>
        /// <param name="osVersion">Validated Base OS release version string.</param>
        /// <param name="osCommit">Validated short build commit identifier.</param>
        /// <param name="allowPrerelease">True for non-release builds that permit prerelease suffixes.</param>
        /// <returns>Absolute path to the generated `BaseBuildInfo.g.gs` file.</returns>
        internal static string WriteGeneratedBuildInfoSource(
            string outDir,
            string osVersion,
            string osCommit,
            bool allowPrerelease = false)
        {
            ulong releaseStamp = ReleaseStamp.FromVersion(osVersion, allowPrerelease: allowPrerelease);
            Directory.CreateDirectory(outDir);
            string gsPath = Path.Combine(outDir, "BaseBuildInfo.g.gs");
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("package Basalt.Sip.Common");
            sb.AppendLine();
            sb.AppendLine("/// Provides the build-time Base OS release version, commit identity, and anti-rollback floor stamp stamped into Base OS images.");
            sb.AppendLine("public shared class BaseBuildInfo {");
            sb.AppendLine("    /// Returns the Base OS release version string (1..32 ASCII semver characters).");
            sb.AppendLine("    /// @returns ASCII release version literal.");
            sb.Append("    public func GetOsVersion() string -> \"").Append(osVersion).AppendLine("\"");
            sb.AppendLine();
            sb.AppendLine("    /// Returns the short build commit identifier, or dev when unspecified.");
            sb.AppendLine("    /// @returns ASCII commit identifier literal.");
            sb.Append("    public func GetOsCommit() string -> \"").Append(osCommit).AppendLine("\"");
            sb.AppendLine();
            sb.AppendLine("    /// Returns the deterministic version-derived OTA anti-rollback floor stamp for this Base OS build.");
            sb.AppendLine("    /// @returns Monotonic unsigned 64-bit release stamp.");
            sb.Append("    public func GetReleaseStamp() uint64 -> ").Append(releaseStamp).AppendLine("UL");
            sb.AppendLine("}");
            File.WriteAllText(gsPath, sb.ToString(), new UTF8Encoding(false));
            return gsPath;
        }

        /// <summary>Computes the lowercase hexadecimal SHA-256 digest of <paramref name="data"/>.</summary>
        /// <param name="data">Input bytes.</param>
        /// <returns>64-character lowercase hex digest.</returns>
        private static string ComputeSha256Hex(byte[] data) => Convert.ToHexStringLower(SHA256.HashData(data));
    }
}
