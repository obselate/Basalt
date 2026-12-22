using System;
using System.IO;
using System.Security.Cryptography;

namespace Basalt.ImageBuilder
{
    /// <summary>Loads and validates external production signing credentials while failing closed against missing, in-repository, or development keys.</summary>
    internal static class ReleaseSigningProvider
    {
        /// <summary>True when external production release signing credentials are currently active.</summary>
        internal static bool IsReleaseModeActive { get; private set; }

        /// <summary>Configures active PE Authenticode, boot-set manifest, and Tier-1 `.bpkg` signing keys from <paramref name="options"/>.</summary>
        /// <param name="options">Parsed image-builder options.</param>
        /// <param name="repoRoot">Absolute path to the repository root used to reject in-repo key paths.</param>
        internal static void ConfigureActiveSigning(ImageBuilderOptions options, string repoRoot)
        {
            if (options.UnsignedOnly)
            {
                AuthenticodePeSigner.SetUnsignedOnly(true);
                IsReleaseModeActive = false;
                return;
            }
            AuthenticodePeSigner.SetUnsignedOnly(false);
            if (!options.ReleaseSigning)
            {
                ResetToDevSigning();
                return;
            }
            if (string.IsNullOrWhiteSpace(options.ReleaseKeysDir))
            {
                throw new InvalidOperationException("Release signing requires an external key directory path");
            }
            ActivateExternalReleaseKeys(options.ReleaseKeysDir, repoRoot);
        }

        /// <summary>Validates and activates external production keys located strictly outside <paramref name="repoRoot"/>.</summary>
        /// <param name="releaseKeysDir">External directory containing `db.key.pem`, `db.cert.der`, and Tier-1 hybrid seed files.</param>
        /// <param name="repoRoot">Absolute repository root directory path.</param>
        internal static void ActivateExternalReleaseKeys(string releaseKeysDir, string repoRoot)
        {
            string fullKeysDir = Path.GetFullPath(releaseKeysDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            string fullRepoRoot = Path.GetFullPath(repoRoot).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            string repoPrefix = fullRepoRoot + Path.DirectorySeparatorChar;
            if (string.Equals(fullKeysDir, fullRepoRoot, StringComparison.OrdinalIgnoreCase) ||
                fullKeysDir.StartsWith(repoPrefix, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException("Release signing keys must reside strictly outside the repository working tree");
            }
            if (!Directory.Exists(fullKeysDir))
            {
                throw new InvalidOperationException($"Release signing key directory does not exist: {fullKeysDir}");
            }

            string dbKeyPemPath = Path.Combine(fullKeysDir, "db.key.pem");
            string dbCertDerPath = Path.Combine(fullKeysDir, "db.cert.der");
            string t1RootEdPath = Path.Combine(fullKeysDir, "tier1-root.ed448.seed");
            string t1RootMlPath = Path.Combine(fullKeysDir, "tier1-root.mldsa87.seed");
            string t1RelEdPath = Path.Combine(fullKeysDir, "tier1-rel.ed448.seed");
            string t1RelMlPath = Path.Combine(fullKeysDir, "tier1-rel.mldsa87.seed");

            RequireFile(dbKeyPemPath);
            RequireFile(dbCertDerPath);
            RequireFile(t1RootEdPath);
            RequireFile(t1RootMlPath);
            RequireFile(t1RelEdPath);
            RequireFile(t1RelMlPath);

            using RSA rsa = RSA.Create();
            rsa.ImportFromPem(File.ReadAllText(dbKeyPemPath));
            if (rsa.KeySize != 2048)
            {
                throw new InvalidOperationException($"Release DB RSA key must be 2048 bits, got {rsa.KeySize}");
            }
            RSAParameters dbParams = rsa.ExportParameters(includePrivateParameters: true);
            byte[] dbMod = NormalizeModulus256(dbParams.Modulus ?? throw new InvalidOperationException("Release DB RSA key missing modulus"));
            if (dbMod.AsSpan().SequenceEqual(AuthenticodePeSigner.GetDevDbPublicModulus256()))
            {
                throw new InvalidOperationException("Release signing rejected development DB RSA key");
            }
            byte[] dbCertDer = File.ReadAllBytes(dbCertDerPath);
            if (dbCertDer.Length < 128)
            {
                throw new InvalidOperationException("Release DB DER certificate is unexpectedly small");
            }

            byte[] t1RootEd = ReadExactBytes(t1RootEdPath, BpkgBundleBuilder.Ed448KeyBytes);
            byte[] t1RootMl = ReadExactBytes(t1RootMlPath, 32);
            byte[] t1RelEd = ReadExactBytes(t1RelEdPath, BpkgBundleBuilder.Ed448KeyBytes);
            byte[] t1RelMl = ReadExactBytes(t1RelMlPath, 32);
            if (t1RootEd.AsSpan().SequenceEqual(BpkgBundleBuilder.DevTier1RootEdSeed) ||
                t1RootMl.AsSpan().SequenceEqual(BpkgBundleBuilder.DevTier1RootMlSeed) ||
                t1RelEd.AsSpan().SequenceEqual(BpkgBundleBuilder.DevTier1RelEdSeed) ||
                t1RelMl.AsSpan().SequenceEqual(BpkgBundleBuilder.DevTier1RelMlSeed))
            {
                throw new InvalidOperationException("Release signing rejected development Tier-1 hybrid signing seeds");
            }

            AuthenticodePeSigner.SetActiveDbSigningKey(dbParams, dbCertDer);
            BpkgBundleBuilder.SetActiveTier1Seeds(t1RootEd, t1RootMl, t1RelEd, t1RelMl);
            IsReleaseModeActive = true;
        }

        /// <summary>Restores deterministic development keys for verification harness and unit-test isolation.</summary>
        internal static void ResetToDevSigning()
        {
            AuthenticodePeSigner.SetUnsignedOnly(false);
            AuthenticodePeSigner.ResetToDevSigning();
            BpkgBundleBuilder.ResetTier1SeedsToDev();
            IsReleaseModeActive = false;
        }

        /// <summary>Ensures a required external credential file exists.</summary>
        /// <param name="path">Absolute file path.</param>
        private static void RequireFile(string path)
        {
            if (!File.Exists(path))
            {
                throw new InvalidOperationException($"Missing required release signing file: {path}");
            }
        }

        /// <summary>Reads a fixed-size binary seed file and fails if its byte length differs.</summary>
        /// <param name="path">Absolute file path.</param>
        /// <param name="expectedLen">Exact required byte length.</param>
        /// <returns>Seed byte array.</returns>
        private static byte[] ReadExactBytes(string path, int expectedLen)
        {
            byte[] bytes = File.ReadAllBytes(path);
            if (bytes.Length != expectedLen)
            {
                throw new InvalidOperationException($"Release seed '{path}' expected {expectedLen} bytes, got {bytes.Length}");
            }
            return bytes;
        }

        /// <summary>Normalizes a big-endian RSA modulus into a zero-left-padded 256-byte array.</summary>
        /// <param name="modulus">Raw modulus byte array.</param>
        /// <returns>256-byte big-endian modulus.</returns>
        private static byte[] NormalizeModulus256(byte[] modulus)
        {
            if (modulus.Length > 256)
            {
                throw new InvalidOperationException("Release DB RSA modulus exceeds 256 bytes");
            }
            byte[] dst = new byte[256];
            Buffer.BlockCopy(modulus, 0, dst, 256 - modulus.Length, modulus.Length);
            return dst;
        }
    }
}
