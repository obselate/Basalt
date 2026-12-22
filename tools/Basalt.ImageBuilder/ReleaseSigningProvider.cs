#nullable enable
using System;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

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

        /// <summary>Ensures a key or output directory path resides strictly outside <paramref name="repoRoot"/>.</summary>
        /// <param name="path">Candidate external directory path.</param>
        /// <param name="repoRoot">Absolute repository root directory path.</param>
        internal static void AssertOutsideRepo(string path, string repoRoot)
        {
            string fullPath = Path.GetFullPath(path).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            string fullRepoRoot = Path.GetFullPath(repoRoot).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            string repoPrefix = fullRepoRoot + Path.DirectorySeparatorChar;
            if (string.Equals(fullPath, fullRepoRoot, StringComparison.OrdinalIgnoreCase) ||
                fullPath.StartsWith(repoPrefix, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException("Release signing keys must reside strictly outside the repository working tree");
            }
        }

        /// <summary>Validates and activates external production keys located strictly outside <paramref name="repoRoot"/>.</summary>
        /// <param name="releaseKeysDir">External directory containing `db.key.pem`, `db.cert.der`, Tier-1 hybrid seed files, and optional PK/KEK key pairs.</param>
        /// <param name="repoRoot">Absolute repository root directory path.</param>
        internal static void ActivateExternalReleaseKeys(string releaseKeysDir, string repoRoot)
        {
            string fullKeysDir = Path.GetFullPath(releaseKeysDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            AssertOutsideRepo(fullKeysDir, repoRoot);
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

            RSAParameters dbParams = LoadAndVerifyRsa2048KeyAndCert(
                dbKeyPemPath,
                dbCertDerPath,
                AuthenticodePeSigner.GetDevDbPublicModulus256(),
                "DB",
                out byte[] dbCertDer);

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

            string pkKeyPemPath = Path.Combine(fullKeysDir, "pk.key.pem");
            string pkCertDerPath = Path.Combine(fullKeysDir, "pk.cert.der");
            string kekKeyPemPath = Path.Combine(fullKeysDir, "kek.key.pem");
            string kekCertDerPath = Path.Combine(fullKeysDir, "kek.cert.der");
            int pkKekPresent = (File.Exists(pkKeyPemPath) ? 1 : 0) +
                               (File.Exists(pkCertDerPath) ? 1 : 0) +
                               (File.Exists(kekKeyPemPath) ? 1 : 0) +
                               (File.Exists(kekCertDerPath) ? 1 : 0);
            if (pkKekPresent != 0 && pkKekPresent != 4)
            {
                throw new InvalidOperationException("Release PK/KEK override requires all four files: pk.key.pem, pk.cert.der, kek.key.pem, kek.cert.der");
            }

            AuthenticodePeSigner.SetActiveDbSigningKey(dbParams, dbCertDer);
            if (pkKekPresent == 4)
            {
                RSAParameters pkParams = LoadAndVerifyRsa2048KeyAndCert(
                    pkKeyPemPath,
                    pkCertDerPath,
                    AuthenticodePeSigner.GetDevPkPublicModulus256(),
                    "PK",
                    out byte[] pkCertDer);
                RSAParameters kekParams = LoadAndVerifyRsa2048KeyAndCert(
                    kekKeyPemPath,
                    kekCertDerPath,
                    AuthenticodePeSigner.GetDevKekPublicModulus256(),
                    "KEK",
                    out byte[] kekCertDer);
                AuthenticodePeSigner.SetActivePkKekKeys(pkParams, pkCertDer, kekParams, kekCertDer);
            }
            BpkgBundleBuilder.SetActiveTier1Seeds(t1RootEd, t1RootMl, t1RelEd, t1RelMl);
            IsReleaseModeActive = true;
        }

        /// <summary>Resolves build-time generated trust-anchor C# and G# source paths for release or anchored unsigned builds.</summary>
        /// <param name="options">Parsed image-builder options.</param>
        /// <param name="repoRoot">Absolute path to the repository root.</param>
        /// <param name="anchorGenDir">Output directory for generated anchor source files.</param>
        /// <param name="kernelAnchorCs">Receives generated `BootTrustAnchor.g.cs` path, or null for development defaults.</param>
        /// <param name="baseInternalAnchorGs">Receives generated `BaseTrustAnchors.g.gs` path, or null for development defaults.</param>
        internal static void ResolveBuildTrustAnchors(
            ImageBuilderOptions options,
            string repoRoot,
            string anchorGenDir,
            out string? kernelAnchorCs,
            out string? baseInternalAnchorGs)
        {
            _ = repoRoot;
            if (options.ReleaseSigning)
            {
                byte[] dbModulus256 = AuthenticodePeSigner.GetDbPublicModulus256();
                byte[] tier1Anchor64 = BpkgBundleBuilder.ComputeTier1RootAnchor();
                if (!string.IsNullOrWhiteSpace(options.ReleaseAnchorsDir))
                {
                    ReleaseTrustAnchorGenerator.ValidateAndReadPublicAnchors(
                        options.ReleaseAnchorsDir,
                        out byte[] expDbMod,
                        out byte[] expTier1Anchor);
                    if (!dbModulus256.AsSpan().SequenceEqual(expDbMod) ||
                        !tier1Anchor64.AsSpan().SequenceEqual(expTier1Anchor))
                    {
                        throw new InvalidOperationException("Provided --release-anchors-dir does not match active release signing keys");
                    }
                }
                ReleaseTrustAnchorGenerator.WriteGeneratedAnchorSources(
                    anchorGenDir,
                    dbModulus256,
                    tier1Anchor64,
                    out kernelAnchorCs,
                    out baseInternalAnchorGs);
                return;
            }

            if (options.UnsignedOnly && !string.IsNullOrWhiteSpace(options.ReleaseAnchorsDir))
            {
                ReleaseTrustAnchorGenerator.ValidateAndReadPublicAnchors(
                    options.ReleaseAnchorsDir,
                    out byte[] dbModulus256,
                    out byte[] tier1Anchor64);
                ReleaseTrustAnchorGenerator.WriteGeneratedAnchorSources(
                    anchorGenDir,
                    dbModulus256,
                    tier1Anchor64,
                    out kernelAnchorCs,
                    out baseInternalAnchorGs);
                return;
            }

            kernelAnchorCs = null;
            baseInternalAnchorGs = null;
        }

        /// <summary>Loads an external RSA-2048 private key and matching DER X.509 certificate, rejecting mismatched or development moduli.</summary>
        /// <param name="keyPemPath">Path to PKCS#8 or PKCS#1 RSA private key PEM file.</param>
        /// <param name="certDerPath">Path to DER-encoded X.509v3 certificate file.</param>
        /// <param name="devModulus256">256-byte big-endian modulus of the corresponding development key to reject.</param>
        /// <param name="label">Human-readable key role label (PK, KEK, or DB).</param>
        /// <param name="certDer">Receives the raw DER certificate bytes.</param>
        /// <returns>Validated RSA-2048 parameters including private fields.</returns>
        private static RSAParameters LoadAndVerifyRsa2048KeyAndCert(
            string keyPemPath,
            string certDerPath,
            byte[] devModulus256,
            string label,
            out byte[] certDer)
        {
            using RSA rsa = RSA.Create();
            rsa.ImportFromPem(File.ReadAllText(keyPemPath));
            if (rsa.KeySize != 2048)
            {
                throw new InvalidOperationException($"Release {label} RSA key must be 2048 bits, got {rsa.KeySize}");
            }
            RSAParameters keyParams = rsa.ExportParameters(includePrivateParameters: true);
            byte[] keyMod = NormalizeModulus256(keyParams.Modulus ?? throw new InvalidOperationException($"Release {label} RSA key missing modulus"));
            if (keyMod.AsSpan().SequenceEqual(devModulus256))
            {
                throw new InvalidOperationException($"Release signing rejected development {label} RSA key");
            }
            certDer = File.ReadAllBytes(certDerPath);
            if (certDer.Length < 128)
            {
                throw new InvalidOperationException($"Release {label} DER certificate is unexpectedly small");
            }
            using X509Certificate2 cert = X509CertificateLoader.LoadCertificate(certDer);
            using RSA? certRsa = cert.GetRSAPublicKey();
            if (certRsa == null || certRsa.KeySize != 2048)
            {
                throw new InvalidOperationException($"Release {label} certificate must contain a 2048-bit RSA public key");
            }
            RSAParameters certPub = certRsa.ExportParameters(includePrivateParameters: false);
            byte[] certMod = NormalizeModulus256(certPub.Modulus ?? throw new InvalidOperationException($"Release {label} certificate missing modulus"));
            if (!certMod.AsSpan().SequenceEqual(keyMod))
            {
                throw new InvalidOperationException($"Release {label} certificate public key does not match private key");
            }
            return keyParams;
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
