using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace Basalt.ImageBuilder
{
    /// <summary>Represents one file entry staged into a deterministic `.bpkg` v1 package archive.</summary>
    internal sealed class BpkgFileEntry
    {
        /// <summary>Normalized relative UTF-8 path inside the `.bpkg` archive.</summary>
        internal string Path { get; }

        /// <summary>Raw file bytes.</summary>
        internal byte[] Data { get; }

        /// <summary>Directory entry flags (1 = executable, 2 = signature).</summary>
        internal ushort Flags { get; }

        /// <summary>Initializes one `.bpkg` archive file entry.</summary>
        /// <param name="path">Normalized relative path (1..63 ASCII/UTF-8 bytes).</param>
        /// <param name="data">Raw file payload bytes.</param>
        /// <param name="flags">Directory entry flags.</param>
        internal BpkgFileEntry(string path, byte[] data, ushort flags)
        {
            Path = path;
            Data = data;
            Flags = flags;
        }
    }

    /// <summary>Pure-C# deterministic `.bpkg` v1 archive builder and hybrid Ed25519 + ML-DSA-65 signer producing standard multi-arch verification bundles.</summary>
    internal static class BpkgBundleBuilder
    {
        /// <summary>Leading 8-byte ASCII magic ("BSLTBPKG").</summary>
        internal const ulong ArchiveMagic = 0x474B5042544C5342UL;

        /// <summary>Leading 8-byte ASCII signature record magic ("BSLTSIG1").</summary>
        internal const ulong SignatureMagic = 0x31474953544C5342UL;

        /// <summary>Fixed byte length of `signature.sig`.</summary>
        internal const int SignatureFileBytes = 10752;

        /// <summary>Tier-1 Official Release signing tier.</summary>
        internal const uint TierOfficialRelease = 1U;

        /// <summary>Tier-2 Decentralized Publisher signing tier.</summary>
        internal const uint TierPublisher = 2U;

        /// <summary>Signature flag marking a valid Tier-2 publisher key rotation certificate.</summary>
        internal const uint SigFlagHasRotationCert = 1U;

        /// <summary>Ed25519 prime p = 2^255 - 19.</summary>
        private static readonly BigInteger CurveP = (BigInteger.One << 255) - 19;

        /// <summary>Ed25519 group order L.</summary>
        private static readonly BigInteger CurveL = (BigInteger.One << 252) + BigInteger.Parse("27742317777372353535851937790883648493", CultureInfo.InvariantCulture);

        /// <summary>Twisted Edwards curve parameter d = -121665 / 121666 mod p.</summary>
        private static readonly BigInteger CurveD = ModPos(-121665 * ModInv(121666, CurveP), CurveP);

        /// <summary>Ed25519 base point X coordinate.</summary>
        private static readonly BigInteger BaseBx = BigInteger.Parse("15112221349535400772501151409588531511454012693041857206046113283949847762202", CultureInfo.InvariantCulture);

        /// <summary>Ed25519 base point Y coordinate.</summary>
        private static readonly BigInteger BaseBy = ModPos(4 * ModInv(5, CurveP), CurveP);

        /// <summary>Tier-1 Offline Root Ed25519 32-byte seed.</summary>
        internal static readonly byte[] Tier1RootEdSeed = DeriveSeed32("Basalt-Tier1-Offline-Root-Ed25519-v1");

        /// <summary>Tier-1 Offline Root ML-DSA-65 32-byte seed.</summary>
        internal static readonly byte[] Tier1RootMlSeed = DeriveSeed32("Basalt-Tier1-Offline-Root-MLDSA65-v1");

        /// <summary>Tier-1 short-lived Release Ed25519 32-byte seed.</summary>
        internal static readonly byte[] Tier1RelEdSeed = DeriveSeed32("Basalt-Tier1-Release-Ed25519-v1");

        /// <summary>Tier-1 short-lived Release ML-DSA-65 32-byte seed.</summary>
        internal static readonly byte[] Tier1RelMlSeed = DeriveSeed32("Basalt-Tier1-Release-MLDSA65-v1");

        /// <summary>Tier-2 publisher `acme` key A Ed25519 32-byte seed.</summary>
        internal static readonly byte[] AcmeKeyAEdSeed = DeriveSeed32("Basalt-Pub-Acme-KeyA-Ed25519-v1");

        /// <summary>Tier-2 publisher `acme` key A ML-DSA-65 32-byte seed.</summary>
        internal static readonly byte[] AcmeKeyAMlSeed = DeriveSeed32("Basalt-Pub-Acme-KeyA-MLDSA65-v1");

        /// <summary>Tier-2 publisher `acme` rotated key B Ed25519 32-byte seed.</summary>
        internal static readonly byte[] AcmeKeyBEdSeed = DeriveSeed32("Basalt-Pub-Acme-KeyB-Ed25519-v1");

        /// <summary>Tier-2 publisher `acme` rotated key B ML-DSA-65 32-byte seed.</summary>
        internal static readonly byte[] AcmeKeyBMlSeed = DeriveSeed32("Basalt-Pub-Acme-KeyB-MLDSA65-v1");

        /// <summary>Tier-2 rogue key C Ed25519 32-byte seed for publisher hijack rejection testing.</summary>
        internal static readonly byte[] RogueKeyCEdSeed = DeriveSeed32("Basalt-Pub-Rogue-KeyC-Ed25519-v1");

        /// <summary>Tier-2 rogue key C ML-DSA-65 32-byte seed for publisher hijack rejection testing.</summary>
        internal static readonly byte[] RogueKeyCMlSeed = DeriveSeed32("Basalt-Pub-Rogue-KeyC-MLDSA65-v1");

        /// <summary>Builds all nine deterministic dual-arch `.bpkg` bundles into <paramref name="bundlesDir"/>.</summary>
        /// <param name="x64KvExePath">Compiled x86_64 KVSTORE.EXE path.</param>
        /// <param name="arm64KvExePath">Compiled ARM64 KVSTORE.EXE path.</param>
        /// <param name="x64SurfSamExePath">Compiled x86_64 SURFSAM.EXE path.</param>
        /// <param name="arm64SurfSamExePath">Compiled ARM64 SURFSAM.EXE path.</param>
        /// <param name="x64IwlwifiExePath">Compiled x86_64 IWLWIFI.EXE path.</param>
        /// <param name="arm64IwlwifiExePath">Compiled ARM64 IWLWIFI.EXE path.</param>
        /// <param name="bundlesDir">Destination directory for signed `.bpkg` bundles.</param>
        /// <param name="iwlwifiUcodePath">Optional host path to an Intel AX211 `.ucode` firmware file to embed.</param>
        /// <param name="iwlwifiPnvmPath">Optional host path to an Intel AX211 `.pnvm` calibration file to embed.</param>
        internal static void BuildStandardBundles(
            string x64KvExePath,
            string arm64KvExePath,
            string x64SurfSamExePath,
            string arm64SurfSamExePath,
            string x64IwlwifiExePath,
            string arm64IwlwifiExePath,
            string bundlesDir,
            string iwlwifiUcodePath = "",
            string iwlwifiPnvmPath = "")
        {
            byte[] x64Exe = File.ReadAllBytes(x64KvExePath);
            byte[] arm64Exe = File.ReadAllBytes(arm64KvExePath);
            byte[] x64SurfSamExe = File.ReadAllBytes(x64SurfSamExePath);
            byte[] arm64SurfSamExe = File.ReadAllBytes(arm64SurfSamExePath);
            byte[] x64IwlwifiExe = File.ReadAllBytes(x64IwlwifiExePath);
            byte[] arm64IwlwifiExe = File.ReadAllBytes(arm64IwlwifiExePath);
            Directory.CreateDirectory(bundlesDir);

            string kv1Manifest = "{\"id\":\"acme.kvstore\",\"version\":\"1.0.0\",\"kind\":\"service\",\"service_tag\":\"SVC.KV\",\"auto_start\":true,\"entry_x64\":\"bin/x64/KVSTORE.EXE\",\"entry_arm64\":\"bin/arm64/KVSTORE.EXE\",\"capabilities\":[\"storage.app\"]}";
            string kv2Manifest = "{\"id\":\"acme.kvstore\",\"version\":\"2.0.0\",\"kind\":\"service\",\"service_tag\":\"SVC.KV\",\"auto_start\":true,\"entry_x64\":\"bin/x64/KVSTORE.EXE\",\"entry_arm64\":\"bin/arm64/KVSTORE.EXE\",\"capabilities\":[\"storage.app\",\"net.client\"]}";
            string kv21Manifest = "{\"id\":\"acme.kvstore\",\"version\":\"2.1.0\",\"kind\":\"service\",\"service_tag\":\"SVC.KV\",\"auto_start\":true,\"entry_x64\":\"bin/x64/KVSTORE.EXE\",\"entry_arm64\":\"bin/arm64/KVSTORE.EXE\",\"capabilities\":[\"storage.app\",\"net.client\"]}";
            string drvManifest = "{\"id\":\"acme.drvbridge\",\"version\":\"1.0.0\",\"kind\":\"service\",\"service_tag\":\"SVC.DRV\",\"auto_start\":true,\"entry_x64\":\"bin/x64/KVSTORE.EXE\",\"entry_arm64\":\"bin/arm64/KVSTORE.EXE\",\"capabilities\":[\"storage.app\",\"pci.comms\",\"pci.network\"]}";
            string qoiManifest = "{\"id\":\"basalt.qoi-inspector\",\"version\":\"1.0.0\",\"kind\":\"app\",\"auto_start\":false,\"entry_x64\":\"bin/x64/KVSTORE.EXE\",\"entry_arm64\":\"bin/arm64/KVSTORE.EXE\",\"capabilities\":[\"storage.app\"],\"media_types\":[\"image/qoi\"]}";
            string surfSamManifest = "{\"id\":\"basalt.surface-sam\",\"version\":\"1.0.0\",\"kind\":\"service\",\"service_tag\":\"SVC.SAM\",\"auto_start\":true,\"entry_x64\":\"bin/x64/SURFSAM.EXE\",\"entry_arm64\":\"bin/arm64/SURFSAM.EXE\",\"capabilities\":[\"pci.comms\",\"usb.hid\",\"storage.app\"]}";
            string iwlwifiManifest = "{\"id\":\"basalt.iwlwifi\",\"version\":\"1.0.0\",\"kind\":\"service\",\"service_tag\":\"SVC.WIFI\",\"auto_start\":true,\"entry_x64\":\"bin/x64/IWLWIFI.EXE\",\"entry_arm64\":\"bin/arm64/IWLWIFI.EXE\",\"capabilities\":[\"pci.network\",\"storage.app\"]}";
            byte[] kvAsset = Encoding.ASCII.GetBytes("Basalt-KV-Asset-v1\n");
            byte[] qoiAsset = Encoding.ASCII.GetBytes("Basalt QOI Media Inspector v1\n");
            byte[] iwlManifestTlv = BuildIwlwifiManifestTlv();

            byte[] b1 = BuildSignedBundle(
                [
                    new BpkgFileEntry("assets/kv-asset.txt", kvAsset, 0),
                    new BpkgFileEntry("bin/x64/KVSTORE.EXE", x64Exe, 1),
                    new BpkgFileEntry("bin/arm64/KVSTORE.EXE", arm64Exe, 1),
                    new BpkgFileEntry("manifest.json", Encoding.UTF8.GetBytes(kv1Manifest), 0)
                ],
                TierPublisher,
                1800000100UL,
                0UL,
                AcmeKeyAEdSeed,
                AcmeKeyAMlSeed,
                Array.Empty<byte>(),
                Array.Empty<byte>(),
                string.Empty);

            byte[] b2 = BuildSignedBundle(
                [
                    new BpkgFileEntry("assets/kv-asset.txt", kvAsset, 0),
                    new BpkgFileEntry("bin/x64/KVSTORE.EXE", x64Exe, 1),
                    new BpkgFileEntry("bin/arm64/KVSTORE.EXE", arm64Exe, 1),
                    new BpkgFileEntry("manifest.json", Encoding.UTF8.GetBytes(kv2Manifest), 0)
                ],
                TierPublisher,
                1800000110UL,
                0UL,
                AcmeKeyAEdSeed,
                AcmeKeyAMlSeed,
                Array.Empty<byte>(),
                Array.Empty<byte>(),
                string.Empty);

            byte[] b21 = BuildSignedBundle(
                [
                    new BpkgFileEntry("assets/kv-asset.txt", kvAsset, 0),
                    new BpkgFileEntry("bin/x64/KVSTORE.EXE", x64Exe, 1),
                    new BpkgFileEntry("bin/arm64/KVSTORE.EXE", arm64Exe, 1),
                    new BpkgFileEntry("manifest.json", Encoding.UTF8.GetBytes(kv21Manifest), 0)
                ],
                TierPublisher,
                1800000120UL,
                0UL,
                AcmeKeyBEdSeed,
                AcmeKeyBMlSeed,
                AcmeKeyAEdSeed,
                AcmeKeyAMlSeed,
                "acme");

            byte[] bHijack = BuildSignedBundle(
                [
                    new BpkgFileEntry("assets/kv-asset.txt", kvAsset, 0),
                    new BpkgFileEntry("bin/x64/KVSTORE.EXE", x64Exe, 1),
                    new BpkgFileEntry("bin/arm64/KVSTORE.EXE", arm64Exe, 1),
                    new BpkgFileEntry("manifest.json", Encoding.UTF8.GetBytes(kv21Manifest), 0)
                ],
                TierPublisher,
                1800000125UL,
                0UL,
                RogueKeyCEdSeed,
                RogueKeyCMlSeed,
                Array.Empty<byte>(),
                Array.Empty<byte>(),
                string.Empty);

            byte[] bDrv = BuildSignedBundle(
                [
                    new BpkgFileEntry("assets/kv-asset.txt", kvAsset, 0),
                    new BpkgFileEntry("bin/x64/KVSTORE.EXE", x64Exe, 1),
                    new BpkgFileEntry("bin/arm64/KVSTORE.EXE", arm64Exe, 1),
                    new BpkgFileEntry("manifest.json", Encoding.UTF8.GetBytes(drvManifest), 0)
                ],
                TierPublisher,
                1800000105UL,
                0UL,
                AcmeKeyAEdSeed,
                AcmeKeyAMlSeed,
                Array.Empty<byte>(),
                Array.Empty<byte>(),
                string.Empty);

            byte[] bQoi = BuildSignedBundle(
                [
                    new BpkgFileEntry("assets/viewer.txt", qoiAsset, 0),
                    new BpkgFileEntry("bin/x64/KVSTORE.EXE", x64Exe, 1),
                    new BpkgFileEntry("bin/arm64/KVSTORE.EXE", arm64Exe, 1),
                    new BpkgFileEntry("manifest.json", Encoding.UTF8.GetBytes(qoiManifest), 0)
                ],
                TierOfficialRelease,
                1800000100UL,
                1900000000UL,
                Tier1RelEdSeed,
                Tier1RelMlSeed,
                Tier1RootEdSeed,
                Tier1RootMlSeed,
                string.Empty);

            byte[] bQoiRollback = BuildSignedBundle(
                [
                    new BpkgFileEntry("assets/viewer.txt", qoiAsset, 0),
                    new BpkgFileEntry("bin/x64/KVSTORE.EXE", x64Exe, 1),
                    new BpkgFileEntry("bin/arm64/KVSTORE.EXE", arm64Exe, 1),
                    new BpkgFileEntry("manifest.json", Encoding.UTF8.GetBytes(qoiManifest), 0)
                ],
                TierOfficialRelease,
                1800000050UL,
                1900000000UL,
                Tier1RelEdSeed,
                Tier1RelMlSeed,
                Tier1RootEdSeed,
                Tier1RootMlSeed,
                string.Empty);

            byte[] bSurfSam = BuildSignedBundle(
                [
                    new BpkgFileEntry("bin/x64/SURFSAM.EXE", x64SurfSamExe, 1),
                    new BpkgFileEntry("bin/arm64/SURFSAM.EXE", arm64SurfSamExe, 1),
                    new BpkgFileEntry("manifest.json", Encoding.UTF8.GetBytes(surfSamManifest), 0)
                ],
                TierOfficialRelease,
                1800000100UL,
                1900000000UL,
                Tier1RelEdSeed,
                Tier1RelMlSeed,
                Tier1RootEdSeed,
                Tier1RootMlSeed,
                string.Empty);

            var iwlEntries = new List<BpkgFileEntry>
            {
                new BpkgFileEntry("assets/fw-manifest.tlv", iwlManifestTlv, 0),
                new BpkgFileEntry("bin/x64/IWLWIFI.EXE", x64IwlwifiExe, 1),
                new BpkgFileEntry("bin/arm64/IWLWIFI.EXE", arm64IwlwifiExe, 1),
                new BpkgFileEntry("manifest.json", Encoding.UTF8.GetBytes(iwlwifiManifest), 0)
            };
            long estSize = x64IwlwifiExe.Length + arm64IwlwifiExe.Length + iwlManifestTlv.Length + SignatureFileBytes + 4096;
            if (!string.IsNullOrEmpty(iwlwifiUcodePath) && File.Exists(iwlwifiUcodePath))
            {
                byte[] ucodeBytes = File.ReadAllBytes(iwlwifiUcodePath);
                if (estSize + ucodeBytes.Length <= 4194304L)
                {
                    iwlEntries.Add(new BpkgFileEntry("assets/so-a0-gf-a0.ucode", ucodeBytes, 0));
                    estSize += ucodeBytes.Length;
                }
            }
            if (!string.IsNullOrEmpty(iwlwifiPnvmPath) && File.Exists(iwlwifiPnvmPath))
            {
                byte[] pnvmBytes = File.ReadAllBytes(iwlwifiPnvmPath);
                if (estSize + pnvmBytes.Length <= 4194304L)
                {
                    iwlEntries.Add(new BpkgFileEntry("assets/so-a0-gf-a0.pnvm", pnvmBytes, 0));
                }
            }
            byte[] bIwlwifi = BuildSignedBundle(
                iwlEntries.ToArray(),
                TierOfficialRelease,
                1800000100UL,
                1900000000UL,
                Tier1RelEdSeed,
                Tier1RelMlSeed,
                Tier1RootEdSeed,
                Tier1RootMlSeed,
                string.Empty);

            File.WriteAllBytes(Path.Combine(bundlesDir, "acme.kvstore-1.0.0.bpkg"), b1);
            File.WriteAllBytes(Path.Combine(bundlesDir, "acme.kvstore-2.0.0.bpkg"), b2);
            File.WriteAllBytes(Path.Combine(bundlesDir, "acme.kvstore-2.1.0-rotated.bpkg"), b21);
            File.WriteAllBytes(Path.Combine(bundlesDir, "acme.kvstore-hijack.bpkg"), bHijack);
            File.WriteAllBytes(Path.Combine(bundlesDir, "acme.drvbridge-1.0.0.bpkg"), bDrv);
            File.WriteAllBytes(Path.Combine(bundlesDir, "basalt.qoi-inspector-1.0.0.bpkg"), bQoi);
            File.WriteAllBytes(Path.Combine(bundlesDir, "basalt.qoi-inspector-rollback.bpkg"), bQoiRollback);
            File.WriteAllBytes(Path.Combine(bundlesDir, "basalt.surface-sam-1.0.0.bpkg"), bSurfSam);
            File.WriteAllBytes(Path.Combine(bundlesDir, "basalt.iwlwifi-1.0.0.bpkg"), bIwlwifi);
            Console.WriteLine($"[MKIMAGE] Built 9 deterministic hybrid-signed .bpkg bundles in {bundlesDir} (kvstore={b1.Length} bytes, surfsam={bSurfSam.Length} bytes, iwlwifi={bIwlwifi.Length} bytes)");
        }

        /// <summary>Builds a deterministic 100-byte Intel TLV firmware manifest stub (`assets/fw-manifest.tlv`) with valid `IWL\n` header, API 89, and PHY SKU TLV.</summary>
        /// <returns>Deterministic 100-byte TLV manifest payload.</returns>
        internal static byte[] BuildIwlwifiManifestTlv()
        {
            byte[] tlv = new byte[100];
            BitConverter.TryWriteBytes(tlv.AsSpan(0x00, 4), 0U);
            BitConverter.TryWriteBytes(tlv.AsSpan(0x04, 4), 0x0A4C5749U);
            byte[] label = Encoding.ASCII.GetBytes("Basalt AX211 so-a0-gf-a0 TLV manifest v89");
            Buffer.BlockCopy(label, 0, tlv, 0x08, label.Length);
            BitConverter.TryWriteBytes(tlv.AsSpan(0x48, 4), 89U);
            BitConverter.TryWriteBytes(tlv.AsSpan(0x4C, 4), 1U);
            BitConverter.TryWriteBytes(tlv.AsSpan(0x58, 4), 38U);
            BitConverter.TryWriteBytes(tlv.AsSpan(0x5C, 4), 4U);
            BitConverter.TryWriteBytes(tlv.AsSpan(0x60, 4), 0x05U);
            return tlv;
        }

        /// <summary>Builds and signs a single `.bpkg` v1 archive with hybrid Ed25519 + ML-DSA-65 signatures and optional Tier-1 delegation or Tier-2 rotation certificate.</summary>
        /// <param name="payloadEntries">Non-signature payload file entries.</param>
        /// <param name="tier">Signing tier (`1` official release, `2` publisher).</param>
        /// <param name="timestampSec">Snapshot or build UNIX timestamp.</param>
        /// <param name="certExpiresSec">Tier-1 release key expiration UNIX timestamp (0 for Tier-2).</param>
        /// <param name="signerEdSeed">32-byte signer Ed25519 private seed.</param>
        /// <param name="signerMlSeed">32-byte signer ML-DSA-65 private seed.</param>
        /// <param name="certEdSeed">Optional 32-byte delegating root or previous publisher Ed25519 seed (empty if unused).</param>
        /// <param name="certMlSeed">Optional 32-byte delegating root or previous publisher ML-DSA-65 seed (empty if unused).</param>
        /// <param name="rotatePublisher">Non-empty publisher prefix when issuing a Tier-2 key rotation certificate.</param>
        /// <returns>Complete deterministic `.bpkg` archive bytes.</returns>
        internal static byte[] BuildSignedBundle(
            BpkgFileEntry[] payloadEntries,
            uint tier,
            ulong timestampSec,
            ulong certExpiresSec,
            byte[] signerEdSeed,
            byte[] signerMlSeed,
            byte[] certEdSeed,
            byte[] certMlSeed,
            string rotatePublisher)
        {
            var sorted = new List<BpkgFileEntry>(payloadEntries);
            sorted.Sort((a, b) => ComparePaddedPath64(a.Path, b.Path));

            byte[][] fileHashes = new byte[sorted.Count][];
            using var rootHashStream = new MemoryStream();
            for (int i = 0; i < sorted.Count; i++)
            {
                fileHashes[i] = SHA256.HashData(sorted[i].Data);
                byte[] rec = new byte[104];
                byte[] pathBytes = Encoding.UTF8.GetBytes(sorted[i].Path);
                Buffer.BlockCopy(pathBytes, 0, rec, 0, pathBytes.Length);
                BitConverter.TryWriteBytes(rec.AsSpan(64, 8), (ulong)sorted[i].Data.Length);
                Buffer.BlockCopy(fileHashes[i], 0, rec, 72, 32);
                rootHashStream.Write(rec, 0, 104);
            }
            byte[] payloadRootHash = SHA256.HashData(rootHashStream.ToArray());

            byte[] signerEdPub = Ed25519PublicFromSeed(signerEdSeed);
            byte[] signerMlPub = MlDsa65Signer.KeyGenFromSeed(signerMlSeed);
            byte[] signerHybridPub = new byte[1984];
            Buffer.BlockCopy(signerEdPub, 0, signerHybridPub, 0, 32);
            Buffer.BlockCopy(signerMlPub, 0, signerHybridPub, 32, 1952);

            byte[] pkgMsg = BuildPackageSignMessage(tier, timestampSec, payloadRootHash);
            byte[] pkgEdSig = Ed25519Sign(signerEdSeed, pkgMsg);
            byte[] pkgMlSig = MlDsa65Signer.SignFromSeed(signerMlSeed, pkgMsg);

            byte[] sigFile = new byte[SignatureFileBytes];
            uint sigFlags = !string.IsNullOrEmpty(rotatePublisher) ? SigFlagHasRotationCert : 0U;
            BitConverter.TryWriteBytes(sigFile.AsSpan(0x00, 8), SignatureMagic);
            BitConverter.TryWriteBytes(sigFile.AsSpan(0x08, 4), tier);
            BitConverter.TryWriteBytes(sigFile.AsSpan(0x0C, 4), sigFlags);
            BitConverter.TryWriteBytes(sigFile.AsSpan(0x10, 8), timestampSec);
            BitConverter.TryWriteBytes(sigFile.AsSpan(0x18, 8), certExpiresSec);
            Buffer.BlockCopy(signerHybridPub, 0, sigFile, 0x0020, 1984);
            Buffer.BlockCopy(pkgEdSig, 0, sigFile, 0x07E0, 64);
            Buffer.BlockCopy(pkgMlSig, 0, sigFile, 0x0820, MlDsa65Signer.SignatureBytes);

            if (certEdSeed.Length == 32 && certMlSeed.Length == 32)
            {
                byte[] certEdPub = Ed25519PublicFromSeed(certEdSeed);
                byte[] certMlPub = MlDsa65Signer.KeyGenFromSeed(certMlSeed);
                Buffer.BlockCopy(certEdPub, 0, sigFile, 0x1510, 32);
                Buffer.BlockCopy(certMlPub, 0, sigFile, 0x1530, 1952);

                byte[] certMsg = tier == TierOfficialRelease
                    ? BuildTier1CertMessage(certExpiresSec, signerHybridPub)
                    : BuildTier2RotateMessage(rotatePublisher, signerHybridPub);
                byte[] certEdSig = Ed25519Sign(certEdSeed, certMsg);
                byte[] certMlSig = MlDsa65Signer.SignFromSeed(certMlSeed, certMsg);
                Buffer.BlockCopy(certEdSig, 0, sigFile, 0x1CD0, 64);
                Buffer.BlockCopy(certMlSig, 0, sigFile, 0x1D10, MlDsa65Signer.SignatureBytes);
            }

            var allEntries = new List<BpkgFileEntry>(sorted);
            allEntries.Add(new BpkgFileEntry("signature.sig", sigFile, 2));

            ulong dirOff = 64UL;
            ulong curOff = dirOff + ((ulong)allEntries.Count * 128UL);
            ulong[] offsets = new ulong[allEntries.Count];
            for (int i = 0; i < allEntries.Count; i++)
            {
                offsets[i] = curOff;
                curOff = (curOff + (ulong)allEntries[i].Data.Length + 15UL) & 0xFFFFFFFFFFFFFFF0UL;
            }
            ulong totalBytes = curOff;

            byte[] archive = new byte[totalBytes];
            BitConverter.TryWriteBytes(archive.AsSpan(0x00, 8), ArchiveMagic);
            BitConverter.TryWriteBytes(archive.AsSpan(0x08, 4), 1U);
            BitConverter.TryWriteBytes(archive.AsSpan(0x0C, 4), (uint)allEntries.Count);
            BitConverter.TryWriteBytes(archive.AsSpan(0x10, 8), totalBytes);
            BitConverter.TryWriteBytes(archive.AsSpan(0x18, 8), dirOff);
            Buffer.BlockCopy(payloadRootHash, 0, archive, 0x20, 32);

            for (int i = 0; i < allEntries.Count; i++)
            {
                int entOff = (int)(dirOff + ((ulong)i * 128UL));
                BpkgFileEntry e = allEntries[i];
                byte[] sha = SHA256.HashData(e.Data);
                byte[] pBytes = Encoding.UTF8.GetBytes(e.Path);
                BitConverter.TryWriteBytes(archive.AsSpan(entOff + 0x00, 8), offsets[i]);
                BitConverter.TryWriteBytes(archive.AsSpan(entOff + 0x08, 8), (ulong)e.Data.Length);
                Buffer.BlockCopy(sha, 0, archive, entOff + 0x10, 32);
                BitConverter.TryWriteBytes(archive.AsSpan(entOff + 0x30, 2), (ushort)pBytes.Length);
                BitConverter.TryWriteBytes(archive.AsSpan(entOff + 0x32, 2), e.Flags);
                Buffer.BlockCopy(pBytes, 0, archive, entOff + 0x40, pBytes.Length);
                Buffer.BlockCopy(e.Data, 0, archive, (int)offsets[i], e.Data.Length);
            }

            return archive;
        }

        /// <summary>Computes the 32-byte SHA-256 trust anchor over Tier-1 Offline Root Ed25519Pub[32] || MlDsa65Pub[1952].</summary>
        /// <returns>32-byte SHA-256 trust anchor matching BpkgProtocol.Tier1RootAnchor0..3.</returns>
        internal static byte[] ComputeTier1RootAnchor()
        {
            byte[] combined = new byte[1984];
            Buffer.BlockCopy(Ed25519PublicFromSeed(Tier1RootEdSeed), 0, combined, 0, 32);
            Buffer.BlockCopy(MlDsa65Signer.KeyGenFromSeed(Tier1RootMlSeed), 0, combined, 32, 1952);
            return SHA256.HashData(combined);
        }

        /// <summary>Builds the 63-byte package signing payload matching Ring-3 BpkgArchiveAndManifest.</summary>
        /// <param name="tier">Signing tier.</param>
        /// <param name="timestampSec">Timestamp value.</param>
        /// <param name="rootHash32">32-byte PayloadRootSha256.</param>
        /// <returns>63-byte signing message.</returns>
        private static byte[] BuildPackageSignMessage(uint tier, ulong timestampSec, byte[] rootHash32)
        {
            byte[] msg = new byte[63];
            byte[] dom = Encoding.ASCII.GetBytes("Basalt-BPKG-Sig-v1");
            Buffer.BlockCopy(dom, 0, msg, 0, dom.Length);
            BitConverter.TryWriteBytes(msg.AsSpan(19, 4), tier);
            BitConverter.TryWriteBytes(msg.AsSpan(23, 8), timestampSec);
            Buffer.BlockCopy(rootHash32, 0, msg, 31, 32);
            return msg;
        }

        /// <summary>Builds the 2,016-byte Tier-1 Offline Root delegation message matching Ring-3 BpkgArchiveAndManifest.</summary>
        /// <param name="certExpiresSec">Release certificate expiry timestamp.</param>
        /// <param name="releaseHybridPub">1,984-byte release hybrid public key.</param>
        /// <returns>2,016-byte delegation message.</returns>
        private static byte[] BuildTier1CertMessage(ulong certExpiresSec, byte[] releaseHybridPub)
        {
            byte[] msg = new byte[2016];
            byte[] dom = Encoding.ASCII.GetBytes("Basalt-Tier1-RelCert-v1");
            Buffer.BlockCopy(dom, 0, msg, 0, dom.Length);
            BitConverter.TryWriteBytes(msg.AsSpan(24, 8), certExpiresSec);
            Buffer.BlockCopy(releaseHybridPub, 0, msg, 32, 1984);
            return msg;
        }

        /// <summary>Builds the 2,040-byte Tier-2 publisher key rotation message matching Ring-3 BpkgArchiveAndManifest.</summary>
        /// <param name="publisher">Publisher prefix.</param>
        /// <param name="newHybridPub">1,984-byte replacement hybrid public key.</param>
        /// <returns>2,040-byte rotation message.</returns>
        private static byte[] BuildTier2RotateMessage(string publisher, byte[] newHybridPub)
        {
            byte[] msg = new byte[2040];
            byte[] dom = Encoding.ASCII.GetBytes("Basalt-Tier2-Rotate-v1");
            Buffer.BlockCopy(dom, 0, msg, 0, dom.Length);
            byte[] pubBytes = Encoding.ASCII.GetBytes(publisher);
            Buffer.BlockCopy(pubBytes, 0, msg, 24, Math.Min(32, pubBytes.Length));
            Buffer.BlockCopy(newHybridPub, 0, msg, 56, 1984);
            return msg;
        }

        /// <summary>Compares two normalized paths lexicographically by unsigned byte order in 64-byte NUL-padded form.</summary>
        /// <param name="a">First path.</param>
        /// <param name="b">Second path.</param>
        /// <returns>Negative, zero, or positive ordering value.</returns>
        private static int ComparePaddedPath64(string a, string b)
        {
            byte[] pa = new byte[64];
            byte[] pb = new byte[64];
            byte[] ba = Encoding.UTF8.GetBytes(a);
            byte[] bb = Encoding.UTF8.GetBytes(b);
            Buffer.BlockCopy(ba, 0, pa, 0, Math.Min(64, ba.Length));
            Buffer.BlockCopy(bb, 0, pb, 0, Math.Min(64, bb.Length));
            for (int i = 0; i < 64; i++)
            {
                if (pa[i] != pb[i])
                {
                    return pa[i] - pb[i];
                }
            }
            return 0;
        }

        /// <summary>Deterministically derives a 32-byte seed from SHA-512 of an ASCII label.</summary>
        /// <param name="label">ASCII seed label.</param>
        /// <returns>First 32 bytes of SHA-512.</returns>
        private static byte[] DeriveSeed32(string label)
        {
            byte[] h = SHA512.HashData(Encoding.ASCII.GetBytes(label));
            byte[] seed = new byte[32];
            Buffer.BlockCopy(h, 0, seed, 0, 32);
            return seed;
        }

        /// <summary>Derives an RFC 8032 Ed25519 32-byte public key from a 32-byte seed.</summary>
        /// <param name="seed32">32-byte private seed.</param>
        /// <returns>32-byte compressed Ed25519 public key.</returns>
        internal static byte[] Ed25519PublicFromSeed(byte[] seed32)
        {
            byte[] h = SHA512.HashData(seed32);
            byte[] clamped = new byte[32];
            Buffer.BlockCopy(h, 0, clamped, 0, 32);
            clamped[0] &= 248;
            clamped[31] &= 127;
            clamped[31] |= 64;
            BigInteger s = new BigInteger(clamped, isUnsigned: true, isBigEndian: false);
            return EncodeEdPoint(EdScalarMult(s, (BaseBx, BaseBy)));
        }

        /// <summary>Signs <paramref name="msg"/> using RFC 8032 Ed25519 with a 32-byte seed.</summary>
        /// <param name="seed32">32-byte private seed.</param>
        /// <param name="msg">Message bytes to sign.</param>
        /// <returns>64-byte Ed25519 signature.</returns>
        internal static byte[] Ed25519Sign(byte[] seed32, byte[] msg)
        {
            byte[] h = SHA512.HashData(seed32);
            byte[] clamped = new byte[32];
            Buffer.BlockCopy(h, 0, clamped, 0, 32);
            clamped[0] &= 248;
            clamped[31] &= 127;
            clamped[31] |= 64;
            BigInteger a = new BigInteger(clamped, isUnsigned: true, isBigEndian: false);
            byte[] pub = EncodeEdPoint(EdScalarMult(a, (BaseBx, BaseBy)));

            byte[] rIn = new byte[32 + msg.Length];
            Buffer.BlockCopy(h, 32, rIn, 0, 32);
            Buffer.BlockCopy(msg, 0, rIn, 32, msg.Length);
            BigInteger r = new BigInteger(SHA512.HashData(rIn), isUnsigned: true, isBigEndian: false) % CurveL;
            byte[] rBytes = EncodeEdPoint(EdScalarMult(r, (BaseBx, BaseBy)));

            byte[] kIn = new byte[64 + msg.Length];
            Buffer.BlockCopy(rBytes, 0, kIn, 0, 32);
            Buffer.BlockCopy(pub, 0, kIn, 32, 32);
            Buffer.BlockCopy(msg, 0, kIn, 64, msg.Length);
            BigInteger k = new BigInteger(SHA512.HashData(kIn), isUnsigned: true, isBigEndian: false) % CurveL;
            BigInteger s = (r + (k * a)) % CurveL;

            byte[] sig = new byte[64];
            Buffer.BlockCopy(rBytes, 0, sig, 0, 32);
            byte[] sBytes = s.ToByteArray(isUnsigned: true, isBigEndian: false);
            Buffer.BlockCopy(sBytes, 0, sig, 32, Math.Min(32, sBytes.Length));
            return sig;
        }

        /// <summary>Adds two affine Edwards25519 curve points.</summary>
        /// <param name="p">First affine point.</param>
        /// <param name="q">Second affine point.</param>
        /// <returns>Sum point on Edwards25519.</returns>
        private static (BigInteger X, BigInteger Y) EdAdd((BigInteger X, BigInteger Y) p, (BigInteger X, BigInteger Y) q)
        {
            BigInteger x1y2 = ModPos(p.X * q.Y, CurveP);
            BigInteger y1x2 = ModPos(p.Y * q.X, CurveP);
            BigInteger y1y2 = ModPos(p.Y * q.Y, CurveP);
            BigInteger x1x2 = ModPos(p.X * q.X, CurveP);
            BigInteger dxxyy = ModPos(CurveD * ModPos(x1x2 * y1y2, CurveP), CurveP);
            BigInteger x3 = ModPos((x1y2 + y1x2) * ModInv(ModPos(1 + dxxyy, CurveP), CurveP), CurveP);
            BigInteger y3 = ModPos((y1y2 + x1x2) * ModInv(ModPos(1 - dxxyy, CurveP), CurveP), CurveP);
            return (x3, y3);
        }

        /// <summary>Computes scalar multiplication on Edwards25519.</summary>
        /// <param name="k">Scalar integer.</param>
        /// <param name="p">Base affine point.</param>
        /// <returns>Resulting affine point k * P.</returns>
        private static (BigInteger X, BigInteger Y) EdScalarMult(BigInteger k, (BigInteger X, BigInteger Y) p)
        {
            (BigInteger X, BigInteger Y) acc = (BigInteger.Zero, BigInteger.One);
            (BigInteger X, BigInteger Y) addend = p;
            BigInteger n = k;
            while (n > 0)
            {
                if (!n.IsEven)
                {
                    acc = EdAdd(acc, addend);
                }
                addend = EdAdd(addend, addend);
                n >>= 1;
            }
            return acc;
        }

        /// <summary>Encodes an affine Edwards25519 point into 32 compressed bytes.</summary>
        /// <param name="p">Affine curve point.</param>
        /// <returns>32-byte compressed point.</returns>
        private static byte[] EncodeEdPoint((BigInteger X, BigInteger Y) p)
        {
            byte[] enc = new byte[32];
            byte[] yBytes = ModPos(p.Y, CurveP).ToByteArray(isUnsigned: true, isBigEndian: false);
            Buffer.BlockCopy(yBytes, 0, enc, 0, Math.Min(32, yBytes.Length));
            if (!ModPos(p.X, CurveP).IsEven)
            {
                enc[31] |= 0x80;
            }
            return enc;
        }

        /// <summary>Computes positive residue modulo <paramref name="m"/>.</summary>
        /// <param name="a">Dividend.</param>
        /// <param name="m">Modulus.</param>
        /// <returns>Residue in [0, m).</returns>
        private static BigInteger ModPos(BigInteger a, BigInteger m)
        {
            BigInteger r = a % m;
            return r.Sign < 0 ? r + m : r;
        }

        /// <summary>Computes modular multiplicative inverse using Fermat exponentiation.</summary>
        /// <param name="a">Input element.</param>
        /// <param name="p">Prime modulus.</param>
        /// <returns>Inverse a^(p-2) mod p.</returns>
        private static BigInteger ModInv(BigInteger a, BigInteger p) => BigInteger.ModPow(ModPos(a, p), p - 2, p);
    }
}
