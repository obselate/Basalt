using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Numerics;
using System.Text;

namespace Basalt.ImageBuilder
{
    /// <summary>Represents one file entry staged into a deterministic `.bpkg` v2 package archive.</summary>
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

    /// <summary>Pure-C# deterministic `.bpkg` v2 archive builder and hybrid cofactored RFC 8032 Ed448 + FIPS 204 ML-DSA-87 signer producing standard multi-arch verification bundles.</summary>
    internal static class BpkgBundleBuilder
    {
        /// <summary>Leading 8-byte ASCII magic ("BSLTBPKG").</summary>
        internal const ulong ArchiveMagic = 0x474B5042544C5342UL;

        /// <summary>Current `.bpkg` container format version (v2).</summary>
        internal const uint ArchiveVersion = 2U;

        /// <summary>Fixed byte length of the `.bpkg` v2 archive header (96 bytes).</summary>
        internal const ulong HeaderBytes = 96UL;

        /// <summary>Leading 8-byte ASCII signature record magic ("BSLTSIG2").</summary>
        internal const ulong SignatureMagic = 0x32474953544C5342UL;

        /// <summary>Fixed byte length of `signature.sig` (14,848 bytes).</summary>
        internal const int SignatureFileBytes = 14848;

        /// <summary>Ed448 private seed and compressed public key byte length (57 bytes).</summary>
        internal const int Ed448KeyBytes = 57;

        /// <summary>Ed448 signature byte length (114 bytes).</summary>
        internal const int Ed448SigBytes = 114;

        /// <summary>Combined byte length of a hybrid public key (57-byte Ed448 + 2,592-byte ML-DSA-87 = 2,649 bytes).</summary>
        internal const int HybridPubKeyBytes = Ed448KeyBytes + MlDsa87Signer.PublicKeyBytes;

        /// <summary>Byte offset inside `signature.sig` of the 57-byte signer Ed448 public key.</summary>
        internal const int SigOffSignerEdPub = 0x0020;

        /// <summary>Byte offset inside `signature.sig` of the 2,592-byte signer ML-DSA-87 public key.</summary>
        internal const int SigOffSignerMlDsaPub = 0x0060;

        /// <summary>Byte offset inside `signature.sig` of the 114-byte package Ed448 signature.</summary>
        internal const int SigOffPkgEdSig = 0x0A80;

        /// <summary>Byte offset inside `signature.sig` of the 4,627-byte package ML-DSA-87 signature.</summary>
        internal const int SigOffPkgMlDsaSig = 0x0AF8;

        /// <summary>Byte offset inside `signature.sig` of the 57-byte delegating or rotating Ed448 public key.</summary>
        internal const int SigOffCertEdPub = 0x1D10;

        /// <summary>Byte offset inside `signature.sig` of the 2,592-byte delegating or rotating ML-DSA-87 public key.</summary>
        internal const int SigOffCertMlDsaPub = 0x1D50;

        /// <summary>Byte offset inside `signature.sig` of the 114-byte delegation or rotation Ed448 signature.</summary>
        internal const int SigOffCertEdSig = 0x2770;

        /// <summary>Byte offset inside `signature.sig` of the 4,627-byte delegation or rotation ML-DSA-87 signature.</summary>
        internal const int SigOffCertMlDsaSig = 0x27E8;

        /// <summary>Tier-1 Official Release signing tier.</summary>
        internal const uint TierOfficialRelease = 1U;

        /// <summary>Tier-2 Decentralized Publisher signing tier.</summary>
        internal const uint TierPublisher = 2U;

        /// <summary>Signature flag marking a valid Tier-2 publisher key rotation certificate.</summary>
        internal const uint SigFlagHasRotationCert = 1U;

        /// <summary>Ed448 Goldilocks prime p = 2^448 - 2^224 - 1.</summary>
        private static readonly BigInteger CurveP = (BigInteger.One << 448) - (BigInteger.One << 224) - 1;

        /// <summary>Ed448 prime-order subgroup L.</summary>
        private static readonly BigInteger CurveL = (BigInteger.One << 446) - BigInteger.Parse(
            "13818066809895115352007386748515426880336692474882178609894547503885",
            CultureInfo.InvariantCulture);

        /// <summary>Edwards448 curve parameter d = -39081 mod p.</summary>
        private static readonly BigInteger CurveD = CurveP - 39081;

        /// <summary>Ed448 square-root exponent (p - 3) / 4.</summary>
        private static readonly BigInteger SqrtExp = (CurveP - 3) >> 2;

        /// <summary>Ed448 base point X coordinate.</summary>
        private static readonly BigInteger BaseBx = BigInteger.Parse(
            "224580040295924300187604334099896036246789641632564134246125461686950415467406032909029192869357953282578032075146446173674602635247710",
            CultureInfo.InvariantCulture);

        /// <summary>Ed448 base point Y coordinate.</summary>
        private static readonly BigInteger BaseBy = BigInteger.Parse(
            "298819210078481492676017930443930673437544040154080242095928241372331506189835876003536878655418784733982303233503462500531545062832660",
            CultureInfo.InvariantCulture);

        /// <summary>RFC 8032 pure Ed448 empty-context domain prefix `"SigEd448\0\0"` (10 bytes).</summary>
        private static readonly byte[] Ed448Dom4 =
        [
            (byte)'S', (byte)'i', (byte)'g', (byte)'E', (byte)'d', (byte)'4', (byte)'4', (byte)'8', 0, 0
        ];

        /// <summary>Deterministic development Tier-1 Offline Root Ed448 57-byte seed.</summary>
        internal static readonly byte[] DevTier1RootEdSeed = DeriveSeed("Basalt-Tier1-Offline-Root-Ed448-v2", Ed448KeyBytes);

        /// <summary>Deterministic development Tier-1 Offline Root ML-DSA-87 32-byte seed.</summary>
        internal static readonly byte[] DevTier1RootMlSeed = DeriveSeed("Basalt-Tier1-Offline-Root-MLDSA87-v2", 32);

        /// <summary>Deterministic development Tier-1 short-lived Release Ed448 57-byte seed.</summary>
        internal static readonly byte[] DevTier1RelEdSeed = DeriveSeed("Basalt-Tier1-Release-Ed448-v2", Ed448KeyBytes);

        /// <summary>Deterministic development Tier-1 short-lived Release ML-DSA-87 32-byte seed.</summary>
        internal static readonly byte[] DevTier1RelMlSeed = DeriveSeed("Basalt-Tier1-Release-MLDSA87-v2", 32);

        /// <summary>Active Tier-1 Offline Root Ed448 57-byte seed.</summary>
        internal static byte[] Tier1RootEdSeed = (byte[])DevTier1RootEdSeed.Clone();

        /// <summary>Active Tier-1 Offline Root ML-DSA-87 32-byte seed.</summary>
        internal static byte[] Tier1RootMlSeed = (byte[])DevTier1RootMlSeed.Clone();

        /// <summary>Active Tier-1 short-lived Release Ed448 57-byte seed.</summary>
        internal static byte[] Tier1RelEdSeed = (byte[])DevTier1RelEdSeed.Clone();

        /// <summary>Active Tier-1 short-lived Release ML-DSA-87 32-byte seed.</summary>
        internal static byte[] Tier1RelMlSeed = (byte[])DevTier1RelMlSeed.Clone();

        /// <summary>Replaces the active Tier-1 hybrid signing seeds with validated external release credentials.</summary>
        /// <param name="rootEdSeed">57-byte Tier-1 offline root Ed448 seed.</param>
        /// <param name="rootMlSeed">32-byte Tier-1 offline root ML-DSA-87 seed.</param>
        /// <param name="relEdSeed">57-byte Tier-1 release Ed448 seed.</param>
        /// <param name="relMlSeed">32-byte Tier-1 release ML-DSA-87 seed.</param>
        internal static void SetActiveTier1Seeds(byte[] rootEdSeed, byte[] rootMlSeed, byte[] relEdSeed, byte[] relMlSeed)
        {
            Tier1RootEdSeed = (byte[])rootEdSeed.Clone();
            Tier1RootMlSeed = (byte[])rootMlSeed.Clone();
            Tier1RelEdSeed = (byte[])relEdSeed.Clone();
            Tier1RelMlSeed = (byte[])relMlSeed.Clone();
        }

        /// <summary>Restores the deterministic development Tier-1 hybrid signing seeds.</summary>
        internal static void ResetTier1SeedsToDev()
        {
            Tier1RootEdSeed = (byte[])DevTier1RootEdSeed.Clone();
            Tier1RootMlSeed = (byte[])DevTier1RootMlSeed.Clone();
            Tier1RelEdSeed = (byte[])DevTier1RelEdSeed.Clone();
            Tier1RelMlSeed = (byte[])DevTier1RelMlSeed.Clone();
        }

        /// <summary>Tier-2 publisher `acme` key A Ed448 57-byte seed.</summary>
        internal static readonly byte[] AcmeKeyAEdSeed = DeriveSeed("Basalt-Pub-Acme-KeyA-Ed448-v2", Ed448KeyBytes);

        /// <summary>Tier-2 publisher `acme` key A ML-DSA-87 32-byte seed.</summary>
        internal static readonly byte[] AcmeKeyAMlSeed = DeriveSeed("Basalt-Pub-Acme-KeyA-MLDSA87-v2", 32);

        /// <summary>Tier-2 publisher `acme` rotated key B Ed448 57-byte seed.</summary>
        internal static readonly byte[] AcmeKeyBEdSeed = DeriveSeed("Basalt-Pub-Acme-KeyB-Ed448-v2", Ed448KeyBytes);

        /// <summary>Tier-2 publisher `acme` rotated key B ML-DSA-87 32-byte seed.</summary>
        internal static readonly byte[] AcmeKeyBMlSeed = DeriveSeed("Basalt-Pub-Acme-KeyB-MLDSA87-v2", 32);

        /// <summary>Tier-2 rogue key C Ed448 57-byte seed for publisher hijack rejection testing.</summary>
        internal static readonly byte[] RogueKeyCEdSeed = DeriveSeed("Basalt-Pub-Rogue-KeyC-Ed448-v2", Ed448KeyBytes);

        /// <summary>Tier-2 rogue key C ML-DSA-87 32-byte seed for publisher hijack rejection testing.</summary>
        internal static readonly byte[] RogueKeyCMlSeed = DeriveSeed("Basalt-Pub-Rogue-KeyC-MLDSA87-v2", 32);

        /// <summary>Builds all deterministic `.bpkg` v2 bundles (verification fixtures, consolidated official packages, and signed catalog) into <paramref name="bundlesDir"/>.</summary>
        /// <param name="x64KvExePath">Compiled x86_64 KVSTORE.EXE path.</param>
        /// <param name="arm64KvExePath">Compiled ARM64 KVSTORE.EXE path.</param>
        /// <param name="x64SurfSamExePath">Compiled x86_64 SURFSAM.EXE path.</param>
        /// <param name="arm64SurfSamExePath">Compiled ARM64 SURFSAM.EXE path.</param>
        /// <param name="x64IwlwifiExePath">Compiled x86_64 IWLWIFI.EXE path.</param>
        /// <param name="arm64IwlwifiExePath">Compiled ARM64 IWLWIFI.EXE path.</param>
        /// <param name="bundlesDir">Destination directory for signed `.bpkg` bundles.</param>
        /// <param name="iwlwifiUcodePath">Optional host path to an Intel AX211 `.ucode` firmware file to embed.</param>
        /// <param name="iwlwifiPnvmPath">Optional host path to an Intel AX211 `.pnvm` calibration file to embed.</param>
        /// <param name="x64GpuDrvExePath">Optional compiled x86_64 GPUDRV.EXE path for `basalt.desktop`.</param>
        /// <param name="x64CompExePath">Optional compiled x86_64 COMP.EXE path for `basalt.desktop`.</param>
        /// <param name="x64ShellExePath">Optional compiled x86_64 SHELL.EXE path for `basalt.desktop`.</param>
        /// <param name="x64PicoHostExePath">Optional compiled x86_64 PICOHOST.EXE path for `basalt.pico`.</param>
        /// <param name="arm64GpuDrvExePath">Optional compiled ARM64 GPUDRV.EXE path for `basalt.desktop`.</param>
        /// <param name="arm64CompExePath">Optional compiled ARM64 COMP.EXE path for `basalt.desktop`.</param>
        /// <param name="arm64ShellExePath">Optional compiled ARM64 SHELL.EXE path for `basalt.desktop`.</param>
        internal static void BuildStandardBundles(
            string x64KvExePath,
            string arm64KvExePath,
            string x64SurfSamExePath,
            string arm64SurfSamExePath,
            string x64IwlwifiExePath,
            string arm64IwlwifiExePath,
            string bundlesDir,
            string iwlwifiUcodePath = "",
            string iwlwifiPnvmPath = "",
            string x64GpuDrvExePath = "",
            string x64CompExePath = "",
            string x64ShellExePath = "",
            string x64PicoHostExePath = "",
            string arm64GpuDrvExePath = "",
            string arm64CompExePath = "",
            string arm64ShellExePath = "")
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
                if (estSize + ucodeBytes.Length <= 33554432L)
                {
                    iwlEntries.Add(new BpkgFileEntry("assets/so-a0-gf-a0.ucode", ucodeBytes, 0));
                    estSize += ucodeBytes.Length;
                }
            }
            if (!string.IsNullOrEmpty(iwlwifiPnvmPath) && File.Exists(iwlwifiPnvmPath))
            {
                byte[] pnvmBytes = File.ReadAllBytes(iwlwifiPnvmPath);
                if (estSize + pnvmBytes.Length <= 33554432L)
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

            byte[] largePayload = new byte[4718592];
            for (int li = 0; li < largePayload.Length; li++)
            {
                largePayload[li] = (byte)((li * 29 + 7) & 0xFF);
            }
            string largeManifest = "{\"id\":\"acme.largeasset\",\"version\":\"1.0.0\",\"kind\":\"app\",\"auto_start\":false,\"entry_x64\":\"bin/x64/KVSTORE.EXE\",\"entry_arm64\":\"bin/arm64/KVSTORE.EXE\",\"capabilities\":[\"storage.app\"]}";
            byte[] bLarge = BuildSignedBundle(
                [
                    new BpkgFileEntry("assets/blob4m5.bin", largePayload, 0),
                    new BpkgFileEntry("bin/x64/KVSTORE.EXE", x64Exe, 1),
                    new BpkgFileEntry("bin/arm64/KVSTORE.EXE", arm64Exe, 1),
                    new BpkgFileEntry("manifest.json", Encoding.UTF8.GetBytes(largeManifest), 0)
                ],
                TierPublisher,
                1800000130UL,
                0UL,
                AcmeKeyAEdSeed,
                AcmeKeyAMlSeed,
                Array.Empty<byte>(),
                Array.Empty<byte>(),
                string.Empty);

            string surfacePro9Manifest =
                "{\"id\":\"basalt.surface-pro9\",\"version\":\"1.0.0\",\"kind\":\"service\",\"service_tag\":\"SVC.SAM\",\"auto_start\":true,\"entry_x64\":\"bin/x64/SURFSAM.EXE\",\"entry_arm64\":\"bin/arm64/SURFSAM.EXE\",\"capabilities\":[\"pci.comms\",\"usb.hid\",\"storage.app\"],\"requires\":[\"basalt.iwlwifi\"]}";
            byte[] surfacePro9Cfg = Encoding.ASCII.GetBytes("board=surface-pro9\nsam_uart=lpss\nwifi_driver=basalt.iwlwifi\n");
            byte[] bSurfacePro9 = BuildSignedBundle(
                [
                    new BpkgFileEntry("assets/surface-pro9.cfg", surfacePro9Cfg, 0),
                    new BpkgFileEntry("bin/x64/SURFSAM.EXE", x64SurfSamExe, 1),
                    new BpkgFileEntry("bin/arm64/SURFSAM.EXE", arm64SurfSamExe, 1),
                    new BpkgFileEntry("manifest.json", Encoding.UTF8.GetBytes(surfacePro9Manifest), 0)
                ],
                TierOfficialRelease,
                1800000100UL,
                1900000000UL,
                Tier1RelEdSeed,
                Tier1RelMlSeed,
                Tier1RootEdSeed,
                Tier1RootMlSeed,
                string.Empty);

            int bundleCount = 13;
            if (!string.IsNullOrEmpty(x64GpuDrvExePath) && File.Exists(x64GpuDrvExePath) &&
                !string.IsNullOrEmpty(x64CompExePath) && File.Exists(x64CompExePath) &&
                !string.IsNullOrEmpty(x64ShellExePath) && File.Exists(x64ShellExePath))
            {
                bool hasArm64Desktop = !string.IsNullOrEmpty(arm64GpuDrvExePath) && File.Exists(arm64GpuDrvExePath) &&
                    !string.IsNullOrEmpty(arm64CompExePath) && File.Exists(arm64CompExePath) &&
                    !string.IsNullOrEmpty(arm64ShellExePath) && File.Exists(arm64ShellExePath);
                string desktopManifest = hasArm64Desktop
                    ? "{\"id\":\"basalt.desktop\",\"version\":\"1.0.0\",\"kind\":\"bundle\",\"auto_start\":true," +
                      "\"components\":[" +
                      "{\"kind\":\"service\",\"service_tag\":\"GPU.VK\",\"auto_start\":true,\"entry_x64\":\"bin/x64/GPUDRV.EXE\",\"entry_arm64\":\"bin/arm64/GPUDRV.EXE\",\"capabilities\":[\"pci.display\"]}," +
                      "{\"kind\":\"service\",\"service_tag\":\"UI.COMP\",\"auto_start\":true,\"entry_x64\":\"bin/x64/COMP.EXE\",\"entry_arm64\":\"bin/arm64/COMP.EXE\",\"capabilities\":[\"pci.display\",\"ui.window\",\"usb.hid\"]}," +
                      "{\"kind\":\"service\",\"service_tag\":\"UI.SHELL\",\"auto_start\":true,\"entry_x64\":\"bin/x64/SHELL.EXE\",\"entry_arm64\":\"bin/arm64/SHELL.EXE\",\"capabilities\":[\"ui.window\",\"usb.hid\",\"storage.app\",\"sys.shell\",\"net.client\"]}" +
                      "]}"
                    : "{\"id\":\"basalt.desktop\",\"version\":\"1.0.0\",\"kind\":\"bundle\",\"auto_start\":true," +
                      "\"components\":[" +
                      "{\"kind\":\"service\",\"service_tag\":\"GPU.VK\",\"auto_start\":true,\"entry_x64\":\"bin/x64/GPUDRV.EXE\",\"capabilities\":[\"pci.display\"]}," +
                      "{\"kind\":\"service\",\"service_tag\":\"UI.COMP\",\"auto_start\":true,\"entry_x64\":\"bin/x64/COMP.EXE\",\"capabilities\":[\"pci.display\",\"ui.window\",\"usb.hid\"]}," +
                      "{\"kind\":\"service\",\"service_tag\":\"UI.SHELL\",\"auto_start\":true,\"entry_x64\":\"bin/x64/SHELL.EXE\",\"capabilities\":[\"ui.window\",\"usb.hid\",\"storage.app\",\"sys.shell\",\"net.client\"]}" +
                      "]}";
                var desktopEntries = new List<BpkgFileEntry>
                {
                    new BpkgFileEntry("bin/x64/GPUDRV.EXE", File.ReadAllBytes(x64GpuDrvExePath), 1),
                    new BpkgFileEntry("bin/x64/COMP.EXE", File.ReadAllBytes(x64CompExePath), 1),
                    new BpkgFileEntry("bin/x64/SHELL.EXE", File.ReadAllBytes(x64ShellExePath), 1),
                    new BpkgFileEntry("manifest.json", Encoding.UTF8.GetBytes(desktopManifest), 0)
                };
                if (hasArm64Desktop)
                {
                    desktopEntries.Add(new BpkgFileEntry("bin/arm64/GPUDRV.EXE", File.ReadAllBytes(arm64GpuDrvExePath), 1));
                    desktopEntries.Add(new BpkgFileEntry("bin/arm64/COMP.EXE", File.ReadAllBytes(arm64CompExePath), 1));
                    desktopEntries.Add(new BpkgFileEntry("bin/arm64/SHELL.EXE", File.ReadAllBytes(arm64ShellExePath), 1));
                }
                byte[] bDesktop = BuildSignedBundle(
                    desktopEntries.ToArray(),
                    TierOfficialRelease,
                    1800000100UL,
                    1900000000UL,
                    Tier1RelEdSeed,
                    Tier1RelMlSeed,
                    Tier1RootEdSeed,
                    Tier1RootMlSeed,
                    string.Empty);
                File.WriteAllBytes(Path.Combine(bundlesDir, "basalt.desktop-1.0.0.bpkg"), bDesktop);
                bundleCount++;
            }

            if (!string.IsNullOrEmpty(x64PicoHostExePath) && File.Exists(x64PicoHostExePath))
            {
                string picoManifest =
                    "{\"id\":\"basalt.pico\",\"version\":\"1.0.0\",\"kind\":\"service\",\"service_tag\":\"PICO.RUN\",\"auto_start\":true,\"entry_x64\":\"bin/x64/PICOHOST.EXE\",\"capabilities\":[\"storage.app\",\"ui.window\",\"pci.display\",\"codegen.wx\"]}";
                byte[] bPico = BuildSignedBundle(
                    [
                        new BpkgFileEntry("bin/x64/PICOHOST.EXE", File.ReadAllBytes(x64PicoHostExePath), 1),
                        new BpkgFileEntry("manifest.json", Encoding.UTF8.GetBytes(picoManifest), 0)
                    ],
                    TierOfficialRelease,
                    1800000100UL,
                    1900000000UL,
                    Tier1RelEdSeed,
                    Tier1RelMlSeed,
                    Tier1RootEdSeed,
                    Tier1RootMlSeed,
                    string.Empty);
                File.WriteAllBytes(Path.Combine(bundlesDir, "basalt.pico-1.0.0.bpkg"), bPico);
                bundleCount++;
            }

            string catalogTsv =
                "acme.kvstore\t1.0.0\t2\tservice\t/pkgs/acme.kvstore-1.0.0.bpkg\tPersistent key-value storage service\n" +
                "acme.drvbridge\t1.0.0\t2\tservice\t/pkgs/acme.drvbridge-1.0.0.bpkg\tPCIe driver bridge service\n" +
                "basalt.qoi-inspector\t1.0.0\t1\tapp\t/pkgs/basalt.qoi-inspector-1.0.0.bpkg\tQOI image format inspector\n" +
                "basalt.surface-sam\t1.0.0\t1\tservice\t/pkgs/basalt.surface-sam-1.0.0.bpkg\tSurface System Aggregator HID driver\n" +
                "basalt.surface-pro9\t1.0.0\t1\tservice\t/pkgs/basalt.surface-pro9-1.0.0.bpkg\tSurface Pro 9 hardware support bundle\n" +
                "basalt.iwlwifi\t1.0.0\t1\tservice\t/pkgs/basalt.iwlwifi-1.0.0.bpkg\tIntel Wi-Fi 6/6E/7 PCIe/CNVi station driver\n" +
                "basalt.desktop\t1.0.0\t1\tbundle\t/pkgs/basalt.desktop-1.0.0.bpkg\tBasalt Vulkan GPU, compositor, and desktop shell\n" +
                "basalt.terminal\t1.0.0\t1\tapp\t/pkgs/basalt.terminal-1.0.0.bpkg\tGraphical terminal application\n" +
                "basalt.files\t1.0.0\t1\tapp\t/pkgs/basalt.files-1.0.0.bpkg\tGraphical scoped file manager\n" +
                "basalt.sysmon\t1.0.0\t1\tapp\t/pkgs/basalt.sysmon-1.0.0.bpkg\tGraphical services, packages, and windows monitor\n" +
                "basalt.settings\t1.0.0\t1\tapp\t/pkgs/basalt.settings-1.0.0.bpkg\tGraphical desktop appearance and permissions settings\n" +
                "basalt.pico\t1.0.0\t1\tservice\t/pkgs/basalt.pico-1.0.0.bpkg\tForeign ELF64 and Win64 PE32+ Pico runtime\n" +
                "acme.largeasset\t1.0.0\t2\tapp\t/pkgs/acme.largeasset-1.0.0.bpkg\tLarge 4.5 MB streamed payload package\n";
            string catalogManifest = "{\"id\":\"basalt.catalog\",\"version\":\"1.0.0\",\"kind\":\"app\",\"auto_start\":false,\"entry_x64\":\"assets/catalog.tsv\",\"entry_arm64\":\"assets/catalog.tsv\",\"capabilities\":[\"storage.app\"]}";
            byte[] catalogTsvBytes = Encoding.UTF8.GetBytes(catalogTsv);
            byte[] bCatalog = BuildSignedBundle(
                [
                    new BpkgFileEntry("assets/catalog.tsv", catalogTsvBytes, 0),
                    new BpkgFileEntry("manifest.json", Encoding.UTF8.GetBytes(catalogManifest), 0)
                ],
                TierOfficialRelease,
                1800000100UL,
                1900000000UL,
                Tier1RelEdSeed,
                Tier1RelMlSeed,
                Tier1RootEdSeed,
                Tier1RootMlSeed,
                string.Empty);
            byte[] bCatalogRollback = BuildSignedBundle(
                [
                    new BpkgFileEntry("assets/catalog.tsv", catalogTsvBytes, 0),
                    new BpkgFileEntry("manifest.json", Encoding.UTF8.GetBytes(catalogManifest), 0)
                ],
                TierOfficialRelease,
                1800000050UL,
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
            File.WriteAllBytes(Path.Combine(bundlesDir, "basalt.surface-pro9-1.0.0.bpkg"), bSurfacePro9);
            File.WriteAllBytes(Path.Combine(bundlesDir, "basalt.iwlwifi-1.0.0.bpkg"), bIwlwifi);
            File.WriteAllBytes(Path.Combine(bundlesDir, "acme.largeasset-1.0.0.bpkg"), bLarge);
            File.WriteAllBytes(Path.Combine(bundlesDir, "catalog.bpkg"), bCatalog);
            File.WriteAllBytes(Path.Combine(bundlesDir, "catalog-rollback.bpkg"), bCatalogRollback);
            Console.WriteLine($"[MKIMAGE] Built {bundleCount} deterministic BSLTSIG2 Ed448+ML-DSA-87 .bpkg v2 bundles in {bundlesDir} (kvstore={b1.Length} bytes, large={bLarge.Length} bytes, catalog={bCatalog.Length} bytes)");
        }

        /// <summary>Builds a Tier-1 Official Release signed multi-binary Base OS OTA bundle containing the Authenticode-signed kernel and all 7 Base OS SIPs.</summary>
        /// <param name="isArm64">True for ARM64 (`BOOTAA64.EFI`), false for x86_64 (`BOOTX64.EFI`).</param>
        /// <param name="bootEfiPath">Authenticode-signed kernel EFI path.</param>
        /// <param name="supervisorPath">Authenticode-signed SUPERVISOR.EXE path.</param>
        /// <param name="nvmePath">Authenticode-signed NVME.EXE path.</param>
        /// <param name="ahciPath">Authenticode-signed AHCI.EXE path.</param>
        /// <param name="fsPath">Authenticode-signed FS.EXE path.</param>
        /// <param name="xhciPath">Authenticode-signed XHCI.EXE path.</param>
        /// <param name="netPath">Authenticode-signed NET.EXE path.</param>
        /// <param name="consolePath">Authenticode-signed CONSOLE.EXE path.</param>
        /// <param name="outBundlePath">Destination OTA `.bpkg` path.</param>
        /// <param name="otaVersion">Release version stamped into the OTA BOOT.CFG manifest and bundle metadata.</param>
        internal static void BuildOtaReleaseBundle(
            bool isArm64,
            string bootEfiPath,
            string supervisorPath,
            string nvmePath,
            string ahciPath,
            string fsPath,
            string xhciPath,
            string netPath,
            string consolePath,
            string outBundlePath,
            string otaVersion = "1.0.1")
        {
            string dir = Path.GetDirectoryName(outBundlePath) ?? string.Empty;
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }
            string kernName = isArm64 ? "BOOTAA64.EFI" : "BOOTX64.EFI";
            string entryField = isArm64
                ? "\"entry_arm64\":\"esp/BOOTAA64.EFI\""
                : "\"entry_x64\":\"esp/BOOTX64.EFI\"";
            byte[] kernelBytes = File.ReadAllBytes(bootEfiPath);
            byte[] ahciBytes = File.ReadAllBytes(ahciPath);
            byte[] consoleBytes = File.ReadAllBytes(consolePath);
            byte[] fsBytes = File.ReadAllBytes(fsPath);
            byte[] netBytes = File.ReadAllBytes(netPath);
            byte[] nvmeBytes = File.ReadAllBytes(nvmePath);
            byte[] supBytes = File.ReadAllBytes(supervisorPath);
            byte[] xhciBytes = File.ReadAllBytes(xhciPath);
            string signedBootCfg = BootSetManifestBuilder.BuildSignedBootCfg(
                isArm64,
                "root=SUPERVISOR profile=default auto_halt=0",
                otaVersion,
                kernelBytes,
                [ahciBytes, consoleBytes, fsBytes, netBytes, nvmeBytes, supBytes, xhciBytes]);
            string manifest = $"{{\"id\":\"basalt.base-os\",\"version\":\"{otaVersion}\",\"kind\":\"app\",\"auto_start\":false,{entryField},\"capabilities\":[\"storage.app\"]}}";
            byte[] otaBytes = BuildSignedBundle(
                [
                    new BpkgFileEntry($"esp/{kernName}", kernelBytes, 1),
                    new BpkgFileEntry("esp/BOOT.CFG", Encoding.ASCII.GetBytes(signedBootCfg), 0),
                    new BpkgFileEntry("esp/SUPERVISOR.EXE", supBytes, 1),
                    new BpkgFileEntry("esp/NVME.EXE", nvmeBytes, 1),
                    new BpkgFileEntry("esp/AHCI.EXE", ahciBytes, 1),
                    new BpkgFileEntry("esp/FS.EXE", fsBytes, 1),
                    new BpkgFileEntry("esp/XHCI.EXE", xhciBytes, 1),
                    new BpkgFileEntry("esp/NET.EXE", netBytes, 1),
                    new BpkgFileEntry("esp/CONSOLE.EXE", consoleBytes, 1),
                    new BpkgFileEntry("manifest.json", Encoding.UTF8.GetBytes(manifest), 0)
                ],
                TierOfficialRelease,
                1800000200UL,
                1900000000UL,
                Tier1RelEdSeed,
                Tier1RelMlSeed,
                Tier1RootEdSeed,
                Tier1RootMlSeed,
                string.Empty);
            File.WriteAllBytes(outBundlePath, otaBytes);
            Console.WriteLine($"[MKIMAGE] Built Tier-1 Base OS OTA bundle {outBundlePath} ({otaBytes.Length} bytes)");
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

        /// <summary>Builds and signs the four split default desktop `KindApp` bundles (`basalt.terminal`, `basalt.files`, `basalt.sysmon`, `basalt.settings`).</summary>
        /// <param name="x64PkgsDir">Directory containing compiled x86_64 app binaries.</param>
        /// <param name="arm64PkgsDir">Directory containing compiled ARM64 app binaries.</param>
        /// <param name="bundlesDir">Destination directory for signed `.bpkg` v2 bundles.</param>
        internal static void BuildDesktopAppBundles(string x64PkgsDir, string arm64PkgsDir, string bundlesDir)
        {
            Directory.CreateDirectory(bundlesDir);
            (string id, string exe, string caps)[] apps =
            [
                ("basalt.terminal", "TERMINAL.EXE", "[\"ui.window\",\"storage.app\"]"),
                ("basalt.files", "FILES.EXE", "[\"ui.window\",\"storage.app\"]"),
                ("basalt.sysmon", "SYSMON.EXE", "[\"ui.window\",\"sys.shell\"]"),
                ("basalt.settings", "SETTINGS.EXE", "[\"ui.window\",\"storage.app\",\"sys.shell\"]")
            ];
            int packed = 0;
            foreach ((string id, string exe, string caps) in apps)
            {
                string x64Path = Path.Combine(x64PkgsDir, exe);
                string arm64Path = Path.Combine(arm64PkgsDir, exe);
                if (!File.Exists(x64Path))
                {
                    continue;
                }
                bool hasArm64 = File.Exists(arm64Path);
                string manifest = hasArm64
                    ? $"{{\"id\":\"{id}\",\"version\":\"1.0.0\",\"kind\":\"app\",\"auto_start\":false,\"entry_x64\":\"bin/x64/{exe}\",\"entry_arm64\":\"bin/arm64/{exe}\",\"capabilities\":{caps}}}"
                    : $"{{\"id\":\"{id}\",\"version\":\"1.0.0\",\"kind\":\"app\",\"auto_start\":false,\"entry_x64\":\"bin/x64/{exe}\",\"capabilities\":{caps}}}";
                var entries = new List<BpkgFileEntry>
                {
                    new BpkgFileEntry($"bin/x64/{exe}", File.ReadAllBytes(x64Path), 1),
                    new BpkgFileEntry("manifest.json", Encoding.UTF8.GetBytes(manifest), 0)
                };
                if (hasArm64)
                {
                    entries.Add(new BpkgFileEntry($"bin/arm64/{exe}", File.ReadAllBytes(arm64Path), 1));
                }
                byte[] bundle = BuildSignedBundle(
                    entries.ToArray(),
                    TierOfficialRelease,
                    1800000100UL,
                    1900000000UL,
                    Tier1RelEdSeed,
                    Tier1RelMlSeed,
                    Tier1RootEdSeed,
                    Tier1RootMlSeed,
                    string.Empty);
                File.WriteAllBytes(Path.Combine(bundlesDir, $"{id}-1.0.0.bpkg"), bundle);
                packed++;
            }
            Console.WriteLine($"[MKIMAGE] Built {packed} signed default desktop app .bpkg v2 bundles in {bundlesDir}");
        }

        /// <summary>Builds and signs a single `.bpkg` v2 archive with hybrid cofactored Ed448 + ML-DSA-87 (`BSLTSIG2`) signatures and optional Tier-1 delegation or Tier-2 rotation certificate.</summary>
        /// <param name="payloadEntries">Non-signature payload file entries.</param>
        /// <param name="tier">Signing tier (`1` official release, `2` publisher).</param>
        /// <param name="timestampSec">Snapshot or build UNIX timestamp.</param>
        /// <param name="certExpiresSec">Tier-1 release key expiration UNIX timestamp (0 for Tier-2).</param>
        /// <param name="signerEdSeed">57-byte signer Ed448 private seed.</param>
        /// <param name="signerMlSeed">32-byte signer ML-DSA-87 private seed.</param>
        /// <param name="certEdSeed">Optional 57-byte delegating root or previous publisher Ed448 seed (empty if unused).</param>
        /// <param name="certMlSeed">Optional 32-byte delegating root or previous publisher ML-DSA-87 seed (empty if unused).</param>
        /// <param name="rotatePublisher">Non-empty publisher prefix when issuing a Tier-2 key rotation certificate.</param>
        /// <returns>Complete deterministic `.bpkg` v2 archive bytes.</returns>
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
                fileHashes[i] = MlDsa87Signer.Shake256(sorted[i].Data, 32);
                byte[] rec = new byte[104];
                byte[] pathBytes = Encoding.UTF8.GetBytes(sorted[i].Path);
                Buffer.BlockCopy(pathBytes, 0, rec, 0, pathBytes.Length);
                BitConverter.TryWriteBytes(rec.AsSpan(64, 8), (ulong)sorted[i].Data.Length);
                Buffer.BlockCopy(fileHashes[i], 0, rec, 72, 32);
                rootHashStream.Write(rec, 0, 104);
            }
            byte[] payloadRootHash = MlDsa87Signer.Shake256(rootHashStream.ToArray(), 64);

            byte[] signerEdPub = Ed448PublicFromSeed(signerEdSeed);
            byte[] signerMlPub = MlDsa87Signer.KeyGenFromSeed(signerMlSeed);
            byte[] signerHybridPub = new byte[HybridPubKeyBytes];
            Buffer.BlockCopy(signerEdPub, 0, signerHybridPub, 0, Ed448KeyBytes);
            Buffer.BlockCopy(signerMlPub, 0, signerHybridPub, Ed448KeyBytes, MlDsa87Signer.PublicKeyBytes);

            byte[] pkgMsg = BuildPackageSignMessage(tier, timestampSec, payloadRootHash);
            byte[] pkgEdSig = Ed448Sign(signerEdSeed, pkgMsg);
            byte[] pkgMlSig = MlDsa87Signer.SignFromSeed(signerMlSeed, pkgMsg);

            byte[] sigFile = new byte[SignatureFileBytes];
            uint sigFlags = !string.IsNullOrEmpty(rotatePublisher) ? SigFlagHasRotationCert : 0U;
            BitConverter.TryWriteBytes(sigFile.AsSpan(0x00, 8), SignatureMagic);
            BitConverter.TryWriteBytes(sigFile.AsSpan(0x08, 4), tier);
            BitConverter.TryWriteBytes(sigFile.AsSpan(0x0C, 4), sigFlags);
            BitConverter.TryWriteBytes(sigFile.AsSpan(0x10, 8), timestampSec);
            BitConverter.TryWriteBytes(sigFile.AsSpan(0x18, 8), certExpiresSec);
            Buffer.BlockCopy(signerEdPub, 0, sigFile, SigOffSignerEdPub, Ed448KeyBytes);
            Buffer.BlockCopy(signerMlPub, 0, sigFile, SigOffSignerMlDsaPub, MlDsa87Signer.PublicKeyBytes);
            Buffer.BlockCopy(pkgEdSig, 0, sigFile, SigOffPkgEdSig, Ed448SigBytes);
            Buffer.BlockCopy(pkgMlSig, 0, sigFile, SigOffPkgMlDsaSig, MlDsa87Signer.SignatureBytes);

            if (certEdSeed.Length == Ed448KeyBytes && certMlSeed.Length == 32)
            {
                byte[] certEdPub = Ed448PublicFromSeed(certEdSeed);
                byte[] certMlPub = MlDsa87Signer.KeyGenFromSeed(certMlSeed);
                Buffer.BlockCopy(certEdPub, 0, sigFile, SigOffCertEdPub, Ed448KeyBytes);
                Buffer.BlockCopy(certMlPub, 0, sigFile, SigOffCertMlDsaPub, MlDsa87Signer.PublicKeyBytes);

                byte[] certMsg = tier == TierOfficialRelease
                    ? BuildTier1CertMessage(certExpiresSec, signerHybridPub)
                    : BuildTier2RotateMessage(rotatePublisher, signerHybridPub);
                byte[] certEdSig = Ed448Sign(certEdSeed, certMsg);
                byte[] certMlSig = MlDsa87Signer.SignFromSeed(certMlSeed, certMsg);
                Buffer.BlockCopy(certEdSig, 0, sigFile, SigOffCertEdSig, Ed448SigBytes);
                Buffer.BlockCopy(certMlSig, 0, sigFile, SigOffCertMlDsaSig, MlDsa87Signer.SignatureBytes);
            }

            var allEntries = new List<BpkgFileEntry>(sorted);
            allEntries.Add(new BpkgFileEntry("signature.sig", sigFile, 2));

            ulong dirOff = HeaderBytes;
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
            BitConverter.TryWriteBytes(archive.AsSpan(0x08, 4), ArchiveVersion);
            BitConverter.TryWriteBytes(archive.AsSpan(0x0C, 4), (uint)allEntries.Count);
            BitConverter.TryWriteBytes(archive.AsSpan(0x10, 8), totalBytes);
            BitConverter.TryWriteBytes(archive.AsSpan(0x18, 8), dirOff);
            Buffer.BlockCopy(payloadRootHash, 0, archive, 0x20, 64);

            for (int i = 0; i < allEntries.Count; i++)
            {
                int entOff = (int)(dirOff + ((ulong)i * 128UL));
                BpkgFileEntry e = allEntries[i];
                byte[] hash32 = MlDsa87Signer.Shake256(e.Data, 32);
                byte[] pBytes = Encoding.UTF8.GetBytes(e.Path);
                BitConverter.TryWriteBytes(archive.AsSpan(entOff + 0x00, 8), offsets[i]);
                BitConverter.TryWriteBytes(archive.AsSpan(entOff + 0x08, 8), (ulong)e.Data.Length);
                Buffer.BlockCopy(hash32, 0, archive, entOff + 0x10, 32);
                BitConverter.TryWriteBytes(archive.AsSpan(entOff + 0x30, 2), (ushort)pBytes.Length);
                BitConverter.TryWriteBytes(archive.AsSpan(entOff + 0x32, 2), e.Flags);
                Buffer.BlockCopy(pBytes, 0, archive, entOff + 0x40, pBytes.Length);
                Buffer.BlockCopy(e.Data, 0, archive, (int)offsets[i], e.Data.Length);
            }

            return archive;
        }

        /// <summary>Computes the 2,649-byte active Tier-1 Offline Root hybrid public key Ed448Pub[57] || MlDsa87Pub[2592].</summary>
        /// <returns>2,649-byte hybrid public key array.</returns>
        internal static byte[] ComputeTier1RootPublicKey2649()
        {
            byte[] combined = new byte[HybridPubKeyBytes];
            Buffer.BlockCopy(Ed448PublicFromSeed(Tier1RootEdSeed), 0, combined, 0, Ed448KeyBytes);
            Buffer.BlockCopy(MlDsa87Signer.KeyGenFromSeed(Tier1RootMlSeed), 0, combined, Ed448KeyBytes, MlDsa87Signer.PublicKeyBytes);
            return combined;
        }

        /// <summary>Computes the 64-byte SHAKE256-512 trust anchor over the deterministic development Tier-1 Offline Root public key.</summary>
        /// <returns>64-byte SHAKE256-512 development trust anchor.</returns>
        internal static byte[] ComputeDevTier1RootAnchor()
        {
            byte[] combined = new byte[HybridPubKeyBytes];
            Buffer.BlockCopy(Ed448PublicFromSeed(DevTier1RootEdSeed), 0, combined, 0, Ed448KeyBytes);
            Buffer.BlockCopy(MlDsa87Signer.KeyGenFromSeed(DevTier1RootMlSeed), 0, combined, Ed448KeyBytes, MlDsa87Signer.PublicKeyBytes);
            return MlDsa87Signer.Shake256(combined, 64);
        }

        /// <summary>Computes the 64-byte SHAKE256-512 trust anchor over Tier-1 Offline Root Ed448Pub[57] || MlDsa87Pub[2592].</summary>
        /// <returns>64-byte SHAKE256-512 trust anchor matching BpkgProtocol.Tier1RootAnchor0..7.</returns>
        internal static byte[] ComputeTier1RootAnchor() => MlDsa87Signer.Shake256(ComputeTier1RootPublicKey2649(), 64);

        /// <summary>Derives an RFC 8032 Ed448 57-byte compressed public key from a 57-byte private seed.</summary>
        /// <param name="seed57">57-byte private seed.</param>
        /// <returns>57-byte compressed Ed448 public key.</returns>
        internal static byte[] Ed448PublicFromSeed(byte[] seed57)
        {
            if (seed57.Length != Ed448KeyBytes)
            {
                throw new ArgumentException("Ed448 seed must be 57 bytes", nameof(seed57));
            }
            byte[] h = MlDsa87Signer.Shake256(seed57, 114);
            byte[] clamped = ClampEd448Scalar(h);
            BigInteger s = new BigInteger(clamped, isUnsigned: true, isBigEndian: false);
            return EncodeEd448Point(Ed448ScalarMult(s, (BaseBx, BaseBy)));
        }

        /// <summary>Signs <paramref name="msg"/> using pure RFC 8032 Ed448 (empty context) with a 57-byte seed.</summary>
        /// <param name="seed57">57-byte private seed.</param>
        /// <param name="msg">Message bytes to sign.</param>
        /// <returns>114-byte Ed448 signature.</returns>
        internal static byte[] Ed448Sign(byte[] seed57, byte[] msg)
        {
            if (seed57.Length != Ed448KeyBytes)
            {
                throw new ArgumentException("Ed448 seed must be 57 bytes", nameof(seed57));
            }
            byte[] h = MlDsa87Signer.Shake256(seed57, 114);
            byte[] clamped = ClampEd448Scalar(h);
            BigInteger a = new BigInteger(clamped, isUnsigned: true, isBigEndian: false);
            byte[] pub = EncodeEd448Point(Ed448ScalarMult(a, (BaseBx, BaseBy)));

            byte[] rIn = new byte[Ed448Dom4.Length + Ed448KeyBytes + msg.Length];
            Buffer.BlockCopy(Ed448Dom4, 0, rIn, 0, Ed448Dom4.Length);
            Buffer.BlockCopy(h, Ed448KeyBytes, rIn, Ed448Dom4.Length, Ed448KeyBytes);
            Buffer.BlockCopy(msg, 0, rIn, Ed448Dom4.Length + Ed448KeyBytes, msg.Length);
            BigInteger r = new BigInteger(MlDsa87Signer.Shake256(rIn, 114), isUnsigned: true, isBigEndian: false) % CurveL;
            byte[] rBytes = EncodeEd448Point(Ed448ScalarMult(r, (BaseBx, BaseBy)));

            byte[] kIn = new byte[Ed448Dom4.Length + Ed448KeyBytes + Ed448KeyBytes + msg.Length];
            Buffer.BlockCopy(Ed448Dom4, 0, kIn, 0, Ed448Dom4.Length);
            Buffer.BlockCopy(rBytes, 0, kIn, Ed448Dom4.Length, Ed448KeyBytes);
            Buffer.BlockCopy(pub, 0, kIn, Ed448Dom4.Length + Ed448KeyBytes, Ed448KeyBytes);
            Buffer.BlockCopy(msg, 0, kIn, Ed448Dom4.Length + Ed448KeyBytes + Ed448KeyBytes, msg.Length);
            BigInteger k = new BigInteger(MlDsa87Signer.Shake256(kIn, 114), isUnsigned: true, isBigEndian: false) % CurveL;
            BigInteger s = (r + (k * a)) % CurveL;

            byte[] sig = new byte[Ed448SigBytes];
            Buffer.BlockCopy(rBytes, 0, sig, 0, Ed448KeyBytes);
            byte[] sBytes = s.ToByteArray(isUnsigned: true, isBigEndian: false);
            Buffer.BlockCopy(sBytes, 0, sig, Ed448KeyBytes, Math.Min(Ed448KeyBytes, sBytes.Length));
            return sig;
        }

        /// <summary>Verifies an RFC 8032 pure Ed448 signature using strict canonical point/scalar decoding and cofactored verification `[4]([S]B - R - [k]A) == O`.</summary>
        /// <param name="pub57">57-byte compressed Ed448 public key.</param>
        /// <param name="msg">Signed message bytes.</param>
        /// <param name="sig114">114-byte Ed448 signature.</param>
        /// <returns>True when the signature satisfies strict canonical RFC 8032 cofactored Ed448 verification.</returns>
        internal static bool Ed448Verify(byte[] pub57, byte[] msg, byte[] sig114)
        {
            if (pub57.Length != Ed448KeyBytes || sig114.Length != Ed448SigBytes)
            {
                return false;
            }
            if (!TryDecodeEd448Point(pub57, 0, out (BigInteger X, BigInteger Y) aPt) || aPt.X.IsZero || aPt.Y.IsZero)
            {
                return false;
            }
            if (!TryDecodeEd448Point(sig114, 0, out (BigInteger X, BigInteger Y) rPt) || rPt.X.IsZero || rPt.Y.IsZero)
            {
                return false;
            }

            byte[] sSlice = new byte[Ed448KeyBytes];
            Buffer.BlockCopy(sig114, Ed448KeyBytes, sSlice, 0, Ed448KeyBytes);
            BigInteger sVal = new BigInteger(sSlice, isUnsigned: true, isBigEndian: false);
            if (sVal >= CurveL)
            {
                return false;
            }

            byte[] kIn = new byte[Ed448Dom4.Length + Ed448KeyBytes + Ed448KeyBytes + msg.Length];
            Buffer.BlockCopy(Ed448Dom4, 0, kIn, 0, Ed448Dom4.Length);
            Buffer.BlockCopy(sig114, 0, kIn, Ed448Dom4.Length, Ed448KeyBytes);
            Buffer.BlockCopy(pub57, 0, kIn, Ed448Dom4.Length + Ed448KeyBytes, Ed448KeyBytes);
            Buffer.BlockCopy(msg, 0, kIn, Ed448Dom4.Length + Ed448KeyBytes + Ed448KeyBytes, msg.Length);
            BigInteger k = new BigInteger(MlDsa87Signer.Shake256(kIn, 114), isUnsigned: true, isBigEndian: false) % CurveL;

            (BigInteger X, BigInteger Y) sB = Ed448ScalarMult(sVal, (BaseBx, BaseBy));
            (BigInteger X, BigInteger Y) kA = Ed448ScalarMult(k, aPt);
            (BigInteger X, BigInteger Y) rhs = Ed448Add(rPt, kA);
            (BigInteger X, BigInteger Y) negRhs = (ModPos(-rhs.X, CurveP), rhs.Y);
            (BigInteger X, BigInteger Y) diff = Ed448Add(sB, negRhs);
            (BigInteger X, BigInteger Y) d2 = Ed448Add(diff, diff);
            (BigInteger X, BigInteger Y) d4 = Ed448Add(d2, d2);
            return d4.X.IsZero && d4.Y.IsOne;
        }

        /// <summary>Builds the 95-byte v2 package signing payload matching Ring-3 BpkgArchiveAndManifest.</summary>
        /// <param name="tier">Signing tier.</param>
        /// <param name="timestampSec">Timestamp value.</param>
        /// <param name="rootHash64">64-byte PayloadRootShake256.</param>
        /// <returns>95-byte signing message.</returns>
        private static byte[] BuildPackageSignMessage(uint tier, ulong timestampSec, byte[] rootHash64)
        {
            byte[] msg = new byte[95];
            byte[] dom = Encoding.ASCII.GetBytes("Basalt-BPKG-Sig-v2");
            Buffer.BlockCopy(dom, 0, msg, 0, dom.Length);
            BitConverter.TryWriteBytes(msg.AsSpan(19, 4), tier);
            BitConverter.TryWriteBytes(msg.AsSpan(23, 8), timestampSec);
            Buffer.BlockCopy(rootHash64, 0, msg, 31, 64);
            return msg;
        }

        /// <summary>Builds the 2,681-byte Tier-1 Offline Root delegation message matching Ring-3 BpkgArchiveAndManifest.</summary>
        /// <param name="certExpiresSec">Release certificate expiry timestamp.</param>
        /// <param name="releaseHybridPub">2,649-byte release hybrid public key.</param>
        /// <returns>2,681-byte delegation message.</returns>
        private static byte[] BuildTier1CertMessage(ulong certExpiresSec, byte[] releaseHybridPub)
        {
            byte[] msg = new byte[32 + HybridPubKeyBytes];
            byte[] dom = Encoding.ASCII.GetBytes("Basalt-Tier1-RelCert-v2");
            Buffer.BlockCopy(dom, 0, msg, 0, dom.Length);
            BitConverter.TryWriteBytes(msg.AsSpan(24, 8), certExpiresSec);
            Buffer.BlockCopy(releaseHybridPub, 0, msg, 32, HybridPubKeyBytes);
            return msg;
        }

        /// <summary>Builds the 2,705-byte Tier-2 publisher key rotation message matching Ring-3 BpkgArchiveAndManifest.</summary>
        /// <param name="publisher">Publisher prefix.</param>
        /// <param name="newHybridPub">2,649-byte replacement hybrid public key.</param>
        /// <returns>2,705-byte rotation message.</returns>
        private static byte[] BuildTier2RotateMessage(string publisher, byte[] newHybridPub)
        {
            byte[] msg = new byte[56 + HybridPubKeyBytes];
            byte[] dom = Encoding.ASCII.GetBytes("Basalt-Tier2-Rotate-v2");
            Buffer.BlockCopy(dom, 0, msg, 0, dom.Length);
            byte[] pubBytes = Encoding.ASCII.GetBytes(publisher);
            Buffer.BlockCopy(pubBytes, 0, msg, 24, Math.Min(32, pubBytes.Length));
            Buffer.BlockCopy(newHybridPub, 0, msg, 56, HybridPubKeyBytes);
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

        /// <summary>Deterministically derives a seed of length <paramref name="outLen"/> from SHAKE256 of an ASCII label.</summary>
        /// <param name="label">ASCII seed label.</param>
        /// <param name="outLen">Requested seed byte length.</param>
        /// <returns>Derived seed bytes.</returns>
        internal static byte[] DeriveSeed(string label, int outLen) =>
            MlDsa87Signer.Shake256(Encoding.ASCII.GetBytes(label), outLen);

        /// <summary>Clamps the first 57 bytes of a 114-byte SHAKE256 digest per RFC 8032 Section 5.2.5.</summary>
        /// <param name="h114">114-byte SHAKE256 digest.</param>
        /// <returns>57-byte clamped little-endian Ed448 scalar.</returns>
        private static byte[] ClampEd448Scalar(byte[] h114)
        {
            byte[] clamped = new byte[Ed448KeyBytes];
            Buffer.BlockCopy(h114, 0, clamped, 0, Ed448KeyBytes);
            clamped[0] &= 0xFC;
            clamped[55] |= 0x80;
            clamped[56] = 0x00;
            return clamped;
        }

        /// <summary>Adds two affine Edwards448 curve points (`x^2 + y^2 = 1 + d*x^2*y^2 mod p`).</summary>
        /// <param name="p">First affine point.</param>
        /// <param name="q">Second affine point.</param>
        /// <returns>Sum point on Edwards448.</returns>
        private static (BigInteger X, BigInteger Y) Ed448Add((BigInteger X, BigInteger Y) p, (BigInteger X, BigInteger Y) q)
        {
            BigInteger x1y2 = ModPos(p.X * q.Y, CurveP);
            BigInteger y1x2 = ModPos(p.Y * q.X, CurveP);
            BigInteger y1y2 = ModPos(p.Y * q.Y, CurveP);
            BigInteger x1x2 = ModPos(p.X * q.X, CurveP);
            BigInteger dxxyy = ModPos(CurveD * ModPos(x1x2 * y1y2, CurveP), CurveP);
            BigInteger x3 = ModPos((x1y2 + y1x2) * ModInv(ModPos(1 + dxxyy, CurveP), CurveP), CurveP);
            BigInteger y3 = ModPos((y1y2 - x1x2) * ModInv(ModPos(1 - dxxyy, CurveP), CurveP), CurveP);
            return (x3, y3);
        }

        /// <summary>Computes scalar multiplication on Edwards448.</summary>
        /// <param name="k">Scalar integer.</param>
        /// <param name="p">Base affine point.</param>
        /// <returns>Resulting affine point k * P.</returns>
        private static (BigInteger X, BigInteger Y) Ed448ScalarMult(BigInteger k, (BigInteger X, BigInteger Y) p)
        {
            (BigInteger X, BigInteger Y) acc = (BigInteger.Zero, BigInteger.One);
            (BigInteger X, BigInteger Y) addend = p;
            BigInteger n = k;
            while (n > 0)
            {
                if (!n.IsEven)
                {
                    acc = Ed448Add(acc, addend);
                }
                addend = Ed448Add(addend, addend);
                n >>= 1;
            }
            return acc;
        }

        /// <summary>Encodes an affine Edwards448 point into 57 compressed bytes per RFC 8032 Section 5.2.2.</summary>
        /// <param name="p">Affine curve point.</param>
        /// <returns>57-byte compressed point.</returns>
        private static byte[] EncodeEd448Point((BigInteger X, BigInteger Y) p)
        {
            byte[] enc = new byte[Ed448KeyBytes];
            byte[] yBytes = ModPos(p.Y, CurveP).ToByteArray(isUnsigned: true, isBigEndian: false);
            Buffer.BlockCopy(yBytes, 0, enc, 0, Math.Min(56, yBytes.Length));
            if (!ModPos(p.X, CurveP).IsEven)
            {
                enc[56] = 0x80;
            }
            return enc;
        }

        /// <summary>Strictly decodes a 57-byte compressed Edwards448 point, rejecting non-canonical encodings, invalid top bits, and negative zero.</summary>
        /// <param name="buf">Source byte array.</param>
        /// <param name="off">Starting byte offset.</param>
        /// <param name="pt">Receives decoded affine point on success.</param>
        /// <returns>True when the 57-byte encoding represents a canonical Edwards448 curve point.</returns>
        private static bool TryDecodeEd448Point(byte[] buf, int off, out (BigInteger X, BigInteger Y) pt)
        {
            pt = (BigInteger.Zero, BigInteger.One);
            byte last = buf[off + 56];
            if ((last & 0x7F) != 0)
            {
                return false;
            }
            bool xSign = (last & 0x80) != 0;
            byte[] yBytes = new byte[56];
            Buffer.BlockCopy(buf, off, yBytes, 0, 56);
            BigInteger y = new BigInteger(yBytes, isUnsigned: true, isBigEndian: false);
            if (y >= CurveP)
            {
                return false;
            }
            BigInteger y2 = ModPos(y * y, CurveP);
            BigInteger u = ModPos(y2 - 1, CurveP);
            BigInteger v = ModPos((CurveD * y2) - 1, CurveP);
            BigInteger v2 = ModPos(v * v, CurveP);
            BigInteger v3 = ModPos(v2 * v, CurveP);
            BigInteger uv = ModPos(u * v, CurveP);
            BigInteger uv3 = ModPos(u * v3, CurveP);
            BigInteger x = ModPos(uv * BigInteger.ModPow(uv3, SqrtExp, CurveP), CurveP);
            if (ModPos(v * ModPos(x * x, CurveP), CurveP) != u)
            {
                return false;
            }
            if (x.IsZero && xSign)
            {
                return false;
            }
            if (!x.IsEven != xSign)
            {
                x = ModPos(CurveP - x, CurveP);
            }
            pt = (x, y);
            return true;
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
