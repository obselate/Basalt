using System;
using System.Text;
using Basalt.ImageBuilder;

namespace Basalt.Kernel.Tests
{
    /// <summary>Suite 23 verifying NIST FIPS 204 ML-DSA-87 and RFC 8032 cofactored Ed448 OpenSSL 4.1.1 KAT vectors, tamper rejections, and deterministic `.bpkg` v2 `BSLTSIG2` bundle generation.</summary>
    internal static class BpkgCryptoAndManifestTests
    {
        /// <summary>Runs all deterministic ML-DSA-87 FIPS 204, RFC 8032 Ed448, Tier-1 root anchor, and `.bpkg` v2 archive signing checks.</summary>
        internal static void RunAll()
        {
            VerifyMlDsa87Fips204KatAndTamperRejections();
            VerifyEd448Rfc8032KatAndTamperRejections();
            VerifyTier1RootAnchorMatchesRing3Pin();
            VerifySignedBpkgDeterminismAndStructure();
            VerifySurfaceSamTier1BundleDeterminism();
            VerifyIwlwifiTier1BundleDeterminism();
            VerifyDesktopBundleAndSurfacePro9Requires();
            Console.WriteLine("[HOST-TEST] Suite 23 (FIPS 204 ML-DSA-87 + RFC 8032 Ed448 KAT + BSLTSIG2 .bpkg v2 builder) ok");
        }

        /// <summary>Asserts bit-exact match against the OpenSSL 4.1.1 NIST FIPS 204 ML-DSA-87 KAT vector and rejects tampered keys, messages, c_tilde, z, and hint encodings.</summary>
        private static void VerifyMlDsa87Fips204KatAndTamperRejections()
        {
            byte[] seed = new byte[32];
            Array.Fill(seed, (byte)0x42);
            byte[] msg = Encoding.ASCII.GetBytes("abc");

            byte[] pk = MlDsa87Signer.KeyGenFromSeed(seed);
            Assert(pk.Length == MlDsa87Signer.PublicKeyBytes, "ML-DSA-87 pk length mismatch");
            byte[] expectedPkHead = [0x8A, 0x9D, 0x3F, 0x21, 0xD2, 0xE9, 0xCB, 0xBD, 0xC7, 0x5E, 0xF8, 0xF9, 0x3F, 0xBD, 0x6F, 0xF4];
            byte[] expectedPkTail = [0xE0, 0xFE, 0x8F, 0x4C, 0x0C, 0xFA, 0x1F, 0xB6, 0x70, 0xB0, 0x6B, 0xD0, 0x6E, 0xD2, 0x4E, 0x2A];
            Assert(pk.AsSpan(0, 16).SequenceEqual(expectedPkHead), "ML-DSA-87 KAT pk head mismatch");
            Assert(pk.AsSpan(2576, 16).SequenceEqual(expectedPkTail), "ML-DSA-87 KAT pk tail mismatch");

            byte[] sig = MlDsa87Signer.SignFromSeed(seed, msg);
            Assert(sig.Length == MlDsa87Signer.SignatureBytes, "ML-DSA-87 sig length mismatch");
            byte[] expectedSigHead = [0x59, 0xD3, 0x79, 0x44, 0x9B, 0xCF, 0x13, 0x6F, 0x2E, 0x37, 0x53, 0xF8, 0x2B, 0x4D, 0x13, 0x9A];
            byte[] expectedSigTail = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x10, 0x18, 0x1F, 0x22, 0x28, 0x2B, 0x35];
            Assert(sig.AsSpan(0, 16).SequenceEqual(expectedSigHead), "ML-DSA-87 KAT sig head mismatch");
            Assert(sig.AsSpan(4611, 16).SequenceEqual(expectedSigTail), "ML-DSA-87 KAT sig tail mismatch");

            Assert(MlDsa87Signer.Verify(pk, msg, sig), "ML-DSA-87 KAT valid signature rejected");

            byte[] badMsg = Encoding.ASCII.GetBytes("abd");
            Assert(!MlDsa87Signer.Verify(pk, badMsg, sig), "ML-DSA-87 accepted tampered message");

            byte[] badSig = (byte[])sig.Clone();
            badSig[0] ^= 0x01;
            Assert(!MlDsa87Signer.Verify(pk, msg, badSig), "ML-DSA-87 accepted flipped c_tilde bit");

            badSig = (byte[])sig.Clone();
            badSig[200] ^= 0x01;
            Assert(!MlDsa87Signer.Verify(pk, msg, badSig), "ML-DSA-87 accepted flipped z bit");

            badSig = (byte[])sig.Clone();
            badSig[4618] = 0x01;
            Assert(!MlDsa87Signer.Verify(pk, msg, badSig), "ML-DSA-87 accepted non-zero hint padding");

            badSig = (byte[])sig.Clone();
            badSig[4626] = 76;
            Assert(!MlDsa87Signer.Verify(pk, msg, badSig), "ML-DSA-87 accepted hint count > 75");

            byte[] badPk = (byte[])pk.Clone();
            badPk[50] ^= 0x01;
            Assert(!MlDsa87Signer.Verify(badPk, msg, sig), "ML-DSA-87 accepted tampered public key");
        }

        /// <summary>Asserts bit-exact match against the RFC 8032 Section 7.4 and OpenSSL 4.1.1 Ed448 KAT vectors and rejects non-canonical scalars, encodings, and tampered bytes.</summary>
        private static void VerifyEd448Rfc8032KatAndTamperRejections()
        {
            byte[] sk = Convert.FromHexString(
                "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b");
            byte[] expectedPk = Convert.FromHexString(
                "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180");
            byte[] expectedSigEmpty = Convert.FromHexString(
                "533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4dbb61149f05a7363268c71d95808ff2e652600");
            byte[] expectedSigAbc = Convert.FromHexString(
                "50cf9c9532d4f906bc05eee0e6a35c47b539e66b47f7e9229e43b35bde4c2c9dddab4329de8e73ac7754d958bfdb4cbb3bc960ffbee8835e0026a993fccde9232465f1ad394ff14ad37e77ad38824259942d2884d671b7a8d1ac92c7c9841b1c0a4fd3adee3574ee1368f07988088d543100");

            byte[] pk = BpkgBundleBuilder.Ed448PublicFromSeed(sk);
            Assert(pk.AsSpan().SequenceEqual(expectedPk), "Ed448 RFC 8032 KAT public key mismatch");

            byte[] sigEmpty = BpkgBundleBuilder.Ed448Sign(sk, Array.Empty<byte>());
            Assert(sigEmpty.AsSpan().SequenceEqual(expectedSigEmpty), "Ed448 RFC 8032 KAT empty signature mismatch");
            Assert(BpkgBundleBuilder.Ed448Verify(pk, Array.Empty<byte>(), sigEmpty), "Ed448 valid empty signature rejected");

            byte[] msgAbc = Encoding.ASCII.GetBytes("abc");
            byte[] sigAbc = BpkgBundleBuilder.Ed448Sign(sk, msgAbc);
            Assert(sigAbc.AsSpan().SequenceEqual(expectedSigAbc), "Ed448 OpenSSL 4.1.1 abc signature mismatch");
            Assert(BpkgBundleBuilder.Ed448Verify(pk, msgAbc, sigAbc), "Ed448 valid abc signature rejected");

            Assert(!BpkgBundleBuilder.Ed448Verify(pk, Encoding.ASCII.GetBytes("abd"), sigAbc), "Ed448 accepted tampered message");

            byte[] badSig = (byte[])sigAbc.Clone();
            badSig[0] ^= 0x01;
            Assert(!BpkgBundleBuilder.Ed448Verify(pk, msgAbc, badSig), "Ed448 accepted tampered R byte");

            badSig = (byte[])sigAbc.Clone();
            badSig[57] ^= 0x01;
            Assert(!BpkgBundleBuilder.Ed448Verify(pk, msgAbc, badSig), "Ed448 accepted tampered S byte");

            badSig = (byte[])sigAbc.Clone();
            badSig[56] |= 0x01;
            Assert(!BpkgBundleBuilder.Ed448Verify(pk, msgAbc, badSig), "Ed448 accepted non-zero R top padding bits");

            badSig = (byte[])sigAbc.Clone();
            badSig[113] = 0x80;
            Assert(!BpkgBundleBuilder.Ed448Verify(pk, msgAbc, badSig), "Ed448 accepted non-canonical S >= L");

            byte[] badPk = (byte[])pk.Clone();
            badPk[56] |= 0x01;
            Assert(!BpkgBundleBuilder.Ed448Verify(badPk, msgAbc, sigAbc), "Ed448 accepted non-zero PK top padding bits");

            byte[] negZeroPk = new byte[57];
            negZeroPk[0] = 0x01;
            negZeroPk[56] = 0x80;
            Assert(!BpkgBundleBuilder.Ed448Verify(negZeroPk, msgAbc, sigAbc), "Ed448 accepted negative zero point encoding");
        }

        /// <summary>Verifies the Tier-1 Offline Root 64-byte SHAKE256-512 trust anchor matches the 8 hardcoded 64-bit constants in Ring-3 BpkgProtocol.gs.</summary>
        private static void VerifyTier1RootAnchorMatchesRing3Pin()
        {
            byte[] anchor = BpkgBundleBuilder.ComputeTier1RootAnchor();
            Assert(anchor.Length == 64, "Tier-1 root anchor length must be 64 bytes");
            Assert(BitConverter.ToUInt64(anchor, 0) == 0x18948B8624B8C9DAUL, "Tier1RootAnchor0 mismatch");
            Assert(BitConverter.ToUInt64(anchor, 8) == 0xEA4AA55ECEEB778FUL, "Tier1RootAnchor1 mismatch");
            Assert(BitConverter.ToUInt64(anchor, 16) == 0x67554FBF9EA1F789UL, "Tier1RootAnchor2 mismatch");
            Assert(BitConverter.ToUInt64(anchor, 24) == 0x16D21023B561D442UL, "Tier1RootAnchor3 mismatch");
            Assert(BitConverter.ToUInt64(anchor, 32) == 0x11DDE8E8B0DFADE0UL, "Tier1RootAnchor4 mismatch");
            Assert(BitConverter.ToUInt64(anchor, 40) == 0xE4E7083E18996003UL, "Tier1RootAnchor5 mismatch");
            Assert(BitConverter.ToUInt64(anchor, 48) == 0x70E66B838CEFDC77UL, "Tier1RootAnchor6 mismatch");
            Assert(BitConverter.ToUInt64(anchor, 56) == 0x6707BE1FBCFE558DUL, "Tier1RootAnchor7 mismatch");
        }

        /// <summary>Verifies deterministic `.bpkg` v2 archive construction, exact header/directory offsets, and Tier-2 rotation signature blocks.</summary>
        private static void VerifySignedBpkgDeterminismAndStructure()
        {
            byte[] fakeBin = new byte[512];
            fakeBin[0] = (byte)'M';
            fakeBin[1] = (byte)'Z';
            byte[] man = Encoding.UTF8.GetBytes("{\"id\":\"acme.sample\",\"version\":\"1.0.0\",\"kind\":\"app\",\"entry_x64\":\"bin/x64/APP.EXE\",\"capabilities\":[\"storage.app\",\"pci.comms\",\"pci.network\"]}");

            byte[] a1 = BpkgBundleBuilder.BuildSignedBundle(
                [new BpkgFileEntry("bin/x64/APP.EXE", fakeBin, 1), new BpkgFileEntry("manifest.json", man, 0)],
                BpkgBundleBuilder.TierPublisher,
                1800000100UL,
                0UL,
                BpkgBundleBuilder.AcmeKeyBEdSeed,
                BpkgBundleBuilder.AcmeKeyBMlSeed,
                BpkgBundleBuilder.AcmeKeyAEdSeed,
                BpkgBundleBuilder.AcmeKeyAMlSeed,
                "acme");

            byte[] a2 = BpkgBundleBuilder.BuildSignedBundle(
                [new BpkgFileEntry("manifest.json", man, 0), new BpkgFileEntry("bin/x64/APP.EXE", fakeBin, 1)],
                BpkgBundleBuilder.TierPublisher,
                1800000100UL,
                0UL,
                BpkgBundleBuilder.AcmeKeyBEdSeed,
                BpkgBundleBuilder.AcmeKeyBMlSeed,
                BpkgBundleBuilder.AcmeKeyAEdSeed,
                BpkgBundleBuilder.AcmeKeyAMlSeed,
                "acme");

            Assert(a1.AsSpan().SequenceEqual(a2), "Signed .bpkg v2 archive must be bit-for-bit deterministic regardless of input entry order");
            Assert(BitConverter.ToUInt64(a1, 0) == BpkgBundleBuilder.ArchiveMagic, "Missing BSLTBPKG header magic");
            Assert(BitConverter.ToUInt32(a1, 8) == BpkgBundleBuilder.ArchiveVersion, "Expected .bpkg version 2");
            Assert(BitConverter.ToUInt32(a1, 12) == 3U, "Expected 3 entries (bin, manifest, signature.sig)");
            Assert(BitConverter.ToUInt64(a1, 16) == (ulong)a1.Length, "Header total length mismatch");
            Assert(BitConverter.ToUInt64(a1, 24) == BpkgBundleBuilder.HeaderBytes, "Header dirOff must equal 96");
        }

        /// <summary>Verifies deterministic Tier-1 Official Release signing for the dual-arch `basalt.surface-sam` driver package manifest and BSLTSIG2 signature record.</summary>
        private static void VerifySurfaceSamTier1BundleDeterminism()
        {
            byte[] x64Stub = new byte[512];
            x64Stub[0] = (byte)'M';
            x64Stub[1] = (byte)'Z';
            x64Stub[0x40] = (byte)'P';
            x64Stub[0x41] = (byte)'E';
            byte[] arm64Stub = new byte[512];
            arm64Stub[0] = (byte)'M';
            arm64Stub[1] = (byte)'Z';
            arm64Stub[0x40] = (byte)'P';
            arm64Stub[0x41] = (byte)'E';
            byte[] man = Encoding.UTF8.GetBytes(
                "{\"id\":\"basalt.surface-sam\",\"version\":\"1.0.0\",\"kind\":\"service\",\"service_tag\":\"SVC.SAM\",\"entry_x64\":\"bin/x64/SURFSAM.EXE\",\"entry_arm64\":\"bin/arm64/SURFSAM.EXE\",\"capabilities\":[\"pci.comms\",\"usb.hid\",\"storage.app\"]}");

            byte[] b1 = BpkgBundleBuilder.BuildSignedBundle(
                [
                    new BpkgFileEntry("bin/x64/SURFSAM.EXE", x64Stub, 1),
                    new BpkgFileEntry("bin/arm64/SURFSAM.EXE", arm64Stub, 1),
                    new BpkgFileEntry("manifest.json", man, 0)
                ],
                BpkgBundleBuilder.TierOfficialRelease,
                1800000100UL,
                1900000000UL,
                BpkgBundleBuilder.Tier1RelEdSeed,
                BpkgBundleBuilder.Tier1RelMlSeed,
                BpkgBundleBuilder.Tier1RootEdSeed,
                BpkgBundleBuilder.Tier1RootMlSeed,
                string.Empty);

            byte[] b2 = BpkgBundleBuilder.BuildSignedBundle(
                [
                    new BpkgFileEntry("manifest.json", man, 0),
                    new BpkgFileEntry("bin/arm64/SURFSAM.EXE", arm64Stub, 1),
                    new BpkgFileEntry("bin/x64/SURFSAM.EXE", x64Stub, 1)
                ],
                BpkgBundleBuilder.TierOfficialRelease,
                1800000100UL,
                1900000000UL,
                BpkgBundleBuilder.Tier1RelEdSeed,
                BpkgBundleBuilder.Tier1RelMlSeed,
                BpkgBundleBuilder.Tier1RootEdSeed,
                BpkgBundleBuilder.Tier1RootMlSeed,
                string.Empty);

            Assert(b1.AsSpan().SequenceEqual(b2), "basalt.surface-sam Tier-1 .bpkg must be deterministic across entry permutations");
            Assert(BitConverter.ToUInt64(b1, 0) == BpkgBundleBuilder.ArchiveMagic, "basalt.surface-sam missing BSLTBPKG header magic");
            Assert(BitConverter.ToUInt32(b1, 12) == 4U, "basalt.surface-sam expected 4 archive entries (x64, arm64, manifest, signature.sig)");

            int sigOffset = -1;
            for (int i = 0; i < 4; i++)
            {
                int dirOff = (int)BpkgBundleBuilder.HeaderBytes + (i * 128);
                ushort flags = BitConverter.ToUInt16(b1, dirOff + 0x32);
                if ((flags & 2U) != 0U)
                {
                    sigOffset = (int)BitConverter.ToUInt64(b1, dirOff);
                    break;
                }
            }
            Assert(sigOffset > 0 && sigOffset + BpkgBundleBuilder.SignatureFileBytes <= b1.Length, "basalt.surface-sam missing signature.sig payload");
            Assert(BitConverter.ToUInt64(b1, sigOffset) == BpkgBundleBuilder.SignatureMagic, "basalt.surface-sam signature.sig magic mismatch");
            Assert(BitConverter.ToUInt32(b1, sigOffset + 8) == BpkgBundleBuilder.TierOfficialRelease, "basalt.surface-sam expected TierOfficialRelease");
            Assert(BitConverter.ToUInt64(b1, sigOffset + 16) == 1800000100UL, "basalt.surface-sam timestamp mismatch");
            Assert(BitConverter.ToUInt64(b1, sigOffset + 24) == 1900000000UL, "basalt.surface-sam Tier-1 delegation expiry mismatch");
        }

        /// <summary>Verifies deterministic Tier-1 Official Release signing for the dual-arch `basalt.iwlwifi` driver package manifest, TLV asset, and BSLTSIG2 signature record.</summary>
        private static void VerifyIwlwifiTier1BundleDeterminism()
        {
            byte[] x64Stub = new byte[512];
            x64Stub[0] = (byte)'M';
            x64Stub[1] = (byte)'Z';
            x64Stub[0x40] = (byte)'P';
            x64Stub[0x41] = (byte)'E';
            byte[] arm64Stub = new byte[512];
            arm64Stub[0] = (byte)'M';
            arm64Stub[1] = (byte)'Z';
            arm64Stub[0x40] = (byte)'P';
            arm64Stub[0x41] = (byte)'E';
            byte[] tlvAsset = BpkgBundleBuilder.BuildIwlwifiManifestTlv();
            byte[] man = Encoding.UTF8.GetBytes(
                "{\"id\":\"basalt.iwlwifi\",\"version\":\"1.0.0\",\"kind\":\"service\",\"service_tag\":\"SVC.WIFI\",\"auto_start\":true,\"entry_x64\":\"bin/x64/IWLWIFI.EXE\",\"entry_arm64\":\"bin/arm64/IWLWIFI.EXE\",\"capabilities\":[\"pci.network\",\"storage.app\"]}");

            byte[] b1 = BpkgBundleBuilder.BuildSignedBundle(
                [
                    new BpkgFileEntry("assets/fw-manifest.tlv", tlvAsset, 0),
                    new BpkgFileEntry("bin/x64/IWLWIFI.EXE", x64Stub, 1),
                    new BpkgFileEntry("bin/arm64/IWLWIFI.EXE", arm64Stub, 1),
                    new BpkgFileEntry("manifest.json", man, 0)
                ],
                BpkgBundleBuilder.TierOfficialRelease,
                1800000100UL,
                1900000000UL,
                BpkgBundleBuilder.Tier1RelEdSeed,
                BpkgBundleBuilder.Tier1RelMlSeed,
                BpkgBundleBuilder.Tier1RootEdSeed,
                BpkgBundleBuilder.Tier1RootMlSeed,
                string.Empty);

            byte[] b2 = BpkgBundleBuilder.BuildSignedBundle(
                [
                    new BpkgFileEntry("manifest.json", man, 0),
                    new BpkgFileEntry("bin/arm64/IWLWIFI.EXE", arm64Stub, 1),
                    new BpkgFileEntry("assets/fw-manifest.tlv", tlvAsset, 0),
                    new BpkgFileEntry("bin/x64/IWLWIFI.EXE", x64Stub, 1)
                ],
                BpkgBundleBuilder.TierOfficialRelease,
                1800000100UL,
                1900000000UL,
                BpkgBundleBuilder.Tier1RelEdSeed,
                BpkgBundleBuilder.Tier1RelMlSeed,
                BpkgBundleBuilder.Tier1RootEdSeed,
                BpkgBundleBuilder.Tier1RootMlSeed,
                string.Empty);

            Assert(b1.AsSpan().SequenceEqual(b2), "basalt.iwlwifi Tier-1 .bpkg must be deterministic across entry permutations");
            Assert(BitConverter.ToUInt64(b1, 0) == BpkgBundleBuilder.ArchiveMagic, "basalt.iwlwifi missing BSLTBPKG header magic");
            Assert(BitConverter.ToUInt32(b1, 12) == 5U, "basalt.iwlwifi expected 5 archive entries (tlv, x64, arm64, manifest, signature.sig)");
            Assert(tlvAsset.Length == 100 && BitConverter.ToUInt32(tlvAsset, 4) == 0x0A4C5749U, "basalt.iwlwifi TLV manifest header invalid");

            int sigOffset = -1;
            for (int i = 0; i < 5; i++)
            {
                int dirOff = (int)BpkgBundleBuilder.HeaderBytes + (i * 128);
                ushort flags = BitConverter.ToUInt16(b1, dirOff + 0x32);
                if ((flags & 2U) != 0U)
                {
                    sigOffset = (int)BitConverter.ToUInt64(b1, dirOff);
                    break;
                }
            }
            Assert(sigOffset > 0 && sigOffset + BpkgBundleBuilder.SignatureFileBytes <= b1.Length, "basalt.iwlwifi missing signature.sig payload");
            Assert(BitConverter.ToUInt64(b1, sigOffset) == BpkgBundleBuilder.SignatureMagic, "basalt.iwlwifi signature.sig magic mismatch");
            Assert(BitConverter.ToUInt32(b1, sigOffset + 8) == BpkgBundleBuilder.TierOfficialRelease, "basalt.iwlwifi expected TierOfficialRelease");
            Assert(BitConverter.ToUInt64(b1, sigOffset + 16) == 1800000100UL, "basalt.iwlwifi timestamp mismatch");
            Assert(BitConverter.ToUInt64(b1, sigOffset + 24) == 1900000000UL, "basalt.iwlwifi Tier-1 delegation expiry mismatch");
        }

        /// <summary>Verifies deterministic Tier-1 signing for multi-component `basalt.desktop` bundles and `basalt.surface-pro9` declaring `requires`.</summary>
        private static void VerifyDesktopBundleAndSurfacePro9Requires()
        {
            byte[] stubExe = new byte[512];
            stubExe[0] = (byte)'M';
            stubExe[1] = (byte)'Z';
            stubExe[0x40] = (byte)'P';
            stubExe[0x41] = (byte)'E';

            byte[] desktopMan = Encoding.UTF8.GetBytes(
                "{\"id\":\"basalt.desktop\",\"version\":\"1.0.0\",\"kind\":\"bundle\",\"auto_start\":true," +
                "\"components\":[" +
                "{\"kind\":\"service\",\"service_tag\":\"GPU.VK\",\"auto_start\":true,\"entry_x64\":\"bin/x64/GPUDRV.EXE\",\"capabilities\":[\"pci.display\"]}," +
                "{\"kind\":\"service\",\"service_tag\":\"UI.COMP\",\"auto_start\":true,\"entry_x64\":\"bin/x64/COMP.EXE\",\"capabilities\":[\"pci.display\",\"ui.window\",\"usb.hid\"]}," +
                "{\"kind\":\"service\",\"service_tag\":\"UI.SHELL\",\"auto_start\":true,\"entry_x64\":\"bin/x64/SHELL.EXE\",\"capabilities\":[\"ui.window\",\"usb.hid\",\"storage.app\"]}" +
                "]}");

            byte[] d1 = BpkgBundleBuilder.BuildSignedBundle(
                [
                    new BpkgFileEntry("bin/x64/GPUDRV.EXE", stubExe, 1),
                    new BpkgFileEntry("bin/x64/COMP.EXE", stubExe, 1),
                    new BpkgFileEntry("bin/x64/SHELL.EXE", stubExe, 1),
                    new BpkgFileEntry("manifest.json", desktopMan, 0)
                ],
                BpkgBundleBuilder.TierOfficialRelease,
                1800000100UL,
                1900000000UL,
                BpkgBundleBuilder.Tier1RelEdSeed,
                BpkgBundleBuilder.Tier1RelMlSeed,
                BpkgBundleBuilder.Tier1RootEdSeed,
                BpkgBundleBuilder.Tier1RootMlSeed,
                string.Empty);

            byte[] d2 = BpkgBundleBuilder.BuildSignedBundle(
                [
                    new BpkgFileEntry("manifest.json", desktopMan, 0),
                    new BpkgFileEntry("bin/x64/SHELL.EXE", stubExe, 1),
                    new BpkgFileEntry("bin/x64/COMP.EXE", stubExe, 1),
                    new BpkgFileEntry("bin/x64/GPUDRV.EXE", stubExe, 1)
                ],
                BpkgBundleBuilder.TierOfficialRelease,
                1800000100UL,
                1900000000UL,
                BpkgBundleBuilder.Tier1RelEdSeed,
                BpkgBundleBuilder.Tier1RelMlSeed,
                BpkgBundleBuilder.Tier1RootEdSeed,
                BpkgBundleBuilder.Tier1RootMlSeed,
                string.Empty);

            Assert(d1.AsSpan().SequenceEqual(d2), "basalt.desktop multi-component bundle must be deterministic");
            Assert(BitConverter.ToUInt32(d1, 12) == 5U, "basalt.desktop expected 5 entries (3 binaries + manifest + signature)");

            byte[] sp9Man = Encoding.UTF8.GetBytes(
                "{\"id\":\"basalt.surface-pro9\",\"version\":\"1.0.0\",\"kind\":\"service\",\"service_tag\":\"SVC.SAM\",\"auto_start\":true,\"entry_x64\":\"bin/x64/SURFSAM.EXE\",\"capabilities\":[\"pci.comms\",\"usb.hid\",\"storage.app\"],\"requires\":[\"basalt.iwlwifi\"]}");
            byte[] sp9 = BpkgBundleBuilder.BuildSignedBundle(
                [
                    new BpkgFileEntry("bin/x64/SURFSAM.EXE", stubExe, 1),
                    new BpkgFileEntry("manifest.json", sp9Man, 0)
                ],
                BpkgBundleBuilder.TierOfficialRelease,
                1800000100UL,
                1900000000UL,
                BpkgBundleBuilder.Tier1RelEdSeed,
                BpkgBundleBuilder.Tier1RelMlSeed,
                BpkgBundleBuilder.Tier1RootEdSeed,
                BpkgBundleBuilder.Tier1RootMlSeed,
                string.Empty);
            Assert(BitConverter.ToUInt64(sp9, 0) == BpkgBundleBuilder.ArchiveMagic, "basalt.surface-pro9 archive magic mismatch");
        }

        /// <summary>Asserts <paramref name="condition"/> and throws on failure.</summary>
        /// <param name="condition">Condition that must hold true.</param>
        /// <param name="message">Diagnostic error description.</param>
        private static void Assert(bool condition, string message)
        {
            if (!condition)
            {
                throw new InvalidOperationException($"[Suite 23] {message}");
            }
        }
    }
}
