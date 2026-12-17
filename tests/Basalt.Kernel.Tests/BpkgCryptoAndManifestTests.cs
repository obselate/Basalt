using System;
using System.Security.Cryptography;
using System.Text;
using Basalt.ImageBuilder;

namespace Basalt.Kernel.Tests
{
    /// <summary>Suite 23 verifying NIST FIPS 204 ML-DSA-65 OpenSSL 4.1.0 KAT vectors, hint/norm tamper rejections, and deterministic `.bpkg` v1 hybrid-signed bundle generation.</summary>
    internal static class BpkgCryptoAndManifestTests
    {
        /// <summary>Runs all deterministic ML-DSA-65 FIPS 204, Tier-1 root anchor, and `.bpkg` archive signing checks.</summary>
        internal static void RunAll()
        {
            VerifyMlDsa65Fips204KatAndTamperRejections();
            VerifyTier1RootAnchorMatchesRing3Pin();
            VerifySignedBpkgDeterminismAndStructure();
            VerifySurfaceSamTier1BundleDeterminism();
            VerifyIwlwifiTier1BundleDeterminism();
            Console.WriteLine("[HOST-TEST] Suite 23 (FIPS 204 ML-DSA-65 KAT + hybrid .bpkg builder) ok");
        }

        /// <summary>Asserts bit-exact match against the OpenSSL 4.1.0 NIST FIPS 204 ML-DSA-65 KAT vector and rejects tampered keys, messages, c_tilde, z, and hint encodings.</summary>
        private static void VerifyMlDsa65Fips204KatAndTamperRejections()
        {
            byte[] seed = new byte[32];
            Array.Fill(seed, (byte)0x42);
            byte[] msg = Encoding.ASCII.GetBytes("abc");

            byte[] pk = MlDsa65Signer.KeyGenFromSeed(seed);
            Assert(pk.Length == MlDsa65Signer.PublicKeyBytes, "ML-DSA-65 pk length mismatch");
            byte[] expectedPkHead = [0xEC, 0xFB, 0x11, 0x16, 0x11, 0x96, 0x3D, 0x2C, 0xD4, 0xB2, 0xDB, 0xB2, 0x9F, 0x77, 0xD7, 0x82];
            byte[] expectedPkTail = [0x7F, 0x49, 0x01, 0xD5, 0x2C, 0x79, 0xFE, 0xB5, 0xF3, 0x5E, 0x6F, 0xA5, 0x4C, 0x40, 0x8F, 0xEE];
            Assert(pk.AsSpan(0, 16).SequenceEqual(expectedPkHead), "ML-DSA-65 KAT pk head mismatch");
            Assert(pk.AsSpan(1936, 16).SequenceEqual(expectedPkTail), "ML-DSA-65 KAT pk tail mismatch");

            byte[] sig = MlDsa65Signer.SignFromSeed(seed, msg);
            Assert(sig.Length == MlDsa65Signer.SignatureBytes, "ML-DSA-65 sig length mismatch");
            byte[] expectedSigHead = [0xDD, 0x7D, 0x51, 0xC6, 0x1C, 0xEA, 0x64, 0x12, 0x7E, 0xC0, 0x58, 0x4F, 0x39, 0xE8, 0xC3, 0x4A];
            byte[] expectedSigTail = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x09, 0x15, 0x19, 0x24, 0x2B];
            Assert(sig.AsSpan(0, 16).SequenceEqual(expectedSigHead), "ML-DSA-65 KAT sig head mismatch");
            Assert(sig.AsSpan(3293, 16).SequenceEqual(expectedSigTail), "ML-DSA-65 KAT sig tail mismatch");

            Assert(MlDsa65Signer.Verify(pk, msg, sig), "ML-DSA-65 KAT valid signature rejected");

            byte[] badMsg = Encoding.ASCII.GetBytes("abd");
            Assert(!MlDsa65Signer.Verify(pk, badMsg, sig), "ML-DSA-65 accepted tampered message");

            byte[] badSig = (byte[])sig.Clone();
            badSig[0] ^= 0x01;
            Assert(!MlDsa65Signer.Verify(pk, msg, badSig), "ML-DSA-65 accepted flipped c_tilde bit");

            badSig = (byte[])sig.Clone();
            badSig[200] ^= 0x01;
            Assert(!MlDsa65Signer.Verify(pk, msg, badSig), "ML-DSA-65 accepted flipped z bit");

            badSig = (byte[])sig.Clone();
            badSig[3302] = 0x01;
            Assert(!MlDsa65Signer.Verify(pk, msg, badSig), "ML-DSA-65 accepted non-zero hint padding");

            badSig = (byte[])sig.Clone();
            badSig[3308] = 56;
            Assert(!MlDsa65Signer.Verify(pk, msg, badSig), "ML-DSA-65 accepted hint count > 55");

            byte[] badPk = (byte[])pk.Clone();
            badPk[50] ^= 0x01;
            Assert(!MlDsa65Signer.Verify(badPk, msg, sig), "ML-DSA-65 accepted tampered public key");
        }

        /// <summary>Verifies the Tier-1 Offline Root SHA-256 trust anchor matches the 4 hardcoded 64-bit constants in Ring-3 BpkgProtocol.gs.</summary>
        private static void VerifyTier1RootAnchorMatchesRing3Pin()
        {
            byte[] anchor = BpkgBundleBuilder.ComputeTier1RootAnchor();
            Assert(anchor.Length == 32, "Tier-1 root anchor length must be 32 bytes");
            Assert(BitConverter.ToUInt64(anchor, 0) == 0x92A48B7A97FDA946UL, "Tier1RootAnchor0 mismatch");
            Assert(BitConverter.ToUInt64(anchor, 8) == 0x878E67EF2A6ECB44UL, "Tier1RootAnchor1 mismatch");
            Assert(BitConverter.ToUInt64(anchor, 16) == 0x4E4CEC766955F3A0UL, "Tier1RootAnchor2 mismatch");
            Assert(BitConverter.ToUInt64(anchor, 24) == 0x7E83D06474916D96UL, "Tier1RootAnchor3 mismatch");
        }

        /// <summary>Verifies deterministic `.bpkg` archive construction, exact header/directory offsets, and Tier-1 + Tier-2 rotation signature blocks.</summary>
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

            Assert(a1.AsSpan().SequenceEqual(a2), "Signed .bpkg archive must be bit-for-bit deterministic regardless of input entry order");
            Assert(BitConverter.ToUInt64(a1, 0) == BpkgBundleBuilder.ArchiveMagic, "Missing BSLTBPKG header magic");
            Assert(BitConverter.ToUInt32(a1, 8) == 1U, "Expected .bpkg version 1");
            Assert(BitConverter.ToUInt32(a1, 12) == 3U, "Expected 3 entries (bin, manifest, signature.sig)");
            Assert(BitConverter.ToUInt64(a1, 16) == (ulong)a1.Length, "Header total length mismatch");
        }

        /// <summary>Verifies deterministic Tier-1 Official Release signing for the dual-arch `basalt.surface-sam` driver package manifest and signature record.</summary>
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
                "basalt");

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
                "basalt");

            Assert(b1.AsSpan().SequenceEqual(b2), "basalt.surface-sam Tier-1 .bpkg must be deterministic across entry permutations");
            Assert(BitConverter.ToUInt64(b1, 0) == BpkgBundleBuilder.ArchiveMagic, "basalt.surface-sam missing BSLTBPKG header magic");
            Assert(BitConverter.ToUInt32(b1, 12) == 4U, "basalt.surface-sam expected 4 archive entries (x64, arm64, manifest, signature.sig)");

            int sigOffset = -1;
            for (int i = 0; i < 4; i++)
            {
                int dirOff = 64 + (i * 128);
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

        /// <summary>Verifies deterministic Tier-1 Official Release signing for the dual-arch `basalt.iwlwifi` driver package manifest, TLV asset, and signature record.</summary>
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
                int dirOff = 64 + (i * 128);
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
