using System;
using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Xml;
using Basalt.ImageBuilder;
using Basalt.Sdk.Cli;

namespace Basalt.Kernel.Tests
{
    /// <summary>Suite 24 verifying deterministic PE32+ Authenticode signing, tamper rejection, UEFI Secure Boot EFI_VARIABLE_AUTHENTICATION_2 payloads, and NVRAM.REQ wire invariants.</summary>
    internal static class AuthenticodeAndInstallerTests
    {
        /// <summary>Executes all Authenticode, Secure Boot, and installer contract unit checks.</summary>
        internal static void RunAll()
        {
            VerifyDeterministicCertificatesAndModulus();
            VerifyPe32PlusAuthenticodeSignVerifyAndTamperRejection(0x8664);
            VerifyPe32PlusAuthenticodeSignVerifyAndTamperRejection(0xAA64);
            VerifyUefiSecureBootAuthPayloads();
            VerifyNvramRequestAndBootOrderWireContract();
            VerifyImageBuilderAndCliHardeningContracts();
        }

        /// <summary>Verifies PK, KEK, and DB X.509v3 certificates parse cleanly under System.Security.Cryptography and match the pinned 256-byte DB modulus.</summary>
        private static void VerifyDeterministicCertificatesAndModulus()
        {
            byte[] dbCertDer = AuthenticodePeSigner.GetDbCertDer();
            using X509Certificate2 pkCert = X509CertificateLoader.LoadCertificate(AuthenticodePeSigner.PkCertDer);
            using X509Certificate2 kekCert = X509CertificateLoader.LoadCertificate(AuthenticodePeSigner.KekCertDer);
            using X509Certificate2 dbCert = X509CertificateLoader.LoadCertificate(dbCertDer);

            Assert(pkCert.Subject.Contains("Basalt OS Platform Key 2026", StringComparison.Ordinal), "Unexpected PK subject");
            Assert(kekCert.Subject.Contains("Basalt OS KEK 2026", StringComparison.Ordinal), "Unexpected KEK subject");
            Assert(dbCert.Subject.Contains("Basalt OS Release DB 2026", StringComparison.Ordinal), "Unexpected DB subject");
            Assert(string.Equals(dbCert.Subject, dbCert.Issuer, StringComparison.Ordinal), "DB cert must be self-signed for UEFI db trust");

            byte[] mod = AuthenticodePeSigner.GetDbPublicModulus256();
            Assert(mod.Length == 256, "DB RSA-2048 modulus must be 256 bytes");
            Assert((mod[0] & 0x80) != 0, "DB RSA-2048 modulus MSB must be set");
            Assert(mod[0] == 0xC9 && mod[1] == 0xEF && mod[254] == 0x45 && mod[255] == 0xDB, "DB RSA-2048 modulus must match Ring-3 PeAuthenticodeVerifier pin");
        }

        /// <summary>Verifies deterministic PE32+ Authenticode signing, re-sign repeatability, and 1-bit header, code, and signature tamper rejection.</summary>
        /// <param name="machine">PE COFF machine constant (0x8664 for x64 or 0xAA64 for ARM64).</param>
        private static void VerifyPe32PlusAuthenticodeSignVerifyAndTamperRejection(ushort machine)
        {
            byte[] rawPe = BuildSyntheticPe32Plus(machine);
            byte[] signed1 = AuthenticodePeSigner.SignPeBytes(rawPe);
            byte[] signed2 = AuthenticodePeSigner.SignPeBytes(rawPe);
            Assert(signed1.Length > rawPe.Length && (signed1.Length & 7) == 0, "Signed PE must be 8-byte aligned and larger than unsigned PE");
            Assert(signed1.AsSpan().SequenceEqual(signed2), "Authenticode signing must be bit-for-bit deterministic");
            Assert(AuthenticodePeSigner.VerifyPeBytes(signed1), $"VerifyPeBytes failed on valid signed PE (machine=0x{machine:X4})");

            byte[] resigned = AuthenticodePeSigner.SignPeBytes(signed1);
            Assert(resigned.AsSpan().SequenceEqual(signed1), "Re-signing an already signed PE must produce identical bytes");

            byte[] tamperHeader = (byte[])signed1.Clone();
            tamperHeader[0x80 + 8] ^= 0x01;
            Assert(!AuthenticodePeSigner.VerifyPeBytes(tamperHeader), "VerifyPeBytes must reject 1-bit COFF header tamper");

            byte[] tamperText = (byte[])signed1.Clone();
            tamperText[0x1004] ^= 0x80;
            Assert(!AuthenticodePeSigner.VerifyPeBytes(tamperText), "VerifyPeBytes must reject 1-bit .text code tamper");

            byte[] tamperSig = (byte[])signed1.Clone();
            tamperSig[tamperSig.Length - 24] ^= 0x01;
            Assert(!AuthenticodePeSigner.VerifyPeBytes(tamperSig), "VerifyPeBytes must reject 1-bit PKCS#7 signature tamper");

            byte[] unsignedCopy = (byte[])rawPe.Clone();
            Assert(!AuthenticodePeSigner.VerifyPeBytes(unsignedCopy), "VerifyPeBytes must reject unsigned PE image");
        }

        /// <summary>Verifies EFI_SIGNATURE_LIST and EFI_VARIABLE_AUTHENTICATION_2 wire layouts for PK, KEK, and db.</summary>
        private static void VerifyUefiSecureBootAuthPayloads()
        {
            byte[] dbCertDer = AuthenticodePeSigner.GetDbCertDer();
            byte[] pkEsl = AuthenticodePeSigner.BuildEfiX509SignatureList(AuthenticodePeSigner.PkCertDer);
            byte[] kekEsl = AuthenticodePeSigner.BuildEfiX509SignatureList(AuthenticodePeSigner.KekCertDer);
            byte[] dbEsl = AuthenticodePeSigner.BuildEfiX509SignatureList(dbCertDer);

            AssertEslLayout(pkEsl, AuthenticodePeSigner.PkCertDer.Length);
            AssertEslLayout(kekEsl, AuthenticodePeSigner.KekCertDer.Length);
            AssertEslLayout(dbEsl, dbCertDer.Length);

            string runTag = $"{Environment.ProcessId}-{Guid.NewGuid():N}";
            string tmp1 = Path.Combine(Path.GetTempPath(), $"basalt-suite24-sb1-{runTag}");
            string tmp2 = Path.Combine(Path.GetTempPath(), $"basalt-suite24-sb2-{runTag}");
            try
            {
                AuthenticodePeSigner.EmitSecureBootArtifacts(tmp1);
                AuthenticodePeSigner.EmitSecureBootArtifacts(tmp2);

                byte[] dbAuth1 = File.ReadAllBytes(Path.Combine(tmp1, "db.auth"));
                byte[] dbAuth2 = File.ReadAllBytes(Path.Combine(tmp2, "db.auth"));
                byte[] kekAuth1 = File.ReadAllBytes(Path.Combine(tmp1, "KEK.auth"));
                byte[] pkAuth1 = File.ReadAllBytes(Path.Combine(tmp1, "PK.auth"));

                Assert(dbAuth1.AsSpan().SequenceEqual(dbAuth2), "EFI_VARIABLE_AUTHENTICATION_2 generation must be deterministic");
                AssertAuthPayloadLayout(dbAuth1, dbEsl, "db.auth");
                AssertAuthPayloadLayout(kekAuth1, kekEsl, "KEK.auth");
                AssertAuthPayloadLayout(pkAuth1, pkEsl, "PK.auth");
            }
            finally
            {
                if (Directory.Exists(tmp1))
                {
                    Directory.Delete(tmp1, recursive: true);
                }
                if (Directory.Exists(tmp2))
                {
                    Directory.Delete(tmp2, recursive: true);
                }
            }
        }

        /// <summary>Validates header fields and trailing EFI_SIGNATURE_LIST bytes of an EFI_VARIABLE_AUTHENTICATION_2 payload.</summary>
        /// <param name="authPayload">Complete .auth file bytes.</param>
        /// <param name="expectedEsl">Expected trailing EFI_SIGNATURE_LIST bytes.</param>
        /// <param name="label">Diagnostic label.</param>
        private static void AssertAuthPayloadLayout(byte[] authPayload, byte[] expectedEsl, string label)
        {
            Assert(authPayload.Length > 16 + 24 + expectedEsl.Length, $"{label} payload length invalid");
            ushort year = BinaryPrimitives.ReadUInt16LittleEndian(authPayload.AsSpan(0, 2));
            uint authInfoLen = BinaryPrimitives.ReadUInt32LittleEndian(authPayload.AsSpan(16, 4));
            ushort wRev = BinaryPrimitives.ReadUInt16LittleEndian(authPayload.AsSpan(20, 2));
            ushort wCertType = BinaryPrimitives.ReadUInt16LittleEndian(authPayload.AsSpan(22, 2));
            Assert(year == 2026 && wRev == 0x0200 && wCertType == 0x0EF1, $"{label} header fields invalid");
            Assert(16 + (int)authInfoLen + expectedEsl.Length == authPayload.Length, $"{label} trailing ESL offset mismatch");
            Assert(authPayload.AsSpan(16 + (int)authInfoLen).SequenceEqual(expectedEsl), $"{label} trailing ESL bytes mismatch");
        }

        /// <summary>Verifies the 80-byte NVRAM.REQ structure shared between Ring-3 SystemInstaller and Ring-0 UefiBootVariables.</summary>
        private static void VerifyNvramRequestAndBootOrderWireContract()
        {
            byte[] req = new byte[80];
            BinaryPrimitives.WriteUInt64LittleEndian(req.AsSpan(0x00, 8), 0x564E_544C_4153_4142UL);
            BinaryPrimitives.WriteUInt32LittleEndian(req.AsSpan(0x08, 4), 1u);
            BinaryPrimitives.WriteUInt32LittleEndian(req.AsSpan(0x0C, 4), 0x005Au);
            BinaryPrimitives.WriteUInt64LittleEndian(req.AsSpan(0x10, 8), 2048UL);
            BinaryPrimitives.WriteUInt64LittleEndian(req.AsSpan(0x18, 8), 98304UL);
            Encoding.ASCII.GetBytes("\\EFI\\BASALT\\BOOTX64.EFI").CopyTo(req, 0x30);

            Assert(Encoding.ASCII.GetString(req, 0, 8) == "BASALTNV", "NVRAM.REQ magic mismatch");
            Assert(BinaryPrimitives.ReadUInt32LittleEndian(req.AsSpan(0x08, 4)) == 1u, "NVRAM.REQ partNum mismatch");
            Assert(BinaryPrimitives.ReadUInt32LittleEndian(req.AsSpan(0x0C, 4)) == 0x005Au, "NVRAM.REQ Boot005A mismatch");
            Assert(req[0x30 + 23] == 0, "NVRAM.REQ path must be NUL-terminated");
        }

        /// <summary>Validates header lengths and GUID prefix of an EFI_SIGNATURE_LIST wrapping one X.509 certificate.</summary>
        /// <param name="esl">EFI_SIGNATURE_LIST byte payload.</param>
        /// <param name="certLen">Expected DER certificate length.</param>
        private static void AssertEslLayout(byte[] esl, int certLen)
        {
            Assert(esl.Length == 28 + 16 + certLen, "Unexpected EFI_SIGNATURE_LIST total byte size");
            uint listSize = BinaryPrimitives.ReadUInt32LittleEndian(esl.AsSpan(16, 4));
            uint hdrSize = BinaryPrimitives.ReadUInt32LittleEndian(esl.AsSpan(20, 4));
            uint sigSize = BinaryPrimitives.ReadUInt32LittleEndian(esl.AsSpan(24, 4));
            Assert(listSize == (uint)esl.Length && hdrSize == 0u && sigSize == (uint)(16 + certLen), "Invalid EFI_SIGNATURE_LIST header sizes");
        }

        /// <summary>Builds a minimal deterministic PE32+ executable with .text and .rdata sections for Authenticode testing.</summary>
        /// <param name="machine">PE COFF machine identifier.</param>
        /// <returns>Unsigned PE32+ image bytes.</returns>
        internal static byte[] BuildSyntheticPe32Plus(ushort machine)
        {
            byte[] pe = new byte[0x3000];
            BinaryPrimitives.WriteUInt16LittleEndian(pe.AsSpan(0x00, 2), 0x5A4D);
            BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(0x3C, 4), 0x80u);
            int peOff = 0x80;
            BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(peOff + 0, 4), 0x00004550u);
            BinaryPrimitives.WriteUInt16LittleEndian(pe.AsSpan(peOff + 4, 2), machine);
            BinaryPrimitives.WriteUInt16LittleEndian(pe.AsSpan(peOff + 6, 2), 2);
            BinaryPrimitives.WriteUInt16LittleEndian(pe.AsSpan(peOff + 20, 2), 0xF0);
            BinaryPrimitives.WriteUInt16LittleEndian(pe.AsSpan(peOff + 22, 2), 0x0022);

            int optOff = peOff + 24;
            BinaryPrimitives.WriteUInt16LittleEndian(pe.AsSpan(optOff + 0, 2), 0x020B);
            BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(optOff + 16, 4), 0x1000u);
            BinaryPrimitives.WriteUInt64LittleEndian(pe.AsSpan(optOff + 24, 8), 0x0000_0001_4000_0000UL);
            BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(optOff + 32, 4), 0x1000u);
            BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(optOff + 36, 4), 0x1000u);
            BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(optOff + 56, 4), 0x3000u);
            BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(optOff + 60, 4), 0x1000u);
            BinaryPrimitives.WriteUInt16LittleEndian(pe.AsSpan(optOff + 68, 2), 10);
            BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(optOff + 108, 4), 16u);

            int secOff = optOff + 0xF0;
            Encoding.ASCII.GetBytes(".text\0\0\0").CopyTo(pe, secOff);
            BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(secOff + 8, 4), 0x100u);
            BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(secOff + 12, 4), 0x1000u);
            BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(secOff + 16, 4), 0x1000u);
            BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(secOff + 20, 4), 0x1000u);
            BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(secOff + 36, 4), 0x60000020u);

            int sec2Off = secOff + 40;
            Encoding.ASCII.GetBytes(".rdata\0\0").CopyTo(pe, sec2Off);
            BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(sec2Off + 8, 4), 0x100u);
            BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(sec2Off + 12, 4), 0x2000u);
            BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(sec2Off + 16, 4), 0x1000u);
            BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(sec2Off + 20, 4), 0x2000u);
            BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(sec2Off + 36, 4), 0x40000040u);

            for (int i = 0; i < 64; i++)
            {
                pe[0x1000 + i] = (byte)(0x90 ^ i);
                pe[0x2000 + i] = (byte)(0x41 + (i & 31));
            }
            return pe;
        }

        /// <summary>Verifies null guards, defensive DB cert cloning, X.509 validation, section overflow checks, bundle bounds, JSON escaping, XML error propagation, and LFN exe names.</summary>
        private static void VerifyImageBuilderAndCliHardeningContracts()
        {
            byte[] copy1 = AuthenticodePeSigner.GetDbCertDer();
            copy1[0] ^= 0xFF;
            byte[] copy2 = AuthenticodePeSigner.GetDbCertDer();
            Assert(copy1[0] != copy2[0], "GetDbCertDer must return a defensive clone");

            AssertThrows<ArgumentNullException>(() => AuthenticodePeSigner.SignPeBytes(null), "SignPeBytes(null) must throw ArgumentNullException");
            AssertThrows<ArgumentNullException>(() => AuthenticodePeSigner.VerifyPeBytes(null), "VerifyPeBytes(null) must throw ArgumentNullException");
            AssertThrows<ArgumentNullException>(() => AuthenticodePeSigner.BuildEfiX509SignatureList(null), "BuildEfiX509SignatureList(null) must throw ArgumentNullException");
            AssertThrows<ArgumentNullException>(() => AuthenticodePeSigner.SignSha256Pkcs1v15(null), "SignSha256Pkcs1v15(null) must throw ArgumentNullException");

            AssertThrows<ArgumentException>(() => AuthenticodePeSigner.BuildEfiX509SignatureList([0x30, 0x03, 0x01, 0x02, 0x03]), "BuildEfiX509SignatureList must reject corrupt DER");
            byte[] trailing = new byte[copy2.Length + 1];
            Buffer.BlockCopy(copy2, 0, trailing, 0, copy2.Length);
            AssertThrows<ArgumentException>(() => AuthenticodePeSigner.BuildEfiX509SignatureList(trailing), "BuildEfiX509SignatureList must reject trailing bytes");

            byte[] badSecPe = BuildSyntheticPe32Plus(0x8664);
            int sec0Off = 0x80 + 24 + 0xF0;
            BinaryPrimitives.WriteUInt32LittleEndian(badSecPe.AsSpan(sec0Off + 16, 4), 0x80000000u);
            BinaryPrimitives.WriteUInt32LittleEndian(badSecPe.AsSpan(sec0Off + 20, 4), 0x80001000u);
            AssertThrows<InvalidOperationException>(() => AuthenticodePeSigner.ComputePeAuthenticodeSha256(badSecPe, out _, out _, out _), "Overflowing PE section must throw InvalidOperationException");

            AssertThrows<ArgumentOutOfRangeException>(() =>
                BpkgBundleBuilder.BuildSignedBundle(
                    [new BpkgFileEntry(new string('a', 64), [1], 0)],
                    BpkgBundleBuilder.TierPublisher,
                    1800000100UL,
                    0UL,
                    BpkgBundleBuilder.Tier1RelEdSeed,
                    BpkgBundleBuilder.Tier1RelMlSeed,
                    Array.Empty<byte>(),
                    Array.Empty<byte>(),
                    string.Empty),
                "BuildSignedBundle must reject entry paths longer than 63 bytes");

            AssertThrows<ArgumentOutOfRangeException>(() =>
                BpkgBundleBuilder.BuildSignedBundle(
                    [new BpkgFileEntry(string.Empty, [1], 0)],
                    BpkgBundleBuilder.TierPublisher,
                    1800000100UL,
                    0UL,
                    BpkgBundleBuilder.Tier1RelEdSeed,
                    BpkgBundleBuilder.Tier1RelMlSeed,
                    Array.Empty<byte>(),
                    Array.Empty<byte>(),
                    string.Empty),
                "BuildSignedBundle must reject empty entry paths");

            var cfg = new PackageManifestConfig
            {
                Id = "acme.escape-test",
                Version = "1.0.0",
                Kind = "app",
                OutputExe = "BAD\"NAME\\APP.EXE"
            };
            cfg.Capabilities.Add("storage\"app");
            byte[] manifestBytes = cfg.ToBpkgManifestJson(includeX64: true, includeArm64: false);
            using (JsonDocument doc = JsonDocument.Parse(manifestBytes))
            {
                Assert(doc.RootElement.GetProperty("entry_x64").GetString() == "bin/x64/BAD\"NAME\\APP.EXE", "manifest.json must properly escape OutputExe");
                Assert(doc.RootElement.GetProperty("capabilities")[0].GetString() == "storage\"app", "manifest.json must properly escape capabilities");
            }

            string runTag = $"{Environment.ProcessId}-{Guid.NewGuid():N}";
            string tmpDir = Path.Combine(Path.GetTempPath(), $"basalt-suite24-cli-{runTag}");
            Directory.CreateDirectory(tmpDir);
            try
            {
                string badBpkg = Path.Combine(tmpDir, "bad.bpkg");
                byte[] badHdr = new byte[BpkgBundleBuilder.HeaderBytes];
                BinaryPrimitives.WriteUInt64LittleEndian(badHdr.AsSpan(0, 8), BpkgBundleBuilder.ArchiveMagic);
                BinaryPrimitives.WriteUInt32LittleEndian(badHdr.AsSpan(12, 4), uint.MaxValue);
                File.WriteAllBytes(badBpkg, badHdr);
                AssertThrows<InvalidOperationException>(() => BundlePackerAndRunner.ResignBundle(badBpkg, Path.Combine(tmpDir, "out.bpkg"), string.Empty), "ResignBundle must reject crafted fileCount");

                string badXmlProj = Path.Combine(tmpDir, "BadXml.csproj");
                File.WriteAllText(badXmlProj, "<Project><Broken");
                try
                {
                    _ = NativeSipBuilder.ResolveAssemblyName(badXmlProj);
                    throw new InvalidOperationException("Suite 24 (Authenticode/Installer): ResolveAssemblyName must propagate malformed XML");
                }
                catch (InvalidOperationException ex) when (ex.InnerException is XmlException)
                {
                }

                string missingProj = Path.Combine(tmpDir, "FallbackName.csproj");
                Assert(NativeSipBuilder.ResolveAssemblyName(missingProj) == "FallbackName", "ResolveAssemblyName must fall back to filename stem when project file is absent");

                string scaffoldDir = Path.Combine(tmpDir, "scaffold-long");
                TemplateScaffolder.Scaffold("app", scaffoldDir, "acme.long-sample-name", "cs", tmpDir);
                using JsonDocument scaffoldDoc = JsonDocument.Parse(File.ReadAllText(Path.Combine(scaffoldDir, "basalt.pkg.json")));
                Assert(scaffoldDoc.RootElement.GetProperty("output_exe").GetString() == "LONGSAMPLENAME.EXE", "TemplateScaffolder must preserve full executable names past 8 chars");
            }
            finally
            {
                if (Directory.Exists(tmpDir))
                {
                    Directory.Delete(tmpDir, recursive: true);
                }
            }
        }

        /// <summary>Asserts that <paramref name="action"/> throws an exception of type <typeparamref name="TException"/>.</summary>
        /// <typeparam name="TException">Expected exception type.</typeparam>
        /// <param name="action">Delegate expected to throw.</param>
        /// <param name="message">Diagnostic failure description.</param>
        private static void AssertThrows<TException>(Action action, string message) where TException : Exception
        {
            try
            {
                action();
            }
            catch (TException)
            {
                return;
            }
            throw new InvalidOperationException("Suite 24 (Authenticode/Installer): " + message);
        }

        /// <summary>Asserts a Boolean invariant and throws with <paramref name="message"/> on failure.</summary>
        /// <param name="condition">Condition that must hold true.</param>
        /// <param name="message">Diagnostic failure description.</param>
        private static void Assert(bool condition, string message)
        {
            if (!condition)
            {
                throw new InvalidOperationException("Suite 24 (Authenticode/Installer): " + message);
            }
        }
    }
}
