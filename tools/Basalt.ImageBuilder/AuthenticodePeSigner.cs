using System;
using System.Collections.Generic;
using System.Formats.Asn1;
using System.IO;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;

namespace Basalt.ImageBuilder
{
    /// <summary>Deterministic pure-C# PE32+ Authenticode signer and UEFI Secure Boot EFI_VARIABLE_AUTHENTICATION_2 payload generator.</summary>
    public static class AuthenticodePeSigner
    {
        /// <summary>OID for RSA encryption public key algorithm.</summary>
        private const string OidRsaEncryption = "1.2.840.113549.1.1.1";

        /// <summary>OID for RSASSA-PKCS1-v1_5 with SHA-256 signature algorithm.</summary>
        private const string OidSha256WithRsa = "1.2.840.113549.1.1.11";

        /// <summary>OID for SHA-256 digest algorithm.</summary>
        private const string OidSha256 = "2.16.840.1.101.3.4.2.1";

        /// <summary>OID for PKCS#7 raw data content type.</summary>
        private const string OidPkcs7Data = "1.2.840.113549.1.7.1";

        /// <summary>OID for PKCS#7 SignedData content type.</summary>
        private const string OidPkcs7SignedData = "1.2.840.113549.1.7.2";

        /// <summary>OID for PKCS#9 contentType signed attribute.</summary>
        private const string OidAttrContentType = "1.2.840.113549.1.9.3";

        /// <summary>OID for PKCS#9 messageDigest signed attribute.</summary>
        private const string OidAttrMessageDigest = "1.2.840.113549.1.9.4";

        /// <summary>OID for Microsoft Authenticode SPC_INDIRECT_DATA_CONTENT.</summary>
        private const string OidSpcIndirectData = "1.3.6.1.4.1.311.2.1.4";

        /// <summary>OID for Microsoft Authenticode SPC_PE_IMAGE_DATA.</summary>
        private const string OidSpcPeImageData = "1.3.6.1.4.1.311.2.1.15";

        /// <summary>OID for X.500 Common Name attribute.</summary>
        private const string OidCommonName = "2.5.4.3";

        /// <summary>OID for X.509 basicConstraints extension.</summary>
        private const string OidExtBasicConstraints = "2.5.29.19";

        /// <summary>OID for X.509 keyUsage extension.</summary>
        private const string OidExtKeyUsage = "2.5.29.15";

        /// <summary>OID for X.509 extendedKeyUsage extension.</summary>
        private const string OidExtExtendedKeyUsage = "2.5.29.37";

        /// <summary>OID for codeSigning extended key usage.</summary>
        private const string OidEkuCodeSigning = "1.3.6.1.5.5.7.3.3";

        /// <summary>UEFI Global Variable GUID (8BE4DF61-93CA-11D2-AA0D-00E098032B8C).</summary>
        public static readonly Guid EfiGlobalVariableGuid = new Guid("8be4df61-93ca-11d2-aa0d-00e098032b8c");

        /// <summary>UEFI Image Security Database GUID (D719B2CB-3D3A-4596-A3BC-DAD00E67656F).</summary>
        public static readonly Guid EfiImageSecurityDatabaseGuid = new Guid("d719b2cb-3d3a-4596-a3bc-dad00e67656f");

        /// <summary>UEFI X.509 certificate signature list type GUID.</summary>
        public static readonly Guid EfiCertX509Guid = new Guid("a5c059a1-94e4-4aa7-87b5-ab155c2bf072");

        /// <summary>UEFI PKCS#7 WIN_CERTIFICATE_UEFI_GUID type GUID.</summary>
        public static readonly Guid EfiCertTypePkcs7Guid = new Guid("4aafd29d-68df-49ee-8aa9-347d375665a7");

        /// <summary>Basalt OS deterministic Secure Boot signature owner GUID.</summary>
        public static readonly Guid BasaltOwnerGuid = new Guid("42415341-4c54-5342-4f57-4e4552303031");

        /// <summary>Fixed UEFI EFI_VARIABLE_NON_VOLATILE | BS | RT | TIME_BASED_AUTHENTICATED_WRITE_ACCESS attribute mask.</summary>
        public const uint EfiAuthVariableAttributes = 0x00000027u;

        /// <summary>Cached deterministic development Platform Key (PK) RSA-2048 parameters.</summary>
        private static readonly RSAParameters DevPkKey = DeriveDeterministicRsa2048("Basalt-SecureBoot-PK-2026-v1");

        /// <summary>Cached deterministic development Key Exchange Key (KEK) RSA-2048 parameters.</summary>
        private static readonly RSAParameters DevKekKey = DeriveDeterministicRsa2048("Basalt-SecureBoot-KEK-2026-v1");

        /// <summary>Cached deterministic development Release Signature Database (DB) RSA-2048 parameters.</summary>
        private static readonly RSAParameters DevDbKey = DeriveDeterministicRsa2048("Basalt-SecureBoot-DB-2026-v1");

        /// <summary>Cached deterministic development self-signed X.509v3 DER certificate for PK.</summary>
        private static readonly byte[] DevPkCertDer = BuildX509CertDer(
            "Basalt OS Platform Key 2026",
            "Basalt OS Platform Key 2026",
            0x20260001UL,
            DevPkKey,
            DevPkKey,
            isCa: true,
            codeSigning: false);

        /// <summary>Cached deterministic development PK-signed X.509v3 DER certificate for KEK.</summary>
        private static readonly byte[] DevKekCertDer = BuildX509CertDer(
            "Basalt OS Platform Key 2026",
            "Basalt OS KEK 2026",
            0x20260002UL,
            DevKekKey,
            DevPkKey,
            isCa: true,
            codeSigning: false);

        /// <summary>Cached deterministic development self-signed X.509v3 DER certificate for DB signing.</summary>
        private static readonly byte[] DevDbCertDer = BuildX509CertDer(
            "Basalt OS Release DB 2026",
            "Basalt OS Release DB 2026",
            0x20260003UL,
            DevDbKey,
            DevDbKey,
            isCa: false,
            codeSigning: true);

        /// <summary>Active PK RSA-2048 signing key (dev default, overridable by <see cref="ReleaseSigningProvider"/>).</summary>
        private static RSAParameters PkKey = DevPkKey;

        /// <summary>Active KEK RSA-2048 signing key (dev default, overridable by <see cref="ReleaseSigningProvider"/>).</summary>
        private static RSAParameters KekKey = DevKekKey;

        /// <summary>True when external release PK and KEK credentials have been explicitly loaded.</summary>
        private static bool _hasCustomPkKek;

        /// <summary>Immutable snapshot pairing the active DB RSA-2048 signing key with its matching X.509v3 DER certificate.</summary>
        private sealed class DbSigningSnapshot
        {
            /// <summary>Active DB RSA-2048 signing key parameters.</summary>
            internal readonly RSAParameters Key;

            /// <summary>Active DB X.509v3 DER certificate bytes.</summary>
            internal readonly byte[] CertDer;

            /// <summary>Initializes an immutable DB signing credential snapshot.</summary>
            /// <param name="key">RSA-2048 signing key parameters.</param>
            /// <param name="certDer">Matching X.509v3 DER certificate bytes.</param>
            internal DbSigningSnapshot(RSAParameters key, byte[] certDer)
            {
                Key = key;
                CertDer = certDer;
            }
        }

        /// <summary>Immutable snapshot holding the active DB RSA-2048 signing key and DER certificate, swapped atomically.</summary>
        private static DbSigningSnapshot _activeDb = new DbSigningSnapshot(DevDbKey, DevDbCertDer);

        /// <summary>When true, <see cref="SignPeFileInPlace"/> leaves PE32+ outputs deterministically unsigned for external signing.</summary>
        private static bool _unsignedOnly;

        /// <summary>Active self-signed X.509v3 DER certificate for PK.</summary>
        public static byte[] PkCertDer = DevPkCertDer;

        /// <summary>Active PK-signed X.509v3 DER certificate for KEK.</summary>
        public static byte[] KekCertDer = DevKekCertDer;

        /// <summary>Returns a defensive copy of the active DB X.509v3 DER certificate bytes.</summary>
        /// <returns>Cloned DER-encoded X.509v3 certificate bytes.</returns>
        public static byte[] GetDbCertDer()
        {
            return (byte[])Volatile.Read(ref _activeDb).CertDer.Clone();
        }

        /// <summary>Replaces the active DB RSA-2048 signing key and DER certificate with validated external release credentials.</summary>
        /// <param name="dbKey">External 2048-bit RSA private key parameters.</param>
        /// <param name="dbCertDer">Matching X.509v3 DER certificate bytes.</param>
        internal static void SetActiveDbSigningKey(RSAParameters dbKey, byte[] dbCertDer)
        {
            ArgumentNullException.ThrowIfNull(dbCertDer);
            Volatile.Write(ref _activeDb, new DbSigningSnapshot(dbKey, (byte[])dbCertDer.Clone()));
        }

        /// <summary>Replaces the active PK and KEK RSA-2048 signing keys and DER certificates with validated external release credentials.</summary>
        /// <param name="pkKey">External 2048-bit RSA PK private key parameters.</param>
        /// <param name="pkCertDer">Matching self-signed X.509v3 DER certificate for PK.</param>
        /// <param name="kekKey">External 2048-bit RSA KEK private key parameters.</param>
        /// <param name="kekCertDer">Matching PK-signed X.509v3 DER certificate for KEK.</param>
        internal static void SetActivePkKekKeys(RSAParameters pkKey, byte[] pkCertDer, RSAParameters kekKey, byte[] kekCertDer)
        {
            PkKey = pkKey;
            PkCertDer = (byte[])pkCertDer.Clone();
            KekKey = kekKey;
            KekCertDer = (byte[])kekCertDer.Clone();
            _hasCustomPkKek = true;
        }

        /// <summary>Enables or disables unsigned-only PE output mode.</summary>
        /// <param name="unsignedOnly">True to skip in-place Authenticode signing.</param>
        internal static void SetUnsignedOnly(bool unsignedOnly)
        {
            _unsignedOnly = unsignedOnly;
        }

        /// <summary>Restores the deterministic development PK, KEK, and DB keys and certificates.</summary>
        internal static void ResetToDevSigning()
        {
            PkKey = DevPkKey;
            PkCertDer = DevPkCertDer;
            KekKey = DevKekKey;
            KekCertDer = DevKekCertDer;
            _hasCustomPkKek = false;
            Volatile.Write(ref _activeDb, new DbSigningSnapshot(DevDbKey, DevDbCertDer));
            _unsignedOnly = false;
        }

        /// <summary>Returns a copy of the 256-byte big-endian RSA-2048 public modulus N for the deterministic development PK key.</summary>
        /// <returns>256-byte big-endian modulus array.</returns>
        public static byte[] GetDevPkPublicModulus256() => NormalizeModulus256(DevPkKey.Modulus ?? throw new InvalidOperationException("Missing development PK RSA modulus"));

        /// <summary>Returns a copy of the 256-byte big-endian RSA-2048 public modulus N for the deterministic development KEK key.</summary>
        /// <returns>256-byte big-endian modulus array.</returns>
        public static byte[] GetDevKekPublicModulus256() => NormalizeModulus256(DevKekKey.Modulus ?? throw new InvalidOperationException("Missing development KEK RSA modulus"));

        /// <summary>Returns a copy of the 256-byte big-endian RSA-2048 public modulus N for the deterministic development DB key.</summary>
        /// <returns>256-byte big-endian modulus array.</returns>
        public static byte[] GetDevDbPublicModulus256() => NormalizeModulus256(DevDbKey.Modulus ?? throw new InvalidOperationException("Missing development DB RSA modulus"));

        /// <summary>Returns a copy of the 256-byte big-endian RSA-2048 public modulus N for the active Basalt OS DB key.</summary>
        /// <returns>256-byte big-endian modulus array.</returns>
        public static byte[] GetDbPublicModulus256() => NormalizeModulus256(Volatile.Read(ref _activeDb).Key.Modulus ?? throw new InvalidOperationException("Missing DB RSA modulus"));

        /// <summary>Normalizes a big-endian RSA modulus into a zero-left-padded 256-byte array.</summary>
        /// <param name="src">Raw RSA modulus bytes.</param>
        /// <returns>256-byte big-endian modulus array.</returns>
        private static byte[] NormalizeModulus256(byte[] src)
        {
            if (src.Length > 256)
            {
                throw new InvalidOperationException("RSA modulus exceeds 256 bytes");
            }
            byte[] copy = new byte[256];
            Buffer.BlockCopy(src, 0, copy, 256 - src.Length, src.Length);
            return copy;
        }

        /// <summary>Builds a DER-encoded X.509v3 certificate for external release key generation.</summary>
        /// <param name="issuerCn">Issuer Common Name string.</param>
        /// <param name="subjectCn">Subject Common Name string.</param>
        /// <param name="serial">Positive 64-bit certificate serial number.</param>
        /// <param name="subjectKey">Subject RSA-2048 public key parameters.</param>
        /// <param name="issuerKey">Issuer RSA-2048 private key parameters.</param>
        /// <param name="isCa">True to set basicConstraints CA=true and keyCertSign.</param>
        /// <param name="codeSigning">True to include extendedKeyUsage codeSigning.</param>
        /// <returns>DER-encoded X.509v3 certificate bytes.</returns>
        internal static byte[] BuildReleaseX509CertDer(
            string issuerCn,
            string subjectCn,
            ulong serial,
            RSAParameters subjectKey,
            RSAParameters issuerKey,
            bool isCa,
            bool codeSigning) => BuildX509CertDer(issuerCn, subjectCn, serial, subjectKey, issuerKey, isCa, codeSigning);

        /// <summary>Extracts the raw DER-encoded `issuer` and `serialNumber` TLV values from an X.509v3 certificate.</summary>
        /// <param name="certDer">DER-encoded X.509v3 certificate bytes.</param>
        /// <param name="issuerDer">Receives the DER-encoded issuer `Name` sequence.</param>
        /// <param name="serialDer">Receives the DER-encoded `CertificateSerialNumber` integer.</param>
        private static void ExtractIssuerAndSerialDer(byte[] certDer, out byte[] issuerDer, out byte[] serialDer)
        {
            AsnReader outer = new AsnReader(certDer, AsnEncodingRules.DER);
            AsnReader cert = outer.ReadSequence();
            AsnReader tbs = cert.ReadSequence();
            if (tbs.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
            {
                tbs.ReadEncodedValue();
            }
            serialDer = tbs.ReadEncodedValue().ToArray();
            tbs.ReadSequence();
            issuerDer = tbs.ReadEncodedValue().ToArray();
        }

        /// <summary>Signs raw bytes using RSASSA-PKCS1-v1_5 with SHA-256 and the active DB signing key.</summary>
        /// <param name="data">Exact payload bytes to sign.</param>
        /// <returns>256-byte RSA-2048 signature.</returns>
        public static byte[] SignSha256Pkcs1v15(byte[] data)
        {
            ArgumentNullException.ThrowIfNull(data);
            if (_unsignedOnly)
            {
                throw new InvalidOperationException("Cannot sign payload while --unsigned-only mode is active");
            }
            DbSigningSnapshot active = Volatile.Read(ref _activeDb);
            using RSA rsa = RSA.Create(active.Key);
            return rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        }

        /// <summary>Signs a PE32+ executable file on disk in place with a deterministic Authenticode SHA-256 signature unless unsigned-only mode is active.</summary>
        /// <param name="pePath">Absolute path to the PE32+ image to sign.</param>
        public static void SignPeFileInPlace(string pePath)
        {
            ArgumentNullException.ThrowIfNull(pePath);
            if (_unsignedOnly)
            {
                return;
            }
            byte[] raw = File.ReadAllBytes(pePath);
            byte[] signed = SignPeBytes(raw);
            File.WriteAllBytes(pePath, signed);
        }

        /// <summary>Appends a deterministic Authenticode PKCS#7 WIN_CERTIFICATE signature and updates PE CheckSum on a PE32+ image.</summary>
        /// <param name="peBytes">Unsigned PE32+ image bytes.</param>
        /// <returns>Signed PE32+ image bytes with 8-byte-aligned WIN_CERTIFICATE and updated PE CheckSum.</returns>
        public static byte[] SignPeBytes(byte[] peBytes)
        {
            ArgumentNullException.ThrowIfNull(peBytes);
            byte[] digest = ComputePeAuthenticodeSha256(peBytes, out int peOff, out int optOff, out int unsignedLen);
            byte[] pkcs7 = BuildAuthenticodePkcs7(digest);

            int padUnsigned = (8 - (unsignedLen & 7)) & 7;
            int certFileOff = unsignedLen + padUnsigned;
            int rawWinCertLen = 8 + pkcs7.Length;
            int paddedWinCertLen = (rawWinCertLen + 7) & ~7;

            byte[] output = new byte[certFileOff + paddedWinCertLen];
            Buffer.BlockCopy(peBytes, 0, output, 0, unsignedLen);

            int secDirOff = optOff + 112 + (4 * 8);
            WriteU32Le(output, secDirOff, (uint)certFileOff);
            WriteU32Le(output, secDirOff + 4, (uint)paddedWinCertLen);

            WriteU32Le(output, certFileOff, (uint)paddedWinCertLen);
            WriteU16Le(output, certFileOff + 4, 0x0200);
            WriteU16Le(output, certFileOff + 6, 0x0002);
            Buffer.BlockCopy(pkcs7, 0, output, certFileOff + 8, pkcs7.Length);

            uint checksum = ComputePeChecksum(output, optOff + 64);
            WriteU32Le(output, optOff + 64, checksum);
            _ = peOff;
            return output;
        }

        /// <summary>Verifies an Authenticode-signed PE32+ byte image against the deterministic Basalt OS Release DB key.</summary>
        /// <param name="signedPeBytes">Signed PE32+ image bytes.</param>
        /// <returns>True when Authenticode PE SHA-256 digest and PKCS#7 RSA-2048 signature are valid.</returns>
        public static bool VerifyPeBytes(byte[] signedPeBytes)
        {
            ArgumentNullException.ThrowIfNull(signedPeBytes);
            DbSigningSnapshot activeDb = Volatile.Read(ref _activeDb);
            if (signedPeBytes.Length < 256 || BitConverter.ToUInt16(signedPeBytes, 0) != 0x5A4D)
            {
                return false;
            }
            int peOff = BitConverter.ToInt32(signedPeBytes, 0x3C);
            if (peOff < 0 || (ulong)peOff + 264UL > (ulong)signedPeBytes.Length || BitConverter.ToUInt32(signedPeBytes, peOff) != 0x00004550u)
            {
                return false;
            }
            int optOff = peOff + 24;
            if (BitConverter.ToUInt16(signedPeBytes, optOff) != 0x020B)
            {
                return false;
            }
            uint numDirs = BitConverter.ToUInt32(signedPeBytes, optOff + 108);
            if (numDirs <= 4)
            {
                return false;
            }
            ulong certOffU = BitConverter.ToUInt32(signedPeBytes, optOff + 144);
            ulong certSizeU = BitConverter.ToUInt32(signedPeBytes, optOff + 148);
            if (certOffU < (ulong)(optOff + 152) || certSizeU < 16UL || certOffU + certSizeU > (ulong)signedPeBytes.Length)
            {
                return false;
            }
            int certOff = (int)certOffU;
            int certSize = (int)certSizeU;
            uint winLen = BitConverter.ToUInt32(signedPeBytes, certOff);
            ushort rev = BitConverter.ToUInt16(signedPeBytes, certOff + 4);
            ushort typ = BitConverter.ToUInt16(signedPeBytes, certOff + 6);
            if (rev != 0x0200 || typ != 0x0002 || winLen > (uint)certSize || winLen < 16)
            {
                return false;
            }

            byte[] expectedDigest = ComputePeAuthenticodeSha256(signedPeBytes, out _, out _, out _);
            ReadOnlyMemory<byte> pkcs7Mem = signedPeBytes.AsMemory(certOff + 8, (int)winLen - 8);

            try
            {
                AsnReader outer = new AsnReader(pkcs7Mem, AsnEncodingRules.DER);
                int outerLen = outer.PeekEncodedValue().Length;
                int trailingPad = pkcs7Mem.Length - outerLen;
                if (trailingPad < 0 || trailingPad >= 8)
                {
                    return false;
                }
                for (int p = outerLen; p < pkcs7Mem.Length; p++)
                {
                    if (pkcs7Mem.Span[p] != 0)
                    {
                        return false;
                    }
                }
                AsnReader ci = outer.ReadSequence();
                if (ci.ReadObjectIdentifier() != OidPkcs7SignedData)
                {
                    return false;
                }
                AsnReader sdWrap = ci.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true));
                if (ci.HasData)
                {
                    return false;
                }
                AsnReader sd = sdWrap.ReadSequence();
                if (sdWrap.HasData || !sd.TryReadInt32(out int sdVer) || sdVer != 1)
                {
                    return false;
                }
                AsnReader digestAlgs = sd.ReadSetOf();
                if (!ReadAndVerifyAlgId(digestAlgs, OidSha256) || digestAlgs.HasData)
                {
                    return false;
                }
                AsnReader encap = sd.ReadSequence();
                if (encap.ReadObjectIdentifier() != OidSpcIndirectData)
                {
                    return false;
                }
                AsnReader spcWrap = encap.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true));
                if (encap.HasData)
                {
                    return false;
                }
                ReadOnlyMemory<byte> spcContentValue = spcWrap.PeekContentBytes();
                AsnReader spc = spcWrap.ReadSequence();
                if (spcWrap.HasData)
                {
                    return false;
                }
                AsnReader spcData = spc.ReadSequence();
                if (spcData.ReadObjectIdentifier() != OidSpcPeImageData)
                {
                    return false;
                }
                AsnReader digestInfo = spc.ReadSequence();
                if (spc.HasData || !ReadAndVerifyAlgId(digestInfo, OidSha256))
                {
                    return false;
                }
                byte[] embeddedDigest = digestInfo.ReadOctetString();
                if (digestInfo.HasData || !CryptographicOperations.FixedTimeEquals(expectedDigest, embeddedDigest))
                {
                    return false;
                }

                if (sd.HasData && sd.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0)))
                {
                    AsnReader certWrap = sd.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true));
                    ReadOnlyMemory<byte> certBytes = certWrap.ReadEncodedValue();
                    if (certWrap.HasData || !certBytes.Span.SequenceEqual(activeDb.CertDer))
                    {
                        return false;
                    }
                }
                AsnReader signerInfos = sd.ReadSetOf();
                if (sd.HasData)
                {
                    return false;
                }
                AsnReader si = signerInfos.ReadSequence();
                if (signerInfos.HasData || !si.TryReadInt32(out int siVer) || siVer != 1)
                {
                    return false;
                }
                ExtractIssuerAndSerialDer(Volatile.Read(ref _activeDb).CertDer, out byte[] expectedIssuerDer, out byte[] expectedSerialDer);
                AsnReader issuerAndSerial = si.ReadSequence();
                ReadOnlyMemory<byte> actualIssuerDer = issuerAndSerial.ReadEncodedValue();
                ReadOnlyMemory<byte> actualSerialDer = issuerAndSerial.ReadEncodedValue();
                if (!actualIssuerDer.Span.SequenceEqual(expectedIssuerDer) ||
                    !actualSerialDer.Span.SequenceEqual(expectedSerialDer) ||
                    issuerAndSerial.HasData)
                {
                    return false;
                }
                if (!ReadAndVerifyAlgId(si, OidSha256))
                {
                    return false;
                }
                ReadOnlyMemory<byte> authAttrEncoded = si.PeekEncodedValue();
                AsnReader authAttrSet = si.ReadSetOf(new Asn1Tag(TagClass.ContextSpecific, 0));
                byte[] expectedContentHash = SHA256.HashData(spcContentValue.Span);
                bool foundDigestAttr = false;
                while (authAttrSet.HasData)
                {
                    AsnReader attr = authAttrSet.ReadSequence();
                    string oid = attr.ReadObjectIdentifier();
                    AsnReader vals = attr.ReadSetOf();
                    if (attr.HasData)
                    {
                        return false;
                    }
                    if (oid == OidAttrMessageDigest)
                    {
                        if (foundDigestAttr)
                        {
                            return false;
                        }
                        byte[] md = vals.ReadOctetString();
                        if (vals.HasData || !CryptographicOperations.FixedTimeEquals(expectedContentHash, md))
                        {
                            return false;
                        }
                        foundDigestAttr = true;
                    }
                }
                if (!foundDigestAttr)
                {
                    return false;
                }

                if (!ReadAndVerifyAlgId(si, OidRsaEncryption))
                {
                    return false;
                }
                byte[] sigBytes = si.ReadOctetString();
                if (si.HasData)
                {
                    return false;
                }
                byte[] setToVerify = authAttrEncoded.ToArray();
                setToVerify[0] = 0x31;

                using RSA rsa = RSA.Create(activeDb.Key);
                return rsa.VerifyData(setToVerify, sigBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            }
            catch (AsnContentException)
            {
                return false;
            }
        }

        /// <summary>Reads an ASN.1 AlgorithmIdentifier sequence and verifies its OID equals <paramref name="expectedOid"/> with a canonical NULL parameter.</summary>
        /// <param name="parent">Parent ASN.1 reader positioned at the AlgorithmIdentifier sequence.</param>
        /// <param name="expectedOid">Required algorithm object identifier string.</param>
        /// <returns>True when the AlgorithmIdentifier matches <paramref name="expectedOid"/> with a NULL parameter and no trailing data.</returns>
        private static bool ReadAndVerifyAlgId(AsnReader parent, string expectedOid)
        {
            AsnReader alg = parent.ReadSequence();
            if (alg.ReadObjectIdentifier() != expectedOid)
            {
                return false;
            }
            alg.ReadNull();
            return !alg.HasData;
        }

        /// <summary>Computes the Microsoft PE32+ Authenticode SHA-256 digest over <paramref name="peBytes"/>.</summary>
        /// <param name="peBytes">Unsigned or already-signed PE32+ image bytes.</param>
        /// <param name="peOffset">Receives the PE header offset.</param>
        /// <param name="optOffset">Receives the OptionalHeader offset.</param>
        /// <param name="unsignedLen">Receives the unsigned byte length excluding any trailing Certificate Table.</param>
        /// <returns>32-byte Authenticode SHA-256 digest.</returns>
        public static byte[] ComputePeAuthenticodeSha256(
            byte[] peBytes,
            out int peOffset,
            out int optOffset,
            out int unsignedLen)
        {
            ArgumentNullException.ThrowIfNull(peBytes);
            if (peBytes.Length < 256 || BitConverter.ToUInt16(peBytes, 0) != 0x5A4D)
            {
                throw new InvalidOperationException("Not a valid MZ/PE32+ image");
            }
            peOffset = BitConverter.ToInt32(peBytes, 0x3C);
            if (peOffset < 0 || (ulong)peOffset + 264UL > (ulong)peBytes.Length || BitConverter.ToUInt32(peBytes, peOffset) != 0x00004550u)
            {
                throw new InvalidOperationException("Invalid PE signature");
            }
            ushort sectionCount = BitConverter.ToUInt16(peBytes, peOffset + 6);
            ushort optSize = BitConverter.ToUInt16(peBytes, peOffset + 20);
            optOffset = peOffset + 24;
            if (BitConverter.ToUInt16(peBytes, optOffset) != 0x020B || optSize < 152)
            {
                throw new InvalidOperationException("Unsupported PE32+ OptionalHeader");
            }

            int checksumOff = optOffset + 64;
            ulong sizeOfHeadersU = BitConverter.ToUInt32(peBytes, optOffset + 60);
            int secDirOff = optOffset + 144;
            if (sizeOfHeadersU < (ulong)(secDirOff + 8) || sizeOfHeadersU > (ulong)peBytes.Length)
            {
                throw new InvalidOperationException("Invalid PE SizeOfHeaders");
            }
            int sizeOfHeaders = (int)sizeOfHeadersU;
            ulong existingCertOffU = BitConverter.ToUInt32(peBytes, secDirOff);
            ulong existingCertSizeU = BitConverter.ToUInt32(peBytes, secDirOff + 4);
            unsignedLen = (existingCertOffU > 0UL && existingCertSizeU > 0UL && existingCertOffU + existingCertSizeU <= (ulong)peBytes.Length)
                ? (int)existingCertOffU
                : peBytes.Length;
            if (sizeOfHeaders > unsignedLen)
            {
                throw new InvalidOperationException("PE SizeOfHeaders exceeds unsigned image length");
            }

            using IncrementalHash sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            sha.AppendData(peBytes, 0, checksumOff);
            sha.AppendData(peBytes, checksumOff + 4, secDirOff - (checksumOff + 4));
            sha.AppendData(peBytes, secDirOff + 8, sizeOfHeaders - (secDirOff + 8));

            ulong secTableOffU = (ulong)optOffset + optSize;
            if (secTableOffU + ((ulong)sectionCount * 40UL) > (ulong)peBytes.Length)
            {
                throw new InvalidOperationException("PE section table extends past image end");
            }
            int secTableOff = (int)secTableOffU;
            var sections = new List<(ulong RawPtr, ulong RawSize)>(sectionCount);
            for (int i = 0; i < sectionCount; i++)
            {
                int sh = secTableOff + (i * 40);
                ulong rawSize = BitConverter.ToUInt32(peBytes, sh + 16);
                ulong rawPtr = BitConverter.ToUInt32(peBytes, sh + 20);
                if (rawSize > 0UL)
                {
                    sections.Add((rawPtr, rawSize));
                }
            }
            sections.Sort((a, b) => a.RawPtr.CompareTo(b.RawPtr));

            ulong sumOfBytesHashed = (ulong)sizeOfHeaders;
            foreach ((ulong rawPtr, ulong rawSize) in sections)
            {
                if (rawPtr + rawSize > (ulong)unsignedLen)
                {
                    throw new InvalidOperationException("PE section extends past image end");
                }
                sha.AppendData(peBytes, (int)rawPtr, (int)rawSize);
                sumOfBytesHashed += rawSize;
            }

            if ((ulong)unsignedLen > sumOfBytesHashed)
            {
                sha.AppendData(peBytes, (int)sumOfBytesHashed, unsignedLen - (int)sumOfBytesHashed);
            }
            return sha.GetHashAndReset();
        }

        /// <summary>Builds a UEFI EFI_SIGNATURE_LIST wrapping one X.509v3 DER certificate.</summary>
        /// <param name="certDer">DER-encoded X.509v3 certificate bytes.</param>
        /// <returns>Complete EFI_SIGNATURE_LIST byte payload.</returns>
        public static byte[] BuildEfiX509SignatureList(byte[] certDer)
        {
            ArgumentNullException.ThrowIfNull(certDer);
            try
            {
                using X509Certificate2 parsed = X509CertificateLoader.LoadCertificate(certDer);
                if (parsed.Version != 3 || parsed.RawData.Length != certDer.Length)
                {
                    throw new ArgumentException("Certificate must be an exact DER-encoded X.509v3 certificate", nameof(certDer));
                }
            }
            catch (CryptographicException ex)
            {
                throw new ArgumentException("Invalid DER-encoded X.509v3 certificate", nameof(certDer), ex);
            }
            int sigSize = 16 + certDer.Length;
            int listSize = 28 + sigSize;
            byte[] esl = new byte[listSize];
            Buffer.BlockCopy(EfiCertX509Guid.ToByteArray(), 0, esl, 0, 16);
            WriteU32Le(esl, 16, (uint)listSize);
            WriteU32Le(esl, 20, 0u);
            WriteU32Le(esl, 24, (uint)sigSize);
            Buffer.BlockCopy(BasaltOwnerGuid.ToByteArray(), 0, esl, 28, 16);
            Buffer.BlockCopy(certDer, 0, esl, 44, certDer.Length);
            return esl;
        }

        /// <summary>Builds a UEFI EFI_VARIABLE_AUTHENTICATION_2 payload authorizing SetVariable for PK, KEK, or db.</summary>
        /// <param name="variableName">UEFI variable name ("PK", "KEK", or "db").</param>
        /// <param name="vendorGuid">UEFI variable vendor GUID.</param>
        /// <param name="eslPayload">EFI_SIGNATURE_LIST payload bytes.</param>
        /// <param name="signerKey">RSA-2048 private key authorizing the update (PK for PK/KEK, KEK for db).</param>
        /// <param name="signerCertDer">DER X.509v3 certificate corresponding to <paramref name="signerKey"/>.</param>
        /// <param name="signerIssuerCn">Issuer Common Name of <paramref name="signerCertDer"/>.</param>
        /// <param name="signerSerial">Serial number of <paramref name="signerCertDer"/>.</param>
        /// <returns>Complete EFI_VARIABLE_AUTHENTICATION_2 + ESL payload ready for RuntimeServices->SetVariable.</returns>
        public static byte[] BuildAuthenticatedVariablePayload(
            string variableName,
            Guid vendorGuid,
            byte[] eslPayload,
            RSAParameters signerKey,
            byte[] signerCertDer,
            string signerIssuerCn,
            ulong signerSerial)
        {
            ArgumentNullException.ThrowIfNull(variableName);
            ArgumentNullException.ThrowIfNull(eslPayload);
            ArgumentNullException.ThrowIfNull(signerCertDer);
            ArgumentNullException.ThrowIfNull(signerIssuerCn);
            byte[] efiTime = new byte[16];
            WriteU16Le(efiTime, 0, 2026);
            efiTime[2] = 1;
            efiTime[3] = 1;

            byte[] varNameUtf16 = Encoding.Unicode.GetBytes(variableName);
            byte[] vendorBytes = vendorGuid.ToByteArray();
            byte[] attrBytes = BitConverter.GetBytes(EfiAuthVariableAttributes);

            byte[] toSign = new byte[varNameUtf16.Length + 16 + 4 + 16 + eslPayload.Length];
            int pos = 0;
            Buffer.BlockCopy(varNameUtf16, 0, toSign, pos, varNameUtf16.Length);
            pos += varNameUtf16.Length;
            Buffer.BlockCopy(vendorBytes, 0, toSign, pos, 16);
            pos += 16;
            Buffer.BlockCopy(attrBytes, 0, toSign, pos, 4);
            pos += 4;
            Buffer.BlockCopy(efiTime, 0, toSign, pos, 16);
            pos += 16;
            Buffer.BlockCopy(eslPayload, 0, toSign, pos, eslPayload.Length);

            byte[] pkcs7 = BuildDetachedAuthVarPkcs7(toSign, signerKey, signerCertDer);
            int winCertLen = 24 + pkcs7.Length;
            byte[] result = new byte[16 + winCertLen + eslPayload.Length];
            Buffer.BlockCopy(efiTime, 0, result, 0, 16);
            WriteU32Le(result, 16, (uint)winCertLen);
            WriteU16Le(result, 20, 0x0200);
            WriteU16Le(result, 22, 0x0EF1);
            Buffer.BlockCopy(EfiCertTypePkcs7Guid.ToByteArray(), 0, result, 24, 16);
            Buffer.BlockCopy(pkcs7, 0, result, 40, pkcs7.Length);
            Buffer.BlockCopy(eslPayload, 0, result, 16 + winCertLen, eslPayload.Length);
            return result;
        }

        /// <summary>Writes PK, KEK, and db certificates, ESL files, and .auth EFI_VARIABLE_AUTHENTICATION_2 files into <paramref name="secBootDir"/>.</summary>
        /// <param name="secBootDir">Output directory (e.g. artifacts/secboot).</param>
        public static void EmitSecureBootArtifacts(string secBootDir)
        {
            ArgumentNullException.ThrowIfNull(secBootDir);
            byte[] activeDbCert = Volatile.Read(ref _activeDb).CertDer;
            Directory.CreateDirectory(secBootDir);
            byte[] dbEsl = BuildEfiX509SignatureList(activeDbCert);
            File.WriteAllBytes(Path.Combine(secBootDir, "db.cer"), activeDbCert);
            File.WriteAllBytes(Path.Combine(secBootDir, "db.esl"), dbEsl);

            if (ReleaseSigningProvider.IsReleaseModeActive && !_hasCustomPkKek)
            {
                string[] stale = ["PK.cer", "KEK.cer", "PK.esl", "KEK.esl", "PK.auth", "KEK.auth", "db.auth"];
                foreach (string name in stale)
                {
                    string path = Path.Combine(secBootDir, name);
                    if (File.Exists(path))
                    {
                        File.Delete(path);
                    }
                }
                return;
            }

            byte[] pkEsl = BuildEfiX509SignatureList(PkCertDer);
            byte[] kekEsl = BuildEfiX509SignatureList(KekCertDer);

            byte[] pkAuth = BuildAuthenticatedVariablePayload("PK", EfiGlobalVariableGuid, pkEsl, PkKey, PkCertDer, string.Empty, 0UL);
            byte[] kekAuth = BuildAuthenticatedVariablePayload("KEK", EfiGlobalVariableGuid, kekEsl, PkKey, PkCertDer, string.Empty, 0UL);
            byte[] dbAuth = BuildAuthenticatedVariablePayload("db", EfiImageSecurityDatabaseGuid, dbEsl, KekKey, KekCertDer, string.Empty, 0UL);

            File.WriteAllBytes(Path.Combine(secBootDir, "PK.cer"), PkCertDer);
            File.WriteAllBytes(Path.Combine(secBootDir, "KEK.cer"), KekCertDer);
            File.WriteAllBytes(Path.Combine(secBootDir, "PK.esl"), pkEsl);
            File.WriteAllBytes(Path.Combine(secBootDir, "KEK.esl"), kekEsl);
            File.WriteAllBytes(Path.Combine(secBootDir, "PK.auth"), pkAuth);
            File.WriteAllBytes(Path.Combine(secBootDir, "KEK.auth"), kekAuth);
            File.WriteAllBytes(Path.Combine(secBootDir, "db.auth"), dbAuth);
        }

        /// <summary>Builds a detached PKCS#7 SignedData structure without authenticatedAttributes for UEFI EFI_VARIABLE_AUTHENTICATION_2.</summary>
        /// <param name="signedBytes">Concatenated variable authentication input bytes.</param>
        /// <param name="signerKey">Authorizing RSA-2048 key parameters.</param>
        /// <param name="signerCertDer">DER X.509v3 certificate of the authorizing signer.</param>
        /// <returns>DER-encoded PKCS#7 ContentInfo wrapping SignedData.</returns>
        private static byte[] BuildDetachedAuthVarPkcs7(
            byte[] signedBytes,
            RSAParameters signerKey,
            byte[] signerCertDer)
        {
            ExtractIssuerAndSerialDer(signerCertDer, out byte[] issuerDer, out byte[] serialDer);
            byte[] signature;
            using (RSA rsa = RSA.Create(signerKey))
            {
                signature = rsa.SignData(signedBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            }

            AsnWriter w = new AsnWriter(AsnEncodingRules.DER);
            using (w.PushSequence())
            {
                w.WriteObjectIdentifier(OidPkcs7SignedData);
                using (w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
                using (w.PushSequence())
                {
                    w.WriteInteger(1);
                    using (w.PushSetOf())
                    {
                        WriteAlgId(w, OidSha256);
                    }
                    using (w.PushSequence())
                    {
                        w.WriteObjectIdentifier(OidPkcs7Data);
                    }
                    using (w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
                    {
                        w.WriteEncodedValue(signerCertDer);
                    }
                    using (w.PushSetOf())
                    using (w.PushSequence())
                    {
                        w.WriteInteger(1);
                        using (w.PushSequence())
                        {
                            w.WriteEncodedValue(issuerDer);
                            w.WriteEncodedValue(serialDer);
                        }
                        WriteAlgId(w, OidSha256);
                        WriteAlgId(w, OidRsaEncryption);
                        w.WriteOctetString(signature);
                    }
                }
            }
            return w.Encode();
        }

        /// <summary>Builds a DER-encoded Authenticode PKCS#7 SignedData structure signing <paramref name="peSha256"/> with the Basalt OS Release DB key.</summary>
        /// <param name="peSha256">32-byte Microsoft PE32+ Authenticode SHA-256 digest.</param>
        /// <returns>DER-encoded PKCS#7 ContentInfo wrapping SignedData.</returns>
        private static byte[] BuildAuthenticodePkcs7(byte[] peSha256)
        {
            AsnWriter spcWriter = new AsnWriter(AsnEncodingRules.DER);
            using (spcWriter.PushSequence())
            {
                using (spcWriter.PushSequence())
                {
                    spcWriter.WriteObjectIdentifier(OidSpcPeImageData);
                    using (spcWriter.PushSequence())
                    {
                        spcWriter.WriteBitString(ReadOnlySpan<byte>.Empty, 0);
                        using (spcWriter.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
                        using (spcWriter.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 2, true)))
                        {
                            spcWriter.WriteOctetString(ReadOnlySpan<byte>.Empty, new Asn1Tag(TagClass.ContextSpecific, 0));
                        }
                    }
                }
                using (spcWriter.PushSequence())
                {
                    WriteAlgId(spcWriter, OidSha256);
                    spcWriter.WriteOctetString(peSha256);
                }
            }
            byte[] spcContentDer = spcWriter.Encode();
            AsnReader spcExtract = new AsnReader(spcContentDer, AsnEncodingRules.DER);
            byte[] spcContentHash = SHA256.HashData(spcExtract.PeekContentBytes().Span);

            byte[] attr1 = EncodeAttribute(OidAttrContentType, writer => writer.WriteObjectIdentifier(OidSpcIndirectData));
            byte[] attr2 = EncodeAttribute(OidAttrMessageDigest, writer => writer.WriteOctetString(spcContentHash));

            AsnWriter authAttrSetWriter = new AsnWriter(AsnEncodingRules.DER);
            using (authAttrSetWriter.PushSetOf())
            {
                if (CompareDerBytes(attr1, attr2) <= 0)
                {
                    authAttrSetWriter.WriteEncodedValue(attr1);
                    authAttrSetWriter.WriteEncodedValue(attr2);
                }
                else
                {
                    authAttrSetWriter.WriteEncodedValue(attr2);
                    authAttrSetWriter.WriteEncodedValue(attr1);
                }
            }
            byte[] authAttrSetDer = authAttrSetWriter.Encode();

            DbSigningSnapshot activeDb = Volatile.Read(ref _activeDb);
            byte[] sigBytes;
            using (RSA rsa = RSA.Create(activeDb.Key))
            {
                sigBytes = rsa.SignData(authAttrSetDer, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            }

            byte[] authAttrImplicit = (byte[])authAttrSetDer.Clone();
            authAttrImplicit[0] = 0xA0;

            AsnWriter w = new AsnWriter(AsnEncodingRules.DER);
            using (w.PushSequence())
            {
                w.WriteObjectIdentifier(OidPkcs7SignedData);
                using (w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
                using (w.PushSequence())
                {
                    w.WriteInteger(1);
                    using (w.PushSetOf())
                    {
                        WriteAlgId(w, OidSha256);
                    }
                    using (w.PushSequence())
                    {
                        w.WriteObjectIdentifier(OidSpcIndirectData);
                        using (w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
                        {
                            w.WriteEncodedValue(spcContentDer);
                        }
                    }
                    using (w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
                    {
                        w.WriteEncodedValue(activeDb.CertDer);
                    }
                    using (w.PushSetOf())
                    using (w.PushSequence())
                    {
                        w.WriteInteger(1);
                        ExtractIssuerAndSerialDer(activeDb.CertDer, out byte[] issuerDer, out byte[] serialDer);
                        using (w.PushSequence())
                        {
                            w.WriteEncodedValue(issuerDer);
                            w.WriteEncodedValue(serialDer);
                        }
                        WriteAlgId(w, OidSha256);
                        w.WriteEncodedValue(authAttrImplicit);
                        WriteAlgId(w, OidRsaEncryption);
                        w.WriteOctetString(sigBytes);
                    }
                }
            }
            return w.Encode();
        }

        /// <summary>Builds a deterministic DER X.509v3 certificate signed with sha256WithRSAEncryption.</summary>
        /// <param name="issuerCn">Issuer Common Name string.</param>
        /// <param name="subjectCn">Subject Common Name string.</param>
        /// <param name="serial">Positive 64-bit certificate serial number.</param>
        /// <param name="subjectKey">Subject RSA-2048 public key parameters.</param>
        /// <param name="issuerKey">Issuer RSA-2048 private key parameters.</param>
        /// <param name="isCa">True to set basicConstraints CA=true and keyCertSign.</param>
        /// <param name="codeSigning">True to include extendedKeyUsage codeSigning.</param>
        /// <returns>DER-encoded X.509v3 certificate bytes.</returns>
        private static byte[] BuildX509CertDer(
            string issuerCn,
            string subjectCn,
            ulong serial,
            RSAParameters subjectKey,
            RSAParameters issuerKey,
            bool isCa,
            bool codeSigning)
        {
            AsnWriter pubKeyWriter = new AsnWriter(AsnEncodingRules.DER);
            using (pubKeyWriter.PushSequence())
            {
                pubKeyWriter.WriteInteger(new BigInteger(subjectKey.Modulus!, isUnsigned: true, isBigEndian: true));
                pubKeyWriter.WriteInteger(new BigInteger(subjectKey.Exponent!, isUnsigned: true, isBigEndian: true));
            }
            byte[] rsaPubKeyDer = pubKeyWriter.Encode();

            AsnWriter tbs = new AsnWriter(AsnEncodingRules.DER);
            using (tbs.PushSequence())
            {
                using (tbs.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
                {
                    tbs.WriteInteger(2);
                }
                tbs.WriteInteger(serial);
                WriteAlgId(tbs, OidSha256WithRsa);
                WriteCommonNameDistinguishedName(tbs, issuerCn);
                using (tbs.PushSequence())
                {
                    tbs.WriteUtcTime(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero));
                    tbs.WriteUtcTime(new DateTimeOffset(2036, 1, 1, 0, 0, 0, TimeSpan.Zero));
                }
                WriteCommonNameDistinguishedName(tbs, subjectCn);
                using (tbs.PushSequence())
                {
                    WriteAlgId(tbs, OidRsaEncryption);
                    tbs.WriteBitString(rsaPubKeyDer, 0);
                }
                using (tbs.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 3, true)))
                using (tbs.PushSequence())
                {
                    AsnWriter bcVal = new AsnWriter(AsnEncodingRules.DER);
                    using (bcVal.PushSequence())
                    {
                        if (isCa)
                        {
                            bcVal.WriteBoolean(true);
                        }
                    }
                    WriteExtension(tbs, OidExtBasicConstraints, true, bcVal.Encode());

                    AsnWriter kuVal = new AsnWriter(AsnEncodingRules.DER);
                    if (isCa)
                    {
                        kuVal.WriteBitString([0x84], 2);
                    }
                    else
                    {
                        kuVal.WriteBitString([0x80], 7);
                    }
                    WriteExtension(tbs, OidExtKeyUsage, true, kuVal.Encode());

                    if (codeSigning)
                    {
                        AsnWriter ekuVal = new AsnWriter(AsnEncodingRules.DER);
                        using (ekuVal.PushSequence())
                        {
                            ekuVal.WriteObjectIdentifier(OidEkuCodeSigning);
                        }
                        WriteExtension(tbs, OidExtExtendedKeyUsage, false, ekuVal.Encode());
                    }
                }
            }
            byte[] tbsDer = tbs.Encode();

            byte[] certSig;
            using (RSA rsa = RSA.Create(issuerKey))
            {
                certSig = rsa.SignData(tbsDer, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            }

            AsnWriter cert = new AsnWriter(AsnEncodingRules.DER);
            using (cert.PushSequence())
            {
                cert.WriteEncodedValue(tbsDer);
                WriteAlgId(cert, OidSha256WithRsa);
                cert.WriteBitString(certSig, 0);
            }
            return cert.Encode();
        }

        /// <summary>Derives a deterministic RSA-2048 key pair from <paramref name="label"/> using SHA-512 prime generation and Miller-Rabin primality tests.</summary>
        /// <param name="label">Unique ASCII key derivation label.</param>
        /// <returns>Complete valid 2048-bit <see cref="RSAParameters"/> with e=65537.</returns>
        private static RSAParameters DeriveDeterministicRsa2048(string label)
        {
            BigInteger e = 65537;
            BigInteger p = FindDeterministicPrime1024(label + ":p", e);
            BigInteger q = FindDeterministicPrime1024(label + ":q", e);
            if (p < q)
            {
                (p, q) = (q, p);
            }

            BigInteger n = p * q;
            BigInteger p1 = p - 1;
            BigInteger q1 = q - 1;
            BigInteger phi = p1 * q1;
            BigInteger d = ModInverse(e, phi);
            BigInteger dp = d % p1;
            BigInteger dq = d % q1;
            BigInteger iq = ModInverse(q, p);

            return new RSAParameters
            {
                Modulus = ToFixedBigEndian(n, 256),
                Exponent = [0x01, 0x00, 0x01],
                D = ToFixedBigEndian(d, 256),
                P = ToFixedBigEndian(p, 128),
                Q = ToFixedBigEndian(q, 128),
                DP = ToFixedBigEndian(dp, 128),
                DQ = ToFixedBigEndian(dq, 128),
                InverseQ = ToFixedBigEndian(iq, 128)
            };
        }

        /// <summary>Searches deterministically from a SHA-512-seeded 1024-bit odd candidate for a probable prime coprime to <paramref name="e"/>.</summary>
        /// <param name="seedLabel">ASCII derivation seed label.</param>
        /// <param name="e">RSA public exponent.</param>
        /// <returns>Deterministic 1024-bit prime integer.</returns>
        private static BigInteger FindDeterministicPrime1024(string seedLabel, BigInteger e)
        {
            byte[] buf = new byte[128];
            byte[] h0 = SHA512.HashData(Encoding.ASCII.GetBytes(seedLabel + ":0"));
            byte[] h1 = SHA512.HashData(Encoding.ASCII.GetBytes(seedLabel + ":1"));
            Buffer.BlockCopy(h0, 0, buf, 0, 64);
            Buffer.BlockCopy(h1, 0, buf, 64, 64);
            buf[0] |= 0xC0;
            buf[127] |= 0x01;

            BigInteger cand = new BigInteger(buf, isUnsigned: true, isBigEndian: true);
            while (true)
            {
                if ((cand - 1) % e != 0 && IsProbablePrime(cand))
                {
                    return cand;
                }
                cand += 2;
            }
        }

        /// <summary>Performs deterministic small-prime trial division followed by 16 Miller-Rabin rounds.</summary>
        /// <param name="n">Odd positive integer to test.</param>
        /// <returns>True when <paramref name="n"/> passes all primality tests.</returns>
        private static bool IsProbablePrime(BigInteger n)
        {
            int[] smallPrimes = [3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97];
            for (int i = 0; i < smallPrimes.Length; i++)
            {
                if (n % smallPrimes[i] == 0)
                {
                    return n == smallPrimes[i];
                }
            }

            BigInteger d = n - 1;
            int s = 0;
            while ((d & 1) == 0)
            {
                d >>= 1;
                s++;
            }

            int[] witnesses = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53];
            for (int w = 0; w < witnesses.Length; w++)
            {
                BigInteger x = BigInteger.ModPow(witnesses[w], d, n);
                if (x == 1 || x == n - 1)
                {
                    continue;
                }
                bool composite = true;
                for (int r = 1; r < s; r++)
                {
                    x = (x * x) % n;
                    if (x == n - 1)
                    {
                        composite = false;
                        break;
                    }
                }
                if (composite)
                {
                    return false;
                }
            }
            return true;
        }

        /// <summary>Computes the modular multiplicative inverse of <paramref name="a"/> modulo <paramref name="m"/> via extended Euclidean algorithm.</summary>
        /// <param name="a">Value to invert.</param>
        /// <param name="m">Modulus.</param>
        /// <returns>Positive inverse x satisfying (a * x) mod m = 1.</returns>
        private static BigInteger ModInverse(BigInteger a, BigInteger m)
        {
            BigInteger t = 0;
            BigInteger newT = 1;
            BigInteger r = m;
            BigInteger newR = a % m;
            while (newR != 0)
            {
                BigInteger q = r / newR;
                (t, newT) = (newT, t - (q * newT));
                (r, newR) = (newR, r - (q * newR));
            }
            return t < 0 ? t + m : t;
        }

        /// <summary>Serializes a non-negative <see cref="BigInteger"/> into an exact fixed-length big-endian unsigned byte array.</summary>
        /// <param name="val">Non-negative integer.</param>
        /// <param name="byteLen">Target output byte length.</param>
        /// <returns>Zero-left-padded big-endian array of length <paramref name="byteLen"/>.</returns>
        private static byte[] ToFixedBigEndian(BigInteger val, int byteLen)
        {
            byte[] raw = val.ToByteArray(isUnsigned: true, isBigEndian: true);
            byte[] dst = new byte[byteLen];
            Buffer.BlockCopy(raw, 0, dst, byteLen - raw.Length, raw.Length);
            return dst;
        }

        /// <summary>Writes a DER AlgorithmIdentifier sequence with explicit NULL parameters.</summary>
        /// <param name="w">Destination ASN.1 DER writer.</param>
        /// <param name="oid">Algorithm object identifier string.</param>
        private static void WriteAlgId(AsnWriter w, string oid)
        {
            using (w.PushSequence())
            {
                w.WriteObjectIdentifier(oid);
                w.WriteNull();
            }
        }

        /// <summary>Writes a single-RDN Common Name X.500 Name sequence.</summary>
        /// <param name="w">Destination ASN.1 DER writer.</param>
        /// <param name="commonName">UTF-8 Common Name value.</param>
        private static void WriteCommonNameDistinguishedName(AsnWriter w, string commonName)
        {
            using (w.PushSequence())
            using (w.PushSetOf())
            using (w.PushSequence())
            {
                w.WriteObjectIdentifier(OidCommonName);
                w.WriteCharacterString(UniversalTagNumber.UTF8String, commonName);
            }
        }

        /// <summary>Writes one X.509v3 Extension sequence into <paramref name="w"/>.</summary>
        /// <param name="w">Destination ASN.1 DER writer.</param>
        /// <param name="oid">Extension OID.</param>
        /// <param name="critical">True when critical flag should be emitted.</param>
        /// <param name="valueDer">DER-encoded extension value bytes.</param>
        private static void WriteExtension(AsnWriter w, string oid, bool critical, byte[] valueDer)
        {
            using (w.PushSequence())
            {
                w.WriteObjectIdentifier(oid);
                if (critical)
                {
                    w.WriteBoolean(true);
                }
                w.WriteOctetString(valueDer);
            }
        }

        /// <summary>Encodes one PKCS#9 Attribute sequence for DER SET sorting.</summary>
        /// <param name="oid">Attribute OID.</param>
        /// <param name="writeValue">Callback emitting the attribute value inside the SET.</param>
        /// <returns>DER-encoded Attribute bytes.</returns>
        private static byte[] EncodeAttribute(string oid, Action<AsnWriter> writeValue)
        {
            AsnWriter w = new AsnWriter(AsnEncodingRules.DER);
            using (w.PushSequence())
            {
                w.WriteObjectIdentifier(oid);
                using (w.PushSetOf())
                {
                    writeValue(w);
                }
            }
            return w.Encode();
        }

        /// <summary>Compares two DER byte arrays lexicographically as unsigned octets for canonical SET OF ordering.</summary>
        /// <param name="a">First DER byte array.</param>
        /// <param name="b">Second DER byte array.</param>
        /// <returns>Negative if a precedes b, zero if equal, positive otherwise.</returns>
        private static int CompareDerBytes(byte[] a, byte[] b)
        {
            int min = Math.Min(a.Length, b.Length);
            for (int i = 0; i < min; i++)
            {
                if (a[i] != b[i])
                {
                    return a[i].CompareTo(b[i]);
                }
            }
            return a.Length.CompareTo(b.Length);
        }

        /// <summary>Computes the standard Microsoft PE32+ CheckSum (16-bit carry-folded sum skipping the checksum field, plus file byte length).</summary>
        /// <param name="peBytes">Complete signed PE32+ file bytes.</param>
        /// <param name="checksumOff">Byte offset of OptionalHeader.CheckSum.</param>
        /// <returns>32-bit PE CheckSum value.</returns>
        private static uint ComputePeChecksum(byte[] peBytes, int checksumOff)
        {
            ulong sum = 0;
            for (int i = 0; i < peBytes.Length; i += 2)
            {
                if (i == checksumOff || i == checksumOff + 2)
                {
                    continue;
                }
                uint word = peBytes[i];
                if (i + 1 < peBytes.Length)
                {
                    word |= (uint)peBytes[i + 1] << 8;
                }
                sum += word;
                sum = (sum & 0xFFFFUL) + (sum >> 16);
            }
            sum = (sum & 0xFFFFUL) + (sum >> 16);
            return (uint)(sum + (ulong)peBytes.Length);
        }

        /// <summary>Writes a 16-bit unsigned little-endian integer into <paramref name="dst"/>.</summary>
        /// <param name="dst">Destination byte buffer.</param>
        /// <param name="off">Starting byte offset.</param>
        /// <param name="val">16-bit unsigned value.</param>
        private static void WriteU16Le(byte[] dst, int off, ushort val)
        {
            dst[off] = (byte)(val & 0xFF);
            dst[off + 1] = (byte)((val >> 8) & 0xFF);
        }

        /// <summary>Writes a 32-bit unsigned little-endian integer into <paramref name="dst"/>.</summary>
        /// <param name="dst">Destination byte buffer.</param>
        /// <param name="off">Starting byte offset.</param>
        /// <param name="val">32-bit unsigned value.</param>
        private static void WriteU32Le(byte[] dst, int off, uint val)
        {
            dst[off] = (byte)(val & 0xFF);
            dst[off + 1] = (byte)((val >> 8) & 0xFF);
            dst[off + 2] = (byte)((val >> 16) & 0xFF);
            dst[off + 3] = (byte)((val >> 24) & 0xFF);
        }
    }
}
