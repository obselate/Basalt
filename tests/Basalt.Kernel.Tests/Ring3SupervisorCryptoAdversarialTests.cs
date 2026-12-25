using System;
using System.IO;
using System.Text;
using System.Threading.Tasks;
using Basalt.ImageBuilder;
using Basalt.Sdk.Cli;

namespace Basalt.Kernel.Tests
{
    /// <summary>Host adversarial suite fuzzing RFC 8032 Ed448 torsion/non-canonical encodings, FIPS 204 ML-DSA-87 norm and hint boundaries, Authenticode PE32+ verification, and SDK package manifests.</summary>
    internal static class Ring3SupervisorCryptoAdversarialTests
    {
        /// <summary>Executes all deterministic and seeded Ring-3 cryptographic, Authenticode, and manifest adversarial tests.</summary>
        /// <param name="seed">Deterministic PRNG seed for randomized mutation rounds.</param>
        internal static void Run(ulong seed)
        {
            VerifyEd448TorsionAndNonCanonicalRejections(seed);
            VerifyMlDsa87BoundaryAndHintRejections(seed);
            VerifyConcurrentEd448AndMlDsa87Verification();
            VerifyAuthenticodeAdversarialMutations(seed);
            VerifySdkManifestAdversarialCorpus();
            Console.WriteLine($"[HOST-TEST] Ring-3 crypto, Authenticode, and manifest adversarial fuzzer ok (seed=0x{seed:X16})");
        }

        /// <summary>Verifies parallel multi-threaded Ed448 and ML-DSA-87 signature verification produces zero spurious failures.</summary>
        private static void VerifyConcurrentEd448AndMlDsa87Verification()
        {
            byte[] edSeed = new byte[57];
            byte[] mlSeed = new byte[32];
            for (int i = 0; i < edSeed.Length; i++)
            {
                edSeed[i] = (byte)(0x21 + i);
            }
            for (int i = 0; i < mlSeed.Length; i++)
            {
                mlSeed[i] = (byte)(0x55 + i);
            }
            byte[] msg = Encoding.ASCII.GetBytes("basalt-concurrent-crypto-verify");
            byte[] edPub = BpkgBundleBuilder.Ed448PublicFromSeed(edSeed);
            byte[] edSig = BpkgBundleBuilder.Ed448Sign(edSeed, msg);
            byte[] mlPub = MlDsa87Signer.KeyGenFromSeed(mlSeed);
            byte[] mlSig = MlDsa87Signer.SignFromSeed(mlSeed, msg);
            int failures = 0;
            Parallel.For(0, 16, idx =>
            {
                bool edOk = BpkgBundleBuilder.Ed448Verify(edPub, msg, edSig);
                bool mlOk = MlDsa87Signer.Verify(mlPub, msg, mlSig);
                if (!edOk || !mlOk)
                {
                    System.Threading.Interlocked.Increment(ref failures);
                }
            });
            Assert(failures == 0, $"Concurrent Ed448/ML-DSA-87 verification reported {failures} failures");
        }

        /// <summary>Verifies Ed448 rejects all four small-order torsion points, non-canonical coordinates and scalars, and random signature mutations.</summary>
        /// <param name="seed">Deterministic PRNG seed.</param>
        private static void VerifyEd448TorsionAndNonCanonicalRejections(ulong seed)
        {
            byte[] msg = Encoding.ASCII.GetBytes("basalt-ring3-crypto-adversarial");
            byte[] zeroS = new byte[57];

            byte[] torsionIdentity = new byte[57];
            torsionIdentity[0] = 0x01;

            byte[] torsionOrder2 = new byte[57];
            Array.Fill(torsionOrder2, (byte)0xFF, 0, 56);
            torsionOrder2[0] = 0xFE;
            torsionOrder2[28] = 0xFE;

            byte[] torsionOrder4Pos = new byte[57];
            torsionOrder4Pos[56] = 0x80;

            byte[] torsionOrder4Neg = new byte[57];

            byte[][] torsionPoints = [torsionIdentity, torsionOrder2, torsionOrder4Pos, torsionOrder4Neg];
            for (int a = 0; a < torsionPoints.Length; a++)
            {
                for (int r = 0; r < torsionPoints.Length; r++)
                {
                    byte[] forgedSig = new byte[114];
                    Buffer.BlockCopy(torsionPoints[r], 0, forgedSig, 0, 57);
                    Buffer.BlockCopy(zeroS, 0, forgedSig, 57, 57);
                    Assert(!BpkgBundleBuilder.Ed448Verify(torsionPoints[a], msg, forgedSig), $"Ed448 accepted torsion forgery (A={a}, R={r})");
                }
            }

            byte[] sk = new byte[57];
            for (int i = 0; i < sk.Length; i++)
            {
                sk[i] = (byte)((i * 19 + 7) & 0xFF);
            }
            byte[] pk = BpkgBundleBuilder.Ed448PublicFromSeed(sk);
            byte[] validSig = BpkgBundleBuilder.Ed448Sign(sk, msg);
            Assert(BpkgBundleBuilder.Ed448Verify(pk, msg, validSig), "Ed448 rejected valid baseline signature");

            for (int r = 0; r < torsionPoints.Length; r++)
            {
                byte[] badR = (byte[])validSig.Clone();
                Buffer.BlockCopy(torsionPoints[r], 0, badR, 0, 57);
                Assert(!BpkgBundleBuilder.Ed448Verify(pk, msg, badR), $"Ed448 accepted torsion R={r}");
            }

            byte[] yEqP = new byte[57];
            Array.Fill(yEqP, (byte)0xFF, 0, 56);
            yEqP[28] = 0xFE;
            Assert(!BpkgBundleBuilder.Ed448Verify(yEqP, msg, validSig), "Ed448 accepted non-canonical public key y == p");

            byte[] yAllFf = new byte[57];
            Array.Fill(yAllFf, (byte)0xFF, 0, 56);
            Assert(!BpkgBundleBuilder.Ed448Verify(yAllFf, msg, validSig), "Ed448 accepted non-canonical public key y > p");

            byte[] sEqL = (byte[])validSig.Clone();
            ulong[] orderL =
            [
                0x2378C292AB5844F3UL,
                0x216CC2728DC58F55UL,
                0xC44EDB49AED63690UL,
                0xFFFFFFFF7CCA23E9UL,
                0xFFFFFFFFFFFFFFFFUL,
                0xFFFFFFFFFFFFFFFFUL,
                0x3FFFFFFFFFFFFFFFUL
            ];
            for (int w = 0; w < 7; w++)
            {
                BitConverter.TryWriteBytes(sEqL.AsSpan(57 + (w * 8), 8), orderL[w]);
            }
            sEqL[113] = 0x00;
            Assert(!BpkgBundleBuilder.Ed448Verify(pk, msg, sEqL), "Ed448 accepted non-canonical S == L");

            byte[] sPlusOne = (byte[])sEqL.Clone();
            sPlusOne[57] += 1;
            Assert(!BpkgBundleBuilder.Ed448Verify(pk, msg, sPlusOne), "Ed448 accepted non-canonical S == L + 1");

            ulong rng = seed ^ 0xE448A1B2C3D4E5F6UL;
            for (int iter = 0; iter < 64; iter++)
            {
                byte[] mutated = (byte[])validSig.Clone();
                int idx = (int)(NextU64(ref rng) % (ulong)mutated.Length);
                byte mask = (byte)(1 << (int)(NextU64(ref rng) & 7UL));
                mutated[idx] ^= mask;
                Assert(!BpkgBundleBuilder.Ed448Verify(pk, msg, mutated), $"Ed448 accepted mutated signature at iter={iter} idx={idx}");
            }

            Assert(!BpkgBundleBuilder.Ed448Verify(new byte[56], msg, validSig), "Ed448 accepted truncated public key");
            Assert(!BpkgBundleBuilder.Ed448Verify(pk, msg, new byte[113]), "Ed448 accepted truncated signature");
        }

        /// <summary>Verifies ML-DSA-87 rejects boundary infinity norms, non-canonical hint encodings, and random signature corruptions.</summary>
        /// <param name="seed">Deterministic PRNG seed.</param>
        private static void VerifyMlDsa87BoundaryAndHintRejections(ulong seed)
        {
            byte[] keySeed = new byte[32];
            Array.Fill(keySeed, (byte)0x42);
            byte[] msg = Encoding.ASCII.GetBytes("abc");

            byte[] pk = MlDsa87Signer.KeyGenFromSeed(keySeed);
            byte[] validSig = MlDsa87Signer.SignFromSeed(keySeed, msg);
            Assert(MlDsa87Signer.Verify(pk, msg, validSig), "ML-DSA-87 rejected valid baseline signature");

            const int gamma1 = 524288;
            const int beta = 120;
            int[] boundaryValues = [gamma1 - beta, -(gamma1 - beta), gamma1, -(gamma1 - 1)];
            for (int b = 0; b < boundaryValues.Length; b++)
            {
                byte[] badZ = (byte[])validSig.Clone();
                int u0 = gamma1 - boundaryValues[b];
                badZ[64] = (byte)(u0 & 0xFF);
                badZ[65] = (byte)((u0 >> 8) & 0xFF);
                badZ[66] = (byte)((badZ[66] & 0xF0) | ((u0 >> 16) & 0x0F));
                Assert(!MlDsa87Signer.Verify(pk, msg, badZ), $"ML-DSA-87 accepted out-of-norm z0={boundaryValues[b]}");
            }

            int hintOff = 64 + (7 * 640);

            byte[] nonMonoCount = (byte[])validSig.Clone();
            nonMonoCount[hintOff + 75] = 10;
            nonMonoCount[hintOff + 76] = 9;
            Assert(!MlDsa87Signer.Verify(pk, msg, nonMonoCount), "ML-DSA-87 accepted decreasing hint cumulative counts");

            byte[] dupIdx = (byte[])validSig.Clone();
            dupIdx[hintOff + 0] = 42;
            dupIdx[hintOff + 1] = 42;
            dupIdx[hintOff + 75] = 2;
            for (int k = 1; k < 8; k++)
            {
                dupIdx[hintOff + 75 + k] = 2;
            }
            for (int p = 2; p < 75; p++)
            {
                dupIdx[hintOff + p] = 0;
            }
            Assert(!MlDsa87Signer.Verify(pk, msg, dupIdx), "ML-DSA-87 accepted duplicate hint index within polynomial");

            byte[] revIdx = (byte[])dupIdx.Clone();
            revIdx[hintOff + 0] = 50;
            revIdx[hintOff + 1] = 40;
            Assert(!MlDsa87Signer.Verify(pk, msg, revIdx), "ML-DSA-87 accepted decreasing hint index within polynomial");

            byte[] dirtyPad = (byte[])dupIdx.Clone();
            dirtyPad[hintOff + 0] = 10;
            dirtyPad[hintOff + 1] = 20;
            dirtyPad[hintOff + 74] = 1;
            Assert(!MlDsa87Signer.Verify(pk, msg, dirtyPad), "ML-DSA-87 accepted non-zero trailing hint padding");

            byte[] overOmega = (byte[])validSig.Clone();
            overOmega[hintOff + 82] = 76;
            Assert(!MlDsa87Signer.Verify(pk, msg, overOmega), "ML-DSA-87 accepted total hint count 76");

            Assert(!MlDsa87Signer.Verify(pk, msg, new byte[MlDsa87Signer.SignatureBytes]), "ML-DSA-87 accepted all-zero signature");
            byte[] allFf = new byte[MlDsa87Signer.SignatureBytes];
            Array.Fill(allFf, (byte)0xFF);
            Assert(!MlDsa87Signer.Verify(pk, msg, allFf), "ML-DSA-87 accepted all-FF signature");
            Assert(!MlDsa87Signer.Verify(new byte[100], msg, validSig), "ML-DSA-87 accepted truncated public key");
            Assert(!MlDsa87Signer.Verify(pk, msg, new byte[100]), "ML-DSA-87 accepted truncated signature");

            ulong rng = seed ^ 0xD11787A5B4C3D2E1UL;
            for (int iter = 0; iter < 64; iter++)
            {
                byte[] mutated = (byte[])validSig.Clone();
                int idx = (int)(NextU64(ref rng) % (ulong)mutated.Length);
                byte mask = (byte)(1 << (int)(NextU64(ref rng) & 7UL));
                mutated[idx] ^= mask;
                Assert(!MlDsa87Signer.Verify(pk, msg, mutated), $"ML-DSA-87 accepted mutated signature at iter={iter} idx={idx}");
            }
        }

        /// <summary>Verifies Authenticode PE32+ signature verification rejects code, directory, and ASN.1 mutations without throwing.</summary>
        /// <param name="seed">Deterministic PRNG seed.</param>
        private static void VerifyAuthenticodeAdversarialMutations(ulong seed)
        {
            byte[] pe = BuildMinimalPe32Plus(0x8664);
            byte[] signedPe = AuthenticodePeSigner.SignPeBytes(pe);
            Assert(AuthenticodePeSigner.VerifyPeBytes(signedPe), "AuthenticodePeSigner rejected valid signed PE32+");

            Assert(!AuthenticodePeSigner.VerifyPeBytes(Array.Empty<byte>()), "Authenticode accepted empty input");
            Assert(!AuthenticodePeSigner.VerifyPeBytes(signedPe[..128]), "Authenticode accepted truncated PE");

            byte[] codeMut = (byte[])signedPe.Clone();
            codeMut[0x200] ^= 0x01;
            Assert(!AuthenticodePeSigner.VerifyPeBytes(codeMut), "Authenticode accepted tampered .text byte");

            byte[] machineMut = (byte[])signedPe.Clone();
            machineMut[0x84] ^= 0x01;
            Assert(!AuthenticodePeSigner.VerifyPeBytes(machineMut), "Authenticode accepted tampered COFF machine byte");

            int certDirOff = 0x80 + 24 + 112 + (4 * 8);
            uint certOff = BitConverter.ToUInt32(signedPe, certDirOff);
            uint certSize = BitConverter.ToUInt32(signedPe, certDirOff + 4);
            Assert(certOff > 0 && certSize > 32 && certOff + certSize <= (uint)signedPe.Length, "Signed PE missing cert table");

            byte[] badCertLen = (byte[])signedPe.Clone();
            BitConverter.TryWriteBytes(badCertLen.AsSpan(certDirOff + 4, 4), certSize + 4096U);
            Assert(!AuthenticodePeSigner.VerifyPeBytes(badCertLen), "Authenticode accepted out-of-bounds cert size");

            uint winLen = BitConverter.ToUInt32(signedPe, (int)certOff);
            Assert(winLen >= 16U && winLen <= certSize, "Signed PE invalid WIN_CERTIFICATE length");

            ulong rng = seed ^ 0xA078C0DE12345678UL;
            for (int iter = 0; iter < 64; iter++)
            {
                byte[] mut = (byte[])signedPe.Clone();
                uint pkcs7Span = winLen - 8U;
                int idx = (int)certOff + 8 + (int)(NextU64(ref rng) % pkcs7Span);
                byte mask = (byte)(1 << (int)(NextU64(ref rng) & 7UL));
                mut[idx] ^= mask;
                bool verified = AuthenticodePeSigner.VerifyPeBytes(mut);
                Assert(!verified, $"Authenticode accepted mutated PKCS7/ASN.1 byte at iter={iter} off={idx - certOff}");
            }
        }

        /// <summary>Verifies <see cref="PackageManifestConfig"/> rejects malformed JSON, invalid IDs, bad profiles, and path traversal.</summary>
        private static void VerifySdkManifestAdversarialCorpus()
        {
            string tempDir = Path.Combine(Path.GetTempPath(), $"basalt-adv-manifest-{Environment.ProcessId}");
            Directory.CreateDirectory(tempDir);
            try
            {
                string[] badManifests =
                [
                    "not-json",
                    "[]",
                    "{}",
                    "{\"id\":\"no-dot\",\"kind\":\"app\"}",
                    "{\"id\":\"acme.app\",\"kind\":\"invalid\"}",
                    "{\"id\":\"acme.app\",\"kind\":\"app\",\"profile\":\"jit\"}",
                    "{\"id\":\"acme.app\",\"kind\":\"service\",\"service_tag\":\"\"}",
                    "{\"id\":\"acme.app\",\"kind\":\"service\",\"service_tag\":\"TOOLONGTAG\"}",
                    "{\"id\":\"acme.app\",\"kind\":\"bundle\",\"components\":[]}",
                    "{\"id\":\"acme.app\",\"kind\":\"app\",\"output_exe\":\"../evil.exe\"}",
                    "{\"id\":\"acme.app\",\"kind\":\"app\",\"assets\":[\"../../etc/passwd\"]}"
                ];

                for (int i = 0; i < badManifests.Length; i++)
                {
                    string path = Path.Combine(tempDir, $"bad-{i}.json");
                    File.WriteAllText(path, badManifests[i], Encoding.UTF8);
                    bool threw = false;
                    try
                    {
                        _ = PackageManifestConfig.Load(path);
                    }
                    catch (Exception)
                    {
                        threw = true;
                    }
                    Assert(threw, $"PackageManifestConfig accepted invalid manifest index={i}: {badManifests[i]}");
                }
            }
            finally
            {
                if (Directory.Exists(tempDir))
                {
                    Directory.Delete(tempDir, recursive: true);
                }
            }
        }

        /// <summary>Constructs a minimal well-formed PE32+ executable with one `.text` section for Authenticode mutation testing.</summary>
        /// <param name="machine">COFF machine value (`0x8664` or `0xAA64`).</param>
        /// <returns>Well-formed 1,024-byte PE32+ binary.</returns>
        private static byte[] BuildMinimalPe32Plus(ushort machine)
        {
            byte[] pe = new byte[1024];
            pe[0] = (byte)'M';
            pe[1] = (byte)'Z';
            BitConverter.TryWriteBytes(pe.AsSpan(0x3C, 4), 0x80U);

            const int peOff = 0x80;
            pe[peOff + 0] = (byte)'P';
            pe[peOff + 1] = (byte)'E';
            BitConverter.TryWriteBytes(pe.AsSpan(peOff + 4, 2), machine);
            BitConverter.TryWriteBytes(pe.AsSpan(peOff + 6, 2), (ushort)1);
            BitConverter.TryWriteBytes(pe.AsSpan(peOff + 20, 2), (ushort)240);
            BitConverter.TryWriteBytes(pe.AsSpan(peOff + 22, 2), (ushort)0x0022);

            int optOff = peOff + 24;
            BitConverter.TryWriteBytes(pe.AsSpan(optOff + 0, 2), (ushort)0x020B);
            BitConverter.TryWriteBytes(pe.AsSpan(optOff + 16, 4), 0x1000U);
            BitConverter.TryWriteBytes(pe.AsSpan(optOff + 24, 8), 0x0000000140000000UL);
            BitConverter.TryWriteBytes(pe.AsSpan(optOff + 32, 4), 0x1000U);
            BitConverter.TryWriteBytes(pe.AsSpan(optOff + 36, 4), 0x200U);
            BitConverter.TryWriteBytes(pe.AsSpan(optOff + 56, 4), 0x2000U);
            BitConverter.TryWriteBytes(pe.AsSpan(optOff + 60, 4), 0x200U);
            BitConverter.TryWriteBytes(pe.AsSpan(optOff + 68, 2), (ushort)10);
            BitConverter.TryWriteBytes(pe.AsSpan(optOff + 108, 4), 16U);

            int secOff = optOff + 240;
            Encoding.ASCII.GetBytes(".text").CopyTo(pe, secOff);
            BitConverter.TryWriteBytes(pe.AsSpan(secOff + 8, 4), 0x100U);
            BitConverter.TryWriteBytes(pe.AsSpan(secOff + 12, 4), 0x1000U);
            BitConverter.TryWriteBytes(pe.AsSpan(secOff + 16, 4), 0x200U);
            BitConverter.TryWriteBytes(pe.AsSpan(secOff + 20, 4), 0x200U);
            BitConverter.TryWriteBytes(pe.AsSpan(secOff + 36, 4), 0x60000020U);

            pe[0x200] = 0xC3;
            return pe;
        }

        /// <summary>Advances a SplitMix64 PRNG state and returns the next 64-bit pseudorandom word.</summary>
        /// <param name="state">Mutable PRNG state.</param>
        /// <returns>Next pseudorandom 64-bit word.</returns>
        private static ulong NextU64(ref ulong state)
        {
            state += 0x9E3779B97F4A7C15UL;
            ulong z = state;
            z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9UL;
            z = (z ^ (z >> 27)) * 0x94D049BB133111EBUL;
            return z ^ (z >> 31);
        }

        /// <summary>Asserts <paramref name="condition"/> and throws on failure.</summary>
        /// <param name="condition">Condition that must hold true.</param>
        /// <param name="message">Diagnostic failure description.</param>
        private static void Assert(bool condition, string message)
        {
            if (!condition)
            {
                throw new InvalidOperationException($"[Ring3CryptoAdversarial] {message}");
            }
        }
    }
}
