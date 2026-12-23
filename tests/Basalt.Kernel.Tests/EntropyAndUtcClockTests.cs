using System;
using System.Runtime.InteropServices;
using Basalt.ImageBuilder;
using Basalt.Kernel.Capabilities;
using Basalt.Kernel.Uefi;

namespace Basalt.Kernel.Tests
{
    /// <summary>Deterministic host unit tests covering UEFI GetTime Gregorian-to-Unix UTC conversion, EFI_RNG_PROTOCOL capture, trivial-RNG rejection, hardware seed mixing, and BasaltBootPlatformExt layout.</summary>
    internal static unsafe class EntropyAndUtcClockTests
    {
        /// <summary>Mock UEFI GetTime value returned by <see cref="MockGetTime"/>.</summary>
        private static EfiTime _mockTime;

        /// <summary>Mock UEFI GetTime status code returned by <see cref="MockGetTime"/>.</summary>
        private static ulong _mockTimeStatus;

        /// <summary>Mock EFI_RNG_PROTOCOL behavior selector (0=distinct bytes, 1=all-zero, 2=all-FF, 3=error status).</summary>
        private static int _mockRngMode;

        /// <summary>Mock EFI_RNG_PROTOCOL instance returned by <see cref="MockLocateProtocol"/>.</summary>
        private static EfiRngProtocol _mockRngProto;

        /// <summary>Runs all deterministic UEFI entropy, UTC clock, and BasaltBootPlatformExt unit tests.</summary>
        internal static void Run()
        {
            TestPlatformExtStructLayout();
            TestEfiTimeConversionVectors();
            TestPreExitBootServicesCaptureAndFiltering();
            TestReleaseStampFormula();
        }

        /// <summary>Asserts a Boolean invariant and throws with <paramref name="message"/> on failure.</summary>
        /// <param name="cond">Boolean condition.</param>
        /// <param name="message">Failure diagnostic message.</param>
        private static void Assert(bool cond, string message)
        {
            if (!cond)
            {
                throw new InvalidOperationException($"[EntropyUtcTests] {message}");
            }
        }

        /// <summary>Verifies BasaltBootPlatformExt matches its exact 128-byte ABI contract.</summary>
        private static void TestPlatformExtStructLayout()
        {
            Assert(sizeof(BasaltBootPlatformExt) == 128, $"BasaltBootPlatformExt expected 128 bytes, got {sizeof(BasaltBootPlatformExt)}");
            Assert(sizeof(EfiTime) == 16, $"EfiTime expected 16 bytes, got {sizeof(EfiTime)}");
        }

        /// <summary>Verifies deterministic monotonic version-based OTA timestamps, v0.1.0 ordering, certificate expiry bounds, and prerelease or out-of-range rejection.</summary>
        private static void TestReleaseStampFormula()
        {
            ulong v011 = ReleaseStamp.FromVersion("0.1.1");
            Assert(v011 == 1800010010UL, $"0.1.1 expected 1800010010, got {v011}");
            Assert(v011 > 1800000200UL, "0.1.1 stamp must exceed v0.1.0 hardcoded 1800000200");
            ulong v012 = ReleaseStamp.FromVersion("0.1.2");
            ulong v020 = ReleaseStamp.FromVersion("0.2.0");
            ulong v100 = ReleaseStamp.FromVersion("1.0.0");
            ulong v101 = ReleaseStamp.FromVersion("1.0.1");
            ulong v999 = ReleaseStamp.FromVersion("9.999.999");
            Assert(v012 > v011 && v020 > v012 && v100 > v020 && v101 > v100 && v999 > v101, "ReleaseStamp must strictly increase across patch, minor, and major");
            Assert(v999 < 1900000000UL, "Maximum ReleaseStamp must stay strictly below 1900000000 certificate expiry");
            Assert(ReleaseStamp.FromVersion("v0.1.1") == v011, "Leading v prefix must parse identically");
            Assert(ReleaseStamp.FromVersion("0.1.1-rc.1", allowPrerelease: true) == v011, "allowPrerelease should strip suffix for dev builds");

            string[] badVersions = ["", "0.1", "0.1.1.0", "10.0.0", "0.1000.0", "0.0.1000", "0.1.1-rc.1", "0.1.1+build", "a.b.c", "-1.0.0"];
            foreach (string bad in badVersions)
            {
                bool threw = false;
                try
                {
                    _ = ReleaseStamp.FromVersion(bad, allowPrerelease: false);
                }
                catch (ArgumentException)
                {
                    threw = true;
                }
                Assert(threw, $"ReleaseStamp.FromVersion must reject invalid or prerelease version '{bad}'");
            }
        }

        /// <summary>Verifies proleptic Gregorian UEFI EFI_TIME conversion across leap days, timezones, leap seconds, and invalid inputs.</summary>
        private static void TestEfiTimeConversionVectors()
        {
            EfiTime epoch = new EfiTime
            {
                Year = 1970,
                Month = 1,
                Day = 1,
                Hour = 0,
                Minute = 0,
                Second = 0,
                TimeZone = UefiEntropyAndTime.EfiUnspecifiedTimeZone
            };
            Assert(UefiEntropyAndTime.TryEfiTimeToUnixUtcSeconds(in epoch, out ulong sEpoch) && sEpoch == 0UL, "Unix epoch conversion failed");

            EfiTime leap2024 = new EfiTime
            {
                Year = 2024,
                Month = 2,
                Day = 29,
                Hour = 23,
                Minute = 59,
                Second = 59,
                TimeZone = UefiEntropyAndTime.EfiUnspecifiedTimeZone
            };
            Assert(UefiEntropyAndTime.TryEfiTimeToUnixUtcSeconds(in leap2024, out ulong sLeap) && sLeap == 1709251199UL, $"2024-02-29 expected 1709251199, got {sLeap}");

            EfiTime target2026 = new EfiTime
            {
                Year = 2026,
                Month = 12,
                Day = 17,
                Hour = 12,
                Minute = 0,
                Second = 0,
                TimeZone = UefiEntropyAndTime.EfiUnspecifiedTimeZone
            };
            Assert(UefiEntropyAndTime.TryEfiTimeToUnixUtcSeconds(in target2026, out ulong s2026) && s2026 == 1797508800UL, $"2026-12-17 expected 1797508800, got {s2026}");

            EfiTime tzPlus5 = new EfiTime
            {
                Year = 2026,
                Month = 12,
                Day = 17,
                Hour = 7,
                Minute = 0,
                Second = 0,
                TimeZone = 300
            };
            Assert(UefiEntropyAndTime.TryEfiTimeToUnixUtcSeconds(in tzPlus5, out ulong sTzPos) && sTzPos == 1797508800UL, "Positive UEFI TimeZone offset failed");

            EfiTime tzMinus9 = new EfiTime
            {
                Year = 2026,
                Month = 12,
                Day = 17,
                Hour = 21,
                Minute = 0,
                Second = 60,
                TimeZone = -540
            };
            Assert(UefiEntropyAndTime.TryEfiTimeToUnixUtcSeconds(in tzMinus9, out ulong sTzNeg) && sTzNeg == 1797508859UL, "Negative TimeZone and leap-second clamp failed");

            EfiTime farFuture = new EfiTime
            {
                Year = 2099,
                Month = 12,
                Day = 31,
                Hour = 23,
                Minute = 59,
                Second = 59,
                TimeZone = UefiEntropyAndTime.EfiUnspecifiedTimeZone
            };
            Assert(UefiEntropyAndTime.TryEfiTimeToUnixUtcSeconds(in farFuture, out ulong s2099) && s2099 == 4102444799UL, $"2099-12-31 expected 4102444799, got {s2099}");

            EfiTime badLeap = new EfiTime { Year = 2025, Month = 2, Day = 29, Hour = 0, Minute = 0, Second = 0, TimeZone = UefiEntropyAndTime.EfiUnspecifiedTimeZone };
            Assert(!UefiEntropyAndTime.TryEfiTimeToUnixUtcSeconds(in badLeap, out _), "Non-leap 2025-02-29 must be rejected");

            EfiTime preEpoch = new EfiTime { Year = 1969, Month = 12, Day = 31, Hour = 23, Minute = 59, Second = 59, TimeZone = UefiEntropyAndTime.EfiUnspecifiedTimeZone };
            Assert(!UefiEntropyAndTime.TryEfiTimeToUnixUtcSeconds(in preEpoch, out _), "Pre-1970 date must be rejected");

            EfiTime badMonth = new EfiTime { Year = 2026, Month = 13, Day = 1, Hour = 0, Minute = 0, Second = 0, TimeZone = UefiEntropyAndTime.EfiUnspecifiedTimeZone };
            Assert(!UefiEntropyAndTime.TryEfiTimeToUnixUtcSeconds(in badMonth, out _), "Month 13 must be rejected");

            EfiTime badTz = new EfiTime { Year = 2026, Month = 1, Day = 1, Hour = 0, Minute = 0, Second = 0, TimeZone = 2000 };
            Assert(!UefiEntropyAndTime.TryEfiTimeToUnixUtcSeconds(in badTz, out _), "Out-of-range TimeZone must be rejected");
        }

        /// <summary>Verifies pre-ExitBootServices EFI_RNG_PROTOCOL and GetTime capture, all-zero/all-FF RNG rejection, and CPU hardware seed mixing.</summary>
        private static void TestPreExitBootServicesCaptureAndFiltering()
        {
            EfiRuntimeServices rt = default;
            rt.GetTime = &MockGetTime;
            EfiBootServices bs = default;
            bs.LocateProtocol = &MockLocateProtocol;
            _mockRngProto = default;
            _mockRngProto.GetRng = &MockGetRng;

            EfiSystemTable st = default;
            st.RuntimeServices = &rt;
            st.BootServices = &bs;

            _mockTimeStatus = 0UL;
            _mockTime = new EfiTime
            {
                Year = 2026,
                Month = 12,
                Day = 17,
                Hour = 12,
                Minute = 0,
                Second = 0,
                TimeZone = UefiEntropyAndTime.EfiUnspecifiedTimeZone
            };
            _mockRngMode = 0;

            UefiEntropyAndTime.CapturePreExitBootServices(&st, 0x1234_5678UL);
            Assert(UefiEntropyAndTime.BootUtcSeconds == 1797508800UL, "Captured BootUtcSeconds mismatch");
            Assert(UefiEntropyAndTime.BootCycleAnchor == 0x1234_5678UL, "Captured BootCycleAnchor mismatch");
            Assert((UefiEntropyAndTime.UtcSourceFlags & UefiEntropyAndTime.UtcSourceUefiRtc) != 0u, "UtcSourceUefiRtc must be set");
            Assert((UefiEntropyAndTime.EntropySourceFlags & UefiEntropyAndTime.EntropySourceUefiRng) != 0u, "EntropySourceUefiRng must be set");
            ulong preMix0 = UefiEntropyAndTime.SeedWord0;
            Assert(preMix0 != 0UL, "SeedWord0 should be populated from EFI_RNG_PROTOCOL");

            ulong* hwWords = stackalloc ulong[4];
            hwWords[0] = 0xA1B2C3D4E5F60718UL;
            hwWords[1] = 0x1122334455667788UL;
            hwWords[2] = 0xCAFEBABE12345678UL;
            hwWords[3] = 0x0F1E2D3C4B5A6978UL;
            UefiEntropyAndTime.MixHardwareEntropy(UefiEntropyAndTime.EntropySourceCpuRng | UefiEntropyAndTime.EntropySourceCpuRdSeed, hwWords, 4, 0x99887766UL);
            Assert(UefiEntropyAndTime.SeedWord0 != preMix0, "MixHardwareEntropy must avalanche seed pool");
            Assert((UefiEntropyAndTime.EntropySourceFlags & UefiEntropyAndTime.EntropySourceCpuRng) != 0u, "CPU RNG bit missing after mix");
            Assert((UefiEntropyAndTime.EntropySourceFlags & UefiEntropyAndTime.EntropySourceCpuRdSeed) != 0u, "CPU RDSEED bit missing after mix");

            _mockRngMode = 1;
            UefiEntropyAndTime.CapturePreExitBootServices(&st, 0x2000UL);
            Assert((UefiEntropyAndTime.EntropySourceFlags & UefiEntropyAndTime.EntropySourceUefiRng) == 0u, "All-zero EFI_RNG output must be rejected");

            _mockRngMode = 2;
            UefiEntropyAndTime.CapturePreExitBootServices(&st, 0x3000UL);
            Assert((UefiEntropyAndTime.EntropySourceFlags & UefiEntropyAndTime.EntropySourceUefiRng) == 0u, "All-0xFF EFI_RNG output must be rejected");

            UefiEntropyAndTime.MixHardwareEntropy(0u, null, 0, 0x4444UL);
            Assert(UefiEntropyAndTime.EntropySourceFlags == 0u, "No hardware entropy must keep EntropySourceFlags == 0");
            Assert(UefiEntropyAndTime.SeedWord0 == 0UL && UefiEntropyAndTime.SeedWord7 == 0UL, "No hardware entropy must not synthesize seed words from cycle counter");

            UefiEntropyAndTime.Reset();
            TestBootSetAuthenticatorContracts();
        }

        /// <summary>Verifies <see cref="BootSetAuthenticator"/> accepts valid x64 and ARM64 signed boot sets and rejects every tamper, omission, arch mismatch, policy violation, and extra-SIP case.</summary>
        private static void TestBootSetAuthenticatorContracts()
        {
            ulong[] tags =
            [
                0x0000_0000_4943_4841UL,
                0x0045_4C4F_534E_4F43UL,
                0x0000_0000_0000_5346UL,
                0x0000_0000_0054_454EUL,
                0x0000_0000_454D_564EUL,
                0x5349_5652_4550_5553UL,
                0x0000_0000_4943_4858UL
            ];

            VerifyBootSetForArch(isArm64: false, expectedMachine: 0x8664u, tags);
            VerifyBootSetForArch(isArm64: true, expectedMachine: 0xAA64u, tags);
            VerifyBasaltSlotStateMachine();
            VerifyReleaseSigningSeparation();
        }

        /// <summary>Runs valid and adversarial <see cref="BootSetAuthenticator"/> cases for one target architecture.</summary>
        /// <param name="isArm64">True for ARM64, false for x64.</param>
        /// <param name="expectedMachine">PE32+ machine code (`0x8664` or `0xAA64`).</param>
        /// <param name="tags">Canonical 7 Base OS SIP tags.</param>
        private static void VerifyBootSetForArch(bool isArm64, uint expectedMachine, ulong[] tags)
        {
            byte[] kernel = MakeMinimalPe32Plus(expectedMachine, 0x10);
            byte[][] sips = new byte[7][];
            for (int i = 0; i < 7; i++)
            {
                sips[i] = MakeMinimalPe32Plus(expectedMachine, (byte)(0x20 + i));
            }
            string signedCfg = BootSetManifestBuilder.BuildSignedBootCfg(
                isArm64,
                "root=SUPERVISOR profile=default auto_halt=0",
                "1.0.0",
                kernel,
                sips);
            byte[] cfgBytes = System.Text.Encoding.ASCII.GetBytes(signedCfg);

            Assert(InvokeBootSetAuth(cfgBytes, false, expectedMachine, kernel, tags, sips) == BootSetAuthResult.Ok, "Valid signed boot set must authenticate");

            byte[] badCfg = (byte[])cfgBytes.Clone();
            badCfg[20] ^= 0x01;
            Assert(InvokeBootSetAuth(badCfg, false, expectedMachine, kernel, tags, sips) == BootSetAuthResult.BadSignature, "Modified BOOT.CFG must fail signature");

            byte[] unsignedCfg = System.Text.Encoding.ASCII.GetBytes("root=SUPERVISOR profile=default auto_halt=0\n");
            Assert(InvokeBootSetAuth(unsignedCfg, false, expectedMachine, kernel, tags, sips) == BootSetAuthResult.InvalidManifest, "Unsigned BOOT.CFG must fail");

            Assert(InvokeBootSetAuth(cfgBytes, true, expectedMachine, kernel, tags, sips) == BootSetAuthResult.LoadOptionsViolation, "Disallowed LoadOptions must fail");

            uint wrongMachine = isArm64 ? 0x8664u : 0xAA64u;
            Assert(InvokeBootSetAuth(cfgBytes, false, wrongMachine, kernel, tags, sips) == BootSetAuthResult.ArchMismatch, "Wrong architecture must fail");

            byte[] badKernel = (byte[])kernel.Clone();
            badKernel[200] ^= 0x01;
            Assert(InvokeBootSetAuth(cfgBytes, false, expectedMachine, badKernel, tags, sips) == BootSetAuthResult.KernelMismatch, "Modified kernel must fail");

            for (int i = 0; i < 7; i++)
            {
                byte[] orig = sips[i];
                byte[] tampered = (byte[])orig.Clone();
                tampered[200] ^= 0x01;
                sips[i] = tampered;
                Assert(InvokeBootSetAuth(cfgBytes, false, expectedMachine, kernel, tags, sips) == BootSetAuthResult.SipDigestMismatch, "Tampered SIP must fail");
                sips[i] = orig;

                byte[][] missingSips = new byte[6][];
                ulong[] missingTags = new ulong[6];
                int dst = 0;
                for (int j = 0; j < 7; j++)
                {
                    if (j == i)
                    {
                        continue;
                    }
                    missingSips[dst] = sips[j];
                    missingTags[dst] = tags[j];
                    dst++;
                }
                Assert(InvokeBootSetAuth(cfgBytes, false, expectedMachine, kernel, missingTags, missingSips) == BootSetAuthResult.IncompleteOrExtraSips, "Missing SIP must fail");
            }

            byte[][] extraSips = new byte[8][];
            ulong[] extraTags = new ulong[8];
            for (int i = 0; i < 7; i++)
            {
                extraSips[i] = sips[i];
                extraTags[i] = tags[i];
            }
            extraSips[7] = MakeMinimalPe32Plus(expectedMachine, 0x99);
            extraTags[7] = 0x4B48434E52454BUL;
            Assert(InvokeBootSetAuth(cfgBytes, false, expectedMachine, kernel, extraTags, extraSips) == BootSetAuthResult.IncompleteOrExtraSips, "Extra unauthorized image must fail");

            byte[] hwcheckCfg = System.Text.Encoding.ASCII.GetBytes(
                BootSetManifestBuilder.BuildSignedBootCfg(isArm64, "root=SUPERVISOR profile=hwcheck auto_halt=0", "1.0.0", kernel, sips));
            Assert(InvokeBootSetAuth(hwcheckCfg, false, expectedMachine, kernel, tags, sips) == BootSetAuthResult.Ok, "Signed hwcheck policy must authenticate");

            byte[] badPolicyCfg = System.Text.Encoding.ASCII.GetBytes(
                BootSetManifestBuilder.BuildSignedBootCfg(isArm64, "root=SUPERVISOR profile=memory-caps auto_halt=1", "1.0.0", kernel, sips));
            Assert(InvokeBootSetAuth(badPolicyCfg, false, expectedMachine, kernel, tags, sips) == BootSetAuthResult.PolicyViolation, "Disallowed Base OS policy must fail");

            byte[] swappedConsole = MakeMinimalPe32Plus(expectedMachine, 0xEE);
            byte[][] swappedSips = (byte[][])sips.Clone();
            swappedSips[1] = swappedConsole;
            string swappedConsoleHex = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(swappedConsole)).ToLowerInvariant();
            byte[] appendedSipCfg = System.Text.Encoding.ASCII.GetBytes(signedCfg + "# sip.CONSOLE.EXE=" + swappedConsoleHex + "\n");
            Assert(InvokeBootSetAuth(appendedSipCfg, false, expectedMachine, kernel, tags, swappedSips) == BootSetAuthResult.InvalidManifest, "Appended SIP hash after signature must fail");

            byte[] swappedKernel = MakeMinimalPe32Plus(expectedMachine, 0xEF);
            string swappedKernelHex = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(swappedKernel)).ToLowerInvariant();
            byte[] appendedKernelCfg = System.Text.Encoding.ASCII.GetBytes(signedCfg + "# kernel_sha256=" + swappedKernelHex + "\n");
            Assert(InvokeBootSetAuth(appendedKernelCfg, false, expectedMachine, swappedKernel, tags, sips) == BootSetAuthResult.InvalidManifest, "Appended kernel hash after signature must fail");

            byte[] appendedPolicyCfg = System.Text.Encoding.ASCII.GetBytes(signedCfg + "# policy=base-hwcheck\nroot=SUPERVISOR profile=hwcheck auto_halt=1 seed=0x1234 kpti=1\n");
            Assert(InvokeBootSetAuth(appendedPolicyCfg, false, expectedMachine, kernel, tags, sips) == BootSetAuthResult.InvalidManifest, "Appended policy and boot tokens after signature must fail");

            byte[] secondSigCfg = System.Text.Encoding.ASCII.GetBytes(signedCfg + "# sig_rsa2048=" + new string('0', 512) + "\n");
            Assert(InvokeBootSetAuth(secondSigCfg, false, expectedMachine, kernel, tags, sips) == BootSetAuthResult.InvalidManifest, "Second signature line must fail");

            byte[] trailingByteCfg = System.Text.Encoding.ASCII.GetBytes(signedCfg + " ");
            Assert(InvokeBootSetAuth(trailingByteCfg, false, expectedMachine, kernel, tags, sips) == BootSetAuthResult.InvalidManifest, "Single trailing byte after signature newline must fail");

            byte[] extraNewlineCfg = System.Text.Encoding.ASCII.GetBytes(signedCfg + "\n");
            Assert(InvokeBootSetAuth(extraNewlineCfg, false, expectedMachine, kernel, tags, sips) == BootSetAuthResult.InvalidManifest, "Extra trailing newline after signature line must fail");

            string crlfCfg = signedCfg.Replace("\n", "\r\n", StringComparison.Ordinal);
            byte[] crlfBytes = System.Text.Encoding.ASCII.GetBytes(crlfCfg);
            int crlfSigIdx = crlfCfg.IndexOf("# sig_rsa2048=", StringComparison.Ordinal);
            byte[] crlfPrefix = System.Text.Encoding.ASCII.GetBytes(crlfCfg[..crlfSigIdx]);
            byte[] crlfSig = AuthenticodePeSigner.SignSha256Pkcs1v15(crlfPrefix);
            byte[] validCrlfBytes = System.Text.Encoding.ASCII.GetBytes(crlfCfg[..crlfSigIdx] + "# sig_rsa2048=" + Convert.ToHexString(crlfSig).ToLowerInvariant() + "\r\n");
            Assert(InvokeBootSetAuth(validCrlfBytes, false, expectedMachine, kernel, tags, sips) == BootSetAuthResult.Ok, "Valid CRLF v0.1.0 layout with signature last must pass");

            byte[] noEolBytes = System.Text.Encoding.ASCII.GetBytes(signedCfg.TrimEnd('\n'));
            Assert(InvokeBootSetAuth(noEolBytes, false, expectedMachine, kernel, tags, sips) == BootSetAuthResult.Ok, "Valid signed layout with no trailing newline after signature must pass");

            int sigPos = signedCfg.IndexOf("# sig_rsa2048=", StringComparison.Ordinal);
            string validPrefix = signedCfg[..sigPos];
            string[] duplicateLines =
            [
                "# BASALT-BOOTSET-V1\n",
                isArm64 ? "# arch=arm64\n" : "# arch=x64\n",
                "# version=1.0.0\n",
                "# policy=base-default\n",
                "# kernel_sha256=" + Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(kernel)).ToLowerInvariant() + "\n",
                "# sip.CONSOLE.EXE=" + Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(sips[1])).ToLowerInvariant() + "\n"
            ];
            foreach (string dup in duplicateLines)
            {
                string dupPrefix = validPrefix + dup;
                byte[] dupSig = AuthenticodePeSigner.SignSha256Pkcs1v15(System.Text.Encoding.ASCII.GetBytes(dupPrefix));
                byte[] dupCfg = System.Text.Encoding.ASCII.GetBytes(dupPrefix + "# sig_rsa2048=" + Convert.ToHexString(dupSig).ToLowerInvariant() + "\n");
                Assert(InvokeBootSetAuth(dupCfg, false, expectedMachine, kernel, tags, sips) == BootSetAuthResult.InvalidManifest, $"Repeated manifest field '{dup.Trim()}' must fail");
            }

            string badHwPrefix = validPrefix.Replace("# policy=base-default\n", "# policy=base-hwcheck\n", StringComparison.Ordinal);
            byte[] badHwSig = AuthenticodePeSigner.SignSha256Pkcs1v15(System.Text.Encoding.ASCII.GetBytes(badHwPrefix));
            byte[] badHwCfg = System.Text.Encoding.ASCII.GetBytes(badHwPrefix + "# sig_rsa2048=" + Convert.ToHexString(badHwSig).ToLowerInvariant() + "\n");
            Assert(InvokeBootSetAuth(badHwCfg, false, expectedMachine, kernel, tags, sips) == BootSetAuthResult.PolicyViolation, "base-hwcheck without profile=hwcheck must fail");
        }

        /// <summary>Verifies <see cref="BasaltSlotState"/> CRC-32 serialization, corruption rejection, and all A/B trial/rollback/promotion transitions.</summary>
        private static void VerifyBasaltSlotStateMachine()
        {
            byte* buf = stackalloc byte[BasaltSlotState.SlotRecordBytes];
            BasaltSlotRecord rec = new BasaltSlotRecord
            {
                Magic = BasaltSlotState.ExpectedMagic,
                Version = BasaltSlotState.ExpectedVersion,
                State = BootSlotLifecycleState.TrialPending,
                Sequence = 10UL,
                AttemptsRemaining = 1u,
                PendingOtaStampSec = 1800000500UL,
                ConfirmedOtaStampSec = 1800000100UL
            };
            BasaltSlotState.Serialize(in rec, buf);
            Assert(BasaltSlotState.TryParse(buf, BasaltSlotState.SlotRecordBytes, out BasaltSlotRecord parsed), "Valid slot state must parse");
            Assert(parsed.State == BootSlotLifecycleState.TrialPending, "Parsed state mismatch");
            Assert(parsed.Sequence == 10UL && parsed.AttemptsRemaining == 1u, "Parsed sequence/attempts mismatch");
            Assert(parsed.PendingOtaStampSec == 1800000500UL && parsed.ConfirmedOtaStampSec == 1800000100UL, "Parsed stamps mismatch");

            buf[20] ^= 0x01;
            Assert(!BasaltSlotState.TryParse(buf, BasaltSlotState.SlotRecordBytes, out _), "Corrupt slot state CRC must be rejected");
            buf[20] ^= 0x01;

            BasaltSlotState.EvaluateBootAction(hasSlotFile: false, in parsed, hasMatchingVolatileHandoff: false, out BootSlotAction act, out _);
            Assert(act == BootSlotAction.BootPrimaryFallbackPrev, "Missing slot file must boot primary");

            BasaltSlotState.EvaluateBootAction(hasSlotFile: true, in parsed, hasMatchingVolatileHandoff: false, out act, out BasaltSlotRecord next);
            Assert(act == BootSlotAction.ChainloadNextAsTrial, "TrialPending with attempts must chainload NEXT");
            Assert(next.State == BootSlotLifecycleState.TrialBooting && next.AttemptsRemaining == 0u && next.Sequence == 11UL, "TrialPending transition mismatch");

            BasaltSlotState.EvaluateBootAction(hasSlotFile: true, in next, hasMatchingVolatileHandoff: true, out act, out _);
            Assert(act == BootSlotAction.BootNextSlotDirectly, "TrialBooting with volatile handoff must boot NEXT directly");

            BasaltSlotState.EvaluateBootAction(hasSlotFile: true, in next, hasMatchingVolatileHandoff: false, out act, out BasaltSlotRecord rolled);
            Assert(act == BootSlotAction.RollbackFailedTrial, "Unconfirmed TrialBooting without handoff must roll back");
            Assert(rolled.State == BootSlotLifecycleState.RolledBack && rolled.ConfirmedOtaStampSec == 1800000100UL && rolled.PendingOtaStampSec == 0UL, "Rollback must preserve confirmed floor and clear pending");

            BasaltSlotRecord zeroAttempts = parsed;
            zeroAttempts.AttemptsRemaining = 0u;
            BasaltSlotState.EvaluateBootAction(hasSlotFile: true, in zeroAttempts, hasMatchingVolatileHandoff: false, out act, out BasaltSlotRecord rbZero);
            Assert(act == BootSlotAction.RollbackFailedTrial && rbZero.State == BootSlotLifecycleState.RolledBack, "TrialPending with zero attempts must roll back");

            BasaltSlotRecord promoting = parsed;
            promoting.State = BootSlotLifecycleState.Promoting;
            BasaltSlotState.EvaluateBootAction(hasSlotFile: true, in promoting, hasMatchingVolatileHandoff: false, out act, out BasaltSlotRecord promNext);
            Assert(act == BootSlotAction.ChainloadNextForPromotion && promNext.State == BootSlotLifecycleState.Promoting && promNext.Sequence == 11UL, "Promoting without handoff must chainload NEXT to finish promotion");

            BasaltSlotState.EvaluateBootAction(hasSlotFile: true, in promoting, hasMatchingVolatileHandoff: true, out act, out _);
            Assert(act == BootSlotAction.BootNextSlotDirectly, "Promoting with volatile handoff must boot NEXT directly");

            BasaltSlotRecord confirmed = parsed;
            confirmed.State = BootSlotLifecycleState.Confirmed;
            BasaltSlotState.EvaluateBootAction(hasSlotFile: true, in confirmed, hasMatchingVolatileHandoff: false, out act, out _);
            Assert(act == BootSlotAction.BootPrimaryFallbackPrev, "Confirmed state must boot primary");
        }

        /// <summary>Verifies fail-closed external release signing, key generation, public-only anchor validation, dynamic Authenticode verification, and dev/release isolation.</summary>
        private static void VerifyReleaseSigningSeparation()
        {
            Assert(!ImageBuilderOptions.TryParse(["--release-signing"], out _, out _), "Release signing without key dir must fail");
            Assert(!ImageBuilderOptions.TryParse(["--release-signing", "--unsigned-only", "--release-keys-dir", "ext"], out _, out _), "Conflicting signing flags must fail");
            Assert(!ImageBuilderOptions.TryParse(["--release-anchors-dir", "ext-pub"], out _, out _), "Release anchors without --release-signing or --unsigned-only must fail");
            Assert(!ImageBuilderOptions.TryParse(["--keygen-release-keys", "ext-k", "--release-signing", "--release-keys-dir", "ext-k"], out _, out _), "Keygen cannot combine with --release-signing");
            Assert(ImageBuilderOptions.TryParse(["--unsigned-only", "--release-anchors-dir", "ext-pub", "--out-dir", "ext-out"], out ImageBuilderOptions parsedUnsigned, out _) && parsedUnsigned.ReleaseAnchorsDir == "ext-pub" && parsedUnsigned.CustomArtifactsDir == "ext-out", "Anchored unsigned options must parse cleanly");

            string repoRoot = System.IO.Directory.GetCurrentDirectory();
            string inRepoDir = System.IO.Path.Combine(repoRoot, "artifacts", "in-repo-keys-test");
            bool threwInRepo = false;
            try
            {
                ReleaseSigningProvider.ActivateExternalReleaseKeys(inRepoDir, repoRoot);
            }
            catch (InvalidOperationException)
            {
                threwInRepo = true;
            }
            Assert(threwInRepo, "In-repo release key directory must be rejected");

            bool threwKeygenInRepo = false;
            try
            {
                ReleaseTrustAnchorGenerator.GenerateReleaseKeySet(inRepoDir, repoRoot);
            }
            catch (InvalidOperationException)
            {
                threwKeygenInRepo = true;
            }
            Assert(threwKeygenInRepo, "In-repo keygen directory must be rejected");

            string tempKeysDir = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "basalt-relkeys-test-" + System.Guid.NewGuid().ToString("N"));
            string tempOutDir = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "basalt-relsec-test-" + System.Guid.NewGuid().ToString("N"));
            try
            {
                ReleaseTrustAnchorGenerator.GenerateReleaseKeySet(tempKeysDir, repoRoot);
                bool threwOverwrite = false;
                try
                {
                    ReleaseTrustAnchorGenerator.GenerateReleaseKeySet(tempKeysDir, repoRoot);
                }
                catch (InvalidOperationException)
                {
                    threwOverwrite = true;
                }
                Assert(threwOverwrite, "Keygen must refuse to overwrite existing release keys");

                string pubDir = System.IO.Path.Combine(tempKeysDir, "public-anchors");
                ReleaseTrustAnchorGenerator.ValidateAndReadPublicAnchors(pubDir, out byte[] dbMod, out byte[] t1Anchor);
                Assert(dbMod.Length == 256 && t1Anchor.Length == 64, "Public anchors must have expected lengths");

                string badPubDir = System.IO.Path.Combine(tempOutDir, "bad-pub");
                System.IO.Directory.CreateDirectory(badPubDir);
                System.IO.File.WriteAllBytes(System.IO.Path.Combine(badPubDir, "db.modulus.bin"), AuthenticodePeSigner.GetDevDbPublicModulus256());
                System.IO.File.WriteAllBytes(System.IO.Path.Combine(badPubDir, "tier1-root.anchor.bin"), t1Anchor);
                bool threwDevAnchor = false;
                try
                {
                    ReleaseTrustAnchorGenerator.ValidateAndReadPublicAnchors(badPubDir, out _, out _);
                }
                catch (InvalidOperationException)
                {
                    threwDevAnchor = true;
                }
                Assert(threwDevAnchor, "Public anchor validator must reject dev DB modulus");

                System.IO.File.WriteAllBytes(System.IO.Path.Combine(badPubDir, "db.modulus.bin"), dbMod);
                System.IO.File.WriteAllBytes(System.IO.Path.Combine(badPubDir, "tier1-root.anchor.bin"), BpkgBundleBuilder.ComputeDevTier1RootAnchor());
                bool threwDevT1 = false;
                try
                {
                    ReleaseTrustAnchorGenerator.ValidateAndReadPublicAnchors(badPubDir, out _, out _);
                }
                catch (InvalidOperationException)
                {
                    threwDevT1 = true;
                }
                Assert(threwDevT1, "Public anchor validator must reject dev Tier-1 root anchor");

                string genDir = System.IO.Path.Combine(tempOutDir, "gen-anchors");
                ReleaseTrustAnchorGenerator.WriteGeneratedAnchorSources(genDir, dbMod, t1Anchor, out string csPath, out string gsPath);
                Assert(System.IO.File.Exists(csPath) && System.IO.File.Exists(gsPath), "Generated anchor source files must exist");
                string csText = System.IO.File.ReadAllText(csPath);
                string gsText = System.IO.File.ReadAllText(gsPath);
                Assert(csText.Contains("PopulateDbModulusBytes", StringComparison.Ordinal) && gsText.Contains("WriteTier1RootAnchor", StringComparison.Ordinal), "Generated anchor sources must expose expected entrypoints");

                byte[] kernel = MakeMinimalPe32Plus(0x8664u, 0x10);
                byte[] authPe = AuthenticodeAndInstallerTests.BuildSyntheticPe32Plus(0x8664);
                byte[] devSignedPe = AuthenticodePeSigner.SignPeBytes(authPe);
                Assert(AuthenticodePeSigner.VerifyPeBytes(devSignedPe), "Dev PE signature must verify under dev key");

                ReleaseSigningProvider.ActivateExternalReleaseKeys(tempKeysDir, repoRoot);
                Assert(ReleaseSigningProvider.IsReleaseModeActive, "Release mode must report active");
                byte[] relSignedPe = AuthenticodePeSigner.SignPeBytes(authPe);
                Assert(AuthenticodePeSigner.VerifyPeBytes(relSignedPe), "Release PE signature must verify with dynamic issuer and serial");
                Assert(!AuthenticodePeSigner.VerifyPeBytes(devSignedPe), "Release verifier must reject dev-signed PE");

                string secOut = System.IO.Path.Combine(tempOutDir, "secboot-full");
                AuthenticodePeSigner.EmitSecureBootArtifacts(secOut);
                Assert(System.IO.File.Exists(System.IO.Path.Combine(secOut, "PK.auth")) && System.IO.File.Exists(System.IO.Path.Combine(secOut, "db.auth")), "Release key set with PK/KEK must emit full .auth artifacts");

                byte[][] sips = new byte[7][];
                ulong[] tags =
                [
                    0x0000_0000_4943_4841UL,
                    0x0045_4C4F_534E_4F43UL,
                    0x0000_0000_0000_5346UL,
                    0x0000_0000_0054_454EUL,
                    0x0000_0000_454D_564EUL,
                    0x5349_5652_4550_5553UL,
                    0x0000_0000_4943_4858UL
                ];
                for (int i = 0; i < 7; i++)
                {
                    sips[i] = MakeMinimalPe32Plus(0x8664u, (byte)(0x20 + i));
                }
                byte[] relCfg = System.Text.Encoding.ASCII.GetBytes(
                    BootSetManifestBuilder.BuildSignedBootCfg(false, "root=SUPERVISOR profile=default auto_halt=0", "1.0.0", kernel, sips));
                Assert(InvokeBootSetAuth(relCfg, false, 0x8664u, kernel, tags, sips) == BootSetAuthResult.BadSignature, "Dev verifier must reject external release-signed BOOT.CFG");

                ReleaseSigningProvider.ResetToDevSigning();
                Assert(!AuthenticodePeSigner.VerifyPeBytes(relSignedPe), "Dev verifier must reject release-signed PE");

                string noPkKeysDir = System.IO.Path.Combine(tempOutDir, "no-pk-keys");
                System.IO.Directory.CreateDirectory(noPkKeysDir);
                foreach (string f in new[] { "db.key.pem", "db.cert.der", "tier1-root.ed448.seed", "tier1-root.mldsa87.seed", "tier1-rel.ed448.seed", "tier1-rel.mldsa87.seed" })
                {
                    System.IO.File.Copy(System.IO.Path.Combine(tempKeysDir, f), System.IO.Path.Combine(noPkKeysDir, f));
                }
                ReleaseSigningProvider.ActivateExternalReleaseKeys(noPkKeysDir, repoRoot);
                string secDbOnly = System.IO.Path.Combine(tempOutDir, "secboot-dbonly");
                AuthenticodePeSigner.EmitSecureBootArtifacts(secDbOnly);
                Assert(System.IO.File.Exists(System.IO.Path.Combine(secDbOnly, "db.cer")) && !System.IO.File.Exists(System.IO.Path.Combine(secDbOnly, "PK.auth")), "Release mode without PK/KEK must not emit dev PK/KEK auth files");

                System.IO.File.Copy(System.IO.Path.Combine(tempKeysDir, "pk.cert.der"), System.IO.Path.Combine(noPkKeysDir, "db.cert.der"), overwrite: true);
                bool threwMismatch = false;
                try
                {
                    ReleaseSigningProvider.ActivateExternalReleaseKeys(noPkKeysDir, repoRoot);
                }
                catch (InvalidOperationException)
                {
                    threwMismatch = true;
                }
                Assert(threwMismatch, "Mismatched db.cert.der and db.key.pem must be rejected");

                System.IO.File.Copy(System.IO.Path.Combine(tempKeysDir, "db.cert.der"), System.IO.Path.Combine(noPkKeysDir, "db.cert.der"), overwrite: true);
                System.IO.File.WriteAllBytes(System.IO.Path.Combine(noPkKeysDir, "tier1-root.ed448.seed"), BpkgBundleBuilder.DevTier1RootEdSeed);
                bool threwDevSeed = false;
                try
                {
                    ReleaseSigningProvider.ActivateExternalReleaseKeys(noPkKeysDir, repoRoot);
                }
                catch (InvalidOperationException)
                {
                    threwDevSeed = true;
                }
                Assert(threwDevSeed, "Release signing must reject development Tier-1 root seeds");
            }
            finally
            {
                ReleaseSigningProvider.ResetToDevSigning();
                if (System.IO.Directory.Exists(tempKeysDir))
                {
                    System.IO.Directory.Delete(tempKeysDir, recursive: true);
                }
                if (System.IO.Directory.Exists(tempOutDir))
                {
                    System.IO.Directory.Delete(tempOutDir, recursive: true);
                }
            }
        }

        /// <summary>Invokes <see cref="BootSetAuthenticator.VerifyBootSet"/> over managed test byte arrays.</summary>
        /// <param name="cfgBytes">ASCII `BOOT.CFG` bytes.</param>
        /// <param name="loadOptsForbidden">Simulated LoadOptions policy violation flag.</param>
        /// <param name="expectedMachine">Expected PE32+ machine code.</param>
        /// <param name="kernelBytes">Kernel image bytes.</param>
        /// <param name="tags">Staged SIP tags.</param>
        /// <param name="sips">Staged SIP byte arrays.</param>
        /// <returns>Authentication outcome.</returns>
        private static BootSetAuthResult InvokeBootSetAuth(
            byte[] cfgBytes,
            bool loadOptsForbidden,
            uint expectedMachine,
            byte[] kernelBytes,
            ulong[] tags,
            byte[][] sips)
        {
            BootConfig parsed = BootOptions.CreateDefault();
            fixed (byte* cfgPtr = cfgBytes)
            fixed (byte* kernPtr = kernelBytes)
            fixed (ulong* tagPtr = tags)
            {
                if (BootSetAuthenticator.TryGetSignedLength(cfgPtr, cfgBytes.Length, out int signedLen))
                {
                    BootOptions.ParseAscii(cfgPtr, signedLen, BootConfigSource.BootCfgFile, ref parsed);
                }
                byte** dataPtrs = stackalloc byte*[sips.Length];
                nuint* lens = stackalloc nuint[sips.Length];
                System.Runtime.InteropServices.GCHandle[] pins = new System.Runtime.InteropServices.GCHandle[sips.Length];
                try
                {
                    for (int i = 0; i < sips.Length; i++)
                    {
                        pins[i] = System.Runtime.InteropServices.GCHandle.Alloc(sips[i], System.Runtime.InteropServices.GCHandleType.Pinned);
                        dataPtrs[i] = (byte*)pins[i].AddrOfPinnedObject();
                        lens[i] = (nuint)sips[i].Length;
                    }
                    return BootSetAuthenticator.VerifyBootSet(
                        cfgPtr,
                        cfgBytes.Length,
                        in parsed,
                        loadOptsForbidden,
                        expectedMachine,
                        kernPtr,
                        (nuint)kernelBytes.Length,
                        (uint)sips.Length,
                        tagPtr,
                        dataPtrs,
                        lens);
                }
                finally
                {
                    for (int i = 0; i < pins.Length; i++)
                    {
                        if (pins[i].IsAllocated)
                        {
                            pins[i].Free();
                        }
                    }
                }
            }
        }

        /// <summary>Builds a minimal 256-byte synthetic PE32+ header buffer for unit testing <see cref="BootSetAuthenticator"/>.</summary>
        /// <param name="machine">COFF machine identifier (`0x8664` or `0xAA64`).</param>
        /// <param name="salt">Payload byte making each test image digest distinct.</param>
        /// <returns>256-byte synthetic PE32+ array.</returns>
        private static byte[] MakeMinimalPe32Plus(uint machine, byte salt)
        {
            byte[] pe = new byte[256];
            pe[0] = (byte)'M';
            pe[1] = (byte)'Z';
            pe[0x3C] = 0x80;
            pe[0x80] = (byte)'P';
            pe[0x81] = (byte)'E';
            pe[0x84] = (byte)(machine & 0xFFu);
            pe[0x85] = (byte)((machine >> 8) & 0xFFu);
            pe[0x98] = 0x0B;
            pe[0x99] = 0x02;
            pe[200] = salt;
            return pe;
        }

        /// <summary>Unmanaged UEFI RuntimeServices.GetTime mock callback.</summary>
        /// <param name="time">Destination EFI_TIME pointer.</param>
        /// <param name="capabilities">Optional capabilities pointer.</param>
        /// <returns>Mock UEFI status code.</returns>
        [UnmanagedCallersOnly]
        private static ulong MockGetTime(EfiTime* time, void* capabilities)
        {
            if (time != null)
            {
                *time = _mockTime;
            }
            return _mockTimeStatus;
        }

        /// <summary>Unmanaged UEFI BootServices.LocateProtocol mock callback resolving <see cref="EfiGuids.RngProtocol"/>.</summary>
        /// <param name="protocol">Requested protocol GUID pointer.</param>
        /// <param name="registration">Optional registration pointer.</param>
        /// <param name="iface">Receives protocol interface pointer.</param>
        /// <returns>Zero on match, or non-zero UEFI not-found error.</returns>
        [UnmanagedCallersOnly]
        private static ulong MockLocateProtocol(EfiGuid* protocol, void* registration, void** iface)
        {
            EfiGuid expected = EfiGuids.RngProtocol;
            if (protocol != null && protocol->EqualsGuid(in expected) && iface != null)
            {
                fixed (EfiRngProtocol* ptr = &_mockRngProto)
                {
                    *iface = ptr;
                }
                return 0UL;
            }
            return 0x800000000000000EUL;
        }

        /// <summary>Unmanaged UEFI EFI_RNG_PROTOCOL.GetRNG mock callback exercising valid, all-zero, and all-0xFF outputs.</summary>
        /// <param name="self">Protocol instance pointer.</param>
        /// <param name="algorithm">Optional algorithm GUID pointer.</param>
        /// <param name="length">Requested output byte length.</param>
        /// <param name="buffer">Destination byte buffer.</param>
        /// <returns>Zero on success, or non-zero error status.</returns>
        [UnmanagedCallersOnly]
        private static ulong MockGetRng(EfiRngProtocol* self, EfiGuid* algorithm, nuint length, byte* buffer)
        {
            if (_mockRngMode == 3 || buffer == null)
            {
                return 0x8000000000000007UL;
            }
            for (nuint i = 0; i < length; i++)
            {
                buffer[i] = _mockRngMode switch
                {
                    1 => 0x00,
                    2 => 0xFF,
                    _ => (byte)((i * 37u + 0x5Au) & 0xFFu)
                };
            }
            return 0UL;
        }
    }
}
