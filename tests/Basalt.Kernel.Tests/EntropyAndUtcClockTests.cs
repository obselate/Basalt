using System;
using System.Runtime.InteropServices;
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

            UefiEntropyAndTime.Reset();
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
