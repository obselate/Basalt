using System;
using System.Text;
using Basalt.Kernel.Capabilities;
using Basalt.Sdk;
using Basalt.Sdk.Abi;

namespace Basalt.Kernel.Tests
{
    /// <summary>Verifies CLR interoperability, RFC 6234 SHA-256 and RFC 4231 HMAC-SHA256 KATs, UTC ISO-8601 formatting, and Ring-0 ABI enum parity for C# `Basalt.Sdk.Abi` and `Basalt.Sdk`.</summary>
    internal static class BasaltSdkTests
    {
        /// <summary>Executes all Layer-0 ABI and Layer-1 Core SDK host verification checks.</summary>
        internal static void RunAll()
        {
            VerifyAbiStatusParity();
            VerifySha256AndHmacKats();
            VerifyConstantTimeEquals();
            VerifyUtcClockFormatting();
            Console.WriteLine("[HOST-TEST] Basalt.Sdk.Abi + Basalt.Sdk Layer-1 CLR/crypto/clock checks ok");
        }

        /// <summary>Verifies every `BasaltStatus` code in `Basalt.Sdk.Abi` matches Ring-0 `KernelStatus` numerically.</summary>
        private static void VerifyAbiStatusParity()
        {
            Assert((long)BasaltStatus.Ok == (long)KernelStatus.Ok, "Ok status mismatch");
            Assert((long)BasaltStatus.InvalidArgument == (long)KernelStatus.InvalidArgument, "InvalidArgument mismatch");
            Assert((long)BasaltStatus.InvalidHandle == (long)KernelStatus.InvalidHandle, "InvalidHandle mismatch");
            Assert((long)BasaltStatus.AccessDenied == (long)KernelStatus.AccessDenied, "AccessDenied mismatch");
            Assert((long)BasaltStatus.WxViolation == (long)KernelStatus.WxViolation, "WxViolation mismatch");
            Assert((long)BasaltStatus.OutOfMemory == (long)KernelStatus.OutOfMemory, "OutOfMemory mismatch");
            Assert((long)BasaltStatus.InvalidSyscallOrigin == (long)KernelStatus.InvalidSyscallOrigin, "InvalidSyscallOrigin mismatch");
            Assert((long)BasaltStatus.Revoked == (long)KernelStatus.Revoked, "Revoked mismatch");
            Assert((long)BasaltStatus.IommuRequired == (long)KernelStatus.IommuRequired, "IommuRequired mismatch");
            Assert((long)BasaltStatus.TimedOut == (long)KernelStatus.TimedOut, "TimedOut mismatch");
            Assert((long)BasaltStatus.PeerClosed == (long)KernelStatus.PeerClosed, "PeerClosed mismatch");
            Assert((long)BasaltStatus.Busy == (long)KernelStatus.Busy, "Busy mismatch");
            Assert((long)BasaltStatus.HardwareError == (long)KernelStatus.HardwareError, "HardwareError mismatch");
            Assert((uint)PackageCapability.PciNetwork == 256U && (uint)PackageCapability.PciComms == 512U, "PackageCapability bit mismatch");
        }

        /// <summary>Verifies RFC 6234 SHA-256 and RFC 4231 Test Case 2 HMAC-SHA256 known-answer vectors over plain CLR spans.</summary>
        private static void VerifySha256AndHmacKats()
        {
            byte[] abc = Encoding.ASCII.GetBytes("abc");
            byte[] digest = new byte[32];
            BasaltCrypto.Sha256(abc, digest);
            string hex = Convert.ToHexString(digest).ToLowerInvariant();
            Assert(
                hex == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                $"SHA-256('abc') KAT mismatch: {hex}");

            byte[] key = Encoding.ASCII.GetBytes("Jefe");
            byte[] msg = Encoding.ASCII.GetBytes("what do ya want for nothing?");
            byte[] mac = new byte[32];
            BasaltCrypto.HmacSha256(key, msg, mac);
            string macHex = Convert.ToHexString(mac).ToLowerInvariant();
            Assert(
                macHex == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
                $"RFC 4231 HMAC-SHA256 TC2 mismatch: {macHex}");
        }

        /// <summary>Verifies constant-time equality over spans and slices.</summary>
        private static void VerifyConstantTimeEquals()
        {
            byte[] a = [1, 2, 3, 4, 5, 6];
            byte[] b = [1, 2, 3, 4, 5, 6];
            byte[] c = [1, 2, 3, 4, 5, 7];
            Assert(BasaltCrypto.ConstantTimeEquals(a, b), "Expected equal spans to match");
            Assert(!BasaltCrypto.ConstantTimeEquals(a, c), "Expected differing spans to fail");
            Assert(BasaltCrypto.ConstantTimeEquals(a, 1, c, 1, 4), "Expected matching sub-slices to match");
            Assert(!BasaltCrypto.ConstantTimeEquals(a, 1, c, 1, 5), "Expected differing sub-slices to fail");
        }

        /// <summary>Verifies zero-allocation ISO-8601 UTC formatting and Gregorian calendar round-trip.</summary>
        private static void VerifyUtcClockFormatting()
        {
            Assert(BasaltClock.TryCalendarToUnixSeconds(2026U, 12U, 18U, 22U, 30U, 45U, out ulong unixSec), "Calendar conversion failed");
            byte[] buf = new byte[20];
            int n = BasaltClock.FormatIso8601Utc(unixSec, buf.AsSpan());
            Assert(n == 20, "FormatIso8601Utc expected 20 bytes");
            string iso = Encoding.ASCII.GetString(buf, 0, n);
            Assert(iso == "2026-12-18T22:30:45Z", $"ISO-8601 UTC round-trip mismatch: {iso}");
        }

        /// <summary>Asserts a Boolean invariant and throws on failure.</summary>
        /// <param name="condition">Invariant expression that must hold true.</param>
        /// <param name="message">Diagnostic failure description.</param>
        private static void Assert(bool condition, string message)
        {
            if (!condition)
            {
                throw new InvalidOperationException($"BasaltSdkTests: {message}");
            }
        }
    }
}
