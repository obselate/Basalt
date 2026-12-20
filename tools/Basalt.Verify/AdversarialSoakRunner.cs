using System;
using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;

namespace Basalt.Verify
{
    /// <summary>Executes multi-round or time-bounded randomized red-team adversarial soaks across host fuzzers and live x86_64/ARM64 QEMU suites without rebuilding immutable EFI images between rounds.</summary>
    internal static class AdversarialSoakRunner
    {
        /// <summary>Runs a host-only randomized soak executing all 25 Basalt.Kernel.Tests suites with fresh seeds per round.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="testsProj">Path to Basalt.Kernel.Tests.csproj.</param>
        /// <param name="options">Parsed verification and soak options.</param>
        internal static void RunHostOnly(string repoRoot, string testsProj, VerifyOptions options)
        {
            RunLoop(repoRoot, null, testsProj, null, null, null, options);
        }

        /// <summary>Runs a full randomized adversarial soak across host suites and live x86_64/ARM64 QEMU modes against already-verified immutable EFI images.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="imageBuilderDll">Compiled Basalt.ImageBuilder.dll path.</param>
        /// <param name="testsProj">Path to Basalt.Kernel.Tests.csproj.</param>
        /// <param name="bootEfi">Immutable BOOTX64.EFI path.</param>
        /// <param name="arm64BootEfi">Immutable BOOTAA64.EFI path.</param>
        /// <param name="expectedSha256">Verified SHA-256 digest of BOOTX64.EFI.</param>
        /// <param name="options">Parsed verification and soak options.</param>
        internal static void RunFull(
            string repoRoot,
            string imageBuilderDll,
            string testsProj,
            string bootEfi,
            string arm64BootEfi,
            string expectedSha256,
            VerifyOptions options)
        {
            RunLoop(repoRoot, imageBuilderDll, testsProj, bootEfi, arm64BootEfi, expectedSha256, options);
        }

        /// <summary>Executes the soak round loop until the requested round count or wall-clock minute budget is reached.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="imageBuilderDll">Compiled Basalt.ImageBuilder.dll path, or null for host-only soak.</param>
        /// <param name="testsProj">Path to Basalt.Kernel.Tests.csproj.</param>
        /// <param name="bootEfi">Immutable BOOTX64.EFI path, or null for host-only soak.</param>
        /// <param name="arm64BootEfi">Immutable BOOTAA64.EFI path, or null for host-only soak.</param>
        /// <param name="expectedSha256">Expected SHA-256 digest of BOOTX64.EFI, or null for host-only soak.</param>
        /// <param name="options">Parsed verification and soak options.</param>
        private static void RunLoop(
            string repoRoot,
            string? imageBuilderDll,
            string testsProj,
            string? bootEfi,
            string? arm64BootEfi,
            string? expectedSha256,
            VerifyOptions options)
        {
            bool runQemu = !options.SoakHostOnly &&
                imageBuilderDll != null &&
                bootEfi != null &&
                arm64BootEfi != null &&
                expectedSha256 != null;
            Stopwatch sw = Stopwatch.StartNew();
            TimeSpan timeLimit = options.SoakMinutes > 0
                ? TimeSpan.FromMinutes(options.SoakMinutes)
                : TimeSpan.MaxValue;
            int maxRounds = options.SoakRounds > 0 ? options.SoakRounds : int.MaxValue;
            ulong totalHostOps = 0UL;
            int completedRounds = 0;

            Console.WriteLine(
                $"[SOAK] Starting Basalt red-team soak (rounds={(options.SoakRounds > 0 ? options.SoakRounds.ToString(CultureInfo.InvariantCulture) : "time-bounded")}, minutes={options.SoakMinutes}, host_ops={options.SoakHostOps}, live_qemu={(runQemu ? 1 : 0)}, arm64={(runQemu && options.SoakIncludeArm64 ? 1 : 0)})");

            for (int round = 1; round <= maxRounds; round++)
            {
                if (round > 1 && sw.Elapsed >= timeLimit)
                {
                    break;
                }

                ulong roundSeed = NextRoundSeed(options, round);
                string seedHex = $"0x{roundSeed:X16}";
                Console.WriteLine($"[SOAK] Round {round} seed={seedHex} elapsed={sw.Elapsed.TotalSeconds:F1}s");

                string currentStep = "host-tests";
                try
                {
                    ProcessRunner.RunChecked("dotnet", [
                        "run", "--no-build", "--project", testsProj, "-c", "Release", "--",
                        "--seed", seedHex,
                        "--ops", options.SoakHostOps.ToString(CultureInfo.InvariantCulture)
                    ], repoRoot);
                    totalHostOps += options.SoakHostOps;

                    if (runQemu)
                    {
                        currentStep = "memory-caps";
                        QemuCheckRunner.RunMode(repoRoot, imageBuilderDll!, bootEfi!, "memory-caps", roundSeed, seedHex, expectedSha256!);

                        currentStep = "abi-chaos";
                        QemuCheckRunner.RunMode(repoRoot, imageBuilderDll!, bootEfi!, "abi-chaos", roundSeed, seedHex, expectedSha256!);

                        currentStep = "adversarial-r0";
                        QemuCheckRunner.RunMode(repoRoot, imageBuilderDll!, bootEfi!, "adversarial-r0", roundSeed, seedHex, expectedSha256!);

                        currentStep = "boot";
                        QemuCheckRunner.RunMode(repoRoot, imageBuilderDll!, bootEfi!, "boot", roundSeed, seedHex, expectedSha256!, includeShippableBase: false);

                        if (round == 1 || (round % 4) == 0)
                        {
                            currentStep = "quota-fairness";
                            QemuCheckRunner.RunMode(repoRoot, imageBuilderDll!, bootEfi!, "quota-fairness", roundSeed, seedHex, expectedSha256!);

                            currentStep = "full-bcl";
                            QemuCheckRunner.RunMode(repoRoot, imageBuilderDll!, bootEfi!, "full-bcl", roundSeed, seedHex, expectedSha256!);
                        }

                        if (options.SoakIncludeArm64)
                        {
                            currentStep = "arm64-checks";
                            QemuArm64CheckRunner.RunSoakRound(repoRoot, imageBuilderDll!, arm64BootEfi!, roundSeed, seedHex);
                        }

                        if (!string.Equals(ProcessRunner.ComputeSha256(bootEfi!), expectedSha256, StringComparison.Ordinal))
                        {
                            throw new InvalidOperationException("BOOTX64.EFI digest changed during adversarial soak round");
                        }
                    }
                }
                catch (Exception ex)
                {
                    string repro = currentStep == "host-tests"
                        ? $"dotnet run --project tests/Basalt.Kernel.Tests/Basalt.Kernel.Tests.csproj -c Release -- --seed {seedHex} --ops {options.SoakHostOps}"
                        : $"dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- {currentStep} --seed {seedHex}";
                    Console.Error.WriteLine($"[SOAK-FAIL] Round {round} failed in {currentStep} (seed={seedHex}): {ex.Message}");
                    Console.Error.WriteLine($"[SOAK-REPRO] {repro}");
                    throw;
                }

                completedRounds = round;
                if (sw.Elapsed >= timeLimit)
                {
                    break;
                }
            }

            Console.WriteLine($"[SOAK] Completed {completedRounds} adversarial rounds cleanly in {sw.Elapsed.TotalSeconds:F1}s (total_host_ops={totalHostOps})");
        }

        /// <summary>Produces a non-zero 64-bit round seed derived deterministically from an explicit --seed or drawn from the OS CSPRNG.</summary>
        /// <param name="options">Parsed soak options.</param>
        /// <param name="round">One-based soak round index.</param>
        /// <returns>Non-zero 64-bit PRNG seed for the round.</returns>
        private static ulong NextRoundSeed(VerifyOptions options, int round)
        {
            if (options.HasExplicitSeed)
            {
                if (round == 1)
                {
                    return options.Seed;
                }
                ulong z = options.Seed + (unchecked((ulong)round) * 0x9E3779B97F4A7C15UL);
                z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9UL;
                z = (z ^ (z >> 27)) * 0x94D049BB133111EBUL;
                z ^= z >> 31;
                return z == 0UL ? VerifyOptions.DefaultSeed : z;
            }

            Span<byte> buf = stackalloc byte[8];
            RandomNumberGenerator.Fill(buf);
            ulong value = BinaryPrimitives.ReadUInt64LittleEndian(buf);
            return value == 0UL ? VerifyOptions.DefaultSeed : value;
        }
    }
}
