using System;
using System.IO;

namespace Basalt.Verify
{
    /// <summary>Entry point orchestrating host tests, /Brepro checks, 5-assembly XML doc audits, invariant checks, and QEMU runs.</summary>
    internal static class VerifyProgram
    {
        /// <summary>Runs the full Basalt verification pipeline for the requested mode and deterministic seed.</summary>
        /// <param name="args">Command-line arguments supporting mode (stage1, stage2, boot, all) and --seed.</param>
        /// <returns>Zero when every gate passes, or 1 on failure.</returns>
        internal static int Main(string[] args)
        {
            if (!VerifyOptions.TryParse(args, out VerifyOptions? options, out string? error) || options == null)
            {
                Console.Error.WriteLine(error ?? "Invalid arguments");
                return 1;
            }

            string repoRoot = Directory.GetCurrentDirectory();
            string imageBuilderProj = Path.Combine(repoRoot, "tools", "Basalt.ImageBuilder", "Basalt.ImageBuilder.csproj");
            string imageBuilderDll = Path.Combine(repoRoot, "tools", "Basalt.ImageBuilder", "bin", "Release", "net11.0", "Basalt.ImageBuilder.dll");
            string testsProj = Path.Combine(repoRoot, "tests", "Basalt.Kernel.Tests", "Basalt.Kernel.Tests.csproj");
            string bootEfi = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BOOT", "BOOTX64.EFI");
            string reproEfi = Path.Combine(repoRoot, "artifacts", "obj", "BOOTX64.repro.EFI");

            try
            {
                ProcessRunner.RunChecked("dotnet", [
                    "build", imageBuilderProj, "-c", "Release", "-nologo"
                ], repoRoot);

                ProcessRunner.RunChecked("dotnet", [
                    "run", "--project", testsProj, "-c", "Release", "--", "--seed", options.SeedHex
                ], repoRoot);

                string expectedSha256 = PeImageAudit.VerifyReproducibleBuild(
                    repoRoot,
                    imageBuilderDll,
                    bootEfi,
                    reproEfi,
                    options.SeedHex);

                XmlDocCoverageAudit.VerifyAllAssemblies(repoRoot);
                SourceHygieneAudit.VerifyAll(repoRoot);
                InvariantCodeAudit.VerifyAll(repoRoot);
                PeImageAudit.VerifyPe32PlusWxAndSize(bootEfi, PeImageAudit.MaxEfiBytes);

                string[] modesToRun = options.Mode == "all"
                    ? ["stage1", "stage2", "stage3a", "boot"]
                    : [options.Mode];

                foreach (string runMode in modesToRun)
                {
                    QemuStageRunner.RunMode(repoRoot, imageBuilderDll, bootEfi, runMode, options.SeedHex, expectedSha256);
                }

                if (!string.Equals(ProcessRunner.ComputeSha256(bootEfi), expectedSha256, StringComparison.Ordinal))
                {
                    throw new InvalidOperationException("BOOTX64.EFI digest changed across multi-mode QEMU runs");
                }

                Console.WriteLine($"[VERIFY] {options.Mode} passed all gates (seed={options.SeedHex})");
                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[FAIL] {ex.Message}");
                return 1;
            }
        }
    }
}
