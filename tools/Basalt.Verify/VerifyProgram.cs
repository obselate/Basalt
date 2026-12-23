using System;
using System.IO;

namespace Basalt.Verify
{
    /// <summary>Entry point orchestrating host tests, /Brepro checks, XML doc audits, invariant checks, release ISO verification, and dual-architecture QEMU runs.</summary>
    internal static class VerifyProgram
    {
        /// <summary>Runs the full Basalt verification pipeline for the requested mode and deterministic seed.</summary>
        /// <param name="args">Command-line arguments supporting verification modes and --seed.</param>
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
            string supExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "SUPERVISOR.EXE");
            string benchExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "RINGBENCH.EXE");
            string picoTrapExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "PICOTRAP.EXE");
            string nvmeExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "NVME.EXE");
            string ahciExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "AHCI.EXE");
            string fsExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "FS.EXE");
            string consoleExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "CONSOLE.EXE");
            string sysQualExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "SYSQUAL.EXE");
            string abiFuzzExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "ABIFUZZ.EXE");
            string chaosExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "CHAOS.EXE");
            string kernChkExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "KERNCHK.EXE");
            string xhciExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "XHCI.EXE");
            string netExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "NET.EXE");
            string elfBin = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "GUESTELF.ELF");
            string peBin = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "GUESTPE.EXE");
            string reproEfi = Path.Combine(repoRoot, "artifacts", "obj", "BOOTX64.repro.EFI");

            try
            {
                if (options.Mode == "catalog")
                {
                    SourceHygieneAudit.VerifyAll(repoRoot);
                    BaseOsCatalogAudit.VerifyAll(repoRoot, printSummaryTable: true, requireStagedArtifacts: false);
                    Console.WriteLine("[VERIFY] catalog passed all gates");
                    return 0;
                }

                if (options.Mode == "release-iso")
                {
                    ReleaseIsoCheckRunner.Run(
                        repoRoot,
                        options.ReleaseDir!,
                        options.ReleaseVersion!,
                        options.ReleaseCommit!,
                        options.UpgradeFromDir,
                        options.PrevVersion);
                    return 0;
                }

                if (options.Mode == "soak" && options.SoakHostOnly)
                {
                    ProcessRunner.RunChecked("dotnet", [
                        "build", testsProj, "-c", "Release", "-warnaserror", "-nologo"
                    ], repoRoot);
                    AdversarialSoakRunner.RunHostOnly(repoRoot, testsProj, options);
                    return 0;
                }

                ProcessRunner.RunChecked("dotnet", [
                    "build", imageBuilderProj, "-c", "Release", "-warnaserror", "-nologo"
                ], repoRoot);

                string sdkCliProj = Path.Combine(repoRoot, "tools", "Basalt.Sdk.Cli", "Basalt.Sdk.Cli.csproj");
                ProcessRunner.RunChecked("dotnet", [
                    "build", sdkCliProj, "-c", "Release", "-warnaserror", "-nologo"
                ], repoRoot);

                ProcessRunner.RunChecked("dotnet", [
                    "build", testsProj, "-c", "Release", "-warnaserror", "-nologo"
                ], repoRoot);

                ProcessRunner.RunChecked("dotnet", [
                    "run", "--no-build", "--project", testsProj, "-c", "Release", "--", "--seed", options.SeedHex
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
                BaseOsCatalogAudit.VerifyAll(repoRoot, printSummaryTable: false, requireStagedArtifacts: true);
                PeImageAudit.VerifyPe32PlusWxAndSize(bootEfi, PeImageAudit.MaxEfiBytes);
                PeImageAudit.VerifyPe32PlusWxAndSize(supExe, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyPe32PlusWxAndSize(benchExe, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyPe32PlusWxAndSize(picoTrapExe, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyPe32PlusWxAndSize(nvmeExe, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyPe32PlusWxAndSize(ahciExe, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyPe32PlusWxAndSize(fsExe, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyPe32PlusWxAndSize(consoleExe, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyPe32PlusWxAndSize(sysQualExe, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyPe32PlusWxAndSize(abiFuzzExe, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyPe32PlusWxAndSize(chaosExe, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyPe32PlusWxAndSize(kernChkExe, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyPe32PlusWxAndSize(xhciExe, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyPe32PlusWxAndSize(netExe, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyPe32PlusWxAndSize(Path.Combine(repoRoot, "artifacts", "pkgs", "x64", "KVSTORE.EXE"), PeImageAudit.MaxSipBytes, expectedMachine: 0x8664);
                PeImageAudit.VerifyImmutableAbiSnapshot(repoRoot);
                PeImageAudit.VerifyPe32PlusWxAndSize(peBin, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyElf64WxAndSize(elfBin, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyRing0ObjectVectorClean(repoRoot, Path.Combine(repoRoot, "artifacts", "obj", "Basalt.Kernel.obj"));

                string arm64BootEfi = Path.Combine(repoRoot, "artifacts", "efi-arm64", "EFI", "BOOT", "BOOTAA64.EFI");
                string arm64BasaltDir = Path.Combine(repoRoot, "artifacts", "efi-arm64", "EFI", "BASALT");
                PeImageAudit.VerifyPe32PlusWxAndSize(arm64BootEfi, PeImageAudit.MaxEfiBytes, expectedMachine: 0xAA64);
                string[] arm64Sips =
                [
                    "SUPERVISOR.EXE", "NVME.EXE", "AHCI.EXE", "FS.EXE", "XHCI.EXE",
                    "NET.EXE", "CONSOLE.EXE", "KERNCHK.EXE", "RINGBENCH.EXE", "ABICLNT.EXE"
                ];
                foreach (string sipFile in arm64Sips)
                {
                    PeImageAudit.VerifyPe32PlusWxAndSize(Path.Combine(arm64BasaltDir, sipFile), PeImageAudit.MaxSipBytes, expectedMachine: 0xAA64);
                }
                PeImageAudit.VerifyPe32PlusWxAndSize(Path.Combine(repoRoot, "artifacts", "pkgs", "arm64", "KVSTORE.EXE"), PeImageAudit.MaxSipBytes, expectedMachine: 0xAA64);
                PeImageAudit.VerifyArm64Ring0FastPathVectorClean(repoRoot, Path.Combine(repoRoot, "artifacts", "obj", "arm64", "Basalt.Kernel.obj"));

                if (options.Mode == "soak")
                {
                    AdversarialSoakRunner.RunFull(
                        repoRoot,
                        imageBuilderDll,
                        testsProj,
                        bootEfi,
                        arm64BootEfi,
                        expectedSha256,
                        options);
                    Console.WriteLine("[VERIFY] soak passed all gates");
                    return 0;
                }

                if (options.Mode == "perf-suite")
                {
                    PerfSuiteRunner.RunAll(
                        repoRoot,
                        imageBuilderDll,
                        bootEfi,
                        arm64BootEfi,
                        expectedSha256,
                        options);
                    Console.WriteLine("[VERIFY] perf-suite passed all gates");
                    return 0;
                }

                if (options.Mode == "arm64-checks")
                {
                    QemuArm64CheckRunner.RunAll(repoRoot, imageBuilderDll, arm64BootEfi, options.Seed, options.SeedHex, explicitArm64Mode: true);
                    Console.WriteLine($"[VERIFY] {options.Mode} passed all gates (seed={options.SeedHex})");
                    return 0;
                }

                string[] modesToRun = options.Mode == "all"
                    ? ["early-boot", "memory-caps", "smp-preempt", "ipc-supervisor", "pico-isolation", "iommu-dma", "abi-chaos", "quota-fairness", "adversarial-r0", "boot"]
                    : [options.Mode];

                foreach (string runMode in modesToRun)
                {
                    QemuCheckRunner.RunMode(repoRoot, imageBuilderDll, bootEfi, runMode, options.Seed, options.SeedHex, expectedSha256);
                }

                if (options.Mode == "all")
                {
                    QemuArm64CheckRunner.RunAll(repoRoot, imageBuilderDll, arm64BootEfi, options.Seed, options.SeedHex, explicitArm64Mode: !options.AllowSkipArm64);
                }

                if (options.Mode is "all" or "boot" or "arm64-checks")
                {
                    PeImageAudit.VerifyShippableReleaseMediaInventoryAndDigests(repoRoot);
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
