using System;
using System.IO;

namespace Basalt.Verify
{
    /// <summary>Entry point orchestrating host tests, /Brepro checks, 31-assembly XML doc audits, invariant checks, and dual-architecture QEMU runs.</summary>
    internal static class VerifyProgram
    {
        /// <summary>Runs the full Basalt verification pipeline for the requested mode and deterministic seed.</summary>
        /// <param name="args">Command-line arguments supporting descriptive check modes (or legacy stage aliases) and --seed.</param>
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
            string picoExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "PICOHOST.EXE");
            string nvmeExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "NVME.EXE");
            string ahciExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "AHCI.EXE");
            string fsExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "FS.EXE");
            string consoleExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "CONSOLE.EXE");
            string shellExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "SHELL.EXE");
            string sysQualExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "SYSQUAL.EXE");
            string gpuDrvExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "GPUDRV.EXE");
            string compExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "COMP.EXE");
            string abiFuzzExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "ABIFUZZ.EXE");
            string chaosExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "CHAOS.EXE");
            string diagExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "DIAG.EXE");
            string kernChkExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "KERNCHK.EXE");
            string xhciExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "XHCI.EXE");
            string netExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "NET.EXE");
            string elfBin = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "GUESTELF.ELF");
            string peBin = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "GUESTPE.EXE");
            string appElfBin = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "APPELF.ELF");
            string appPeBin = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "APPPE.EXE");
            string appRustBin = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "APPRUST.ELF");
            string appCElfBin = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "APPCELF.ELF");
            string appCWinBin = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "APPCWIN.EXE");
            string sceneDllBin = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "SCENEDLL.DLL");
            string qoiconvBin = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "QOICONV.ELF");
            string brotliBin = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "BROTLI.ELF");
            string ldBasaltBin = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "LDBASALT.SO");
            string libCppBin = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "LIBCPP.SO");
            string appCppBin = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "APPCPP.ELF");
            string mathCpBin = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "MATHCP.DLL");
            string engineCpBin = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "ENGINECP.DLL");
            string addonCpBin = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "ADDONCP.DLL");
            string appDx12Bin = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "APPDX12.EXE");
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
                VendoredSourceAudit.VerifyAll(repoRoot);
                InvariantCodeAudit.VerifyAll(repoRoot);
                BaseOsCatalogAudit.VerifyAll(repoRoot, printSummaryTable: false, requireStagedArtifacts: true);
                PeImageAudit.VerifyPe32PlusWxAndSize(bootEfi, PeImageAudit.MaxEfiBytes);
                PeImageAudit.VerifyPe32PlusWxAndSize(supExe, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyPe32PlusWxAndSize(benchExe, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyPe32PlusWxAndSize(picoExe, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyPe32PlusWxAndSize(nvmeExe, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyPe32PlusWxAndSize(ahciExe, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyPe32PlusWxAndSize(fsExe, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyPe32PlusWxAndSize(consoleExe, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyPe32PlusWxAndSize(shellExe, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyPe32PlusWxAndSize(sysQualExe, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyPe32PlusWxAndSize(gpuDrvExe, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyPe32PlusWxAndSize(compExe, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyPe32PlusWxAndSize(abiFuzzExe, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyPe32PlusWxAndSize(chaosExe, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyPe32PlusWxAndSize(diagExe, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyPe32PlusWxAndSize(kernChkExe, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyPe32PlusWxAndSize(xhciExe, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyPe32PlusWxAndSize(netExe, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyPe32PlusWxAndSize(Path.Combine(repoRoot, "artifacts", "pkgs", "x64", "KVSTORE.EXE"), PeImageAudit.MaxSipBytes, expectedMachine: 0x8664);
                PeImageAudit.VerifyPe32PlusWxAndSize(Path.Combine(repoRoot, "artifacts", "pkgs", "x64", "SURFSAM.EXE"), PeImageAudit.MaxSipBytes, expectedMachine: 0x8664);
                PeImageAudit.VerifyPe32PlusWxAndSize(Path.Combine(repoRoot, "artifacts", "pkgs", "x64", "IWLWIFI.EXE"), PeImageAudit.MaxSipBytes, expectedMachine: 0x8664);
                PeImageAudit.VerifyImmutableAbiSnapshot(repoRoot);
                PeImageAudit.VerifyPe32PlusWxAndSize(peBin, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyElf64WxAndSize(elfBin, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyPe32PlusWxAndSize(appPeBin, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyElf64WxAndSize(appElfBin, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyElf64WxAndSize(appRustBin, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyElf64WxAndSize(appCElfBin, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyPe32PlusWxAndSize(appCWinBin, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyPe32PlusWxAndSize(sceneDllBin, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyElf64WxAndSize(qoiconvBin, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyElf64WxAndSize(brotliBin, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyElf64WxAndSize(ldBasaltBin, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyElf64WxAndSize(libCppBin, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyElf64WxAndSize(appCppBin, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyPe32PlusWxAndSize(mathCpBin, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyPe32PlusWxAndSize(engineCpBin, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyPe32PlusWxAndSize(addonCpBin, PeImageAudit.MaxSipBytes);
                PeImageAudit.VerifyPe32PlusWxAndSize(appDx12Bin, PeImageAudit.MaxSipBytes);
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
                PeImageAudit.VerifyPe32PlusWxAndSize(Path.Combine(repoRoot, "artifacts", "pkgs", "arm64", "SURFSAM.EXE"), PeImageAudit.MaxSipBytes, expectedMachine: 0xAA64);
                PeImageAudit.VerifyPe32PlusWxAndSize(Path.Combine(repoRoot, "artifacts", "pkgs", "arm64", "IWLWIFI.EXE"), PeImageAudit.MaxSipBytes, expectedMachine: 0xAA64);
                PeImageAudit.VerifyPe32PlusWxAndSize(Path.Combine(repoRoot, "artifacts", "pkgs", "arm64", "GPUDRV.EXE"), PeImageAudit.MaxSipBytes, expectedMachine: 0xAA64);
                PeImageAudit.VerifyPe32PlusWxAndSize(Path.Combine(repoRoot, "artifacts", "pkgs", "arm64", "COMP.EXE"), PeImageAudit.MaxSipBytes, expectedMachine: 0xAA64);
                PeImageAudit.VerifyPe32PlusWxAndSize(Path.Combine(repoRoot, "artifacts", "pkgs", "arm64", "SHELL.EXE"), PeImageAudit.MaxSipBytes, expectedMachine: 0xAA64);
                string[] desktopAppBins = ["TERMINAL.EXE", "FILES.EXE", "SYSMON.EXE", "SETTINGS.EXE"];
                foreach (string appBin in desktopAppBins)
                {
                    PeImageAudit.VerifyPe32PlusWxAndSize(Path.Combine(repoRoot, "artifacts", "pkgs", "x64", appBin), PeImageAudit.MaxSipBytes, expectedMachine: 0x8664);
                    PeImageAudit.VerifyPe32PlusWxAndSize(Path.Combine(repoRoot, "artifacts", "pkgs", "arm64", appBin), PeImageAudit.MaxSipBytes, expectedMachine: 0xAA64);
                }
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
