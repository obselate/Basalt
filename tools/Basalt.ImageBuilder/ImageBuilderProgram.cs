using System;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace Basalt.ImageBuilder
{
    /// <summary>Compiles Basalt Ring-0 assemblies via ilc 11.0.0, links BOOTX64.EFI with /Brepro, and packs a FAT32 UEFI ESP image.</summary>
    internal static class ImageBuilderProgram
    {
        /// <summary>Entry point parsing image-builder arguments and executing build or ESP repacking.</summary>
        /// <param name="args">Command-line arguments supporting --boot-cfg, --repack-cfg-only, --no-incremental, --out-efi, --out-arm64-efi, --arch, and --base-only.</param>
        /// <returns>Zero on success, or 1 on failure.</returns>
        internal static int Main(string[] args)
        {
            if (!ImageBuilderOptions.TryParse(args, out ImageBuilderOptions? options, out string? error) || options == null)
            {
                Console.Error.WriteLine(error ?? "Invalid arguments");
                return 1;
            }

            string repoRoot = Directory.GetCurrentDirectory();
            if (options.KeygenReleaseKeysDir != null)
            {
                try
                {
                    ReleaseTrustAnchorGenerator.GenerateReleaseKeySet(options.KeygenReleaseKeysDir, repoRoot);
                    return 0;
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine($"[FAIL] Release key generation error: {ex.Message}");
                    return 1;
                }
            }

            string artifactsDir = options.CustomArtifactsDir != null
                ? Path.GetFullPath(options.CustomArtifactsDir)
                : Path.Combine(repoRoot, "artifacts");
            string? kernelAnchorCs = null;
            string? baseInternalAnchorGs = null;
            string? baseInternalBuildInfoGs = null;
            string baseOsVersion = options.OsVersion ?? BootSetManifestBuilder.DefaultBaseOsVersion;
            string otaVersion = options.OsVersion ?? "1.0.1";

            try
            {
                string generatedDir = Path.Combine(artifactsDir, "obj", "release-anchors");
                ReleaseSigningProvider.ConfigureActiveSigning(options, repoRoot);
                ReleaseSigningProvider.ResolveBuildTrustAnchors(
                    options,
                    repoRoot,
                    generatedDir,
                    out kernelAnchorCs,
                    out baseInternalAnchorGs);
                if (options.OsVersion != null || options.OsCommit != null)
                {
                    baseInternalBuildInfoGs = ReleaseTrustAnchorGenerator.WriteGeneratedBuildInfoSource(
                        generatedDir,
                        baseOsVersion,
                        options.OsCommit ?? "dev");
                }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[FAIL] Signing configuration error: {ex.Message}");
                return 1;
            }

            string? baseInternalDllOverride = null;
            if (!options.RepackCfgOnly && (baseInternalAnchorGs != null || baseInternalBuildInfoGs != null))
            {
                baseInternalDllOverride = BuildManagedBaseInternal(
                    repoRoot,
                    Path.Combine(artifactsDir, "obj"),
                    baseInternalAnchorGs,
                    baseInternalBuildInfoGs,
                    RunProcess);
            }

            if (options.TargetArch == "arm64")
            {
                string ilcPath = options.RepackCfgOnly ? string.Empty : ResolveIlcPath(repoRoot);
                if (!options.RepackCfgOnly && string.IsNullOrEmpty(ilcPath))
                {
                    return 1;
                }
                return Arm64ImageCompiler.Execute(
                    repoRoot,
                    artifactsDir,
                    ilcPath,
                    options,
                    buildManagedSips: true,
                    RunProcess,
                    kernelAnchorCs,
                    baseInternalDllOverride) ? 0 : 1;
            }

            string objDir = Path.Combine(artifactsDir, "obj");
            string efiBootDir = Path.Combine(artifactsDir, "efi", "EFI", "BOOT");
            string efiBasaltDir = Path.Combine(artifactsDir, "efi", "EFI", "BASALT");
            string bootEfi = options.CustomOutEfi ?? Path.Combine(efiBootDir, "BOOTX64.EFI");
            string supervisorExe = options.CustomOutEfi != null
                ? Path.Combine(objDir, "SUPERVISOR.repro.EXE")
                : Path.Combine(efiBasaltDir, "SUPERVISOR.EXE");
            string ringBenchExe = options.CustomOutEfi != null
                ? Path.Combine(objDir, "RINGBENCH.repro.EXE")
                : Path.Combine(efiBasaltDir, "RINGBENCH.EXE");
            string picoHostExe = options.CustomOutEfi != null
                ? Path.Combine(objDir, "PICOHOST.repro.EXE")
                : Path.Combine(efiBasaltDir, "PICOHOST.EXE");
            string nvmeExe = options.CustomOutEfi != null
                ? Path.Combine(objDir, "NVME.repro.EXE")
                : Path.Combine(efiBasaltDir, "NVME.EXE");
            string ahciExe = options.CustomOutEfi != null
                ? Path.Combine(objDir, "AHCI.repro.EXE")
                : Path.Combine(efiBasaltDir, "AHCI.EXE");
            string fsExe = options.CustomOutEfi != null
                ? Path.Combine(objDir, "FS.repro.EXE")
                : Path.Combine(efiBasaltDir, "FS.EXE");
            string consoleExe = options.CustomOutEfi != null
                ? Path.Combine(objDir, "CONSOLE.repro.EXE")
                : Path.Combine(efiBasaltDir, "CONSOLE.EXE");
            string shellExe = options.CustomOutEfi != null
                ? Path.Combine(objDir, "SHELL.repro.EXE")
                : Path.Combine(efiBasaltDir, "SHELL.EXE");
            string sysQualExe = options.CustomOutEfi != null
                ? Path.Combine(objDir, "SYSQUAL.repro.EXE")
                : Path.Combine(efiBasaltDir, "SYSQUAL.EXE");
            string gpuDrvExe = options.CustomOutEfi != null
                ? Path.Combine(objDir, "GPUDRV.repro.EXE")
                : Path.Combine(efiBasaltDir, "GPUDRV.EXE");
            string compExe = options.CustomOutEfi != null
                ? Path.Combine(objDir, "COMP.repro.EXE")
                : Path.Combine(efiBasaltDir, "COMP.EXE");
            string abiFuzzExe = options.CustomOutEfi != null
                ? Path.Combine(objDir, "ABIFUZZ.repro.EXE")
                : Path.Combine(efiBasaltDir, "ABIFUZZ.EXE");
            string chaosExe = options.CustomOutEfi != null
                ? Path.Combine(objDir, "CHAOS.repro.EXE")
                : Path.Combine(efiBasaltDir, "CHAOS.EXE");
            string abiClientCurrentExe = options.CustomOutEfi != null
                ? Path.Combine(objDir, "ABICLIENT.repro.EXE")
                : Path.Combine(objDir, "ABICLIENT.current.EXE");
            string abiClientStagedExe = Path.Combine(efiBasaltDir, "ABICLNT.EXE");
            string abiV1SnapshotExe = Path.Combine(repoRoot, "tests", "AbiSnapshots", "ABICLIENT_V1.EXE");
            string abiV1StagedExe = Path.Combine(efiBasaltDir, "ABIV1.EXE");
            string diagnosticsExe = options.CustomOutEfi != null
                ? Path.Combine(objDir, "DIAG.repro.EXE")
                : Path.Combine(efiBasaltDir, "DIAG.EXE");
            string kernChkExe = options.CustomOutEfi != null
                ? Path.Combine(objDir, "KERNCHK.repro.EXE")
                : Path.Combine(efiBasaltDir, "KERNCHK.EXE");
            string xhciExe = options.CustomOutEfi != null
                ? Path.Combine(objDir, "XHCI.repro.EXE")
                : Path.Combine(efiBasaltDir, "XHCI.EXE");
            string netExe = options.CustomOutEfi != null
                ? Path.Combine(objDir, "NET.repro.EXE")
                : Path.Combine(efiBasaltDir, "NET.EXE");
            string kvStoreExe = options.CustomOutEfi != null
                ? Path.Combine(objDir, "KVSTORE.repro.EXE")
                : Path.Combine(artifactsDir, "pkgs", "x64", "KVSTORE.EXE");
            string surfSamExe = options.CustomOutEfi != null
                ? Path.Combine(objDir, "SURFSAM.repro.EXE")
                : Path.Combine(artifactsDir, "pkgs", "x64", "SURFSAM.EXE");
            string iwlwifiExe = options.CustomOutEfi != null
                ? Path.Combine(objDir, "IWLWIFI.repro.EXE")
                : Path.Combine(artifactsDir, "pkgs", "x64", "IWLWIFI.EXE");
            string guestElf = options.CustomOutEfi != null
                ? Path.Combine(objDir, "GUESTELF.repro.ELF")
                : Path.Combine(efiBasaltDir, "GUESTELF.ELF");
            string guestPe = options.CustomOutEfi != null
                ? Path.Combine(objDir, "GUESTPE.repro.EXE")
                : Path.Combine(efiBasaltDir, "GUESTPE.EXE");
            string appElf = options.CustomOutEfi != null
                ? Path.Combine(objDir, "APPELF.repro.ELF")
                : Path.Combine(efiBasaltDir, "APPELF.ELF");
            string appPe = options.CustomOutEfi != null
                ? Path.Combine(objDir, "APPPE.repro.EXE")
                : Path.Combine(efiBasaltDir, "APPPE.EXE");
            string appRust = options.CustomOutEfi != null
                ? Path.Combine(objDir, "APPRUST.repro.ELF")
                : Path.Combine(efiBasaltDir, "APPRUST.ELF");
            string appCElf = options.CustomOutEfi != null
                ? Path.Combine(objDir, "APPCELF.repro.ELF")
                : Path.Combine(efiBasaltDir, "APPCELF.ELF");
            string appCWin = options.CustomOutEfi != null
                ? Path.Combine(objDir, "APPCWIN.repro.EXE")
                : Path.Combine(efiBasaltDir, "APPCWIN.EXE");
            string sceneDll = options.CustomOutEfi != null
                ? Path.Combine(objDir, "repro", "SCENEDLL.DLL")
                : Path.Combine(efiBasaltDir, "SCENEDLL.DLL");
            string qoiconvElf = options.CustomOutEfi != null
                ? Path.Combine(objDir, "QOICONV.repro.ELF")
                : Path.Combine(efiBasaltDir, "QOICONV.ELF");
            string brotliElf = options.CustomOutEfi != null
                ? Path.Combine(objDir, "BROTLI.repro.ELF")
                : Path.Combine(efiBasaltDir, "BROTLI.ELF");
            string ldBasaltSo = options.CustomOutEfi != null
                ? Path.Combine(objDir, "repro", "LDBASALT.SO")
                : Path.Combine(efiBasaltDir, "LDBASALT.SO");
            string libCppSo = options.CustomOutEfi != null
                ? Path.Combine(objDir, "repro", "LIBCPP.SO")
                : Path.Combine(efiBasaltDir, "LIBCPP.SO");
            string appCppElf = options.CustomOutEfi != null
                ? Path.Combine(objDir, "APPCPP.repro.ELF")
                : Path.Combine(efiBasaltDir, "APPCPP.ELF");
            string mathCpDll = options.CustomOutEfi != null
                ? Path.Combine(objDir, "repro", "MATHCP.DLL")
                : Path.Combine(efiBasaltDir, "MATHCP.DLL");
            string engineCpDll = options.CustomOutEfi != null
                ? Path.Combine(objDir, "repro", "ENGINECP.DLL")
                : Path.Combine(efiBasaltDir, "ENGINECP.DLL");
            string addonCpDll = options.CustomOutEfi != null
                ? Path.Combine(objDir, "repro", "ADDONCP.DLL")
                : Path.Combine(efiBasaltDir, "ADDONCP.DLL");
            string appDx12Exe = options.CustomOutEfi != null
                ? Path.Combine(objDir, "APPDX12.repro.EXE")
                : Path.Combine(efiBasaltDir, "APPDX12.EXE");
            string bootCfgPath = Path.Combine(efiBasaltDir, "BOOT.CFG");
            string espImg = Path.Combine(artifactsDir, "basalt-esp.img");

            Directory.CreateDirectory(objDir);
            Directory.CreateDirectory(efiBootDir);
            Directory.CreateDirectory(efiBasaltDir);

            if (!options.RepackCfgOnly && options.BaseOnly && options.CustomOutEfi == null)
            {
                string ilcPath = ResolveIlcPath(repoRoot);
                if (string.IsNullOrEmpty(ilcPath))
                {
                    return 1;
                }
                BuildX64KernelOnly(repoRoot, objDir, bootEfi, options.NoIncremental, kernelAnchorCs);
                SipImageCompiler.BuildBaseSipsOnly(
                    repoRoot,
                    ilcPath,
                    objDir,
                    supervisorExe,
                    nvmeExe,
                    ahciExe,
                    fsExe,
                    xhciExe,
                    netExe,
                    consoleExe,
                    options.NoIncremental,
                    RunProcess,
                    baseInternalDllOverride);
                if (options.UnsignedOnly)
                {
                    StageUnsignedBaseOutputs(artifactsDir, "x64", bootEfi, supervisorExe, nvmeExe, ahciExe, fsExe, xhciExe, netExe, consoleExe);
                }
                else
                {
                    AuthenticodePeSigner.EmitSecureBootArtifacts(Path.Combine(artifactsDir, "secboot"));
                    StageAndPackBaseOs(artifactsDir, bootEfi, supervisorExe, nvmeExe, ahciExe, fsExe, xhciExe, netExe, consoleExe, baseOsVersion);
                    string otaDir = Path.Combine(artifactsDir, "pkgs", "bundles");
                    Directory.CreateDirectory(otaDir);
                    BpkgBundleBuilder.BuildOtaReleaseBundle(
                        isArm64: false,
                        bootEfi,
                        supervisorExe,
                        nvmeExe,
                        ahciExe,
                        fsExe,
                        xhciExe,
                        netExe,
                        consoleExe,
                        Path.Combine(otaDir, "basalt-base-ota-x64.bpkg"),
                        otaVersion);
                }
                if (options.TargetArch == "all")
                {
                    if (!Arm64ImageCompiler.Execute(
                        repoRoot,
                        artifactsDir,
                        ilcPath,
                        options,
                        buildManagedSips: false,
                        RunProcess,
                        kernelAnchorCs,
                        baseInternalDllOverride))
                    {
                        return 1;
                    }
                }
                return 0;
            }

            if (!options.RepackCfgOnly)
            {
                if (!BuildBootEfiAndSips(repoRoot, objDir, bootEfi, supervisorExe, ringBenchExe, picoHostExe, nvmeExe, ahciExe, fsExe, consoleExe, shellExe, sysQualExe, gpuDrvExe, compExe, abiFuzzExe, chaosExe, abiClientCurrentExe, diagnosticsExe, kernChkExe, xhciExe, netExe, kvStoreExe, surfSamExe, iwlwifiExe, guestElf, guestPe, appElf, appPe, appRust, appCElf, appCWin, sceneDll, qoiconvElf, brotliElf, ldBasaltSo, libCppSo, appCppElf, mathCpDll, engineCpDll, addonCpDll, appDx12Exe, options.NoIncremental, kernelAnchorCs, baseInternalDllOverride))
                {
                    return 1;
                }
            }

            if (options.CustomOutEfi != null)
            {
                long customSize = new FileInfo(bootEfi).Length;
                Console.WriteLine($"[MKIMAGE] Built {bootEfi} ({customSize} bytes)");
                return 0;
            }

            if (File.Exists(abiV1SnapshotExe))
            {
                File.Copy(abiV1SnapshotExe, abiV1StagedExe, overwrite: true);
            }
            if (File.Exists(abiClientCurrentExe))
            {
                File.Copy(abiClientCurrentExe, abiClientStagedExe, overwrite: true);
            }

            if (!File.Exists(bootEfi) ||
                !File.Exists(supervisorExe) ||
                !File.Exists(ringBenchExe) ||
                !File.Exists(picoHostExe) ||
                !File.Exists(nvmeExe) ||
                !File.Exists(ahciExe) ||
                !File.Exists(fsExe) ||
                !File.Exists(consoleExe) ||
                !File.Exists(shellExe) ||
                !File.Exists(sysQualExe) ||
                !File.Exists(gpuDrvExe) ||
                !File.Exists(compExe) ||
                !File.Exists(abiFuzzExe) ||
                !File.Exists(chaosExe) ||
                !File.Exists(abiV1StagedExe) ||
                !File.Exists(abiClientStagedExe) ||
                !File.Exists(diagnosticsExe) ||
                !File.Exists(kernChkExe) ||
                !File.Exists(xhciExe) ||
                !File.Exists(netExe) ||
                !File.Exists(guestElf) ||
                !File.Exists(guestPe) ||
                !File.Exists(appElf) ||
                !File.Exists(appPe) ||
                !File.Exists(appRust) ||
                !File.Exists(appCElf) ||
                !File.Exists(appCWin) ||
                !File.Exists(sceneDll) ||
                !File.Exists(qoiconvElf) ||
                !File.Exists(brotliElf) ||
                !File.Exists(ldBasaltSo) ||
                !File.Exists(libCppSo) ||
                !File.Exists(appCppElf) ||
                !File.Exists(mathCpDll) ||
                !File.Exists(engineCpDll) ||
                !File.Exists(addonCpDll) ||
                !File.Exists(appDx12Exe))
            {
                Console.Error.WriteLine($"Missing required EFI, SIP, snapshot, or guest binaries for ESP repacking");
                return 1;
            }

            PackEspImage(bootEfi, supervisorExe, ringBenchExe, picoHostExe, nvmeExe, ahciExe, fsExe, consoleExe, shellExe, sysQualExe, gpuDrvExe, compExe, abiFuzzExe, chaosExe, abiV1StagedExe, abiClientStagedExe, diagnosticsExe, kernChkExe, xhciExe, netExe, guestElf, guestPe, appElf, appPe, appRust, appCElf, appCWin, sceneDll, qoiconvElf, brotliElf, ldBasaltSo, libCppSo, appCppElf, mathCpDll, engineCpDll, addonCpDll, appDx12Exe, bootCfgPath, espImg, options.BootCfgText, options.RepackCfgOnly);
            if (!options.RepackCfgOnly)
            {
                AuthenticodePeSigner.EmitSecureBootArtifacts(Path.Combine(artifactsDir, "secboot"));
                SecBootEnrollerBuilder.Build(repoRoot, objDir, RunProcess);
                StageAndPackBaseOs(artifactsDir, bootEfi, supervisorExe, nvmeExe, ahciExe, fsExe, xhciExe, netExe, consoleExe, baseOsVersion);
                StageOptionalPackages(artifactsDir, gpuDrvExe, compExe, shellExe, picoHostExe);
                if (options.TargetArch == "all")
                {
                    string arm64IlcPath = ResolveIlcPath(repoRoot);
                    if (string.IsNullOrEmpty(arm64IlcPath))
                    {
                        return 1;
                    }
                    if (!Arm64ImageCompiler.Execute(repoRoot, artifactsDir, arm64IlcPath, options, buildManagedSips: false, RunProcess, kernelAnchorCs, baseInternalDllOverride))
                    {
                        return 1;
                    }
                    string arm64KvStoreExe = Path.Combine(artifactsDir, "pkgs", "arm64", "KVSTORE.EXE");
                    string arm64SurfSamExe = Path.Combine(artifactsDir, "pkgs", "arm64", "SURFSAM.EXE");
                    string arm64IwlwifiExe = Path.Combine(artifactsDir, "pkgs", "arm64", "IWLWIFI.EXE");
                    string arm64GpuDrvExe = Path.Combine(artifactsDir, "pkgs", "arm64", "GPUDRV.EXE");
                    string arm64CompExe = Path.Combine(artifactsDir, "pkgs", "arm64", "COMP.EXE");
                    string arm64ShellExe = Path.Combine(artifactsDir, "pkgs", "arm64", "SHELL.EXE");
                    if (File.Exists(kvStoreExe) && File.Exists(arm64KvStoreExe) &&
                        File.Exists(surfSamExe) && File.Exists(arm64SurfSamExe) &&
                        File.Exists(iwlwifiExe) && File.Exists(arm64IwlwifiExe))
                    {
                        BpkgBundleBuilder.BuildStandardBundles(
                            kvStoreExe,
                            arm64KvStoreExe,
                            surfSamExe,
                            arm64SurfSamExe,
                            iwlwifiExe,
                            arm64IwlwifiExe,
                            Path.Combine(artifactsDir, "pkgs", "bundles"),
                            options.IwlwifiUcodePath ?? string.Empty,
                            options.IwlwifiPnvmPath ?? string.Empty,
                            gpuDrvExe,
                            compExe,
                            shellExe,
                            picoHostExe,
                            arm64GpuDrvExe,
                            arm64CompExe,
                            arm64ShellExe);
                        BpkgBundleBuilder.BuildDesktopAppBundles(
                            Path.Combine(artifactsDir, "pkgs", "x64"),
                            Path.Combine(artifactsDir, "pkgs", "arm64"),
                            Path.Combine(artifactsDir, "pkgs", "bundles"));
                        BpkgBundleBuilder.BuildOtaReleaseBundle(
                            isArm64: false,
                            bootEfi,
                            supervisorExe,
                            nvmeExe,
                            ahciExe,
                            fsExe,
                            xhciExe,
                            netExe,
                            consoleExe,
                            Path.Combine(artifactsDir, "pkgs", "bundles", "basalt-base-ota-x64.bpkg"),
                            otaVersion);
                        string arm64BootEfi = Path.Combine(artifactsDir, "efi-arm64", "EFI", "BOOT", "BOOTAA64.EFI");
                        string arm64BaseDir = Path.Combine(artifactsDir, "efi-arm64", "EFI", "BASALT");
                        if (File.Exists(arm64BootEfi))
                        {
                            BpkgBundleBuilder.BuildOtaReleaseBundle(
                                isArm64: true,
                                arm64BootEfi,
                                Path.Combine(arm64BaseDir, "SUPERVISOR.EXE"),
                                Path.Combine(arm64BaseDir, "NVME.EXE"),
                                Path.Combine(arm64BaseDir, "AHCI.EXE"),
                                Path.Combine(arm64BaseDir, "FS.EXE"),
                                Path.Combine(arm64BaseDir, "XHCI.EXE"),
                                Path.Combine(arm64BaseDir, "NET.EXE"),
                                Path.Combine(arm64BaseDir, "CONSOLE.EXE"),
                                Path.Combine(artifactsDir, "pkgs", "bundles", "basalt-base-ota-arm64.bpkg"),
                                otaVersion);
                        }
                    }
                }
            }
            return 0;
        }

        /// <summary>Resolves the pinned ilc 11.0.0 tool path, restoring build/Basalt.Toolchain.csproj if needed.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <returns>Full path to ilc, or empty string when missing after restore.</returns>
        private static string ResolveIlcPath(string repoRoot)
        {
            string nugetRoot = Environment.GetEnvironmentVariable("NUGET_PACKAGES")
                ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".nuget", "packages");
            string ilcPath = Path.Combine(nugetRoot, "runtime.linux-x64.microsoft.dotnet.ilcompiler", "11.0.0", "tools", "ilc");

            if (!File.Exists(ilcPath))
            {
                RunProcess("dotnet", ["restore", Path.Combine(repoRoot, "build", "Basalt.Toolchain.csproj"), "-nologo"], repoRoot);
            }

            if (!File.Exists(ilcPath))
            {
                Console.Error.WriteLine($"Missing ILCompiler at {ilcPath}");
                return string.Empty;
            }
            return ilcPath;
        }

        /// <summary>Builds Basalt.Kernel, Ring-3 G# SIPs, and unmodified ELF64/PE32+ guest binaries deterministically.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="objDir">Intermediate native object directory.</param>
        /// <param name="bootEfi">Destination PE32+ EFI executable path.</param>
        /// <param name="supervisorExe">Destination PE32+ path for SUPERVISOR.EXE.</param>
        /// <param name="ringBenchExe">Destination PE32+ path for RINGBENCH.EXE.</param>
        /// <param name="picoHostExe">Destination PE32+ path for PICOHOST.EXE.</param>
        /// <param name="nvmeExe">Destination PE32+ path for NVME.EXE.</param>
        /// <param name="ahciExe">Destination PE32+ path for AHCI.EXE.</param>
        /// <param name="fsExe">Destination PE32+ path for FS.EXE.</param>
        /// <param name="consoleExe">Destination PE32+ path for CONSOLE.EXE.</param>
        /// <param name="shellExe">Destination PE32+ path for SHELL.EXE.</param>
        /// <param name="sysQualExe">Destination PE32+ path for SYSQUAL.EXE.</param>
        /// <param name="gpuDrvExe">Destination PE32+ path for GPUDRV.EXE.</param>
        /// <param name="compExe">Destination PE32+ path for COMP.EXE.</param>
        /// <param name="abiFuzzExe">Destination PE32+ path for ABIFUZZ.EXE.</param>
        /// <param name="chaosExe">Destination PE32+ path for CHAOS.EXE.</param>
        /// <param name="abiClientOutExe">Destination PE32+ path for ABICLIENT current build verification.</param>
        /// <param name="diagnosticsExe">Destination PE32+ path for DIAG.EXE.</param>
        /// <param name="kernChkExe">Destination PE32+ path for KERNCHK.EXE.</param>
        /// <param name="xhciExe">Destination PE32+ path for XHCI.EXE.</param>
        /// <param name="netExe">Destination PE32+ path for NET.EXE.</param>
        /// <param name="kvStoreExe">Destination PE32+ path for packaged x64 KVSTORE.EXE.</param>
        /// <param name="surfSamExe">Destination PE32+ path for packaged x64 SURFSAM.EXE.</param>
        /// <param name="iwlwifiExe">Destination PE32+ path for packaged x64 IWLWIFI.EXE.</param>
        /// <param name="guestElf">Destination static ELF64 path for GUESTELF.ELF.</param>
        /// <param name="guestPe">Destination PE32+ path for GUESTPE.EXE.</param>
        /// <param name="appElf">Destination static ELF64 path for APPELF.ELF.</param>
        /// <param name="appPe">Destination PE32+ path for APPPE.EXE.</param>
        /// <param name="appRust">Destination static-PIE ELF64 path for APPRUST.ELF.</param>
        /// <param name="appCElf">Destination static-PIE ELF64 path for APPCELF.ELF.</param>
        /// <param name="appCWin">Destination PE32+ path for APPCWIN.EXE.</param>
        /// <param name="sceneDll">Destination PE32+ DLL path for SCENEDLL.DLL.</param>
        /// <param name="qoiconvElf">Destination static-PIE ELF64 path for QOICONV.ELF.</param>
        /// <param name="brotliElf">Destination static-PIE ELF64 path for BROTLI.ELF.</param>
        /// <param name="ldBasaltSo">Destination ELF64 dynamic linker path for LDBASALT.SO.</param>
        /// <param name="libCppSo">Destination ELF64 C++20 shared library path for LIBCPP.SO.</param>
        /// <param name="appCppElf">Destination dynamically linked ELF64 C++20 path for APPCPP.ELF.</param>
        /// <param name="mathCpDll">Destination Win64 C++20 DLL path for MATHCP.DLL.</param>
        /// <param name="engineCpDll">Destination Win64 C++20 DLL path for ENGINECP.DLL.</param>
        /// <param name="addonCpDll">Destination Win64 C++20 plugin DLL path for ADDONCP.DLL.</param>
        /// <param name="appDx12Exe">Destination Win64 C++20 DirectX 12 path for APPDX12.EXE.</param>
        /// <param name="noIncremental">True to pass --no-incremental to dotnet build.</param>
        /// <param name="kernelAnchorCs">Optional path to generated `BootTrustAnchor.g.cs` for release builds.</param>
        /// <param name="baseInternalDllOverride">Optional path to an anchor-injected Basalt.BaseInternal.dll override.</param>
        /// <returns>True when BOOTX64.EFI and all SIP and guest executables are linked cleanly.</returns>
        private static bool BuildBootEfiAndSips(
            string repoRoot,
            string objDir,
            string bootEfi,
            string supervisorExe,
            string ringBenchExe,
            string picoHostExe,
            string nvmeExe,
            string ahciExe,
            string fsExe,
            string consoleExe,
            string shellExe,
            string sysQualExe,
            string gpuDrvExe,
            string compExe,
            string abiFuzzExe,
            string chaosExe,
            string abiClientOutExe,
            string diagnosticsExe,
            string kernChkExe,
            string xhciExe,
            string netExe,
            string kvStoreExe,
            string surfSamExe,
            string iwlwifiExe,
            string guestElf,
            string guestPe,
            string appElf,
            string appPe,
            string appRust,
            string appCElf,
            string appCWin,
            string sceneDll,
            string qoiconvElf,
            string brotliElf,
            string ldBasaltSo,
            string libCppSo,
            string appCppElf,
            string mathCpDll,
            string engineCpDll,
            string addonCpDll,
            string appDx12Exe,
            bool noIncremental,
            string? kernelAnchorCs,
            string? baseInternalDllOverride)
        {
            string ilcPath = ResolveIlcPath(repoRoot);
            if (string.IsNullOrEmpty(ilcPath))
            {
                return false;
            }

            BuildX64KernelOnly(repoRoot, objDir, bootEfi, noIncremental, kernelAnchorCs);

            SipImageCompiler.BuildAllSips(
                repoRoot,
                ilcPath,
                objDir,
                supervisorExe,
                ringBenchExe,
                picoHostExe,
                nvmeExe,
                ahciExe,
                fsExe,
                consoleExe,
                shellExe,
                sysQualExe,
                gpuDrvExe,
                compExe,
                abiFuzzExe,
                chaosExe,
                abiClientOutExe,
                diagnosticsExe,
                kernChkExe,
                xhciExe,
                netExe,
                kvStoreExe,
                surfSamExe,
                iwlwifiExe,
                guestElf,
                guestPe,
                appElf,
                appPe,
                appRust,
                appCElf,
                appCWin,
                sceneDll,
                qoiconvElf,
                brotliElf,
                ldBasaltSo,
                libCppSo,
                appCppElf,
                mathCpDll,
                engineCpDll,
                addonCpDll,
                appDx12Exe,
                noIncremental,
                RunProcess,
                baseInternalDllOverride);

            return true;
        }

        /// <summary>Builds the managed `Basalt.Kernel` assembly for <paramref name="arch"/> using an optional injected trust-anchor file inside isolated output directories.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="arch">Target architecture label (`x64` or `arm64`).</param>
        /// <param name="objRoot">Object directory hosting isolated managed build artifacts when injecting anchors.</param>
        /// <param name="noIncremental">True to pass `--no-incremental` to dotnet build.</param>
        /// <param name="kernelAnchorCs">Optional generated `BootTrustAnchor.g.cs` path.</param>
        /// <param name="runProcess">Process runner callback.</param>
        /// <returns>Output directory containing `Basalt.Kernel.dll` and `Basalt.ZeroCore.dll`.</returns>
        internal static string BuildManagedKernel(
            string repoRoot,
            string arch,
            string objRoot,
            bool noIncremental,
            string? kernelAnchorCs,
            Action<string, string[], string> runProcess)
        {
            string kernelProj = Path.Combine(repoRoot, "src", "Basalt.Kernel", "Basalt.Kernel.csproj");
            if (!string.IsNullOrEmpty(kernelAnchorCs))
            {
                string customObj = Path.Combine(objRoot, $"managed-kernel-{arch}") + Path.DirectorySeparatorChar;
                string customBin = Path.Combine(objRoot, $"bin-kernel-{arch}") + Path.DirectorySeparatorChar;
                Directory.CreateDirectory(customObj);
                Directory.CreateDirectory(customBin);
                runProcess("dotnet", [
                    "build", kernelProj,
                    "-c", "Release",
                    $"-p:BasaltTargetArch={arch}",
                    $"-p:BasaltTrustAnchorFile={kernelAnchorCs}",
                    $"-p:BasaltCustomObjDir={customObj}",
                    $"-p:BasaltCustomBinDir={customBin}",
                    "--no-incremental",
                    "-warnaserror",
                    "-nologo"
                ], repoRoot);
                return Path.Combine(customBin, "net11.0");
            }

            string[] buildArgs = noIncremental
                ? ["build", kernelProj, "-c", "Release", $"-p:BasaltTargetArch={arch}", "--no-incremental", "-warnaserror", "-nologo"]
                : ["build", kernelProj, "-c", "Release", $"-p:BasaltTargetArch={arch}", "-warnaserror", "-nologo"];
            runProcess("dotnet", buildArgs, repoRoot);
            return arch == "arm64"
                ? Path.Combine(repoRoot, "src", "Basalt.Kernel", "bin", "arm64", "Release", "net11.0")
                : Path.Combine(repoRoot, "src", "Basalt.Kernel", "bin", "Release", "net11.0");
        }

        /// <summary>Builds `Basalt.BaseInternal` using optional injected trust-anchor and build-info sources inside isolated output directories so dev build outputs remain untouched.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="objRoot">Object directory hosting isolated managed build artifacts.</param>
        /// <param name="baseInternalAnchorGs">Optional path to generated `BaseTrustAnchors.g.gs`.</param>
        /// <param name="baseInternalBuildInfoGs">Optional path to generated `BaseBuildInfo.g.gs`.</param>
        /// <param name="runProcess">Process runner callback.</param>
        /// <returns>Absolute path to the compiled `Basalt.BaseInternal.dll`.</returns>
        private static string BuildManagedBaseInternal(
            string repoRoot,
            string objRoot,
            string? baseInternalAnchorGs,
            string? baseInternalBuildInfoGs,
            Action<string, string[], string> runProcess)
        {
            string proj = Path.Combine(repoRoot, "user", "Base", "Basalt.BaseInternal", "Basalt.BaseInternal.gsproj");
            string customObj = Path.Combine(objRoot, "managed-baseinternal") + Path.DirectorySeparatorChar;
            string customBin = Path.Combine(objRoot, "bin-baseinternal") + Path.DirectorySeparatorChar;
            Directory.CreateDirectory(customObj);
            Directory.CreateDirectory(customBin);
            System.Collections.Generic.List<string> args =
            [
                "build", proj,
                "-c", "Release",
                $"-p:BasaltCustomObjDir={customObj}",
                $"-p:BasaltCustomBinDir={customBin}",
                "--no-incremental",
                "-warnaserror",
                "-nologo"
            ];
            if (baseInternalAnchorGs != null)
            {
                args.Add($"-p:BasaltTrustAnchorFile={baseInternalAnchorGs}");
            }
            if (baseInternalBuildInfoGs != null)
            {
                args.Add($"-p:BasaltBuildInfoFile={baseInternalBuildInfoGs}");
            }
            runProcess("dotnet", args.ToArray(), repoRoot);
            return Path.Combine(customBin, "net11.0", "Basalt.BaseInternal.dll");
        }

        /// <summary>Compiles and links only the x86_64 kernel EFI binary (`BOOTX64.EFI`).</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="objDir">Intermediate native object directory.</param>
        /// <param name="bootEfi">Destination PE32+ EFI executable path.</param>
        /// <param name="noIncremental">True to pass `--no-incremental` to dotnet build.</param>
        /// <param name="kernelAnchorCs">Optional generated `BootTrustAnchor.g.cs` path.</param>
        private static void BuildX64KernelOnly(
            string repoRoot,
            string objDir,
            string bootEfi,
            bool noIncremental,
            string? kernelAnchorCs)
        {
            string ilcPath = ResolveIlcPath(repoRoot);
            if (string.IsNullOrEmpty(ilcPath))
            {
                throw new InvalidOperationException("Missing ilc compiler for x64 kernel build");
            }
            string kernelBinDir = BuildManagedKernel(repoRoot, "x64", objDir, noIncremental, kernelAnchorCs, RunProcess);
            string kernelDll = Path.Combine(kernelBinDir, "Basalt.Kernel.dll");
            string zeroCoreDll = Path.Combine(kernelBinDir, "Basalt.ZeroCore.dll");
            string kernelObj = Path.Combine(objDir, "Basalt.Kernel.obj");
            string trapAsm = Path.Combine(repoRoot, "src", "Basalt.Kernel", "Arch", "x86_64", "boot_trap.S");
            string trapObj = Path.Combine(objDir, "boot_trap.obj");

            RunProcess(ilcPath, [
                kernelDll,
                "-r", zeroCoreDll,
                "--systemmodule:Basalt.ZeroCore",
                "--targetos:windows",
                "--targetarch:x64",
                "--instruction-set:base,-optimistic",
                "--directpinvoke:boot_trap",
                "--export-unmanaged-entrypoints",
                "--reflectiondata:none",
                "--stacktracedata:none",
                "--noinlinetls",
                "--noscan",
                "--nativelib",
                "--warnaserror",
                "-O",
                "-o", kernelObj
            ], repoRoot);

            RunProcess("clang", [
                "--target=x86_64-pc-windows-msvc",
                "-Werror",
                "-x", "assembler",
                "-c", trapAsm,
                "-o", trapObj
            ], repoRoot);

            string? outDir = Path.GetDirectoryName(bootEfi);
            if (!string.IsNullOrEmpty(outDir))
            {
                Directory.CreateDirectory(outDir);
            }

            RunProcess("lld-link", [
                kernelObj,
                trapObj,
                $"/out:{bootEfi}",
                "/subsystem:efi_application",
                "/entry:EfiMain",
                "/nodefaultlib",
                "/base:0x100000",
                "/Brepro",
                "/WX"
            ], repoRoot);
            AuthenticodePeSigner.SignPeFileInPlace(bootEfi);
        }

        /// <summary>Stages the eight deterministic unsigned Base OS executables and emits `UNSIGNED.sha256` for external offline signing.</summary>
        /// <param name="artifactsDir">Root artifacts output directory.</param>
        /// <param name="archLabel">Target architecture directory name (`x64` or `arm64`).</param>
        /// <param name="bootEfi">Compiled unsigned kernel EFI binary path.</param>
        /// <param name="supervisorExe">Compiled unsigned `SUPERVISOR.EXE` path.</param>
        /// <param name="nvmeExe">Compiled unsigned `NVME.EXE` path.</param>
        /// <param name="ahciExe">Compiled unsigned `AHCI.EXE` path.</param>
        /// <param name="fsExe">Compiled unsigned `FS.EXE` path.</param>
        /// <param name="xhciExe">Compiled unsigned `XHCI.EXE` path.</param>
        /// <param name="netExe">Compiled unsigned `NET.EXE` path.</param>
        /// <param name="consoleExe">Compiled unsigned `CONSOLE.EXE` path.</param>
        internal static void StageUnsignedBaseOutputs(
            string artifactsDir,
            string archLabel,
            string bootEfi,
            string supervisorExe,
            string nvmeExe,
            string ahciExe,
            string fsExe,
            string xhciExe,
            string netExe,
            string consoleExe)
        {
            string outDir = Path.Combine(artifactsDir, "unsigned", archLabel);
            if (Directory.Exists(outDir))
            {
                Directory.Delete(outDir, recursive: true);
            }
            Directory.CreateDirectory(outDir);
            string bootName = archLabel == "arm64" ? "BOOTAA64.EFI" : "BOOTX64.EFI";
            (string name, string src)[] items =
            [
                (bootName, bootEfi),
                ("SUPERVISOR.EXE", supervisorExe),
                ("NVME.EXE", nvmeExe),
                ("AHCI.EXE", ahciExe),
                ("FS.EXE", fsExe),
                ("XHCI.EXE", xhciExe),
                ("NET.EXE", netExe),
                ("CONSOLE.EXE", consoleExe)
            ];
            StringBuilder manifest = new StringBuilder();
            foreach ((string name, string src) in items)
            {
                string dst = Path.Combine(outDir, name);
                File.Copy(src, dst, overwrite: true);
                string hex = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(dst)));
                manifest.Append(hex).Append("  ").AppendLine(name);
            }
            File.WriteAllText(Path.Combine(outDir, "UNSIGNED.sha256"), manifest.ToString(), new UTF8Encoding(false));
            Console.WriteLine($"[MKIMAGE] Staged deterministic unsigned {archLabel} Base OS outputs in {outDir}");
        }

        /// <summary>Creates a fresh 256 MB FAT32 ESP image containing BOOTX64.EFI, BOOT.CFG, all G# SIPs, and guest test binaries.</summary>
        /// <param name="bootEfi">Compiled BOOTX64.EFI file path.</param>
        /// <param name="supervisorExe">Compiled SUPERVISOR.EXE Ring-3 G# SIP path.</param>
        /// <param name="ringBenchExe">Compiled RINGBENCH.EXE Ring-3 G# SIP path.</param>
        /// <param name="picoHostExe">Compiled PICOHOST.EXE Ring-3 G# SIP path.</param>
        /// <param name="nvmeExe">Compiled NVME.EXE Ring-3 G# NVMe driver SIP path.</param>
        /// <param name="ahciExe">Compiled AHCI.EXE Ring-3 G# SATA AHCI driver SIP path.</param>
        /// <param name="fsExe">Compiled FS.EXE Ring-3 G# BasaltFS v2 filesystem SIP path.</param>
        /// <param name="consoleExe">Compiled CONSOLE.EXE Ring-3 G# Shippable Base text console SIP path.</param>
        /// <param name="shellExe">Compiled SHELL.EXE Ring-3 G# desktop shell SIP path.</param>
        /// <param name="sysQualExe">Compiled SYSQUAL.EXE Ring-3 G# system qualification driver SIP path.</param>
        /// <param name="gpuDrvExe">Compiled GPUDRV.EXE Ring-3 G# Vulkan GPU driver SIP path.</param>
        /// <param name="compExe">Compiled COMP.EXE Ring-3 G# Vulkan desktop compositor SIP path.</param>
        /// <param name="abiFuzzExe">Compiled ABIFUZZ.EXE Ring-3 G# Stage 6 ABI fuzzer SIP path.</param>
        /// <param name="chaosExe">Compiled CHAOS.EXE Ring-3 G# Stage 6 chaos inspector SIP path.</param>
        /// <param name="abiV1Exe">Immutable frozen-ABI V1 snapshot binary staged as ABIV1.EXE.</param>
        /// <param name="abiClientExe">Baseline x86-64-v1 compiled ABICLIENT binary staged as ABICLNT.EXE.</param>
        /// <param name="diagnosticsExe">Compiled DIAG.EXE Ring-3 G# boot diagnostics SIP path.</param>
        /// <param name="kernChkExe">Compiled KERNCHK.EXE Ring-3 G# kernel check suite SIP path.</param>
        /// <param name="xhciExe">Compiled XHCI.EXE Ring-3 G# USB xHCI HID input driver SIP path.</param>
        /// <param name="netExe">Compiled NET.EXE Ring-3 G# VirtIO-Net IPv4/TCP service SIP path.</param>
        /// <param name="guestElf">Compiled static ELF64 GUESTELF.ELF path.</param>
        /// <param name="guestPe">Compiled Windows PE32+ GUESTPE.EXE path.</param>
        /// <param name="appElf">Compiled static ELF64 Wave 3D APPELF.ELF path.</param>
        /// <param name="appPe">Compiled Windows PE32+ Wave 3D APPPE.EXE path.</param>
        /// <param name="appRust">Compiled static-PIE ELF64 Wave 4A APPRUST.ELF path.</param>
        /// <param name="appCElf">Compiled static-PIE ELF64 Wave 4A APPCELF.ELF path.</param>
        /// <param name="appCWin">Compiled Windows PE32+ Wave 4A APPCWIN.EXE path.</param>
        /// <param name="sceneDll">Compiled Windows PE32+ DLL Wave 4A SCENEDLL.DLL path.</param>
        /// <param name="qoiconvElf">Compiled unmodified third-party C QOICONV.ELF path.</param>
        /// <param name="brotliElf">Compiled unmodified third-party Rust BROTLI.ELF path.</param>
        /// <param name="ldBasaltSo">Compiled ELF64 dynamic linker LDBASALT.SO path.</param>
        /// <param name="libCppSo">Compiled C++20 shared library LIBCPP.SO path.</param>
        /// <param name="appCppElf">Compiled dynamically linked C++20 APPCPP.ELF path.</param>
        /// <param name="mathCpDll">Compiled Win64 C++20 DLL MATHCP.DLL path.</param>
        /// <param name="engineCpDll">Compiled Win64 C++20 DLL ENGINECP.DLL path.</param>
        /// <param name="addonCpDll">Compiled Win64 C++20 plugin DLL ADDONCP.DLL path.</param>
        /// <param name="appDx12Exe">Compiled Win64 C++20 DirectX 12 APPDX12.EXE path.</param>
        /// <param name="bootCfgPath">Staged BOOT.CFG file path.</param>
        /// <param name="espImg">Destination raw FAT32 image path.</param>
        /// <param name="bootCfgText">ASCII configuration text written into BOOT.CFG.</param>
        /// <param name="repackCfgOnly">True when logging a config-only repack.</param>
        private static void PackEspImage(
            string bootEfi,
            string supervisorExe,
            string ringBenchExe,
            string picoHostExe,
            string nvmeExe,
            string ahciExe,
            string fsExe,
            string consoleExe,
            string shellExe,
            string sysQualExe,
            string gpuDrvExe,
            string compExe,
            string abiFuzzExe,
            string chaosExe,
            string abiV1Exe,
            string abiClientExe,
            string diagnosticsExe,
            string kernChkExe,
            string xhciExe,
            string netExe,
            string guestElf,
            string guestPe,
            string appElf,
            string appPe,
            string appRust,
            string appCElf,
            string appCWin,
            string sceneDll,
            string qoiconvElf,
            string brotliElf,
            string ldBasaltSo,
            string libCppSo,
            string appCppElf,
            string mathCpDll,
            string engineCpDll,
            string addonCpDll,
            string appDx12Exe,
            string bootCfgPath,
            string espImg,
            string bootCfgText,
            bool repackCfgOnly)
        {
            File.WriteAllText(bootCfgPath, bootCfgText.EndsWith('\n') ? bootCfgText : bootCfgText + "\n", Encoding.ASCII);

            GptDiskFormatter.InitializeEspDisk(espImg);
            Fat32PartitionWriter.WriteEspPartition(
                espImg,
                [new Fat32PartitionWriter.StagedFile("BOOTX64.EFI", bootEfi)],
                [
                    new Fat32PartitionWriter.StagedFile("BOOT.CFG", bootCfgPath),
                    new Fat32PartitionWriter.StagedFile("SUPERVISOR.EXE", supervisorExe),
                    new Fat32PartitionWriter.StagedFile("RINGBENCH.EXE", ringBenchExe),
                    new Fat32PartitionWriter.StagedFile("PICOHOST.EXE", picoHostExe),
                    new Fat32PartitionWriter.StagedFile("NVME.EXE", nvmeExe),
                    new Fat32PartitionWriter.StagedFile("AHCI.EXE", ahciExe),
                    new Fat32PartitionWriter.StagedFile("FS.EXE", fsExe),
                    new Fat32PartitionWriter.StagedFile("CONSOLE.EXE", consoleExe),
                    new Fat32PartitionWriter.StagedFile("SHELL.EXE", shellExe),
                    new Fat32PartitionWriter.StagedFile("SYSQUAL.EXE", sysQualExe),
                    new Fat32PartitionWriter.StagedFile("GPUDRV.EXE", gpuDrvExe),
                    new Fat32PartitionWriter.StagedFile("COMP.EXE", compExe),
                    new Fat32PartitionWriter.StagedFile("ABIFUZZ.EXE", abiFuzzExe),
                    new Fat32PartitionWriter.StagedFile("CHAOS.EXE", chaosExe),
                    new Fat32PartitionWriter.StagedFile("ABIV1.EXE", abiV1Exe),
                    new Fat32PartitionWriter.StagedFile("ABICLNT.EXE", abiClientExe),
                    new Fat32PartitionWriter.StagedFile("DIAG.EXE", diagnosticsExe),
                    new Fat32PartitionWriter.StagedFile("KERNCHK.EXE", kernChkExe),
                    new Fat32PartitionWriter.StagedFile("XHCI.EXE", xhciExe),
                    new Fat32PartitionWriter.StagedFile("NET.EXE", netExe),
                    new Fat32PartitionWriter.StagedFile("GUESTELF.ELF", guestElf),
                    new Fat32PartitionWriter.StagedFile("GUESTPE.EXE", guestPe),
                    new Fat32PartitionWriter.StagedFile("APPELF.ELF", appElf),
                    new Fat32PartitionWriter.StagedFile("APPPE.EXE", appPe),
                    new Fat32PartitionWriter.StagedFile("APPRUST.ELF", appRust),
                    new Fat32PartitionWriter.StagedFile("APPCELF.ELF", appCElf),
                    new Fat32PartitionWriter.StagedFile("APPCWIN.EXE", appCWin),
                    new Fat32PartitionWriter.StagedFile("SCENEDLL.DLL", sceneDll),
                    new Fat32PartitionWriter.StagedFile("QOICONV.ELF", qoiconvElf),
                    new Fat32PartitionWriter.StagedFile("BROTLI.ELF", brotliElf),
                    new Fat32PartitionWriter.StagedFile("LDBASALT.SO", ldBasaltSo),
                    new Fat32PartitionWriter.StagedFile("LIBCPP.SO", libCppSo),
                    new Fat32PartitionWriter.StagedFile("APPCPP.ELF", appCppElf),
                    new Fat32PartitionWriter.StagedFile("MATHCP.DLL", mathCpDll),
                    new Fat32PartitionWriter.StagedFile("ENGINECP.DLL", engineCpDll),
                    new Fat32PartitionWriter.StagedFile("ADDONCP.DLL", addonCpDll),
                    new Fat32PartitionWriter.StagedFile("APPDX12.EXE", appDx12Exe)
                ]);

            long efiSize = new FileInfo(bootEfi).Length;
            string verb = repackCfgOnly ? "Repacked" : "Built";
            Console.WriteLine($"[MKIMAGE] {verb} {espImg} (efi={efiSize} bytes, cfg=\"{bootCfgText.Trim()}\")");
        }

        /// <summary>Stages the clean Shippable Base OS tree under artifacts/efi-base/ and packs artifacts/basalt-base-esp.img.</summary>
        /// <param name="artifactsDir">Root artifacts output directory.</param>
        /// <param name="bootEfi">Compiled BOOTX64.EFI path.</param>
        /// <param name="supervisorExe">Compiled SUPERVISOR.EXE path.</param>
        /// <param name="nvmeExe">Compiled NVME.EXE path.</param>
        /// <param name="ahciExe">Compiled AHCI.EXE path.</param>
        /// <param name="fsExe">Compiled FS.EXE path.</param>
        /// <param name="xhciExe">Compiled XHCI.EXE path.</param>
        /// <param name="netExe">Compiled NET.EXE path.</param>
        /// <param name="consoleExe">Compiled CONSOLE.EXE path.</param>
        /// <param name="baseOsVersion">Base OS release version stamped into BOOT.CFG manifests.</param>
        private static void StageAndPackBaseOs(
            string artifactsDir,
            string bootEfi,
            string supervisorExe,
            string nvmeExe,
            string ahciExe,
            string fsExe,
            string xhciExe,
            string netExe,
            string consoleExe,
            string baseOsVersion)
        {
            string baseRoot = Path.Combine(artifactsDir, "efi-base");
            string baseBootDir = Path.Combine(baseRoot, "EFI", "BOOT");
            string baseBasaltDir = Path.Combine(baseRoot, "EFI", "BASALT");
            if (Directory.Exists(baseRoot))
            {
                Directory.Delete(baseRoot, recursive: true);
            }
            Directory.CreateDirectory(baseBootDir);
            Directory.CreateDirectory(baseBasaltDir);

            string stagedBootEfi = Path.Combine(baseBootDir, "BOOTX64.EFI");
            string stagedSup = Path.Combine(baseBasaltDir, "SUPERVISOR.EXE");
            string stagedNvme = Path.Combine(baseBasaltDir, "NVME.EXE");
            string stagedAhci = Path.Combine(baseBasaltDir, "AHCI.EXE");
            string stagedFs = Path.Combine(baseBasaltDir, "FS.EXE");
            string stagedXhci = Path.Combine(baseBasaltDir, "XHCI.EXE");
            string stagedNet = Path.Combine(baseBasaltDir, "NET.EXE");
            string stagedConsole = Path.Combine(baseBasaltDir, "CONSOLE.EXE");
            string stagedBootCfg = Path.Combine(baseBasaltDir, "BOOT.CFG");

            File.Copy(bootEfi, stagedBootEfi, overwrite: true);
            File.Copy(supervisorExe, stagedSup, overwrite: true);
            File.Copy(nvmeExe, stagedNvme, overwrite: true);
            File.Copy(ahciExe, stagedAhci, overwrite: true);
            File.Copy(fsExe, stagedFs, overwrite: true);
            File.Copy(xhciExe, stagedXhci, overwrite: true);
            File.Copy(netExe, stagedNet, overwrite: true);
            File.Copy(consoleExe, stagedConsole, overwrite: true);
            string signedBootCfg = BootSetManifestBuilder.BuildSignedBootCfgFromPaths(
                isArm64: false,
                "root=SUPERVISOR profile=default auto_halt=0",
                baseOsVersion,
                stagedBootEfi,
                baseBasaltDir);
            File.WriteAllText(stagedBootCfg, signedBootCfg, Encoding.ASCII);
            string objDir = Path.Combine(artifactsDir, "obj");
            Directory.CreateDirectory(objDir);
            string hwcheckBootCfg = BootSetManifestBuilder.BuildSignedBootCfgFromPaths(
                isArm64: false,
                "root=SUPERVISOR profile=hwcheck auto_halt=1",
                baseOsVersion,
                stagedBootEfi,
                baseBasaltDir);
            File.WriteAllText(Path.Combine(objDir, "BOOT.hwcheck.x64.CFG"), hwcheckBootCfg, Encoding.ASCII);

            string baseEspImg = Path.Combine(artifactsDir, "basalt-base-esp.img");
            Fat32PartitionWriter.StagedFile[] bootFiles = [new Fat32PartitionWriter.StagedFile("BOOTX64.EFI", stagedBootEfi)];
            Fat32PartitionWriter.StagedFile[] basaltFiles =
            [
                new Fat32PartitionWriter.StagedFile("BOOT.CFG", stagedBootCfg),
                new Fat32PartitionWriter.StagedFile("SUPERVISOR.EXE", stagedSup),
                new Fat32PartitionWriter.StagedFile("NVME.EXE", stagedNvme),
                new Fat32PartitionWriter.StagedFile("AHCI.EXE", stagedAhci),
                new Fat32PartitionWriter.StagedFile("FS.EXE", stagedFs),
                new Fat32PartitionWriter.StagedFile("XHCI.EXE", stagedXhci),
                new Fat32PartitionWriter.StagedFile("NET.EXE", stagedNet),
                new Fat32PartitionWriter.StagedFile("CONSOLE.EXE", stagedConsole)
            ];
            GptDiskFormatter.InitializeEspDisk(baseEspImg);
            Fat32PartitionWriter.WriteEspPartition(baseEspImg, bootFiles, basaltFiles);

            string baseIsoPath = Path.Combine(artifactsDir, "basalt-base-x64.iso");
            UefiIsoWriter.WriteHybridUefiIso(baseIsoPath, "BASALT_X64", bootFiles, basaltFiles);

            long totalBaseBytes =
                new FileInfo(stagedBootEfi).Length +
                new FileInfo(stagedSup).Length +
                new FileInfo(stagedNvme).Length +
                new FileInfo(stagedAhci).Length +
                new FileInfo(stagedFs).Length +
                new FileInfo(stagedXhci).Length +
                new FileInfo(stagedNet).Length +
                new FileInfo(stagedConsole).Length +
                new FileInfo(stagedBootCfg).Length;
            Console.WriteLine($"[MKIMAGE] Built Shippable Base OS {baseEspImg} and {baseIsoPath} (payload={totalBaseBytes} bytes)");
        }

        /// <summary>Stages optional desktop and foreign-compatibility packages under artifacts/packages/.</summary>
        /// <param name="artifactsDir">Root artifacts output directory.</param>
        /// <param name="gpuDrvExe">Compiled GPUDRV.EXE path.</param>
        /// <param name="compExe">Compiled COMP.EXE path.</param>
        /// <param name="shellExe">Compiled SHELL.EXE path.</param>
        /// <param name="picoHostExe">Compiled PICOHOST.EXE path.</param>
        private static void StageOptionalPackages(
            string artifactsDir,
            string gpuDrvExe,
            string compExe,
            string shellExe,
            string picoHostExe)
        {
            string desktopDir = Path.Combine(artifactsDir, "packages", "desktop");
            string picoDir = Path.Combine(artifactsDir, "packages", "picohost");
            Directory.CreateDirectory(desktopDir);
            Directory.CreateDirectory(picoDir);

            File.Copy(gpuDrvExe, Path.Combine(desktopDir, "GPUDRV.EXE"), overwrite: true);
            File.Copy(compExe, Path.Combine(desktopDir, "COMP.EXE"), overwrite: true);
            File.Copy(shellExe, Path.Combine(desktopDir, "SHELL.EXE"), overwrite: true);
            File.Copy(picoHostExe, Path.Combine(picoDir, "PICOHOST.EXE"), overwrite: true);
        }

        /// <summary>Executes an external toolchain command and throws on non-zero exit status.</summary>
        /// <param name="fileName">Executable file name or path.</param>
        /// <param name="args">Ordered process arguments.</param>
        /// <param name="workDir">Working directory for the child process.</param>
        private static void RunProcess(string fileName, string[] args, string workDir)
        {
            var psi = new ProcessStartInfo(fileName)
            {
                WorkingDirectory = workDir,
                RedirectStandardOutput = false,
                RedirectStandardError = false,
                UseShellExecute = false
            };
            foreach (string arg in args)
            {
                psi.ArgumentList.Add(arg);
            }
            using Process proc = Process.Start(psi) ?? throw new InvalidOperationException($"Failed to launch {fileName}");
            proc.WaitForExit();
            if (proc.ExitCode != 0)
            {
                throw new InvalidOperationException($"{fileName} exited with code {proc.ExitCode}");
            }
        }
    }
}
