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
                        options.OsCommit ?? "dev",
                        allowPrerelease: !options.ReleaseSigning);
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
            string picoTrapExe = options.CustomOutEfi != null
                ? Path.Combine(objDir, "PICOTRAP.repro.EXE")
                : Path.Combine(efiBasaltDir, "PICOTRAP.EXE");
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
            string sysQualExe = options.CustomOutEfi != null
                ? Path.Combine(objDir, "SYSQUAL.repro.EXE")
                : Path.Combine(efiBasaltDir, "SYSQUAL.EXE");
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
            string guestElf = options.CustomOutEfi != null
                ? Path.Combine(objDir, "GUESTELF.repro.ELF")
                : Path.Combine(efiBasaltDir, "GUESTELF.ELF");
            string guestPe = options.CustomOutEfi != null
                ? Path.Combine(objDir, "GUESTPE.repro.EXE")
                : Path.Combine(efiBasaltDir, "GUESTPE.EXE");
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
                        otaVersion,
                        allowPrerelease: !options.ReleaseSigning);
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
                if (!BuildBootEfiAndSips(repoRoot, objDir, bootEfi, supervisorExe, ringBenchExe, picoTrapExe, nvmeExe, ahciExe, fsExe, consoleExe, sysQualExe, abiFuzzExe, chaosExe, abiClientCurrentExe, kernChkExe, xhciExe, netExe, kvStoreExe, guestElf, guestPe, options.NoIncremental, kernelAnchorCs, baseInternalDllOverride))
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
                !File.Exists(picoTrapExe) ||
                !File.Exists(nvmeExe) ||
                !File.Exists(ahciExe) ||
                !File.Exists(fsExe) ||
                !File.Exists(consoleExe) ||
                !File.Exists(sysQualExe) ||
                !File.Exists(abiFuzzExe) ||
                !File.Exists(chaosExe) ||
                !File.Exists(abiV1StagedExe) ||
                !File.Exists(abiClientStagedExe) ||
                !File.Exists(kernChkExe) ||
                !File.Exists(xhciExe) ||
                !File.Exists(netExe) ||
                !File.Exists(guestElf) ||
                !File.Exists(guestPe))
            {
                Console.Error.WriteLine($"Missing required EFI, SIP, snapshot, or guest binaries for ESP repacking");
                return 1;
            }

            PackEspImage(bootEfi, supervisorExe, ringBenchExe, picoTrapExe, nvmeExe, ahciExe, fsExe, sysQualExe, abiFuzzExe, chaosExe, abiV1StagedExe, abiClientStagedExe, kernChkExe, xhciExe, netExe, guestElf, guestPe, bootCfgPath, espImg, options.BootCfgText, options.RepackCfgOnly);
            if (!options.RepackCfgOnly)
            {
                AuthenticodePeSigner.EmitSecureBootArtifacts(Path.Combine(artifactsDir, "secboot"));
                SecBootEnrollerBuilder.Build(repoRoot, objDir, RunProcess);
                StageAndPackBaseOs(artifactsDir, bootEfi, supervisorExe, nvmeExe, ahciExe, fsExe, xhciExe, netExe, consoleExe, baseOsVersion);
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
                    if (File.Exists(kvStoreExe) && File.Exists(arm64KvStoreExe))
                    {
                        BpkgBundleBuilder.BuildStandardBundles(
                            kvStoreExe,
                            arm64KvStoreExe,
                            Path.Combine(artifactsDir, "pkgs", "bundles"));
                    }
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
                        otaVersion,
                        allowPrerelease: !options.ReleaseSigning);
                    if (!options.ReleaseSigning)
                    {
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
                            Path.Combine(artifactsDir, "pkgs", "bundles", "basalt-base-ota-old-x64.bpkg"),
                            "0.9.9",
                            allowPrerelease: true);
                    }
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
                            otaVersion,
                            allowPrerelease: !options.ReleaseSigning);
                        if (!options.ReleaseSigning)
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
                                Path.Combine(artifactsDir, "pkgs", "bundles", "basalt-base-ota-old-arm64.bpkg"),
                                "0.9.9",
                                allowPrerelease: true);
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

        /// <summary>Builds Basalt.Kernel, Ring-3 G# SIPs, and ELF64/PE32+ verification guest binaries deterministically.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="objDir">Intermediate native object directory.</param>
        /// <param name="bootEfi">Destination PE32+ EFI executable path.</param>
        /// <param name="supervisorExe">Destination PE32+ path for SUPERVISOR.EXE.</param>
        /// <param name="ringBenchExe">Destination PE32+ path for RINGBENCH.EXE.</param>
        /// <param name="picoTrapExe">Destination PE32+ path for PICOTRAP.EXE.</param>
        /// <param name="nvmeExe">Destination PE32+ path for NVME.EXE.</param>
        /// <param name="ahciExe">Destination PE32+ path for AHCI.EXE.</param>
        /// <param name="fsExe">Destination PE32+ path for FS.EXE.</param>
        /// <param name="consoleExe">Destination PE32+ path for CONSOLE.EXE.</param>
        /// <param name="sysQualExe">Destination PE32+ path for SYSQUAL.EXE.</param>
        /// <param name="abiFuzzExe">Destination PE32+ path for ABIFUZZ.EXE.</param>
        /// <param name="chaosExe">Destination PE32+ path for CHAOS.EXE.</param>
        /// <param name="abiClientOutExe">Destination PE32+ path for ABICLIENT current build verification.</param>
        /// <param name="kernChkExe">Destination PE32+ path for KERNCHK.EXE.</param>
        /// <param name="xhciExe">Destination PE32+ path for XHCI.EXE.</param>
        /// <param name="netExe">Destination PE32+ path for NET.EXE.</param>
        /// <param name="kvStoreExe">Destination PE32+ path for packaged x64 KVSTORE.EXE.</param>
        /// <param name="guestElf">Destination static ELF64 path for GUESTELF.ELF.</param>
        /// <param name="guestPe">Destination PE32+ path for GUESTPE.EXE.</param>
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
            string picoTrapExe,
            string nvmeExe,
            string ahciExe,
            string fsExe,
            string consoleExe,
            string sysQualExe,
            string abiFuzzExe,
            string chaosExe,
            string abiClientOutExe,
            string kernChkExe,
            string xhciExe,
            string netExe,
            string kvStoreExe,
            string guestElf,
            string guestPe,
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
                picoTrapExe,
                nvmeExe,
                ahciExe,
                fsExe,
                consoleExe,
                sysQualExe,
                abiFuzzExe,
                chaosExe,
                abiClientOutExe,
                kernChkExe,
                xhciExe,
                netExe,
                kvStoreExe,
                guestElf,
                guestPe,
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

        /// <summary>Creates a fresh 256 MB FAT32 verification ESP image containing BOOTX64.EFI, BOOT.CFG, Base and verification SIPs, and guest test binaries.</summary>
        /// <param name="bootEfi">Compiled BOOTX64.EFI file path.</param>
        /// <param name="supervisorExe">Compiled SUPERVISOR.EXE Ring-3 G# SIP path.</param>
        /// <param name="ringBenchExe">Compiled RINGBENCH.EXE Ring-3 G# SIP path.</param>
        /// <param name="picoTrapExe">Compiled PICOTRAP.EXE Ring-3 G# SIP path.</param>
        /// <param name="nvmeExe">Compiled NVME.EXE Ring-3 G# NVMe driver SIP path.</param>
        /// <param name="ahciExe">Compiled AHCI.EXE Ring-3 G# SATA AHCI driver SIP path.</param>
        /// <param name="fsExe">Compiled FS.EXE Ring-3 G# BasaltFS filesystem SIP path.</param>
        /// <param name="sysQualExe">Compiled SYSQUAL.EXE Ring-3 G# system qualification SIP staged as CONSOLE.EXE.</param>
        /// <param name="abiFuzzExe">Compiled ABIFUZZ.EXE Ring-3 G# ABI fuzzer SIP path.</param>
        /// <param name="chaosExe">Compiled CHAOS.EXE Ring-3 G# chaos inspector SIP path.</param>
        /// <param name="abiV1Exe">Immutable frozen-ABI V1 snapshot binary staged as ABIV1.EXE.</param>
        /// <param name="abiClientExe">Baseline x86-64-v1 compiled ABICLIENT binary staged as ABICLNT.EXE.</param>
        /// <param name="kernChkExe">Compiled KERNCHK.EXE Ring-3 G# kernel check suite SIP path.</param>
        /// <param name="xhciExe">Compiled XHCI.EXE Ring-3 G# USB xHCI HID input driver SIP path.</param>
        /// <param name="netExe">Compiled NET.EXE Ring-3 G# IPv4/IPv6 TCP/TLS service SIP path.</param>
        /// <param name="guestElf">Compiled static ELF64 GUESTELF.ELF path.</param>
        /// <param name="guestPe">Compiled Windows PE32+ GUESTPE.EXE path.</param>
        /// <param name="bootCfgPath">Staged BOOT.CFG file path.</param>
        /// <param name="espImg">Destination raw FAT32 image path.</param>
        /// <param name="bootCfgText">ASCII configuration text written into BOOT.CFG.</param>
        /// <param name="repackCfgOnly">True when logging a config-only repack.</param>
        private static void PackEspImage(
            string bootEfi,
            string supervisorExe,
            string ringBenchExe,
            string picoTrapExe,
            string nvmeExe,
            string ahciExe,
            string fsExe,
            string sysQualExe,
            string abiFuzzExe,
            string chaosExe,
            string abiV1Exe,
            string abiClientExe,
            string kernChkExe,
            string xhciExe,
            string netExe,
            string guestElf,
            string guestPe,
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
                    new Fat32PartitionWriter.StagedFile("PICOTRAP.EXE", picoTrapExe),
                    new Fat32PartitionWriter.StagedFile("NVME.EXE", nvmeExe),
                    new Fat32PartitionWriter.StagedFile("AHCI.EXE", ahciExe),
                    new Fat32PartitionWriter.StagedFile("FS.EXE", fsExe),
                    new Fat32PartitionWriter.StagedFile("CONSOLE.EXE", sysQualExe),
                    new Fat32PartitionWriter.StagedFile("ABIFUZZ.EXE", abiFuzzExe),
                    new Fat32PartitionWriter.StagedFile("CHAOS.EXE", chaosExe),
                    new Fat32PartitionWriter.StagedFile("ABIV1.EXE", abiV1Exe),
                    new Fat32PartitionWriter.StagedFile("ABICLNT.EXE", abiClientExe),
                    new Fat32PartitionWriter.StagedFile("KERNCHK.EXE", kernChkExe),
                    new Fat32PartitionWriter.StagedFile("XHCI.EXE", xhciExe),
                    new Fat32PartitionWriter.StagedFile("NET.EXE", netExe),
                    new Fat32PartitionWriter.StagedFile("GUESTELF.ELF", guestElf),
                    new Fat32PartitionWriter.StagedFile("GUESTPE.EXE", guestPe)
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
