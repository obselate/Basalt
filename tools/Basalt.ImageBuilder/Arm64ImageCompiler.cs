using System;
using System.IO;
using System.Text;

namespace Basalt.ImageBuilder
{
    /// <summary>Compiles the ARM64 Basalt Ring-0 kernel, Shippable Base OS SIPs, and verification SIPs into deterministic FAT32 UEFI ESP images.</summary>
    internal static class Arm64ImageCompiler
    {
        /// <summary>Builds, repro-compiles, or repacks ARM64 UEFI images according to the parsed options.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="artifactsDir">Root artifacts output directory.</param>
        /// <param name="ilcPath">Resolved path to the ilc 11.0.0 compiler executable.</param>
        /// <param name="options">Parsed image-builder options.</param>
        /// <param name="buildManagedSips">True to invoke dotnet build for shared managed SIP assemblies before ilc compilation.</param>
        /// <param name="runProcess">Process runner callback.</param>
        /// <param name="kernelAnchorCs">Optional path to generated `BootTrustAnchor.g.cs` for release builds.</param>
        /// <param name="baseInternalDllOverride">Optional path to an anchor-injected Basalt.BaseInternal.dll override.</param>
        /// <returns>True on success.</returns>
        internal static bool Execute(
            string repoRoot,
            string artifactsDir,
            string ilcPath,
            ImageBuilderOptions options,
            bool buildManagedSips,
            Action<string, string[], string> runProcess,
            string? kernelAnchorCs = null,
            string? baseInternalDllOverride = null)
        {
            string arm64ObjDir = Path.Combine(artifactsDir, "obj", "arm64");
            string efiBootDir = Path.Combine(artifactsDir, "efi-arm64", "EFI", "BOOT");
            string efiBasaltDir = Path.Combine(artifactsDir, "efi-arm64", "EFI", "BASALT");
            string baseOsVersion = options.OsVersion ?? BootSetManifestBuilder.DefaultBaseOsVersion;
            string otaVersion = options.OsVersion ?? "1.0.1";

            bool isRepro = options.CustomOutArm64Efi != null;
            string bootEfi = options.CustomOutArm64Efi ?? Path.Combine(efiBootDir, "BOOTAA64.EFI");
            string supervisorExe = isRepro ? Path.Combine(arm64ObjDir, "SUPERVISOR.repro.EXE") : Path.Combine(efiBasaltDir, "SUPERVISOR.EXE");
            string nvmeExe = isRepro ? Path.Combine(arm64ObjDir, "NVME.repro.EXE") : Path.Combine(efiBasaltDir, "NVME.EXE");
            string ahciExe = isRepro ? Path.Combine(arm64ObjDir, "AHCI.repro.EXE") : Path.Combine(efiBasaltDir, "AHCI.EXE");
            string fsExe = isRepro ? Path.Combine(arm64ObjDir, "FS.repro.EXE") : Path.Combine(efiBasaltDir, "FS.EXE");
            string xhciExe = isRepro ? Path.Combine(arm64ObjDir, "XHCI.repro.EXE") : Path.Combine(efiBasaltDir, "XHCI.EXE");
            string netExe = isRepro ? Path.Combine(arm64ObjDir, "NET.repro.EXE") : Path.Combine(efiBasaltDir, "NET.EXE");
            string consoleExe = isRepro ? Path.Combine(arm64ObjDir, "CONSOLE.repro.EXE") : Path.Combine(efiBasaltDir, "CONSOLE.EXE");
            string kernChkExe = isRepro ? Path.Combine(arm64ObjDir, "KERNCHK.repro.EXE") : Path.Combine(efiBasaltDir, "KERNCHK.EXE");
            string ringBenchExe = isRepro ? Path.Combine(arm64ObjDir, "RINGBENCH.repro.EXE") : Path.Combine(efiBasaltDir, "RINGBENCH.EXE");
            string abiClientExe = isRepro ? Path.Combine(arm64ObjDir, "ABICLNT.repro.EXE") : Path.Combine(efiBasaltDir, "ABICLNT.EXE");
            string kvStoreExe = isRepro
                ? Path.Combine(arm64ObjDir, "KVSTORE.repro.EXE")
                : Path.Combine(artifactsDir, "pkgs", "arm64", "KVSTORE.EXE");
            string surfSamExe = isRepro
                ? Path.Combine(arm64ObjDir, "SURFSAM.repro.EXE")
                : Path.Combine(artifactsDir, "pkgs", "arm64", "SURFSAM.EXE");
            string iwlwifiExe = isRepro
                ? Path.Combine(arm64ObjDir, "IWLWIFI.repro.EXE")
                : Path.Combine(artifactsDir, "pkgs", "arm64", "IWLWIFI.EXE");
            string gpuDrvExe = isRepro
                ? Path.Combine(arm64ObjDir, "GPUDRV.repro.EXE")
                : Path.Combine(artifactsDir, "pkgs", "arm64", "GPUDRV.EXE");
            string compExe = isRepro
                ? Path.Combine(arm64ObjDir, "COMP.repro.EXE")
                : Path.Combine(artifactsDir, "pkgs", "arm64", "COMP.EXE");
            string shellExe = isRepro
                ? Path.Combine(arm64ObjDir, "SHELL.repro.EXE")
                : Path.Combine(artifactsDir, "pkgs", "arm64", "SHELL.EXE");
            Directory.CreateDirectory(Path.GetDirectoryName(kvStoreExe) ?? arm64ObjDir);
            Directory.CreateDirectory(Path.GetDirectoryName(surfSamExe) ?? arm64ObjDir);
            Directory.CreateDirectory(Path.GetDirectoryName(iwlwifiExe) ?? arm64ObjDir);
            Directory.CreateDirectory(Path.GetDirectoryName(gpuDrvExe) ?? arm64ObjDir);
            Directory.CreateDirectory(Path.GetDirectoryName(compExe) ?? arm64ObjDir);
            Directory.CreateDirectory(Path.GetDirectoryName(shellExe) ?? arm64ObjDir);

            Directory.CreateDirectory(arm64ObjDir);
            Directory.CreateDirectory(efiBootDir);
            Directory.CreateDirectory(efiBasaltDir);

            if (!options.RepackCfgOnly && options.BaseOnly && !isRepro)
            {
                BuildKernel(repoRoot, ilcPath, arm64ObjDir, bootEfi, options.NoIncremental, runProcess, kernelAnchorCs);
                BuildBaseSipsOnly(
                    repoRoot,
                    ilcPath,
                    arm64ObjDir,
                    supervisorExe,
                    nvmeExe,
                    ahciExe,
                    fsExe,
                    xhciExe,
                    netExe,
                    consoleExe,
                    buildManagedSips,
                    options.NoIncremental,
                    runProcess,
                    baseInternalDllOverride);
                if (options.UnsignedOnly)
                {
                    ImageBuilderProgram.StageUnsignedBaseOutputs(artifactsDir, "arm64", bootEfi, supervisorExe, nvmeExe, ahciExe, fsExe, xhciExe, netExe, consoleExe);
                    return true;
                }
                StageAndPackBaseOs(
                    artifactsDir,
                    bootEfi,
                    supervisorExe,
                    nvmeExe,
                    ahciExe,
                    fsExe,
                    xhciExe,
                    netExe,
                    consoleExe,
                    ImageBuilderOptions.DefaultBootCfg,
                    baseOsVersion);
                string otaDir = Path.Combine(artifactsDir, "pkgs", "bundles");
                Directory.CreateDirectory(otaDir);
                BpkgBundleBuilder.BuildOtaReleaseBundle(
                    isArm64: true,
                    bootEfi,
                    supervisorExe,
                    nvmeExe,
                    ahciExe,
                    fsExe,
                    xhciExe,
                    netExe,
                    consoleExe,
                    Path.Combine(otaDir, "basalt-base-ota-arm64.bpkg"),
                    otaVersion);
                return true;
            }

            if (!options.RepackCfgOnly)
            {
                BuildKernel(repoRoot, ilcPath, arm64ObjDir, bootEfi, options.NoIncremental, runProcess, kernelAnchorCs);
                BuildSips(
                    repoRoot,
                    ilcPath,
                    arm64ObjDir,
                    supervisorExe,
                    nvmeExe,
                    ahciExe,
                    fsExe,
                    xhciExe,
                    netExe,
                    consoleExe,
                    kernChkExe,
                    ringBenchExe,
                    abiClientExe,
                    kvStoreExe,
                    surfSamExe,
                    iwlwifiExe,
                    gpuDrvExe,
                    compExe,
                    shellExe,
                    buildManagedSips,
                    options.NoIncremental,
                    runProcess,
                    baseInternalDllOverride);
            }

            if (isRepro)
            {
                long reproSize = new FileInfo(bootEfi).Length;
                Console.WriteLine($"[MKIMAGE] Built ARM64 repro {bootEfi} ({reproSize} bytes)");
                return true;
            }

            if (options.RepackCfgOnly && options.BaseOnly)
            {
                return RepackBaseOsBootCfg(artifactsDir, options.BootCfgText, baseOsVersion);
            }

            if (!File.Exists(bootEfi) ||
                !File.Exists(supervisorExe) ||
                !File.Exists(nvmeExe) ||
                !File.Exists(ahciExe) ||
                !File.Exists(fsExe) ||
                !File.Exists(xhciExe) ||
                !File.Exists(netExe) ||
                !File.Exists(consoleExe) ||
                !File.Exists(kernChkExe) ||
                !File.Exists(ringBenchExe) ||
                !File.Exists(abiClientExe))
            {
                Console.Error.WriteLine("Missing required ARM64 EFI or SIP binaries for ESP packing");
                return false;
            }

            string bootCfgPath = Path.Combine(efiBasaltDir, "BOOT.CFG");
            string espImg = Path.Combine(artifactsDir, "basalt-arm64-esp.img");
            PackVerifyEsp(
                bootEfi,
                supervisorExe,
                nvmeExe,
                ahciExe,
                fsExe,
                xhciExe,
                netExe,
                consoleExe,
                kernChkExe,
                ringBenchExe,
                abiClientExe,
                bootCfgPath,
                espImg,
                options.BootCfgText,
                options.RepackCfgOnly);

            if (!options.RepackCfgOnly)
            {
                StageAndPackBaseOs(
                    artifactsDir,
                    bootEfi,
                    supervisorExe,
                    nvmeExe,
                    ahciExe,
                    fsExe,
                    xhciExe,
                    netExe,
                    consoleExe,
                    ImageBuilderOptions.DefaultBootCfg,
                    baseOsVersion);
            }

            return true;
        }

        /// <summary>Builds the ARM64 Ring-0 kernel assembly, runs ilc 11.0.0, assembles boot_trap_arm64.S, and links BOOTAA64.EFI with /Brepro /WX.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="ilcPath">Resolved ilc executable path.</param>
        /// <param name="arm64ObjDir">ARM64 intermediate object directory.</param>
        /// <param name="bootEfi">Destination PE32+ path for BOOTAA64.EFI.</param>
        /// <param name="noIncremental">True to pass --no-incremental to dotnet build.</param>
        /// <param name="runProcess">Process runner callback.</param>
        /// <param name="kernelAnchorCs">Optional path to generated `BootTrustAnchor.g.cs` for release builds.</param>
        private static void BuildKernel(
            string repoRoot,
            string ilcPath,
            string arm64ObjDir,
            string bootEfi,
            bool noIncremental,
            Action<string, string[], string> runProcess,
            string? kernelAnchorCs = null)
        {
            string kernelBinDir = ImageBuilderProgram.BuildManagedKernel(repoRoot, "arm64", arm64ObjDir, noIncremental, kernelAnchorCs, runProcess);
            string kernelDll = Path.Combine(kernelBinDir, "Basalt.Kernel.dll");
            string zeroCoreDll = Path.Combine(kernelBinDir, "Basalt.ZeroCore.dll");
            string kernelObj = Path.Combine(arm64ObjDir, "Basalt.Kernel.obj");
            string trapAsm = Path.Combine(repoRoot, "src", "Basalt.Kernel", "Arch", "Arm64", "boot_trap_arm64.S");
            string trapObj = Path.Combine(arm64ObjDir, "boot_trap_arm64.obj");

            runProcess(ilcPath, [
                kernelDll,
                "-r", zeroCoreDll,
                "--systemmodule:Basalt.ZeroCore",
                "--targetos:windows",
                "--targetarch:arm64",
                "--instruction-set:base,-neon,-optimistic",
                "--directpinvoke:boot_trap_arm64",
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

            AssembleArm64(repoRoot, trapAsm, trapObj, runProcess);

            string? outDir = Path.GetDirectoryName(bootEfi);
            if (!string.IsNullOrEmpty(outDir))
            {
                Directory.CreateDirectory(outDir);
            }

            runProcess("lld-link", [
                kernelObj,
                trapObj,
                $"/out:{bootEfi}",
                "/machine:arm64",
                "/subsystem:efi_application",
                "/entry:EfiMain",
                "/nodefaultlib",
                "/base:0x100000",
                "/Brepro",
                "/WX"
            ], repoRoot);
            AuthenticodePeSigner.SignPeFileInPlace(bootEfi);
        }

        /// <summary>Compiles and links all 7 ARM64 Shippable Base OS SIPs and 3 ARM64 verification SIPs deterministically.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="ilcPath">Resolved ilc executable path.</param>
        /// <param name="arm64ObjDir">ARM64 intermediate object directory.</param>
        /// <param name="supervisorExe">Destination PE32+ path for SUPERVISOR.EXE.</param>
        /// <param name="nvmeExe">Destination PE32+ path for NVME.EXE.</param>
        /// <param name="ahciExe">Destination PE32+ path for AHCI.EXE.</param>
        /// <param name="fsExe">Destination PE32+ path for FS.EXE.</param>
        /// <param name="xhciExe">Destination PE32+ path for XHCI.EXE.</param>
        /// <param name="netExe">Destination PE32+ path for NET.EXE.</param>
        /// <param name="consoleExe">Destination PE32+ path for CONSOLE.EXE.</param>
        /// <param name="kernChkExe">Destination PE32+ path for KERNCHK.EXE.</param>
        /// <param name="ringBenchExe">Destination PE32+ path for RINGBENCH.EXE.</param>
        /// <param name="abiClientExe">Destination PE32+ path for ABICLNT.EXE.</param>
        /// <param name="kvStoreExe">Destination PE32+ path for packaged ARM64 KVSTORE.EXE.</param>
        /// <param name="surfSamExe">Destination PE32+ path for packaged ARM64 SURFSAM.EXE.</param>
        /// <param name="iwlwifiExe">Destination PE32+ path for packaged ARM64 IWLWIFI.EXE.</param>
        /// <param name="gpuDrvExe">Destination PE32+ path for packaged ARM64 GPUDRV.EXE.</param>
        /// <param name="compExe">Destination PE32+ path for packaged ARM64 COMP.EXE.</param>
        /// <param name="shellExe">Destination PE32+ path for packaged ARM64 SHELL.EXE.</param>
        /// <param name="buildManagedSips">True to run dotnet build on shared managed SIP assemblies first.</param>
        /// <param name="noIncremental">True to pass --no-incremental to dotnet build.</param>
        /// <param name="runProcess">Process runner callback.</param>
        /// <param name="baseInternalDllOverride">Optional path to an anchor-injected Basalt.BaseInternal.dll override.</param>
        private static void BuildSips(
            string repoRoot,
            string ilcPath,
            string arm64ObjDir,
            string supervisorExe,
            string nvmeExe,
            string ahciExe,
            string fsExe,
            string xhciExe,
            string netExe,
            string consoleExe,
            string kernChkExe,
            string ringBenchExe,
            string abiClientExe,
            string kvStoreExe,
            string surfSamExe,
            string iwlwifiExe,
            string gpuDrvExe,
            string compExe,
            string shellExe,
            bool buildManagedSips,
            bool noIncremental,
            Action<string, string[], string> runProcess,
            string? baseInternalDllOverride = null)
        {
            if (buildManagedSips)
            {
                string[] managedProjects = [
                    Path.Combine(repoRoot, "user", "Sdk", "Interop", "Basalt.ZeroCore.SystemRuntime", "Basalt.ZeroCore.SystemRuntime.csproj"),
                    Path.Combine(repoRoot, "user", "Sdk", "Interop", "Basalt.ZeroCore.InteropServices", "Basalt.ZeroCore.InteropServices.csproj"),
                    Path.Combine(repoRoot, "user", "Sdk", "Interop", "Basalt.Sip.Heap", "Basalt.Sip.Heap.csproj"),
                    Path.Combine(repoRoot, "user", "Sdk", "Runtime", "Basalt.Sip.Runtime", "Basalt.Sip.Runtime.csproj"),
                    Path.Combine(repoRoot, "user", "Sdk", "Basalt.Sdk.Abi", "Basalt.Sdk.Abi.csproj"),
                    Path.Combine(repoRoot, "user", "Sdk", "Basalt.Sdk", "Basalt.Sdk.csproj"),
                    Path.Combine(repoRoot, "user", "Packages", "Basalt.Desktop.Sdk", "Basalt.Desktop.Sdk.csproj"),
                    Path.Combine(repoRoot, "user", "Base", "Basalt.BaseInternal", "Basalt.BaseInternal.gsproj"),
                    Path.Combine(repoRoot, "user", "Base", "Basalt.ConsoleCore", "Basalt.ConsoleCore.gsproj"),
                    Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.Supervisor", "Basalt.Sip.Supervisor.gsproj"),
                    Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.NvmeDriver", "Basalt.Sip.NvmeDriver.gsproj"),
                    Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.AhciDriver", "Basalt.Sip.AhciDriver.gsproj"),
                    Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.Fs", "Basalt.Sip.Fs.gsproj"),
                    Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.UsbInput", "Basalt.Sip.UsbInput.gsproj"),
                    Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.Network", "Basalt.Sip.Network.gsproj"),
                    Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.Console", "Basalt.Sip.Console.gsproj"),
                    Path.Combine(repoRoot, "user", "Verify", "Basalt.Sip.KernelChecks", "Basalt.Sip.KernelChecks.gsproj"),
                    Path.Combine(repoRoot, "user", "Verify", "Basalt.Sip.RingBench", "Basalt.Sip.RingBench.gsproj"),
                    Path.Combine(repoRoot, "user", "Verify", "Basalt.Sip.AbiClient", "Basalt.Sip.AbiClient.gsproj"),
                    Path.Combine(repoRoot, "user", "Verify", "Basalt.Verify.PkgFixture", "Basalt.Verify.PkgFixture.gsproj"),
                    Path.Combine(repoRoot, "user", "Packages", "Basalt.Pkg.SurfaceSam", "Basalt.Pkg.SurfaceSam.gsproj"),
                    Path.Combine(repoRoot, "user", "Packages", "Basalt.Pkg.Iwlwifi", "Basalt.Pkg.Iwlwifi.gsproj"),
                    Path.Combine(repoRoot, "user", "Packages", "Basalt.Sip.GpuDriver", "Basalt.Sip.GpuDriver.gsproj"),
                    Path.Combine(repoRoot, "user", "Packages", "Basalt.Sip.Compositor", "Basalt.Sip.Compositor.gsproj"),
                    Path.Combine(repoRoot, "user", "Packages", "Basalt.Sip.Shell", "Basalt.Sip.Shell.gsproj"),
                    Path.Combine(repoRoot, "user", "Packages", "Basalt.App.Terminal", "Basalt.App.Terminal.gsproj"),
                    Path.Combine(repoRoot, "user", "Packages", "Basalt.App.Files", "Basalt.App.Files.gsproj"),
                    Path.Combine(repoRoot, "user", "Packages", "Basalt.App.SystemMonitor", "Basalt.App.SystemMonitor.gsproj"),
                    Path.Combine(repoRoot, "user", "Packages", "Basalt.App.Settings", "Basalt.App.Settings.gsproj")
                ];
                foreach (string proj in managedProjects)
                {
                    if (!string.IsNullOrEmpty(baseInternalDllOverride) && proj.EndsWith("Basalt.BaseInternal.gsproj", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }
                    string[] args = noIncremental
                        ? ["build", proj, "-c", "Release", "--no-incremental", "-warnaserror", "-nologo"]
                        : ["build", proj, "-c", "Release", "-warnaserror", "-nologo"];
                    runProcess("dotnet", args, repoRoot);
                }
            }

            string zeroCoreDll = Path.Combine(repoRoot, "src", "Basalt.ZeroCore", "bin", "Release", "net11.0", "Basalt.ZeroCore.dll");
            string sysRuntimeDll = Path.Combine(repoRoot, "user", "Sdk", "Interop", "Basalt.ZeroCore.SystemRuntime", "bin", "Release", "net11.0", "System.Runtime.dll");
            string sysInteropDll = Path.Combine(repoRoot, "user", "Sdk", "Interop", "Basalt.ZeroCore.InteropServices", "bin", "Release", "net11.0", "System.Runtime.InteropServices.dll");
            string sipHeapDll = Path.Combine(repoRoot, "user", "Sdk", "Interop", "Basalt.Sip.Heap", "bin", "Release", "net11.0", "Basalt.Sip.Heap.dll");
            string sipRuntimeDll = Path.Combine(repoRoot, "user", "Sdk", "Runtime", "Basalt.Sip.Runtime", "bin", "Release", "net11.0", "Basalt.Sip.Runtime.dll");
            string basaltSdkAbiDll = Path.Combine(repoRoot, "user", "Sdk", "Basalt.Sdk.Abi", "bin", "Release", "net11.0", "Basalt.Sdk.Abi.dll");
            string basaltSdkDll = Path.Combine(repoRoot, "user", "Sdk", "Basalt.Sdk", "bin", "Release", "net11.0", "Basalt.Sdk.dll");
            string desktopSdkDll = Path.Combine(repoRoot, "user", "Packages", "Basalt.Desktop.Sdk", "bin", "Release", "net11.0", "Basalt.Desktop.Sdk.dll");
            string baseInternalDll = string.IsNullOrEmpty(baseInternalDllOverride)
                ? Path.Combine(repoRoot, "user", "Base", "Basalt.BaseInternal", "bin", "Release", "net11.0", "Basalt.BaseInternal.dll")
                : baseInternalDllOverride;
            string consoleCoreDll = Path.Combine(repoRoot, "user", "Base", "Basalt.ConsoleCore", "bin", "Release", "net11.0", "Basalt.ConsoleCore.dll");

            string sipAbiObj = Path.Combine(arm64ObjDir, "sip_abi_arm64.obj");
            string supHelperObj = Path.Combine(arm64ObjDir, "supervisor_helper_arm64.obj");
            string benchWorkerObj = Path.Combine(arm64ObjDir, "ringbench_worker_arm64.obj");
            string abiClientHelperObj = Path.Combine(arm64ObjDir, "abiclient_helper_arm64.obj");
            string kernChkPayloadsObj = Path.Combine(arm64ObjDir, "check_payloads_arm64.obj");

            AssembleArm64(repoRoot, Path.Combine(repoRoot, "user", "Sdk", "Arch", "arm64", "sip_abi.S"), sipAbiObj, runProcess);
            AssembleArm64(repoRoot, Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.Supervisor", "supervisor_helper_arm64.S"), supHelperObj, runProcess);
            AssembleArm64(repoRoot, Path.Combine(repoRoot, "user", "Verify", "Basalt.Sip.RingBench", "ringbench_worker_arm64.S"), benchWorkerObj, runProcess);
            AssembleArm64(repoRoot, Path.Combine(repoRoot, "user", "Verify", "Basalt.Sip.AbiClient", "abiclient_helper_arm64.S"), abiClientHelperObj, runProcess);
            AssembleArm64(repoRoot, Path.Combine(repoRoot, "user", "Verify", "Basalt.Sip.KernelChecks", "check_payloads_arm64.S"), kernChkPayloadsObj, runProcess);

            string[] sdkInputs = [basaltSdkAbiDll, basaltSdkDll];
            string[] desktopInputs = [basaltSdkAbiDll, basaltSdkDll, desktopSdkDll];
            string[] baseInputs = [basaltSdkAbiDll, basaltSdkDll, baseInternalDll];
            string[] consoleInputs = [basaltSdkAbiDll, basaltSdkDll, baseInternalDll, consoleCoreDll];

            string supObj = Path.Combine(arm64ObjDir, "Basalt.Sip.Supervisor.obj");
            CompileAndLinkArm64Sip(
                repoRoot, ilcPath,
                Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.Supervisor", "bin", "Release", "net11.0", "Basalt.Sip.Supervisor.dll"),
                baseInputs, sipHeapDll, sipRuntimeDll, zeroCoreDll, sysRuntimeDll, sysInteropDll,
                supObj, [supObj, sipAbiObj, supHelperObj], supervisorExe, runProcess);

            string nvmeObj = Path.Combine(arm64ObjDir, "Basalt.Sip.NvmeDriver.obj");
            CompileAndLinkArm64Sip(
                repoRoot, ilcPath,
                Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.NvmeDriver", "bin", "Release", "net11.0", "Basalt.Sip.NvmeDriver.dll"),
                baseInputs, sipHeapDll, sipRuntimeDll, zeroCoreDll, sysRuntimeDll, sysInteropDll,
                nvmeObj, [nvmeObj, sipAbiObj], nvmeExe, runProcess);

            string ahciObj = Path.Combine(arm64ObjDir, "Basalt.Sip.AhciDriver.obj");
            CompileAndLinkArm64Sip(
                repoRoot, ilcPath,
                Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.AhciDriver", "bin", "Release", "net11.0", "Basalt.Sip.AhciDriver.dll"),
                baseInputs, sipHeapDll, sipRuntimeDll, zeroCoreDll, sysRuntimeDll, sysInteropDll,
                ahciObj, [ahciObj, sipAbiObj], ahciExe, runProcess);

            string fsObj = Path.Combine(arm64ObjDir, "Basalt.Sip.Fs.obj");
            CompileAndLinkArm64Sip(
                repoRoot, ilcPath,
                Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.Fs", "bin", "Release", "net11.0", "Basalt.Sip.Fs.dll"),
                baseInputs, sipHeapDll, sipRuntimeDll, zeroCoreDll, sysRuntimeDll, sysInteropDll,
                fsObj, [fsObj, sipAbiObj], fsExe, runProcess);

            string xhciObj = Path.Combine(arm64ObjDir, "Basalt.Sip.UsbInput.obj");
            CompileAndLinkArm64Sip(
                repoRoot, ilcPath,
                Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.UsbInput", "bin", "Release", "net11.0", "Basalt.Sip.UsbInput.dll"),
                baseInputs, sipHeapDll, sipRuntimeDll, zeroCoreDll, sysRuntimeDll, sysInteropDll,
                xhciObj, [xhciObj, sipAbiObj], xhciExe, runProcess);

            string netObj = Path.Combine(arm64ObjDir, "Basalt.Sip.Network.obj");
            CompileAndLinkArm64Sip(
                repoRoot, ilcPath,
                Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.Network", "bin", "Release", "net11.0", "Basalt.Sip.Network.dll"),
                baseInputs, sipHeapDll, sipRuntimeDll, zeroCoreDll, sysRuntimeDll, sysInteropDll,
                netObj, [netObj, sipAbiObj], netExe, runProcess);

            string consoleObj = Path.Combine(arm64ObjDir, "Basalt.Sip.Console.obj");
            CompileAndLinkArm64Sip(
                repoRoot, ilcPath,
                Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.Console", "bin", "Release", "net11.0", "Basalt.Sip.Console.dll"),
                consoleInputs, sipHeapDll, sipRuntimeDll, zeroCoreDll, sysRuntimeDll, sysInteropDll,
                consoleObj, [consoleObj, sipAbiObj], consoleExe, runProcess);

            string kernChkObj = Path.Combine(arm64ObjDir, "Basalt.Sip.KernelChecks.obj");
            CompileAndLinkArm64Sip(
                repoRoot, ilcPath,
                Path.Combine(repoRoot, "user", "Verify", "Basalt.Sip.KernelChecks", "bin", "Release", "net11.0", "Basalt.Sip.KernelChecks.dll"),
                sdkInputs, sipHeapDll, sipRuntimeDll, zeroCoreDll, sysRuntimeDll, sysInteropDll,
                kernChkObj, [kernChkObj, sipAbiObj, kernChkPayloadsObj], kernChkExe, runProcess);

            string benchObj = Path.Combine(arm64ObjDir, "Basalt.Sip.RingBench.obj");
            CompileAndLinkArm64Sip(
                repoRoot, ilcPath,
                Path.Combine(repoRoot, "user", "Verify", "Basalt.Sip.RingBench", "bin", "Release", "net11.0", "Basalt.Sip.RingBench.dll"),
                sdkInputs, sipHeapDll, sipRuntimeDll, zeroCoreDll, sysRuntimeDll, sysInteropDll,
                benchObj, [benchObj, sipAbiObj, benchWorkerObj], ringBenchExe, runProcess);

            string abiClientObj = Path.Combine(arm64ObjDir, "Basalt.Sip.AbiClient.obj");
            CompileAndLinkArm64Sip(
                repoRoot, ilcPath,
                Path.Combine(repoRoot, "user", "Verify", "Basalt.Sip.AbiClient", "bin", "Release", "net11.0", "Basalt.Sip.AbiClient.dll"),
                sdkInputs, sipHeapDll, sipRuntimeDll, zeroCoreDll, sysRuntimeDll, sysInteropDll,
                abiClientObj, [abiClientObj, sipAbiObj, abiClientHelperObj], abiClientExe, runProcess);

            string kvStoreObj = Path.Combine(arm64ObjDir, "Basalt.Verify.PkgFixture.obj");
            CompileAndLinkArm64Sip(
                repoRoot, ilcPath,
                Path.Combine(repoRoot, "user", "Verify", "Basalt.Verify.PkgFixture", "bin", "Release", "net11.0", "Basalt.Verify.PkgFixture.dll"),
                baseInputs, sipHeapDll, sipRuntimeDll, zeroCoreDll, sysRuntimeDll, sysInteropDll,
                kvStoreObj, [kvStoreObj, sipAbiObj], kvStoreExe, runProcess);

            string surfSamObj = Path.Combine(arm64ObjDir, "Basalt.Pkg.SurfaceSam.obj");
            CompileAndLinkArm64Sip(
                repoRoot, ilcPath,
                Path.Combine(repoRoot, "user", "Packages", "Basalt.Pkg.SurfaceSam", "bin", "Release", "net11.0", "Basalt.Pkg.SurfaceSam.dll"),
                sdkInputs, sipHeapDll, sipRuntimeDll, zeroCoreDll, sysRuntimeDll, sysInteropDll,
                surfSamObj, [surfSamObj, sipAbiObj], surfSamExe, runProcess);

            string iwlwifiObj = Path.Combine(arm64ObjDir, "Basalt.Pkg.Iwlwifi.obj");
            CompileAndLinkArm64Sip(
                repoRoot, ilcPath,
                Path.Combine(repoRoot, "user", "Packages", "Basalt.Pkg.Iwlwifi", "bin", "Release", "net11.0", "Basalt.Pkg.Iwlwifi.dll"),
                sdkInputs, sipHeapDll, sipRuntimeDll, zeroCoreDll, sysRuntimeDll, sysInteropDll,
                iwlwifiObj, [iwlwifiObj, sipAbiObj], iwlwifiExe, runProcess);

            string gpuDrvObj = Path.Combine(arm64ObjDir, "Basalt.Sip.GpuDriver.obj");
            CompileAndLinkArm64Sip(
                repoRoot, ilcPath,
                Path.Combine(repoRoot, "user", "Packages", "Basalt.Sip.GpuDriver", "bin", "Release", "net11.0", "Basalt.Sip.GpuDriver.dll"),
                desktopInputs, sipHeapDll, sipRuntimeDll, zeroCoreDll, sysRuntimeDll, sysInteropDll,
                gpuDrvObj, [gpuDrvObj, sipAbiObj], gpuDrvExe, runProcess);

            string compObj = Path.Combine(arm64ObjDir, "Basalt.Sip.Compositor.obj");
            CompileAndLinkArm64Sip(
                repoRoot, ilcPath,
                Path.Combine(repoRoot, "user", "Packages", "Basalt.Sip.Compositor", "bin", "Release", "net11.0", "Basalt.Sip.Compositor.dll"),
                desktopInputs, sipHeapDll, sipRuntimeDll, zeroCoreDll, sysRuntimeDll, sysInteropDll,
                compObj, [compObj, sipAbiObj], compExe, runProcess);

            string shellObj = Path.Combine(arm64ObjDir, "Basalt.Sip.Shell.obj");
            CompileAndLinkArm64Sip(
                repoRoot, ilcPath,
                Path.Combine(repoRoot, "user", "Packages", "Basalt.Sip.Shell", "bin", "Release", "net11.0", "Basalt.Sip.Shell.dll"),
                desktopInputs, sipHeapDll, sipRuntimeDll, zeroCoreDll, sysRuntimeDll, sysInteropDll,
                shellObj, [shellObj, sipAbiObj], shellExe, runProcess);

            string arm64PkgsDir = Path.GetDirectoryName(shellExe) ?? arm64ObjDir;
            (string projName, string exeName)[] desktopApps =
            [
                ("Basalt.App.Terminal", "TERMINAL.EXE"),
                ("Basalt.App.Files", "FILES.EXE"),
                ("Basalt.App.SystemMonitor", "SYSMON.EXE"),
                ("Basalt.App.Settings", "SETTINGS.EXE")
            ];
            foreach ((string projName, string exeName) in desktopApps)
            {
                string appObj = Path.Combine(arm64ObjDir, projName + ".obj");
                string appDll = Path.Combine(repoRoot, "user", "Packages", projName, "bin", "Release", "net11.0", projName + ".dll");
                CompileAndLinkArm64Sip(
                    repoRoot, ilcPath, appDll, desktopInputs, sipHeapDll, sipRuntimeDll, zeroCoreDll, sysRuntimeDll, sysInteropDll,
                    appObj, [appObj, sipAbiObj], Path.Combine(arm64PkgsDir, exeName), runProcess);
            }
        }

        /// <summary>Compiles only the seven ARM64 Shippable Base OS SIPs and their required SDK and Base libraries.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="ilcPath">Resolved ilc executable path.</param>
        /// <param name="arm64ObjDir">ARM64 intermediate object directory.</param>
        /// <param name="supervisorExe">Destination PE32+ path for SUPERVISOR.EXE.</param>
        /// <param name="nvmeExe">Destination PE32+ path for NVME.EXE.</param>
        /// <param name="ahciExe">Destination PE32+ path for AHCI.EXE.</param>
        /// <param name="fsExe">Destination PE32+ path for FS.EXE.</param>
        /// <param name="xhciExe">Destination PE32+ path for XHCI.EXE.</param>
        /// <param name="netExe">Destination PE32+ path for NET.EXE.</param>
        /// <param name="consoleExe">Destination PE32+ path for CONSOLE.EXE.</param>
        /// <param name="buildManagedSips">True to run dotnet build on required managed assemblies first.</param>
        /// <param name="noIncremental">True to pass --no-incremental to dotnet build.</param>
        /// <param name="runProcess">Process runner callback.</param>
        /// <param name="baseInternalDllOverride">Optional path to an anchor-injected Basalt.BaseInternal.dll override.</param>
        private static void BuildBaseSipsOnly(
            string repoRoot,
            string ilcPath,
            string arm64ObjDir,
            string supervisorExe,
            string nvmeExe,
            string ahciExe,
            string fsExe,
            string xhciExe,
            string netExe,
            string consoleExe,
            bool buildManagedSips,
            bool noIncremental,
            Action<string, string[], string> runProcess,
            string? baseInternalDllOverride = null)
        {
            if (buildManagedSips)
            {
                string[] managedProjects =
                [
                    Path.Combine(repoRoot, "user", "Sdk", "Interop", "Basalt.ZeroCore.SystemRuntime", "Basalt.ZeroCore.SystemRuntime.csproj"),
                    Path.Combine(repoRoot, "user", "Sdk", "Interop", "Basalt.ZeroCore.InteropServices", "Basalt.ZeroCore.InteropServices.csproj"),
                    Path.Combine(repoRoot, "user", "Sdk", "Interop", "Basalt.Sip.Heap", "Basalt.Sip.Heap.csproj"),
                    Path.Combine(repoRoot, "user", "Sdk", "Runtime", "Basalt.Sip.Runtime", "Basalt.Sip.Runtime.csproj"),
                    Path.Combine(repoRoot, "user", "Sdk", "Basalt.Sdk.Abi", "Basalt.Sdk.Abi.csproj"),
                    Path.Combine(repoRoot, "user", "Sdk", "Basalt.Sdk", "Basalt.Sdk.csproj"),
                    Path.Combine(repoRoot, "user", "Base", "Basalt.BaseInternal", "Basalt.BaseInternal.gsproj"),
                    Path.Combine(repoRoot, "user", "Base", "Basalt.ConsoleCore", "Basalt.ConsoleCore.gsproj"),
                    Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.Supervisor", "Basalt.Sip.Supervisor.gsproj"),
                    Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.NvmeDriver", "Basalt.Sip.NvmeDriver.gsproj"),
                    Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.AhciDriver", "Basalt.Sip.AhciDriver.gsproj"),
                    Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.Fs", "Basalt.Sip.Fs.gsproj"),
                    Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.UsbInput", "Basalt.Sip.UsbInput.gsproj"),
                    Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.Network", "Basalt.Sip.Network.gsproj"),
                    Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.Console", "Basalt.Sip.Console.gsproj")
                ];
                foreach (string proj in managedProjects)
                {
                    if (!string.IsNullOrEmpty(baseInternalDllOverride) && proj.EndsWith("Basalt.BaseInternal.gsproj", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }
                    string[] args = noIncremental
                        ? ["build", proj, "-c", "Release", "--no-incremental", "-warnaserror", "-nologo"]
                        : ["build", proj, "-c", "Release", "-warnaserror", "-nologo"];
                    runProcess("dotnet", args, repoRoot);
                }
            }

            string zeroCoreDll = Path.Combine(repoRoot, "src", "Basalt.ZeroCore", "bin", "Release", "net11.0", "Basalt.ZeroCore.dll");
            string sysRuntimeDll = Path.Combine(repoRoot, "user", "Sdk", "Interop", "Basalt.ZeroCore.SystemRuntime", "bin", "Release", "net11.0", "System.Runtime.dll");
            string sysInteropDll = Path.Combine(repoRoot, "user", "Sdk", "Interop", "Basalt.ZeroCore.InteropServices", "bin", "Release", "net11.0", "System.Runtime.InteropServices.dll");
            string sipHeapDll = Path.Combine(repoRoot, "user", "Sdk", "Interop", "Basalt.Sip.Heap", "bin", "Release", "net11.0", "Basalt.Sip.Heap.dll");
            string sipRuntimeDll = Path.Combine(repoRoot, "user", "Sdk", "Runtime", "Basalt.Sip.Runtime", "bin", "Release", "net11.0", "Basalt.Sip.Runtime.dll");
            string basaltSdkAbiDll = Path.Combine(repoRoot, "user", "Sdk", "Basalt.Sdk.Abi", "bin", "Release", "net11.0", "Basalt.Sdk.Abi.dll");
            string basaltSdkDll = Path.Combine(repoRoot, "user", "Sdk", "Basalt.Sdk", "bin", "Release", "net11.0", "Basalt.Sdk.dll");
            string baseInternalDll = string.IsNullOrEmpty(baseInternalDllOverride)
                ? Path.Combine(repoRoot, "user", "Base", "Basalt.BaseInternal", "bin", "Release", "net11.0", "Basalt.BaseInternal.dll")
                : baseInternalDllOverride;
            string consoleCoreDll = Path.Combine(repoRoot, "user", "Base", "Basalt.ConsoleCore", "bin", "Release", "net11.0", "Basalt.ConsoleCore.dll");

            string sipAbiObj = Path.Combine(arm64ObjDir, "sip_abi_arm64.obj");
            string supHelperObj = Path.Combine(arm64ObjDir, "supervisor_helper_arm64.obj");
            AssembleArm64(repoRoot, Path.Combine(repoRoot, "user", "Sdk", "Arch", "arm64", "sip_abi.S"), sipAbiObj, runProcess);
            AssembleArm64(repoRoot, Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.Supervisor", "supervisor_helper_arm64.S"), supHelperObj, runProcess);

            string[] baseInputs = [basaltSdkAbiDll, basaltSdkDll, baseInternalDll];
            string[] consoleInputs = [basaltSdkAbiDll, basaltSdkDll, baseInternalDll, consoleCoreDll];

            string supObj = Path.Combine(arm64ObjDir, "Basalt.Sip.Supervisor.obj");
            CompileAndLinkArm64Sip(repoRoot, ilcPath, Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.Supervisor", "bin", "Release", "net11.0", "Basalt.Sip.Supervisor.dll"), baseInputs, sipHeapDll, sipRuntimeDll, zeroCoreDll, sysRuntimeDll, sysInteropDll, supObj, [supObj, sipAbiObj, supHelperObj], supervisorExe, runProcess);
            string nvmeObj = Path.Combine(arm64ObjDir, "Basalt.Sip.NvmeDriver.obj");
            CompileAndLinkArm64Sip(repoRoot, ilcPath, Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.NvmeDriver", "bin", "Release", "net11.0", "Basalt.Sip.NvmeDriver.dll"), baseInputs, sipHeapDll, sipRuntimeDll, zeroCoreDll, sysRuntimeDll, sysInteropDll, nvmeObj, [nvmeObj, sipAbiObj], nvmeExe, runProcess);
            string ahciObj = Path.Combine(arm64ObjDir, "Basalt.Sip.AhciDriver.obj");
            CompileAndLinkArm64Sip(repoRoot, ilcPath, Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.AhciDriver", "bin", "Release", "net11.0", "Basalt.Sip.AhciDriver.dll"), baseInputs, sipHeapDll, sipRuntimeDll, zeroCoreDll, sysRuntimeDll, sysInteropDll, ahciObj, [ahciObj, sipAbiObj], ahciExe, runProcess);
            string fsObj = Path.Combine(arm64ObjDir, "Basalt.Sip.Fs.obj");
            CompileAndLinkArm64Sip(repoRoot, ilcPath, Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.Fs", "bin", "Release", "net11.0", "Basalt.Sip.Fs.dll"), baseInputs, sipHeapDll, sipRuntimeDll, zeroCoreDll, sysRuntimeDll, sysInteropDll, fsObj, [fsObj, sipAbiObj], fsExe, runProcess);
            string xhciObj = Path.Combine(arm64ObjDir, "Basalt.Sip.UsbInput.obj");
            CompileAndLinkArm64Sip(repoRoot, ilcPath, Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.UsbInput", "bin", "Release", "net11.0", "Basalt.Sip.UsbInput.dll"), baseInputs, sipHeapDll, sipRuntimeDll, zeroCoreDll, sysRuntimeDll, sysInteropDll, xhciObj, [xhciObj, sipAbiObj], xhciExe, runProcess);
            string netObj = Path.Combine(arm64ObjDir, "Basalt.Sip.Network.obj");
            CompileAndLinkArm64Sip(repoRoot, ilcPath, Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.Network", "bin", "Release", "net11.0", "Basalt.Sip.Network.dll"), baseInputs, sipHeapDll, sipRuntimeDll, zeroCoreDll, sysRuntimeDll, sysInteropDll, netObj, [netObj, sipAbiObj], netExe, runProcess);
            string consoleObj = Path.Combine(arm64ObjDir, "Basalt.Sip.Console.obj");
            CompileAndLinkArm64Sip(repoRoot, ilcPath, Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.Console", "bin", "Release", "net11.0", "Basalt.Sip.Console.dll"), consoleInputs, sipHeapDll, sipRuntimeDll, zeroCoreDll, sysRuntimeDll, sysInteropDll, consoleObj, [consoleObj, sipAbiObj], consoleExe, runProcess);
        }

        /// <summary>Assembles one ARM64 Windows COFF assembly file with clang -Werror.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="asmPath">Source .S file path.</param>
        /// <param name="outObjPath">Destination COFF .obj path.</param>
        /// <param name="runProcess">Process runner callback.</param>
        private static void AssembleArm64(
            string repoRoot,
            string asmPath,
            string outObjPath,
            Action<string, string[], string> runProcess)
        {
            runProcess("clang", [
                "--target=aarch64-pc-windows-msvc",
                "-Werror",
                "-x", "assembler",
                "-c", asmPath,
                "-o", outObjPath
            ], repoRoot);
        }

        /// <summary>Compiles one G# SIP assembly via ilc 11.0.0 for ARM64 and links it into a deterministic W^X PE32+ executable.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="ilcPath">Resolved ilc executable path.</param>
        /// <param name="sipDll">Compiled G# SIP assembly path.</param>
        /// <param name="extraInputDlls">Additional shared managed assemblies compiled into the native object.</param>
        /// <param name="sipHeapDll">Path to Basalt.Sip.Heap.dll.</param>
        /// <param name="sipRuntimeDll">Path to Basalt.Sip.Runtime.dll.</param>
        /// <param name="zeroCoreDll">Path to Basalt.ZeroCore.dll.</param>
        /// <param name="sysRuntimeDll">Path to System.Runtime type-forwarder facade.</param>
        /// <param name="sysInteropDll">Path to System.Runtime.InteropServices type-forwarder facade.</param>
        /// <param name="outObj">Destination COFF object file path.</param>
        /// <param name="linkObjects">Ordered COFF object files passed to lld-link.</param>
        /// <param name="outExe">Destination PE32+ executable path.</param>
        /// <param name="runProcess">Process runner callback.</param>
        private static void CompileAndLinkArm64Sip(
            string repoRoot,
            string ilcPath,
            string sipDll,
            string[] extraInputDlls,
            string sipHeapDll,
            string sipRuntimeDll,
            string zeroCoreDll,
            string sysRuntimeDll,
            string sysInteropDll,
            string outObj,
            string[] linkObjects,
            string outExe,
            Action<string, string[], string> runProcess)
        {
            string[] ilcArgs = new string[extraInputDlls.Length + 24];
            int idx = 0;
            ilcArgs[idx++] = sipDll;
            for (int i = 0; i < extraInputDlls.Length; i++)
            {
                ilcArgs[idx++] = extraInputDlls[i];
            }
            ilcArgs[idx++] = sipHeapDll;
            ilcArgs[idx++] = sipRuntimeDll;
            ilcArgs[idx++] = "-r";
            ilcArgs[idx++] = zeroCoreDll;
            ilcArgs[idx++] = "-r";
            ilcArgs[idx++] = sysRuntimeDll;
            ilcArgs[idx++] = "-r";
            ilcArgs[idx++] = sysInteropDll;
            ilcArgs[idx++] = "--systemmodule:Basalt.ZeroCore";
            ilcArgs[idx++] = "--targetos:windows";
            ilcArgs[idx++] = "--targetarch:arm64";
            ilcArgs[idx++] = "--instruction-set:base,-optimistic";
            ilcArgs[idx++] = "--directpinvoke:sip_abi";
            ilcArgs[idx++] = "--export-unmanaged-entrypoints";
            ilcArgs[idx++] = "--reflectiondata:none";
            ilcArgs[idx++] = "--stacktracedata:none";
            ilcArgs[idx++] = "--noinlinetls";
            ilcArgs[idx++] = "--noscan";
            ilcArgs[idx++] = "--nativelib";
            ilcArgs[idx++] = "--warnaserror";
            ilcArgs[idx++] = "-O";
            ilcArgs[idx++] = "-o";
            ilcArgs[idx++] = outObj;

            runProcess(ilcPath, ilcArgs, repoRoot);

            string? outDir = Path.GetDirectoryName(outExe);
            if (!string.IsNullOrEmpty(outDir))
            {
                Directory.CreateDirectory(outDir);
            }

            string[] linkArgs = new string[linkObjects.Length + 8];
            for (int i = 0; i < linkObjects.Length; i++)
            {
                linkArgs[i] = linkObjects[i];
            }
            linkArgs[linkObjects.Length + 0] = $"/out:{outExe}";
            linkArgs[linkObjects.Length + 1] = "/machine:arm64";
            linkArgs[linkObjects.Length + 2] = "/subsystem:efi_application";
            linkArgs[linkObjects.Length + 3] = "/entry:SipStart";
            linkArgs[linkObjects.Length + 4] = "/nodefaultlib";
            linkArgs[linkObjects.Length + 5] = "/base:0x140000000";
            linkArgs[linkObjects.Length + 6] = "/Brepro";
            linkArgs[linkObjects.Length + 7] = "/WX";

            runProcess("lld-link", linkArgs, repoRoot);
            AuthenticodePeSigner.SignPeFileInPlace(outExe);
        }

        /// <summary>Packs the ARM64 verification ESP image containing BOOTAA64.EFI, BOOT.CFG, Base OS SIPs, and verification SIPs.</summary>
        /// <param name="bootEfi">Compiled BOOTAA64.EFI path.</param>
        /// <param name="supervisorExe">Compiled ARM64 SUPERVISOR.EXE path.</param>
        /// <param name="nvmeExe">Compiled ARM64 NVME.EXE path.</param>
        /// <param name="ahciExe">Compiled ARM64 AHCI.EXE path.</param>
        /// <param name="fsExe">Compiled ARM64 FS.EXE path.</param>
        /// <param name="xhciExe">Compiled ARM64 XHCI.EXE path.</param>
        /// <param name="netExe">Compiled ARM64 NET.EXE path.</param>
        /// <param name="consoleExe">Compiled ARM64 CONSOLE.EXE path.</param>
        /// <param name="kernChkExe">Compiled ARM64 KERNCHK.EXE path.</param>
        /// <param name="ringBenchExe">Compiled ARM64 RINGBENCH.EXE path.</param>
        /// <param name="abiClientExe">Compiled ARM64 ABICLNT.EXE path.</param>
        /// <param name="bootCfgPath">Staged BOOT.CFG path.</param>
        /// <param name="espImg">Destination raw FAT32 ESP image path.</param>
        /// <param name="bootCfgText">ASCII configuration text written into BOOT.CFG.</param>
        /// <param name="repackCfgOnly">True when logging a config-only repack.</param>
        private static void PackVerifyEsp(
            string bootEfi,
            string supervisorExe,
            string nvmeExe,
            string ahciExe,
            string fsExe,
            string xhciExe,
            string netExe,
            string consoleExe,
            string kernChkExe,
            string ringBenchExe,
            string abiClientExe,
            string bootCfgPath,
            string espImg,
            string bootCfgText,
            bool repackCfgOnly)
        {
            File.WriteAllText(bootCfgPath, bootCfgText.EndsWith('\n') ? bootCfgText : bootCfgText + "\n", Encoding.ASCII);

            GptDiskFormatter.InitializeEspDisk(espImg);
            Fat32PartitionWriter.WriteEspPartition(
                espImg,
                [new Fat32PartitionWriter.StagedFile("BOOTAA64.EFI", bootEfi)],
                [
                    new Fat32PartitionWriter.StagedFile("BOOT.CFG", bootCfgPath),
                    new Fat32PartitionWriter.StagedFile("SUPERVISOR.EXE", supervisorExe),
                    new Fat32PartitionWriter.StagedFile("NVME.EXE", nvmeExe),
                    new Fat32PartitionWriter.StagedFile("AHCI.EXE", ahciExe),
                    new Fat32PartitionWriter.StagedFile("FS.EXE", fsExe),
                    new Fat32PartitionWriter.StagedFile("XHCI.EXE", xhciExe),
                    new Fat32PartitionWriter.StagedFile("NET.EXE", netExe),
                    new Fat32PartitionWriter.StagedFile("CONSOLE.EXE", consoleExe),
                    new Fat32PartitionWriter.StagedFile("KERNCHK.EXE", kernChkExe),
                    new Fat32PartitionWriter.StagedFile("RINGBENCH.EXE", ringBenchExe),
                    new Fat32PartitionWriter.StagedFile("ABICLNT.EXE", abiClientExe)
                ]);

            long efiSize = new FileInfo(bootEfi).Length;
            string verb = repackCfgOnly ? "Repacked" : "Built";
            Console.WriteLine($"[MKIMAGE] {verb} ARM64 {espImg} (efi={efiSize} bytes, cfg=\"{bootCfgText.Trim()}\")");
        }

        /// <summary>Stages the clean ARM64 Shippable Base OS tree under artifacts/efi-arm64-base/ and packs artifacts/basalt-arm64-base-esp.img.</summary>
        /// <param name="artifactsDir">Root artifacts output directory.</param>
        /// <param name="bootEfi">Compiled BOOTAA64.EFI path.</param>
        /// <param name="supervisorExe">Compiled ARM64 SUPERVISOR.EXE path.</param>
        /// <param name="nvmeExe">Compiled ARM64 NVME.EXE path.</param>
        /// <param name="ahciExe">Compiled ARM64 AHCI.EXE path.</param>
        /// <param name="fsExe">Compiled ARM64 FS.EXE path.</param>
        /// <param name="xhciExe">Compiled ARM64 XHCI.EXE path.</param>
        /// <param name="netExe">Compiled ARM64 NET.EXE path.</param>
        /// <param name="consoleExe">Compiled ARM64 CONSOLE.EXE path.</param>
        /// <param name="bootCfgText">ASCII configuration text written into BOOT.CFG.</param>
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
            string bootCfgText,
            string baseOsVersion)
        {
            string baseRoot = Path.Combine(artifactsDir, "efi-arm64-base");
            string baseBootDir = Path.Combine(baseRoot, "EFI", "BOOT");
            string baseBasaltDir = Path.Combine(baseRoot, "EFI", "BASALT");
            if (Directory.Exists(baseRoot))
            {
                Directory.Delete(baseRoot, recursive: true);
            }
            Directory.CreateDirectory(baseBootDir);
            Directory.CreateDirectory(baseBasaltDir);

            string stagedBootEfi = Path.Combine(baseBootDir, "BOOTAA64.EFI");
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
                isArm64: true,
                bootCfgText,
                baseOsVersion,
                stagedBootEfi,
                baseBasaltDir);
            File.WriteAllText(stagedBootCfg, signedBootCfg, Encoding.ASCII);
            string objDir = Path.Combine(artifactsDir, "obj");
            Directory.CreateDirectory(objDir);
            string hwcheckBootCfg = BootSetManifestBuilder.BuildSignedBootCfgFromPaths(
                isArm64: true,
                "root=SUPERVISOR profile=hwcheck auto_halt=1",
                baseOsVersion,
                stagedBootEfi,
                baseBasaltDir);
            File.WriteAllText(Path.Combine(objDir, "BOOT.hwcheck.arm64.CFG"), hwcheckBootCfg, Encoding.ASCII);

            string baseEspImg = Path.Combine(artifactsDir, "basalt-arm64-base-esp.img");
            Fat32PartitionWriter.StagedFile[] bootFiles = [new Fat32PartitionWriter.StagedFile("BOOTAA64.EFI", stagedBootEfi)];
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

            string baseIsoPath = Path.Combine(artifactsDir, "basalt-arm64-base.iso");
            UefiIsoWriter.WriteHybridUefiIso(baseIsoPath, "BASALT_ARM64", bootFiles, basaltFiles);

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
            Console.WriteLine($"[MKIMAGE] Built ARM64 Shippable Base OS {baseEspImg} and {baseIsoPath} (payload={totalBaseBytes} bytes)");
        }

        /// <summary>Repacks BOOT.CFG inside artifacts/basalt-arm64-base-esp.img using already-staged ARM64 Shippable Base OS binaries.</summary>
        /// <param name="artifactsDir">Root artifacts output directory.</param>
        /// <param name="bootCfgText">ASCII configuration text written into BOOT.CFG.</param>
        /// <param name="baseOsVersion">Base OS release version stamped into BOOT.CFG manifests.</param>
        /// <returns>True when repacking succeeded.</returns>
        private static bool RepackBaseOsBootCfg(string artifactsDir, string bootCfgText, string baseOsVersion)
        {
            string baseRoot = Path.Combine(artifactsDir, "efi-arm64-base");
            string stagedBootEfi = Path.Combine(baseRoot, "EFI", "BOOT", "BOOTAA64.EFI");
            string baseBasaltDir = Path.Combine(baseRoot, "EFI", "BASALT");
            string stagedSup = Path.Combine(baseBasaltDir, "SUPERVISOR.EXE");
            string stagedNvme = Path.Combine(baseBasaltDir, "NVME.EXE");
            string stagedAhci = Path.Combine(baseBasaltDir, "AHCI.EXE");
            string stagedFs = Path.Combine(baseBasaltDir, "FS.EXE");
            string stagedXhci = Path.Combine(baseBasaltDir, "XHCI.EXE");
            string stagedNet = Path.Combine(baseBasaltDir, "NET.EXE");
            string stagedConsole = Path.Combine(baseBasaltDir, "CONSOLE.EXE");
            string stagedBootCfg = Path.Combine(baseBasaltDir, "BOOT.CFG");

            if (!File.Exists(stagedBootEfi) ||
                !File.Exists(stagedSup) ||
                !File.Exists(stagedNvme) ||
                !File.Exists(stagedAhci) ||
                !File.Exists(stagedFs) ||
                !File.Exists(stagedXhci) ||
                !File.Exists(stagedNet) ||
                !File.Exists(stagedConsole))
            {
                Console.Error.WriteLine("Missing staged ARM64 Shippable Base OS binaries for BOOT.CFG repack");
                return false;
            }

            string signedBootCfg = BootSetManifestBuilder.BuildSignedBootCfgFromPaths(
                isArm64: true,
                bootCfgText,
                baseOsVersion,
                stagedBootEfi,
                baseBasaltDir);
            File.WriteAllText(stagedBootCfg, signedBootCfg, Encoding.ASCII);
            string objDir = Path.Combine(artifactsDir, "obj");
            Directory.CreateDirectory(objDir);
            string hwcheckBootCfg = BootSetManifestBuilder.BuildSignedBootCfgFromPaths(
                isArm64: true,
                "root=SUPERVISOR profile=hwcheck auto_halt=1",
                baseOsVersion,
                stagedBootEfi,
                baseBasaltDir);
            File.WriteAllText(Path.Combine(objDir, "BOOT.hwcheck.arm64.CFG"), hwcheckBootCfg, Encoding.ASCII);

            string baseEspImg = Path.Combine(artifactsDir, "basalt-arm64-base-esp.img");
            Fat32PartitionWriter.StagedFile[] bootFiles = [new Fat32PartitionWriter.StagedFile("BOOTAA64.EFI", stagedBootEfi)];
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

            string baseIsoPath = Path.Combine(artifactsDir, "basalt-arm64-base.iso");
            UefiIsoWriter.WriteHybridUefiIso(baseIsoPath, "BASALT_ARM64", bootFiles, basaltFiles);

            Console.WriteLine($"[MKIMAGE] Repacked ARM64 Shippable Base OS {baseEspImg} and {baseIsoPath} (cfg=\"{bootCfgText.Trim()}\")");
            return true;
        }
    }
}
