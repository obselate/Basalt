using System;
using System.IO;

namespace Basalt.ImageBuilder
{
    /// <summary>Compiles Ring-3 G# NativeAOT SIP projects and unmodified Stage 4 ELF64/PE32+ guest binaries deterministically.</summary>
    internal static class SipImageCompiler
    {
        /// <summary>Builds ZeroCore facades, SIP runtime, all G# SIPs, Stage 4 guests, Wave 3D apps, and Wave 4A C and Rust applications.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="ilcPath">Resolved path to the ilc 11.0.0 compiler executable.</param>
        /// <param name="objDir">Intermediate native object output directory.</param>
        /// <param name="supervisorOutExe">Destination PE32+ path for SUPERVISOR.EXE.</param>
        /// <param name="ringBenchOutExe">Destination PE32+ path for RINGBENCH.EXE.</param>
        /// <param name="picoHostOutExe">Destination PE32+ path for PICOHOST.EXE.</param>
        /// <param name="nvmeOutExe">Destination PE32+ path for NVME.EXE.</param>
        /// <param name="ahciOutExe">Destination PE32+ path for AHCI.EXE.</param>
        /// <param name="fsOutExe">Destination PE32+ path for FS.EXE.</param>
        /// <param name="consoleOutExe">Destination PE32+ path for CONSOLE.EXE.</param>
        /// <param name="shellOutExe">Destination PE32+ path for SHELL.EXE.</param>
        /// <param name="sysQualOutExe">Destination PE32+ path for SYSQUAL.EXE.</param>
        /// <param name="gpuDrvOutExe">Destination PE32+ path for GPUDRV.EXE.</param>
        /// <param name="compOutExe">Destination PE32+ path for COMP.EXE.</param>
        /// <param name="abiFuzzOutExe">Destination PE32+ path for ABIFUZZ.EXE.</param>
        /// <param name="chaosOutExe">Destination PE32+ path for CHAOS.EXE.</param>
        /// <param name="abiClientOutExe">Destination PE32+ path for ABICLIENT current build verification.</param>
        /// <param name="diagnosticsOutExe">Destination PE32+ path for DIAG.EXE.</param>
        /// <param name="kernChkOutExe">Destination PE32+ path for KERNCHK.EXE.</param>
        /// <param name="xhciOutExe">Destination PE32+ path for XHCI.EXE.</param>
        /// <param name="netOutExe">Destination PE32+ path for NET.EXE.</param>
        /// <param name="kvStoreOutExe">Destination PE32+ path for packaged x64 KVSTORE.EXE.</param>
        /// <param name="surfSamOutExe">Destination PE32+ path for packaged x64 SURFSAM.EXE.</param>
        /// <param name="iwlwifiOutExe">Destination PE32+ path for packaged x64 IWLWIFI.EXE.</param>
        /// <param name="guestElfOut">Destination static ELF64 path for GUESTELF.ELF.</param>
        /// <param name="guestPeOut">Destination PE32+ path for GUESTPE.EXE.</param>
        /// <param name="appElfOut">Destination static ELF64 path for Wave 3D APPELF.ELF.</param>
        /// <param name="appPeOut">Destination PE32+ path for Wave 3D APPPE.EXE.</param>
        /// <param name="appRustOut">Destination static-PIE ELF64 path for Wave 4A APPRUST.ELF.</param>
        /// <param name="appCElfOut">Destination static-PIE ELF64 path for Wave 4A APPCELF.ELF.</param>
        /// <param name="appCWinOut">Destination PE32+ path for Wave 4A APPCWIN.EXE.</param>
        /// <param name="sceneDllOut">Destination PE32+ DLL path for Wave 4A SCENEDLL.DLL.</param>
        /// <param name="qoiconvElfOut">Destination static-PIE ELF64 path for unmodified third-party C QOICONV.ELF.</param>
        /// <param name="brotliElfOut">Destination static-PIE ELF64 path for unmodified third-party Rust BROTLI.ELF.</param>
        /// <param name="ldBasaltSoOut">Destination ELF64 dynamic linker path for LDBASALT.SO.</param>
        /// <param name="libCppSoOut">Destination C++20 shared library path for LIBCPP.SO.</param>
        /// <param name="appCppElfOut">Destination dynamically linked C++20 ELF64 path for APPCPP.ELF.</param>
        /// <param name="mathCpDllOut">Destination Win64 C++20 DLL path for MATHCP.DLL.</param>
        /// <param name="engineCpDllOut">Destination Win64 C++20 DLL path for ENGINECP.DLL.</param>
        /// <param name="addonCpDllOut">Destination Win64 C++20 plugin DLL path for ADDONCP.DLL.</param>
        /// <param name="appDx12ExeOut">Destination Win64 C++20 DirectX 12 executable path for APPDX12.EXE.</param>
        /// <param name="noIncremental">True to pass --no-incremental to dotnet build.</param>
        /// <param name="runProcess">Process runner callback.</param>
        /// <param name="baseInternalDllOverride">Optional path to an anchor-injected Basalt.BaseInternal.dll override.</param>
        internal static void BuildAllSips(
            string repoRoot,
            string ilcPath,
            string objDir,
            string supervisorOutExe,
            string ringBenchOutExe,
            string picoHostOutExe,
            string nvmeOutExe,
            string ahciOutExe,
            string fsOutExe,
            string consoleOutExe,
            string shellOutExe,
            string sysQualOutExe,
            string gpuDrvOutExe,
            string compOutExe,
            string abiFuzzOutExe,
            string chaosOutExe,
            string abiClientOutExe,
            string diagnosticsOutExe,
            string kernChkOutExe,
            string xhciOutExe,
            string netOutExe,
            string kvStoreOutExe,
            string surfSamOutExe,
            string iwlwifiOutExe,
            string guestElfOut,
            string guestPeOut,
            string appElfOut,
            string appPeOut,
            string appRustOut,
            string appCElfOut,
            string appCWinOut,
            string sceneDllOut,
            string qoiconvElfOut,
            string brotliElfOut,
            string ldBasaltSoOut,
            string libCppSoOut,
            string appCppElfOut,
            string mathCpDllOut,
            string engineCpDllOut,
            string addonCpDllOut,
            string appDx12ExeOut,
            bool noIncremental,
            Action<string, string[], string> runProcess,
            string? baseInternalDllOverride = null)
        {
            string sysRuntimeProj = Path.Combine(repoRoot, "user", "Sdk", "Interop", "Basalt.ZeroCore.SystemRuntime", "Basalt.ZeroCore.SystemRuntime.csproj");
            string sysInteropProj = Path.Combine(repoRoot, "user", "Sdk", "Interop", "Basalt.ZeroCore.InteropServices", "Basalt.ZeroCore.InteropServices.csproj");
            string sipHeapProj = Path.Combine(repoRoot, "user", "Sdk", "Interop", "Basalt.Sip.Heap", "Basalt.Sip.Heap.csproj");
            string sipRuntimeProj = Path.Combine(repoRoot, "user", "Sdk", "Runtime", "Basalt.Sip.Runtime", "Basalt.Sip.Runtime.csproj");
            string sdkAbiProj = Path.Combine(repoRoot, "user", "Sdk", "Basalt.Sdk.Abi", "Basalt.Sdk.Abi.csproj");
            string sdkProj = Path.Combine(repoRoot, "user", "Sdk", "Basalt.Sdk", "Basalt.Sdk.csproj");
            string baseInternalProj = Path.Combine(repoRoot, "user", "Base", "Basalt.BaseInternal", "Basalt.BaseInternal.gsproj");
            string consoleCoreProj = Path.Combine(repoRoot, "user", "Base", "Basalt.ConsoleCore", "Basalt.ConsoleCore.gsproj");
            string supProj = Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.Supervisor", "Basalt.Sip.Supervisor.gsproj");
            string nvmeProj = Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.NvmeDriver", "Basalt.Sip.NvmeDriver.gsproj");
            string ahciProj = Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.AhciDriver", "Basalt.Sip.AhciDriver.gsproj");
            string fsProj = Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.Fs", "Basalt.Sip.Fs.gsproj");
            string xhciProj = Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.UsbInput", "Basalt.Sip.UsbInput.gsproj");
            string netProj = Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.Network", "Basalt.Sip.Network.gsproj");
            string consoleProj = Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.Console", "Basalt.Sip.Console.gsproj");
            string desktopSdkProj = Path.Combine(repoRoot, "user", "Packages", "Basalt.Desktop.Sdk", "Basalt.Desktop.Sdk.csproj");
            string gpuDrvProj = Path.Combine(repoRoot, "user", "Packages", "Basalt.Sip.GpuDriver", "Basalt.Sip.GpuDriver.gsproj");
            string compProj = Path.Combine(repoRoot, "user", "Packages", "Basalt.Sip.Compositor", "Basalt.Sip.Compositor.gsproj");
            string picoProj = Path.Combine(repoRoot, "user", "Packages", "Basalt.Sip.PicoHost", "Basalt.Sip.PicoHost.gsproj");
            string shellProj = Path.Combine(repoRoot, "user", "Packages", "Basalt.Sip.Shell", "Basalt.Sip.Shell.gsproj");
            string kvStoreProj = Path.Combine(repoRoot, "user", "Verify", "Basalt.Verify.PkgFixture", "Basalt.Verify.PkgFixture.gsproj");
            string surfSamProj = Path.Combine(repoRoot, "user", "Packages", "Basalt.Pkg.SurfaceSam", "Basalt.Pkg.SurfaceSam.gsproj");
            string iwlwifiProj = Path.Combine(repoRoot, "user", "Packages", "Basalt.Pkg.Iwlwifi", "Basalt.Pkg.Iwlwifi.gsproj");
            string benchProj = Path.Combine(repoRoot, "user", "Verify", "Basalt.Sip.RingBench", "Basalt.Sip.RingBench.gsproj");
            string abiFuzzProj = Path.Combine(repoRoot, "user", "Verify", "Basalt.Sip.AbiFuzzer", "Basalt.Sip.AbiFuzzer.gsproj");
            string chaosProj = Path.Combine(repoRoot, "user", "Verify", "Basalt.Sip.ChaosInspector", "Basalt.Sip.ChaosInspector.gsproj");
            string abiClientProj = Path.Combine(repoRoot, "user", "Verify", "Basalt.Sip.AbiClient", "Basalt.Sip.AbiClient.gsproj");
            string diagnosticsProj = Path.Combine(repoRoot, "user", "Verify", "Basalt.Sip.Diagnostics", "Basalt.Sip.Diagnostics.gsproj");
            string kernChkProj = Path.Combine(repoRoot, "user", "Verify", "Basalt.Sip.KernelChecks", "Basalt.Sip.KernelChecks.gsproj");
            string sysQualProj = Path.Combine(repoRoot, "user", "Verify", "Basalt.Sip.SystemQualification", "Basalt.Sip.SystemQualification.gsproj");

            BuildDotnetProject(sysRuntimeProj, repoRoot, noIncremental, runProcess);
            BuildDotnetProject(sysInteropProj, repoRoot, noIncremental, runProcess);
            BuildDotnetProject(sipHeapProj, repoRoot, noIncremental, runProcess);
            BuildDotnetProject(sipRuntimeProj, repoRoot, noIncremental, runProcess);
            BuildDotnetProject(sdkAbiProj, repoRoot, noIncremental, runProcess);
            BuildDotnetProject(sdkProj, repoRoot, noIncremental, runProcess);
            if (string.IsNullOrEmpty(baseInternalDllOverride))
            {
                BuildDotnetProject(baseInternalProj, repoRoot, noIncremental, runProcess);
            }
            BuildDotnetProject(consoleCoreProj, repoRoot, noIncremental, runProcess);
            BuildDotnetProject(supProj, repoRoot, noIncremental, runProcess);
            BuildDotnetProject(nvmeProj, repoRoot, noIncremental, runProcess);
            BuildDotnetProject(ahciProj, repoRoot, noIncremental, runProcess);
            BuildDotnetProject(fsProj, repoRoot, noIncremental, runProcess);
            BuildDotnetProject(xhciProj, repoRoot, noIncremental, runProcess);
            BuildDotnetProject(netProj, repoRoot, noIncremental, runProcess);
            BuildDotnetProject(consoleProj, repoRoot, noIncremental, runProcess);
            BuildDotnetProject(desktopSdkProj, repoRoot, noIncremental, runProcess);
            BuildDotnetProject(gpuDrvProj, repoRoot, noIncremental, runProcess);
            BuildDotnetProject(compProj, repoRoot, noIncremental, runProcess);
            BuildDotnetProject(picoProj, repoRoot, noIncremental, runProcess);
            BuildDotnetProject(shellProj, repoRoot, noIncremental, runProcess);
            BuildDotnetProject(kvStoreProj, repoRoot, noIncremental, runProcess);
            BuildDotnetProject(surfSamProj, repoRoot, noIncremental, runProcess);
            BuildDotnetProject(iwlwifiProj, repoRoot, noIncremental, runProcess);
            BuildDotnetProject(benchProj, repoRoot, noIncremental, runProcess);
            BuildDotnetProject(abiFuzzProj, repoRoot, noIncremental, runProcess);
            BuildDotnetProject(chaosProj, repoRoot, noIncremental, runProcess);
            BuildDotnetProject(abiClientProj, repoRoot, noIncremental, runProcess);
            BuildDotnetProject(diagnosticsProj, repoRoot, noIncremental, runProcess);
            BuildDotnetProject(kernChkProj, repoRoot, noIncremental, runProcess);
            BuildDotnetProject(sysQualProj, repoRoot, noIncremental, runProcess);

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

            string basaltAbiHeader = Path.Combine(repoRoot, "user", "Sdk", "Include", "basalt_abi.h");
            runProcess("clang", [
                "--target=x86_64-pc-windows-msvc",
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-x", "c-header",
                "-fsyntax-only",
                basaltAbiHeader
            ], repoRoot);

            string sipAbiAsm = Path.Combine(repoRoot, "user", "Sdk", "Arch", "x64", "sip_abi.S");
            string sipAbiObj = Path.Combine(objDir, "sip_abi.obj");
            runProcess("clang", [
                "--target=x86_64-pc-windows-msvc",
                "-Werror",
                "-x", "assembler",
                "-c", sipAbiAsm,
                "-o", sipAbiObj
            ], repoRoot);

            string benchWorkerAsm = Path.Combine(repoRoot, "user", "Verify", "Basalt.Sip.RingBench", "ringbench_worker.S");
            string benchWorkerObj = Path.Combine(objDir, "ringbench_worker.obj");
            runProcess("clang", [
                "--target=x86_64-pc-windows-msvc",
                "-Werror",
                "-x", "assembler",
                "-c", benchWorkerAsm,
                "-o", benchWorkerObj
            ], repoRoot);

            string picoTrapAsm = Path.Combine(repoRoot, "user", "Packages", "Basalt.Sip.PicoHost", "pico_trap.S");
            string picoTrapObj = Path.Combine(objDir, "pico_trap.obj");
            runProcess("clang", [
                "--target=x86_64-pc-windows-msvc",
                "-Werror",
                "-x", "assembler",
                "-c", picoTrapAsm,
                "-o", picoTrapObj
            ], repoRoot);

            string abiFuzzAsm = Path.Combine(repoRoot, "user", "Verify", "Basalt.Sip.AbiFuzzer", "abifuzz_helper.S");
            string abiFuzzHelperObj = Path.Combine(objDir, "abifuzz_helper.obj");
            runProcess("clang", [
                "--target=x86_64-pc-windows-msvc",
                "-Werror",
                "-x", "assembler",
                "-c", abiFuzzAsm,
                "-o", abiFuzzHelperObj
            ], repoRoot);

            string supHelperAsm = Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.Supervisor", "supervisor_helper.S");
            string supHelperObj = Path.Combine(objDir, "supervisor_helper.obj");
            runProcess("clang", [
                "--target=x86_64-pc-windows-msvc",
                "-Werror",
                "-x", "assembler",
                "-c", supHelperAsm,
                "-o", supHelperObj
            ], repoRoot);

            string abiClientAsm = Path.Combine(repoRoot, "user", "Verify", "Basalt.Sip.AbiClient", "abiclient_helper.S");
            string abiClientHelperObj = Path.Combine(objDir, "abiclient_helper.obj");
            runProcess("clang", [
                "--target=x86_64-pc-windows-msvc",
                "-Werror",
                "-x", "assembler",
                "-c", abiClientAsm,
                "-o", abiClientHelperObj
            ], repoRoot);

            string diagnosticsAsm = Path.Combine(repoRoot, "user", "Verify", "Basalt.Sip.Diagnostics", "diagnostics_helper.S");
            string diagnosticsHelperObj = Path.Combine(objDir, "diagnostics_helper.obj");
            runProcess("clang", [
                "--target=x86_64-pc-windows-msvc",
                "-Werror",
                "-x", "assembler",
                "-c", diagnosticsAsm,
                "-o", diagnosticsHelperObj
            ], repoRoot);

            string kernChkAsm = Path.Combine(repoRoot, "user", "Verify", "Basalt.Sip.KernelChecks", "check_payloads.S");
            string kernChkPayloadsObj = Path.Combine(objDir, "check_payloads.obj");
            runProcess("clang", [
                "--target=x86_64-pc-windows-msvc",
                "-Werror",
                "-x", "assembler",
                "-c", kernChkAsm,
                "-o", kernChkPayloadsObj
            ], repoRoot);

            string[] sdkInputs = [basaltSdkAbiDll, basaltSdkDll];
            string[] desktopInputs = [basaltSdkAbiDll, basaltSdkDll, desktopSdkDll];
            string[] baseInputs = [basaltSdkAbiDll, basaltSdkDll, baseInternalDll];
            string[] consoleInputs = [basaltSdkAbiDll, basaltSdkDll, baseInternalDll, consoleCoreDll];

            string supDll = Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.Supervisor", "bin", "Release", "net11.0", "Basalt.Sip.Supervisor.dll");
            string supObj = Path.Combine(objDir, "Basalt.Sip.Supervisor.obj");
            CompileAndLinkSip(
                repoRoot,
                ilcPath,
                supDll,
                baseInputs,
                sipHeapDll,
                sipRuntimeDll,
                zeroCoreDll,
                sysRuntimeDll,
                sysInteropDll,
                supObj,
                [supObj, sipAbiObj, supHelperObj],
                "0x140000000",
                supervisorOutExe,
                runProcess);

            string benchDll = Path.Combine(repoRoot, "user", "Verify", "Basalt.Sip.RingBench", "bin", "Release", "net11.0", "Basalt.Sip.RingBench.dll");
            string benchObj = Path.Combine(objDir, "Basalt.Sip.RingBench.obj");
            CompileAndLinkSip(
                repoRoot,
                ilcPath,
                benchDll,
                sdkInputs,
                sipHeapDll,
                sipRuntimeDll,
                zeroCoreDll,
                sysRuntimeDll,
                sysInteropDll,
                benchObj,
                [benchObj, sipAbiObj, benchWorkerObj],
                "0x140000000",
                ringBenchOutExe,
                runProcess);

            string picoDll = Path.Combine(repoRoot, "user", "Packages", "Basalt.Sip.PicoHost", "bin", "Release", "net11.0", "Basalt.Sip.PicoHost.dll");
            string picoObj = Path.Combine(objDir, "Basalt.Sip.PicoHost.obj");
            CompileAndLinkSip(
                repoRoot,
                ilcPath,
                picoDll,
                desktopInputs,
                sipHeapDll,
                sipRuntimeDll,
                zeroCoreDll,
                sysRuntimeDll,
                sysInteropDll,
                picoObj,
                [picoObj, sipAbiObj, picoTrapObj],
                "0x7000000000",
                picoHostOutExe,
                runProcess);

            string nvmeDll = Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.NvmeDriver", "bin", "Release", "net11.0", "Basalt.Sip.NvmeDriver.dll");
            string nvmeObj = Path.Combine(objDir, "Basalt.Sip.NvmeDriver.obj");
            CompileAndLinkSip(
                repoRoot,
                ilcPath,
                nvmeDll,
                baseInputs,
                sipHeapDll,
                sipRuntimeDll,
                zeroCoreDll,
                sysRuntimeDll,
                sysInteropDll,
                nvmeObj,
                [nvmeObj, sipAbiObj],
                "0x140000000",
                nvmeOutExe,
                runProcess);

            string ahciDll = Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.AhciDriver", "bin", "Release", "net11.0", "Basalt.Sip.AhciDriver.dll");
            string ahciObj = Path.Combine(objDir, "Basalt.Sip.AhciDriver.obj");
            CompileAndLinkSip(
                repoRoot,
                ilcPath,
                ahciDll,
                baseInputs,
                sipHeapDll,
                sipRuntimeDll,
                zeroCoreDll,
                sysRuntimeDll,
                sysInteropDll,
                ahciObj,
                [ahciObj, sipAbiObj],
                "0x140000000",
                ahciOutExe,
                runProcess);

            string fsDll = Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.Fs", "bin", "Release", "net11.0", "Basalt.Sip.Fs.dll");
            string fsObj = Path.Combine(objDir, "Basalt.Sip.Fs.obj");
            CompileAndLinkSip(
                repoRoot,
                ilcPath,
                fsDll,
                baseInputs,
                sipHeapDll,
                sipRuntimeDll,
                zeroCoreDll,
                sysRuntimeDll,
                sysInteropDll,
                fsObj,
                [fsObj, sipAbiObj],
                "0x140000000",
                fsOutExe,
                runProcess);

            string consoleDll = Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.Console", "bin", "Release", "net11.0", "Basalt.Sip.Console.dll");
            string consoleObj = Path.Combine(objDir, "Basalt.Sip.Console.obj");
            CompileAndLinkSip(
                repoRoot,
                ilcPath,
                consoleDll,
                consoleInputs,
                sipHeapDll,
                sipRuntimeDll,
                zeroCoreDll,
                sysRuntimeDll,
                sysInteropDll,
                consoleObj,
                [consoleObj, sipAbiObj],
                "0x140000000",
                consoleOutExe,
                runProcess);

            string shellDll = Path.Combine(repoRoot, "user", "Packages", "Basalt.Sip.Shell", "bin", "Release", "net11.0", "Basalt.Sip.Shell.dll");
            string shellObj = Path.Combine(objDir, "Basalt.Sip.Shell.obj");
            CompileAndLinkSip(
                repoRoot,
                ilcPath,
                shellDll,
                desktopInputs,
                sipHeapDll,
                sipRuntimeDll,
                zeroCoreDll,
                sysRuntimeDll,
                sysInteropDll,
                shellObj,
                [shellObj, sipAbiObj],
                "0x140000000",
                shellOutExe,
                runProcess);

            string sysQualDll = Path.Combine(repoRoot, "user", "Verify", "Basalt.Sip.SystemQualification", "bin", "Release", "net11.0", "Basalt.Sip.SystemQualification.dll");
            string sysQualObj = Path.Combine(objDir, "Basalt.Sip.SystemQualification.obj");
            CompileAndLinkSip(
                repoRoot,
                ilcPath,
                sysQualDll,
                consoleInputs,
                sipHeapDll,
                sipRuntimeDll,
                zeroCoreDll,
                sysRuntimeDll,
                sysInteropDll,
                sysQualObj,
                [sysQualObj, sipAbiObj],
                "0x140000000",
                sysQualOutExe,
                runProcess);

            string gpuDrvDll = Path.Combine(repoRoot, "user", "Packages", "Basalt.Sip.GpuDriver", "bin", "Release", "net11.0", "Basalt.Sip.GpuDriver.dll");
            string gpuDrvObj = Path.Combine(objDir, "Basalt.Sip.GpuDriver.obj");
            CompileAndLinkSip(
                repoRoot,
                ilcPath,
                gpuDrvDll,
                desktopInputs,
                sipHeapDll,
                sipRuntimeDll,
                zeroCoreDll,
                sysRuntimeDll,
                sysInteropDll,
                gpuDrvObj,
                [gpuDrvObj, sipAbiObj],
                "0x140000000",
                gpuDrvOutExe,
                runProcess);

            string compDll = Path.Combine(repoRoot, "user", "Packages", "Basalt.Sip.Compositor", "bin", "Release", "net11.0", "Basalt.Sip.Compositor.dll");
            string compObj = Path.Combine(objDir, "Basalt.Sip.Compositor.obj");
            CompileAndLinkSip(
                repoRoot,
                ilcPath,
                compDll,
                desktopInputs,
                sipHeapDll,
                sipRuntimeDll,
                zeroCoreDll,
                sysRuntimeDll,
                sysInteropDll,
                compObj,
                [compObj, sipAbiObj],
                "0x140000000",
                compOutExe,
                runProcess);

            string abiFuzzDll = Path.Combine(repoRoot, "user", "Verify", "Basalt.Sip.AbiFuzzer", "bin", "Release", "net11.0", "Basalt.Sip.AbiFuzzer.dll");
            string abiFuzzObj = Path.Combine(objDir, "Basalt.Sip.AbiFuzzer.obj");
            CompileAndLinkSip(
                repoRoot,
                ilcPath,
                abiFuzzDll,
                sdkInputs,
                sipHeapDll,
                sipRuntimeDll,
                zeroCoreDll,
                sysRuntimeDll,
                sysInteropDll,
                abiFuzzObj,
                [abiFuzzObj, sipAbiObj, abiFuzzHelperObj],
                "0x140000000",
                abiFuzzOutExe,
                runProcess);

            string chaosDll = Path.Combine(repoRoot, "user", "Verify", "Basalt.Sip.ChaosInspector", "bin", "Release", "net11.0", "Basalt.Sip.ChaosInspector.dll");
            string chaosObj = Path.Combine(objDir, "Basalt.Sip.ChaosInspector.obj");
            CompileAndLinkSip(
                repoRoot,
                ilcPath,
                chaosDll,
                sdkInputs,
                sipHeapDll,
                sipRuntimeDll,
                zeroCoreDll,
                sysRuntimeDll,
                sysInteropDll,
                chaosObj,
                [chaosObj, sipAbiObj],
                "0x140000000",
                chaosOutExe,
                runProcess);

            string abiClientDll = Path.Combine(repoRoot, "user", "Verify", "Basalt.Sip.AbiClient", "bin", "Release", "net11.0", "Basalt.Sip.AbiClient.dll");
            string abiClientObj = Path.Combine(objDir, "Basalt.Sip.AbiClient.obj");
            CompileAndLinkSip(
                repoRoot,
                ilcPath,
                abiClientDll,
                sdkInputs,
                sipHeapDll,
                sipRuntimeDll,
                zeroCoreDll,
                sysRuntimeDll,
                sysInteropDll,
                abiClientObj,
                [abiClientObj, sipAbiObj, abiClientHelperObj],
                "0x140000000",
                abiClientOutExe,
                runProcess);

            string diagnosticsDll = Path.Combine(repoRoot, "user", "Verify", "Basalt.Sip.Diagnostics", "bin", "Release", "net11.0", "Basalt.Sip.Diagnostics.dll");
            string diagnosticsObj = Path.Combine(objDir, "Basalt.Sip.Diagnostics.obj");
            CompileAndLinkSip(
                repoRoot,
                ilcPath,
                diagnosticsDll,
                sdkInputs,
                sipHeapDll,
                sipRuntimeDll,
                zeroCoreDll,
                sysRuntimeDll,
                sysInteropDll,
                diagnosticsObj,
                [diagnosticsObj, sipAbiObj, diagnosticsHelperObj],
                "0x140000000",
                diagnosticsOutExe,
                runProcess);

            string kernChkDll = Path.Combine(repoRoot, "user", "Verify", "Basalt.Sip.KernelChecks", "bin", "Release", "net11.0", "Basalt.Sip.KernelChecks.dll");
            string kernChkObj = Path.Combine(objDir, "Basalt.Sip.KernelChecks.obj");
            CompileAndLinkSip(
                repoRoot,
                ilcPath,
                kernChkDll,
                sdkInputs,
                sipHeapDll,
                sipRuntimeDll,
                zeroCoreDll,
                sysRuntimeDll,
                sysInteropDll,
                kernChkObj,
                [kernChkObj, sipAbiObj, kernChkPayloadsObj],
                "0x140000000",
                kernChkOutExe,
                runProcess);

            string xhciDll = Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.UsbInput", "bin", "Release", "net11.0", "Basalt.Sip.UsbInput.dll");
            string xhciObj = Path.Combine(objDir, "Basalt.Sip.UsbInput.obj");
            CompileAndLinkSip(
                repoRoot,
                ilcPath,
                xhciDll,
                baseInputs,
                sipHeapDll,
                sipRuntimeDll,
                zeroCoreDll,
                sysRuntimeDll,
                sysInteropDll,
                xhciObj,
                [xhciObj, sipAbiObj],
                "0x140000000",
                xhciOutExe,
                runProcess);

            string netDll = Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.Network", "bin", "Release", "net11.0", "Basalt.Sip.Network.dll");
            string netObj = Path.Combine(objDir, "Basalt.Sip.Network.obj");
            CompileAndLinkSip(
                repoRoot,
                ilcPath,
                netDll,
                baseInputs,
                sipHeapDll,
                sipRuntimeDll,
                zeroCoreDll,
                sysRuntimeDll,
                sysInteropDll,
                netObj,
                [netObj, sipAbiObj],
                "0x140000000",
                netOutExe,
                runProcess);

            string kvStoreDir = Path.GetDirectoryName(kvStoreOutExe) ?? objDir;
            Directory.CreateDirectory(kvStoreDir);
            string kvStoreDll = Path.Combine(repoRoot, "user", "Verify", "Basalt.Verify.PkgFixture", "bin", "Release", "net11.0", "Basalt.Verify.PkgFixture.dll");
            string kvStoreObj = Path.Combine(objDir, "Basalt.Verify.PkgFixture.obj");
            CompileAndLinkSip(
                repoRoot,
                ilcPath,
                kvStoreDll,
                baseInputs,
                sipHeapDll,
                sipRuntimeDll,
                zeroCoreDll,
                sysRuntimeDll,
                sysInteropDll,
                kvStoreObj,
                [kvStoreObj, sipAbiObj],
                "0x140000000",
                kvStoreOutExe,
                runProcess);

            string surfSamDir = Path.GetDirectoryName(surfSamOutExe) ?? objDir;
            Directory.CreateDirectory(surfSamDir);
            string surfSamDll = Path.Combine(repoRoot, "user", "Packages", "Basalt.Pkg.SurfaceSam", "bin", "Release", "net11.0", "Basalt.Pkg.SurfaceSam.dll");
            string surfSamObj = Path.Combine(objDir, "Basalt.Pkg.SurfaceSam.obj");
            CompileAndLinkSip(
                repoRoot,
                ilcPath,
                surfSamDll,
                sdkInputs,
                sipHeapDll,
                sipRuntimeDll,
                zeroCoreDll,
                sysRuntimeDll,
                sysInteropDll,
                surfSamObj,
                [surfSamObj, sipAbiObj],
                "0x140000000",
                surfSamOutExe,
                runProcess);

            string iwlwifiDir = Path.GetDirectoryName(iwlwifiOutExe) ?? objDir;
            Directory.CreateDirectory(iwlwifiDir);
            string iwlwifiDll = Path.Combine(repoRoot, "user", "Packages", "Basalt.Pkg.Iwlwifi", "bin", "Release", "net11.0", "Basalt.Pkg.Iwlwifi.dll");
            string iwlwifiObj = Path.Combine(objDir, "Basalt.Pkg.Iwlwifi.obj");
            CompileAndLinkSip(
                repoRoot,
                ilcPath,
                iwlwifiDll,
                sdkInputs,
                sipHeapDll,
                sipRuntimeDll,
                zeroCoreDll,
                sysRuntimeDll,
                sysInteropDll,
                iwlwifiObj,
                [iwlwifiObj, sipAbiObj],
                "0x140000000",
                iwlwifiOutExe,
                runProcess);

            BuildSdkSamples(
                repoRoot,
                ilcPath,
                objDir,
                sdkInputs,
                sipHeapDll,
                sipRuntimeDll,
                zeroCoreDll,
                sysRuntimeDll,
                sysInteropDll,
                sipAbiObj,
                noIncremental,
                runProcess);

            BuildDesktopDefaultApps(
                repoRoot,
                ilcPath,
                objDir,
                iwlwifiDir,
                desktopInputs,
                sipHeapDll,
                sipRuntimeDll,
                zeroCoreDll,
                sysRuntimeDll,
                sysInteropDll,
                sipAbiObj,
                noIncremental,
                runProcess);

            BuildGuestBinaries(repoRoot, objDir, guestElfOut, guestPeOut, runProcess);
            BuildVulkanGuestApps(repoRoot, objDir, appElfOut, appPeOut, runProcess);
            BuildWindowedGuestApps(repoRoot, objDir, appRustOut, appCElfOut, appCWinOut, sceneDllOut, runProcess);
            BuildVendoredConsoleApps(repoRoot, objDir, qoiconvElfOut, brotliElfOut, noIncremental, runProcess);
            BuildDynamicCppAndDx12Apps(
                repoRoot,
                objDir,
                ldBasaltSoOut,
                libCppSoOut,
                appCppElfOut,
                mathCpDllOut,
                engineCpDllOut,
                addonCpDllOut,
                appDx12ExeOut,
                runProcess);
        }

        /// <summary>Builds and NativeAOT-links the four split default desktop `KindApp` packages (`basalt.terminal`, `basalt.files`, `basalt.sysmon`, `basalt.settings`) for x86_64.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="ilcPath">Resolved path to the ilc 11.0.0 compiler executable.</param>
        /// <param name="objDir">Intermediate object output directory.</param>
        /// <param name="outDir">Destination directory for compiled x86_64 PE32+ app executables.</param>
        /// <param name="desktopInputs">Extra SDK DLL inputs including Basalt.Desktop.Sdk.dll.</param>
        /// <param name="sipHeapDll">Path to Basalt.Sip.Heap.dll.</param>
        /// <param name="sipRuntimeDll">Path to Basalt.Sip.Runtime.dll.</param>
        /// <param name="zeroCoreDll">Path to Basalt.ZeroCore.dll.</param>
        /// <param name="sysRuntimeDll">Path to System.Runtime.dll type-forward facade.</param>
        /// <param name="sysInteropDll">Path to System.Runtime.InteropServices.dll type-forward facade.</param>
        /// <param name="sipAbiObj">Compiled x64 sip_abi.obj trampoline.</param>
        /// <param name="noIncremental">True to pass --no-incremental to dotnet build.</param>
        /// <param name="runProcess">Process runner callback.</param>
        private static void BuildDesktopDefaultApps(
            string repoRoot,
            string ilcPath,
            string objDir,
            string outDir,
            string[] desktopInputs,
            string sipHeapDll,
            string sipRuntimeDll,
            string zeroCoreDll,
            string sysRuntimeDll,
            string sysInteropDll,
            string sipAbiObj,
            bool noIncremental,
            Action<string, string[], string> runProcess)
        {
            Directory.CreateDirectory(outDir);
            (string projName, string exeName)[] apps =
            [
                ("Basalt.App.Terminal", "TERMINAL.EXE"),
                ("Basalt.App.Files", "FILES.EXE"),
                ("Basalt.App.SystemMonitor", "SYSMON.EXE"),
                ("Basalt.App.Settings", "SETTINGS.EXE")
            ];
            foreach ((string projName, string exeName) in apps)
            {
                string projPath = Path.Combine(repoRoot, "user", "Packages", projName, projName + ".gsproj");
                BuildDotnetProject(projPath, repoRoot, noIncremental, runProcess);
                string dllPath = Path.Combine(repoRoot, "user", "Packages", projName, "bin", "Release", "net11.0", projName + ".dll");
                string appObj = Path.Combine(objDir, projName + ".obj");
                string outExe = Path.Combine(outDir, exeName);
                CompileAndLinkSip(
                    repoRoot,
                    ilcPath,
                    dllPath,
                    desktopInputs,
                    sipHeapDll,
                    sipRuntimeDll,
                    zeroCoreDll,
                    sysRuntimeDll,
                    sysInteropDll,
                    appObj,
                    [appObj, sipAbiObj],
                    "0x140000000",
                    outExe,
                    runProcess);
            }
        }

        /// <summary>Builds and NativeAOT-links the C# and G# SDK sample projects under samples/ against Basalt.Sdk.Abi and Basalt.Sdk.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="ilcPath">Resolved path to the ilc 11.0.0 compiler executable.</param>
        /// <param name="objDir">Intermediate object and sample executable output directory.</param>
        /// <param name="sdkInputs">Extra public SDK DLL inputs (Basalt.Sdk.Abi.dll and Basalt.Sdk.dll).</param>
        /// <param name="sipHeapDll">Path to Basalt.Sip.Heap.dll.</param>
        /// <param name="sipRuntimeDll">Path to Basalt.Sip.Runtime.dll.</param>
        /// <param name="zeroCoreDll">Path to Basalt.ZeroCore.dll.</param>
        /// <param name="sysRuntimeDll">Path to System.Runtime.dll type-forward facade.</param>
        /// <param name="sysInteropDll">Path to System.Runtime.InteropServices.dll type-forward facade.</param>
        /// <param name="sipAbiObj">Compiled x64 sip_abi.obj trampoline.</param>
        /// <param name="noIncremental">True to pass --no-incremental to dotnet build.</param>
        /// <param name="runProcess">Process runner callback.</param>
        private static void BuildSdkSamples(
            string repoRoot,
            string ilcPath,
            string objDir,
            string[] sdkInputs,
            string sipHeapDll,
            string sipRuntimeDll,
            string zeroCoreDll,
            string sysRuntimeDll,
            string sysInteropDll,
            string sipAbiObj,
            bool noIncremental,
            Action<string, string[], string> runProcess)
        {
            string samplesOutDir = Path.Combine(objDir, "samples");
            Directory.CreateDirectory(samplesOutDir);

            string helloProj = Path.Combine(repoRoot, "samples", "HelloApp", "HelloApp.csproj");
            string echoProj = Path.Combine(repoRoot, "samples", "EchoService", "EchoService.gsproj");
            string drvProj = Path.Combine(repoRoot, "samples", "MinimalDriver", "MinimalDriver.csproj");

            BuildDotnetProject(helloProj, repoRoot, noIncremental, runProcess);
            BuildDotnetProject(echoProj, repoRoot, noIncremental, runProcess);
            BuildDotnetProject(drvProj, repoRoot, noIncremental, runProcess);

            string helloDll = Path.Combine(repoRoot, "samples", "HelloApp", "bin", "Release", "net11.0", "Basalt.Sample.HelloApp.dll");
            string echoDll = Path.Combine(repoRoot, "samples", "EchoService", "bin", "Release", "net11.0", "Basalt.Sample.EchoService.dll");
            string drvDll = Path.Combine(repoRoot, "samples", "MinimalDriver", "bin", "Release", "net11.0", "Basalt.Sample.MinimalDriver.dll");

            string helloObj = Path.Combine(samplesOutDir, "Basalt.Sample.HelloApp.obj");
            string echoObj = Path.Combine(samplesOutDir, "Basalt.Sample.EchoService.obj");
            string drvObj = Path.Combine(samplesOutDir, "Basalt.Sample.MinimalDriver.obj");

            CompileAndLinkSip(
                repoRoot, ilcPath, helloDll, sdkInputs, sipHeapDll, sipRuntimeDll, zeroCoreDll, sysRuntimeDll, sysInteropDll,
                helloObj, [helloObj, sipAbiObj], "0x140000000", Path.Combine(samplesOutDir, "HELLOAPP.EXE"), runProcess);

            CompileAndLinkSip(
                repoRoot, ilcPath, echoDll, sdkInputs, sipHeapDll, sipRuntimeDll, zeroCoreDll, sysRuntimeDll, sysInteropDll,
                echoObj, [echoObj, sipAbiObj], "0x140000000", Path.Combine(samplesOutDir, "ECHOSVC.EXE"), runProcess);

            CompileAndLinkSip(
                repoRoot, ilcPath, drvDll, sdkInputs, sipHeapDll, sipRuntimeDll, zeroCoreDll, sysRuntimeDll, sysInteropDll,
                drvObj, [drvObj, sipAbiObj], "0x140000000", Path.Combine(samplesOutDir, "MINDRV.EXE"), runProcess);
        }

        /// <summary>Assembles and links unmodified static Linux ELF64 and Windows PE32+ Stage 4 guest test binaries.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="objDir">Intermediate native object directory.</param>
        /// <param name="guestElfOut">Destination static ELF64 path.</param>
        /// <param name="guestPeOut">Destination PE32+ executable path.</param>
        /// <param name="runProcess">Process runner callback.</param>
        private static void BuildGuestBinaries(
            string repoRoot,
            string objDir,
            string guestElfOut,
            string guestPeOut,
            Action<string, string[], string> runProcess)
        {
            string? elfDir = Path.GetDirectoryName(guestElfOut);
            if (!string.IsNullOrEmpty(elfDir))
            {
                Directory.CreateDirectory(elfDir);
            }
            string? peDir = Path.GetDirectoryName(guestPeOut);
            if (!string.IsNullOrEmpty(peDir))
            {
                Directory.CreateDirectory(peDir);
            }

            string elfAsm = Path.Combine(repoRoot, "user", "Verify", "Guests", "guest_elf.S");
            string elfObj = Path.Combine(objDir, "guest_elf.o");
            runProcess("clang", [
                "--target=x86_64-unknown-linux-gnu",
                "-Werror",
                "-x", "assembler",
                "-c", elfAsm,
                "-o", elfObj
            ], repoRoot);
            runProcess("ld.lld", [
                "-static",
                "--build-id=none",
                "-z", "max-page-size=0x1000",
                "-z", "separate-code",
                "--image-base=0x400000",
                "-e", "_start",
                elfObj,
                "-o", guestElfOut
            ], repoRoot);

            string peAsm = Path.Combine(repoRoot, "user", "Verify", "Guests", "guest_pe.S");
            string peObj = Path.Combine(objDir, "guest_pe.obj");
            runProcess("clang", [
                "--target=x86_64-pc-windows-msvc",
                "-Werror",
                "-x", "assembler",
                "-c", peAsm,
                "-o", peObj
            ], repoRoot);
            runProcess("lld-link", [
                peObj,
                $"/out:{guestPeOut}",
                "/subsystem:console",
                "/entry:WinGuestEntry",
                "/nodefaultlib",
                "/base:0x140000000",
                "/Brepro",
                "/WX"
            ], repoRoot);
        }

        /// <summary>Compiles and deterministically links Wave 3D unmodified foreign applications APPELF.ELF and APPPE.EXE using clang, ld.lld, and lld-link /def:.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="objDir">Intermediate object and import-library directory.</param>
        /// <param name="appElfOut">Destination static ELF64 path for APPELF.ELF.</param>
        /// <param name="appPeOut">Destination PE32+ path for APPPE.EXE.</param>
        /// <param name="runProcess">Process runner callback.</param>
        private static void BuildVulkanGuestApps(
            string repoRoot,
            string objDir,
            string appElfOut,
            string appPeOut,
            Action<string, string[], string> runProcess)
        {
            string? appElfDir = Path.GetDirectoryName(appElfOut);
            if (!string.IsNullOrEmpty(appElfDir))
            {
                Directory.CreateDirectory(appElfDir);
            }
            string? appPeDir = Path.GetDirectoryName(appPeOut);
            if (!string.IsNullOrEmpty(appPeDir))
            {
                Directory.CreateDirectory(appPeDir);
            }

            string guestsDir = Path.Combine(repoRoot, "user", "Verify", "Guests");
            string appElfAsm = Path.Combine(guestsDir, "app_linux_vulkan.S");
            string appElfObj = Path.Combine(objDir, "app_linux_vulkan.o");
            runProcess("clang", [
                "--target=x86_64-unknown-linux-gnu",
                "-Werror",
                "-x", "assembler",
                "-c", appElfAsm,
                "-o", appElfObj
            ], repoRoot);
            runProcess("ld.lld", [
                "-static",
                "--build-id=none",
                "-z", "max-page-size=0x1000",
                "-z", "separate-code",
                "--image-base=0x400000",
                "-e", "_start",
                appElfObj,
                "-o", appElfOut
            ], repoRoot);

            string ntdllLib = Path.Combine(objDir, "win64_ntdll.lib");
            string kbLib = Path.Combine(objDir, "win64_kernelbase.lib");
            string user32Lib = Path.Combine(objDir, "win64_user32.lib");
            string vkLib = Path.Combine(objDir, "win64_vulkan1.lib");

            BuildImportLibFromDef(Path.Combine(guestsDir, "win64_ntdll.def"), ntdllLib, repoRoot, runProcess);
            BuildImportLibFromDef(Path.Combine(guestsDir, "win64_kernelbase.def"), kbLib, repoRoot, runProcess);
            BuildImportLibFromDef(Path.Combine(guestsDir, "win64_user32.def"), user32Lib, repoRoot, runProcess);
            BuildImportLibFromDef(Path.Combine(guestsDir, "win64_vulkan1.def"), vkLib, repoRoot, runProcess);

            string appPeAsm = Path.Combine(guestsDir, "app_win64_gamecore.S");
            string appPeObj = Path.Combine(objDir, "app_win64_gamecore.obj");
            runProcess("clang", [
                "--target=x86_64-pc-windows-msvc",
                "-Werror",
                "-x", "assembler",
                "-c", appPeAsm,
                "-o", appPeObj
            ], repoRoot);
            runProcess("lld-link", [
                appPeObj,
                ntdllLib,
                kbLib,
                user32Lib,
                vkLib,
                $"/out:{appPeOut}",
                "/subsystem:windows",
                "/entry:WinAppMain",
                "/nodefaultlib",
                "/base:0x140000000",
                "/Brepro",
                "/WX"
            ], repoRoot);
        }

        /// <summary>Compiles and deterministically links Wave 4A off-the-shelf compiler-emitted C and Rust applications and relocated Win64 DLL.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="objDir">Intermediate object, archive, and import-library directory.</param>
        /// <param name="appRustOut">Destination static-PIE ELF64 path for APPRUST.ELF.</param>
        /// <param name="appCElfOut">Destination static-PIE ELF64 path for APPCELF.ELF.</param>
        /// <param name="appCWinOut">Destination PE32+ path for APPCWIN.EXE.</param>
        /// <param name="sceneDllOut">Destination PE32+ DLL path for SCENEDLL.DLL.</param>
        /// <param name="runProcess">Process runner callback.</param>
        private static void BuildWindowedGuestApps(
            string repoRoot,
            string objDir,
            string appRustOut,
            string appCElfOut,
            string appCWinOut,
            string sceneDllOut,
            Action<string, string[], string> runProcess)
        {
            string[] outPaths = [appRustOut, appCElfOut, appCWinOut, sceneDllOut];
            foreach (string p in outPaths)
            {
                string? d = Path.GetDirectoryName(p);
                if (!string.IsNullOrEmpty(d))
                {
                    Directory.CreateDirectory(d);
                }
            }

            string guestsDir = Path.Combine(repoRoot, "user", "Verify", "Guests");

            string vkIcdObj = Path.Combine(objDir, "basalt_vk_icd.o");
            string wlIcdObj = Path.Combine(objDir, "basalt_wl_icd.o");
            string libVulkanA = Path.Combine(objDir, "libvulkan.a");
            string libWaylandA = Path.Combine(objDir, "libwayland-client.a");

            runProcess("clang", [
                "--target=x86_64-unknown-linux-gnu",
                "-Oz",
                "-Werror",
                "-Wall",
                "-Wextra",
                "-fPIC",
                "-c", Path.Combine(guestsDir, "basalt_vk_icd.c"),
                "-o", vkIcdObj
            ], repoRoot);
            runProcess("clang", [
                "--target=x86_64-unknown-linux-gnu",
                "-Oz",
                "-Werror",
                "-Wall",
                "-Wextra",
                "-fPIC",
                "-c", Path.Combine(guestsDir, "basalt_wl_icd.c"),
                "-o", wlIcdObj
            ], repoRoot);

            if (File.Exists(libVulkanA))
            {
                File.Delete(libVulkanA);
            }
            if (File.Exists(libWaylandA))
            {
                File.Delete(libWaylandA);
            }
            runProcess("llvm-ar", ["rcsD", libVulkanA, vkIcdObj], repoRoot);
            runProcess("llvm-ar", ["rcsD", libWaylandA, wlIcdObj], repoRoot);

            runProcess("rustc", [
                "-D", "warnings",
                "--edition", "2021",
                "-C", "opt-level=z",
                "-C", "panic=abort",
                "-C", "strip=symbols",
                "-C", "target-feature=+crt-static",
                "-C", "link-arg=-fuse-ld=lld",
                "-C", "link-arg=-Wl,--build-id=none",
                "-L", $"native={objDir}",
                Path.Combine(guestsDir, "app_linux_rust.rs"),
                "-o", appRustOut
            ], repoRoot);

            runProcess("clang", [
                "--target=x86_64-unknown-linux-gnu",
                "-Oz",
                "-Werror",
                "-Wall",
                "-Wextra",
                "-fPIE",
                "-static-pie",
                "-fuse-ld=lld",
                "-Wl,--build-id=none",
                "-Wl,--strip-all",
                Path.Combine(guestsDir, "app_linux_c.c"),
                $"-L{objDir}",
                "-lvulkan",
                "-lwayland-client",
                "-lpthread",
                "-o", appCElfOut
            ], repoRoot);

            string ntdllLib = Path.Combine(objDir, "win64_ntdll.lib");
            string kbLib = Path.Combine(objDir, "win64_kernelbase.lib");
            string user32Lib = Path.Combine(objDir, "win64_user32.lib");
            string vkLib = Path.Combine(objDir, "win64_vulkan1.lib");
            string ucrtLib = Path.Combine(objDir, "win64_ucrtbase.lib");
            string sceneLib = Path.Combine(objDir, "win64_scenedll.lib");

            BuildImportLibFromDef(Path.Combine(guestsDir, "win64_ucrtbase.def"), ucrtLib, repoRoot, runProcess);
            BuildImportLibFromDef(Path.Combine(guestsDir, "win64_scenedll.def"), sceneLib, repoRoot, runProcess);

            string sceneObj = Path.Combine(objDir, "win64_scenedll.obj");
            runProcess("clang", [
                "--target=x86_64-pc-windows-msvc",
                "-Oz",
                "-Werror",
                "-Wall",
                "-Wextra",
                "-fno-stack-protector",
                "-mno-stack-arg-probe",
                "-fno-builtin",
                "-c", Path.Combine(guestsDir, "win64_scenedll.c"),
                "-o", sceneObj
            ], repoRoot);
            runProcess("lld-link", [
                sceneObj,
                ucrtLib,
                "/dll",
                "/noimplib",
                $"/out:{sceneDllOut}",
                "/entry:_DllMainCRTStartup",
                "/nodefaultlib",
                "/base:0x180000000",
                "/Brepro",
                "/WX"
            ], repoRoot);

            string appCWinObj = Path.Combine(objDir, "app_win64_c.obj");
            runProcess("clang", [
                "--target=x86_64-pc-windows-msvc",
                "-Oz",
                "-Werror",
                "-Wall",
                "-Wextra",
                "-fno-stack-protector",
                "-mno-stack-arg-probe",
                "-fno-builtin",
                "-c", Path.Combine(guestsDir, "app_win64_c.c"),
                "-o", appCWinObj
            ], repoRoot);
            runProcess("lld-link", [
                appCWinObj,
                ntdllLib,
                kbLib,
                user32Lib,
                vkLib,
                ucrtLib,
                sceneLib,
                $"/out:{appCWinOut}",
                "/subsystem:windows",
                "/entry:WinMainCRTStartup",
                "/nodefaultlib",
                "/base:0x140000000",
                "/Brepro",
                "/WX"
            ], repoRoot);
        }

        /// <summary>Compiles unmodified upstream third-party C (qoiconv) and multi-threaded Rust (Dropbox brotli 9.1.1) apps into deterministic static-PIE ELF64 binaries.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="objDir">Intermediate object and rlib output directory.</param>
        /// <param name="qoiconvElfOut">Destination static-PIE ELF64 path for QOICONV.ELF.</param>
        /// <param name="brotliElfOut">Destination static-PIE ELF64 path for BROTLI.ELF.</param>
        /// <param name="noIncremental">True during clean reproducibility rebuilds to isolate intermediate rlibs.</param>
        /// <param name="runProcess">Process runner callback.</param>
        private static void BuildVendoredConsoleApps(
            string repoRoot,
            string objDir,
            string qoiconvElfOut,
            string brotliElfOut,
            bool noIncremental,
            Action<string, string[], string> runProcess)
        {
            string[] outPaths = [qoiconvElfOut, brotliElfOut];
            foreach (string p in outPaths)
            {
                string? d = Path.GetDirectoryName(p);
                if (!string.IsNullOrEmpty(d))
                {
                    Directory.CreateDirectory(d);
                }
            }

            string thirdPartyDir = Path.Combine(repoRoot, "third_party");
            string qoiDir = Path.Combine(thirdPartyDir, "qoi");
            string stbDir = Path.Combine(thirdPartyDir, "stb");
            string brotliRoot = Path.Combine(thirdPartyDir, "rust-brotli");
            string rlibDir = Path.Combine(objDir, noIncremental ? "tp_rlib_repro" : "tp_rlib");
            if (Directory.Exists(rlibDir))
            {
                Directory.Delete(rlibDir, recursive: true);
            }
            Directory.CreateDirectory(rlibDir);

            runProcess("clang", [
                "--target=x86_64-unknown-linux-gnu",
                "-Oz",
                "-std=c99",
                "-Werror",
                "-fPIE",
                "-static-pie",
                "-fuse-ld=lld",
                $"-ffile-prefix-map={thirdPartyDir}=/tp",
                "-Wl,--build-id=none",
                "-Wl,--strip-all",
                $"-I{qoiDir}",
                $"-I{stbDir}",
                Path.Combine(qoiDir, "qoiconv.c"),
                "-lm",
                "-o", qoiconvElfOut
            ], repoRoot);

            string allocNoStdRlib = Path.Combine(rlibDir, "liballoc_no_stdlib.rlib");
            string allocStdRlib = Path.Combine(rlibDir, "liballoc_stdlib.rlib");
            string brotliDecRlib = Path.Combine(rlibDir, "libbrotli_decompressor.rlib");
            string brotliLibRlib = Path.Combine(rlibDir, "libbrotli.rlib");

            runProcess("rustc", [
                "--cap-lints", "allow",
                "--edition", "2015",
                "--crate-name", "alloc_no_stdlib",
                "--crate-type", "rlib",
                "-C", "opt-level=z",
                "-C", "panic=abort",
                "-C", "codegen-units=1",
                $"--remap-path-prefix={thirdPartyDir}=/tp",
                $"--remap-path-prefix={rlibDir}=/obj",
                Path.Combine(brotliRoot, "alloc-no-stdlib-3.0.0", "src", "lib.rs"),
                "-o", allocNoStdRlib
            ], repoRoot);

            runProcess("rustc", [
                "--cap-lints", "allow",
                "--edition", "2015",
                "--crate-name", "alloc_stdlib",
                "--crate-type", "rlib",
                "-C", "opt-level=z",
                "-C", "panic=abort",
                "-C", "codegen-units=1",
                $"--remap-path-prefix={thirdPartyDir}=/tp",
                $"--remap-path-prefix={rlibDir}=/obj",
                "-L", rlibDir,
                "--extern", $"alloc_no_stdlib={allocNoStdRlib}",
                Path.Combine(brotliRoot, "alloc-stdlib-0.3.0", "src", "lib.rs"),
                "-o", allocStdRlib
            ], repoRoot);

            runProcess("rustc", [
                "--cap-lints", "allow",
                "--edition", "2015",
                "--crate-name", "brotli_decompressor",
                "--crate-type", "rlib",
                "--cfg", "feature=\"std\"",
                "-C", "opt-level=z",
                "-C", "panic=abort",
                "-C", "codegen-units=1",
                $"--remap-path-prefix={thirdPartyDir}=/tp",
                $"--remap-path-prefix={rlibDir}=/obj",
                "-L", rlibDir,
                "--extern", $"alloc_no_stdlib={allocNoStdRlib}",
                "--extern", $"alloc_stdlib={allocStdRlib}",
                Path.Combine(brotliRoot, "brotli-decompressor-6.3.1", "src", "lib.rs"),
                "-o", brotliDecRlib
            ], repoRoot);

            runProcess("rustc", [
                "--cap-lints", "allow",
                "--edition", "2015",
                "--crate-name", "brotli",
                "--crate-type", "rlib",
                "--cfg", "feature=\"std\"",
                "--cfg", "feature=\"default\"",
                "-C", "opt-level=z",
                "-C", "panic=abort",
                "-C", "codegen-units=1",
                $"--remap-path-prefix={thirdPartyDir}=/tp",
                $"--remap-path-prefix={rlibDir}=/obj",
                "-L", rlibDir,
                "--extern", $"alloc_no_stdlib={allocNoStdRlib}",
                "--extern", $"alloc_stdlib={allocStdRlib}",
                "--extern", $"brotli_decompressor={brotliDecRlib}",
                Path.Combine(brotliRoot, "brotli-9.1.1", "src", "lib.rs"),
                "-o", brotliLibRlib
            ], repoRoot);

            runProcess("rustc", [
                "--cap-lints", "allow",
                "--edition", "2015",
                "--crate-name", "brotli",
                "--cfg", "feature=\"std\"",
                "--cfg", "feature=\"default\"",
                "-C", "opt-level=z",
                "-C", "panic=abort",
                "-C", "codegen-units=1",
                "-C", "strip=symbols",
                "-C", "target-feature=+crt-static",
                "-C", "link-arg=-fuse-ld=lld",
                "-C", "link-arg=-Wl,--build-id=none",
                $"--remap-path-prefix={thirdPartyDir}=/tp",
                $"--remap-path-prefix={rlibDir}=/obj",
                "-L", rlibDir,
                "--extern", $"alloc_no_stdlib={allocNoStdRlib}",
                "--extern", $"alloc_stdlib={allocStdRlib}",
                "--extern", $"brotli_decompressor={brotliDecRlib}",
                "--extern", $"brotli={brotliLibRlib}",
                Path.Combine(brotliRoot, "brotli-9.1.1", "src", "bin", "brotli.rs"),
                "-o", brotliElfOut
            ], repoRoot);
        }

        /// <summary>Compiles the self-contained ELF64 dynamic linker, C++20 shared library and executable, transitive Win64 C++20 DLL graph, and DirectX 12 application deterministically.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="objDir">Intermediate object and import-library directory.</param>
        /// <param name="ldBasaltSoOut">Destination ELF64 path for LDBASALT.SO.</param>
        /// <param name="libCppSoOut">Destination ELF64 shared library path for LIBCPP.SO.</param>
        /// <param name="appCppElfOut">Destination dynamically linked ELF64 path for APPCPP.ELF.</param>
        /// <param name="mathCpDllOut">Destination Win64 PE32+ DLL path for MATHCP.DLL.</param>
        /// <param name="engineCpDllOut">Destination Win64 PE32+ DLL path for ENGINECP.DLL.</param>
        /// <param name="addonCpDllOut">Destination Win64 PE32+ plugin DLL path for ADDONCP.DLL.</param>
        /// <param name="appDx12ExeOut">Destination Win64 PE32+ executable path for APPDX12.EXE.</param>
        /// <param name="runProcess">Process runner callback.</param>
        private static void BuildDynamicCppAndDx12Apps(
            string repoRoot,
            string objDir,
            string ldBasaltSoOut,
            string libCppSoOut,
            string appCppElfOut,
            string mathCpDllOut,
            string engineCpDllOut,
            string addonCpDllOut,
            string appDx12ExeOut,
            Action<string, string[], string> runProcess)
        {
            string[] outPaths = [ldBasaltSoOut, libCppSoOut, appCppElfOut, mathCpDllOut, engineCpDllOut, addonCpDllOut, appDx12ExeOut];
            foreach (string p in outPaths)
            {
                string? d = Path.GetDirectoryName(p);
                if (!string.IsNullOrEmpty(d))
                {
                    Directory.CreateDirectory(d);
                }
            }

            string guestsDir = Path.Combine(repoRoot, "user", "Verify", "Guests");

            runProcess("clang", [
                "--target=x86_64-unknown-linux-gnu",
                "-Oz",
                "-std=c11",
                "-Werror",
                "-Wall",
                "-Wextra",
                "-fPIC",
                "-fno-stack-protector",
                "-nostdlib",
                "-shared",
                "-fuse-ld=lld",
                "-Wl,-Bsymbolic",
                "-Wl,-e,_dl_entry",
                "-Wl,-soname,ldbasalt.so",
                "-Wl,--hash-style=sysv",
                "-Wl,--build-id=none",
                "-Wl,--strip-all",
                "-Wl,-z,max-page-size=4096",
                "-Wl,-z,separate-code",
                Path.Combine(guestsDir, "ld_basalt.c"),
                "-o", ldBasaltSoOut
            ], repoRoot);

            runProcess("clang++", [
                "--target=x86_64-unknown-linux-gnu",
                "-Oz",
                "-std=c++20",
                "-Werror",
                "-Wall",
                "-Wextra",
                "-fno-exceptions",
                "-fno-rtti",
                "-fno-stack-protector",
                "-fPIC",
                "-nostdlib",
                "-shared",
                "-fuse-ld=lld",
                "-Wl,-soname,libcpp.so",
                "-Wl,--hash-style=sysv",
                "-Wl,--allow-shlib-undefined",
                "-Wl,--build-id=none",
                "-Wl,--strip-all",
                "-Wl,-z,max-page-size=4096",
                "-Wl,-z,separate-code",
                Path.Combine(guestsDir, "linux_cpp_engine.cpp"),
                "-o", libCppSoOut
            ], repoRoot);

            runProcess("clang++", [
                "--target=x86_64-unknown-linux-gnu",
                "-Oz",
                "-std=c++20",
                "-Werror",
                "-Wall",
                "-Wextra",
                "-fno-exceptions",
                "-fno-rtti",
                "-fno-stack-protector",
                "-fPIE",
                "-pie",
                "-nostdlib",
                "-fuse-ld=lld",
                "-Wl,--dynamic-linker,/lib/ldbasalt.so",
                "-Wl,--hash-style=sysv",
                "-Wl,--no-as-needed",
                "-Wl,--allow-shlib-undefined",
                "-Wl,--unresolved-symbols=ignore-all",
                "-Wl,--build-id=none",
                "-Wl,--strip-all",
                "-Wl,-z,max-page-size=4096",
                "-Wl,-z,separate-code",
                Path.Combine(guestsDir, "app_linux_cpp.cpp"),
                libCppSoOut,
                "-o", appCppElfOut
            ], repoRoot);

            string kbLib = Path.Combine(objDir, "win64_kernelbase.lib");
            string user32Lib = Path.Combine(objDir, "win64_user32.lib");
            string ucrtLib = Path.Combine(objDir, "win64_ucrtbase.lib");
            string dxgiLib = Path.Combine(objDir, "win64_dxgi.lib");
            string d3d12Lib = Path.Combine(objDir, "win64_d3d12.lib");
            string mathLib = Path.Combine(objDir, "win64_mathcp.lib");
            string engineLib = Path.Combine(objDir, "win64_enginecp.lib");

            BuildImportLibFromDef(Path.Combine(guestsDir, "win64_dxgi.def"), dxgiLib, repoRoot, runProcess);
            BuildImportLibFromDef(Path.Combine(guestsDir, "win64_d3d12.def"), d3d12Lib, repoRoot, runProcess);
            BuildImportLibFromDef(Path.Combine(guestsDir, "win64_mathcp.def"), mathLib, repoRoot, runProcess);
            BuildImportLibFromDef(Path.Combine(guestsDir, "win64_enginecp.def"), engineLib, repoRoot, runProcess);

            string mathObj = Path.Combine(objDir, "win64_mathcp.obj");
            runProcess("clang++", [
                "--target=x86_64-pc-windows-msvc",
                "-Oz",
                "-std=c++20",
                "-Werror",
                "-Wall",
                "-Wextra",
                "-fno-exceptions",
                "-fno-rtti",
                "-fno-stack-protector",
                "-mno-stack-arg-probe",
                "-fno-builtin",
                "-c", Path.Combine(guestsDir, "win64_mathcp.cpp"),
                "-o", mathObj
            ], repoRoot);
            runProcess("lld-link", [
                mathObj,
                $"/def:{Path.Combine(guestsDir, "win64_mathcp.def")}",
                "/dll",
                "/noimplib",
                $"/out:{mathCpDllOut}",
                "/entry:_DllMainCRTStartup",
                "/nodefaultlib",
                "/base:0x180000000",
                "/Brepro",
                "/WX"
            ], repoRoot);

            string engineObj = Path.Combine(objDir, "win64_enginecp.obj");
            runProcess("clang++", [
                "--target=x86_64-pc-windows-msvc",
                "-Oz",
                "-std=c++20",
                "-Werror",
                "-Wall",
                "-Wextra",
                "-fno-exceptions",
                "-fno-rtti",
                "-fno-stack-protector",
                "-mno-stack-arg-probe",
                "-fno-builtin",
                "-c", Path.Combine(guestsDir, "win64_enginecp.cpp"),
                "-o", engineObj
            ], repoRoot);
            runProcess("lld-link", [
                engineObj,
                mathLib,
                $"/def:{Path.Combine(guestsDir, "win64_enginecp.def")}",
                "/dll",
                "/noimplib",
                $"/out:{engineCpDllOut}",
                "/entry:_DllMainCRTStartup",
                "/nodefaultlib",
                "/base:0x180000000",
                "/Brepro",
                "/WX"
            ], repoRoot);

            string addonObj = Path.Combine(objDir, "win64_addoncp.obj");
            runProcess("clang++", [
                "--target=x86_64-pc-windows-msvc",
                "-Oz",
                "-std=c++20",
                "-Werror",
                "-Wall",
                "-Wextra",
                "-fno-exceptions",
                "-fno-rtti",
                "-fno-stack-protector",
                "-mno-stack-arg-probe",
                "-fno-builtin",
                "-c", Path.Combine(guestsDir, "win64_addoncp.cpp"),
                "-o", addonObj
            ], repoRoot);
            runProcess("lld-link", [
                addonObj,
                mathLib,
                $"/def:{Path.Combine(guestsDir, "win64_addoncp.def")}",
                "/dll",
                "/noimplib",
                $"/out:{addonCpDllOut}",
                "/entry:_DllMainCRTStartup",
                "/nodefaultlib",
                "/base:0x180000000",
                "/Brepro",
                "/WX"
            ], repoRoot);

            string appDx12Obj = Path.Combine(objDir, "app_win64_dx12.obj");
            runProcess("clang++", [
                "--target=x86_64-pc-windows-msvc",
                "-Oz",
                "-std=c++20",
                "-Werror",
                "-Wall",
                "-Wextra",
                "-fno-exceptions",
                "-fno-rtti",
                "-fno-stack-protector",
                "-mno-stack-arg-probe",
                "-fno-builtin",
                "-c", Path.Combine(guestsDir, "app_win64_dx12.cpp"),
                "-o", appDx12Obj
            ], repoRoot);
            runProcess("lld-link", [
                appDx12Obj,
                kbLib,
                user32Lib,
                ucrtLib,
                dxgiLib,
                d3d12Lib,
                mathLib,
                engineLib,
                $"/out:{appDx12ExeOut}",
                "/subsystem:windows",
                "/entry:WinMainCRTStartup",
                "/nodefaultlib",
                "/base:0x140000000",
                "/Brepro",
                "/WX"
            ], repoRoot);
        }

        /// <summary>Generates a deterministic x64 COFF import library directly via lld-link /def: without extra host SDK tools.</summary>
        /// <param name="defPath">Input module-definition (.def) file path.</param>
        /// <param name="outLibPath">Destination COFF import library (.lib) path.</param>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="runProcess">Process runner callback.</param>
        private static void BuildImportLibFromDef(
            string defPath,
            string outLibPath,
            string repoRoot,
            Action<string, string[], string> runProcess)
        {
            runProcess("lld-link", [
                $"/def:{defPath}",
                $"/out:{outLibPath}",
                "/machine:x64",
                "/Brepro",
                "/WX"
            ], repoRoot);
        }

        /// <summary>Compiles only the seven x86_64 Shippable Base OS SIPs and their required SDK and Base libraries.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="ilcPath">Resolved path to the ilc 11.0.0 compiler executable.</param>
        /// <param name="objDir">Intermediate native object output directory.</param>
        /// <param name="supervisorOutExe">Destination PE32+ path for SUPERVISOR.EXE.</param>
        /// <param name="nvmeOutExe">Destination PE32+ path for NVME.EXE.</param>
        /// <param name="ahciOutExe">Destination PE32+ path for AHCI.EXE.</param>
        /// <param name="fsOutExe">Destination PE32+ path for FS.EXE.</param>
        /// <param name="xhciOutExe">Destination PE32+ path for XHCI.EXE.</param>
        /// <param name="netOutExe">Destination PE32+ path for NET.EXE.</param>
        /// <param name="consoleOutExe">Destination PE32+ path for CONSOLE.EXE.</param>
        /// <param name="noIncremental">True to pass --no-incremental to dotnet build.</param>
        /// <param name="runProcess">Process runner callback.</param>
        /// <param name="baseInternalDllOverride">Optional path to an anchor-injected Basalt.BaseInternal.dll override.</param>
        internal static void BuildBaseSipsOnly(
            string repoRoot,
            string ilcPath,
            string objDir,
            string supervisorOutExe,
            string nvmeOutExe,
            string ahciOutExe,
            string fsOutExe,
            string xhciOutExe,
            string netOutExe,
            string consoleOutExe,
            bool noIncremental,
            Action<string, string[], string> runProcess,
            string? baseInternalDllOverride = null)
        {
            Directory.CreateDirectory(objDir);
            string[] managedProjects =
            [
                Path.Combine(repoRoot, "user", "Sdk", "Interop", "Basalt.ZeroCore.SystemRuntime", "Basalt.ZeroCore.SystemRuntime.csproj"),
                Path.Combine(repoRoot, "user", "Sdk", "Interop", "Basalt.ZeroCore.InteropServices", "Basalt.ZeroCore.InteropServices.csproj"),
                Path.Combine(repoRoot, "user", "Sdk", "Interop", "Basalt.Sip.Heap", "Basalt.Sip.Heap.csproj"),
                Path.Combine(repoRoot, "user", "Sdk", "Runtime", "Basalt.Sip.Runtime", "Basalt.Sip.Runtime.csproj"),
                Path.Combine(repoRoot, "user", "Sdk", "Basalt.Sdk.Abi", "Basalt.Sdk.Abi.csproj"),
                Path.Combine(repoRoot, "user", "Sdk", "Basalt.Sdk", "Basalt.Sdk.csproj"),
                Path.Combine(repoRoot, "user", "Base", "Basalt.ConsoleCore", "Basalt.ConsoleCore.gsproj"),
                Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.Supervisor", "Basalt.Sip.Supervisor.gsproj"),
                Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.NvmeDriver", "Basalt.Sip.NvmeDriver.gsproj"),
                Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.AhciDriver", "Basalt.Sip.AhciDriver.gsproj"),
                Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.Fs", "Basalt.Sip.Fs.gsproj"),
                Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.UsbInput", "Basalt.Sip.UsbInput.gsproj"),
                Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.Network", "Basalt.Sip.Network.gsproj"),
                Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.Console", "Basalt.Sip.Console.gsproj")
            ];
            if (string.IsNullOrEmpty(baseInternalDllOverride))
            {
                BuildDotnetProject(Path.Combine(repoRoot, "user", "Base", "Basalt.BaseInternal", "Basalt.BaseInternal.gsproj"), repoRoot, noIncremental, runProcess);
            }
            foreach (string proj in managedProjects)
            {
                BuildDotnetProject(proj, repoRoot, noIncremental, runProcess);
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

            string sipAbiObj = Path.Combine(objDir, "sip_abi.obj");
            runProcess("clang", ["--target=x86_64-pc-windows-msvc", "-Werror", "-x", "assembler", "-c", Path.Combine(repoRoot, "user", "Sdk", "Arch", "x64", "sip_abi.S"), "-o", sipAbiObj], repoRoot);
            string supHelperObj = Path.Combine(objDir, "supervisor_helper.obj");
            runProcess("clang", ["--target=x86_64-pc-windows-msvc", "-Werror", "-x", "assembler", "-c", Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.Supervisor", "supervisor_helper.S"), "-o", supHelperObj], repoRoot);

            string[] baseInputs = [basaltSdkAbiDll, basaltSdkDll, baseInternalDll];
            string[] consoleInputs = [basaltSdkAbiDll, basaltSdkDll, baseInternalDll, consoleCoreDll];

            string supObj = Path.Combine(objDir, "Basalt.Sip.Supervisor.obj");
            CompileAndLinkSip(repoRoot, ilcPath, Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.Supervisor", "bin", "Release", "net11.0", "Basalt.Sip.Supervisor.dll"), baseInputs, sipHeapDll, sipRuntimeDll, zeroCoreDll, sysRuntimeDll, sysInteropDll, supObj, [supObj, sipAbiObj, supHelperObj], "0x140000000", supervisorOutExe, runProcess);
            string nvmeObj = Path.Combine(objDir, "Basalt.Sip.NvmeDriver.obj");
            CompileAndLinkSip(repoRoot, ilcPath, Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.NvmeDriver", "bin", "Release", "net11.0", "Basalt.Sip.NvmeDriver.dll"), baseInputs, sipHeapDll, sipRuntimeDll, zeroCoreDll, sysRuntimeDll, sysInteropDll, nvmeObj, [nvmeObj, sipAbiObj], "0x140000000", nvmeOutExe, runProcess);
            string ahciObj = Path.Combine(objDir, "Basalt.Sip.AhciDriver.obj");
            CompileAndLinkSip(repoRoot, ilcPath, Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.AhciDriver", "bin", "Release", "net11.0", "Basalt.Sip.AhciDriver.dll"), baseInputs, sipHeapDll, sipRuntimeDll, zeroCoreDll, sysRuntimeDll, sysInteropDll, ahciObj, [ahciObj, sipAbiObj], "0x140000000", ahciOutExe, runProcess);
            string fsObj = Path.Combine(objDir, "Basalt.Sip.Fs.obj");
            CompileAndLinkSip(repoRoot, ilcPath, Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.Fs", "bin", "Release", "net11.0", "Basalt.Sip.Fs.dll"), baseInputs, sipHeapDll, sipRuntimeDll, zeroCoreDll, sysRuntimeDll, sysInteropDll, fsObj, [fsObj, sipAbiObj], "0x140000000", fsOutExe, runProcess);
            string xhciObj = Path.Combine(objDir, "Basalt.Sip.UsbInput.obj");
            CompileAndLinkSip(repoRoot, ilcPath, Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.UsbInput", "bin", "Release", "net11.0", "Basalt.Sip.UsbInput.dll"), baseInputs, sipHeapDll, sipRuntimeDll, zeroCoreDll, sysRuntimeDll, sysInteropDll, xhciObj, [xhciObj, sipAbiObj], "0x140000000", xhciOutExe, runProcess);
            string netObj = Path.Combine(objDir, "Basalt.Sip.Network.obj");
            CompileAndLinkSip(repoRoot, ilcPath, Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.Network", "bin", "Release", "net11.0", "Basalt.Sip.Network.dll"), baseInputs, sipHeapDll, sipRuntimeDll, zeroCoreDll, sysRuntimeDll, sysInteropDll, netObj, [netObj, sipAbiObj], "0x140000000", netOutExe, runProcess);
            string consoleObj = Path.Combine(objDir, "Basalt.Sip.Console.obj");
            CompileAndLinkSip(repoRoot, ilcPath, Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.Console", "bin", "Release", "net11.0", "Basalt.Sip.Console.dll"), consoleInputs, sipHeapDll, sipRuntimeDll, zeroCoreDll, sysRuntimeDll, sysInteropDll, consoleObj, [consoleObj, sipAbiObj], "0x140000000", consoleOutExe, runProcess);
        }

        /// <summary>Invokes dotnet build in Release mode for one managed or G# SIP project.</summary>
        /// <param name="projectPath">Full path to the .csproj or .gsproj file.</param>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="noIncremental">True to force a non-incremental rebuild.</param>
        /// <param name="runProcess">Process runner callback.</param>
        private static void BuildDotnetProject(
            string projectPath,
            string repoRoot,
            bool noIncremental,
            Action<string, string[], string> runProcess)
        {
            string[] args = noIncremental
                ? ["build", projectPath, "-c", "Release", "--no-incremental", "-warnaserror", "-nologo"]
                : ["build", projectPath, "-c", "Release", "-warnaserror", "-nologo"];
            runProcess("dotnet", args, repoRoot);
        }

        /// <summary>Compiles one G# SIP assembly via ilc 11.0.0 and links it into a deterministic W^X PE32+ executable at <paramref name="imageBaseHex"/>.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="ilcPath">Resolved ilc executable path.</param>
        /// <param name="sipDll">Compiled G# SIP assembly path.</param>
        /// <param name="extraInputDlls">Additional shared managed library assemblies compiled directly into the native object.</param>
        /// <param name="sipHeapDll">Path to Basalt.Sip.Heap.dll managed release bridge.</param>
        /// <param name="sipRuntimeDll">Path to Basalt.Sip.Runtime.dll Ring-3 allocator and dispatch runtime.</param>
        /// <param name="zeroCoreDll">Path to Basalt.ZeroCore.dll.</param>
        /// <param name="sysRuntimeDll">Path to System.Runtime type-forwarder facade.</param>
        /// <param name="sysInteropDll">Path to System.Runtime.InteropServices type-forwarder facade.</param>
        /// <param name="outObj">Destination COFF object file path.</param>
        /// <param name="linkObjects">Ordered COFF object files passed to lld-link.</param>
        /// <param name="imageBaseHex">Preferred 64-bit PE32+ base address string passed to /base:.</param>
        /// <param name="outExe">Destination PE32+ executable path.</param>
        /// <param name="runProcess">Process runner callback.</param>
        private static void CompileAndLinkSip(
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
            string imageBaseHex,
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
            ilcArgs[idx++] = "--targetarch:x64";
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

            string[] linkArgs = new string[linkObjects.Length + 7];
            for (int i = 0; i < linkObjects.Length; i++)
            {
                linkArgs[i] = linkObjects[i];
            }
            linkArgs[linkObjects.Length + 0] = $"/out:{outExe}";
            linkArgs[linkObjects.Length + 1] = "/subsystem:efi_application";
            linkArgs[linkObjects.Length + 2] = "/entry:SipStart";
            linkArgs[linkObjects.Length + 3] = "/nodefaultlib";
            linkArgs[linkObjects.Length + 4] = $"/base:{imageBaseHex}";
            linkArgs[linkObjects.Length + 5] = "/Brepro";
            linkArgs[linkObjects.Length + 6] = "/WX";

            runProcess("lld-link", linkArgs, repoRoot);
            AuthenticodePeSigner.SignPeFileInPlace(outExe);
        }
    }
}
