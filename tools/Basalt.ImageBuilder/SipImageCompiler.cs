using System;
using System.IO;

namespace Basalt.ImageBuilder
{
    /// <summary>Compiles Ring-3 G# NativeAOT SIP projects and ELF64/PE32+ verification guest binaries deterministically.</summary>
    internal static class SipImageCompiler
    {
        /// <summary>Builds ZeroCore facades, SIP runtime, Base and verification SIPs, SDK samples, and ELF64/PE32+ verification guests.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="ilcPath">Resolved path to the ilc 11.0.0 compiler executable.</param>
        /// <param name="objDir">Intermediate native object output directory.</param>
        /// <param name="supervisorOutExe">Destination PE32+ path for SUPERVISOR.EXE.</param>
        /// <param name="ringBenchOutExe">Destination PE32+ path for RINGBENCH.EXE.</param>
        /// <param name="picoTrapOutExe">Destination PE32+ path for PICOTRAP.EXE.</param>
        /// <param name="nvmeOutExe">Destination PE32+ path for NVME.EXE.</param>
        /// <param name="ahciOutExe">Destination PE32+ path for AHCI.EXE.</param>
        /// <param name="fsOutExe">Destination PE32+ path for FS.EXE.</param>
        /// <param name="consoleOutExe">Destination PE32+ path for CONSOLE.EXE.</param>
        /// <param name="sysQualOutExe">Destination PE32+ path for SYSQUAL.EXE.</param>
        /// <param name="abiFuzzOutExe">Destination PE32+ path for ABIFUZZ.EXE.</param>
        /// <param name="chaosOutExe">Destination PE32+ path for CHAOS.EXE.</param>
        /// <param name="abiClientOutExe">Destination PE32+ path for ABICLIENT current build verification.</param>
        /// <param name="kernChkOutExe">Destination PE32+ path for KERNCHK.EXE.</param>
        /// <param name="xhciOutExe">Destination PE32+ path for XHCI.EXE.</param>
        /// <param name="netOutExe">Destination PE32+ path for NET.EXE.</param>
        /// <param name="kvStoreOutExe">Destination PE32+ path for packaged x64 KVSTORE.EXE.</param>
        /// <param name="guestElfOut">Destination static ELF64 path for GUESTELF.ELF.</param>
        /// <param name="guestPeOut">Destination PE32+ path for GUESTPE.EXE.</param>
        /// <param name="noIncremental">True to pass --no-incremental to dotnet build.</param>
        /// <param name="runProcess">Process runner callback.</param>
        /// <param name="baseInternalDllOverride">Optional path to an anchor-injected Basalt.BaseInternal.dll override.</param>
        internal static void BuildAllSips(
            string repoRoot,
            string ilcPath,
            string objDir,
            string supervisorOutExe,
            string ringBenchOutExe,
            string picoTrapOutExe,
            string nvmeOutExe,
            string ahciOutExe,
            string fsOutExe,
            string consoleOutExe,
            string sysQualOutExe,
            string abiFuzzOutExe,
            string chaosOutExe,
            string abiClientOutExe,
            string kernChkOutExe,
            string xhciOutExe,
            string netOutExe,
            string kvStoreOutExe,
            string guestElfOut,
            string guestPeOut,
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
            string picoTrapProj = Path.Combine(repoRoot, "user", "Verify", "Basalt.Verify.PicoTrapHost", "Basalt.Verify.PicoTrapHost.gsproj");
            string kvStoreProj = Path.Combine(repoRoot, "user", "Verify", "Basalt.Verify.PkgFixture", "Basalt.Verify.PkgFixture.gsproj");
            string benchProj = Path.Combine(repoRoot, "user", "Verify", "Basalt.Sip.RingBench", "Basalt.Sip.RingBench.gsproj");
            string abiFuzzProj = Path.Combine(repoRoot, "user", "Verify", "Basalt.Sip.AbiFuzzer", "Basalt.Sip.AbiFuzzer.gsproj");
            string chaosProj = Path.Combine(repoRoot, "user", "Verify", "Basalt.Sip.ChaosInspector", "Basalt.Sip.ChaosInspector.gsproj");
            string abiClientProj = Path.Combine(repoRoot, "user", "Verify", "Basalt.Sip.AbiClient", "Basalt.Sip.AbiClient.gsproj");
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
            BuildDotnetProject(picoTrapProj, repoRoot, noIncremental, runProcess);
            BuildDotnetProject(kvStoreProj, repoRoot, noIncremental, runProcess);
            BuildDotnetProject(benchProj, repoRoot, noIncremental, runProcess);
            BuildDotnetProject(abiFuzzProj, repoRoot, noIncremental, runProcess);
            BuildDotnetProject(chaosProj, repoRoot, noIncremental, runProcess);
            BuildDotnetProject(abiClientProj, repoRoot, noIncremental, runProcess);
            BuildDotnetProject(kernChkProj, repoRoot, noIncremental, runProcess);
            BuildDotnetProject(sysQualProj, repoRoot, noIncremental, runProcess);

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

            string picoTrapHostAsm = Path.Combine(repoRoot, "user", "Verify", "Basalt.Verify.PicoTrapHost", "pico_trap_host.S");
            string picoTrapHostObj = Path.Combine(objDir, "pico_trap_host.obj");
            runProcess("clang", [
                "--target=x86_64-pc-windows-msvc",
                "-Werror",
                "-x", "assembler",
                "-c", picoTrapHostAsm,
                "-o", picoTrapHostObj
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

            string abiClientAsm = Path.Combine(repoRoot, "user", "Verify", "Basalt.Sip.AbiClient", "abiclient_helper.S");
            string abiClientHelperObj = Path.Combine(objDir, "abiclient_helper.obj");
            runProcess("clang", [
                "--target=x86_64-pc-windows-msvc",
                "-Werror",
                "-x", "assembler",
                "-c", abiClientAsm,
                "-o", abiClientHelperObj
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
                [supObj, sipAbiObj],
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

            string picoTrapDll = Path.Combine(repoRoot, "user", "Verify", "Basalt.Verify.PicoTrapHost", "bin", "Release", "net11.0", "Basalt.Verify.PicoTrapHost.dll");
            string picoTrapIlcObj = Path.Combine(objDir, "Basalt.Verify.PicoTrapHost.obj");
            CompileAndLinkSip(
                repoRoot,
                ilcPath,
                picoTrapDll,
                sdkInputs,
                sipHeapDll,
                sipRuntimeDll,
                zeroCoreDll,
                sysRuntimeDll,
                sysInteropDll,
                picoTrapIlcObj,
                [picoTrapIlcObj, sipAbiObj, picoTrapHostObj],
                "0x7000000000",
                picoTrapOutExe,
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

            BuildGuestBinaries(repoRoot, objDir, guestElfOut, guestPeOut, runProcess);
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

        /// <summary>Assembles and links unmodified static Linux ELF64 and Windows PE32+ foreign-ABI guest test binaries.</summary>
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

            string[] baseInputs = [basaltSdkAbiDll, basaltSdkDll, baseInternalDll];
            string[] consoleInputs = [basaltSdkAbiDll, basaltSdkDll, baseInternalDll, consoleCoreDll];

            string supObj = Path.Combine(objDir, "Basalt.Sip.Supervisor.obj");
            CompileAndLinkSip(repoRoot, ilcPath, Path.Combine(repoRoot, "user", "Base", "Basalt.Sip.Supervisor", "bin", "Release", "net11.0", "Basalt.Sip.Supervisor.dll"), baseInputs, sipHeapDll, sipRuntimeDll, zeroCoreDll, sysRuntimeDll, sysInteropDll, supObj, [supObj, sipAbiObj], "0x140000000", supervisorOutExe, runProcess);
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
