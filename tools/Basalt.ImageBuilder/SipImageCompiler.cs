using System;
using System.IO;

namespace Basalt.ImageBuilder
{
    /// <summary>Compiles Ring-3 G# NativeAOT SIP projects (Supervisor and RingBench) into standalone /Brepro PE32+ binaries.</summary>
    internal static class SipImageCompiler
    {
        /// <summary>Builds the ZeroCore System.Runtime facades and compiles SUPERVISOR.EXE and RINGBENCH.EXE via ilc 11.0.0 and lld-link.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="ilcPath">Resolved path to the ilc 11.0.0 compiler executable.</param>
        /// <param name="objDir">Intermediate native object output directory.</param>
        /// <param name="supervisorOutExe">Destination PE32+ path for SUPERVISOR.EXE.</param>
        /// <param name="ringBenchOutExe">Destination PE32+ path for RINGBENCH.EXE.</param>
        /// <param name="noIncremental">True to pass --no-incremental to dotnet build.</param>
        /// <param name="runProcess">Process runner callback.</param>
        internal static void BuildAllSips(
            string repoRoot,
            string ilcPath,
            string objDir,
            string supervisorOutExe,
            string ringBenchOutExe,
            bool noIncremental,
            Action<string, string[], string> runProcess)
        {
            string sysRuntimeProj = Path.Combine(repoRoot, "user", "Interop", "Basalt.ZeroCore.SystemRuntime", "Basalt.ZeroCore.SystemRuntime.csproj");
            string sysInteropProj = Path.Combine(repoRoot, "user", "Interop", "Basalt.ZeroCore.InteropServices", "Basalt.ZeroCore.InteropServices.csproj");
            string supProj = Path.Combine(repoRoot, "user", "Basalt.Sip.Supervisor", "Basalt.Sip.Supervisor.gsproj");
            string benchProj = Path.Combine(repoRoot, "user", "Basalt.Sip.RingBench", "Basalt.Sip.RingBench.gsproj");

            BuildDotnetProject(sysRuntimeProj, repoRoot, noIncremental, runProcess);
            BuildDotnetProject(sysInteropProj, repoRoot, noIncremental, runProcess);
            BuildDotnetProject(supProj, repoRoot, noIncremental, runProcess);
            BuildDotnetProject(benchProj, repoRoot, noIncremental, runProcess);

            string zeroCoreDll = Path.Combine(repoRoot, "src", "Basalt.ZeroCore", "bin", "Release", "net11.0", "Basalt.ZeroCore.dll");
            string sysRuntimeDll = Path.Combine(repoRoot, "user", "Interop", "Basalt.ZeroCore.SystemRuntime", "bin", "Release", "net11.0", "System.Runtime.dll");
            string sysInteropDll = Path.Combine(repoRoot, "user", "Interop", "Basalt.ZeroCore.InteropServices", "bin", "Release", "net11.0", "System.Runtime.InteropServices.dll");

            string sipAbiAsm = Path.Combine(repoRoot, "user", "Common", "sip_abi.S");
            string sipAbiObj = Path.Combine(objDir, "sip_abi.obj");
            runProcess("clang", [
                "--target=x86_64-pc-windows-msvc",
                "-Werror",
                "-x", "assembler",
                "-c", sipAbiAsm,
                "-o", sipAbiObj
            ], repoRoot);

            string benchWorkerAsm = Path.Combine(repoRoot, "user", "Basalt.Sip.RingBench", "ringbench_worker.S");
            string benchWorkerObj = Path.Combine(objDir, "ringbench_worker.obj");
            runProcess("clang", [
                "--target=x86_64-pc-windows-msvc",
                "-Werror",
                "-x", "assembler",
                "-c", benchWorkerAsm,
                "-o", benchWorkerObj
            ], repoRoot);

            string supDll = Path.Combine(repoRoot, "user", "Basalt.Sip.Supervisor", "bin", "Release", "net11.0", "Basalt.Sip.Supervisor.dll");
            string supObj = Path.Combine(objDir, "Basalt.Sip.Supervisor.obj");
            CompileAndLinkSip(
                repoRoot,
                ilcPath,
                supDll,
                zeroCoreDll,
                sysRuntimeDll,
                sysInteropDll,
                supObj,
                [supObj, sipAbiObj],
                supervisorOutExe,
                runProcess);

            string benchDll = Path.Combine(repoRoot, "user", "Basalt.Sip.RingBench", "bin", "Release", "net11.0", "Basalt.Sip.RingBench.dll");
            string benchObj = Path.Combine(objDir, "Basalt.Sip.RingBench.obj");
            CompileAndLinkSip(
                repoRoot,
                ilcPath,
                benchDll,
                zeroCoreDll,
                sysRuntimeDll,
                sysInteropDll,
                benchObj,
                [benchObj, sipAbiObj, benchWorkerObj],
                ringBenchOutExe,
                runProcess);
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

        /// <summary>Compiles one G# SIP assembly via ilc 11.0.0 and links it into a deterministic W^X PE32+ executable at 0x140000000.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="ilcPath">Resolved ilc executable path.</param>
        /// <param name="sipDll">Compiled G# SIP assembly path.</param>
        /// <param name="zeroCoreDll">Path to Basalt.ZeroCore.dll.</param>
        /// <param name="sysRuntimeDll">Path to System.Runtime type-forwarder facade.</param>
        /// <param name="sysInteropDll">Path to System.Runtime.InteropServices type-forwarder facade.</param>
        /// <param name="outObj">Destination COFF object file path.</param>
        /// <param name="linkObjects">Ordered COFF object files passed to lld-link.</param>
        /// <param name="outExe">Destination PE32+ executable path.</param>
        /// <param name="runProcess">Process runner callback.</param>
        private static void CompileAndLinkSip(
            string repoRoot,
            string ilcPath,
            string sipDll,
            string zeroCoreDll,
            string sysRuntimeDll,
            string sysInteropDll,
            string outObj,
            string[] linkObjects,
            string outExe,
            Action<string, string[], string> runProcess)
        {
            runProcess(ilcPath, [
                sipDll,
                "-r", zeroCoreDll,
                "-r", sysRuntimeDll,
                "-r", sysInteropDll,
                "--systemmodule:Basalt.ZeroCore",
                "--targetos:windows",
                "--targetarch:x64",
                "--instruction-set:x86-64-v3",
                "--directpinvoke:sip_abi",
                "--export-unmanaged-entrypoints",
                "--reflectiondata:none",
                "--stacktracedata:none",
                "--noinlinetls",
                "--noscan",
                "--nativelib",
                "-O",
                "-o", outObj
            ], repoRoot);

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
            linkArgs[linkObjects.Length + 4] = "/base:0x140000000";
            linkArgs[linkObjects.Length + 5] = "/Brepro";
            linkArgs[linkObjects.Length + 6] = "/WX";

            runProcess("lld-link", linkArgs, repoRoot);
        }
    }
}
