using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Xml.Linq;

namespace Basalt.Sdk.Cli
{
    /// <summary>Builds managed C#, F#, or G# projects declared in `basalt.pkg.json` into deterministic NativeAOT PE32+ binaries (`x64` and/or `arm64`).</summary>
    internal static class NativeSipBuilder
    {
        /// <summary>Builds all components of <paramref name="cfg"/> into <paramref name="outDir"/> for the requested target architecture (`x64`, `arm64`, or `both`).</summary>
        /// <param name="projectDir">Directory containing `basalt.pkg.json`.</param>
        /// <param name="cfg">Loaded package manifest configuration.</param>
        /// <param name="sdkRoot">Absolute Basalt SDK repository root.</param>
        /// <param name="arch">Target architecture (`x64`, `arm64`, or `both`).</param>
        /// <param name="outDir">Destination staging directory receiving `bin/x64/` and/or `bin/arm64/` executables.</param>
        internal static void BuildPackage(string projectDir, PackageManifestConfig cfg, string sdkRoot, string arch, string outDir)
        {
            bool buildX64 = arch == "x64" || arch == "both";
            bool buildArm64 = arch == "arm64" || arch == "both";
            if (!buildX64 && !buildArm64)
            {
                throw new InvalidOperationException($"Unsupported architecture '{arch}' (expected x64, arm64, or both)");
            }

            string ilcPath = ResolveIlcPath();
            string objDir = Path.Combine(outDir, "obj");
            Directory.CreateDirectory(objDir);

            EnsureSdkPrerequisitesBuilt(sdkRoot);

            string zeroCoreDll = Path.Combine(sdkRoot, "src", "Basalt.ZeroCore", "bin", "Release", "net11.0", "Basalt.ZeroCore.dll");
            string sysRuntimeDll = Path.Combine(sdkRoot, "user", "Sdk", "Interop", "Basalt.ZeroCore.SystemRuntime", "bin", "Release", "net11.0", "System.Runtime.dll");
            string sysInteropDll = Path.Combine(sdkRoot, "user", "Sdk", "Interop", "Basalt.ZeroCore.InteropServices", "bin", "Release", "net11.0", "System.Runtime.InteropServices.dll");
            string sipHeapDll = Path.Combine(sdkRoot, "user", "Sdk", "Interop", "Basalt.Sip.Heap", "bin", "Release", "net11.0", "Basalt.Sip.Heap.dll");
            string sipRuntimeDll = Path.Combine(sdkRoot, "user", "Sdk", "Runtime", "Basalt.Sip.Runtime", "bin", "Release", "net11.0", "Basalt.Sip.Runtime.dll");
            string sdkAbiDll = Path.Combine(sdkRoot, "user", "Sdk", "Basalt.Sdk.Abi", "bin", "Release", "net11.0", "Basalt.Sdk.Abi.dll");
            string sdkDll = Path.Combine(sdkRoot, "user", "Sdk", "Basalt.Sdk", "bin", "Release", "net11.0", "Basalt.Sdk.dll");
            string desktopSdkDll = Path.Combine(sdkRoot, "user", "Packages", "Basalt.Desktop.Sdk", "bin", "Release", "net11.0", "Basalt.Desktop.Sdk.dll");

            string sipAbiX64Obj = Path.Combine(objDir, "sip_abi_x64.obj");
            string sipAbiArm64Obj = Path.Combine(objDir, "sip_abi_arm64.obj");
            if (buildX64)
            {
                AssembleSipAbi(sdkRoot, isArm64: false, sipAbiX64Obj);
            }
            if (buildArm64)
            {
                AssembleSipAbi(sdkRoot, isArm64: true, sipAbiArm64Obj);
            }

            List<(string projRel, string exeName)> targets = new List<(string, string)>();
            if (cfg.Kind == "bundle")
            {
                foreach (PackageComponentConfig comp in cfg.Components)
                {
                    targets.Add((comp.Project, comp.OutputExe));
                }
            }
            else
            {
                targets.Add((cfg.Project, cfg.OutputExe));
            }

            foreach ((string projRel, string exeName) in targets)
            {
                string projPath = Path.GetFullPath(Path.Combine(projectDir, projRel));
                if (!File.Exists(projPath))
                {
                    throw new FileNotFoundException($"Missing component project file: {projPath}");
                }
                RunProcess("dotnet", ["build", projPath, "-c", "Release", "-warnaserror", "-nologo"], projectDir);

                string asmName = ResolveAssemblyName(projPath);
                string projDir = Path.GetDirectoryName(projPath) ?? projectDir;
                string dllPath = Path.Combine(projDir, "bin", "Release", "net11.0", asmName + ".dll");
                if (!File.Exists(dllPath))
                {
                    throw new FileNotFoundException($"Compiled assembly not found: {dllPath}");
                }

                List<string> extraDlls = new List<string> { sdkAbiDll, sdkDll };
                if (File.Exists(desktopSdkDll))
                {
                    extraDlls.Add(desktopSdkDll);
                }

                if (buildX64)
                {
                    string outX64Dir = Path.Combine(outDir, "bin", "x64");
                    Directory.CreateDirectory(outX64Dir);
                    string outObj = Path.Combine(objDir, asmName + ".x64.obj");
                    string outExe = Path.Combine(outX64Dir, exeName);
                    CompileAndLinkZeroGc(
                        ilcPath,
                        isArm64: false,
                        dllPath,
                        extraDlls,
                        sipHeapDll,
                        sipRuntimeDll,
                        zeroCoreDll,
                        sysRuntimeDll,
                        sysInteropDll,
                        outObj,
                        sipAbiX64Obj,
                        outExe,
                        projectDir);
                }

                if (buildArm64)
                {
                    string outArm64Dir = Path.Combine(outDir, "bin", "arm64");
                    Directory.CreateDirectory(outArm64Dir);
                    string outObj = Path.Combine(objDir, asmName + ".arm64.obj");
                    string outExe = Path.Combine(outArm64Dir, exeName);
                    CompileAndLinkZeroGc(
                        ilcPath,
                        isArm64: true,
                        dllPath,
                        extraDlls,
                        sipHeapDll,
                        sipRuntimeDll,
                        zeroCoreDll,
                        sysRuntimeDll,
                        sysInteropDll,
                        outObj,
                        sipAbiArm64Obj,
                        outExe,
                        projectDir);
                }
            }
        }

        /// <summary>Ensures core `Basalt.ZeroCore`, runtime, and SDK assemblies are built before linking an external package.</summary>
        /// <param name="sdkRoot">Basalt SDK repository root.</param>
        private static void EnsureSdkPrerequisitesBuilt(string sdkRoot)
        {
            string[] prereqs =
            [
                Path.Combine(sdkRoot, "user", "Sdk", "Interop", "Basalt.ZeroCore.SystemRuntime", "Basalt.ZeroCore.SystemRuntime.csproj"),
                Path.Combine(sdkRoot, "user", "Sdk", "Interop", "Basalt.ZeroCore.InteropServices", "Basalt.ZeroCore.InteropServices.csproj"),
                Path.Combine(sdkRoot, "user", "Sdk", "Interop", "Basalt.Sip.Heap", "Basalt.Sip.Heap.csproj"),
                Path.Combine(sdkRoot, "user", "Sdk", "Runtime", "Basalt.Sip.Runtime", "Basalt.Sip.Runtime.csproj"),
                Path.Combine(sdkRoot, "user", "Sdk", "Basalt.Sdk.Abi", "Basalt.Sdk.Abi.csproj"),
                Path.Combine(sdkRoot, "user", "Sdk", "Basalt.Sdk", "Basalt.Sdk.csproj")
            ];
            foreach (string proj in prereqs)
            {
                RunProcess("dotnet", ["build", proj, "-c", "Release", "-warnaserror", "-nologo"], sdkRoot);
            }
        }

        /// <summary>Assembles `user/Sdk/Arch/{x64,arm64}/sip_abi.S` with `clang -Werror`.</summary>
        /// <param name="sdkRoot">Basalt SDK repository root.</param>
        /// <param name="isArm64">True for ARM64, false for x64.</param>
        /// <param name="outObj">Destination COFF object file path.</param>
        private static void AssembleSipAbi(string sdkRoot, bool isArm64, string outObj)
        {
            string archDir = isArm64 ? "arm64" : "x64";
            string targetTriple = isArm64 ? "aarch64-pc-windows-msvc" : "x86_64-pc-windows-msvc";
            string asmPath = Path.Combine(sdkRoot, "user", "Sdk", "Arch", archDir, "sip_abi.S");
            RunProcess("clang", ["--target=" + targetTriple, "-Werror", "-x", "assembler", "-c", asmPath, "-o", outObj], sdkRoot);
        }

        /// <summary>Runs `ilc 11.0.0 --systemmodule:Basalt.ZeroCore` and deterministic `lld-link /Brepro /WX` for one Ring-3 SIP binary.</summary>
        /// <param name="ilcPath">Path to `ilc` executable.</param>
        /// <param name="isArm64">True for ARM64, false for x64.</param>
        /// <param name="sipDll">Target package DLL path.</param>
        /// <param name="extraDlls">Public SDK DLL paths.</param>
        /// <param name="sipHeapDll">Path to `Basalt.Sip.Heap.dll`.</param>
        /// <param name="sipRuntimeDll">Path to `Basalt.Sip.Runtime.dll`.</param>
        /// <param name="zeroCoreDll">Path to `Basalt.ZeroCore.dll`.</param>
        /// <param name="sysRuntimeDll">Path to `System.Runtime.dll` facade.</param>
        /// <param name="sysInteropDll">Path to `System.Runtime.InteropServices.dll` facade.</param>
        /// <param name="outObj">Destination native object path.</param>
        /// <param name="sipAbiObj">Compiled `sip_abi` trampoline object path.</param>
        /// <param name="outExe">Destination PE32+ executable path.</param>
        /// <param name="workDir">Working directory for spawned tools.</param>
        private static void CompileAndLinkZeroGc(
            string ilcPath,
            bool isArm64,
            string sipDll,
            List<string> extraDlls,
            string sipHeapDll,
            string sipRuntimeDll,
            string zeroCoreDll,
            string sysRuntimeDll,
            string sysInteropDll,
            string outObj,
            string sipAbiObj,
            string outExe,
            string workDir)
        {
            List<string> ilcArgs = new List<string>
            {
                sipDll,
                sipHeapDll,
                sipRuntimeDll
            };
            ilcArgs.AddRange(extraDlls);
            ilcArgs.AddRange(
            [
                "-r", zeroCoreDll,
                "-r", sysRuntimeDll,
                "-r", sysInteropDll,
                "--systemmodule:Basalt.ZeroCore",
                "--targetos:windows",
                isArm64 ? "--targetarch:arm64" : "--targetarch:x64",
                isArm64 ? "--instruction-set:base" : "--instruction-set:base,-optimistic",
                "--directpinvoke:sip_abi",
                "--export-unmanaged-entrypoints",
                "--reflectiondata:none",
                "--stacktracedata:none",
                "--noinlinetls",
                "--noscan",
                "--nativelib",
                "-O",
                "-o", outObj
            ]);
            RunProcess(ilcPath, ilcArgs.ToArray(), workDir);

            string[] linkArgs =
            [
                outObj,
                sipAbiObj,
                "/out:" + outExe,
                "/subsystem:efi_application",
                "/entry:SipStart",
                "/nodefaultlib",
                "/base:0x140000000",
                "/Brepro",
                "/WX"
            ];
            RunProcess("lld-link", linkArgs, workDir);
        }

        /// <summary>Resolves the assembly output name from an MSBuild project file.</summary>
        /// <param name="projPath">Absolute `.csproj`, `.fsproj`, or `.gsproj` path.</param>
        /// <returns>Assembly name without `.dll` extension.</returns>
        internal static string ResolveAssemblyName(string projPath)
        {
            try
            {
                XDocument doc = XDocument.Load(projPath);
                foreach (XElement el in doc.Descendants("AssemblyName"))
                {
                    if (!string.IsNullOrWhiteSpace(el.Value))
                    {
                        return el.Value.Trim();
                    }
                }
            }
            catch
            {
            }
            return Path.GetFileNameWithoutExtension(projPath);
        }

        /// <summary>Locates the pinned `ilc` 11.0.0 compiler executable from the local NuGet package cache.</summary>
        /// <returns>Absolute path to `ilc`.</returns>
        internal static string ResolveIlcPath()
        {
            string overridePath = Environment.GetEnvironmentVariable("BASALT_ILC_PATH");
            if (!string.IsNullOrEmpty(overridePath) && File.Exists(overridePath))
            {
                return overridePath;
            }
            string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            string[] candidates =
            [
                Path.Combine(home, ".nuget", "packages", "runtime.linux-x64.microsoft.dotnet.ilcompiler", "11.0.0", "tools", "ilc"),
                Path.Combine(home, ".nuget", "packages", "runtime.win-x64.microsoft.dotnet.ilcompiler", "11.0.0", "tools", "ilc.exe")
            ];
            foreach (string c in candidates)
            {
                if (File.Exists(c))
                {
                    return c;
                }
            }
            throw new FileNotFoundException("Pinned ilc 11.0.0 compiler not found in NuGet cache (run dotnet restore build/Basalt.Toolchain.csproj)");
        }

        /// <summary>Executes an external build tool and throws if it exits with a non-zero status code.</summary>
        /// <param name="fileName">Executable name or absolute path.</param>
        /// <param name="args">Command-line arguments.</param>
        /// <param name="workDir">Working directory.</param>
        internal static void RunProcess(string fileName, string[] args, string workDir)
        {
            var psi = new ProcessStartInfo(fileName)
            {
                WorkingDirectory = workDir,
                UseShellExecute = false
            };
            foreach (string a in args)
            {
                psi.ArgumentList.Add(a);
            }
            using Process proc = Process.Start(psi);
            if (proc == null)
            {
                throw new InvalidOperationException($"Failed to start process: {fileName}");
            }
            proc.WaitForExit();
            if (proc.ExitCode != 0)
            {
                throw new InvalidOperationException($"{fileName} exited with code {proc.ExitCode}");
            }
        }
    }
}
