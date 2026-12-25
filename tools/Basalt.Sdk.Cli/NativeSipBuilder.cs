using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Xml.Linq;

namespace Basalt.Sdk.Cli
{
    /// <summary>Builds managed C#, F#, or G# projects declared in `basalt.pkg.json` into deterministic NativeAOT PE32+ binaries (`x64` and/or `arm64`).</summary>
    internal static class NativeSipBuilder
    {
        /// <summary>Pinned .NET 11 NativeAOT compiler and runtime pack NuGet version.</summary>
        private const string PinnedNativeAotVersion = "11.0.0";

        /// <summary>Resolved Ring-3 managed runtime DLLs and precompiled COFF trampoline/PAL objects used by `ilc` and `lld-link`.</summary>
        private readonly struct SdkSubstrate
        {
            /// <summary>Path to `Basalt.ZeroCore.dll`.</summary>
            internal readonly string ZeroCoreDll;

            /// <summary>Path to the ZeroCore `System.Runtime.dll` facade.</summary>
            internal readonly string SysRuntimeDll;

            /// <summary>Path to the ZeroCore `System.Runtime.InteropServices.dll` facade.</summary>
            internal readonly string SysInteropDll;

            /// <summary>Path to `Basalt.Sip.Heap.dll`.</summary>
            internal readonly string SipHeapDll;

            /// <summary>Path to `Basalt.Sip.Runtime.dll`.</summary>
            internal readonly string SipRuntimeDll;

            /// <summary>Path to fallback `Basalt.Sdk.Abi.dll`.</summary>
            internal readonly string SdkAbiDll;

            /// <summary>Path to fallback `Basalt.Sdk.dll`.</summary>
            internal readonly string SdkDll;

            /// <summary>Path to x64 `sip_abi` COFF object, or empty when unused.</summary>
            internal readonly string SipAbiX64Obj;

            /// <summary>Path to ARM64 `sip_abi` COFF object, or empty when unused.</summary>
            internal readonly string SipAbiArm64Obj;

            /// <summary>Paths to x64 Full-BCL PAL COFF objects, or null when unused.</summary>
            internal readonly string[] PalX64Objs;

            /// <summary>Paths to ARM64 Full-BCL PAL COFF objects, or null when unused.</summary>
            internal readonly string[] PalArm64Objs;

            /// <summary>Initializes a resolved Ring-3 compilation substrate descriptor.</summary>
            /// <param name="zeroCoreDll">Path to `Basalt.ZeroCore.dll`.</param>
            /// <param name="sysRuntimeDll">Path to ZeroCore `System.Runtime.dll`.</param>
            /// <param name="sysInteropDll">Path to ZeroCore `System.Runtime.InteropServices.dll`.</param>
            /// <param name="sipHeapDll">Path to `Basalt.Sip.Heap.dll`.</param>
            /// <param name="sipRuntimeDll">Path to `Basalt.Sip.Runtime.dll`.</param>
            /// <param name="sdkAbiDll">Path to `Basalt.Sdk.Abi.dll`.</param>
            /// <param name="sdkDll">Path to `Basalt.Sdk.dll`.</param>
            /// <param name="sipAbiX64Obj">Path to x64 `sip_abi` COFF object.</param>
            /// <param name="sipAbiArm64Obj">Path to ARM64 `sip_abi` COFF object.</param>
            /// <param name="palX64Objs">Paths to x64 PAL COFF objects.</param>
            /// <param name="palArm64Objs">Paths to ARM64 PAL COFF objects.</param>
            internal SdkSubstrate(
                string zeroCoreDll,
                string sysRuntimeDll,
                string sysInteropDll,
                string sipHeapDll,
                string sipRuntimeDll,
                string sdkAbiDll,
                string sdkDll,
                string sipAbiX64Obj,
                string sipAbiArm64Obj,
                string[] palX64Objs,
                string[] palArm64Objs)
            {
                ZeroCoreDll = zeroCoreDll;
                SysRuntimeDll = sysRuntimeDll;
                SysInteropDll = sysInteropDll;
                SipHeapDll = sipHeapDll;
                SipRuntimeDll = sipRuntimeDll;
                SdkAbiDll = sdkAbiDll;
                SdkDll = sdkDll;
                SipAbiX64Obj = sipAbiX64Obj;
                SipAbiArm64Obj = sipAbiArm64Obj;
                PalX64Objs = palX64Objs;
                PalArm64Objs = palArm64Objs;
            }
        }

        /// <summary>Returns the semantic package version of this `Basalt.Sdk.Cli` tool assembly.</summary>
        /// <returns>Normalized semantic version string without build metadata suffix.</returns>
        internal static string GetToolVersion()
        {
            AssemblyInformationalVersionAttribute attr = typeof(NativeSipBuilder).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>();
            if (attr != null && !string.IsNullOrWhiteSpace(attr.InformationalVersion))
            {
                string raw = attr.InformationalVersion.Trim();
                int plus = raw.IndexOf('+', StringComparison.Ordinal);
                return plus > 0 ? raw.Substring(0, plus) : raw;
            }
            Version ver = typeof(NativeSipBuilder).Assembly.GetName().Version;
            return ver != null ? $"{ver.Major}.{ver.Minor}.{Math.Max(0, ver.Build)}" : "0.1.0-dev";
        }

        /// <summary>Returns true when <paramref name="sdkRoot"/> points to a Base OS repository checkout containing `user/Sdk/Basalt.Sdk/Basalt.Sdk.csproj`.</summary>
        /// <param name="sdkRoot">Candidate repository root directory.</param>
        /// <returns>True when the full Base OS SDK source tree is present.</returns>
        internal static bool IsSourceTreeSdkRoot(string sdkRoot)
            => !string.IsNullOrWhiteSpace(sdkRoot) &&
               File.Exists(Path.Combine(sdkRoot, "user", "Sdk", "Basalt.Sdk", "Basalt.Sdk.csproj"));

        /// <summary>Locates the prebuilt tool substrate directory from `BASALT_SUBSTRATE_DIR` or `AppContext.BaseDirectory/substrate`.</summary>
        /// <returns>Existing substrate directory path, or empty string when absent.</returns>
        internal static string ResolveBundledSubstrateDir()
        {
            string envDir = Environment.GetEnvironmentVariable("BASALT_SUBSTRATE_DIR");
            if (!string.IsNullOrWhiteSpace(envDir) && Directory.Exists(envDir))
            {
                return Path.GetFullPath(envDir);
            }
            string bundled = Path.Combine(AppContext.BaseDirectory, "substrate");
            return Directory.Exists(bundled) ? bundled : string.Empty;
        }

        /// <summary>Builds all components of <paramref name="cfg"/> into <paramref name="outDir"/> for the requested target architecture (`x64`, `arm64`, or `both`).</summary>
        /// <param name="projectDir">Directory containing `basalt.pkg.json`.</param>
        /// <param name="cfg">Loaded package manifest configuration.</param>
        /// <param name="sdkRoot">Absolute Basalt SDK source root, or empty when using the bundled `dotnet tool` substrate.</param>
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

            bool isFullBcl = string.Equals(cfg.Profile, "full-bcl", StringComparison.Ordinal);
            EnsureNativeAotToolchainRestored(isFullBcl, buildX64, buildArm64);
            string ilcPath = ResolveIlcPath();
            string objDir = Path.Combine(outDir, "obj");
            Directory.CreateDirectory(objDir);

            SdkSubstrate sub = ResolveSubstrate(sdkRoot, isFullBcl, buildX64, buildArm64, objDir);

            List<(string projRel, string exeName, string imageBase, List<string> asmX64, List<string> asmArm64)> targets =
                new List<(string, string, string, List<string>, List<string>)>();
            if (cfg.Kind == "bundle")
            {
                foreach (PackageComponentConfig comp in cfg.Components)
                {
                    targets.Add((comp.Project, comp.OutputExe, comp.ImageBase, comp.ExtraAsmX64, comp.ExtraAsmArm64));
                }
            }
            else
            {
                targets.Add((cfg.Project, cfg.OutputExe, cfg.ImageBase, cfg.ExtraAsmX64, cfg.ExtraAsmArm64));
            }

            foreach ((string projRel, string exeName, string imageBase, List<string> asmX64, List<string> asmArm64) in targets)
            {
                string projPath = Path.GetFullPath(Path.Combine(projectDir, projRel));
                if (!File.Exists(projPath))
                {
                    throw new FileNotFoundException($"Missing component project file: {projPath}");
                }
                RunProcess("dotnet", ["build", projPath, "-c", "Release", "-warnaserror", "-nologo"], projectDir);

                string asmName = ResolveAssemblyName(projPath);
                string projDir = Path.GetDirectoryName(projPath) ?? projectDir;
                string appBinDir = Path.Combine(projDir, "bin", "Release", "net11.0");
                string dllPath = Path.Combine(appBinDir, asmName + ".dll");
                if (!File.Exists(dllPath))
                {
                    throw new FileNotFoundException($"Compiled assembly not found: {dllPath}");
                }

                List<string> extraDlls = isFullBcl
                    ? new List<string> { sub.SdkAbiDll, sub.SdkDll }
                    : CollectZeroGcLibraryDlls(appBinDir, asmName + ".dll", sub.SdkAbiDll, sub.SdkDll);
                string linkBase = string.IsNullOrWhiteSpace(imageBase) ? PackageManifestConfig.DefaultImageBase : imageBase;

                if (buildX64)
                {
                    string outX64Dir = Path.Combine(outDir, "bin", "x64");
                    Directory.CreateDirectory(outX64Dir);
                    string outObj = Path.Combine(objDir, asmName + ".x64.obj");
                    string outExe = Path.Combine(outX64Dir, exeName);
                    string[] extraObjs = AssembleExtraObjects(projectDir, asmX64, isArm64: false, objDir, asmName);
                    if (isFullBcl)
                    {
                        CompileAndLinkFullBcl(ilcPath, isArm64: false, dllPath, extraDlls, sub.SipHeapDll, outObj, sub.PalX64Objs, extraObjs, linkBase, outExe, projectDir);
                    }
                    else
                    {
                        CompileAndLinkZeroGc(
                            ilcPath,
                            isArm64: false,
                            dllPath,
                            extraDlls,
                            sub.SipHeapDll,
                            sub.SipRuntimeDll,
                            sub.ZeroCoreDll,
                            sub.SysRuntimeDll,
                            sub.SysInteropDll,
                            outObj,
                            sub.SipAbiX64Obj,
                            extraObjs,
                            linkBase,
                            outExe,
                            projectDir);
                    }
                }

                if (buildArm64)
                {
                    string outArm64Dir = Path.Combine(outDir, "bin", "arm64");
                    Directory.CreateDirectory(outArm64Dir);
                    string outObj = Path.Combine(objDir, asmName + ".arm64.obj");
                    string outExe = Path.Combine(outArm64Dir, exeName);
                    string[] extraObjs = AssembleExtraObjects(projectDir, asmArm64, isArm64: true, objDir, asmName);
                    if (isFullBcl)
                    {
                        CompileAndLinkFullBcl(ilcPath, isArm64: true, dllPath, extraDlls, sub.SipHeapDll, outObj, sub.PalArm64Objs, extraObjs, linkBase, outExe, projectDir);
                    }
                    else
                    {
                        CompileAndLinkZeroGc(
                            ilcPath,
                            isArm64: true,
                            dllPath,
                            extraDlls,
                            sub.SipHeapDll,
                            sub.SipRuntimeDll,
                            sub.ZeroCoreDll,
                            sub.SysRuntimeDll,
                            sub.SysInteropDll,
                            outObj,
                            sub.SipAbiArm64Obj,
                            extraObjs,
                            linkBase,
                            outExe,
                            projectDir);
                    }
                }
            }
        }

        /// <summary>Resolves the Ring-3 compilation substrate from a Base OS source checkout or from the prebuilt bundled `substrate/` directory.</summary>
        /// <param name="sdkRoot">Resolved Base OS source checkout root, or empty when running out-of-tree.</param>
        /// <param name="isFullBcl">True for Full-BCL profile, false for `zero-gc`.</param>
        /// <param name="buildX64">True when building x64 outputs.</param>
        /// <param name="buildArm64">True when building ARM64 outputs.</param>
        /// <param name="objDir">Intermediate object directory used in source-tree mode.</param>
        /// <returns>Populated <see cref="SdkSubstrate"/> with verified file paths.</returns>
        private static SdkSubstrate ResolveSubstrate(string sdkRoot, bool isFullBcl, bool buildX64, bool buildArm64, string objDir)
        {
            if (IsSourceTreeSdkRoot(sdkRoot))
            {
                EnsureSdkPrerequisitesBuilt(sdkRoot);
                string zeroCoreDll = Path.Combine(sdkRoot, "src", "Basalt.ZeroCore", "bin", "Release", "net11.0", "Basalt.ZeroCore.dll");
                string sysRuntimeDll = Path.Combine(sdkRoot, "user", "Sdk", "Interop", "Basalt.ZeroCore.SystemRuntime", "bin", "Release", "net11.0", "System.Runtime.dll");
                string sysInteropDll = Path.Combine(sdkRoot, "user", "Sdk", "Interop", "Basalt.ZeroCore.InteropServices", "bin", "Release", "net11.0", "System.Runtime.InteropServices.dll");
                string sipHeapDll = Path.Combine(sdkRoot, "user", "Sdk", "Interop", "Basalt.Sip.Heap", "bin", "Release", "net11.0", "Basalt.Sip.Heap.dll");
                string sipRuntimeDll = Path.Combine(sdkRoot, "user", "Sdk", "Runtime", "Basalt.Sip.Runtime", "bin", "Release", "net11.0", "Basalt.Sip.Runtime.dll");
                string sdkAbiDll = Path.Combine(sdkRoot, "user", "Sdk", "Basalt.Sdk.Abi", "bin", "Release", "net11.0", "Basalt.Sdk.Abi.dll");
                string sdkDll = Path.Combine(sdkRoot, "user", "Sdk", "Basalt.Sdk", "bin", "Release", "net11.0", "Basalt.Sdk.dll");

                string sipAbiX64Obj = Path.Combine(objDir, "sip_abi_x64.obj");
                string sipAbiArm64Obj = Path.Combine(objDir, "sip_abi_arm64.obj");
                string[] palX64Objs = null;
                string[] palArm64Objs = null;
                if (isFullBcl)
                {
                    if (buildX64)
                    {
                        palX64Objs = BuildPalObjects(sdkRoot, isArm64: false, objDir);
                    }
                    if (buildArm64)
                    {
                        palArm64Objs = BuildPalObjects(sdkRoot, isArm64: true, objDir);
                    }
                }
                else
                {
                    if (buildX64)
                    {
                        AssembleSipAbi(sdkRoot, isArm64: false, sipAbiX64Obj);
                    }
                    if (buildArm64)
                    {
                        AssembleSipAbi(sdkRoot, isArm64: true, sipAbiArm64Obj);
                    }
                }
                return new SdkSubstrate(zeroCoreDll, sysRuntimeDll, sysInteropDll, sipHeapDll, sipRuntimeDll, sdkAbiDll, sdkDll, sipAbiX64Obj, sipAbiArm64Obj, palX64Objs, palArm64Objs);
            }

            string subDir = ResolveBundledSubstrateDir();
            if (string.IsNullOrEmpty(subDir))
            {
                throw new DirectoryNotFoundException(
                    "Basalt SDK substrate not found. Install the packaged Basalt.Sdk.Cli dotnet tool or pass --sdk-root <path-to-basalt-repo>.");
            }

            string bZeroCore = RequireSubstrateFile(subDir, "Basalt.ZeroCore.dll");
            string bSysRuntime = RequireSubstrateFile(subDir, "System.Runtime.dll");
            string bSysInterop = RequireSubstrateFile(subDir, "System.Runtime.InteropServices.dll");
            string bSipHeap = RequireSubstrateFile(subDir, "Basalt.Sip.Heap.dll");
            string bSipRuntime = RequireSubstrateFile(subDir, "Basalt.Sip.Runtime.dll");
            string bSdkAbi = RequireSubstrateFile(subDir, "Basalt.Sdk.Abi.dll");
            string bSdk = RequireSubstrateFile(subDir, "Basalt.Sdk.dll");
            string bSipAbiX64 = (!isFullBcl && buildX64) ? RequireSubstrateFile(subDir, "sip_abi_x64.obj") : string.Empty;
            string bSipAbiArm64 = (!isFullBcl && buildArm64) ? RequireSubstrateFile(subDir, "sip_abi_arm64.obj") : string.Empty;
            string[] bPalX64 = (isFullBcl && buildX64)
                ? [RequireSubstrateFile(subDir, "pal_entry_x64.obj"), RequireSubstrateFile(subDir, "pal_mem_x64.obj"), RequireSubstrateFile(subDir, "pal_sync_x64.obj")]
                : null;
            string[] bPalArm64 = (isFullBcl && buildArm64)
                ? [RequireSubstrateFile(subDir, "pal_entry_arm64.obj"), RequireSubstrateFile(subDir, "pal_mem_arm64.obj"), RequireSubstrateFile(subDir, "pal_sync_arm64.obj")]
                : null;
            return new SdkSubstrate(bZeroCore, bSysRuntime, bSysInterop, bSipHeap, bSipRuntime, bSdkAbi, bSdk, bSipAbiX64, bSipAbiArm64, bPalX64, bPalArm64);
        }

        /// <summary>Verifies that a required prebuilt file exists inside the bundled substrate directory.</summary>
        /// <param name="subDir">Bundled substrate directory path.</param>
        /// <param name="fileName">Expected file name.</param>
        /// <returns>Verified full path to the file.</returns>
        private static string RequireSubstrateFile(string subDir, string fileName)
        {
            string full = Path.Combine(subDir, fileName);
            if (!File.Exists(full))
            {
                throw new FileNotFoundException($"Missing bundled Basalt SDK substrate artifact: {full}");
            }
            return full;
        }

        /// <summary>Collects the core SDK DLLs plus any extra project-referenced or NuGet library DLLs emitted into <paramref name="appBinDir"/> for `zero-gc` NativeAOT compilation.</summary>
        /// <param name="appBinDir">Component `bin/Release/net11.0` output directory.</param>
        /// <param name="primaryAssemblyFileName">Primary compiled assembly filename (excluded from extra list).</param>
        /// <param name="sdkAbiDll">Fallback path to `Basalt.Sdk.Abi.dll`.</param>
        /// <param name="sdkDll">Fallback path to `Basalt.Sdk.dll`.</param>
        /// <returns>Deterministic ordered list of managed library DLLs passed to `ilc`.</returns>
        internal static List<string> CollectZeroGcLibraryDlls(
            string appBinDir,
            string primaryAssemblyFileName,
            string sdkAbiDll,
            string sdkDll)
        {
            string resolvedAbi = !string.IsNullOrEmpty(appBinDir) && File.Exists(Path.Combine(appBinDir, "Basalt.Sdk.Abi.dll"))
                ? Path.Combine(appBinDir, "Basalt.Sdk.Abi.dll")
                : sdkAbiDll;
            string resolvedSdk = !string.IsNullOrEmpty(appBinDir) && File.Exists(Path.Combine(appBinDir, "Basalt.Sdk.dll"))
                ? Path.Combine(appBinDir, "Basalt.Sdk.dll")
                : sdkDll;
            List<string> result = new List<string> { resolvedAbi, resolvedSdk };
            if (string.IsNullOrEmpty(appBinDir) || !Directory.Exists(appBinDir))
            {
                return result;
            }
            HashSet<string> reserved = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                primaryAssemblyFileName,
                "Basalt.ZeroCore.dll",
                "System.Runtime.dll",
                "System.Runtime.InteropServices.dll",
                "Basalt.Sip.Heap.dll",
                "Basalt.Sip.Runtime.dll",
                "Basalt.Sdk.Abi.dll",
                "Basalt.Sdk.dll"
            };
            string[] candidates = Directory.GetFiles(appBinDir, "*.dll");
            Array.Sort(candidates, StringComparer.Ordinal);
            foreach (string dll in candidates)
            {
                string fileName = Path.GetFileName(dll);
                if (reserved.Add(fileName))
                {
                    result.Add(dll);
                }
            }
            return result;
        }

        /// <summary>Assembles optional package-specific `.S` sources for <paramref name="isArm64"/> with `clang -Werror`.</summary>
        /// <param name="projectDir">Package root directory containing `basalt.pkg.json`.</param>
        /// <param name="asmRelPaths">Relative paths to `.S` files declared in `extra_asm_x64` or `extra_asm_arm64`.</param>
        /// <param name="isArm64">True for ARM64, false for x64.</param>
        /// <param name="objDir">Intermediate object output directory.</param>
        /// <param name="asmPrefix">Component assembly prefix for unique object filenames.</param>
        /// <returns>Array of compiled COFF object paths.</returns>
        private static string[] AssembleExtraObjects(
            string projectDir,
            List<string> asmRelPaths,
            bool isArm64,
            string objDir,
            string asmPrefix)
        {
            if (asmRelPaths == null || asmRelPaths.Count == 0)
            {
                return Array.Empty<string>();
            }
            string archDir = isArm64 ? "arm64" : "x64";
            string targetTriple = isArm64 ? "aarch64-pc-windows-msvc" : "x86_64-pc-windows-msvc";
            string[] outObjs = new string[asmRelPaths.Count];
            for (int i = 0; i < asmRelPaths.Count; i++)
            {
                string asmFull = Path.GetFullPath(Path.Combine(projectDir, asmRelPaths[i]));
                if (!File.Exists(asmFull))
                {
                    throw new FileNotFoundException($"Missing extra assembly source: {asmFull}");
                }
                string outObj = Path.Combine(objDir, $"{asmPrefix}.extra{i}.{archDir}.obj");
                RunProcess("clang", ["--target=" + targetTriple, "-Werror", "-x", "assembler", "-c", asmFull, "-o", outObj], projectDir);
                outObjs[i] = outObj;
            }
            return outObjs;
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
        /// <param name="extraObjs">Optional extra assembled COFF object paths.</param>
        /// <param name="imageBase">Hex PE32+ link base address passed to `/base:`.</param>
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
            string[] extraObjs,
            string imageBase,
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
                "--warnaserror",
                "-O",
                "-o", outObj
            ]);
            RunProcess(ilcPath, ilcArgs.ToArray(), workDir);

            List<string> linkArgs = new List<string>
            {
                outObj,
                sipAbiObj
            };
            if (extraObjs != null && extraObjs.Length > 0)
            {
                linkArgs.AddRange(extraObjs);
            }
            linkArgs.AddRange(
            [
                "/out:" + outExe,
                "/subsystem:efi_application",
                "/entry:SipStart",
                "/nodefaultlib",
                "/base:" + imageBase,
                "/Brepro",
                "/WX"
            ]);
            RunProcess(ResolveLldLinkPath(), linkArgs.ToArray(), workDir);
        }

        /// <summary>Compiles the Ring-3 Full-BCL PAL assembly and C11 sources for <paramref name="isArm64"/> with `-Wall -Wextra -Werror`.</summary>
        /// <param name="sdkRoot">Basalt SDK repository root.</param>
        /// <param name="isArm64">True for ARM64, false for x64.</param>
        /// <param name="objDir">Intermediate object output directory.</param>
        /// <returns>Array of compiled PAL COFF object file paths.</returns>
        private static string[] BuildPalObjects(string sdkRoot, bool isArm64, string objDir)
        {
            string archDir = isArm64 ? "arm64" : "x64";
            string triple = isArm64 ? "aarch64-pc-windows-msvc" : "x86_64-pc-windows-msvc";
            string palDir = Path.Combine(sdkRoot, "user", "Sdk", "Pal");
            string entryAsm = Path.Combine(palDir, "arch", archDir, "pal_entry.S");
            string memC = Path.Combine(palDir, "basalt_pal_mem.c");
            string syncC = Path.Combine(palDir, "basalt_pal_sync.c");

            string entryObj = Path.Combine(objDir, $"pal_entry_{archDir}.obj");
            string memObj = Path.Combine(objDir, $"basalt_pal_mem_{archDir}.obj");
            string syncObj = Path.Combine(objDir, $"basalt_pal_sync_{archDir}.obj");

            RunProcess("clang", ["--target=" + triple, "-Werror", "-x", "assembler", "-c", entryAsm, "-o", entryObj], sdkRoot);
            RunProcess(
                "clang",
                ["--target=" + triple, "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-O2", "-Wall", "-Wextra", "-Werror", "-c", memC, "-o", memObj],
                sdkRoot);
            RunProcess(
                "clang",
                ["--target=" + triple, "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-O2", "-Wall", "-Wextra", "-Werror", "-c", syncC, "-o", syncObj],
                sdkRoot);
            return [entryObj, memObj, syncObj];
        }

        /// <summary>Runs `ilc 11.0.0` against the full `.NET 11` NativeAOT BCL runtime pack and links a Ring-3 Full-BCL PE32+ executable over the Basalt PAL.</summary>
        /// <param name="ilcPath">Path to `ilc` executable.</param>
        /// <param name="isArm64">True for ARM64, false for x64.</param>
        /// <param name="appDll">Compiled managed entry assembly path (C#, F#, or G#).</param>
        /// <param name="extraDlls">Public SDK DLL paths.</param>
        /// <param name="sipHeapDll">Path to `Basalt.Sip.Heap.dll`.</param>
        /// <param name="outObj">Destination native object path.</param>
        /// <param name="palObjs">Compiled Basalt PAL object paths.</param>
        /// <param name="extraObjs">Optional extra assembled COFF object paths.</param>
        /// <param name="imageBase">Hex PE32+ link base address passed to `/base:`.</param>
        /// <param name="outExe">Destination PE32+ executable path.</param>
        /// <param name="workDir">Working directory for spawned tools.</param>
        private static void CompileAndLinkFullBcl(
            string ilcPath,
            bool isArm64,
            string appDll,
            List<string> extraDlls,
            string sipHeapDll,
            string outObj,
            string[] palObjs,
            string[] extraObjs,
            string imageBase,
            string outExe,
            string workDir)
        {
            string arch = isArm64 ? "arm64" : "x64";
            string packBase = ResolveNativeAotRuntimePack(arch);
            string natDir = Path.Combine(packBase, "native");
            string fwDir = Path.Combine(packBase, "lib", "net11.0");
            string winApisPath = ResolveWindowsApisTxt();

            List<string> rspLines = new List<string> { appDll };
            HashSet<string> seenNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                Path.GetFileName(appDll)
            };

            string appBinDir = Path.GetDirectoryName(appDll) ?? workDir;
            string[] appBinDlls = Directory.GetFiles(appBinDir, "*.dll");
            Array.Sort(appBinDlls, StringComparer.Ordinal);
            foreach (string dll in appBinDlls)
            {
                string fileName = Path.GetFileName(dll);
                if (seenNames.Add(fileName))
                {
                    rspLines.Add("-r:" + dll);
                }
            }
            foreach (string dll in extraDlls)
            {
                string fileName = Path.GetFileName(dll);
                if (File.Exists(dll) && seenNames.Add(fileName))
                {
                    rspLines.Add("-r:" + dll);
                }
            }
            if (File.Exists(sipHeapDll) && seenNames.Add(Path.GetFileName(sipHeapDll)))
            {
                rspLines.Add("-r:" + sipHeapDll);
            }

            string[] privateNativeDlls =
            [
                "System.Private.CoreLib.dll",
                "System.Private.Reflection.Execution.dll",
                "System.Private.StackTraceMetadata.dll",
                "System.Private.TypeLoader.dll"
            ];
            foreach (string dllName in privateNativeDlls)
            {
                string full = Path.Combine(natDir, dllName);
                if (File.Exists(full) && seenNames.Add(dllName))
                {
                    rspLines.Add("-r:" + full);
                }
            }

            string[] fwDlls = Directory.GetFiles(fwDir, "*.dll");
            Array.Sort(fwDlls, StringComparer.Ordinal);
            foreach (string dll in fwDlls)
            {
                string fileName = Path.GetFileName(dll);
                if (seenNames.Add(fileName))
                {
                    rspLines.Add("-r:" + dll);
                }
            }

            rspLines.AddRange(
            [
                "--initassembly:System.Private.CoreLib",
                "--initassembly:System.Private.TypeLoader",
                "--initassembly:System.Private.Reflection.Execution",
                "--generateunmanagedentrypoints:System.Private.CoreLib,HIDDEN",
                "--directpinvokelist:" + winApisPath,
                "--directpinvoke:sip_abi",
                "--runtimeopt:gcConcurrent=0",
                "--feature:System.Globalization.Invariant=true",
                "--feature:System.Diagnostics.Tracing.EventSource.IsSupported=false",
                "--feature:System.Diagnostics.StackTrace.IsSupported=false",
                "--feature:System.Resources.UseSystemResourceKeys=true",
                "--feature:System.Resources.ResourceManager.AllowCustomResourceTypes=false",
                "--feature:System.StartupHookProvider.IsSupported=false",
                "--feature:System.Diagnostics.Debugger.IsSupported=false",
                "--feature:System.Runtime.InteropServices.BuiltInComInterop.IsSupported=false",
                "--targetos:windows",
                "--targetarch:" + arch,
                isArm64 ? "--instruction-set:base" : "--instruction-set:base,-optimistic",
                "--noinlinetls",
                "--scanreflection",
                "--singlewarn",
                "--nosinglewarnassembly:" + Path.GetFileNameWithoutExtension(appDll),
                "--dehydrate",
                "--methodbodyfolding:all",
                "--Os",
                "--resilient",
                "--warnaserror",
                "-o", outObj
            ]);

            string rspPath = outObj + ".ilc.rsp";
            File.WriteAllLines(rspPath, rspLines);
            RunProcess(ilcPath, ["@" + rspPath], workDir);

            List<string> linkArgs = new List<string>
            {
                "/OPT:REF",
                "/OPT:ICF",
                outObj
            };
            linkArgs.AddRange(palObjs);
            if (extraObjs != null && extraObjs.Length > 0)
            {
                linkArgs.AddRange(extraObjs);
            }
            linkArgs.AddRange(
            [
                Path.Combine(natDir, "bootstrapper.obj"),
                Path.Combine(natDir, "Runtime.WorkstationGC.lib"),
                Path.Combine(natDir, "aotminipal.lib"),
                Path.Combine(natDir, "eventpipe-disabled.lib"),
                Path.Combine(natDir, "standalonegc-disabled.lib"),
                Path.Combine(natDir, "Runtime.VxsortDisabled.lib"),
                "/out:" + outExe,
                "/subsystem:efi_application",
                "/entry:PalStart",
                "/nodefaultlib",
                "/base:" + imageBase,
                "/Brepro",
                "/WX"
            ]);
            RunProcess(ResolveLldLinkPath(), linkArgs.ToArray(), workDir);
        }

        /// <summary>Resolves the active NuGet global packages directory from `NUGET_PACKAGES` or `~/.nuget/packages`.</summary>
        /// <returns>Absolute path to the NuGet global packages cache.</returns>
        internal static string ResolveNuGetPackagesRoot()
        {
            string envRoot = Environment.GetEnvironmentVariable("NUGET_PACKAGES");
            if (!string.IsNullOrWhiteSpace(envRoot))
            {
                return Path.GetFullPath(envRoot);
            }
            string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            return Path.Combine(home, ".nuget", "packages");
        }

        /// <summary>Resolves the current host runtime identifier (`linux-x64`, `linux-arm64`, `win-x64`, `win-arm64`, `osx-x64`, or `osx-arm64`) for locating `ilc`.</summary>
        /// <returns>Host runtime identifier string.</returns>
        internal static string ResolveHostRid()
        {
            string os = OperatingSystem.IsWindows() ? "win" : (OperatingSystem.IsMacOS() ? "osx" : "linux");
            string arch = RuntimeInformation.OSArchitecture == Architecture.Arm64 ? "arm64" : "x64";
            return $"{os}-{arch}";
        }

        /// <summary>Resolves the `lld-link` executable path from `BASALT_LLD_LINK_PATH` or `PATH`.</summary>
        /// <returns>Linker executable name or full path.</returns>
        private static string ResolveLldLinkPath()
        {
            string envPath = Environment.GetEnvironmentVariable("BASALT_LLD_LINK_PATH");
            return !string.IsNullOrWhiteSpace(envPath) ? envPath : "lld-link";
        }

        /// <summary>Ensures pinned `ilc` 11.0.0 and any required `NativeAOT.win-{arch}` runtime packs are present in the NuGet cache, restoring them automatically when absent.</summary>
        /// <param name="isFullBcl">True when building Full-BCL targets that also require `WindowsAPIs.txt` and `NativeAOT.win-{arch}` runtime packs.</param>
        /// <param name="buildX64">True when building x64 outputs.</param>
        /// <param name="buildArm64">True when building ARM64 outputs.</param>
        private static void EnsureNativeAotToolchainRestored(bool isFullBcl, bool buildX64, bool buildArm64)
        {
            string nugetRoot = ResolveNuGetPackagesRoot();
            string hostRid = ResolveHostRid();
            string ilcExe = OperatingSystem.IsWindows() ? "ilc.exe" : "ilc";
            string ilcOverride = Environment.GetEnvironmentVariable("BASALT_ILC_PATH");
            bool hasIlc = (!string.IsNullOrEmpty(ilcOverride) && File.Exists(ilcOverride)) ||
                          File.Exists(Path.Combine(nugetRoot, $"runtime.{hostRid}.microsoft.dotnet.ilcompiler", PinnedNativeAotVersion, "tools", ilcExe));
            bool hasWinApis = !isFullBcl || File.Exists(Path.Combine(nugetRoot, "microsoft.dotnet.ilcompiler", PinnedNativeAotVersion, "build", "WindowsAPIs.txt"));
            bool hasX64Pack = !isFullBcl || !buildX64 || Directory.Exists(Path.Combine(nugetRoot, "microsoft.netcore.app.runtime.nativeaot.win-x64", PinnedNativeAotVersion, "runtimes", "win-x64"));
            bool hasArm64Pack = !isFullBcl || !buildArm64 || Directory.Exists(Path.Combine(nugetRoot, "microsoft.netcore.app.runtime.nativeaot.win-arm64", PinnedNativeAotVersion, "runtimes", "win-arm64"));
            if (hasIlc && hasWinApis && hasX64Pack && hasArm64Pack)
            {
                return;
            }

            string tmpDir = Path.Combine(Path.GetTempPath(), "basalt-toolchain-restore-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tmpDir);
            try
            {
                string projPath = Path.Combine(tmpDir, "Basalt.Toolchain.Restore.csproj");
                string downloads =
                    $"    <PackageDownload Include=\"runtime.{hostRid}.Microsoft.DotNet.ILCompiler\" Version=\"[{PinnedNativeAotVersion}]\" />\n" +
                    $"    <PackageDownload Include=\"Microsoft.DotNet.ILCompiler\" Version=\"[{PinnedNativeAotVersion}]\" />\n" +
                    (buildX64 ? $"    <PackageDownload Include=\"Microsoft.NETCore.App.Runtime.NativeAOT.win-x64\" Version=\"[{PinnedNativeAotVersion}]\" />\n" : string.Empty) +
                    (buildArm64 ? $"    <PackageDownload Include=\"Microsoft.NETCore.App.Runtime.NativeAOT.win-arm64\" Version=\"[{PinnedNativeAotVersion}]\" />\n" : string.Empty);
                string xml =
                    "<Project Sdk=\"Microsoft.NET.Sdk\">\n" +
                    "  <PropertyGroup>\n" +
                    "    <TargetFramework>net11.0</TargetFramework>\n" +
                    "    <EnableDefaultItems>false</EnableDefaultItems>\n" +
                    "  </PropertyGroup>\n" +
                    "  <ItemGroup>\n" +
                    downloads +
                    "  </ItemGroup>\n" +
                    "</Project>\n";
                File.WriteAllText(projPath, xml);
                Console.WriteLine($"[BASALT-SDK] Restoring pinned NativeAOT {PinnedNativeAotVersion} toolchain ({hostRid})...");
                RunProcess("dotnet", ["restore", projPath, "-nologo"], tmpDir);
            }
            finally
            {
                if (Directory.Exists(tmpDir))
                {
                    Directory.Delete(tmpDir, recursive: true);
                }
            }
        }

        /// <summary>Locates the cached `Microsoft.NETCore.App.Runtime.NativeAOT.win-{arch}` 11.0.0 runtime pack directory.</summary>
        /// <param name="arch">Target architecture (`x64` or `arm64`).</param>
        /// <returns>Path to `runtimes/win-{arch}` inside the NativeAOT runtime pack.</returns>
        private static string ResolveNativeAotRuntimePack(string arch)
        {
            string nugetRoot = ResolveNuGetPackagesRoot();
            string path = Path.Combine(
                nugetRoot,
                $"microsoft.netcore.app.runtime.nativeaot.win-{arch}",
                PinnedNativeAotVersion,
                "runtimes",
                $"win-{arch}");
            if (!Directory.Exists(path))
            {
                throw new DirectoryNotFoundException(
                    $"Missing NativeAOT runtime pack for win-{arch} at {path} (ensure NuGet restore access to Microsoft.NETCore.App.Runtime.NativeAOT.win-{arch} {PinnedNativeAotVersion})");
            }
            return path;
        }

        /// <summary>Locates the cached `WindowsAPIs.txt` direct P/Invoke list from `Microsoft.DotNet.ILCompiler` 11.0.0.</summary>
        /// <returns>Absolute path to `WindowsAPIs.txt`.</returns>
        private static string ResolveWindowsApisTxt()
        {
            string nugetRoot = ResolveNuGetPackagesRoot();
            string path = Path.Combine(
                nugetRoot,
                "microsoft.dotnet.ilcompiler",
                PinnedNativeAotVersion,
                "build",
                "WindowsAPIs.txt");
            if (!File.Exists(path))
            {
                throw new FileNotFoundException(
                    $"Missing WindowsAPIs.txt at {path} (ensure NuGet restore access to Microsoft.DotNet.ILCompiler {PinnedNativeAotVersion})");
            }
            return path;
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
            catch (System.Xml.XmlException ex)
            {
                throw new InvalidOperationException($"Malformed MSBuild XML in {projPath}: {ex.Message}", ex);
            }
            catch (FileNotFoundException)
            {
            }
            catch (DirectoryNotFoundException)
            {
            }
            return Path.GetFileNameWithoutExtension(projPath);
        }

        /// <summary>Locates the pinned `ilc` 11.0.0 compiler executable from `BASALT_ILC_PATH` or the local NuGet package cache.</summary>
        /// <returns>Absolute path to `ilc`.</returns>
        internal static string ResolveIlcPath()
        {
            string overridePath = Environment.GetEnvironmentVariable("BASALT_ILC_PATH");
            if (!string.IsNullOrEmpty(overridePath) && File.Exists(overridePath))
            {
                return overridePath;
            }
            string nugetRoot = ResolveNuGetPackagesRoot();
            string hostRid = ResolveHostRid();
            string exeName = OperatingSystem.IsWindows() ? "ilc.exe" : "ilc";
            string[] candidates =
            [
                Path.Combine(nugetRoot, $"runtime.{hostRid}.microsoft.dotnet.ilcompiler", PinnedNativeAotVersion, "tools", exeName),
                Path.Combine(nugetRoot, "runtime.linux-x64.microsoft.dotnet.ilcompiler", PinnedNativeAotVersion, "tools", "ilc"),
                Path.Combine(nugetRoot, "runtime.win-x64.microsoft.dotnet.ilcompiler", PinnedNativeAotVersion, "tools", "ilc.exe")
            ];
            foreach (string c in candidates)
            {
                if (File.Exists(c))
                {
                    return c;
                }
            }
            throw new FileNotFoundException($"Pinned ilc {PinnedNativeAotVersion} compiler not found in NuGet cache ({nugetRoot})");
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
                RedirectStandardOutput = true,
                RedirectStandardError = true,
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
            string stdout = proc.StandardOutput.ReadToEnd();
            string stderr = proc.StandardError.ReadToEnd();
            proc.WaitForExit();
            if (!string.IsNullOrEmpty(stdout))
            {
                Console.Out.Write(stdout);
            }
            if (!string.IsNullOrEmpty(stderr))
            {
                Console.Error.Write(stderr);
            }
            if (proc.ExitCode != 0)
            {
                string combined = (stderr + "\n" + stdout).Trim();
                string tail = combined.Length > 1024 ? combined.Substring(combined.Length - 1024) : combined;
                string detail = string.IsNullOrEmpty(tail) ? string.Empty : $": {tail}";
                throw new InvalidOperationException($"{fileName} exited with code {proc.ExitCode}{detail}");
            }
        }
    }
}
