using System;
using System.IO;
using System.Text;

namespace Basalt.Sdk.Cli
{
    /// <summary>Scaffolds ready-to-build out-of-tree Basalt package templates (`app`, `service`, `driver`, `bundle`) in C#, F#, or G#.</summary>
    internal static class TemplateScaffolder
    {
        /// <summary>Creates a new Basalt package project directory containing `basalt.pkg.json`, project file, and starter source code.</summary>
        /// <param name="templateKind">Template kind (`app`, `service`, `driver`, or `bundle`).</param>
        /// <param name="targetDir">Destination project directory path.</param>
        /// <param name="packageId">Normalized `&lt;publisher&gt;.&lt;name&gt;` package identifier.</param>
        /// <param name="language">Source language (`cs`, `fs`, or `gs`).</param>
        /// <param name="sdkRoot">Absolute path to the Basalt SDK repository root.</param>
        internal static void Scaffold(string templateKind, string targetDir, string packageId, string language, string sdkRoot)
        {
            string defaultProfile = language == "fs" ? "full-bcl" : "zero-gc";
            Scaffold(templateKind, targetDir, packageId, language, sdkRoot, defaultProfile);
        }

        /// <summary>Creates a new Basalt package project directory with an explicit runtime profile (`zero-gc` or `full-bcl`).</summary>
        /// <param name="templateKind">Template kind (`app`, `service`, `driver`, or `bundle`).</param>
        /// <param name="targetDir">Destination project directory path.</param>
        /// <param name="packageId">Normalized `&lt;publisher&gt;.&lt;name&gt;` package identifier.</param>
        /// <param name="language">Source language (`cs`, `fs`, or `gs`).</param>
        /// <param name="sdkRoot">Absolute path to the Basalt SDK repository root, or empty for out-of-tree NuGet mode.</param>
        /// <param name="profile">Execution profile (`zero-gc` or `full-bcl`).</param>
        internal static void Scaffold(string templateKind, string targetDir, string packageId, string language, string sdkRoot, string profile)
            => Scaffold(templateKind, targetDir, packageId, language, sdkRoot, profile, NativeSipBuilder.GetToolVersion());

        /// <summary>Creates a new Basalt package project directory with an explicit runtime profile and optional NuGet `Basalt.Sdk` package version for out-of-tree projects.</summary>
        /// <param name="templateKind">Template kind (`app`, `service`, `driver`, or `bundle`).</param>
        /// <param name="targetDir">Destination project directory path.</param>
        /// <param name="packageId">Normalized `&lt;publisher&gt;.&lt;name&gt;` package identifier.</param>
        /// <param name="language">Source language (`cs`, `fs`, or `gs`).</param>
        /// <param name="sdkRoot">Absolute path to the Basalt SDK repository root, or empty for out-of-tree NuGet mode.</param>
        /// <param name="profile">Execution profile (`zero-gc` or `full-bcl`).</param>
        /// <param name="sdkPackageVersion">NuGet version string used for `Basalt.Sdk` when scaffolding outside the Base OS source tree.</param>
        internal static void Scaffold(string templateKind, string targetDir, string packageId, string language, string sdkRoot, string profile, string sdkPackageVersion)
        {
            PackageManifestConfig.ValidatePackageId(packageId);
            if (templateKind != "app" && templateKind != "service" && templateKind != "driver" && templateKind != "bundle")
            {
                throw new InvalidOperationException($"Unsupported template '{templateKind}' (expected app, service, driver, or bundle)");
            }
            if (language != "cs" && language != "fs" && language != "gs")
            {
                throw new InvalidOperationException($"Unsupported language '{language}' (expected cs, fs, or gs)");
            }
            if (profile != "zero-gc" && profile != "full-bcl")
            {
                throw new InvalidOperationException($"Unsupported profile '{profile}' (expected zero-gc or full-bcl)");
            }
            if (language == "fs" && profile != "full-bcl")
            {
                throw new InvalidOperationException("F# packages require --profile full-bcl");
            }

            Directory.CreateDirectory(targetDir);
            bool inSourceTree = NativeSipBuilder.IsSourceTreeSdkRoot(sdkRoot);
            string propsPath = inSourceTree ? Path.Combine(sdkRoot, "user", "Sdk", "Build", "Basalt.Sdk.props") : string.Empty;
            string targetsPath = inSourceTree ? Path.Combine(sdkRoot, "user", "Sdk", "Build", "Basalt.Sdk.targets") : string.Empty;
            string resolvedSdkVer = string.IsNullOrWhiteSpace(sdkPackageVersion) ? NativeSipBuilder.GetToolVersion() : sdkPackageVersion.Trim();
            string projectName = SanitizeAssemblyName(packageId);
            string exeName = BuildExeName(packageId);

            if (templateKind == "bundle")
            {
                string compDir = Path.Combine(targetDir, "ServiceA");
                Scaffold("service", compDir, packageId, language, sdkRoot, profile, resolvedSdkVer);
                string ext = language == "gs" ? ".gsproj" : (language == "fs" ? ".fsproj" : ".csproj");
                string compProj = $"ServiceA/{projectName}{ext}";
                string bundleJson =
                    "{\n" +
                    $"  \"id\": \"{packageId}\",\n" +
                    "  \"version\": \"1.0.0\",\n" +
                    "  \"kind\": \"bundle\",\n" +
                    $"  \"profile\": \"{profile}\",\n" +
                    "  \"auto_start\": true,\n" +
                    "  \"components\": [\n" +
                    "    {\n" +
                    "      \"kind\": \"service\",\n" +
                    "      \"service_tag\": \"SVC.A\",\n" +
                    "      \"auto_start\": true,\n" +
                    $"      \"project\": \"{compProj}\",\n" +
                    $"      \"output_exe\": \"{exeName}\",\n" +
                    "      \"capabilities\": [\"storage.app\"]\n" +
                    "    }\n" +
                    "  ]\n" +
                    "}\n";
                File.WriteAllText(Path.Combine(targetDir, "basalt.pkg.json"), bundleJson);
                return;
            }

            string projFile = language == "gs"
                ? $"{projectName}.gsproj"
                : (language == "fs" ? $"{projectName}.fsproj" : $"{projectName}.csproj");
            string projXml = language == "gs"
                ? BuildGsProjXml(inSourceTree, propsPath, targetsPath, resolvedSdkVer, projectName)
                : (language == "fs"
                    ? BuildFsProjXml(inSourceTree, propsPath, targetsPath, resolvedSdkVer, projectName)
                    : BuildCsProjXml(inSourceTree, propsPath, targetsPath, resolvedSdkVer, projectName, profile));
            File.WriteAllText(Path.Combine(targetDir, projFile), projXml);

            if (language == "gs")
            {
                File.WriteAllText(
                    Path.Combine(targetDir, "Program.gs"),
                    BuildGsSource(projectName, templateKind));
            }
            else if (language == "fs")
            {
                File.WriteAllText(
                    Path.Combine(targetDir, "Program.fs"),
                    BuildFsSource(templateKind));
            }
            else
            {
                File.WriteAllText(
                    Path.Combine(targetDir, "Program.cs"),
                    profile == "full-bcl"
                        ? BuildCsFullBclSource(projectName, templateKind)
                        : BuildCsSource(projectName, templateKind));
            }

            string manifestKind = templateKind == "app" ? "app" : "service";
            string caps = templateKind switch
            {
                "driver" => "\"pci.comms\", \"storage.app\"",
                _ => "\"storage.app\""
            };
            string svcField = manifestKind == "service" ? "  \"service_tag\": \"SVC.USR\",\n" : string.Empty;
            string autoStart = manifestKind == "service" ? "true" : "false";
            string pkgJson =
                "{\n" +
                $"  \"id\": \"{packageId}\",\n" +
                "  \"version\": \"1.0.0\",\n" +
                $"  \"kind\": \"{manifestKind}\",\n" +
                $"  \"profile\": \"{profile}\",\n" +
                svcField +
                $"  \"auto_start\": {autoStart},\n" +
                $"  \"project\": \"{projFile}\",\n" +
                $"  \"output_exe\": \"{exeName}\",\n" +
                $"  \"capabilities\": [{caps}]\n" +
                "}\n";
            File.WriteAllText(Path.Combine(targetDir, "basalt.pkg.json"), pkgJson);
        }

        /// <summary>Builds a PascalCase C#/G# assembly identifier from a `&lt;publisher&gt;.&lt;name&gt;` package ID.</summary>
        /// <param name="packageId">Normalized package identifier.</param>
        /// <returns>Valid .NET assembly/namespace identifier.</returns>
        private static string SanitizeAssemblyName(string packageId)
        {
            char[] chars = new char[packageId.Length];
            bool upper = true;
            int n = 0;
            foreach (char ch in packageId)
            {
                if (ch == '.' || ch == '-')
                {
                    if (ch == '.')
                    {
                        chars[n++] = '.';
                    }
                    upper = true;
                    continue;
                }
                chars[n++] = upper ? char.ToUpperInvariant(ch) : ch;
                upper = false;
            }
            return new string(chars, 0, n);
        }

        /// <summary>Builds an uppercase PE32+ output filename preserving the full valid package tail (VFAT LFN supported).</summary>
        /// <param name="packageId">Normalized package identifier.</param>
        /// <returns>Executable filename ending in `.EXE`.</returns>
        private static string BuildExeName(string packageId)
        {
            int dot = packageId.IndexOf('.', StringComparison.Ordinal);
            string tail = dot >= 0 ? packageId.Substring(dot + 1) : packageId;
            var sb = new StringBuilder(tail.Length + 4);
            foreach (char ch in tail)
            {
                if (char.IsLetterOrDigit(ch))
                {
                    sb.Append(char.ToUpperInvariant(ch));
                }
            }
            if (sb.Length == 0)
            {
                return "APP.EXE";
            }
            if (sb.Length > 251)
            {
                throw new ArgumentOutOfRangeException(nameof(packageId), "Derived executable filename exceeds 255 characters");
            }
            sb.Append(".EXE");
            return sb.ToString();
        }

        /// <summary>Builds a minimal C# `.csproj` referencing `Basalt.Sdk` via in-tree props/targets or NuGet `PackageReference`.</summary>
        /// <param name="inSourceTree">True when scaffolding inside a Base OS source checkout.</param>
        /// <param name="propsPath">Path to in-tree `Basalt.Sdk.props` when <paramref name="inSourceTree"/> is true.</param>
        /// <param name="targetsPath">Path to in-tree `Basalt.Sdk.targets` when <paramref name="inSourceTree"/> is true.</param>
        /// <param name="sdkVersion">NuGet `Basalt.Sdk` package version when <paramref name="inSourceTree"/> is false.</param>
        /// <param name="assemblyName">Target assembly and root namespace name.</param>
        /// <param name="profile">Execution profile (`zero-gc` or `full-bcl`).</param>
        /// <returns>MSBuild XML contents.</returns>
        private static string BuildCsProjXml(
            bool inSourceTree,
            string propsPath,
            string targetsPath,
            string sdkVersion,
            string assemblyName,
            string profile)
        {
            string outType = profile == "full-bcl" ? "    <OutputType>Exe</OutputType>\n" : string.Empty;
            if (inSourceTree)
            {
                return
                    "<Project Sdk=\"Microsoft.NET.Sdk\">\n" +
                    $"  <Import Project=\"{propsPath}\" />\n" +
                    "  <PropertyGroup>\n" +
                    outType +
                    $"    <BasaltProfile>{profile}</BasaltProfile>\n" +
                    $"    <AssemblyName>{assemblyName}</AssemblyName>\n" +
                    $"    <RootNamespace>{assemblyName}</RootNamespace>\n" +
                    "    <Nullable>disable</Nullable>\n" +
                    "    <ImplicitUsings>disable</ImplicitUsings>\n" +
                    "  </PropertyGroup>\n" +
                    $"  <Import Project=\"{targetsPath}\" />\n" +
                    "</Project>\n";
            }
            return
                "<Project Sdk=\"Microsoft.NET.Sdk\">\n" +
                "  <PropertyGroup>\n" +
                "    <TargetFramework>net11.0</TargetFramework>\n" +
                outType +
                $"    <BasaltProfile>{profile}</BasaltProfile>\n" +
                $"    <AssemblyName>{assemblyName}</AssemblyName>\n" +
                $"    <RootNamespace>{assemblyName}</RootNamespace>\n" +
                "    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>\n" +
                "    <Nullable>disable</Nullable>\n" +
                "    <ImplicitUsings>disable</ImplicitUsings>\n" +
                "  </PropertyGroup>\n" +
                "  <ItemGroup>\n" +
                $"    <PackageReference Include=\"Basalt.Sdk\" Version=\"{sdkVersion}\" />\n" +
                "  </ItemGroup>\n" +
                "</Project>\n";
        }

        /// <summary>Builds a minimal F# `.fsproj` targeting the Full-BCL profile and referencing `Basalt.Sdk`.</summary>
        /// <param name="inSourceTree">True when scaffolding inside a Base OS source checkout.</param>
        /// <param name="propsPath">Path to in-tree `Basalt.Sdk.props` when <paramref name="inSourceTree"/> is true.</param>
        /// <param name="targetsPath">Path to in-tree `Basalt.Sdk.targets` when <paramref name="inSourceTree"/> is true.</param>
        /// <param name="sdkVersion">NuGet `Basalt.Sdk` package version when <paramref name="inSourceTree"/> is false.</param>
        /// <param name="assemblyName">Target assembly name.</param>
        /// <returns>MSBuild XML contents.</returns>
        private static string BuildFsProjXml(
            bool inSourceTree,
            string propsPath,
            string targetsPath,
            string sdkVersion,
            string assemblyName)
        {
            if (inSourceTree)
            {
                return
                    "<Project Sdk=\"Microsoft.NET.Sdk\">\n" +
                    $"  <Import Project=\"{propsPath}\" />\n" +
                    "  <PropertyGroup>\n" +
                    "    <OutputType>Exe</OutputType>\n" +
                    "    <BasaltProfile>full-bcl</BasaltProfile>\n" +
                    $"    <AssemblyName>{assemblyName}</AssemblyName>\n" +
                    "  </PropertyGroup>\n" +
                    "  <ItemGroup>\n" +
                    "    <Compile Include=\"Program.fs\" />\n" +
                    "  </ItemGroup>\n" +
                    $"  <Import Project=\"{targetsPath}\" />\n" +
                    "</Project>\n";
            }
            return
                "<Project Sdk=\"Microsoft.NET.Sdk\">\n" +
                "  <PropertyGroup>\n" +
                "    <TargetFramework>net11.0</TargetFramework>\n" +
                "    <OutputType>Exe</OutputType>\n" +
                "    <BasaltProfile>full-bcl</BasaltProfile>\n" +
                $"    <AssemblyName>{assemblyName}</AssemblyName>\n" +
                "    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>\n" +
                "  </PropertyGroup>\n" +
                "  <ItemGroup>\n" +
                "    <Compile Include=\"Program.fs\" />\n" +
                $"    <PackageReference Include=\"Basalt.Sdk\" Version=\"{sdkVersion}\" />\n" +
                "  </ItemGroup>\n" +
                "</Project>\n";
        }

        /// <summary>Builds a minimal G# `.gsproj` referencing `Basalt.Sdk` via in-tree props/targets or NuGet `PackageReference`.</summary>
        /// <param name="inSourceTree">True when scaffolding inside a Base OS source checkout.</param>
        /// <param name="propsPath">Path to in-tree `Basalt.Sdk.props` when <paramref name="inSourceTree"/> is true.</param>
        /// <param name="targetsPath">Path to in-tree `Basalt.Sdk.targets` when <paramref name="inSourceTree"/> is true.</param>
        /// <param name="sdkVersion">NuGet `Basalt.Sdk` package version when <paramref name="inSourceTree"/> is false.</param>
        /// <param name="assemblyName">Target assembly and root namespace name.</param>
        /// <returns>MSBuild XML contents.</returns>
        private static string BuildGsProjXml(
            bool inSourceTree,
            string propsPath,
            string targetsPath,
            string sdkVersion,
            string assemblyName)
        {
            if (inSourceTree)
            {
                return
                    "<Project Sdk=\"Gsharp.NET.Sdk\">\n" +
                    $"  <Import Project=\"{propsPath}\" />\n" +
                    "  <PropertyGroup>\n" +
                    "    <OutputType>Library</OutputType>\n" +
                    $"    <AssemblyName>{assemblyName}</AssemblyName>\n" +
                    $"    <RootNamespace>{assemblyName}</RootNamespace>\n" +
                    "  </PropertyGroup>\n" +
                    $"  <Import Project=\"{targetsPath}\" />\n" +
                    "</Project>\n";
            }
            return
                "<Project Sdk=\"Gsharp.NET.Sdk\">\n" +
                "  <PropertyGroup>\n" +
                "    <TargetFramework>net11.0</TargetFramework>\n" +
                "    <OutputType>Library</OutputType>\n" +
                $"    <AssemblyName>{assemblyName}</AssemblyName>\n" +
                $"    <RootNamespace>{assemblyName}</RootNamespace>\n" +
                "    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>\n" +
                "  </PropertyGroup>\n" +
                "  <ItemGroup>\n" +
                $"    <PackageReference Include=\"Basalt.Sdk\" Version=\"{sdkVersion}\" />\n" +
                "  </ItemGroup>\n" +
                "</Project>\n";
        }

        /// <summary>Generates minimal starter C# source code targeting the Full-BCL profile.</summary>
        /// <param name="ns">Root namespace.</param>
        /// <param name="templateKind">Template kind (`app`, `service`, or `driver`).</param>
        /// <returns>Starter Full-BCL C# source code.</returns>
        private static string BuildCsFullBclSource(string ns, string templateKind)
        {
            if (templateKind != "app")
            {
                return BuildCsSource(ns, templateKind);
            }
            return
                "using System;\n" +
                "using System.Collections.Generic;\n" +
                "using Basalt.Sdk;\n\n" +
                $"namespace {ns}\n" +
                "{\n" +
                "    /// <summary>Full-BCL foreground Basalt KindApp entry point.</summary>\n" +
                "    public static class Program\n" +
                "    {\n" +
                "        /// <summary>Standard managed entry point hosted over the Basalt Ring-3 PAL.</summary>\n" +
                "        /// <param name=\"args\">Command-line arguments.</param>\n" +
                "        /// <returns>Zero on success.</returns>\n" +
                "        public static int Main(string[] args)\n" +
                "        {\n" +
                "            _ = args;\n" +
                "            if (!BasaltApp.TryAttachCurrent(out BasaltApp app)) { return 1; }\n" +
                "            List<int> nums = new List<int> { 10, 20, 30 };\n" +
                "            int total = 0;\n" +
                "            foreach (int n in nums) { total += n; }\n" +
                "            Console.WriteLine($\"hello from full-bcl csharp sum={total}\");\n" +
                "            app.Exit(0);\n" +
                "            app.Dispose();\n" +
                "            return 0;\n" +
                "        }\n" +
                "    }\n" +
                "}\n";
        }

        /// <summary>Generates minimal starter F# source code targeting the Full-BCL profile.</summary>
        /// <param name="templateKind">Template kind (`app`, `service`, or `driver`).</param>
        /// <returns>Starter F# source code.</returns>
        private static string BuildFsSource(string templateKind)
        {
            _ = templateKind;
            return
                "open System\n" +
                "open Basalt.Sdk\n\n" +
                "[<EntryPoint>]\n" +
                "let main _argv =\n" +
                "    let mutable app : BasaltApp = null\n" +
                "    if not (BasaltApp.TryAttachCurrent(&app)) then\n" +
                "        1\n" +
                "    else\n" +
                "        let sum = [| 1; 2; 3; 4; 5 |] |> Array.map (fun x -> x * 2) |> Array.sum\n" +
                "        Console.WriteLine(String.Concat(\"hello from basalt fsharp sum=\", sum.ToString()))\n" +
                "        app.Exit(0)\n" +
                "        app.Dispose()\n" +
                "        0\n";
        }

        /// <summary>Generates minimal starter C# source code for the requested template kind.</summary>
        /// <param name="ns">Root namespace.</param>
        /// <param name="templateKind">Template kind (`app`, `service`, or `driver`).</param>
        /// <returns>Starter C# source code.</returns>
        private static string BuildCsSource(string ns, string templateKind)
        {
            if (templateKind == "app")
            {
                return
                    "using System.Runtime.InteropServices;\n" +
                    "using Basalt.Sdk;\n\n" +
                    $"namespace {ns}\n" +
                    "{\n" +
                    "    /// <summary>Foreground Basalt KindApp entry point.</summary>\n" +
                    "    public static class Program\n" +
                    "    {\n" +
                    "        /// <summary>Primary SIP entry point.</summary>\n" +
                    "        /// <param name=\"ctrlEp\">Bootstrap channel handle.</param>\n" +
                    "        /// <param name=\"reserved\">Reserved parameter.</param>\n" +
                    "        [UnmanagedCallersOnly(EntryPoint = \"SipMain\")]\n" +
                    "        public static void Main(ulong ctrlEp, ulong reserved)\n" +
                    "        {\n" +
                    "            _ = reserved;\n" +
                    "            if (!BasaltApp.TryAttach(ctrlEp, out BasaltApp app)) { return; }\n" +
                    "            app.WriteLine(\"hello from basalt\");\n" +
                    "            app.Exit(0);\n" +
                    "            app.Dispose();\n" +
                    "        }\n" +
                    "    }\n" +
                    "}\n";
            }

            return
                "using System.Runtime.InteropServices;\n" +
                "using Basalt.Sdk;\n" +
                "using Basalt.Sip.Common;\n\n" +
                $"namespace {ns}\n" +
                "{\n" +
                "    /// <summary>Service RPC request handler.</summary>\n" +
                "    public sealed class Handler : IServiceRequestHandler\n" +
                "    {\n" +
                "        /// <summary>Handles one incoming client request.</summary>\n" +
                "        /// <param name=\"request\">Decoded request.</param>\n" +
                "        /// <returns>Structured RPC reply.</returns>\n" +
                "        public RpcReply HandleRequest(ServiceRequest request) => new RpcReply(SipServiceProtocol.RpcOk, request.Arg0, 0UL, 0UL, 0UL);\n" +
                "        /// <summary>Idle poll callback.</summary>\n" +
                "        /// <param name=\"host\">Active host.</param>\n" +
                "        /// <returns>False when idle.</returns>\n" +
                "        public bool OnPoll(BasaltServiceHost host) => false;\n" +
                "        /// <summary>Client disconnect callback.</summary>\n" +
                "        /// <param name=\"clientSlot\">Disconnected slot.</param>\n" +
                "        public void OnClientDisconnected(int clientSlot) { }\n" +
                "    }\n\n" +
                "    /// <summary>Basalt Ring-3 service entry point.</summary>\n" +
                "    public static class Program\n" +
                "    {\n" +
                "        /// <summary>Primary SIP entry point.</summary>\n" +
                "        /// <param name=\"ctrlEp\">Bootstrap control handle.</param>\n" +
                "        /// <param name=\"reserved\">Reserved parameter.</param>\n" +
                "        [UnmanagedCallersOnly(EntryPoint = \"SipMain\")]\n" +
                "        public static void Main(ulong ctrlEp, ulong reserved)\n" +
                "        {\n" +
                "            _ = reserved;\n" +
                "            if (!BasaltServiceHost.TryBootstrap(ctrlEp, out BasaltServiceHost host, 4)) { return; }\n" +
                "            host.Run(new Handler());\n" +
                "            host.Dispose();\n" +
                "        }\n" +
                "    }\n" +
                "}\n";
        }

        /// <summary>Generates minimal starter G# source code for the requested template kind.</summary>
        /// <param name="ns">G# package namespace.</param>
        /// <param name="templateKind">Template kind (`app`, `service`, or `driver`).</param>
        /// <returns>Starter G# source code.</returns>
        private static string BuildGsSource(string ns, string templateKind)
        {
            if (templateKind == "app")
            {
                return
                    $"package {ns}\n\n" +
                    "import Basalt.Sdk\n" +
                    "import System.Runtime.InteropServices\n\n" +
                    "/// Foreground Basalt KindApp entry point.\n" +
                    "public shared class Program {\n" +
                    "    /// Primary SIP entry point.\n" +
                    "    /// @param ctrlEp Bootstrap channel handle.\n" +
                    "    /// @param reserved Reserved parameter.\n" +
                    "    @UnmanagedCallersOnly(EntryPoint: \"SipMain\")\n" +
                    "    public func Main(ctrlEp uint64, reserved uint64) void {\n" +
                    "        let _ = reserved\n" +
                    "        var app BasaltApp? = nil\n" +
                    "        if !BasaltApp.TryAttach(ctrlEp, out app) || app == nil {\n" +
                    "            return\n" +
                    "        }\n" +
                    "        app.WriteLine(\"hello from basalt\")\n" +
                    "        app.Exit(0)\n" +
                    "        app.Dispose()\n" +
                    "    }\n" +
                    "}\n";
            }

            return
                $"package {ns}\n\n" +
                "import Basalt.Sdk\n" +
                "import Basalt.Sip.Common\n" +
                "import System.Runtime.InteropServices\n\n" +
                "/// Service RPC request handler.\n" +
                "public class Handler : IServiceRequestHandler {\n" +
                "    /// Handles one incoming client request.\n" +
                "    /// @param request Decoded request.\n" +
                "    /// @returns Structured RPC reply.\n" +
                "    public func HandleRequest(request ServiceRequest) RpcReply -> RpcReply(SipServiceProtocol.RpcOk, request.Arg0, 0UL, 0UL, 0UL)\n" +
                "    /// Idle poll callback.\n" +
                "    /// @param host Active host.\n" +
                "    /// @returns False when idle.\n" +
                "    public func OnPoll(host BasaltServiceHost) bool {\n" +
                "        let _ = host\n" +
                "        return false\n" +
                "    }\n" +
                "    /// Client disconnect callback.\n" +
                "    /// @param clientSlot Disconnected slot.\n" +
                "    public func OnClientDisconnected(clientSlot int32) void {\n" +
                "        let _ = clientSlot\n" +
                "    }\n" +
                "}\n\n" +
                "/// Basalt Ring-3 service entry point.\n" +
                "public shared class Program {\n" +
                "    /// Primary SIP entry point.\n" +
                "    /// @param ctrlEp Bootstrap control handle.\n" +
                "    /// @param reserved Reserved parameter.\n" +
                "    @UnmanagedCallersOnly(EntryPoint: \"SipMain\")\n" +
                "    public func Main(ctrlEp uint64, reserved uint64) void {\n" +
                "        let _ = reserved\n" +
                "        let host BasaltServiceHost? = BasaltServiceHost.Bootstrap(ctrlEp, 4)\n" +
                "        if host == nil {\n" +
                "            return\n" +
                "        }\n" +
                "        host.Run(Handler())\n" +
                "        host.Dispose()\n" +
                "    }\n" +
                "}\n";
        }
    }
}
