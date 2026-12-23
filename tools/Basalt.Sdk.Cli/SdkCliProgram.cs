using System;
using System.Globalization;
using System.IO;

namespace Basalt.Sdk.Cli
{
    /// <summary>Entry point for the external Basalt developer CLI (`basalt-sdk new|build|pack|sign|keygen|run`).</summary>
    internal static class SdkCliProgram
    {
        /// <summary>Dispatches CLI subcommands and returns process exit code `0` on success.</summary>
        /// <param name="args">Command-line arguments.</param>
        /// <returns>Zero on success, non-zero on error.</returns>
        internal static int Main(string[] args)
        {
            try
            {
                if (args.Length == 0 || args[0] == "--help" || args[0] == "-h" || args[0] == "help")
                {
                    PrintUsage();
                    return 0;
                }
                if (args[0] == "--version" || args[0] == "-v" || args[0] == "version")
                {
                    Console.WriteLine($"basalt-sdk {NativeSipBuilder.GetToolVersion()}");
                    return 0;
                }

                string verb = args[0].ToLowerInvariant();
                string sdkRoot = ResolveSdkRoot(args);
                if (verb == "new")
                {
                    return HandleNew(args, sdkRoot);
                }
                if (verb == "build")
                {
                    return HandleBuild(args, sdkRoot);
                }
                if (verb == "pack")
                {
                    return HandlePack(args, sdkRoot);
                }
                if (verb == "sign")
                {
                    return HandleSign(args);
                }
                if (verb == "keygen")
                {
                    return HandleKeygen(args);
                }
                if (verb == "run")
                {
                    return HandleRun(args, sdkRoot);
                }

                Console.Error.WriteLine($"Unknown basalt-sdk command: {verb}");
                PrintUsage();
                return 2;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[BASALT-SDK ERROR] {ex.Message}");
                return 1;
            }
        }

        /// <summary>Handles `basalt-sdk new app|service|driver|bundle &lt;dir&gt; --id &lt;pub.name&gt; [--lang cs|fs|gs] [--profile zero-gc|full-bcl] [--sdk-version &lt;ver&gt;]`.</summary>
        /// <param name="args">CLI arguments.</param>
        /// <param name="sdkRoot">Resolved Basalt SDK source root path, or empty in out-of-tree NuGet mode.</param>
        /// <returns>Exit code `0` on success.</returns>
        private static int HandleNew(string[] args, string sdkRoot)
        {
            if (args.Length < 3)
            {
                throw new InvalidOperationException("Usage: basalt-sdk new app|service|driver|bundle <dir> --id <pub.name> [--lang cs|fs|gs] [--profile zero-gc|full-bcl] [--sdk-version <ver>]");
            }
            string template = args[1].ToLowerInvariant();
            string targetDir = Path.GetFullPath(args[2]);
            string pkgId = ReadFlag(args, "--id", defaultValue: "local.sample");
            string lang = ReadFlag(args, "--lang", defaultValue: "cs").ToLowerInvariant();
            string defaultProfile = (lang == "fs" || (template == "app" && lang == "cs")) ? "full-bcl" : "zero-gc";
            string profile = ReadFlag(args, "--profile", defaultValue: defaultProfile).ToLowerInvariant();
            string sdkVersion = ReadFlag(args, "--sdk-version", defaultValue: NativeSipBuilder.GetToolVersion());
            TemplateScaffolder.Scaffold(template, targetDir, pkgId, lang, sdkRoot, profile, sdkVersion);
            Console.WriteLine($"[BASALT-SDK] Created {template} ({lang}, profile={profile}) package '{pkgId}' in {targetDir}");
            return 0;
        }

        /// <summary>Handles `basalt-sdk build [&lt;dir&gt;] [--arch x64|arm64|both] [--out &lt;dir&gt;]`.</summary>
        /// <param name="args">CLI arguments.</param>
        /// <param name="sdkRoot">Resolved Basalt SDK source root path, or empty in out-of-tree tool mode.</param>
        /// <returns>Exit code `0` on success.</returns>
        private static int HandleBuild(string[] args, string sdkRoot)
        {
            string projDir = ResolveProjectDir(args);
            string arch = ReadFlag(args, "--arch", defaultValue: "x64").ToLowerInvariant();
            string outDir = Path.GetFullPath(ReadFlag(args, "--out", defaultValue: Path.Combine(projDir, "dist")));
            PackageManifestConfig cfg = PackageManifestConfig.Load(Path.Combine(projDir, "basalt.pkg.json"));
            NativeSipBuilder.BuildPackage(projDir, cfg, sdkRoot, arch, outDir);
            Console.WriteLine($"[BASALT-SDK] Built '{cfg.Id}' ({arch}, profile={cfg.Profile}) into {outDir}");
            return 0;
        }

        /// <summary>Handles `basalt-sdk pack [&lt;dir&gt;] [--stage &lt;dir&gt;] [--out &lt;file.bpkg&gt;] [--alias &lt;alias.bpkg&gt;] [--key &lt;file&gt; | --release-keys-dir &lt;dir&gt; | --official-test-key] [--timestamp &lt;sec&gt;]`.</summary>
        /// <param name="args">CLI arguments.</param>
        /// <param name="sdkRoot">Resolved Basalt SDK root path.</param>
        /// <returns>Exit code `0` on success.</returns>
        private static int HandlePack(string[] args, string sdkRoot)
        {
            _ = sdkRoot;
            string projDir = ResolveProjectDir(args);
            PackageManifestConfig cfg = PackageManifestConfig.Load(Path.Combine(projDir, "basalt.pkg.json"));
            string stageDir = Path.GetFullPath(ReadFlag(args, "--stage", defaultValue: Path.Combine(projDir, "dist")));
            string defaultOut = Path.Combine(stageDir, $"{cfg.Id}-{cfg.Version}.bpkg");
            string outFile = Path.GetFullPath(ReadFlag(args, "--out", defaultValue: defaultOut));
            string aliasFlag = ReadFlag(args, "--alias", defaultValue: string.Empty);
            string keyFile = ReadFlag(args, "--key", defaultValue: string.Empty);
            string releaseKeysDir = ReadFlag(args, "--release-keys-dir", defaultValue: string.Empty);
            bool officialTestKey = HasFlag(args, "--official-test-key");
            ulong timestampSec = ReadOptionalTimestamp(args);
            int bytes = BundlePackerAndRunner.PackBundle(projDir, cfg, stageDir, outFile, keyFile, timestampSec, officialTestKey, releaseKeysDir);
            Console.WriteLine($"[BASALT-SDK] Packed signed .bpkg '{outFile}' ({bytes} bytes)");
            if (!string.IsNullOrWhiteSpace(aliasFlag))
            {
                string outDir = Path.GetDirectoryName(outFile) ?? stageDir;
                string aliasPath = Path.IsPathRooted(aliasFlag) ? Path.GetFullPath(aliasFlag) : Path.GetFullPath(Path.Combine(outDir, aliasFlag));
                if (!string.Equals(aliasPath, outFile, StringComparison.Ordinal))
                {
                    string aliasParent = Path.GetDirectoryName(aliasPath);
                    if (!string.IsNullOrEmpty(aliasParent))
                    {
                        Directory.CreateDirectory(aliasParent);
                    }
                    File.Copy(outFile, aliasPath, overwrite: true);
                    Console.WriteLine($"[BASALT-SDK] Wrote .bpkg alias '{aliasPath}' ({bytes} bytes)");
                }
            }
            return 0;
        }

        /// <summary>Handles `basalt-sdk sign &lt;in.bpkg&gt; (--key &lt;file&gt; | --release-keys-dir &lt;dir&gt; | --official-test-key) [--timestamp &lt;sec&gt;] [--out &lt;out.bpkg&gt;]`.</summary>
        /// <param name="args">CLI arguments.</param>
        /// <returns>Exit code `0` on success.</returns>
        private static int HandleSign(string[] args)
        {
            if (args.Length < 2)
            {
                throw new InvalidOperationException("Usage: basalt-sdk sign <in.bpkg> (--key <keyfile> | --release-keys-dir <dir> | --official-test-key) [--timestamp <sec>] [--out <out.bpkg>]");
            }
            string inPath = Path.GetFullPath(args[1]);
            string keyFile = ReadFlag(args, "--key", defaultValue: string.Empty);
            string releaseKeysDir = ReadFlag(args, "--release-keys-dir", defaultValue: string.Empty);
            bool officialTestKey = HasFlag(args, "--official-test-key");
            ulong timestampSec = ReadOptionalTimestamp(args);
            string outPath = Path.GetFullPath(ReadFlag(args, "--out", defaultValue: inPath));
            int bytes = BundlePackerAndRunner.ResignBundle(inPath, outPath, keyFile, timestampSec, releaseKeysDir, officialTestKey);
            Console.WriteLine($"[BASALT-SDK] Signed .bpkg '{outPath}' ({bytes} bytes)");
            return 0;
        }

        /// <summary>Handles `basalt-sdk keygen &lt;out.key&gt; [--seed-label &lt;label&gt;]`.</summary>
        /// <param name="args">CLI arguments.</param>
        /// <returns>Exit code `0` on success.</returns>
        private static int HandleKeygen(string[] args)
        {
            if (args.Length < 2)
            {
                throw new InvalidOperationException("Usage: basalt-sdk keygen <out.key> [--seed-label <label>]");
            }
            string outKey = Path.GetFullPath(args[1]);
            string label = ReadFlag(args, "--seed-label", defaultValue: string.Empty);
            ulong fp = BundlePackerAndRunner.GenerateKeyFile(outKey, label);
            Console.WriteLine($"[BASALT-SDK] Generated hybrid Ed448+ML-DSA-87 publisher key '{outKey}' (fp=0x{fp:X16})");
            return 0;
        }

        /// <summary>Handles `basalt-sdk run [&lt;dir&gt;] [--arch x64]`.</summary>
        /// <param name="args">CLI arguments.</param>
        /// <param name="sdkRoot">Resolved Basalt SDK source root path, or empty in out-of-tree mode.</param>
        /// <returns>Exit code `0` on success.</returns>
        private static int HandleRun(string[] args, string sdkRoot)
        {
            string projDir = ResolveProjectDir(args);
            PackageManifestConfig cfg = PackageManifestConfig.Load(Path.Combine(projDir, "basalt.pkg.json"));
            string stageDir = Path.Combine(projDir, "dist");
            string bpkgPath = Path.Combine(stageDir, $"{cfg.Id}-{cfg.Version}.bpkg");
            if (!File.Exists(bpkgPath))
            {
                NativeSipBuilder.BuildPackage(projDir, cfg, sdkRoot, "x64", stageDir);
                _ = BundlePackerAndRunner.PackBundle(projDir, cfg, stageDir, bpkgPath);
            }
            BundlePackerAndRunner.LaunchQemuPreview(string.IsNullOrEmpty(sdkRoot) ? Directory.GetCurrentDirectory() : sdkRoot, bpkgPath);
            return 0;
        }

        /// <summary>Resolves the Basalt SDK source root directory from `--sdk-root`, `BASALT_SDK_ROOT`, or walking upward from current directory, returning empty when running out-of-tree.</summary>
        /// <param name="args">CLI arguments.</param>
        /// <returns>Absolute Basalt SDK source root path when present, or empty string for bundled tool mode.</returns>
        internal static string ResolveSdkRoot(string[] args)
        {
            string fromFlag = ReadFlag(args, "--sdk-root", defaultValue: string.Empty);
            if (!string.IsNullOrEmpty(fromFlag))
            {
                return Path.GetFullPath(fromFlag);
            }
            string fromEnv = Environment.GetEnvironmentVariable("BASALT_SDK_ROOT");
            if (!string.IsNullOrEmpty(fromEnv))
            {
                return Path.GetFullPath(fromEnv);
            }
            string cur = Directory.GetCurrentDirectory();
            while (!string.IsNullOrEmpty(cur))
            {
                if (NativeSipBuilder.IsSourceTreeSdkRoot(cur))
                {
                    return cur;
                }
                cur = Path.GetDirectoryName(cur);
            }
            return string.Empty;
        }

        /// <summary>Resolves the target package directory from positional `args[1]` or current working directory.</summary>
        /// <param name="args">CLI arguments.</param>
        /// <returns>Absolute package directory path.</returns>
        private static string ResolveProjectDir(string[] args)
        {
            if (args.Length >= 2 && !args[1].StartsWith("-", StringComparison.Ordinal))
            {
                return Path.GetFullPath(args[1]);
            }
            return Directory.GetCurrentDirectory();
        }

        /// <summary>Reads the value following an optional `--flag value` argument pair.</summary>
        /// <param name="args">CLI arguments.</param>
        /// <param name="flagName">Flag name including leading dashes.</param>
        /// <param name="defaultValue">Fallback value when absent.</param>
        /// <returns>Matched flag value or <paramref name="defaultValue"/>.</returns>
        private static string ReadFlag(string[] args, string flagName, string defaultValue)
        {
            for (int i = 0; i < args.Length - 1; i++)
            {
                if (string.Equals(args[i], flagName, StringComparison.Ordinal))
                {
                    return args[i + 1];
                }
            }
            return defaultValue;
        }

        /// <summary>Returns true when a boolean CLI flag is present in <paramref name="args"/>.</summary>
        /// <param name="args">CLI arguments.</param>
        /// <param name="flagName">Flag name including leading dashes.</param>
        /// <returns>True when present.</returns>
        private static bool HasFlag(string[] args, string flagName)
        {
            for (int i = 0; i < args.Length; i++)
            {
                if (string.Equals(args[i], flagName, StringComparison.Ordinal))
                {
                    return true;
                }
            }
            return false;
        }

        /// <summary>Parses an optional `--timestamp &lt;uint64&gt;` CLI override, returning `0` when omitted.</summary>
        /// <param name="args">CLI arguments.</param>
        /// <returns>Parsed unsigned 64-bit timestamp or `0` when absent.</returns>
        private static ulong ReadOptionalTimestamp(string[] args)
        {
            string raw = ReadFlag(args, "--timestamp", defaultValue: string.Empty);
            if (string.IsNullOrEmpty(raw))
            {
                return 0UL;
            }
            if (!ulong.TryParse(raw, NumberStyles.None, CultureInfo.InvariantCulture, out ulong parsed) || parsed == 0UL)
            {
                throw new InvalidOperationException($"Invalid --timestamp value '{raw}' (expected positive unsigned 64-bit integer)");
            }
            return parsed;
        }

        /// <summary>Prints concise CLI usage summary to standard output.</summary>
        private static void PrintUsage()
        {
            Console.WriteLine($"Basalt SDK CLI (basalt-sdk {NativeSipBuilder.GetToolVersion()})");
            Console.WriteLine("  basalt-sdk new app|service|driver|bundle <dir> --id <pub.name> [--lang cs|fs|gs] [--profile zero-gc|full-bcl] [--sdk-version <ver>]");
            Console.WriteLine("  basalt-sdk build [<dir>] [--arch x64|arm64|both] [--out <dir>]");
            Console.WriteLine("  basalt-sdk pack [<dir>] [--stage <dir>] [--out <file.bpkg>] [--alias <alias.bpkg>] [--key <keyfile> | --release-keys-dir <dir> | --official-test-key] [--timestamp <sec>]");
            Console.WriteLine("  basalt-sdk sign <in.bpkg> (--key <keyfile> | --release-keys-dir <dir> | --official-test-key) [--timestamp <sec>] [--out <out.bpkg>]");
            Console.WriteLine("  basalt-sdk keygen <out.key> [--seed-label <label>]");
            Console.WriteLine("  basalt-sdk run [<dir>]");
            Console.WriteLine("  basalt-sdk --version");
        }
    }
}
