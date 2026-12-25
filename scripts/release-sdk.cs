#!/usr/bin/env dotnet
#:property TargetFramework=net11.0
#:property Nullable=enable
#:property ImplicitUsings=enable
#:property PublishAot=false

using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Compression;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

return ReleaseSdkScript.Run(args);

static partial class ReleaseSdkScript
{
    private const string NuGetSourceUrl = "https://api.nuget.org/v3/index.json";

    private static readonly string[] RequiredSdkEntries =
    [
        "lib/net11.0/Basalt.Sdk.dll",
        "lib/net11.0/Basalt.Sdk.xml",
        "lib/net11.0/Basalt.Sdk.Abi.dll",
        "lib/net11.0/Basalt.Sdk.Abi.xml",
        "lib/net11.0/Basalt.Sip.Heap.dll",
        "lib/net11.0/Basalt.Sip.Heap.xml",
        "build/Basalt.Sdk.props",
        "buildTransitive/Basalt.Sdk.props"
    ];

    private static readonly string[] RequiredCliEntries =
    [
        "tools/net11.0/any/Basalt.Sdk.Cli.dll",
        "tools/net11.0/any/Basalt.ImageBuilder.dll",
        "tools/net11.0/any/substrate/Basalt.ZeroCore.dll",
        "tools/net11.0/any/substrate/System.Runtime.dll",
        "tools/net11.0/any/substrate/System.Runtime.InteropServices.dll",
        "tools/net11.0/any/substrate/Basalt.Sip.Heap.dll",
        "tools/net11.0/any/substrate/Basalt.Sip.Runtime.dll",
        "tools/net11.0/any/substrate/Basalt.Sdk.Abi.dll",
        "tools/net11.0/any/substrate/Basalt.Sdk.dll",
        "tools/net11.0/any/substrate/sip_abi_x64.obj",
        "tools/net11.0/any/substrate/sip_abi_arm64.obj",
        "tools/net11.0/any/substrate/pal_entry_x64.obj",
        "tools/net11.0/any/substrate/pal_mem_x64.obj",
        "tools/net11.0/any/substrate/pal_sync_x64.obj",
        "tools/net11.0/any/substrate/pal_entry_arm64.obj",
        "tools/net11.0/any/substrate/pal_mem_arm64.obj",
        "tools/net11.0/any/substrate/pal_sync_arm64.obj"
    ];

    internal static int Run(string[] args)
    {
        if (args.Length == 0 || args[0] is "--help" or "-h" or "help")
        {
            PrintUsage();
            return 0;
        }

        string command = args[0];
        if (!TryParseOptions(args.AsSpan(1), out Options opts, out string? error))
        {
            Console.Error.WriteLine($"[FAIL] {error}");
            return 1;
        }

        try
        {
            string repoRoot = ResolveRepoRoot();
            return command switch
            {
                "pack" => RunPack(repoRoot, opts),
                "verify" => RunVerify(opts),
                "tag" => RunTag(repoRoot, opts),
                "publish" => RunPublish(opts),
                _ => FailUnknownCommand(command)
            };
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[FAIL] {ex.Message}");
            return 1;
        }
    }

    private static int RunPack(string repoRoot, Options opts)
    {
        string version = NormalizeVersion(opts.Version);
        string outDir = RequireOutsideRepo(opts.OutDir, "--out-dir", repoRoot);
        EnsureCleanWorktree(repoRoot, opts.AllowDirty);
        Directory.CreateDirectory(outDir);

        string sdkCsproj = Path.Combine("user", "Sdk", "Basalt.Sdk", "Basalt.Sdk.csproj");
        string cliCsproj = Path.Combine("tools", "Basalt.Sdk.Cli", "Basalt.Sdk.Cli.csproj");
        RunChecked("dotnet", ["pack", sdkCsproj, "-c", "Release", "-warnaserror", $"-p:Version={version}", "-o", outDir, "-nologo"], repoRoot);
        RunChecked("dotnet", ["pack", cliCsproj, "-c", "Release", "-warnaserror", $"-p:Version={version}", "-o", outDir, "-nologo"], repoRoot);

        VerifyPackageLayout(outDir, version);
        if (!opts.SkipVerify)
        {
            VerifyOutOfTreeBuild(outDir, version);
        }

        if (!opts.NoSums)
        {
            string sumsPath = Path.Combine(outDir, "SDK-SHA256SUMS");
            WriteSdkSums(outDir, version, sumsPath);
            Console.WriteLine($"[SDK] Checksums written to {sumsPath}");
        }

        Console.WriteLine($"[SDK] Staged Basalt.Sdk and Basalt.Sdk.Cli {version} in {outDir}");
        return 0;
    }

    private static int RunVerify(Options opts)
    {
        string version = NormalizeVersion(opts.Version);
        string sdkDir = Path.GetFullPath(RequireOption(opts.SdkDir, "--sdk-dir"));
        VerifyPackageLayout(sdkDir, version);
        VerifyOutOfTreeBuild(sdkDir, version);
        Console.WriteLine($"[SDK] Verified Basalt.Sdk and Basalt.Sdk.Cli {version} in {sdkDir}");
        return 0;
    }

    private static int RunTag(string repoRoot, Options opts)
    {
        string version = NormalizeVersion(opts.Version);
        string tag = $"sdk-v{version}";
        EnsureCleanWorktree(repoRoot, opts.AllowDirty);

        string existing = CaptureGitOutput(repoRoot, ["tag", "--list", tag]);
        if (!string.IsNullOrEmpty(existing))
        {
            throw new InvalidOperationException($"Tag already exists locally: {tag}");
        }

        string tagFlag = opts.Sign ? "-s" : "-a";
        RunChecked("git", ["tag", tagFlag, tag, "-m", $"Basalt SDK v{version}"], repoRoot);
        Console.WriteLine($"[SDK] Created tag {tag}");

        if (opts.Push)
        {
            string remote = RequireOption(opts.Remote, "--remote");
            RunChecked("git", ["remote", "get-url", remote], repoRoot);
            RunChecked("git", ["push", remote, $"refs/tags/{tag}"], repoRoot);
            Console.WriteLine($"[SDK] Pushed {tag} to {remote}");
        }

        return 0;
    }

    private static int RunPublish(Options opts)
    {
        string version = NormalizeVersion(opts.Version);
        string sdkDir = Path.GetFullPath(RequireOption(opts.SdkDir, "--sdk-dir"));
        if (!Directory.Exists(sdkDir))
        {
            throw new InvalidOperationException($"SDK directory does not exist: {sdkDir}");
        }

        VerifyExistingSumsIfPresent(sdkDir, version);
        VerifyPackageLayout(sdkDir, version);
        if (!opts.SkipVerify)
        {
            VerifyOutOfTreeBuild(sdkDir, version);
        }

        string sdkPkg = Path.Combine(sdkDir, $"Basalt.Sdk.{version}.nupkg");
        string cliPkg = Path.Combine(sdkDir, $"Basalt.Sdk.Cli.{version}.nupkg");
        string ghExe = ResolveGhExecutable();

        if (!string.IsNullOrWhiteSpace(opts.GitHubTag))
        {
            string tag = opts.GitHubTag.Trim();
            string sdkSums = Path.Combine(sdkDir, "SDK-SHA256SUMS");
            if (opts.CreateRelease)
            {
                if (!File.Exists(sdkSums))
                {
                    WriteSdkSums(sdkDir, version, sdkSums);
                }

                string? tempNotesPath = null;
                string notesPath;
                if (!string.IsNullOrWhiteSpace(opts.NotesFile))
                {
                    notesPath = Path.GetFullPath(opts.NotesFile);
                    if (!File.Exists(notesPath))
                    {
                        throw new InvalidOperationException($"Release notes file does not exist: {notesPath}");
                    }
                }
                else
                {
                    tempNotesPath = Path.Combine(Path.GetTempPath(), $"basalt-sdk-notes-{Guid.NewGuid():N}.md");
                    string osLine = string.IsNullOrWhiteSpace(opts.OsVersion)
                        ? string.Empty
                        : $" matching Basalt Base OS v{NormalizeVersion(opts.OsVersion)}";
                    string notes = $"""
                        # Basalt SDK v{version}

                        Out-of-tree Ring-3 SDK library and self-contained CLI tool{osLine}.

                        - `Basalt.Sdk.{version}.nupkg`: Ring-3 SDK library bundling `Basalt.Sdk`, `Basalt.Sdk.Abi`, `Basalt.Sip.Heap`, XML docs, and transitive build defaults.
                        - `Basalt.Sdk.Cli.{version}.nupkg`: Self-contained `basalt-sdk` .NET tool bundling precompiled `x64` and `arm64` Ring-3 substrate binaries.
                        - `SDK-SHA256SUMS`: SHA-256 checksums for both packages.

                        Install from NuGet.org:

                        ```sh
                        dotnet tool install -g Basalt.Sdk.Cli --version {version}
                        ```
                        """;
                    File.WriteAllText(tempNotesPath, notes.Replace("\r\n", "\n", StringComparison.Ordinal) + "\n", new UTF8Encoding(false));
                    notesPath = tempNotesPath;
                }

                try
                {
                    List<string> ghArgs = ["release", "create", tag, sdkPkg, cliPkg, sdkSums, "--verify-tag", "--title", $"Basalt SDK v{version}", "--notes-file", notesPath];
                    if (!string.IsNullOrWhiteSpace(opts.Repo))
                    {
                        ghArgs.AddRange(["--repo", opts.Repo]);
                    }
                    if (opts.Prerelease || version.Contains('-', StringComparison.Ordinal))
                    {
                        ghArgs.Add("--prerelease");
                    }
                    else if (!opts.Draft && opts.NotLatest)
                    {
                        ghArgs.Add("--latest=false");
                    }
                    if (opts.Draft)
                    {
                        ghArgs.Add("--draft");
                    }
                    RunChecked(ghExe, ghArgs, sdkDir);
                    Console.WriteLine($"[SDK] Created GitHub Release {tag} for Basalt SDK v{version}");
                }
                finally
                {
                    if (tempNotesPath != null && File.Exists(tempNotesPath))
                    {
                        File.Delete(tempNotesPath);
                    }
                }
            }
            else
            {
                List<string> ghArgs = ["release", "upload", tag, sdkPkg, cliPkg];
                if (File.Exists(sdkSums))
                {
                    ghArgs.Add(sdkSums);
                }
                ghArgs.Add("--clobber");
                if (!string.IsNullOrWhiteSpace(opts.Repo))
                {
                    ghArgs.AddRange(["--repo", opts.Repo]);
                }
                RunChecked(ghExe, ghArgs, sdkDir);
                Console.WriteLine($"[SDK] Uploaded SDK .nupkg assets to GitHub Release {tag}");
            }
        }
        else if (opts.CreateRelease)
        {
            throw new InvalidOperationException("--create-release requires --github-tag <tag>.");
        }

        if (!opts.SkipNuGet)
        {
            string? apiKey = string.IsNullOrWhiteSpace(opts.NuGetApiKey)
                ? Environment.GetEnvironmentVariable("NUGET_API_KEY")
                : opts.NuGetApiKey;
            if (string.IsNullOrWhiteSpace(apiKey))
            {
                throw new InvalidOperationException("Missing NuGet API key. Pass --nuget-api-key <key> or set NUGET_API_KEY.");
            }

            foreach (string pkg in new[] { sdkPkg, cliPkg })
            {
                RunChecked(
                    "dotnet",
                    ["nuget", "push", pkg, "--api-key", apiKey, "--source", NuGetSourceUrl, "--skip-duplicate"],
                    sdkDir);
            }
            Console.WriteLine($"[SDK] Pushed Basalt.Sdk and Basalt.Sdk.Cli {version} to NuGet.org");
        }

        return 0;
    }

    private static void VerifyPackageLayout(string sdkDir, string version)
    {
        string sdkPkg = Path.Combine(sdkDir, $"Basalt.Sdk.{version}.nupkg");
        string cliPkg = Path.Combine(sdkDir, $"Basalt.Sdk.Cli.{version}.nupkg");
        VerifyZipEntries(sdkPkg, RequiredSdkEntries);
        VerifyZipEntries(cliPkg, RequiredCliEntries);
    }

    private static void VerifyZipEntries(string nupkgPath, string[] required)
    {
        if (!File.Exists(nupkgPath))
        {
            throw new InvalidOperationException($"Expected NuGet package missing: {nupkgPath}");
        }

        using ZipArchive zip = ZipFile.OpenRead(nupkgPath);
        HashSet<string> entries = zip.Entries
            .Select(e => e.FullName.Replace('\\', '/'))
            .ToHashSet(StringComparer.Ordinal);
        foreach (string req in required)
        {
            if (!entries.Contains(req))
            {
                throw new InvalidOperationException($"{Path.GetFileName(nupkgPath)} missing required entry: {req}");
            }
        }
    }

    private static void VerifyOutOfTreeBuild(string sdkDir, string version)
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), $"basalt-sdk-verify-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        try
        {
            string toolDir = Path.Combine(tempRoot, "tool");
            string workDir = Path.Combine(tempRoot, "work");
            Directory.CreateDirectory(toolDir);
            Directory.CreateDirectory(workDir);

            RunChecked(
                "dotnet",
                ["tool", "install", "--tool-path", toolDir, "Basalt.Sdk.Cli", "--version", version, "--add-source", sdkDir, "--no-cache"],
                workDir);

            string nugetConfig = $"""
                <?xml version="1.0" encoding="utf-8"?>
                <configuration>
                  <packageSources>
                    <clear />
                    <add key="local-basalt" value="{sdkDir}" />
                    <add key="nuget.org" value="{NuGetSourceUrl}" />
                  </packageSources>
                </configuration>
                """;
            File.WriteAllText(Path.Combine(workDir, "nuget.config"), nugetConfig, new UTF8Encoding(false));

            Dictionary<string, string?> env = new(StringComparer.Ordinal)
            {
                ["BASALT_SDK_ROOT"] = null,
                ["BASALT_CLANG_PATH"] = Path.Combine(tempRoot, "disabled-clang")
            };

            string toolExe = Path.Combine(toolDir, OperatingSystem.IsWindows() ? "basalt-sdk.exe" : "basalt-sdk");
            if (!OperatingSystem.IsWindows())
            {
                string noClangBin = Path.Combine(tempRoot, "no-clang-bin");
                Directory.CreateDirectory(noClangBin);
                string dotnetPath = ResolveOnPath("dotnet");
                string lldLinkPath = ResolveOnPath("lld-link");
                File.CreateSymbolicLink(Path.Combine(noClangBin, "dotnet"), dotnetPath);
                File.CreateSymbolicLink(Path.Combine(noClangBin, "lld-link"), lldLinkPath);
                env["PATH"] = $"{noClangBin}{Path.PathSeparator}{toolDir}";
            }

            string appDir = Path.Combine(workDir, "hello");
            string out1 = Path.Combine(workDir, "out1");
            string out2 = Path.Combine(workDir, "out2");

            RunChecked(toolExe, ["--version"], workDir, env);
            RunChecked(toolExe, ["new", "app", appDir, "--id", "acme.hello"], workDir, env);
            RunChecked(toolExe, ["build", appDir, "--arch", "both", "--out", out1], workDir, env);
            RunChecked(toolExe, ["build", appDir, "--arch", "both", "--out", out2], workDir, env);
            RunChecked(toolExe, ["pack", appDir, "--stage", out1, "--alias", "hello.bpkg"], workDir, env);

            VerifyDeterministicPe(Path.Combine(out1, "bin", "x64", "HELLO.EXE"), Path.Combine(out2, "bin", "x64", "HELLO.EXE"), 0x8664);
            VerifyDeterministicPe(Path.Combine(out1, "bin", "arm64", "HELLO.EXE"), Path.Combine(out2, "bin", "arm64", "HELLO.EXE"), 0xAA64);

            string primaryBpkg = Path.Combine(out1, "acme.hello-1.0.0.bpkg");
            string aliasBpkg = Path.Combine(out1, "hello.bpkg");
            if (!string.Equals(ComputeSha256Hex(primaryBpkg), ComputeSha256Hex(aliasBpkg), StringComparison.Ordinal))
            {
                throw new InvalidOperationException("Packed .bpkg alias checksum mismatch");
            }
            Console.WriteLine($"[SDK] Isolated zero-clang dual-arch /Brepro and W^X verification passed (version={version})");
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    private static void VerifyDeterministicPe(string path1, string path2, ushort expectedMachine)
    {
        byte[] d1 = File.ReadAllBytes(path1);
        byte[] d2 = File.ReadAllBytes(path2);
        string h1 = Convert.ToHexStringLower(SHA256.HashData(d1));
        string h2 = Convert.ToHexStringLower(SHA256.HashData(d2));
        if (!string.Equals(h1, h2, StringComparison.Ordinal))
        {
            throw new InvalidOperationException($"Non-deterministic PE output: {path1} ({h1} != {h2})");
        }
        if (d1.Length < 0x40 || d1[0] != (byte)'M' || d1[1] != (byte)'Z')
        {
            throw new InvalidOperationException($"Invalid MZ header: {path1}");
        }

        int peOff = BinaryPrimitives.ReadInt32LittleEndian(d1.AsSpan(0x3C, 4));
        if (peOff <= 0 || peOff + 24 > d1.Length ||
            d1[peOff] != (byte)'P' || d1[peOff + 1] != (byte)'E' || d1[peOff + 2] != 0 || d1[peOff + 3] != 0)
        {
            throw new InvalidOperationException($"Invalid PE signature: {path1}");
        }

        ushort machine = BinaryPrimitives.ReadUInt16LittleEndian(d1.AsSpan(peOff + 4, 2));
        ushort numSections = BinaryPrimitives.ReadUInt16LittleEndian(d1.AsSpan(peOff + 6, 2));
        ushort optSize = BinaryPrimitives.ReadUInt16LittleEndian(d1.AsSpan(peOff + 20, 2));
        if (machine != expectedMachine)
        {
            throw new InvalidOperationException($"{path1}: unexpected PE machine 0x{machine:X4} (expected 0x{expectedMachine:X4})");
        }

        int secOff = peOff + 24 + optSize;
        for (int i = 0; i < numSections; i++)
        {
            uint chars = BinaryPrimitives.ReadUInt32LittleEndian(d1.AsSpan(secOff + i * 40 + 36, 4));
            if ((chars & 0x80000000U) != 0 && (chars & 0x20000000U) != 0)
            {
                throw new InvalidOperationException($"W^X violation in {path1} section {i}");
            }
        }
    }

    private static void WriteSdkSums(string sdkDir, string version, string sumsPath)
    {
        string[] names = [$"Basalt.Sdk.{version}.nupkg", $"Basalt.Sdk.Cli.{version}.nupkg"];
        StringBuilder sb = new();
        foreach (string name in names)
        {
            string hex = ComputeSha256Hex(Path.Combine(sdkDir, name));
            sb.Append(hex).Append("  ").Append(name).Append('\n');
        }
        File.WriteAllText(sumsPath, sb.ToString(), new UTF8Encoding(false));
    }

    private static void VerifyExistingSumsIfPresent(string sdkDir, string version)
    {
        string? sumsPath = File.Exists(Path.Combine(sdkDir, "SDK-SHA256SUMS"))
            ? Path.Combine(sdkDir, "SDK-SHA256SUMS")
            : File.Exists(Path.Combine(sdkDir, "SHA256SUMS"))
                ? Path.Combine(sdkDir, "SHA256SUMS")
                : null;
        if (sumsPath == null)
        {
            return;
        }

        HashSet<string> expectedNames = new(StringComparer.Ordinal)
        {
            $"Basalt.Sdk.{version}.nupkg",
            $"Basalt.Sdk.Cli.{version}.nupkg"
        };
        int checkedCount = 0;
        foreach (string rawLine in File.ReadAllLines(sumsPath))
        {
            string line = rawLine.Trim();
            if (line.Length == 0)
            {
                continue;
            }
            int sep = line.IndexOf("  ", StringComparison.Ordinal);
            if (sep <= 0)
            {
                throw new InvalidOperationException($"Malformed checksum line in {sumsPath}: {rawLine}");
            }
            string expected = line[..sep].ToLowerInvariant();
            string name = line[(sep + 2)..];
            if (!expectedNames.Contains(name))
            {
                continue;
            }
            string actual = ComputeSha256Hex(Path.Combine(sdkDir, name));
            if (!string.Equals(expected, actual, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"SHA-256 mismatch for {name}: expected {expected}, actual {actual}");
            }
            checkedCount++;
        }

        if (checkedCount != expectedNames.Count)
        {
            throw new InvalidOperationException($"{sumsPath} does not cover both Basalt.Sdk and Basalt.Sdk.Cli {version}");
        }
    }

    private static string ResolveGhExecutable()
    {
        string? overridePath = Environment.GetEnvironmentVariable("BASALT_GH_PATH");
        return string.IsNullOrWhiteSpace(overridePath) ? "gh" : overridePath.Trim();
    }

    private static string CaptureGitOutput(string workingDir, IReadOnlyList<string> args)
    {
        ProcessStartInfo psi = new("git")
        {
            WorkingDirectory = workingDir,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        foreach (string arg in args)
        {
            psi.ArgumentList.Add(arg);
        }
        using Process proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start git.");
        string stdout = proc.StandardOutput.ReadToEnd();
        string stderr = proc.StandardError.ReadToEnd();
        proc.WaitForExit();
        if (proc.ExitCode != 0)
        {
            throw new InvalidOperationException($"git {string.Join(' ', args)} failed ({proc.ExitCode}): {stderr.Trim()}");
        }
        return stdout.Trim();
    }

    private static string ResolveOnPath(string exeName)
    {
        string pathEnv = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
        foreach (string dir in pathEnv.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
        {
            string candidate = Path.Combine(dir, exeName);
            if (File.Exists(candidate))
            {
                return Path.GetFullPath(candidate);
            }
        }
        throw new InvalidOperationException($"Required tool not found on PATH: {exeName}");
    }

    private static string ComputeSha256Hex(string filePath)
    {
        using FileStream fs = File.OpenRead(filePath);
        return Convert.ToHexStringLower(SHA256.HashData(fs));
    }

    private static string NormalizeVersion(string? raw)
    {
        string value = RequireOption(raw, "--version").Trim();
        if (value.StartsWith('v') || value.StartsWith('V'))
        {
            value = value[1..];
        }
        if (!SemverRegex().IsMatch(value))
        {
            throw new InvalidOperationException($"Invalid semver version: {raw}");
        }
        return value;
    }

    private static string RequireOption(string? value, string flag)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new InvalidOperationException($"Missing required option: {flag}");
        }
        return value;
    }

    private static string RequireOutsideRepo(string? path, string flag, string repoRoot)
    {
        string fullPath = Path.GetFullPath(RequireOption(path, flag))
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        string fullRepo = Path.GetFullPath(repoRoot)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        StringComparison cmp = OperatingSystem.IsWindows()
            ? StringComparison.OrdinalIgnoreCase
            : StringComparison.Ordinal;

        string repoPrefix = fullRepo + Path.DirectorySeparatorChar;
        if (string.Equals(fullPath, fullRepo, cmp) || fullPath.StartsWith(repoPrefix, cmp))
        {
            throw new InvalidOperationException($"{flag} must be strictly outside the repository root: {fullPath}");
        }
        return fullPath;
    }

    private static void EnsureCleanWorktree(string repoRoot, bool allowDirty)
    {
        if (allowDirty)
        {
            return;
        }
        ProcessStartInfo psi = new("git")
        {
            WorkingDirectory = repoRoot,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        psi.ArgumentList.Add("status");
        psi.ArgumentList.Add("--porcelain");
        using Process proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start git.");
        string stdout = proc.StandardOutput.ReadToEnd();
        proc.WaitForExit();
        if (proc.ExitCode != 0 || !string.IsNullOrWhiteSpace(stdout))
        {
            throw new InvalidOperationException("Git working tree is dirty. Commit or stash changes, or pass --allow-dirty.");
        }
    }

    private static string ResolveRepoRoot([CallerFilePath] string scriptPath = "")
    {
        if (!string.IsNullOrEmpty(scriptPath))
        {
            string? scriptDir = Path.GetDirectoryName(Path.GetFullPath(scriptPath));
            string? parent = scriptDir != null ? Path.GetDirectoryName(scriptDir) : null;
            if (parent != null && IsRepoRoot(parent))
            {
                return parent;
            }
        }

        string? dir = Environment.CurrentDirectory;
        while (dir != null)
        {
            if (IsRepoRoot(dir))
            {
                return dir;
            }
            dir = Path.GetDirectoryName(dir);
        }
        throw new InvalidOperationException("Unable to locate Basalt repository root.");
    }

    private static bool IsRepoRoot(string dir) =>
        File.Exists(Path.Combine(dir, "tools", "Basalt.Sdk.Cli", "Basalt.Sdk.Cli.csproj"));

    private static void RunChecked(
        string fileName,
        IReadOnlyList<string> args,
        string workingDir,
        Dictionary<string, string?>? envOverrides = null)
    {
        ProcessStartInfo psi = new(fileName)
        {
            WorkingDirectory = workingDir,
            UseShellExecute = false
        };
        foreach (string arg in args)
        {
            psi.ArgumentList.Add(arg);
        }
        if (envOverrides != null)
        {
            foreach (KeyValuePair<string, string?> kv in envOverrides)
            {
                if (kv.Value == null)
                {
                    psi.Environment.Remove(kv.Key);
                }
                else
                {
                    psi.Environment[kv.Key] = kv.Value;
                }
            }
        }

        using Process proc = Process.Start(psi)
            ?? throw new InvalidOperationException($"Failed to start process: {fileName}");
        proc.WaitForExit();
        if (proc.ExitCode != 0)
        {
            throw new InvalidOperationException($"Command failed with exit code {proc.ExitCode}: {fileName} {string.Join(' ', args)}");
        }
    }

    private static int FailUnknownCommand(string command)
    {
        Console.Error.WriteLine($"[FAIL] Unknown command: {command}");
        PrintUsage();
        return 1;
    }

    private static void PrintUsage()
    {
        Console.WriteLine("""
            Usage: dotnet run scripts/release-sdk.cs -- <command> [options]

            Commands:
              pack     --version <ver> --out-dir <dir> [--skip-verify] [--no-sums] [--allow-dirty]
              verify   --version <ver> --sdk-dir <dir>
              tag      --version <ver> [--remote <name>] [--sign] [--push] [--allow-dirty]
              publish  --version <ver> --sdk-dir <dir> [--nuget-api-key <key>] [--github-tag <tag>] [--create-release] [--not-latest] [--os-version <ver>] [--notes-file <path>] [--repo <owner/repo>] [--prerelease] [--draft] [--skip-nuget] [--skip-verify]
            """);
    }

    private static bool TryParseOptions(ReadOnlySpan<string> args, out Options opts, out string? error)
    {
        string? version = null;
        string? outDir = null;
        string? sdkDir = null;
        string? nugetApiKey = null;
        string? githubTag = null;
        string? osVersion = null;
        string? notesFile = null;
        string? repo = null;
        string? remote = null;
        bool createRelease = false;
        bool notLatest = false;
        bool prerelease = false;
        bool draft = false;
        bool sign = false;
        bool push = false;
        bool skipVerify = false;
        bool skipNuGet = false;
        bool noSums = false;
        bool allowDirty = false;

        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            switch (arg)
            {
                case "--version" when i + 1 < args.Length:
                    version = args[++i];
                    break;
                case "--out-dir" when i + 1 < args.Length:
                    outDir = args[++i];
                    break;
                case "--sdk-dir" when i + 1 < args.Length:
                    sdkDir = args[++i];
                    break;
                case "--nuget-api-key" when i + 1 < args.Length:
                    nugetApiKey = args[++i];
                    break;
                case "--github-tag" when i + 1 < args.Length:
                    githubTag = args[++i];
                    break;
                case "--os-version" when i + 1 < args.Length:
                    osVersion = args[++i];
                    break;
                case "--notes-file" when i + 1 < args.Length:
                    notesFile = args[++i];
                    break;
                case "--repo" when i + 1 < args.Length:
                    repo = args[++i];
                    break;
                case "--remote" when i + 1 < args.Length:
                    remote = args[++i];
                    break;
                case "--create-release":
                    createRelease = true;
                    break;
                case "--not-latest":
                    notLatest = true;
                    break;
                case "--prerelease":
                    prerelease = true;
                    break;
                case "--draft":
                    draft = true;
                    break;
                case "--sign":
                    sign = true;
                    break;
                case "--push":
                    push = true;
                    break;
                case "--skip-verify":
                    skipVerify = true;
                    break;
                case "--skip-nuget":
                    skipNuGet = true;
                    break;
                case "--no-sums":
                    noSums = true;
                    break;
                case "--allow-dirty":
                    allowDirty = true;
                    break;
                default:
                    opts = default;
                    error = $"Unknown or incomplete option: {arg}";
                    return false;
            }
        }

        opts = new Options(version, outDir, sdkDir, nugetApiKey, githubTag, osVersion, notesFile, repo, remote, createRelease, notLatest, prerelease, draft, sign, push, skipVerify, skipNuGet, noSums, allowDirty);
        error = null;
        return true;
    }

    [GeneratedRegex(@"^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$", RegexOptions.CultureInvariant)]
    private static partial Regex SemverRegex();

    private readonly record struct Options(
        string? Version,
        string? OutDir,
        string? SdkDir,
        string? NuGetApiKey,
        string? GitHubTag,
        string? OsVersion,
        string? NotesFile,
        string? Repo,
        string? Remote,
        bool CreateRelease,
        bool NotLatest,
        bool Prerelease,
        bool Draft,
        bool Sign,
        bool Push,
        bool SkipVerify,
        bool SkipNuGet,
        bool NoSums,
        bool AllowDirty);
}
