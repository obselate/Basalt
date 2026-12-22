#!/usr/bin/env dotnet
#:property TargetFramework=net11.0
#:property Nullable=enable
#:property ImplicitUsings=enable
#:property PublishAot=false

using System.Diagnostics;
using System.IO.Compression;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

return ReleaseScript.Run(args);

static partial class ReleaseScript
{
    private static readonly string[] PrivateExtensions = [".pem", ".key", ".seed", ".der"];
    private static readonly string[] SecBootPublicFiles =
    [
        "PK.cer", "PK.esl", "PK.auth",
        "KEK.cer", "KEK.esl", "KEK.auth",
        "db.cer", "db.esl", "db.auth"
    ];
    private static readonly string[] AnchorPublicFiles =
    [
        "ANCHORS.txt",
        "db.modulus.bin",
        "tier1-root.anchor.bin",
        "tier1-root.pub.bin"
    ];
    private static readonly string[] AllowedArchs = ["all", "x64", "arm64"];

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
                "keygen" => RunKeygen(repoRoot, opts),
                "unsigned" => RunUnsigned(repoRoot, opts),
                "build" => RunBuild(repoRoot, opts),
                "tag" => RunTag(repoRoot, opts),
                "publish" => RunPublish(opts),
                "all" => RunAll(repoRoot, opts),
                _ => FailUnknownCommand(command)
            };
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[FAIL] {ex.Message}");
            return 1;
        }
    }

    private static int RunKeygen(string repoRoot, Options opts)
    {
        string keysDir = RequireOutsideRepo(opts.KeysDir, "--keys-dir", repoRoot);
        RunChecked(
            "dotnet",
            ["run", "--project", "tools/Basalt.ImageBuilder/Basalt.ImageBuilder.csproj", "-c", "Release", "--", "--keygen-release-keys", keysDir],
            repoRoot);
        return 0;
    }

    private static int RunUnsigned(string repoRoot, Options opts)
    {
        string version = NormalizeVersion(opts.Version);
        string arch = NormalizeArch(opts.Arch);
        string anchorsDir = RequireOption(opts.AnchorsDir, "--anchors-dir");
        string fullAnchorsDir = Path.GetFullPath(anchorsDir);
        if (!Directory.Exists(fullAnchorsDir))
        {
            throw new InvalidOperationException($"Anchors directory does not exist: {fullAnchorsDir}");
        }

        string outRoot = RequireOutsideRepo(opts.OutDir, "--out-dir", repoRoot);
        EnsureCleanWorktree(repoRoot, opts.AllowDirty);

        string unsignedDir = Path.Combine(outRoot, $"unsigned-v{version}");
        string shortCommit = CaptureGitOutput(repoRoot, ["rev-parse", "--short=12", "HEAD"]);
        RunChecked(
            "dotnet",
            ["run", "--project", "tools/Basalt.ImageBuilder/Basalt.ImageBuilder.csproj", "-c", "Release", "--",
             "--arch", arch, "--base-only", "--unsigned-only",
             "--release-anchors-dir", fullAnchorsDir,
             "--os-version", version,
             "--os-commit", shortCommit,
             "--out-dir", unsignedDir],
            repoRoot);

        string[] builtArchs = arch == "all" ? ["x64", "arm64"] : [arch];
        foreach (string a in builtArchs)
        {
            string manifestPath = Path.Combine(unsignedDir, "unsigned", a, "UNSIGNED.sha256");
            if (!File.Exists(manifestPath))
            {
                throw new InvalidOperationException($"Expected manifest missing: {manifestPath}");
            }
            Console.WriteLine($"[UNSIGNED] {manifestPath}");
            Console.Write(File.ReadAllText(manifestPath));
        }

        return 0;
    }

    private static int RunBuild(string repoRoot, Options opts)
    {
        string version = NormalizeVersion(opts.Version);
        string arch = NormalizeArch(opts.Arch);
        string keysDir = RequireOutsideRepo(opts.KeysDir, "--keys-dir", repoRoot);
        if (!Directory.Exists(keysDir))
        {
            throw new InvalidOperationException($"Keys directory does not exist: {keysDir}");
        }

        string outRoot = RequireOutsideRepo(opts.OutDir, "--out-dir", repoRoot);
        EnsureCleanWorktree(repoRoot, opts.AllowDirty);

        if (!opts.SkipVerify)
        {
            RunChecked("bash", ["scripts/verify.sh"], repoRoot);
        }

        string commitSha = CaptureGitOutput(repoRoot, ["rev-parse", "HEAD"]);
        string shortCommit = CaptureGitOutput(repoRoot, ["rev-parse", "--short=12", "HEAD"]);
        string buildTmpDir = Path.Combine(outRoot, $"build-tmp-v{version}");
        string releaseDir = Path.Combine(outRoot, $"release-v{version}");

        if (Directory.Exists(buildTmpDir))
        {
            Directory.Delete(buildTmpDir, recursive: true);
        }
        Directory.CreateDirectory(buildTmpDir);

        try
        {
            RunChecked(
                "dotnet",
                ["run", "--project", "tools/Basalt.ImageBuilder/Basalt.ImageBuilder.csproj", "-c", "Release", "--",
                 "--arch", arch, "--base-only", "--release-signing",
                 "--release-keys-dir", keysDir,
                 "--os-version", version,
                 "--os-commit", shortCommit,
                 "--out-dir", buildTmpDir],
                repoRoot);

            if (Directory.Exists(releaseDir))
            {
                Directory.Delete(releaseDir, recursive: true);
            }
            Directory.CreateDirectory(releaseDir);

            List<string> assets = [];
            if (arch is "all" or "x64")
            {
                CopyAsset(
                    Path.Combine(buildTmpDir, "basalt-base-x64.iso"),
                    releaseDir,
                    $"basalt-v{version}-x64.iso",
                    assets);
                CopyAsset(
                    Path.Combine(buildTmpDir, "pkgs", "bundles", "basalt-base-ota-x64.bpkg"),
                    releaseDir,
                    $"basalt-v{version}-ota-x64.bpkg",
                    assets);
            }

            if (arch is "all" or "arm64")
            {
                CopyAsset(
                    Path.Combine(buildTmpDir, "basalt-arm64-base.iso"),
                    releaseDir,
                    $"basalt-v{version}-arm64.iso",
                    assets);
                CopyAsset(
                    Path.Combine(buildTmpDir, "pkgs", "bundles", "basalt-base-ota-arm64.bpkg"),
                    releaseDir,
                    $"basalt-v{version}-ota-arm64.bpkg",
                    assets);
            }

            string secBootZipName = $"basalt-v{version}-secboot.zip";
            string secBootZipPath = Path.Combine(releaseDir, secBootZipName);
            string secBootDir = Path.Combine(buildTmpDir, "secboot");
            string anchorsDir = Path.Combine(keysDir, "public-anchors");
            BuildSecBootZip(secBootDir, anchorsDir, secBootZipPath);
            assets.Add(secBootZipName);

            string anchorsDst = Path.Combine(releaseDir, "ANCHORS.txt");
            string anchorsSrc = Path.Combine(anchorsDir, "ANCHORS.txt");
            if (File.Exists(anchorsSrc))
            {
                File.Copy(anchorsSrc, anchorsDst, overwrite: true);
            }
            else
            {
                WriteAnchorsFallback(secBootDir, anchorsDst);
            }
            assets.Add("ANCHORS.txt");

            string notesPath = Path.Combine(releaseDir, "RELEASE-NOTES.md");
            WriteReleaseNotes(notesPath, version, commitSha, arch, assets);
            assets.Add("RELEASE-NOTES.md");

            AssertNoPrivateFiles(releaseDir);

            string sumsPath = Path.Combine(releaseDir, "SHA256SUMS");
            WriteSha256Sums(releaseDir, sumsPath);

            Console.WriteLine($"[RELEASE] Staged Basalt v{version} in {releaseDir}");
            Console.WriteLine($"[RELEASE] Checksums written to {sumsPath}");
            return 0;
        }
        finally
        {
            if (Directory.Exists(buildTmpDir))
            {
                Directory.Delete(buildTmpDir, recursive: true);
            }
        }
    }

    private static int RunTag(string repoRoot, Options opts)
    {
        string version = NormalizeVersion(opts.Version);
        string tag = $"v{version}";
        string remote = string.IsNullOrWhiteSpace(opts.Remote) ? "origin" : opts.Remote;
        EnsureCleanWorktree(repoRoot, opts.AllowDirty);

        string existing = CaptureGitOutput(repoRoot, ["tag", "--list", tag]);
        if (!string.IsNullOrEmpty(existing))
        {
            throw new InvalidOperationException($"Tag already exists locally: {tag}");
        }

        string tagFlag = opts.Sign ? "-s" : "-a";
        RunChecked("git", ["tag", tagFlag, tag, "-m", $"Basalt {tag}"], repoRoot);
        Console.WriteLine($"[TAG] Created {tag}");

        if (opts.Push)
        {
            RunChecked("git", ["remote", "get-url", remote], repoRoot);
            RunChecked("git", ["push", remote, $"refs/tags/{tag}"], repoRoot);
            Console.WriteLine($"[TAG] Pushed {tag} to {remote}");
        }

        return 0;
    }

    private static int RunPublish(Options opts)
    {
        string version = NormalizeVersion(opts.Version);
        string tag = $"v{version}";
        string releaseDir = Path.GetFullPath(RequireOption(opts.ReleaseDir, "--release-dir"));
        if (!Directory.Exists(releaseDir))
        {
            throw new InvalidOperationException($"Release directory does not exist: {releaseDir}");
        }

        AssertNoPrivateFiles(releaseDir);
        VerifySha256Sums(releaseDir);

        string notesPath = Path.Combine(releaseDir, "RELEASE-NOTES.md");
        if (!File.Exists(notesPath))
        {
            throw new InvalidOperationException($"Missing required release notes file: {notesPath}");
        }

        List<string> assetPaths = Directory
            .EnumerateFiles(releaseDir, "*", SearchOption.TopDirectoryOnly)
            .Where(p => !string.Equals(Path.GetFileName(p), "RELEASE-NOTES.md", StringComparison.OrdinalIgnoreCase))
            .OrderBy(p => Path.GetFileName(p), StringComparer.Ordinal)
            .ToList();

        if (!IsToolAvailable("gh", ["--version"]))
        {
            Console.Error.WriteLine("[FAIL] GitHub CLI (gh) is not installed or not on PATH.");
            Console.Error.WriteLine($"Install gh and run: gh release create {tag} <assets> --title \"Basalt {tag}\" --notes-file \"{notesPath}\"");
            return 1;
        }

        List<string> ghArgs = ["release", "create", tag];
        ghArgs.AddRange(assetPaths);
        ghArgs.AddRange(["--title", $"Basalt {tag}", "--notes-file", notesPath]);

        if (!string.IsNullOrWhiteSpace(opts.Repo))
        {
            ghArgs.AddRange(["--repo", opts.Repo]);
        }
        if (opts.Prerelease || version.Contains('-', StringComparison.Ordinal))
        {
            ghArgs.Add("--prerelease");
        }
        if (opts.Draft)
        {
            ghArgs.Add("--draft");
        }

        RunChecked("gh", ghArgs, releaseDir);
        Console.WriteLine($"[PUBLISH] Published GitHub Release {tag}");
        return 0;
    }

    private static int RunAll(string repoRoot, Options opts)
    {
        int rc = RunBuild(repoRoot, opts);
        if (rc != 0)
        {
            return rc;
        }

        rc = RunTag(repoRoot, opts);
        if (rc != 0)
        {
            return rc;
        }

        if (opts.Publish)
        {
            string version = NormalizeVersion(opts.Version);
            string outRoot = RequireOutsideRepo(opts.OutDir, "--out-dir", repoRoot);
            Options publishOpts = opts with { ReleaseDir = Path.Combine(outRoot, $"release-v{version}") };
            return RunPublish(publishOpts);
        }

        return 0;
    }

    private static void BuildSecBootZip(string secBootDir, string anchorsDir, string zipPath)
    {
        int added = 0;
        if (File.Exists(zipPath))
        {
            File.Delete(zipPath);
        }

        using (ZipArchive zip = ZipFile.Open(zipPath, ZipArchiveMode.Create))
        {
            if (Directory.Exists(secBootDir))
            {
                foreach (string name in SecBootPublicFiles)
                {
                    string path = Path.Combine(secBootDir, name);
                    if (File.Exists(path))
                    {
                        zip.CreateEntryFromFile(path, name, CompressionLevel.Optimal);
                        added++;
                    }
                }
            }

            if (Directory.Exists(anchorsDir))
            {
                foreach (string name in AnchorPublicFiles)
                {
                    string path = Path.Combine(anchorsDir, name);
                    if (File.Exists(path))
                    {
                        zip.CreateEntryFromFile(path, $"public-anchors/{name}", CompressionLevel.Optimal);
                        added++;
                    }
                }
            }
        }

        if (added == 0)
        {
            throw new InvalidOperationException("No public Secure Boot or anchor files found to pack");
        }
    }

    private static void WriteAnchorsFallback(string secBootDir, string outPath)
    {
        StringBuilder sb = new();
        foreach (string name in new[] { "db.cer", "PK.cer", "KEK.cer" })
        {
            string path = Path.Combine(secBootDir, name);
            if (File.Exists(path))
            {
                string hex = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(path)));
                sb.Append(name).Append(" sha256=").Append(hex).Append('\n');
            }
        }
        if (sb.Length == 0)
        {
            throw new InvalidOperationException("Missing ANCHORS.txt and secboot certificate files");
        }
        File.WriteAllText(outPath, sb.ToString(), new UTF8Encoding(false));
    }

    private static void WriteReleaseNotes(string notesPath, string version, string commitSha, string arch, List<string> assets)
    {
        StringBuilder sb = new();
        sb.Append($"# Basalt v{version}\n\n");
        sb.Append($"- Commit: `{commitSha}`\n");
        sb.Append($"- Architectures: `{arch}`\n\n");
        sb.Append("## Assets\n\n");
        foreach (string asset in assets.OrderBy(a => a, StringComparer.Ordinal))
        {
            sb.Append($"- `{asset}`\n");
        }
        sb.Append("- `SHA256SUMS`\n\n");
        sb.Append("## Quick Start\n\n");
        sb.Append("- QEMU (Linux/macOS): run `scripts/run-qemu.sh` with the x64 ISO.\n");
        sb.Append("- QEMU (Windows): run `scripts/run-qemu.ps1` with the x64 ISO.\n");
        sb.Append("- VMware: open `scripts/basalt-vmware-x64.vmx` and point its CD-ROM drive at the x64 ISO.\n");
        sb.Append("- Optional Secure Boot: enroll the public files in `basalt-v" + version + "-secboot.zip`.\n");
        File.WriteAllText(notesPath, sb.ToString(), new UTF8Encoding(false));
    }

    private static void WriteSha256Sums(string releaseDir, string sumsPath)
    {
        List<string> files = Directory
            .EnumerateFiles(releaseDir, "*", SearchOption.TopDirectoryOnly)
            .Select(Path.GetFileName)
            .Where(name => name != null && !string.Equals(name, "SHA256SUMS", StringComparison.Ordinal))
            .Select(name => name!)
            .OrderBy(name => name, StringComparer.Ordinal)
            .ToList();

        StringBuilder sb = new();
        foreach (string name in files)
        {
            string hex = ComputeSha256Hex(Path.Combine(releaseDir, name));
            sb.Append(hex).Append("  ").Append(name).Append('\n');
        }
        File.WriteAllText(sumsPath, sb.ToString(), new UTF8Encoding(false));
    }

    private static void VerifySha256Sums(string releaseDir)
    {
        string sumsPath = Path.Combine(releaseDir, "SHA256SUMS");
        if (!File.Exists(sumsPath))
        {
            throw new InvalidOperationException($"Missing required checksum file: {sumsPath}");
        }

        string[] lines = File.ReadAllLines(sumsPath);
        int verified = 0;
        foreach (string rawLine in lines)
        {
            string line = rawLine.Trim();
            if (line.Length == 0)
            {
                continue;
            }

            int sep = line.IndexOf("  ", StringComparison.Ordinal);
            if (sep <= 0)
            {
                throw new InvalidOperationException($"Malformed SHA256SUMS line: {rawLine}");
            }

            string expected = line[..sep].ToLowerInvariant();
            string name = line[(sep + 2)..];
            if (name.Contains('/') || name.Contains('\\') || name == "..")
            {
                throw new InvalidOperationException($"Unsafe filename in SHA256SUMS: {name}");
            }

            string target = Path.Combine(releaseDir, name);
            if (!File.Exists(target))
            {
                throw new InvalidOperationException($"File listed in SHA256SUMS is missing: {target}");
            }

            string actual = ComputeSha256Hex(target);
            if (!string.Equals(expected, actual, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"SHA-256 mismatch for {name}: expected {expected}, actual {actual}");
            }
            verified++;
        }

        if (verified == 0)
        {
            throw new InvalidOperationException($"SHA256SUMS contains no entries: {sumsPath}");
        }
    }

    private static void AssertNoPrivateFiles(string dir)
    {
        foreach (string file in Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories))
        {
            string name = Path.GetFileName(file);
            if (HasPrivateExtension(name))
            {
                throw new InvalidOperationException($"Private key material detected in release directory: {file}");
            }

            if (name.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
            {
                using ZipArchive zip = ZipFile.OpenRead(file);
                foreach (ZipArchiveEntry entry in zip.Entries)
                {
                    if (HasPrivateExtension(entry.FullName))
                    {
                        throw new InvalidOperationException($"Private key material detected in {name}: {entry.FullName}");
                    }
                }
            }
        }
    }

    private static bool HasPrivateExtension(string path)
    {
        foreach (string ext in PrivateExtensions)
        {
            if (path.EndsWith(ext, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        return false;
    }

    private static void CopyAsset(string srcPath, string releaseDir, string destName, List<string> assets)
    {
        if (!File.Exists(srcPath))
        {
            throw new InvalidOperationException($"Expected build output missing: {srcPath}");
        }
        File.Copy(srcPath, Path.Combine(releaseDir, destName), overwrite: true);
        assets.Add(destName);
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

    private static string NormalizeArch(string? raw)
    {
        string arch = string.IsNullOrWhiteSpace(raw) ? "all" : raw.Trim().ToLowerInvariant();
        if (!AllowedArchs.Contains(arch, StringComparer.Ordinal))
        {
            throw new InvalidOperationException($"Invalid --arch value: {raw} (expected all, x64, or arm64)");
        }
        return arch;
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
        string status = CaptureGitOutput(repoRoot, ["status", "--porcelain"]);
        if (!string.IsNullOrWhiteSpace(status))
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
        File.Exists(Path.Combine(dir, "tools", "Basalt.ImageBuilder", "Basalt.ImageBuilder.csproj"));

    private static void RunChecked(string fileName, IReadOnlyList<string> args, string workingDir)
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

        using Process proc = Process.Start(psi)
            ?? throw new InvalidOperationException($"Failed to start process: {fileName}");
        proc.WaitForExit();
        if (proc.ExitCode != 0)
        {
            throw new InvalidOperationException($"Command failed with exit code {proc.ExitCode}: {fileName} {string.Join(' ', args)}");
        }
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

        using Process proc = Process.Start(psi)
            ?? throw new InvalidOperationException("Failed to start git.");
        string stdout = proc.StandardOutput.ReadToEnd();
        string stderr = proc.StandardError.ReadToEnd();
        proc.WaitForExit();
        if (proc.ExitCode != 0)
        {
            throw new InvalidOperationException($"git {string.Join(' ', args)} failed ({proc.ExitCode}): {stderr.Trim()}");
        }
        return stdout.Trim();
    }

    private static bool IsToolAvailable(string fileName, IReadOnlyList<string> args)
    {
        try
        {
            ProcessStartInfo psi = new(fileName)
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            foreach (string arg in args)
            {
                psi.ArgumentList.Add(arg);
            }
            using Process? proc = Process.Start(psi);
            if (proc == null)
            {
                return false;
            }
            proc.WaitForExit();
            return proc.ExitCode == 0;
        }
        catch
        {
            return false;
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
            Usage: dotnet run scripts/release.cs -- <command> [options]

            Commands:
              keygen    --keys-dir <dir>
              unsigned  --version <ver> --anchors-dir <dir> --out-dir <dir> [--arch all|x64|arm64] [--allow-dirty]
              build     --version <ver> --keys-dir <dir> --out-dir <dir> [--arch all|x64|arm64] [--skip-verify] [--allow-dirty]
              tag       --version <ver> [--remote <name>] [--sign] [--push] [--allow-dirty]
              publish   --version <ver> --release-dir <dir> [--repo <owner/repo>] [--prerelease] [--draft]
              all       --version <ver> --keys-dir <dir> --out-dir <dir> [--arch all|x64|arm64] [--skip-verify] [--allow-dirty] [--remote <name>] [--sign] [--push] [--publish] [--repo <owner/repo>] [--prerelease] [--draft]
            """);
    }

    private static bool TryParseOptions(ReadOnlySpan<string> args, out Options opts, out string? error)
    {
        string? version = null;
        string? keysDir = null;
        string? anchorsDir = null;
        string? outDir = null;
        string? releaseDir = null;
        string? arch = null;
        string? remote = null;
        string? repo = null;
        bool skipVerify = false;
        bool allowDirty = false;
        bool sign = false;
        bool push = false;
        bool publish = false;
        bool prerelease = false;
        bool draft = false;

        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            switch (arg)
            {
                case "--version" when i + 1 < args.Length:
                    version = args[++i];
                    break;
                case "--keys-dir" when i + 1 < args.Length:
                    keysDir = args[++i];
                    break;
                case "--anchors-dir" when i + 1 < args.Length:
                    anchorsDir = args[++i];
                    break;
                case "--out-dir" when i + 1 < args.Length:
                    outDir = args[++i];
                    break;
                case "--release-dir" when i + 1 < args.Length:
                    releaseDir = args[++i];
                    break;
                case "--arch" when i + 1 < args.Length:
                    arch = args[++i];
                    break;
                case "--remote" when i + 1 < args.Length:
                    remote = args[++i];
                    break;
                case "--repo" when i + 1 < args.Length:
                    repo = args[++i];
                    break;
                case "--skip-verify":
                    skipVerify = true;
                    break;
                case "--allow-dirty":
                    allowDirty = true;
                    break;
                case "--sign":
                    sign = true;
                    break;
                case "--push":
                    push = true;
                    break;
                case "--publish":
                    publish = true;
                    break;
                case "--prerelease":
                    prerelease = true;
                    break;
                case "--draft":
                    draft = true;
                    break;
                default:
                    opts = default;
                    error = $"Unknown or incomplete option: {arg}";
                    return false;
            }
        }

        opts = new Options(
            version,
            keysDir,
            anchorsDir,
            outDir,
            releaseDir,
            arch,
            remote,
            repo,
            skipVerify,
            allowDirty,
            sign,
            push,
            publish,
            prerelease,
            draft);
        error = null;
        return true;
    }

    [GeneratedRegex(@"^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$", RegexOptions.CultureInvariant)]
    private static partial Regex SemverRegex();

    private readonly record struct Options(
        string? Version,
        string? KeysDir,
        string? AnchorsDir,
        string? OutDir,
        string? ReleaseDir,
        string? Arch,
        string? Remote,
        string? Repo,
        bool SkipVerify,
        bool AllowDirty,
        bool Sign,
        bool Push,
        bool Publish,
        bool Prerelease,
        bool Draft);
}
