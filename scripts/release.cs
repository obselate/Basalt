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
        RunImageBuilder(repoRoot, ["--keygen-release-keys", keysDir]);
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
        RunImageBuilder(
            repoRoot,
            ["--arch", arch, "--base-only", "--unsigned-only",
             "--release-anchors-dir", fullAnchorsDir,
             "--os-version", version,
             "--os-commit", shortCommit,
             "--out-dir", unsignedDir]);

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
        string sdkVersion = string.IsNullOrWhiteSpace(opts.SdkVersion) ? version : NormalizeVersion(opts.SdkVersion);
        string arch = NormalizeArch(opts.Arch);
        if (string.IsNullOrWhiteSpace(opts.UpgradeFrom) != string.IsNullOrWhiteSpace(opts.PrevVersion))
        {
            throw new InvalidOperationException("--upgrade-from and --prev-version must be specified together.");
        }
        string? upgradeFromDir = string.IsNullOrWhiteSpace(opts.UpgradeFrom) ? null : Path.GetFullPath(opts.UpgradeFrom);
        string? prevVersion = string.IsNullOrWhiteSpace(opts.PrevVersion) ? null : NormalizeVersion(opts.PrevVersion);
        string keysDir = RequireOutsideRepo(opts.KeysDir, "--keys-dir", repoRoot);
        if (!Directory.Exists(keysDir))
        {
            throw new InvalidOperationException($"Keys directory does not exist: {keysDir}");
        }

        string outRoot = RequireOutsideRepo(opts.OutDir, "--out-dir", repoRoot);
        EnsureCleanWorktree(repoRoot, opts.AllowDirty);

        string changelogPath = Path.Combine(repoRoot, "docs", "releases", $"v{version}.md");
        if (!File.Exists(changelogPath))
        {
            throw new InvalidOperationException($"Missing required release changelog file: {changelogPath}");
        }
        string changelogBody = File.ReadAllText(changelogPath).Trim();
        if (changelogBody.Length == 0)
        {
            throw new InvalidOperationException($"Release changelog file is empty: {changelogPath}");
        }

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
            RunImageBuilder(
                repoRoot,
                ["--arch", arch, "--base-only", "--release-signing",
                 "--release-keys-dir", keysDir,
                 "--os-version", version,
                 "--os-commit", shortCommit,
                 "--out-dir", buildTmpDir]);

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

            if (!string.IsNullOrWhiteSpace(opts.ExpectedAnchors) && !opts.AllowAnchorChange)
            {
                string expectedPath = Path.GetFullPath(opts.ExpectedAnchors);
                if (!File.Exists(expectedPath))
                {
                    throw new InvalidOperationException($"Expected anchors file does not exist: {expectedPath}");
                }
                string expectedText = File.ReadAllText(expectedPath).Replace("\r\n", "\n", StringComparison.Ordinal).Trim();
                string actualText = File.ReadAllText(anchorsDst).Replace("\r\n", "\n", StringComparison.Ordinal).Trim();
                if (!string.Equals(expectedText, actualText, StringComparison.Ordinal))
                {
                    throw new InvalidOperationException($"ANCHORS.txt differs from {expectedPath}. Pass --allow-anchor-change only when rotating keys on purpose.");
                }
            }

            CopyAsset(Path.Combine(repoRoot, "LICENSE"), releaseDir, "LICENSE", assets);
            CopyAsset(Path.Combine(repoRoot, "THIRD-PARTY-NOTICES.txt"), releaseDir, "THIRD-PARTY-NOTICES.txt", assets);
            List<string> sdkPackArgs = ["run", Path.Combine("scripts", "release-sdk.cs"), "--", "pack", "--version", sdkVersion, "--out-dir", releaseDir, "--no-sums", "--allow-dirty"];
            if (opts.SkipVerify)
            {
                sdkPackArgs.Add("--skip-verify");
            }
            RunChecked("dotnet", sdkPackArgs, repoRoot);
            assets.Add($"Basalt.Sdk.{sdkVersion}.nupkg");
            assets.Add($"Basalt.Sdk.Cli.{sdkVersion}.nupkg");

            string notesPath = Path.Combine(releaseDir, "RELEASE-NOTES.md");
            WriteReleaseNotes(notesPath, version, sdkVersion, commitSha, arch, assets, changelogBody);
            assets.Add("RELEASE-NOTES.md");

            AssertNoPrivateFiles(releaseDir);

            string sumsPath = Path.Combine(releaseDir, "SHA256SUMS");
            WriteSha256Sums(releaseDir, sumsPath);

            if (!opts.SkipVerify && arch == "all")
            {
                List<string> verifyArgs =
                [
                    "scripts/verify.sh", "release-iso",
                    "--release-dir", releaseDir,
                    "--version", version,
                    "--commit", shortCommit
                ];
                if (upgradeFromDir != null && prevVersion != null)
                {
                    verifyArgs.AddRange(["--upgrade-from", upgradeFromDir, "--prev-version", prevVersion]);
                }
                RunChecked("bash", verifyArgs, repoRoot);
            }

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
            string remote = RequireOption(opts.Remote, "--remote");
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

        string ghExe = ResolveGhExecutable();
        if (!IsToolAvailable(ghExe, ["--version"]))
        {
            Console.Error.WriteLine($"[FAIL] GitHub CLI ({ghExe}) is not installed or not executable.");
            Console.Error.WriteLine($"Install gh and run: gh release create {tag} <assets> --title \"Basalt {tag}\" --notes-file \"{notesPath}\"");
            return 1;
        }

        List<string> ghArgs = ["release", "create", tag];
        ghArgs.AddRange(assetPaths);
        ghArgs.AddRange(["--verify-tag", "--title", $"Basalt {tag}", "--notes-file", notesPath]);

        if (!string.IsNullOrWhiteSpace(opts.Repo))
        {
            ghArgs.AddRange(["--repo", opts.Repo]);
        }
        if (opts.Prerelease || version.Contains('-', StringComparison.Ordinal))
        {
            ghArgs.Add("--prerelease");
        }
        else if (!opts.Draft)
        {
            ghArgs.Add(opts.NoLatest ? "--latest=false" : "--latest");
        }
        if (opts.Draft)
        {
            ghArgs.Add("--draft");
        }

        RunChecked(ghExe, ghArgs, releaseDir);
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

    private static void WriteReleaseNotes(string notesPath, string version, string sdkVersion, string commitSha, string arch, List<string> assets, string changelogBody)
    {
        string tag = $"v{version}";
        string isoX64 = $"basalt-v{version}-x64.iso";
        string isoArm64 = $"basalt-v{version}-arm64.iso";
        string secBootZip = $"basalt-v{version}-secboot.zip";
        string normalizedChangelog = NormalizeChangelogBody(changelogBody);
        StringBuilder sb = new();
        sb.Append($"# Basalt {tag}\n\n");
        sb.Append($"- Commit: `{commitSha}`\n");
        sb.Append($"- Architectures: `{arch}`\n\n");
        sb.Append("## What Changed\n\n");
        sb.Append(normalizedChangelog).Append("\n\n");
        sb.Append("## Assets\n\n");
        foreach (string asset in assets.OrderBy(a => a, StringComparer.Ordinal))
        {
            sb.Append($"- `{asset}`\n");
        }
        sb.Append("- `SHA256SUMS`\n\n");
        sb.Append("## Quick Start\n\n");
        sb.Append("Basalt is a pre-release. Run it in a disposable VM with no physical disks attached.\n\n");
        sb.Append($"Download `{isoX64}` (or `{isoArm64}` for ARM64) and check it against `SHA256SUMS`.\n\n");
        sb.Append($"- **QEMU with a virtual disk.** Download [run-qemu.sh](https://github.com/obselate/Basalt/raw/{tag}/scripts/run-qemu.sh) or [run-qemu.ps1](https://github.com/obselate/Basalt/raw/{tag}/scripts/run-qemu.ps1) and run `bash run-qemu.sh --iso {isoX64} --disk basalt-x64-disk.qcow2` (or `.\\run-qemu.ps1 -Iso {isoX64} -Disk basalt-x64-disk.qcow2` on Windows). Run `install run`, then `system halt`. Start the script again to boot from the installed disk.\n");
        sb.Append($"- **ARM64.** Add `--arch arm64` and use `{isoArm64}`.\n");
        sb.Append("- **QEMU without a disk.** This session has no disk. Nothing you write survives a restart:\n");
        sb.Append("  ```bash\n");
        sb.Append("  qemu-system-x86_64 -machine q35,kernel-irqchip=split -cpu max -smp 4 -m 1G \\\n");
        sb.Append("    -device intel-iommu,intremap=on,caching-mode=on,eim=on \\\n");
        sb.Append("    -drive if=pflash,format=raw,readonly=on,file=/usr/share/edk2/x64/OVMF_CODE.4m.fd \\\n");
        sb.Append($"    -cdrom {isoX64} -device qemu-xhci,id=xhci,msix=on \\\n");
        sb.Append("    -device usb-kbd,bus=xhci.0 -netdev user,id=n0 -device e1000e,netdev=n0\n");
        sb.Append("  ```\n");
        sb.Append("  On Linux with KVM, add `-accel kvm -cpu host,+x2apic,+tsc-deadline`.\n");
        sb.Append($"- **VirtualBox.** Create a 64-bit VM with EFI enabled and attach `{isoX64}`. Basalt runs from a RAM disk because the tested setup has no virtual IOMMU.\n");
        sb.Append($"- **VMware.** Not tested yet. Use [basalt-vmware-x64.vmx](https://github.com/obselate/Basalt/raw/{tag}/scripts/basalt-vmware-x64.vmx) as a starting profile, create an NVMe virtual disk named `basalt-x64.vmdk` next to it, and point the CD-ROM drive at `{isoX64}`.\n");
        sb.Append($"- **Secure Boot (optional).** Enroll the files in `{secBootZip}` only in VM firmware. Enrolling them on a physical machine can replace its Secure Boot keys.\n");
        sb.Append($"- **SDK (optional).** Install `dotnet tool install -g Basalt.Sdk.Cli --version {sdkVersion}` and reference `Basalt.Sdk` `{sdkVersion}` for building Basalt packages.\n");
        File.WriteAllText(notesPath, sb.ToString(), new UTF8Encoding(false));
    }

    private static string NormalizeChangelogBody(string changelogBody)
    {
        string[] lines = changelogBody.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        int start = 0;
        if (start < lines.Length && lines[start].StartsWith("# ", StringComparison.Ordinal))
        {
            start++;
            while (start < lines.Length && string.IsNullOrWhiteSpace(lines[start]))
            {
                start++;
            }
        }
        StringBuilder sb = new();
        for (int i = start; i < lines.Length; i++)
        {
            string line = lines[i];
            if (line.StartsWith("## ", StringComparison.Ordinal))
            {
                sb.Append('#').Append(line);
            }
            else
            {
                sb.Append(line);
            }
            if (i + 1 < lines.Length)
            {
                sb.Append('\n');
            }
        }
        return sb.ToString().Trim();
    }

    private static void WriteSha256Sums(string releaseDir, string sumsPath)
    {
        List<string> files = Directory
            .EnumerateFiles(releaseDir, "*", SearchOption.TopDirectoryOnly)
            .Select(Path.GetFileName)
            .Where(name => name != null &&
                !string.Equals(name, "SHA256SUMS", StringComparison.Ordinal) &&
                !string.Equals(name, "RELEASE-NOTES.md", StringComparison.Ordinal))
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

    private static void RunImageBuilder(string repoRoot, IReadOnlyList<string> builderArgs)
    {
        string proj = Path.Combine("tools", "Basalt.ImageBuilder", "Basalt.ImageBuilder.csproj");
        RunChecked("dotnet", ["build", proj, "-c", "Release", "-v:q"], repoRoot);
        string dll = Path.Combine("tools", "Basalt.ImageBuilder", "bin", "Release", "net11.0", "Basalt.ImageBuilder.dll");
        List<string> args = [dll];
        args.AddRange(builderArgs);
        RunChecked("dotnet", args, repoRoot);
    }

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

    private static string ResolveGhExecutable()
    {
        string? overridePath = Environment.GetEnvironmentVariable("BASALT_GH_PATH");
        return string.IsNullOrWhiteSpace(overridePath) ? "gh" : overridePath.Trim();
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
              build     --version <ver> --keys-dir <dir> --out-dir <dir> [--sdk-version <ver>] [--arch all|x64|arm64] [--expected-anchors <file>] [--allow-anchor-change] [--upgrade-from <dir> --prev-version <ver>] [--skip-verify] [--allow-dirty]
              tag       --version <ver> [--remote <name>] [--sign] [--push] [--allow-dirty]
              publish   --version <ver> --release-dir <dir> [--repo <owner/repo>] [--prerelease] [--draft] [--no-latest]
              all       --version <ver> --keys-dir <dir> --out-dir <dir> [--sdk-version <ver>] [--arch all|x64|arm64] [--expected-anchors <file>] [--allow-anchor-change] [--upgrade-from <dir> --prev-version <ver>] [--skip-verify] [--allow-dirty] [--remote <name>] [--sign] [--push] [--publish] [--repo <owner/repo>] [--prerelease] [--draft] [--no-latest]
            """);
    }

    private static bool TryParseOptions(ReadOnlySpan<string> args, out Options opts, out string? error)
    {
        string? version = null;
        string? sdkVersion = null;
        string? keysDir = null;
        string? anchorsDir = null;
        string? expectedAnchors = null;
        string? outDir = null;
        string? releaseDir = null;
        string? upgradeFrom = null;
        string? prevVersion = null;
        string? arch = null;
        string? remote = null;
        string? repo = null;
        bool skipVerify = false;
        bool allowDirty = false;
        bool allowAnchorChange = false;
        bool sign = false;
        bool push = false;
        bool publish = false;
        bool prerelease = false;
        bool draft = false;
        bool noLatest = false;

        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            switch (arg)
            {
                case "--version" when i + 1 < args.Length:
                    version = args[++i];
                    break;
                case "--sdk-version" when i + 1 < args.Length:
                    sdkVersion = args[++i];
                    break;
                case "--keys-dir" when i + 1 < args.Length:
                    keysDir = args[++i];
                    break;
                case "--anchors-dir" when i + 1 < args.Length:
                    anchorsDir = args[++i];
                    break;
                case "--expected-anchors" when i + 1 < args.Length:
                    expectedAnchors = args[++i];
                    break;
                case "--out-dir" when i + 1 < args.Length:
                    outDir = args[++i];
                    break;
                case "--release-dir" when i + 1 < args.Length:
                    releaseDir = args[++i];
                    break;
                case "--upgrade-from" when i + 1 < args.Length:
                    upgradeFrom = args[++i];
                    break;
                case "--prev-version" when i + 1 < args.Length:
                    prevVersion = args[++i];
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
                case "--allow-anchor-change":
                    allowAnchorChange = true;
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
                case "--no-latest":
                    noLatest = true;
                    break;
                default:
                    opts = default;
                    error = $"Unknown or incomplete option: {arg}";
                    return false;
            }
        }

        opts = new Options(
            version,
            sdkVersion,
            keysDir,
            anchorsDir,
            expectedAnchors,
            outDir,
            releaseDir,
            upgradeFrom,
            prevVersion,
            arch,
            remote,
            repo,
            skipVerify,
            allowDirty,
            allowAnchorChange,
            sign,
            push,
            publish,
            prerelease,
            draft,
            noLatest);
        error = null;
        return true;
    }

    [GeneratedRegex(@"^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$", RegexOptions.CultureInvariant)]
    private static partial Regex SemverRegex();

    private readonly record struct Options(
        string? Version,
        string? SdkVersion,
        string? KeysDir,
        string? AnchorsDir,
        string? ExpectedAnchors,
        string? OutDir,
        string? ReleaseDir,
        string? UpgradeFrom,
        string? PrevVersion,
        string? Arch,
        string? Remote,
        string? Repo,
        bool SkipVerify,
        bool AllowDirty,
        bool AllowAnchorChange,
        bool Sign,
        bool Push,
        bool Publish,
        bool Prerelease,
        bool Draft,
        bool NoLatest);
}
