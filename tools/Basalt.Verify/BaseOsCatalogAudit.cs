using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Basalt.Verify
{
    /// <summary>Validates docs/base-os-catalog.json against live repository projects, Base OS ESP binaries, console nouns, source anchors, and top-level docs.</summary>
    internal static class BaseOsCatalogAudit
    {
        /// <summary>Matches the passing host test suite count banner in KernelTestsProgram.cs.</summary>
        private static readonly Regex HostSuiteCountRx = new Regex(@"All\s+(\d+)\s+suites\s+passed", RegexOptions.Compiled);

        /// <summary>Matches literal noun completions inside CommandCompleter.MatchPrimaryNoun.</summary>
        private static readonly Regex ConsoleNounLiteralRx = new Regex(@"MatchLiteralPrefix\(""([^""]+)""", RegexOptions.Compiled);

        /// <summary>Matches valid lowercase kebab-case capability identifiers.</summary>
        private static readonly Regex CapabilityIdRx = new Regex(@"^[a-z0-9-]+$", RegexOptions.Compiled);

        /// <summary>Matches prohibited IEC binary data-size suffixes inside the Base OS catalog JSON.</summary>
        private static readonly Regex IecBinaryUnitRx = new Regex(@"[KMGTPE][i][Bb]\b", RegexOptions.Compiled);

        /// <summary>Runs the complete Base OS catalog integrity and drift audit and optionally prints a grouped terminal status table.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="printSummaryTable">True to print grouped Base OS and package capability tables to standard output.</param>
        /// <param name="requireStagedArtifacts">True to require artifacts/efi-base and artifacts/efi-arm64-base staging directories to exist.</param>
        internal static void VerifyAll(string repoRoot, bool printSummaryTable, bool requireStagedArtifacts)
        {
            string catalogPath = Path.Combine(repoRoot, "docs", "base-os-catalog.json");
            if (!File.Exists(catalogPath))
            {
                throw new InvalidOperationException("Missing Base OS catalog manifest: docs/base-os-catalog.json");
            }

            string rawText = File.ReadAllText(catalogPath);
            var errors = new List<string>();
            VerifyCatalogTextHygiene(rawText, errors);

            using JsonDocument doc = JsonDocument.Parse(rawText);
            JsonElement root = doc.RootElement;

            int schemaVersion = ReadRequiredInt(root, "schemaVersion", errors);
            if (schemaVersion != 1)
            {
                errors.Add($"docs/base-os-catalog.json: unsupported schemaVersion {schemaVersion} (expected 1)");
            }

            int frozenSyscallCount = 0;
            int baseSipCount = 0;
            int compiledAssemblyCount = 0;
            int hostTestSuiteCount = 0;
            int trackedProjectCount = 0;

            if (root.TryGetProperty("metrics", out JsonElement metricsEl) && metricsEl.ValueKind == JsonValueKind.Object)
            {
                frozenSyscallCount = ReadRequiredInt(metricsEl, "frozenSyscallCount", errors);
                baseSipCount = ReadRequiredInt(metricsEl, "baseSipCount", errors);
                compiledAssemblyCount = ReadRequiredInt(metricsEl, "compiledAssemblyCount", errors);
                hostTestSuiteCount = ReadRequiredInt(metricsEl, "hostTestSuiteCount", errors);
                trackedProjectCount = ReadRequiredInt(metricsEl, "trackedProjectCount", errors);
            }
            else
            {
                errors.Add("docs/base-os-catalog.json: missing metrics object");
            }

            List<string> baseEspFiles = ReadRequiredStringArray(root, "baseEspFiles", errors);
            List<string> consoleNouns = ReadRequiredStringArray(root, "consoleNouns", errors);

            VerifyMetrics(repoRoot, frozenSyscallCount, baseSipCount, compiledAssemblyCount, hostTestSuiteCount, trackedProjectCount, errors);
            VerifyBaseEspFiles(repoRoot, baseEspFiles, baseSipCount, requireStagedArtifacts, errors);
            VerifyProjects(repoRoot, root, baseEspFiles, trackedProjectCount, errors);
            VerifyConsoleNouns(repoRoot, consoleNouns, errors);

            var capabilityRows = new List<(string id, string tier, string status, string owner, string title, string state)>();
            VerifyCapabilities(repoRoot, root, capabilityRows, errors);
            var platformRows = new List<(string id, string status, string target)>();
            VerifyPlatforms(repoRoot, root, platformRows, errors);
            VerifyDocumentationSync(repoRoot, compiledAssemblyCount, hostTestSuiteCount, baseEspFiles, errors);

            if (errors.Count > 0)
            {
                throw new InvalidOperationException($"Base OS catalog audit failed ({errors.Count} issues):\n" + string.Join("\n", errors.Take(25)));
            }

            int baseVerified = capabilityRows.Count(r => r.tier == "base" && r.status == "verified");
            int baseBounded = capabilityRows.Count(r => r.tier == "base" && r.status == "bounded");
            int baseMissing = capabilityRows.Count(r => r.tier == "base" && r.status == "missing");
            int pkgTier = capabilityRows.Count(r => r.tier == "package");

            Console.WriteLine(
                $"[VERIFY] Base OS catalog audit ok (projects={trackedProjectCount}, base_sips={baseSipCount}, base_verified={baseVerified}, base_bounded={baseBounded}, base_missing={baseMissing}, package_tier={pkgTier}, platforms={platformRows.Count})");

            if (printSummaryTable)
            {
                PrintCapabilitySummary(capabilityRows);
                PrintPlatformSummary(platformRows);
            }
        }

        /// <summary>Checks docs/base-os-catalog.json raw text for banned punctuation and phrasing rules.</summary>
        /// <param name="rawText">Raw UTF-8 contents of docs/base-os-catalog.json.</param>
        /// <param name="errors">Error accumulator list.</param>
        private static void VerifyCatalogTextHygiene(string rawText, List<string> errors)
        {
            if (rawText.Contains('\u2014') || rawText.Contains('\u2013') || rawText.Contains(';') || rawText.Contains('$'))
            {
                errors.Add("docs/base-os-catalog.json: contains forbidden punctuation (em-dash, en-dash, semicolon, or dollar sign)");
            }

            string lower = rawText.ToLowerInvariant();
            if (lower.Contains("byte-for-byte", StringComparison.Ordinal) || lower.Contains("byte-identical", StringComparison.Ordinal))
            {
                errors.Add("docs/base-os-catalog.json: contains banned reproducibility phrase");
            }
            if (IecBinaryUnitRx.IsMatch(rawText))
            {
                errors.Add("docs/base-os-catalog.json: contains prohibited IEC binary size suffix (use KB, MB, GB, or TB)");
            }
        }

        /// <summary>Verifies top-level catalog counts against live kernel ABI, XML-doc assembly count, host test suites, and repository projects.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="frozenSyscallCount">Declared frozen syscall count.</param>
        /// <param name="baseSipCount">Declared Base OS SIP count.</param>
        /// <param name="compiledAssemblyCount">Declared XML-audited assembly count.</param>
        /// <param name="hostTestSuiteCount">Declared host test suite count.</param>
        /// <param name="trackedProjectCount">Declared repository project count.</param>
        /// <param name="errors">Error accumulator list.</param>
        private static void VerifyMetrics(
            string repoRoot,
            int frozenSyscallCount,
            int baseSipCount,
            int compiledAssemblyCount,
            int hostTestSuiteCount,
            int trackedProjectCount,
            List<string> errors)
        {
            if (frozenSyscallCount != 15)
            {
                errors.Add($"[CATALOG] metrics.frozenSyscallCount must be 15, found {frozenSyscallCount}");
            }
            if (baseSipCount != 7)
            {
                errors.Add($"[CATALOG] metrics.baseSipCount must be 7, found {baseSipCount}");
            }
            if (compiledAssemblyCount != XmlDocCoverageAudit.AuditedAssemblyCount)
            {
                errors.Add($"[CATALOG] metrics.compiledAssemblyCount ({compiledAssemblyCount}) does not match XmlDocCoverageAudit.AuditedAssemblyCount ({XmlDocCoverageAudit.AuditedAssemblyCount})");
            }

            string hostRunnerPath = Path.Combine(repoRoot, "tests", "Basalt.Kernel.Tests", "KernelTestsProgram.cs");
            if (!File.Exists(hostRunnerPath))
            {
                errors.Add("[CATALOG] Missing tests/Basalt.Kernel.Tests/KernelTestsProgram.cs");
            }
            else
            {
                Match m = HostSuiteCountRx.Match(File.ReadAllText(hostRunnerPath));
                if (!m.Success)
                {
                    errors.Add("[CATALOG] Could not locate host test suite count banner in tests/Basalt.Kernel.Tests/KernelTestsProgram.cs");
                }
                else
                {
                    int actualSuites = int.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture);
                    if (hostTestSuiteCount != actualSuites)
                    {
                        errors.Add($"[CATALOG] metrics.hostTestSuiteCount ({hostTestSuiteCount}) does not match KernelTestsProgram.cs ({actualSuites})");
                    }
                }
            }

            int actualProjects = DiscoverRepositoryProjects(repoRoot).Count;
            if (trackedProjectCount != actualProjects)
            {
                errors.Add($"[CATALOG] metrics.trackedProjectCount ({trackedProjectCount}) does not match discovered project count ({actualProjects})");
            }
        }

        /// <summary>Verifies the Base OS ESP file list ordering, count, and parity with staged x64 and ARM64 Base OS directories.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="baseEspFiles">Cataloged Base OS ESP file names.</param>
        /// <param name="baseSipCount">Expected count of Base OS .EXE SIP binaries.</param>
        /// <param name="requireStagedArtifacts">True when missing staged directories must fail the audit.</param>
        /// <param name="errors">Error accumulator list.</param>
        private static void VerifyBaseEspFiles(
            string repoRoot,
            List<string> baseEspFiles,
            int baseSipCount,
            bool requireStagedArtifacts,
            List<string> errors)
        {
            List<string> sorted = baseEspFiles.OrderBy(f => f, StringComparer.Ordinal).ToList();
            if (!baseEspFiles.SequenceEqual(sorted, StringComparer.Ordinal))
            {
                errors.Add("[CATALOG] baseEspFiles must be sorted in ordinal order");
            }

            if (!baseEspFiles.Contains("BOOT.CFG", StringComparer.Ordinal))
            {
                errors.Add("[CATALOG] baseEspFiles must contain BOOT.CFG");
            }

            int exeCount = baseEspFiles.Count(f => f.EndsWith(".EXE", StringComparison.Ordinal));
            if (exeCount != baseSipCount || baseEspFiles.Count != baseSipCount + 1)
            {
                errors.Add($"[CATALOG] baseEspFiles must contain strictly BOOT.CFG plus {baseSipCount} .EXE SIP binaries");
            }

            string[] stagedDirs =
            [
                Path.Combine(repoRoot, "artifacts", "efi-base", "EFI", "BASALT"),
                Path.Combine(repoRoot, "artifacts", "efi-arm64-base", "EFI", "BASALT")
            ];
            foreach (string stagedDir in stagedDirs)
            {
                string relDir = Path.GetRelativePath(repoRoot, stagedDir);
                if (!Directory.Exists(stagedDir))
                {
                    if (requireStagedArtifacts)
                    {
                        errors.Add($"[CATALOG] Missing staged Base OS directory {relDir}");
                    }
                    continue;
                }

                List<string> actualFiles = Directory.EnumerateFiles(stagedDir, "*", SearchOption.TopDirectoryOnly)
                    .Select(Path.GetFileName)
                    .Where(n => !string.IsNullOrEmpty(n))
                    .Select(n => n!)
                    .OrderBy(n => n, StringComparer.Ordinal)
                    .ToList();

                if (!actualFiles.SequenceEqual(baseEspFiles, StringComparer.Ordinal))
                {
                    errors.Add($"[CATALOG] {relDir} files [{string.Join(", ", actualFiles)}] do not match baseEspFiles [{string.Join(", ", baseEspFiles)}]");
                }
            }
        }

        /// <summary>Verifies every repository .csproj and .gsproj is cataloged with matching directory tier and Base OS ESP binary mapping.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="root">Catalog JSON root element.</param>
        /// <param name="baseEspFiles">Cataloged Base OS ESP file list.</param>
        /// <param name="trackedProjectCount">Declared project count.</param>
        /// <param name="errors">Error accumulator list.</param>
        private static void VerifyProjects(
            string repoRoot,
            JsonElement root,
            List<string> baseEspFiles,
            int trackedProjectCount,
            List<string> errors)
        {
            if (!root.TryGetProperty("projects", out JsonElement projectsEl) || projectsEl.ValueKind != JsonValueKind.Array)
            {
                errors.Add("[CATALOG] Missing projects array");
                return;
            }

            var catalogPaths = new List<string>();
            var baseBinaries = new List<string>();

            foreach (JsonElement item in projectsEl.EnumerateArray())
            {
                string path = ReadRequiredString(item, "path", errors);
                string tier = ReadRequiredString(item, "tier", errors);
                string baseBinary = ReadOptionalString(item, "baseEspBinary", errors);
                string role = ReadRequiredString(item, "role", errors);

                if (string.IsNullOrEmpty(path) || string.IsNullOrEmpty(tier) || string.IsNullOrEmpty(role))
                {
                    continue;
                }

                catalogPaths.Add(path);
                string expectedTier = ExpectedTierForProjectPath(path);
                if (!string.Equals(tier, expectedTier, StringComparison.Ordinal))
                {
                    errors.Add($"[CATALOG] Project '{path}' declares tier '{tier}' but physical location requires '{expectedTier}'");
                }

                if (!string.IsNullOrEmpty(baseBinary))
                {
                    if (!string.Equals(tier, "base", StringComparison.Ordinal))
                    {
                        errors.Add($"[CATALOG] Project '{path}' declares baseEspBinary '{baseBinary}' outside tier 'base'");
                    }
                    else
                    {
                        baseBinaries.Add(baseBinary);
                    }
                }
            }

            List<string> sortedCatalog = catalogPaths.OrderBy(p => p, StringComparer.Ordinal).ToList();
            if (!catalogPaths.SequenceEqual(sortedCatalog, StringComparer.Ordinal))
            {
                errors.Add("[CATALOG] projects array must be sorted by path in ordinal order");
            }

            List<string> actualProjects = DiscoverRepositoryProjects(repoRoot);
            if (!catalogPaths.SequenceEqual(actualProjects, StringComparer.Ordinal))
            {
                List<string> missing = actualProjects.Except(catalogPaths, StringComparer.Ordinal).ToList();
                List<string> extra = catalogPaths.Except(actualProjects, StringComparer.Ordinal).ToList();
                if (missing.Count > 0)
                {
                    errors.Add($"[CATALOG] Uncataloged projects found: {string.Join(", ", missing)}");
                }
                if (extra.Count > 0)
                {
                    errors.Add($"[CATALOG] Catalog lists missing projects: {string.Join(", ", extra)}");
                }
            }

            if (catalogPaths.Count != trackedProjectCount)
            {
                errors.Add($"[CATALOG] projects length ({catalogPaths.Count}) does not match metrics.trackedProjectCount ({trackedProjectCount})");
            }

            List<string> expectedExes = baseEspFiles
                .Where(f => f.EndsWith(".EXE", StringComparison.Ordinal))
                .OrderBy(f => f, StringComparer.Ordinal)
                .ToList();
            baseBinaries.Sort(StringComparer.Ordinal);
            if (!baseBinaries.SequenceEqual(expectedExes, StringComparer.Ordinal))
            {
                errors.Add($"[CATALOG] Base project baseEspBinary set [{string.Join(", ", baseBinaries)}] does not match baseEspFiles .EXE set [{string.Join(", ", expectedExes)}]");
            }
        }

        /// <summary>Verifies cataloged interactive console nouns against CommandCompleter.MatchPrimaryNoun.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="catalogNouns">Cataloged primary console noun list.</param>
        /// <param name="errors">Error accumulator list.</param>
        private static void VerifyConsoleNouns(string repoRoot, List<string> catalogNouns, List<string> errors)
        {
            string completerPath = Path.Combine(repoRoot, "user", "Base", "Basalt.ConsoleCore", "CommandCompleter.gs");
            if (!File.Exists(completerPath))
            {
                errors.Add("[CATALOG] Missing user/Base/Basalt.ConsoleCore/CommandCompleter.gs");
                return;
            }

            string text = File.ReadAllText(completerPath);
            int startIdx = text.IndexOf("private func MatchPrimaryNoun(", StringComparison.Ordinal);
            int endIdx = text.IndexOf("private func MatchVerbForNoun(", StringComparison.Ordinal);
            if (startIdx < 0 || endIdx <= startIdx)
            {
                errors.Add("[CATALOG] Could not locate MatchPrimaryNoun block in CommandCompleter.gs");
                return;
            }

            string slice = text.Substring(startIdx, endIdx - startIdx);
            var actualNouns = new List<string>();
            foreach (Match m in ConsoleNounLiteralRx.Matches(slice))
            {
                string noun = m.Groups[1].Value;
                if (!string.Equals(noun, "help", StringComparison.Ordinal) &&
                    !string.Equals(noun, "clear", StringComparison.Ordinal))
                {
                    actualNouns.Add(noun);
                }
            }

            if (!actualNouns.SequenceEqual(catalogNouns, StringComparer.Ordinal))
            {
                errors.Add($"[CATALOG] consoleNouns [{string.Join(", ", catalogNouns)}] do not match CommandCompleter.gs [{string.Join(", ", actualNouns)}]");
            }
        }

        /// <summary>Validates every cataloged Base OS and Package-tier capability record, file path, and source code anchor.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="root">Catalog JSON root element.</param>
        /// <param name="rows">Destination list populated with validated capability summaries.</param>
        /// <param name="errors">Error accumulator list.</param>
        private static void VerifyCapabilities(
            string repoRoot,
            JsonElement root,
            List<(string id, string tier, string status, string owner, string title, string state)> rows,
            List<string> errors)
        {
            if (!root.TryGetProperty("capabilities", out JsonElement capsEl) || capsEl.ValueKind != JsonValueKind.Array)
            {
                errors.Add("[CATALOG] Missing capabilities array");
                return;
            }

            var seenIds = new HashSet<string>(StringComparer.Ordinal);
            foreach (JsonElement cap in capsEl.EnumerateArray())
            {
                string id = ReadRequiredString(cap, "id", errors);
                string title = ReadRequiredString(cap, "title", errors);
                string area = ReadRequiredString(cap, "area", errors);
                string tier = ReadRequiredString(cap, "tier", errors);
                string status = ReadRequiredString(cap, "status", errors);
                string owner = ReadRequiredString(cap, "owner", errors);
                string currentState = ReadRequiredString(cap, "currentState", errors);
                string requirement = ReadRequiredString(cap, "requirement", errors);

                if (string.IsNullOrEmpty(id))
                {
                    continue;
                }
                if (!CapabilityIdRx.IsMatch(id))
                {
                    errors.Add($"[CATALOG] Invalid capability id '{id}' (must match ^[a-z0-9-]+$)");
                }
                if (!seenIds.Add(id))
                {
                    errors.Add($"[CATALOG] Duplicate capability id '{id}'");
                }
                if (tier != "base" && tier != "package")
                {
                    errors.Add($"[CATALOG] Capability '{id}' has invalid tier '{tier}' (expected base or package)");
                }
                if (status != "verified" && status != "bounded" && status != "missing")
                {
                    errors.Add($"[CATALOG] Capability '{id}' has invalid status '{status}' (expected verified, bounded, or missing)");
                }
                if (string.IsNullOrEmpty(area) || string.IsNullOrEmpty(requirement))
                {
                    errors.Add($"[CATALOG] Capability '{id}' is missing area or requirement");
                }

                List<string> files = ReadRequiredStringArray(cap, "files", errors);
                if (files.Count == 0)
                {
                    errors.Add($"[CATALOG] Capability '{id}' must list at least one repository file or directory");
                }
                foreach (string relPath in files)
                {
                    string fullPath = Path.Combine(repoRoot, relPath);
                    if (!File.Exists(fullPath) && !Directory.Exists(fullPath))
                    {
                        errors.Add($"[CATALOG] Capability '{id}' references missing path '{relPath}'");
                    }
                }

                int anchorCount = 0;
                if (cap.TryGetProperty("codeAnchors", out JsonElement anchorsEl) && anchorsEl.ValueKind == JsonValueKind.Array)
                {
                    foreach (JsonElement anchor in anchorsEl.EnumerateArray())
                    {
                        anchorCount++;
                        string anchorFile = ReadRequiredString(anchor, "file", errors);
                        string anchorText = ReadRequiredString(anchor, "text", errors);
                        if (string.IsNullOrEmpty(anchorFile) || string.IsNullOrEmpty(anchorText))
                        {
                            continue;
                        }
                        string fullAnchorPath = Path.Combine(repoRoot, anchorFile);
                        if (!File.Exists(fullAnchorPath))
                        {
                            errors.Add($"[CATALOG] Capability '{id}' anchor references missing file '{anchorFile}'");
                            continue;
                        }
                        if (!File.ReadAllText(fullAnchorPath).Contains(anchorText, StringComparison.Ordinal))
                        {
                            errors.Add($"[CATALOG] Capability '{id}' anchor no longer matches '{anchorFile}': \"{anchorText}\" (update docs/base-os-catalog.json)");
                        }
                    }
                }
                else
                {
                    errors.Add($"[CATALOG] Capability '{id}' is missing codeAnchors array");
                }

                if ((status == "missing" || status == "bounded") && anchorCount == 0)
                {
                    errors.Add($"[CATALOG] Capability '{id}' ({status}) must declare at least one codeAnchor to detect code drift");
                }

                rows.Add((id, tier, status, owner, title, currentState));
            }
        }

        /// <summary>Validates every cataloged VM and bare-metal platform boot compatibility record, file path, and code anchor.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="root">Catalog JSON root element.</param>
        /// <param name="rows">Destination list populated with validated platform summaries.</param>
        /// <param name="errors">Error accumulator list.</param>
        private static void VerifyPlatforms(
            string repoRoot,
            JsonElement root,
            List<(string id, string status, string target)> rows,
            List<string> errors)
        {
            if (!root.TryGetProperty("platforms", out JsonElement platsEl) || platsEl.ValueKind != JsonValueKind.Array)
            {
                errors.Add("[CATALOG] Missing platforms array");
                return;
            }

            var seenIds = new HashSet<string>(StringComparer.Ordinal);
            foreach (JsonElement plat in platsEl.EnumerateArray())
            {
                string id = ReadRequiredString(plat, "id", errors);
                string target = ReadRequiredString(plat, "target", errors);
                string status = ReadRequiredString(plat, "status", errors);
                string iommu = ReadRequiredString(plat, "iommu", errors);
                string ioPath = ReadRequiredString(plat, "ioPath", errors);
                string behavior = ReadRequiredString(plat, "behavior", errors);
                string requirement = ReadRequiredString(plat, "requirement", errors);

                if (string.IsNullOrEmpty(id))
                {
                    continue;
                }
                if (!CapabilityIdRx.IsMatch(id))
                {
                    errors.Add($"[CATALOG] Invalid platform id '{id}' (must match ^[a-z0-9-]+$)");
                }
                if (!seenIds.Add(id))
                {
                    errors.Add($"[CATALOG] Duplicate platform id '{id}'");
                }
                if (status != "verified" && status != "conditional" && status != "blocked" && status != "unverified")
                {
                    errors.Add($"[CATALOG] Platform '{id}' has invalid status '{status}' (expected verified, conditional, blocked, or unverified)");
                }
                if (string.IsNullOrEmpty(iommu) || string.IsNullOrEmpty(ioPath) || string.IsNullOrEmpty(behavior) || string.IsNullOrEmpty(requirement))
                {
                    errors.Add($"[CATALOG] Platform '{id}' is missing required descriptive fields");
                }

                List<string> files = ReadRequiredStringArray(plat, "files", errors);
                if (files.Count == 0)
                {
                    errors.Add($"[CATALOG] Platform '{id}' must list at least one repository file or directory");
                }
                foreach (string relPath in files)
                {
                    string fullPath = Path.Combine(repoRoot, relPath);
                    if (!File.Exists(fullPath) && !Directory.Exists(fullPath))
                    {
                        errors.Add($"[CATALOG] Platform '{id}' references missing path '{relPath}'");
                    }
                }

                int anchorCount = 0;
                if (plat.TryGetProperty("codeAnchors", out JsonElement anchorsEl) && anchorsEl.ValueKind == JsonValueKind.Array)
                {
                    foreach (JsonElement anchor in anchorsEl.EnumerateArray())
                    {
                        anchorCount++;
                        string anchorFile = ReadRequiredString(anchor, "file", errors);
                        string anchorText = ReadRequiredString(anchor, "text", errors);
                        if (string.IsNullOrEmpty(anchorFile) || string.IsNullOrEmpty(anchorText))
                        {
                            continue;
                        }
                        string fullAnchorPath = Path.Combine(repoRoot, anchorFile);
                        if (!File.Exists(fullAnchorPath))
                        {
                            errors.Add($"[CATALOG] Platform '{id}' anchor references missing file '{anchorFile}'");
                            continue;
                        }
                        if (!File.ReadAllText(fullAnchorPath).Contains(anchorText, StringComparison.Ordinal))
                        {
                            errors.Add($"[CATALOG] Platform '{id}' anchor no longer matches '{anchorFile}': \"{anchorText}\" (update docs/base-os-catalog.json)");
                        }
                    }
                }
                else
                {
                    errors.Add($"[CATALOG] Platform '{id}' is missing codeAnchors array");
                }

                if (status != "verified" && anchorCount == 0)
                {
                    errors.Add($"[CATALOG] Platform '{id}' ({status}) must declare at least one codeAnchor to detect code drift");
                }

                rows.Add((id, status, target));
            }

            if (rows.Count == 0)
            {
                errors.Add("[CATALOG] platforms array must contain at least one platform entry");
            }
        }

        /// <summary>Verifies top-level repository Markdown docs stay synchronized with live assembly counts, test suites, Base SIP binaries, and the catalog reference.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="compiledAssemblyCount">Audited assembly count.</param>
        /// <param name="hostTestSuiteCount">Host test suite count.</param>
        /// <param name="baseEspFiles">Cataloged Base OS ESP file list.</param>
        /// <param name="errors">Error accumulator list.</param>
        private static void VerifyDocumentationSync(
            string repoRoot,
            int compiledAssemblyCount,
            int hostTestSuiteCount,
            List<string> baseEspFiles,
            List<string> errors)
        {
            string agentsPath = Path.Combine(repoRoot, "AGENTS.md");
            string readmePath = Path.Combine(repoRoot, "README.md");
            string archPath = Path.Combine(repoRoot, "docs", "architecture.md");
            string roadmapPath = Path.Combine(repoRoot, "docs", "roadmap.md");

            if (!File.Exists(agentsPath))
            {
                errors.Add("[CATALOG] Missing AGENTS.md");
            }
            else
            {
                string agentsText = File.ReadAllText(agentsPath);
                if (!agentsText.Contains($"{compiledAssemblyCount} compiled assemblies", StringComparison.Ordinal))
                {
                    errors.Add($"[CATALOG] AGENTS.md must reflect '{compiledAssemblyCount} compiled assemblies'");
                }
                if (!agentsText.Contains($"{hostTestSuiteCount} suites", StringComparison.Ordinal))
                {
                    errors.Add($"[CATALOG] AGENTS.md must reflect '{hostTestSuiteCount} suites'");
                }
                if (!agentsText.Contains("docs/base-os-catalog.json", StringComparison.Ordinal))
                {
                    errors.Add("[CATALOG] AGENTS.md must reference docs/base-os-catalog.json");
                }
            }

            if (!File.Exists(readmePath))
            {
                errors.Add("[CATALOG] Missing README.md");
            }
            else
            {
                string readmeText = File.ReadAllText(readmePath);
                if (!readmeText.Contains($"{compiledAssemblyCount}", StringComparison.Ordinal) ||
                    !readmeText.Contains($"{hostTestSuiteCount}", StringComparison.Ordinal))
                {
                    errors.Add($"[CATALOG] README.md must reflect {hostTestSuiteCount} host suites and {compiledAssemblyCount} assemblies");
                }
                if (!readmeText.Contains("docs/base-os-catalog.json", StringComparison.Ordinal))
                {
                    errors.Add("[CATALOG] README.md must reference docs/base-os-catalog.json");
                }
                if (readmeText.Contains("BasaltFS v1", StringComparison.Ordinal))
                {
                    errors.Add("[CATALOG] README.md still references outdated BasaltFS v1");
                }
            }

            if (!File.Exists(archPath))
            {
                errors.Add("[CATALOG] Missing docs/architecture.md");
            }
            else
            {
                string archText = File.ReadAllText(archPath);
                if (!archText.Contains("docs/base-os-catalog.json", StringComparison.Ordinal))
                {
                    errors.Add("[CATALOG] docs/architecture.md must reference docs/base-os-catalog.json");
                }
                foreach (string file in baseEspFiles.Where(f => f.EndsWith(".EXE", StringComparison.Ordinal)))
                {
                    if (!archText.Contains(file, StringComparison.Ordinal))
                    {
                        errors.Add($"[CATALOG] docs/architecture.md must document Base OS binary {file}");
                    }
                }
            }

            if (!File.Exists(roadmapPath))
            {
                errors.Add("[CATALOG] Missing docs/roadmap.md");
            }
            else if (!File.ReadAllText(roadmapPath).Contains("docs/base-os-catalog.json", StringComparison.Ordinal))
            {
                errors.Add("[CATALOG] docs/roadmap.md must reference docs/base-os-catalog.json");
            }
        }

        /// <summary>Discovers all tracked .csproj and .gsproj project files under src/, user/, tests/, and tools/.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <returns>Ordinal-sorted list of forward-slash repository-relative project paths.</returns>
        private static List<string> DiscoverRepositoryProjects(string repoRoot)
        {
            string[] roots =
            [
                Path.Combine(repoRoot, "src"),
                Path.Combine(repoRoot, "user"),
                Path.Combine(repoRoot, "tests"),
                Path.Combine(repoRoot, "tools")
            ];
            var found = new List<string>();
            foreach (string root in roots)
            {
                if (!Directory.Exists(root))
                {
                    continue;
                }
                foreach (string proj in Directory.EnumerateFiles(root, "*.*proj", SearchOption.AllDirectories))
                {
                    string norm = proj.Replace('\\', '/');
                    if (norm.Contains("/bin/", StringComparison.Ordinal) || norm.Contains("/obj/", StringComparison.Ordinal))
                    {
                        continue;
                    }
                    if (!proj.EndsWith(".csproj", StringComparison.OrdinalIgnoreCase) &&
                        !proj.EndsWith(".gsproj", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }
                    found.Add(Path.GetRelativePath(repoRoot, proj).Replace('\\', '/'));
                }
            }
            found.Sort(StringComparer.Ordinal);
            return found;
        }

        /// <summary>Computes the required tier label for a repository-relative project path.</summary>
        /// <param name="relPath">Forward-slash repository-relative project path.</param>
        /// <returns>Required tier string (ring0, sdk, base, package, verify, test, tool, or unknown).</returns>
        private static string ExpectedTierForProjectPath(string relPath)
        {
            if (relPath.StartsWith("src/", StringComparison.Ordinal)) return "ring0";
            if (relPath.StartsWith("user/Sdk/", StringComparison.Ordinal)) return "sdk";
            if (relPath.StartsWith("user/Base/", StringComparison.Ordinal)) return "base";
            if (relPath.StartsWith("user/Packages/", StringComparison.Ordinal)) return "package";
            if (relPath.StartsWith("user/Verify/", StringComparison.Ordinal)) return "verify";
            if (relPath.StartsWith("tests/", StringComparison.Ordinal)) return "test";
            if (relPath.StartsWith("tools/", StringComparison.Ordinal)) return "tool";
            return "unknown";
        }

        /// <summary>Prints a grouped plain-text summary of Base OS gaps, bounded items, verified subsystems, and package-tier exclusions.</summary>
        /// <param name="rows">Validated capability rows.</param>
        private static void PrintCapabilitySummary(List<(string id, string tier, string status, string owner, string title, string state)> rows)
        {
            PrintGroup("Base OS Missing (Required for Base OS)", rows.Where(r => r.tier == "base" && r.status == "missing"));
            PrintGroup("Base OS Bounded (Exists With Limits)", rows.Where(r => r.tier == "base" && r.status == "bounded"));
            PrintGroup("Base OS Verified", rows.Where(r => r.tier == "base" && r.status == "verified"));
            PrintGroup("Package Tier (Excluded from Base OS ESP)", rows.Where(r => r.tier == "package"));
        }

        /// <summary>Prints the VM and bare-metal platform boot compatibility matrix to standard output.</summary>
        /// <param name="rows">Validated platform boot rows.</param>
        private static void PrintPlatformSummary(List<(string id, string status, string target)> rows)
        {
            Console.WriteLine();
            Console.WriteLine($"=== Platform and Hypervisor Boot Matrix ({rows.Count}) ===");
            foreach (var r in rows)
            {
                Console.WriteLine($"  {r.id,-28} {r.status,-14} {r.target}");
            }
        }

        /// <summary>Prints one section of the Base OS capability summary table to standard output.</summary>
        /// <param name="heading">Section heading text.</param>
        /// <param name="items">Capability rows belonging to the section.</param>
        private static void PrintGroup(string heading, IEnumerable<(string id, string tier, string status, string owner, string title, string state)> items)
        {
            List<(string id, string tier, string status, string owner, string title, string state)> list = items.ToList();
            Console.WriteLine();
            Console.WriteLine($"=== {heading} ({list.Count}) ===");
            foreach (var r in list)
            {
                Console.WriteLine($"  {r.id,-28} {r.owner,-32} {r.title}");
            }
        }

        /// <summary>Reads a required integer property from a JSON object element.</summary>
        /// <param name="obj">Parent JSON object.</param>
        /// <param name="name">Property name.</param>
        /// <param name="errors">Error accumulator list.</param>
        /// <returns>Parsed integer value, or 0 on missing or invalid property.</returns>
        private static int ReadRequiredInt(JsonElement obj, string name, List<string> errors)
        {
            if (obj.TryGetProperty(name, out JsonElement prop) && prop.TryGetInt32(out int value))
            {
                return value;
            }
            errors.Add($"[CATALOG] Missing or non-integer property '{name}'");
            return 0;
        }

        /// <summary>Reads a required non-empty string property from a JSON object element.</summary>
        /// <param name="obj">Parent JSON object.</param>
        /// <param name="name">Property name.</param>
        /// <param name="errors">Error accumulator list.</param>
        /// <returns>Non-empty string value, or empty string on error.</returns>
        private static string ReadRequiredString(JsonElement obj, string name, List<string> errors)
        {
            if (obj.TryGetProperty(name, out JsonElement prop) && prop.ValueKind == JsonValueKind.String)
            {
                string val = prop.GetString() ?? string.Empty;
                if (!string.IsNullOrWhiteSpace(val))
                {
                    return val;
                }
            }
            errors.Add($"[CATALOG] Missing or empty string property '{name}'");
            return string.Empty;
        }

        /// <summary>Reads a required string property that may legitimately be empty from a JSON object element.</summary>
        /// <param name="obj">Parent JSON object.</param>
        /// <param name="name">Property name.</param>
        /// <param name="errors">Error accumulator list.</param>
        /// <returns>String value, or empty string on error.</returns>
        private static string ReadOptionalString(JsonElement obj, string name, List<string> errors)
        {
            if (obj.TryGetProperty(name, out JsonElement prop) && prop.ValueKind == JsonValueKind.String)
            {
                return prop.GetString() ?? string.Empty;
            }
            errors.Add($"[CATALOG] Missing string property '{name}'");
            return string.Empty;
        }

        /// <summary>Reads a required array of non-empty strings from a JSON object element.</summary>
        /// <param name="obj">Parent JSON object.</param>
        /// <param name="name">Property name.</param>
        /// <param name="errors">Error accumulator list.</param>
        /// <returns>List of strings parsed from the array.</returns>
        private static List<string> ReadRequiredStringArray(JsonElement obj, string name, List<string> errors)
        {
            var result = new List<string>();
            if (!obj.TryGetProperty(name, out JsonElement arr) || arr.ValueKind != JsonValueKind.Array)
            {
                errors.Add($"[CATALOG] Missing string array '{name}'");
                return result;
            }
            foreach (JsonElement el in arr.EnumerateArray())
            {
                if (el.ValueKind == JsonValueKind.String)
                {
                    string s = el.GetString() ?? string.Empty;
                    if (!string.IsNullOrWhiteSpace(s))
                    {
                        result.Add(s);
                        continue;
                    }
                }
                errors.Add($"[CATALOG] Empty or non-string entry in '{name}'");
            }
            return result;
        }
    }
}
