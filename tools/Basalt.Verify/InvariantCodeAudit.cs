using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;

namespace Basalt.Verify
{
    /// <summary>Statically enforces code-level MUST and NEVER rules from docs/engineering-invariants.md.</summary>
    internal static class InvariantCodeAudit
    {
        /// <summary>Maximum allowed executable lines per .cs file in src/ and tests/ (VER-02 anti-monolith gate).</summary>
        private const int MaxKernelOrTestFileExecLines = 500;

        /// <summary>Maximum allowed executable lines per .cs file in tools/ (VER-02 anti-monolith gate).</summary>
        private const int MaxToolFileExecLines = 350;

        /// <summary>Matches prohibited stac or clac SMAP bypass instructions (MEM-03).</summary>
        private static readonly Regex SmapBypassRx = new Regex(@"\b(stac|clac)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled);

        /// <summary>Matches prohibited legacy 8254 PIT, CMOS RTC, or PS/2 port I/O calls (SMP-02).</summary>
        private static readonly Regex LegacyPortIoRx = new Regex(@"\b(OutByte|InByte)\s*\(\s*0x(40|42|43|60|64|70|71)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled);

        /// <summary>Runs every static engineering-invariant rule and throws if any rule is violated.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        internal static void VerifyAll(string repoRoot)
        {
            var errors = new List<string>();

            CheckAntiMonolithPerFileLimits(repoRoot, errors);
            CheckNoPreprocessorConditionals(repoRoot, errors);
            CheckSmapAndLegacyHardwareBans(repoRoot, errors);
            CheckRing0VectorAndToolchainFlags(repoRoot, errors);

            if (errors.Count > 0)
            {
                throw new InvalidOperationException($"Engineering invariant audit failed ({errors.Count} issues):\n" + string.Join("\n", errors.Take(25)));
            }

            Console.WriteLine("[VERIFY] Engineering invariant code audit ok (MEM-03, SMP-02, SCHED-03, VER-01, VER-02)");
        }

        /// <summary>Enforces VER-02 anti-monolith executable line caps across src/, tests/, and tools/.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="errors">Error accumulator list.</param>
        private static void CheckAntiMonolithPerFileLimits(string repoRoot, List<string> errors)
        {
            (string folder, int maxExecLines)[] scopes =
            [
                ("src", MaxKernelOrTestFileExecLines),
                ("tests", MaxKernelOrTestFileExecLines),
                ("tools", MaxToolFileExecLines)
            ];

            foreach ((string folder, int maxExecLines) in scopes)
            {
                string root = Path.Combine(repoRoot, folder);
                foreach (string file in SourceHygieneAudit.EnumerateSourceFiles(root, includeAssembly: false))
                {
                    int exec = CountExecutableLines(file);
                    if (exec > maxExecLines)
                    {
                        string rel = Path.GetRelativePath(repoRoot, file);
                        errors.Add($"[VER-02] {rel}: {exec} executable lines exceeds per-file cap {maxExecLines}");
                    }
                }
            }
        }

        /// <summary>Enforces VER-01 banning #if preprocessor conditionals in dual-target src/ and tests/ sources.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="errors">Error accumulator list.</param>
        private static void CheckNoPreprocessorConditionals(string repoRoot, List<string> errors)
        {
            string[] roots = [Path.Combine(repoRoot, "src"), Path.Combine(repoRoot, "tests")];
            foreach (string root in roots)
            {
                foreach (string file in SourceHygieneAudit.EnumerateSourceFiles(root, includeAssembly: false))
                {
                    string[] lines = File.ReadAllLines(file);
                    for (int i = 0; i < lines.Length; i++)
                    {
                        string trimmed = lines[i].TrimStart();
                        if (trimmed.StartsWith("#if", StringComparison.Ordinal))
                        {
                            string rel = Path.GetRelativePath(repoRoot, file);
                            errors.Add($"[VER-01] {rel}:{i + 1}: preprocessor #if is prohibited");
                        }
                    }
                }
            }
        }

        /// <summary>Enforces MEM-03 (no stac/clac) and SMP-02 (no legacy PIT/CMOS/PS2 port I/O) across src/.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="errors">Error accumulator list.</param>
        private static void CheckSmapAndLegacyHardwareBans(string repoRoot, List<string> errors)
        {
            string srcDir = Path.Combine(repoRoot, "src");
            foreach (string file in SourceHygieneAudit.EnumerateSourceFiles(srcDir, includeAssembly: true))
            {
                string[] lines = File.ReadAllLines(file);
                for (int i = 0; i < lines.Length; i++)
                {
                    string trimmed = lines[i].Trim();
                    if (trimmed.Length == 0 || trimmed.StartsWith("///", StringComparison.Ordinal))
                    {
                        continue;
                    }
                    if (SmapBypassRx.IsMatch(trimmed))
                    {
                        string rel = Path.GetRelativePath(repoRoot, file);
                        errors.Add($"[MEM-03] {rel}:{i + 1}: prohibited SMAP bypass instruction (stac/clac)");
                    }
                    if (LegacyPortIoRx.IsMatch(trimmed))
                    {
                        string rel = Path.GetRelativePath(repoRoot, file);
                        errors.Add($"[SMP-02] {rel}:{i + 1}: prohibited legacy PIT/CMOS/PS2 port I/O");
                    }
                }
            }
        }

        /// <summary>Enforces SCHED-03 integer-only Ring-0 codegen and VER-01 /Brepro linker flag in Basalt.ImageBuilder.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="errors">Error accumulator list.</param>
        private static void CheckRing0VectorAndToolchainFlags(string repoRoot, List<string> errors)
        {
            string srcDir = Path.Combine(repoRoot, "src");
            foreach (string file in SourceHygieneAudit.EnumerateSourceFiles(srcDir, includeAssembly: false))
            {
                string text = File.ReadAllText(file);
                if (text.Contains("System.Numerics", StringComparison.Ordinal) ||
                    text.Contains("System.Runtime.Intrinsics", StringComparison.Ordinal))
                {
                    string rel = Path.GetRelativePath(repoRoot, file);
                    errors.Add($"[SCHED-03] {rel}: SIMD/vector namespace prohibited in Ring-0 source");
                }
            }

            string builderFile = Path.Combine(repoRoot, "tools", "Basalt.ImageBuilder", "ImageBuilderProgram.cs");
            if (!File.Exists(builderFile))
            {
                errors.Add("[VER-01] Missing tools/Basalt.ImageBuilder/ImageBuilderProgram.cs");
                return;
            }
            string builderText = File.ReadAllText(builderFile);
            if (!builderText.Contains("--instruction-set:base,-optimistic", StringComparison.Ordinal))
            {
                errors.Add("[SCHED-03] Basalt.ImageBuilder must pass --instruction-set:base,-optimistic to ilc");
            }
            if (!builderText.Contains("/Brepro", StringComparison.Ordinal))
            {
                errors.Add("[VER-01] Basalt.ImageBuilder must pass /Brepro to lld-link");
            }
        }

        /// <summary>Counts non-blank, non-XML-doc lines in a single source file.</summary>
        /// <param name="filePath">Source file path.</param>
        /// <returns>Number of executable lines.</returns>
        private static int CountExecutableLines(string filePath)
        {
            int count = 0;
            foreach (string line in File.ReadAllLines(filePath))
            {
                string trimmed = line.Trim();
                if (trimmed.Length > 0 && !trimmed.StartsWith("///", StringComparison.Ordinal))
                {
                    count++;
                }
            }
            return count;
        }
    }
}
