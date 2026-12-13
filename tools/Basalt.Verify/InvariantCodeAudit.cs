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
        /// <summary>Matches prohibited stac or clac SMAP bypass instructions (MEM-03).</summary>
        private static readonly Regex SmapBypassRx = new Regex(@"\b(stac|clac)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled);

        /// <summary>Matches prohibited legacy 8254 PIT, CMOS RTC, or PS/2 port I/O calls (SMP-02).</summary>
        private static readonly Regex LegacyPortIoRx = new Regex(@"\b(OutByte|InByte)\s*\(\s*0x(40|42|43|60|64|70|71)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled);

        /// <summary>Matches prohibited single-core global scratch stack symbols removed by SMP-01.</summary>
        private static readonly Regex GlobalScratchSymbolsRx = new Regex(@"\b(BasaltScratchUserRsp|BasaltSyscallStackTop|BasaltKernelRunnerRsp)\b", RegexOptions.Compiled);

        /// <summary>Runs every static engineering-invariant rule and throws if any rule is violated.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        internal static void VerifyAll(string repoRoot)
        {
            var errors = new List<string>();

            CheckModularToolProjects(repoRoot, errors);
            CheckNoPreprocessorConditionals(repoRoot, errors);
            CheckSmapAndLegacyHardwareBans(repoRoot, errors);
            CheckStage3Step0FoundationInvariants(repoRoot, errors);
            CheckTicklessSchedulerInvariants(repoRoot, errors);
            CheckRing0VectorAndToolchainFlags(repoRoot, errors);

            if (errors.Count > 0)
            {
                throw new InvalidOperationException($"Engineering invariant audit failed ({errors.Count} issues):\n" + string.Join("\n", errors.Take(25)));
            }

            Console.WriteLine("[VERIFY] Engineering invariant code audit ok (MEM-01, MEM-03, SMP-01, SMP-02, SCHED-01, SCHED-02, SCHED-03, VER-01, VER-02)");
        }

        /// <summary>Enforces VER-02 requiring host tools to live in structured modular project folders rather than loose tools/*.cs scripts.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="errors">Error accumulator list.</param>
        private static void CheckModularToolProjects(string repoRoot, List<string> errors)
        {
            string toolsDir = Path.Combine(repoRoot, "tools");
            if (!Directory.Exists(toolsDir))
            {
                errors.Add("[VER-02] Missing tools/ directory");
                return;
            }

            foreach (string looseFile in Directory.EnumerateFiles(toolsDir, "*.cs", SearchOption.TopDirectoryOnly))
            {
                string rel = Path.GetRelativePath(repoRoot, looseFile);
                errors.Add($"[VER-02] {rel}: loose top-level single-file tool script is prohibited");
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

        /// <summary>Enforces MEM-01 (higher-half PML4[0] user space), SMP-01 (SWAPGS + no global scratch stacks), and SCHED-02 (IF=1 in Ring 3).</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="errors">Error accumulator list.</param>
        private static void CheckStage3Step0FoundationInvariants(string repoRoot, List<string> errors)
        {
            string srcDir = Path.Combine(repoRoot, "src");
            foreach (string file in SourceHygieneAudit.EnumerateSourceFiles(srcDir, includeAssembly: true))
            {
                string text = File.ReadAllText(file);
                if (GlobalScratchSymbolsRx.IsMatch(text))
                {
                    string rel = Path.GetRelativePath(repoRoot, file);
                    errors.Add($"[SMP-01] {rel}: prohibited single-core global scratch stack symbol detected");
                }
            }

            string trapAsm = Path.Combine(repoRoot, "src", "Basalt.Kernel", "Arch", "x86_64", "boot_trap.S");
            if (!File.Exists(trapAsm) || !File.ReadAllText(trapAsm).Contains("swapgs", StringComparison.Ordinal))
            {
                errors.Add("[SMP-01] boot_trap.S must use SWAPGS with per-CPU GS state");
            }

            string pageTables = Path.Combine(repoRoot, "src", "Basalt.Kernel", "Arch", "x86_64", "PageTables.cs");
            if (!File.Exists(pageTables) || !File.ReadAllText(pageTables).Contains("UserVirtMin = 0x0000_0000_0001_0000UL", StringComparison.Ordinal))
            {
                errors.Add("[MEM-01] PageTables.cs must set UserVirtMin = 0x0000_0000_0001_0000UL (64 KiB null guard, PML4[0] open to Ring 3)");
            }

            string tasksDir = Path.Combine(repoRoot, "src", "Basalt.Kernel", "Tasks");
            foreach (string file in SourceHygieneAudit.EnumerateSourceFiles(tasksDir, includeAssembly: false))
            {
                if (File.ReadAllText(file).Contains("Rflags = 0x002UL", StringComparison.Ordinal))
                {
                    string rel = Path.GetRelativePath(repoRoot, file);
                    errors.Add($"[SCHED-02] {rel}: Ring-3 tasks must run with IF=1 (RFLAGS 0x202), not IF=0 (0x002)");
                }
            }
        }

        /// <summary>Enforces SCHED-01 tickless one-shot policy (no periodic Local APIC timer mode, disarm when &lt;= 1 runnable thread in boot mode).</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="errors">Error accumulator list.</param>
        private static void CheckTicklessSchedulerInvariants(string repoRoot, List<string> errors)
        {
            string lapicFile = Path.Combine(repoRoot, "src", "Basalt.Kernel", "Arch", "x86_64", "LocalApic.cs");
            if (!File.Exists(lapicFile))
            {
                errors.Add("[SCHED-01] Missing LocalApic.cs");
            }
            else
            {
                string lapicText = File.ReadAllText(lapicFile);
                if (lapicText.Contains("1u << 17", StringComparison.Ordinal) ||
                    lapicText.Contains("1 << 17", StringComparison.Ordinal) ||
                    lapicText.Contains("0x20000", StringComparison.OrdinalIgnoreCase))
                {
                    errors.Add("[SCHED-01] LocalApic.cs must never program periodic LVT timer mode (bit 17)");
                }
            }

            string policyFile = Path.Combine(repoRoot, "src", "Basalt.Kernel", "Sched", "TicklessPolicy.cs");
            if (!File.Exists(policyFile) ||
                !File.ReadAllText(policyFile).Contains("if (totalRunnableOnCore > 1u", StringComparison.Ordinal))
            {
                errors.Add("[SCHED-01] TicklessPolicy.cs must disarm quantum timers whenever totalRunnableOnCore <= 1 in boot mode");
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
    }
}
