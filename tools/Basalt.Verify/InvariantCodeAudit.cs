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

        /// <summary>Matches prohibited milestone, prompt-phrase, or jargon tokens in non-test filenames, directories, staged binaries, and type declarations (VER-03).</summary>
        private static readonly Regex BannedNamingTokensRx = new Regex(@"(wave|smoke|probe|oracle|stage[0-9]|proof|off[_-]?the[_-]?shelf|third[_-]?party)", RegexOptions.IgnoreCase | RegexOptions.Compiled);

        /// <summary>Matches prohibited non-kernel test, verification, benchmark, fuzz, or chaos tokens in src/Basalt.Kernel filenames and type names (KERN-01).</summary>
        private static readonly Regex KernelPurityBannedRx = new Regex(@"(check|test|verify|bench|fuzz|chaos|qual|selftest)", RegexOptions.IgnoreCase | RegexOptions.Compiled);

        /// <summary>Matches package, class, struct, interface, or enum declarations in C# and G# source files.</summary>
        private static readonly Regex TypeOrPackageDeclRx = new Regex(@"^\s*(?:(?:public|internal|private|protected|static|shared|open|abstract|sealed|partial|unsafe|readonly|ref)\s+)*(package|class|struct|interface|enum)\s+([A-Za-z0-9_.]+)", RegexOptions.Compiled);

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
            CheckWarningsAsErrorsEverywhere(repoRoot, errors);
            CheckSipInvariants(repoRoot, errors);
            CheckIommuHardwareInvariants(repoRoot, errors);
            CheckAbi03FifteenCallFreeze(repoRoot, errors);
            CheckSourceNamingConventions(repoRoot, errors);
            CheckKernelPurity(repoRoot, errors);
            CheckTierBoundarySeparation(repoRoot, errors);

            if (errors.Count > 0)
            {
                throw new InvalidOperationException($"Engineering invariant audit failed ({errors.Count} issues):\n" + string.Join("\n", errors.Take(25)));
            }

            Console.WriteLine("[VERIFY] Engineering invariant code audit ok (MEM-01, MEM-03, SMP-01, SMP-02, SCHED-01, SCHED-02, SCHED-03, SIP-02, HW-01, HW-02, ABI-03, VER-01, VER-02, VER-03, KERN-01, TIER-01)");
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
                    if (trimmed.Contains("~Cr0Wp", StringComparison.Ordinal))
                    {
                        string rel = Path.GetRelativePath(repoRoot, file);
                        errors.Add($"[MEM-02] {rel}:{i + 1}: clearing CR0.WP is prohibited in Ring 0");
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

            string cpuLocalCs = Path.Combine(repoRoot, "src", "Basalt.Kernel", "Arch", "x86_64", "CpuLocal.cs");
            if (!File.Exists(cpuLocalCs) || !File.ReadAllText(cpuLocalCs).Contains("DescriptorTables.KernelDataSelector | 3UL", StringComparison.Ordinal))
            {
                errors.Add("[SMP-01] CpuLocal.cs must set IA32_STAR[63:48] with RPL=3 (KernelDataSelector | 3UL) for AMD64 SYSRETQ SS.RPL correctness");
            }

            string pageTables = Path.Combine(repoRoot, "src", "Basalt.Kernel", "Arch", "x86_64", "PageTables.cs");
            if (!File.Exists(pageTables) || !File.ReadAllText(pageTables).Contains("UserVirtMin = 0x0000_0000_0001_0000UL", StringComparison.Ordinal))
            {
                errors.Add("[MEM-01] PageTables.cs must set UserVirtMin = 0x0000_0000_0001_0000UL (64 KB null guard, PML4[0] open to Ring 3)");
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

        /// <summary>Enforces VER-01 requiring warnings-as-errors across Directory.Build.props, all project files, compilers, assemblers, and linkers.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="errors">Error accumulator list.</param>
        private static void CheckWarningsAsErrorsEverywhere(string repoRoot, List<string> errors)
        {
            string propsPath = Path.Combine(repoRoot, "Directory.Build.props");
            if (!File.Exists(propsPath))
            {
                errors.Add("[VER-01] Missing root Directory.Build.props enforcing TreatWarningsAsErrors");
            }
            else
            {
                string propsText = File.ReadAllText(propsPath);
                if (!propsText.Contains("<TreatWarningsAsErrors>true</TreatWarningsAsErrors>", StringComparison.Ordinal) ||
                    !propsText.Contains("<MSBuildTreatWarningsAsErrors>true</MSBuildTreatWarningsAsErrors>", StringComparison.Ordinal))
                {
                    errors.Add("[VER-01] Directory.Build.props must enable both TreatWarningsAsErrors and MSBuildTreatWarningsAsErrors");
                }
            }

            foreach (string proj in Directory.EnumerateFiles(repoRoot, "*.*proj", SearchOption.AllDirectories))
            {
                string norm = proj.Replace('\\', '/');
                if (norm.Contains("/obj/", StringComparison.Ordinal) || norm.Contains("/bin/", StringComparison.Ordinal))
                {
                    continue;
                }
                if (!proj.EndsWith(".csproj", StringComparison.OrdinalIgnoreCase) &&
                    !proj.EndsWith(".gsproj", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }
                string text = File.ReadAllText(proj);
                string rel = Path.GetRelativePath(repoRoot, proj);
                if (text.Contains("<TreatWarningsAsErrors>false", StringComparison.OrdinalIgnoreCase))
                {
                    errors.Add($"[VER-01] {rel}: TreatWarningsAsErrors must never be disabled");
                }
                if (text.Contains("<NoWarn", StringComparison.OrdinalIgnoreCase))
                {
                    errors.Add($"[VER-01] {rel}: NoWarn warning suppression is prohibited");
                }
            }

            string[] sourceRoots =
            [
                Path.Combine(repoRoot, "src"),
                Path.Combine(repoRoot, "user"),
                Path.Combine(repoRoot, "tests"),
                Path.Combine(repoRoot, "tools")
            ];
            foreach (string root in sourceRoots)
            {
                foreach (string file in SourceHygieneAudit.EnumerateSourceFiles(root, includeAssembly: false))
                {
                    string[] lines = File.ReadAllLines(file);
                    for (int i = 0; i < lines.Length; i++)
                    {
                        if (lines[i].TrimStart().StartsWith("#pragma warning disable", StringComparison.Ordinal))
                        {
                            string rel = Path.GetRelativePath(repoRoot, file);
                            errors.Add($"[VER-01] {rel}:{i + 1}: #pragma warning disable is prohibited");
                        }
                    }
                }
            }

            string[] builderFiles =
            [
                Path.Combine(repoRoot, "tools", "Basalt.ImageBuilder", "ImageBuilderProgram.cs"),
                Path.Combine(repoRoot, "tools", "Basalt.ImageBuilder", "SipImageCompiler.cs"),
                Path.Combine(repoRoot, "tools", "Basalt.ImageBuilder", "Arm64ImageCompiler.cs"),
                Path.Combine(repoRoot, "tools", "Basalt.Sdk.Cli", "NativeSipBuilder.cs")
            ];
            string[] bannedIlcFlags = ["--nowarn", "--notrimwarn", "--noaotwarn", "--nowarnaserr"];
            foreach (string bf in builderFiles)
            {
                string text = File.ReadAllText(bf);
                string rel = Path.GetRelativePath(repoRoot, bf);
                if (!text.Contains("-warnaserror", StringComparison.Ordinal))
                {
                    errors.Add($"[VER-01] {rel}: dotnet build must pass -warnaserror");
                }
                if (!text.Contains("--warnaserror", StringComparison.Ordinal))
                {
                    errors.Add($"[VER-01] {rel}: ilc must pass --warnaserror");
                }
                if (!text.Contains("-Werror", StringComparison.Ordinal))
                {
                    errors.Add($"[VER-01] {rel}: clang assembler must pass -Werror");
                }
                if (!text.Contains("/WX", StringComparison.Ordinal))
                {
                    errors.Add($"[VER-01] {rel}: lld-link must pass /WX");
                }
                foreach (string banned in bannedIlcFlags)
                {
                    if (text.Contains(banned, StringComparison.Ordinal))
                    {
                        errors.Add($"[VER-01] {rel}: ilc warning suppression flag '{banned}' is prohibited");
                    }
                }
            }
        }

        /// <summary>Enforces SIP-02 requiring Ring-3 SIPs to be authored in G# via Gsharp.NET.Sdk and pass gslint --strict.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="errors">Error accumulator list.</param>
        private static void CheckSipInvariants(string repoRoot, List<string> errors)
        {
            string userDir = Path.Combine(repoRoot, "user");
            if (!Directory.Exists(userDir))
            {
                errors.Add("[SIP-02] Missing user/ directory");
                return;
            }

            List<string> gsProjPaths = Directory.EnumerateFiles(userDir, "*.gsproj", SearchOption.AllDirectories)
                .Where(p =>
                {
                    string norm = p.Replace('\\', '/');
                    return !norm.Contains("/obj/", StringComparison.Ordinal) && !norm.Contains("/bin/", StringComparison.Ordinal);
                })
                .OrderBy(p => p, StringComparer.Ordinal)
                .ToList();

            if (gsProjPaths.Count < 2)
            {
                errors.Add($"[SIP-02] Expected at least 2 .gsproj projects under user/, found {gsProjPaths.Count}");
            }

            foreach (string proj in gsProjPaths)
            {
                if (!File.ReadAllText(proj).Contains("Gsharp.NET.Sdk", StringComparison.Ordinal))
                {
                    errors.Add($"[SIP-02] {Path.GetRelativePath(repoRoot, proj)} must use Gsharp.NET.Sdk");
                }
            }

            List<string> gsFiles = Directory.EnumerateFiles(userDir, "*.gs", SearchOption.AllDirectories)
                .Where(p =>
                {
                    string norm = p.Replace('\\', '/');
                    return !norm.Contains("/obj/", StringComparison.Ordinal) && !norm.Contains("/bin/", StringComparison.Ordinal);
                })
                .OrderBy(p => p, StringComparer.Ordinal)
                .ToList();

            if (gsFiles.Count < 3)
            {
                errors.Add($"[SIP-02] Expected at least 3 .gs source files under user/, found {gsFiles.Count}");
            }

            if (errors.Count > 0)
            {
                return;
            }

            string localGslint = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".local", "bin", "gslint");
            string gslintExe = File.Exists(localGslint) ? localGslint : "gslint";
            var lintArgs = new List<string> { "--strict" };
            lintArgs.AddRange(gsFiles);
            ProcessRunner.RunChecked(gslintExe, lintArgs.ToArray(), repoRoot);
        }

        /// <summary>Enforces HW-01 (mandatory IOMMU fail-closed + synchronous DMA unbind before free) and HW-02 (MSI-X BAR exclusion + UC+NX mapping).</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="errors">Error accumulator list.</param>
        private static void CheckIommuHardwareInvariants(string repoRoot, List<string> errors)
        {
            string domainStore = Path.Combine(repoRoot, "src", "Basalt.Kernel", "Io", "IommuDomainStore.cs");
            if (!File.Exists(domainStore))
            {
                errors.Add("[HW-01] Missing src/Basalt.Kernel/Io/IommuDomainStore.cs");
            }
            else
            {
                string text = File.ReadAllText(domainStore);
                if (!text.Contains("KernelStatus.IommuRequired", StringComparison.Ordinal))
                {
                    errors.Add("[HW-01] IommuDomainStore.cs must fail closed with KernelStatus.IommuRequired when IOMMU is inactive");
                }
                if (!text.Contains("PciConfig.DoesPageOverlapMsix", StringComparison.Ordinal))
                {
                    errors.Add("[HW-02] IommuDomainStore.cs must exclude MSI-X Table/PBA pages via PciConfig.DoesPageOverlapMsix");
                }
                if (!text.Contains("PageTables.MapUserMmio4K", StringComparison.Ordinal))
                {
                    errors.Add("[HW-02] IommuDomainStore.cs must map Ring-3 PCIe BAR pages via PageTables.MapUserMmio4K (UC+NX)");
                }
            }

            string vmoStore = Path.Combine(repoRoot, "src", "Basalt.Kernel", "Memory", "VmoStore.cs");
            if (!File.Exists(vmoStore) || !File.ReadAllText(vmoStore).Contains("IommuDomainStore.UnbindVmoDmaLocked", StringComparison.Ordinal))
            {
                errors.Add("[HW-01] VmoStore.cs must synchronously unbind IOMMU DMA mappings via IommuDomainStore.UnbindVmoDmaLocked before frame release");
            }
        }

        /// <summary>Enforces ABI-03 freezing the Ring-0 syscall surface to exactly Calls 0..14 with zero 16th syscall.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="errors">Error accumulator list.</param>
        private static void CheckAbi03FifteenCallFreeze(string repoRoot, List<string> errors)
        {
            string dispatcherPath = Path.Combine(repoRoot, "src", "Basalt.Kernel", "Tasks", "SyscallDispatcher.cs");
            if (!File.Exists(dispatcherPath))
            {
                errors.Add("[ABI-03] Missing src/Basalt.Kernel/Tasks/SyscallDispatcher.cs");
                return;
            }

            string text = File.ReadAllText(dispatcherPath);
            if (!text.Contains("frame->CallId == 8UL", StringComparison.Ordinal) ||
                !text.Contains("frame->CallId == 9UL", StringComparison.Ordinal))
            {
                errors.Add("[ABI-03] SyscallDispatcher.cs must handle Calls 8 and 9 explicitly");
            }

            var seen = new HashSet<int>();
            foreach (Match m in Regex.Matches(text, @"\bcase\s+(\d+)\s*:"))
            {
                int callNum = int.Parse(m.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture);
                if (callNum > 14)
                {
                    errors.Add($"[ABI-03] SyscallDispatcher.cs defines forbidden syscall case {callNum} beyond frozen 15-call surface (0..14)");
                }
                seen.Add(callNum);
            }

            int[] expectedSwitchCases = [0, 1, 2, 3, 4, 5, 6, 7, 10, 11, 12, 13, 14];
            foreach (int req in expectedSwitchCases)
            {
                if (!seen.Contains(req))
                {
                    errors.Add($"[ABI-03] SyscallDispatcher.cs missing frozen syscall case {req}");
                }
            }
        }

        /// <summary>Enforces VER-03 banning milestone, prompt-phrase, and jargon tokens from non-test directories, filenames, staged binaries, and type declarations.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="errors">Error accumulator list.</param>
        private static void CheckSourceNamingConventions(string repoRoot, List<string> errors)
        {
            string[] roots =
            [
                Path.Combine(repoRoot, "src"),
                Path.Combine(repoRoot, "user"),
                Path.Combine(repoRoot, "tools")
            ];

            foreach (string root in roots)
            {
                if (!Directory.Exists(root))
                {
                    continue;
                }

                foreach (string entry in Directory.EnumerateFileSystemEntries(root, "*", SearchOption.AllDirectories))
                {
                    string norm = entry.Replace('\\', '/');
                    if (norm.Contains("/bin/", StringComparison.Ordinal) ||
                        norm.Contains("/obj/", StringComparison.Ordinal) ||
                        norm.EndsWith("/bin", StringComparison.Ordinal) ||
                        norm.EndsWith("/obj", StringComparison.Ordinal))
                    {
                        continue;
                    }

                    string leaf = Path.GetFileName(entry);
                    if (BannedNamingTokensRx.IsMatch(leaf))
                    {
                        string rel = Path.GetRelativePath(repoRoot, entry);
                        errors.Add($"[VER-03] {rel}: prohibited milestone or jargon naming in filename or directory");
                    }
                }

                foreach (string file in SourceHygieneAudit.EnumerateSourceFiles(root, includeAssembly: false))
                {
                    string[] lines = File.ReadAllLines(file);
                    for (int i = 0; i < lines.Length; i++)
                    {
                        string trimmed = lines[i].TrimStart();
                        if (trimmed.Length == 0 || trimmed.StartsWith("///", StringComparison.Ordinal))
                        {
                            continue;
                        }

                        Match m = TypeOrPackageDeclRx.Match(lines[i]);
                        if (m.Success)
                        {
                            string ident = m.Groups[2].Value;
                            if (BannedNamingTokensRx.IsMatch(ident))
                            {
                                string rel = Path.GetRelativePath(repoRoot, file);
                                errors.Add($"[VER-03] {rel}:{i + 1}: prohibited milestone or jargon naming in {m.Groups[1].Value} '{ident}'");
                            }
                        }
                    }
                }
            }

            string[] stagedDirs =
            [
                Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT"),
                Path.Combine(repoRoot, "artifacts", "efi-arm64", "EFI", "BASALT")
            ];
            foreach (string stagedDir in stagedDirs)
            {
                if (Directory.Exists(stagedDir))
                {
                    foreach (string file in Directory.EnumerateFiles(stagedDir, "*", SearchOption.TopDirectoryOnly))
                    {
                        string leaf = Path.GetFileName(file);
                        if (BannedNamingTokensRx.IsMatch(leaf))
                        {
                            string rel = Path.GetRelativePath(repoRoot, file);
                            errors.Add($"[VER-03] {rel}: prohibited milestone or jargon naming in staged binary");
                        }
                    }
                }
            }
        }

        /// <summary>Enforces KERN-01 keeping src/Basalt.Kernel/ strictly Ring-0 kernel only with zero test, proof, or benchmark files or types.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="errors">Error accumulator list.</param>
        private static void CheckKernelPurity(string repoRoot, List<string> errors)
        {
            string kernelDir = Path.Combine(repoRoot, "src", "Basalt.Kernel");
            if (!Directory.Exists(kernelDir))
            {
                errors.Add("[KERN-01] Missing src/Basalt.Kernel directory");
                return;
            }

            foreach (string entry in Directory.EnumerateFileSystemEntries(kernelDir, "*", SearchOption.AllDirectories))
            {
                string norm = entry.Replace('\\', '/');
                if (norm.Contains("/bin/", StringComparison.Ordinal) ||
                    norm.Contains("/obj/", StringComparison.Ordinal) ||
                    norm.EndsWith("/bin", StringComparison.Ordinal) ||
                    norm.EndsWith("/obj", StringComparison.Ordinal))
                {
                    continue;
                }
                string leaf = Path.GetFileName(entry);
                if (KernelPurityBannedRx.IsMatch(leaf))
                {
                    string rel = Path.GetRelativePath(repoRoot, entry);
                    errors.Add($"[KERN-01] {rel}: non-kernel test, check, or benchmark artifact is prohibited inside src/Basalt.Kernel");
                }
            }

            foreach (string file in SourceHygieneAudit.EnumerateSourceFiles(kernelDir, includeAssembly: false))
            {
                string[] lines = File.ReadAllLines(file);
                for (int i = 0; i < lines.Length; i++)
                {
                    string trimmed = lines[i].TrimStart();
                    if (trimmed.Length == 0 || trimmed.StartsWith("///", StringComparison.Ordinal))
                    {
                        continue;
                    }
                    Match m = TypeOrPackageDeclRx.Match(lines[i]);
                    if (m.Success)
                    {
                        string ident = m.Groups[2].Value;
                        if (KernelPurityBannedRx.IsMatch(ident))
                        {
                            string rel = Path.GetRelativePath(repoRoot, file);
                            errors.Add($"[KERN-01] {rel}:{i + 1}: non-kernel type '{ident}' is prohibited inside src/Basalt.Kernel");
                        }
                    }
                }
            }
        }

        /// <summary>Enforces TIER-01 hard physical and dependency separation between Sdk, Base, Packages, and Verify tiers plus Shippable Base OS staging purity.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="errors">Error accumulator list.</param>
        private static void CheckTierBoundarySeparation(string repoRoot, List<string> errors)
        {
            string userDir = Path.Combine(repoRoot, "user");
            if (!Directory.Exists(userDir))
            {
                errors.Add("[TIER-01] Missing user/ directory");
                return;
            }

            string[] expectedDirs = ["Base", "Packages", "Sdk", "Verify"];
            string[] actualDirs = Directory.EnumerateDirectories(userDir, "*", SearchOption.TopDirectoryOnly)
                .Select(Path.GetFileName)
                .Where(n => !string.IsNullOrEmpty(n))
                .Select(n => n!)
                .OrderBy(n => n, StringComparer.Ordinal)
                .ToArray();

            if (!actualDirs.SequenceEqual(expectedDirs, StringComparer.Ordinal))
            {
                errors.Add($"[TIER-01] user/ top-level directories must be strictly [{string.Join(", ", expectedDirs)}], found [{string.Join(", ", actualDirs)}]");
            }

            CheckNoForbiddenProjectRefs(repoRoot, Path.Combine(userDir, "Sdk"), ["Base", "Packages", "Verify"], errors);
            CheckNoForbiddenProjectRefs(repoRoot, Path.Combine(userDir, "Base"), ["Packages", "Verify"], errors);
            CheckNoForbiddenProjectRefs(repoRoot, Path.Combine(userDir, "Packages"), ["Base", "Verify"], errors);

            string[] baseStagedDirs =
            [
                Path.Combine(repoRoot, "artifacts", "efi-base", "EFI", "BASALT"),
                Path.Combine(repoRoot, "artifacts", "efi-arm64-base", "EFI", "BASALT")
            ];
            string[] expectedBaseFiles =
            [
                "AHCI.EXE",
                "BOOT.CFG",
                "CONSOLE.EXE",
                "FS.EXE",
                "NET.EXE",
                "NVME.EXE",
                "SUPERVISOR.EXE",
                "XHCI.EXE"
            ];
            foreach (string baseStagedDir in baseStagedDirs)
            {
                string relDir = Path.GetRelativePath(repoRoot, baseStagedDir);
                if (!Directory.Exists(baseStagedDir))
                {
                    errors.Add($"[TIER-01] Missing Shippable Base OS directory {relDir}");
                    continue;
                }

                string[] actualBaseFiles = Directory.EnumerateFiles(baseStagedDir, "*", SearchOption.TopDirectoryOnly)
                    .Select(Path.GetFileName)
                    .Where(n => !string.IsNullOrEmpty(n))
                    .Select(n => n!)
                    .OrderBy(n => n, StringComparer.Ordinal)
                    .ToArray();

                if (!actualBaseFiles.SequenceEqual(expectedBaseFiles, StringComparer.Ordinal))
                {
                    errors.Add($"[TIER-01] {relDir} must contain strictly [{string.Join(", ", expectedBaseFiles)}], found [{string.Join(", ", actualBaseFiles)}]");
                }
            }
        }

        /// <summary>Verifies no .csproj or .gsproj inside <paramref name="tierDir"/> references any forbidden higher tier.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="tierDir">Directory of the tier being checked.</param>
        /// <param name="forbiddenTiers">Higher tier directory names that must not be referenced.</param>
        /// <param name="errors">Error accumulator list.</param>
        private static void CheckNoForbiddenProjectRefs(string repoRoot, string tierDir, string[] forbiddenTiers, List<string> errors)
        {
            if (!Directory.Exists(tierDir))
            {
                return;
            }
            foreach (string proj in Directory.EnumerateFiles(tierDir, "*.*proj", SearchOption.AllDirectories))
            {
                string norm = proj.Replace('\\', '/');
                if (norm.Contains("/obj/", StringComparison.Ordinal) || norm.Contains("/bin/", StringComparison.Ordinal))
                {
                    continue;
                }
                if (!proj.EndsWith(".csproj", StringComparison.OrdinalIgnoreCase) &&
                    !proj.EndsWith(".gsproj", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }
                string text = File.ReadAllText(proj).Replace('\\', '/');
                string rel = Path.GetRelativePath(repoRoot, proj);
                foreach (string forbidden in forbiddenTiers)
                {
                    if (text.Contains($"/{forbidden}/", StringComparison.OrdinalIgnoreCase))
                    {
                        errors.Add($"[TIER-01] {rel}: prohibited dependency into tier '{forbidden}'");
                    }
                }
            }
        }
    }
}
