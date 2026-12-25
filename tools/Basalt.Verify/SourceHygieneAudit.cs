using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;

namespace Basalt.Verify
{
    /// <summary>Reports Ring-0 source footprint metrics and enforces zero non-XML comments, XML doc punctuation hygiene, and standard human data-size units.</summary>
    internal static class SourceHygieneAudit
    {
        /// <summary>Finite timeout applied to source hygiene regular expressions.</summary>
        private static readonly TimeSpan RegexTimeout = TimeSpan.FromSeconds(1);

        /// <summary>Matches prohibited IEC binary data-size suffixes across source and XML documentation.</summary>
        private static readonly Regex IecBinaryUnitRx = new Regex(@"[KMGTPE][i][Bb]\b", RegexOptions.NonBacktracking, RegexTimeout);

        /// <summary>Matches repository source file paths referenced inside THIRD-PARTY-NOTICES.txt.</summary>
        private static readonly Regex NoticePathRx = new Regex(@"\b(?:user|tools)/[A-Za-z0-9_./-]+\.(?:cs|gs)\b", RegexOptions.NonBacktracking, RegexTimeout);

        /// <summary>Logs Ring-0 line metrics and verifies comment, XML punctuation, and notice path rules across src/, user/, tests/, and tools/.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        internal static void VerifyAll(string repoRoot)
        {
            ReportRing0LineMetrics(Path.Combine(repoRoot, "src"));
            VerifyCommentsAndXmlProse(repoRoot);
            VerifyThirdPartyNotices(repoRoot);
        }

        /// <summary>Counts and prints executable and XML documentation lines across src/ purely as footprint telemetry.</summary>
        /// <param name="srcDir">Path to the src/ directory.</param>
        internal static void ReportRing0LineMetrics(string srcDir)
        {
            int execLines = 0;
            int docLines = 0;
            foreach (string file in EnumerateSourceFiles(srcDir, includeAssembly: true))
            {
                foreach (string line in File.ReadAllLines(file))
                {
                    string trimmed = line.Trim();
                    if (trimmed.Length == 0)
                    {
                        continue;
                    }
                    if (trimmed.StartsWith("///", StringComparison.Ordinal))
                    {
                        docLines++;
                        continue;
                    }
                    execLines++;
                }
            }
            Console.WriteLine($"[VERIFY] Ring-0 footprint: {execLines} exec lines, {docLines} XML doc lines");
        }

        /// <summary>Verifies zero non-XML comments and zero forbidden punctuation in /// XML text across src/, user/, tests/, and tools/.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        internal static void VerifyCommentsAndXmlProse(string repoRoot)
        {
            var errors = new List<string>();
            string[] roots =
            [
                Path.Combine(repoRoot, "src"),
                Path.Combine(repoRoot, "user"),
                Path.Combine(repoRoot, "tests"),
                Path.Combine(repoRoot, "tools")
            ];

            foreach (string root in roots)
            {
                if (!Directory.Exists(root))
                {
                    continue;
                }
                foreach (string file in EnumerateSourceFiles(root, includeAssembly: true))
                {
                    bool isAsm = file.EndsWith(".S", StringComparison.Ordinal);
                    string[] lines = File.ReadAllLines(file);
                    for (int i = 0; i < lines.Length; i++)
                    {
                        string trimmed = lines[i].Trim();
                        if (isAsm)
                        {
                            if (trimmed.StartsWith('#') || trimmed.StartsWith("//", StringComparison.Ordinal) || trimmed.StartsWith("/*", StringComparison.Ordinal))
                            {
                                errors.Add($"{file}:{i + 1}: assembly comment found");
                            }
                            continue;
                        }
                        if (IecBinaryUnitRx.IsMatch(lines[i]))
                        {
                            errors.Add($"{file}:{i + 1}: prohibited IEC binary size suffix found (use KB, MB, GB, or TB)");
                        }
                        if (trimmed.StartsWith("///", StringComparison.Ordinal))
                        {
                            string xmlText = trimmed.Substring(3);
                            string cleaned = xmlText.Replace("&lt;", string.Empty, StringComparison.Ordinal)
                                                    .Replace("&gt;", string.Empty, StringComparison.Ordinal)
                                                    .Replace("&amp;", string.Empty, StringComparison.Ordinal);
                            if (cleaned.Contains('\u2014') || cleaned.Contains('\u2013') || cleaned.Contains(';'))
                            {
                                errors.Add($"{file}:{i + 1}: forbidden punctuation in XML doc comment");
                            }
                            continue;
                        }

                        if (trimmed.StartsWith("//", StringComparison.Ordinal) || trimmed.StartsWith("/*", StringComparison.Ordinal))
                        {
                            errors.Add($"{file}:{i + 1}: non-XML comment found");
                        }
                    }
                }
            }

            if (errors.Count > 0)
            {
                throw new InvalidOperationException($"Source hygiene audit failed ({errors.Count} issues):\n" + string.Join("\n", errors.Take(25)));
            }
        }

        /// <summary>Verifies that root THIRD-PARTY-NOTICES.txt exists and that every repository source path it names exists.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        internal static void VerifyThirdPartyNotices(string repoRoot)
        {
            string noticesPath = Path.Combine(repoRoot, "THIRD-PARTY-NOTICES.txt");
            if (!File.Exists(noticesPath))
            {
                throw new InvalidOperationException("Missing required THIRD-PARTY-NOTICES.txt at repository root.");
            }
            string text = File.ReadAllText(noticesPath);
            var missing = new List<string>();
            foreach (Match m in NoticePathRx.Matches(text))
            {
                string rel = m.Value;
                string full = Path.Combine(repoRoot, rel.Replace('/', Path.DirectorySeparatorChar));
                if (!File.Exists(full))
                {
                    missing.Add(rel);
                }
            }
            if (missing.Count > 0)
            {
                throw new InvalidOperationException("THIRD-PARTY-NOTICES.txt references missing source path(s): " + string.Join(", ", missing.Distinct()));
            }
        }

        /// <summary>Enumerates tracked source files under <paramref name="rootDir"/> while skipping bin/ and obj/ directories.</summary>
        /// <param name="rootDir">Root directory to scan.</param>
        /// <param name="includeAssembly">True to include .S assembly files alongside .cs and .gs files.</param>
        /// <returns>Enumerable sequence of matching source file paths.</returns>
        internal static IEnumerable<string> EnumerateSourceFiles(string rootDir, bool includeAssembly)
        {
            if (!Directory.Exists(rootDir))
            {
                yield break;
            }
            foreach (string file in Directory.EnumerateFiles(rootDir, "*.*", SearchOption.AllDirectories))
            {
                string norm = file.Replace('\\', '/');
                if (norm.Contains("/obj/", StringComparison.Ordinal) || norm.Contains("/bin/", StringComparison.Ordinal))
                {
                    continue;
                }
                if (file.EndsWith(".cs", StringComparison.OrdinalIgnoreCase) ||
                    file.EndsWith(".gs", StringComparison.OrdinalIgnoreCase) ||
                    (includeAssembly && file.EndsWith(".S", StringComparison.Ordinal)))
                {
                    yield return file;
                }
            }
        }
    }
}
