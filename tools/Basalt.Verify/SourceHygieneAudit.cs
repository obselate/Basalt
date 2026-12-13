using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace Basalt.Verify
{
    /// <summary>Verifies Ring-0 executable line budgets, zero non-XML comments, and XML doc prose punctuation rules.</summary>
    internal static class SourceHygieneAudit
    {
        /// <summary>Maximum allowed executable non-XML-doc Ring-0 lines across src/.</summary>
        internal const int MaxRing0ExecutableLines = 5500;

        /// <summary>Runs the Ring-0 executable LoC budget check and source comment hygiene audit.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        internal static void VerifyAll(string repoRoot)
        {
            VerifyRing0LineBudget(Path.Combine(repoRoot, "src"), MaxRing0ExecutableLines);
            VerifyCommentsAndXmlProse(repoRoot);
        }

        /// <summary>Counts non-blank, non-XML-doc lines across src/ and enforces <paramref name="maxLines"/>.</summary>
        /// <param name="srcDir">Path to the src/ directory.</param>
        /// <param name="maxLines">Maximum permitted executable Ring-0 lines.</param>
        internal static void VerifyRing0LineBudget(string srcDir, int maxLines)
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
            if (execLines > maxLines)
            {
                throw new InvalidOperationException($"Ring-0 executable LoC {execLines} exceeds budget {maxLines}");
            }
            Console.WriteLine($"[VERIFY] Ring-0 executable LoC ok ({execLines} / {maxLines} exec lines, {docLines} XML doc lines)");
        }

        /// <summary>Verifies zero non-XML comments and zero forbidden punctuation in /// XML text across src/, tests/, and tools/.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        internal static void VerifyCommentsAndXmlProse(string repoRoot)
        {
            var errors = new List<string>();
            string[] roots = [Path.Combine(repoRoot, "src"), Path.Combine(repoRoot, "tests"), Path.Combine(repoRoot, "tools")];

            foreach (string root in roots)
            {
                if (!Directory.Exists(root))
                {
                    continue;
                }
                foreach (string file in EnumerateSourceFiles(root, includeAssembly: false))
                {
                    string[] lines = File.ReadAllLines(file);
                    for (int i = 0; i < lines.Length; i++)
                    {
                        string trimmed = lines[i].Trim();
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

        /// <summary>Enumerates tracked source files under <paramref name="rootDir"/> while skipping bin/ and obj/ directories.</summary>
        /// <param name="rootDir">Root directory to scan.</param>
        /// <param name="includeAssembly">True to include .S assembly files alongside .cs files.</param>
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
                    (includeAssembly && file.EndsWith(".S", StringComparison.Ordinal)))
                {
                    yield return file;
                }
            }
        }
    }
}
