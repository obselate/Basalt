using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace Basalt.Verify
{
    /// <summary>Cryptographically verifies that all vendored third-party C and Rust sources remain unmodified against pinned upstream SHA-256 digests.</summary>
    internal static class ThirdPartySourceAudit
    {
        /// <summary>Pinned SHA-256 digest of the canonical third_party/SHA256SUMS manifest.</summary>
        private const string PinnedManifestSha256 = "dfd3b9613c4bc22a147d415257fe2c1dcad00378ba77c3c610b641ba9fa9ac47";

        /// <summary>Pinned upstream SHA-256 digest of Dominic Szablewski qoiconv.c.</summary>
        private const string PinnedQoiconvSha256 = "e0d5ff0bb446326109d972881870ba7e09a3ab699f0cf2109580eef6c12d3586";

        /// <summary>Pinned upstream SHA-256 digest of Dominic Szablewski qoi.h.</summary>
        private const string PinnedQoiHeaderSha256 = "68f8cdf35a7e0cb32bc5fe9e96d0c4f88fd0d6405c626374706bf79dbcdc4670";

        /// <summary>Pinned upstream SHA-256 digest of Sean Barrett stb_image.h v2.30.</summary>
        private const string PinnedStbImageSha256 = "594c2fe35d49488b4382dbfaec8f98366defca819d916ac95becf3e75f4200b3";

        /// <summary>Pinned upstream SHA-256 digest of Sean Barrett stb_image_write.h v1.16.</summary>
        private const string PinnedStbImageWriteSha256 = "cbd5f0ad7a9cf4468affb36354a1d2338034f2c12473cf1a8e32053cb6914a05";

        /// <summary>Pinned upstream SHA-256 digest of Dropbox rust-brotli 9.1.1 src/bin/brotli.rs.</summary>
        private const string PinnedBrotliBinSha256 = "9d500c3c2f59001bfded660dfd25996c76d8e86da424b8a281367775976fadf2";

        /// <summary>Verifies the pinned manifest digest, exact file inventory, and per-file SHA-256 checksums across third_party/.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        internal static void VerifyAll(string repoRoot)
        {
            string tpDir = Path.Combine(repoRoot, "third_party");
            string manifestPath = Path.Combine(tpDir, "SHA256SUMS");
            if (!Directory.Exists(tpDir) || !File.Exists(manifestPath))
            {
                throw new InvalidOperationException("Missing third_party/ directory or third_party/SHA256SUMS manifest");
            }

            string manifestHash = ProcessRunner.ComputeSha256(manifestPath).ToLowerInvariant();
            if (!string.Equals(manifestHash, PinnedManifestSha256, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"third_party/SHA256SUMS digest mismatch: expected={PinnedManifestSha256} actual={manifestHash}");
            }

            var expected = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (string rawLine in File.ReadAllLines(manifestPath))
            {
                string line = rawLine.TrimEnd('\r', '\n');
                if (line.Length == 0)
                {
                    continue;
                }
                int sep = line.IndexOf("  ", StringComparison.Ordinal);
                if (sep != 64 || sep + 2 >= line.Length)
                {
                    throw new InvalidOperationException($"Malformed line in third_party/SHA256SUMS: {line}");
                }
                string hash = line.Substring(0, 64).ToLowerInvariant();
                string rel = line.Substring(sep + 2);
                if (!expected.TryAdd(rel, hash))
                {
                    throw new InvalidOperationException($"Duplicate entry in third_party/SHA256SUMS: {rel}");
                }
            }

            List<string> actualFiles = Directory.EnumerateFiles(tpDir, "*", SearchOption.AllDirectories)
                .Select(p => Path.GetRelativePath(tpDir, p).Replace('\\', '/'))
                .Where(rel => !string.Equals(rel, "SHA256SUMS", StringComparison.Ordinal))
                .OrderBy(rel => rel, StringComparer.Ordinal)
                .ToList();

            if (actualFiles.Count != expected.Count)
            {
                throw new InvalidOperationException($"third_party/ file count mismatch: disk={actualFiles.Count} manifest={expected.Count}");
            }

            foreach (string rel in actualFiles)
            {
                if (!expected.TryGetValue(rel, out string? wantHash))
                {
                    throw new InvalidOperationException($"Unexpected untracked file under third_party/: {rel}");
                }
                string fullPath = Path.Combine(tpDir, rel.Replace('/', Path.DirectorySeparatorChar));
                string gotHash = ProcessRunner.ComputeSha256(fullPath).ToLowerInvariant();
                if (!string.Equals(gotHash, wantHash, StringComparison.Ordinal))
                {
                    throw new InvalidOperationException($"Modified third-party file detected ({rel}): expected={wantHash} actual={gotHash}");
                }
            }

            VerifyPinnedEntry(expected, "qoi/qoiconv.c", PinnedQoiconvSha256);
            VerifyPinnedEntry(expected, "qoi/qoi.h", PinnedQoiHeaderSha256);
            VerifyPinnedEntry(expected, "stb/stb_image.h", PinnedStbImageSha256);
            VerifyPinnedEntry(expected, "stb/stb_image_write.h", PinnedStbImageWriteSha256);
            VerifyPinnedEntry(expected, "rust-brotli/brotli-9.1.1/src/bin/brotli.rs", PinnedBrotliBinSha256);

            Console.WriteLine($"[VERIFY] Unmodified third-party source audit ok ({expected.Count} upstream files verified)");
        }

        /// <summary>Confirms that a primary upstream entry file exists in the manifest with its pinned SHA-256 digest.</summary>
        /// <param name="manifest">Parsed manifest mapping relative paths to lowercase SHA-256 digests.</param>
        /// <param name="relPath">Relative path under third_party/.</param>
        /// <param name="pinnedSha256">Expected pinned SHA-256 digest.</param>
        private static void VerifyPinnedEntry(Dictionary<string, string> manifest, string relPath, string pinnedSha256)
        {
            if (!manifest.TryGetValue(relPath, out string? got) ||
                !string.Equals(got, pinnedSha256, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Pinned third-party entry mismatch for {relPath}: expected={pinnedSha256} actual={got ?? "<missing>"}");
            }
        }
    }
}
