using System;
using System.Globalization;

namespace Basalt.Verify
{
    /// <summary>Holds parsed command-line arguments controlling verification mode and PRNG seed.</summary>
    internal sealed class VerifyOptions
    {
        /// <summary>Default deterministic 64-bit PRNG seed shared across host and Ring-3 kernel checks.</summary>
        internal const ulong DefaultSeed = 0xBADA550000000001UL;

        /// <summary>Default round count for soak mode when neither --rounds nor --minutes is specified.</summary>
        internal const int DefaultSoakRounds = 5;

        /// <summary>Default host fuzzer operation count per round in soak mode.</summary>
        internal const ulong DefaultSoakHostOps = 100000UL;

        /// <summary>Initializes a new instance of <see cref="VerifyOptions"/>.</summary>
        /// <param name="mode">Canonical verification mode (early-boot, memory-caps, smp-preempt, ipc-supervisor, pico-isolation, iommu-dma, abi-chaos, quota-fairness, adversarial-r0, full-bcl, boot, arm64-checks, catalog, release-iso, soak, perf-suite, or all).</param>
        /// <param name="seed">Deterministic 64-bit PRNG seed.</param>
        /// <param name="hasExplicitSeed">True when --seed was explicitly passed on the command line.</param>
        /// <param name="soakRounds">Maximum soak rounds to execute, or 0 for unlimited rounds bounded by <paramref name="soakMinutes"/>.</param>
        /// <param name="soakMinutes">Maximum soak duration in minutes, or 0 for round-bounded execution.</param>
        /// <param name="soakHostOps">Host fuzz operation count per soak round.</param>
        /// <param name="soakHostOnly">True to run only host fuzzers in soak mode without QEMU.</param>
        /// <param name="soakIncludeArm64">True to include live ARM64 QEMU checks in soak or perf-suite mode.</param>
        /// <param name="perfSaveBaseline">True to write the captured performance report to docs/perf-baseline.json.</param>
        /// <param name="perfComparePath">Optional path to a prior performance JSON report for delta comparison.</param>
        /// <param name="allowSkipArm64">True to permit skipping live ARM64 checks when QEMU or firmware is absent (disabled by default).</param>
        /// <param name="releaseDir">Staged release directory path used in `release-iso` mode.</param>
        /// <param name="releaseVersion">Expected release semver string used in `release-iso` mode.</param>
        /// <param name="releaseCommit">Expected 12-hex short commit string used in `release-iso` mode.</param>
        /// <param name="upgradeFromDir">Optional prior release directory path for live upgrade and rollback verification in `release-iso` mode.</param>
        /// <param name="prevVersion">Optional prior release semver string paired with <paramref name="upgradeFromDir"/>.</param>
        internal VerifyOptions(
            string mode,
            ulong seed,
            bool hasExplicitSeed = false,
            int soakRounds = DefaultSoakRounds,
            int soakMinutes = 0,
            ulong soakHostOps = DefaultSoakHostOps,
            bool soakHostOnly = false,
            bool soakIncludeArm64 = false,
            bool perfSaveBaseline = false,
            string? perfComparePath = null,
            bool allowSkipArm64 = false,
            string? releaseDir = null,
            string? releaseVersion = null,
            string? releaseCommit = null,
            string? upgradeFromDir = null,
            string? prevVersion = null)
        {
            Mode = mode;
            Seed = seed;
            HasExplicitSeed = hasExplicitSeed;
            SoakRounds = soakRounds;
            SoakMinutes = soakMinutes;
            SoakHostOps = soakHostOps;
            SoakHostOnly = soakHostOnly;
            SoakIncludeArm64 = soakIncludeArm64;
            PerfSaveBaseline = perfSaveBaseline;
            PerfComparePath = perfComparePath;
            AllowSkipArm64 = allowSkipArm64;
            ReleaseDir = releaseDir;
            ReleaseVersion = releaseVersion;
            ReleaseCommit = releaseCommit;
            UpgradeFromDir = upgradeFromDir;
            PrevVersion = prevVersion;
        }

        /// <summary>Gets the requested canonical verification mode.</summary>
        internal string Mode { get; }

        /// <summary>Gets the 64-bit deterministic fuzz seed.</summary>
        internal ulong Seed { get; }

        /// <summary>Gets a value indicating whether --seed was explicitly provided.</summary>
        internal bool HasExplicitSeed { get; }

        /// <summary>Gets the maximum number of soak rounds, or 0 when bounded only by time.</summary>
        internal int SoakRounds { get; }

        /// <summary>Gets the maximum soak duration in minutes, or 0 when bounded only by round count.</summary>
        internal int SoakMinutes { get; }

        /// <summary>Gets the host fuzz operation count per soak round.</summary>
        internal ulong SoakHostOps { get; }

        /// <summary>Gets a value indicating whether soak mode skips QEMU and executes only host suites.</summary>
        internal bool SoakHostOnly { get; }

        /// <summary>Gets a value indicating whether soak or perf-suite mode also runs ARM64 QEMU benchmarks.</summary>
        internal bool SoakIncludeArm64 { get; }

        /// <summary>Gets a value indicating whether perf-suite writes its JSON report to docs/perf-baseline.json.</summary>
        internal bool PerfSaveBaseline { get; }

        /// <summary>Gets an optional baseline JSON path compared against the current perf-suite run.</summary>
        internal string? PerfComparePath { get; }

        /// <summary>Gets a value indicating whether live ARM64 checks may be skipped when QEMU or firmware is unavailable.</summary>
        internal bool AllowSkipArm64 { get; }

        /// <summary>Gets the staged release directory path for `release-iso` verification mode.</summary>
        internal string? ReleaseDir { get; }

        /// <summary>Gets the expected semantic release version for `release-iso` verification mode.</summary>
        internal string? ReleaseVersion { get; }

        /// <summary>Gets the expected 12-hex short commit identifier for `release-iso` verification mode.</summary>
        internal string? ReleaseCommit { get; }

        /// <summary>Gets the optional prior release directory path for live upgrade verification in `release-iso` mode.</summary>
        internal string? UpgradeFromDir { get; }

        /// <summary>Gets the optional prior release semantic version paired with <see cref="UpgradeFromDir"/>.</summary>
        internal string? PrevVersion { get; }

        /// <summary>Gets the seed formatted as a 16-digit 0x-prefixed uppercase hexadecimal string.</summary>
        internal string SeedHex => $"0x{Seed:X16}";

        /// <summary>Parses verifier command-line arguments into <see cref="VerifyOptions"/>.</summary>
        /// <param name="args">Raw CLI arguments.</param>
        /// <param name="options">Receives the parsed options on success.</param>
        /// <param name="error">Receives an error diagnostic on failure.</param>
        /// <returns>True if all CLI arguments are valid.</returns>
        internal static bool TryParse(string[] args, out VerifyOptions? options, out string? error)
        {
            string mode = "all";
            ulong seed = DefaultSeed;
            bool hasExplicitSeed = false;
            int soakRounds = DefaultSoakRounds;
            bool hasExplicitRounds = false;
            int soakMinutes = 0;
            ulong soakHostOps = DefaultSoakHostOps;
            bool soakHostOnly = false;
            bool soakIncludeArm64 = false;
            bool perfSaveBaseline = false;
            string? perfComparePath = null;
            bool allowSkipArm64 = false;
            string? releaseDir = null;
            string? releaseVersion = null;
            string? releaseCommit = null;
            string? upgradeFromDir = null;
            string? prevVersion = null;

            for (int i = 0; i < args.Length; i++)
            {
                if (args[i] == "--seed" && i + 1 < args.Length)
                {
                    string raw = args[++i];
                    bool parsed = raw.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
                        ? ulong.TryParse(raw.Substring(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out seed)
                        : ulong.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out seed);
                    if (!parsed || seed == 0UL)
                    {
                        options = null;
                        error = $"Invalid --seed value '{raw}': seed must be a non-zero unsigned 64-bit integer";
                        return false;
                    }
                    hasExplicitSeed = true;
                }
                else if (args[i] == "--seed")
                {
                    options = null;
                    error = "Missing value after --seed";
                    return false;
                }
                else if (args[i] == "--rounds" && i + 1 < args.Length)
                {
                    string raw = args[++i];
                    if (!int.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out soakRounds) || soakRounds <= 0)
                    {
                        options = null;
                        error = $"Invalid --rounds value '{raw}': must be a positive integer";
                        return false;
                    }
                    hasExplicitRounds = true;
                }
                else if (args[i] == "--minutes" && i + 1 < args.Length)
                {
                    string raw = args[++i];
                    if (!int.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out soakMinutes) || soakMinutes <= 0)
                    {
                        options = null;
                        error = $"Invalid --minutes value '{raw}': must be a positive integer";
                        return false;
                    }
                }
                else if (args[i] == "--ops" && i + 1 < args.Length)
                {
                    string raw = args[++i];
                    if (!ulong.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out soakHostOps) || soakHostOps == 0UL)
                    {
                        options = null;
                        error = $"Invalid --ops value '{raw}': must be a positive unsigned integer";
                        return false;
                    }
                }
                else if (args[i] == "--host-only")
                {
                    soakHostOnly = true;
                }
                else if (args[i] == "--include-arm64")
                {
                    soakIncludeArm64 = true;
                }
                else if (args[i] == "--allow-skip-arm64")
                {
                    allowSkipArm64 = true;
                }
                else if (args[i] == "--save-baseline")
                {
                    perfSaveBaseline = true;
                }
                else if (args[i] == "--compare" && i + 1 < args.Length)
                {
                    perfComparePath = args[++i];
                }
                else if (args[i] == "--release-dir" && i + 1 < args.Length)
                {
                    releaseDir = args[++i];
                }
                else if (args[i] == "--version" && i + 1 < args.Length)
                {
                    releaseVersion = args[++i];
                }
                else if (args[i] == "--commit" && i + 1 < args.Length)
                {
                    releaseCommit = args[++i];
                }
                else if (args[i] == "--upgrade-from" && i + 1 < args.Length)
                {
                    upgradeFromDir = args[++i];
                }
                else if (args[i] == "--prev-version" && i + 1 < args.Length)
                {
                    prevVersion = args[++i];
                }
                else if (!args[i].StartsWith("--", StringComparison.Ordinal))
                {
                    mode = args[i].ToLowerInvariant();
                }
                else
                {
                    options = null;
                    error = $"Unknown verify argument: {args[i]}";
                    return false;
                }
            }

            if (soakMinutes > 0 && !hasExplicitRounds)
            {
                soakRounds = 0;
            }

            string canonical = mode switch
            {
                "early-boot" => "early-boot",
                "memory-caps" => "memory-caps",
                "smp-preempt" => "smp-preempt",
                "ipc-supervisor" => "ipc-supervisor",
                "pico-isolation" => "pico-isolation",
                "iommu-dma" => "iommu-dma",
                "abi-chaos" => "abi-chaos",
                "quota-fairness" => "quota-fairness",
                "adversarial-r0" => "adversarial-r0",
                "full-bcl" => "full-bcl",
                "boot" => "boot",
                "arm64-checks" => "arm64-checks",
                "catalog" => "catalog",
                "release-iso" => "release-iso",
                "soak" => "soak",
                "perf-suite" => "perf-suite",
                "all" => "all",
                _ => string.Empty
            };

            if (canonical.Length == 0)
            {
                options = null;
                error = $"Unsupported verification mode: {mode}";
                return false;
            }

            if (canonical == "release-iso" &&
                (string.IsNullOrWhiteSpace(releaseDir) || string.IsNullOrWhiteSpace(releaseVersion) || string.IsNullOrWhiteSpace(releaseCommit)))
            {
                options = null;
                error = "release-iso requires --release-dir <dir> --version <ver> --commit <12-hex>";
                return false;
            }
            if (string.IsNullOrWhiteSpace(upgradeFromDir) != string.IsNullOrWhiteSpace(prevVersion))
            {
                options = null;
                error = "--upgrade-from and --prev-version must be specified together";
                return false;
            }

            options = new VerifyOptions(
                canonical,
                seed,
                hasExplicitSeed,
                soakRounds,
                soakMinutes,
                soakHostOps,
                soakHostOnly,
                soakIncludeArm64,
                perfSaveBaseline,
                perfComparePath,
                allowSkipArm64,
                releaseDir,
                releaseVersion,
                releaseCommit,
                upgradeFromDir,
                prevVersion);
            error = null;
            return true;
        }
    }
}
