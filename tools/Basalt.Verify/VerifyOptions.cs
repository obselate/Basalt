using System;
using System.Globalization;

namespace Basalt.Verify
{
    /// <summary>Holds parsed command-line arguments controlling verification mode and PRNG seed.</summary>
    internal sealed class VerifyOptions
    {
        /// <summary>Default deterministic 64-bit PRNG seed shared across host and Ring-3 kernel checks.</summary>
        internal const ulong DefaultSeed = 0xBADA550000000001UL;

        /// <summary>Initializes a new instance of <see cref="VerifyOptions"/>.</summary>
        /// <param name="mode">Canonical verification mode (early-boot, memory-caps, smp-preempt, ipc-supervisor, pico-isolation, iommu-dma, abi-chaos, quota-fairness, adversarial-r0, full-bcl, boot, arm64-checks, catalog, or all).</param>
        /// <param name="seed">Deterministic 64-bit PRNG seed.</param>
        internal VerifyOptions(string mode, ulong seed)
        {
            Mode = mode;
            Seed = seed;
        }

        /// <summary>Gets the requested canonical verification mode.</summary>
        internal string Mode { get; }

        /// <summary>Gets the 64-bit deterministic fuzz seed.</summary>
        internal ulong Seed { get; }

        /// <summary>Gets the seed formatted as a 16-digit 0x-prefixed uppercase hexadecimal string.</summary>
        internal string SeedHex => $"0x{Seed:X16}";

        /// <summary>Parses verifier command-line arguments into <see cref="VerifyOptions"/>, mapping legacy stage aliases to descriptive check names.</summary>
        /// <param name="args">Raw CLI arguments.</param>
        /// <param name="options">Receives the parsed options on success.</param>
        /// <param name="error">Receives an error diagnostic on failure.</param>
        /// <returns>True if all CLI arguments are valid.</returns>
        internal static bool TryParse(string[] args, out VerifyOptions? options, out string? error)
        {
            string mode = "all";
            ulong seed = DefaultSeed;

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
                }
                else if (args[i] == "--seed")
                {
                    options = null;
                    error = "Missing value after --seed";
                    return false;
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

            string canonical = mode switch
            {
                "stage1" or "early-boot" => "early-boot",
                "stage2" or "memory-caps" => "memory-caps",
                "stage3a" or "smp-preempt" => "smp-preempt",
                "stage3b" or "ipc-supervisor" => "ipc-supervisor",
                "stage4" or "pico-isolation" => "pico-isolation",
                "stage5" or "iommu-dma" => "iommu-dma",
                "stage6" or "abi-chaos" => "abi-chaos",
                "quota-fairness" => "quota-fairness",
                "adversarial-r0" => "adversarial-r0",
                "full-bcl" => "full-bcl",
                "boot" => "boot",
                "arm64-checks" => "arm64-checks",
                "catalog" => "catalog",
                "all" => "all",
                _ => string.Empty
            };

            if (canonical.Length == 0)
            {
                options = null;
                error = $"Unsupported verification mode: {mode}";
                return false;
            }

            options = new VerifyOptions(canonical, seed);
            error = null;
            return true;
        }
    }
}
