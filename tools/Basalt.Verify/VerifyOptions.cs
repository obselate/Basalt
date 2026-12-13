using System;
using System.Globalization;

namespace Basalt.Verify
{
    /// <summary>Holds parsed command-line arguments controlling verification mode and PRNG seed.</summary>
    internal sealed class VerifyOptions
    {
        /// <summary>Default deterministic 64-bit PRNG seed shared across host and in-kernel fuzzers.</summary>
        internal const ulong DefaultSeed = 0xBADA550000000001UL;

        /// <summary>Initializes a new instance of <see cref="VerifyOptions"/>.</summary>
        /// <param name="mode">Requested verification target (stage1, stage2, stage3a, stage3b, boot, or all).</param>
        /// <param name="seed">Deterministic 64-bit PRNG seed.</param>
        internal VerifyOptions(string mode, ulong seed)
        {
            Mode = mode;
            Seed = seed;
        }

        /// <summary>Gets the requested verification mode.</summary>
        internal string Mode { get; }

        /// <summary>Gets the 64-bit deterministic fuzz seed.</summary>
        internal ulong Seed { get; }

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

            for (int i = 0; i < args.Length; i++)
            {
                if (args[i] == "--seed" && i + 1 < args.Length)
                {
                    string raw = args[++i];
                    seed = raw.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
                        ? ulong.Parse(raw.Substring(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture)
                        : ulong.Parse(raw, CultureInfo.InvariantCulture);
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

            if (mode != "stage1" && mode != "stage2" && mode != "stage3a" && mode != "stage3b" && mode != "boot" && mode != "all")
            {
                options = null;
                error = $"Unsupported verification mode: {mode}";
                return false;
            }

            options = new VerifyOptions(mode, seed);
            error = null;
            return true;
        }
    }
}
