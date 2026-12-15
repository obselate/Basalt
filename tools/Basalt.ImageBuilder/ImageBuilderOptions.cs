using System;

namespace Basalt.ImageBuilder
{
    /// <summary>Holds parsed command-line options controlling UEFI image compilation and ESP packing.</summary>
    internal sealed class ImageBuilderOptions
    {
        /// <summary>Default \EFI\BASALT\BOOT.CFG payload written when no --boot-cfg argument is supplied.</summary>
        internal const string DefaultBootCfg = "root=SUPERVISOR profile=default auto_halt=0\n";

        /// <summary>Initializes a new instance of <see cref="ImageBuilderOptions"/>.</summary>
        /// <param name="bootCfgText">ASCII text written into \EFI\BASALT\BOOT.CFG.</param>
        /// <param name="repackCfgOnly">True to repack only BOOT.CFG without rebuilding BOOTX64.EFI.</param>
        /// <param name="noIncremental">True to force a clean non-incremental Roslyn build.</param>
        /// <param name="customOutEfi">Optional alternate output path for BOOTX64.EFI.</param>
        internal ImageBuilderOptions(string bootCfgText, bool repackCfgOnly, bool noIncremental, string? customOutEfi)
        {
            BootCfgText = bootCfgText;
            RepackCfgOnly = repackCfgOnly;
            NoIncremental = noIncremental;
            CustomOutEfi = customOutEfi;
        }

        /// <summary>Gets the ASCII configuration text placed in \EFI\BASALT\BOOT.CFG.</summary>
        internal string BootCfgText { get; }

        /// <summary>Gets a value indicating whether to skip kernel compilation and repack only the ESP image.</summary>
        internal bool RepackCfgOnly { get; }

        /// <summary>Gets a value indicating whether to pass --no-incremental to dotnet build.</summary>
        internal bool NoIncremental { get; }

        /// <summary>Gets an optional alternate output path for BOOTX64.EFI.</summary>
        internal string? CustomOutEfi { get; }

        /// <summary>Parses command-line arguments into an <see cref="ImageBuilderOptions"/> instance.</summary>
        /// <param name="args">Command-line argument vector.</param>
        /// <param name="options">Receives the parsed options when parsing succeeds.</param>
        /// <param name="error">Receives an error message when parsing fails.</param>
        /// <returns>True when all arguments are valid.</returns>
        internal static bool TryParse(string[] args, out ImageBuilderOptions? options, out string? error)
        {
            string bootCfgText = DefaultBootCfg;
            bool repackCfgOnly = false;
            bool noIncremental = false;
            string? customOutEfi = null;

            for (int i = 0; i < args.Length; i++)
            {
                if (args[i] == "--boot-cfg" && i + 1 < args.Length)
                {
                    bootCfgText = args[++i];
                }
                else if (args[i] == "--repack-cfg-only")
                {
                    repackCfgOnly = true;
                }
                else if (args[i] == "--no-incremental")
                {
                    noIncremental = true;
                }
                else if (args[i] == "--out-efi" && i + 1 < args.Length)
                {
                    customOutEfi = args[++i];
                }
                else
                {
                    options = null;
                    error = $"Unknown image builder argument: {args[i]}";
                    return false;
                }
            }

            options = new ImageBuilderOptions(bootCfgText, repackCfgOnly, noIncremental, customOutEfi);
            error = null;
            return true;
        }
    }
}
