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
        /// <param name="repackCfgOnly">True to repack only BOOT.CFG without rebuilding binaries.</param>
        /// <param name="noIncremental">True to force a clean non-incremental Roslyn build.</param>
        /// <param name="customOutEfi">Optional alternate output path for BOOTX64.EFI.</param>
        /// <param name="customOutArm64Efi">Optional alternate output path for BOOTAA64.EFI.</param>
        /// <param name="targetArch">Target architecture selector: x64, arm64, or all.</param>
        /// <param name="baseOnly">True to repack only the Shippable Base OS ESP image.</param>
        /// <param name="iwlwifiUcodePath">Optional path to an Intel AX211 `.ucode` firmware file to embed in `basalt.iwlwifi-1.0.0.bpkg`.</param>
        /// <param name="iwlwifiPnvmPath">Optional path to an Intel AX211 `.pnvm` calibration file to embed in `basalt.iwlwifi-1.0.0.bpkg`.</param>
        internal ImageBuilderOptions(
            string bootCfgText,
            bool repackCfgOnly,
            bool noIncremental,
            string? customOutEfi,
            string? customOutArm64Efi,
            string targetArch,
            bool baseOnly,
            string? iwlwifiUcodePath = null,
            string? iwlwifiPnvmPath = null)
        {
            BootCfgText = bootCfgText;
            RepackCfgOnly = repackCfgOnly;
            NoIncremental = noIncremental;
            CustomOutEfi = customOutEfi;
            CustomOutArm64Efi = customOutArm64Efi;
            TargetArch = targetArch;
            BaseOnly = baseOnly;
            IwlwifiUcodePath = iwlwifiUcodePath;
            IwlwifiPnvmPath = iwlwifiPnvmPath;
        }

        /// <summary>Gets the ASCII configuration text placed in \EFI\BASALT\BOOT.CFG.</summary>
        internal string BootCfgText { get; }

        /// <summary>Gets a value indicating whether to skip kernel compilation and repack only the ESP image.</summary>
        internal bool RepackCfgOnly { get; }

        /// <summary>Gets a value indicating whether to pass --no-incremental to dotnet build.</summary>
        internal bool NoIncremental { get; }

        /// <summary>Gets an optional alternate output path for BOOTX64.EFI.</summary>
        internal string? CustomOutEfi { get; }

        /// <summary>Gets an optional alternate output path for BOOTAA64.EFI.</summary>
        internal string? CustomOutArm64Efi { get; }

        /// <summary>Gets the requested target architecture: x64, arm64, or all.</summary>
        internal string TargetArch { get; }

        /// <summary>Gets a value indicating whether config-only repacking targets the Shippable Base OS ESP.</summary>
        internal bool BaseOnly { get; }

        /// <summary>Gets an optional host file path to an Intel AX211 `.ucode` firmware file embedded into `basalt.iwlwifi-1.0.0.bpkg`.</summary>
        internal string? IwlwifiUcodePath { get; }

        /// <summary>Gets an optional host file path to an Intel AX211 `.pnvm` calibration file embedded into `basalt.iwlwifi-1.0.0.bpkg`.</summary>
        internal string? IwlwifiPnvmPath { get; }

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
            string? customOutArm64Efi = null;
            string? explicitArch = null;
            bool baseOnly = false;
            string? iwlwifiUcodePath = null;
            string? iwlwifiPnvmPath = null;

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
                else if (args[i] == "--out-arm64-efi" && i + 1 < args.Length)
                {
                    customOutArm64Efi = args[++i];
                }
                else if (args[i] == "--arch" && i + 1 < args.Length)
                {
                    string val = args[++i];
                    if (val != "x64" && val != "arm64" && val != "all")
                    {
                        options = null;
                        error = $"Unknown target architecture: {val}";
                        return false;
                    }
                    explicitArch = val;
                }
                else if (args[i] == "--base-only")
                {
                    baseOnly = true;
                }
                else if (args[i] == "--iwlwifi-ucode" && i + 1 < args.Length)
                {
                    iwlwifiUcodePath = args[++i];
                }
                else if (args[i] == "--iwlwifi-pnvm" && i + 1 < args.Length)
                {
                    iwlwifiPnvmPath = args[++i];
                }
                else
                {
                    options = null;
                    error = $"Unknown image builder argument: {args[i]}";
                    return false;
                }
            }

            string targetArch = explicitArch ?? (customOutArm64Efi != null
                ? "arm64"
                : (repackCfgOnly || customOutEfi != null ? "x64" : "all"));
            options = new ImageBuilderOptions(
                bootCfgText,
                repackCfgOnly,
                noIncremental,
                customOutEfi,
                customOutArm64Efi,
                targetArch,
                baseOnly,
                iwlwifiUcodePath,
                iwlwifiPnvmPath);
            error = null;
            return true;
        }
    }
}
