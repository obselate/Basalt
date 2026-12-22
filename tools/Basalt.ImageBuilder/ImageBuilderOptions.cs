#nullable enable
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
        /// <param name="releaseSigning">True to enforce fail-closed external production signing keys.</param>
        /// <param name="releaseKeysDir">Path to an external directory outside the repository holding release signing keys.</param>
        /// <param name="unsignedOnly">True to emit deterministic unsigned PE32+ outputs for offline signing.</param>
        /// <param name="keygenReleaseKeysDir">Optional external directory path where a new release key set and public anchors are generated.</param>
        /// <param name="releaseAnchorsDir">Optional directory path holding public-only release anchors (`db.modulus.bin` and `tier1-root.anchor.bin`).</param>
        /// <param name="customArtifactsDir">Optional alternate artifacts output root directory.</param>
        /// <param name="osVersion">Optional Base OS release version stamped into BOOT.CFG, OTA manifests, and BaseBuildInfo.</param>
        /// <param name="osCommit">Optional short build commit identifier stamped into BaseBuildInfo.</param>
        internal ImageBuilderOptions(
            string bootCfgText,
            bool repackCfgOnly,
            bool noIncremental,
            string? customOutEfi,
            string? customOutArm64Efi,
            string targetArch,
            bool baseOnly,
            string? iwlwifiUcodePath = null,
            string? iwlwifiPnvmPath = null,
            bool releaseSigning = false,
            string? releaseKeysDir = null,
            bool unsignedOnly = false,
            string? keygenReleaseKeysDir = null,
            string? releaseAnchorsDir = null,
            string? customArtifactsDir = null,
            string? osVersion = null,
            string? osCommit = null)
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
            ReleaseSigning = releaseSigning;
            ReleaseKeysDir = releaseKeysDir;
            UnsignedOnly = unsignedOnly;
            KeygenReleaseKeysDir = keygenReleaseKeysDir;
            ReleaseAnchorsDir = releaseAnchorsDir;
            CustomArtifactsDir = customArtifactsDir;
            OsVersion = osVersion;
            OsCommit = osCommit;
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

        /// <summary>Gets a value indicating whether fail-closed external production signing is active.</summary>
        internal bool ReleaseSigning { get; }

        /// <summary>Gets the external directory path holding production signing credentials when <see cref="ReleaseSigning"/> is set.</summary>
        internal string? ReleaseKeysDir { get; }

        /// <summary>Gets a value indicating whether PE32+ outputs are left deterministically unsigned for external offline signing.</summary>
        internal bool UnsignedOnly { get; }

        /// <summary>Gets an optional external directory where fresh release keys and public anchors should be generated.</summary>
        internal string? KeygenReleaseKeysDir { get; }

        /// <summary>Gets an optional directory containing public-only release anchors (`db.modulus.bin` and `tier1-root.anchor.bin`).</summary>
        internal string? ReleaseAnchorsDir { get; }

        /// <summary>Gets an optional alternate artifacts output directory path.</summary>
        internal string? CustomArtifactsDir { get; }

        /// <summary>Gets an optional Base OS release version stamped into BOOT.CFG, OTA manifests, and BaseBuildInfo.</summary>
        internal string? OsVersion { get; }

        /// <summary>Gets an optional short build commit identifier stamped into BaseBuildInfo.</summary>
        internal string? OsCommit { get; }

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
            bool releaseSigning = false;
            string? releaseKeysDir = null;
            bool unsignedOnly = false;
            string? keygenReleaseKeysDir = null;
            string? releaseAnchorsDir = null;
            string? customArtifactsDir = null;
            string? osVersion = null;
            string? osCommit = null;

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
                else if (args[i] == "--release-signing")
                {
                    releaseSigning = true;
                }
                else if (args[i] == "--release-keys-dir" && i + 1 < args.Length)
                {
                    releaseKeysDir = args[++i];
                }
                else if (args[i] == "--unsigned-only")
                {
                    unsignedOnly = true;
                }
                else if (args[i] == "--keygen-release-keys" && i + 1 < args.Length)
                {
                    keygenReleaseKeysDir = args[++i];
                }
                else if (args[i] == "--release-anchors-dir" && i + 1 < args.Length)
                {
                    releaseAnchorsDir = args[++i];
                }
                else if (args[i] == "--out-dir" && i + 1 < args.Length)
                {
                    customArtifactsDir = args[++i];
                }
                else if (args[i] == "--os-version" && i + 1 < args.Length)
                {
                    osVersion = args[++i];
                }
                else if (args[i] == "--os-commit" && i + 1 < args.Length)
                {
                    osCommit = args[++i];
                }
                else
                {
                    options = null;
                    error = $"Unknown image builder argument: {args[i]}";
                    return false;
                }
            }

            if (keygenReleaseKeysDir != null && (releaseSigning || unsignedOnly))
            {
                options = null;
                error = "--keygen-release-keys cannot be combined with --release-signing or --unsigned-only";
                return false;
            }
            if (releaseSigning && unsignedOnly)
            {
                options = null;
                error = "--release-signing cannot be combined with --unsigned-only";
                return false;
            }
            if ((releaseSigning || unsignedOnly) && string.IsNullOrWhiteSpace(releaseAnchorsDir))
            {
                releaseAnchorsDir = Environment.GetEnvironmentVariable("BASALT_RELEASE_ANCHORS_DIR");
            }
            if (!string.IsNullOrWhiteSpace(releaseAnchorsDir) && !releaseSigning && !unsignedOnly)
            {
                options = null;
                error = "--release-anchors-dir requires --release-signing or --unsigned-only";
                return false;
            }
            if (releaseSigning && string.IsNullOrWhiteSpace(releaseKeysDir))
            {
                releaseKeysDir = Environment.GetEnvironmentVariable("BASALT_RELEASE_KEYS_DIR");
            }
            if (osVersion != null && !IsValidOsVersion(osVersion))
            {
                options = null;
                error = $"Invalid --os-version value: {osVersion} (expected 1..32 ASCII digits, letters, dots, or hyphens)";
                return false;
            }
            if (osCommit != null && !IsValidOsCommit(osCommit))
            {
                options = null;
                error = $"Invalid --os-commit value: {osCommit} (expected 1..40 ASCII digits, letters, dots, underscores, or hyphens)";
                return false;
            }
            if (releaseSigning && string.IsNullOrWhiteSpace(releaseKeysDir))
            {
                options = null;
                error = "--release-signing requires --release-keys-dir or BASALT_RELEASE_KEYS_DIR";
                return false;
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
                iwlwifiPnvmPath,
                releaseSigning,
                releaseKeysDir,
                unsignedOnly,
                keygenReleaseKeysDir,
                releaseAnchorsDir,
                customArtifactsDir,
                osVersion,
                osCommit);
            error = null;
            return true;
        }

        /// <summary>Validates that an OS version literal contains 1..32 ASCII digits, letters, dots, or hyphens.</summary>
        /// <param name="value">Candidate version string.</param>
        /// <returns>True when syntactically valid for BOOT.CFG manifests and BaseBuildInfo.</returns>
        private static bool IsValidOsVersion(string value)
        {
            if (value.Length == 0 || value.Length > 32)
            {
                return false;
            }
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                bool ok = (c >= '0' && c <= '9') ||
                          (c >= 'a' && c <= 'z') ||
                          (c >= 'A' && c <= 'Z') ||
                          c == '.' ||
                          c == '-';
                if (!ok)
                {
                    return false;
                }
            }
            return true;
        }

        /// <summary>Validates that an OS commit literal contains 1..40 ASCII digits, letters, dots, underscores, or hyphens.</summary>
        /// <param name="value">Candidate commit identifier string.</param>
        /// <returns>True when syntactically valid for BaseBuildInfo.</returns>
        private static bool IsValidOsCommit(string value)
        {
            if (value.Length == 0 || value.Length > 40)
            {
                return false;
            }
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                bool ok = (c >= '0' && c <= '9') ||
                          (c >= 'a' && c <= 'z') ||
                          (c >= 'A' && c <= 'Z') ||
                          c == '.' ||
                          c == '_' ||
                          c == '-';
                if (!ok)
                {
                    return false;
                }
            }
            return true;
        }
    }
}
