using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.Json;

namespace Basalt.Sdk.Cli
{
    /// <summary>Represents one isolated component entry inside a declarative `basalt.pkg.json` multi-component bundle.</summary>
    internal sealed class PackageComponentConfig
    {
        /// <summary>Component kind (`service`, `app`, or `fs`).</summary>
        internal string Kind { get; set; } = "service";

        /// <summary>Optional 8-byte ASCII service tag when <see cref="Kind"/> is `service`.</summary>
        internal string ServiceTag { get; set; } = string.Empty;

        /// <summary>True when Supervisor activates this component automatically on install and boot.</summary>
        internal bool AutoStart { get; set; } = true;

        /// <summary>Relative MSBuild project file path (`.csproj`, `.fsproj`, or `.gsproj`) for this component.</summary>
        internal string Project { get; set; } = string.Empty;

        /// <summary>Output executable filename inside `bin/&lt;arch&gt;/` (such as `APP.EXE`).</summary>
        internal string OutputExe { get; set; } = "APP.EXE";

        /// <summary>Static package capabilities requested exclusively by this component.</summary>
        internal List<string> Capabilities { get; } = new List<string>();

        /// <summary>Optional hex image base passed to `lld-link /base:` (defaults to <see cref="PackageManifestConfig.DefaultImageBase"/>).</summary>
        internal string ImageBase { get; set; } = PackageManifestConfig.DefaultImageBase;

        /// <summary>Optional relative x86_64 assembly files (`.S`) assembled and linked into this component.</summary>
        internal List<string> ExtraAsmX64 { get; } = new List<string>();

        /// <summary>Optional relative ARM64 assembly files (`.S`) assembled and linked into this component.</summary>
        internal List<string> ExtraAsmArm64 { get; } = new List<string>();

        /// <summary>Initializes an empty component configuration.</summary>
        internal PackageComponentConfig()
        {
        }
    }

    /// <summary>Declarative package descriptor loaded from `basalt.pkg.json` supporting single packages, multi-component bundles, `requires[]`, and execution profiles.</summary>
    internal sealed class PackageManifestConfig
    {
        /// <summary>Default Ring-3 PE32+ link base address (`0x140000000`).</summary>
        internal const string DefaultImageBase = "0x140000000";

        /// <summary>Normalized `&lt;publisher&gt;.&lt;name&gt;` package identifier.</summary>
        internal string Id { get; set; } = string.Empty;

        /// <summary>Semantic version string (`major.minor.patch`).</summary>
        internal string Version { get; set; } = "1.0.0";

        /// <summary>Package kind (`app`, `service`, `fs`, or `bundle`).</summary>
        internal string Kind { get; set; } = "app";

        /// <summary>Ring-3 execution profile (`zero-gc` or `full-bcl`).</summary>
        internal string Profile { get; set; } = "zero-gc";

        /// <summary>Optional 8-byte ASCII service tag for single-component `service` packages.</summary>
        internal string ServiceTag { get; set; } = string.Empty;

        /// <summary>True when Supervisor starts the service automatically on install and boot.</summary>
        internal bool AutoStart { get; set; }

        /// <summary>Relative MSBuild project file path for single-component packages.</summary>
        internal string Project { get; set; } = string.Empty;

        /// <summary>Output PE32+ executable filename inside `bin/&lt;arch&gt;/`.</summary>
        internal string OutputExe { get; set; } = "APP.EXE";

        /// <summary>Static capability names granted to a single-component package.</summary>
        internal List<string> Capabilities { get; } = new List<string>();

        /// <summary>Optional declared required dependency package IDs (`requires[]`).</summary>
        internal List<string> Requires { get; } = new List<string>();

        /// <summary>Optional relative host asset paths bundled under `assets/`.</summary>
        internal List<string> Assets { get; } = new List<string>();

        /// <summary>Optional isolated components for `bundle` packages (`components[]`).</summary>
        internal List<PackageComponentConfig> Components { get; } = new List<PackageComponentConfig>();

        /// <summary>Optional hex image base passed to `lld-link /base:` for single-component packages (defaults to <see cref="DefaultImageBase"/>).</summary>
        internal string ImageBase { get; set; } = DefaultImageBase;

        /// <summary>Optional relative x86_64 assembly files (`.S`) assembled and linked into a single-component package.</summary>
        internal List<string> ExtraAsmX64 { get; } = new List<string>();

        /// <summary>Optional relative ARM64 assembly files (`.S`) assembled and linked into a single-component package.</summary>
        internal List<string> ExtraAsmArm64 { get; } = new List<string>();

        /// <summary>Initializes an empty package manifest configuration.</summary>
        internal PackageManifestConfig()
        {
        }

        /// <summary>Loads and validates a declarative `basalt.pkg.json` file from <paramref name="manifestPath"/>.</summary>
        /// <param name="manifestPath">Path to `basalt.pkg.json`.</param>
        /// <returns>Validated <see cref="PackageManifestConfig"/>.</returns>
        internal static PackageManifestConfig Load(string manifestPath)
        {
            if (!File.Exists(manifestPath))
            {
                throw new FileNotFoundException($"Missing basalt.pkg.json: {manifestPath}");
            }
            string raw = File.ReadAllText(manifestPath);
            using JsonDocument doc = JsonDocument.Parse(raw);
            JsonElement root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                throw new InvalidOperationException("basalt.pkg.json root must be a JSON object");
            }

            var cfg = new PackageManifestConfig
            {
                Id = ReadString(root, "id", required: true),
                Version = ReadString(root, "version", required: false, defaultValue: "1.0.0"),
                Kind = ReadString(root, "kind", required: true),
                Profile = ReadString(root, "profile", required: false, defaultValue: "zero-gc"),
                ServiceTag = ReadString(root, "service_tag", required: false),
                AutoStart = ReadBool(root, "auto_start", defaultValue: false),
                Project = ReadString(root, "project", required: false),
                OutputExe = ReadString(root, "output_exe", required: false, defaultValue: "APP.EXE"),
                ImageBase = ReadString(root, "image_base", required: false, defaultValue: DefaultImageBase)
            };

            ReadStringArray(root, "capabilities", cfg.Capabilities);
            ReadStringArray(root, "requires", cfg.Requires);
            ReadStringArray(root, "assets", cfg.Assets);
            ReadStringArray(root, "extra_asm_x64", cfg.ExtraAsmX64);
            ReadStringArray(root, "extra_asm_arm64", cfg.ExtraAsmArm64);

            if (root.TryGetProperty("components", out JsonElement compsEl) && compsEl.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement item in compsEl.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.Object)
                    {
                        throw new InvalidOperationException("components[] items must be JSON objects");
                    }
                    var comp = new PackageComponentConfig
                    {
                        Kind = ReadString(item, "kind", required: false, defaultValue: "service"),
                        ServiceTag = ReadString(item, "service_tag", required: false),
                        AutoStart = ReadBool(item, "auto_start", defaultValue: true),
                        Project = ReadString(item, "project", required: true),
                        OutputExe = ReadString(item, "output_exe", required: true),
                        ImageBase = ReadString(item, "image_base", required: false, defaultValue: DefaultImageBase)
                    };
                    ReadStringArray(item, "capabilities", comp.Capabilities);
                    ReadStringArray(item, "extra_asm_x64", comp.ExtraAsmX64);
                    ReadStringArray(item, "extra_asm_arm64", comp.ExtraAsmArm64);
                    cfg.Components.Add(comp);
                }
            }

            cfg.Validate();
            return cfg;
        }

        /// <summary>Validates package ID format, kind, profile, capabilities, requires, and components.</summary>
        internal void Validate()
        {
            ValidatePackageId(Id);
            if (string.IsNullOrWhiteSpace(Version) || Version.Length > 23)
            {
                throw new InvalidOperationException($"Invalid version '{Version}'");
            }
            if (Kind != "app" && Kind != "service" && Kind != "fs" && Kind != "bundle")
            {
                throw new InvalidOperationException($"Unsupported package kind '{Kind}'");
            }
            if (Profile != "zero-gc" && Profile != "full-bcl")
            {
                throw new InvalidOperationException($"Unsupported execution profile '{Profile}' (expected zero-gc or full-bcl)");
            }
            if (Requires.Count > 4)
            {
                throw new InvalidOperationException("requires[] supports at most 4 package dependencies");
            }
            foreach (string dep in Requires)
            {
                ValidatePackageId(dep);
            }
            if (Kind == "bundle")
            {
                if (Components.Count < 1 || Components.Count > 4)
                {
                    throw new InvalidOperationException("bundle packages require 1..4 components[] entries");
                }
                foreach (PackageComponentConfig comp in Components)
                {
                    if (comp.Kind == "service" && (string.IsNullOrEmpty(comp.ServiceTag) || comp.ServiceTag.Length > 8))
                    {
                        throw new InvalidOperationException($"Bundle service component requires 1..8 char service_tag");
                    }
                    _ = ParseAndValidateImageBase(comp.ImageBase);
                }
            }
            else
            {
                if (string.IsNullOrWhiteSpace(Project))
                {
                    throw new InvalidOperationException("Single-component basalt.pkg.json requires 'project'");
                }
                if (Kind == "service" && (string.IsNullOrEmpty(ServiceTag) || ServiceTag.Length > 8))
                {
                    throw new InvalidOperationException("Service packages require 1..8 char 'service_tag'");
                }
                _ = ParseAndValidateImageBase(ImageBase);
            }
        }

        /// <summary>Parses and validates a page-aligned lower-half canonical hex `image_base` string.</summary>
        /// <param name="imageBase">Hex address string prefixed with `0x`.</param>
        /// <returns>Parsed 64-bit base address.</returns>
        internal static ulong ParseAndValidateImageBase(string imageBase)
        {
            if (string.IsNullOrWhiteSpace(imageBase) ||
                (!imageBase.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) ||
                !ulong.TryParse(imageBase.Substring(2), System.Globalization.NumberStyles.HexNumber, System.Globalization.CultureInfo.InvariantCulture, out ulong value))
            {
                throw new InvalidOperationException($"Invalid image_base '{imageBase}' (expected 0x-prefixed hex address)");
            }
            if (value < 0x10000UL || value >= 0x0000800000000000UL || (value & 0xFFFUL) != 0UL)
            {
                throw new InvalidOperationException($"image_base '{imageBase}' must be a page-aligned canonical lower-half Ring-3 address");
            }
            return value;
        }

        /// <summary>Serializes this configuration into a strict `.bpkg` `manifest.json` UTF-8 byte array.</summary>
        /// <param name="includeX64">True when `bin/x64/` binaries are packaged.</param>
        /// <param name="includeArm64">True when `bin/arm64/` binaries are packaged.</param>
        /// <returns>Canonical UTF-8 bytes of `.bpkg` `manifest.json`.</returns>
        internal byte[] ToBpkgManifestJson(bool includeX64, bool includeArm64)
        {
            var sb = new StringBuilder();
            sb.Append("{\"id\":\"").Append(Id).Append('"');
            sb.Append(",\"version\":\"").Append(Version).Append('"');
            sb.Append(",\"kind\":\"").Append(Kind).Append('"');
            if (Kind != "bundle")
            {
                if (Kind == "service" && !string.IsNullOrEmpty(ServiceTag))
                {
                    sb.Append(",\"service_tag\":\"").Append(ServiceTag).Append('"');
                }
                sb.Append(",\"auto_start\":").Append(AutoStart ? "true" : "false");
                if (includeX64)
                {
                    sb.Append(",\"entry_x64\":\"bin/x64/").Append(OutputExe).Append('"');
                }
                if (includeArm64)
                {
                    sb.Append(",\"entry_arm64\":\"bin/arm64/").Append(OutputExe).Append('"');
                }
                sb.Append(",\"capabilities\":[");
                AppendQuotedList(sb, Capabilities);
                sb.Append(']');
            }
            else
            {
                sb.Append(",\"auto_start\":").Append(AutoStart ? "true" : "false");
                sb.Append(",\"components\":[");
                for (int i = 0; i < Components.Count; i++)
                {
                    if (i > 0)
                    {
                        sb.Append(',');
                    }
                    PackageComponentConfig c = Components[i];
                    sb.Append("{\"kind\":\"").Append(c.Kind).Append('"');
                    if (c.Kind == "service" && !string.IsNullOrEmpty(c.ServiceTag))
                    {
                        sb.Append(",\"service_tag\":\"").Append(c.ServiceTag).Append('"');
                    }
                    sb.Append(",\"auto_start\":").Append(c.AutoStart ? "true" : "false");
                    if (includeX64)
                    {
                        sb.Append(",\"entry_x64\":\"bin/x64/").Append(c.OutputExe).Append('"');
                    }
                    if (includeArm64)
                    {
                        sb.Append(",\"entry_arm64\":\"bin/arm64/").Append(c.OutputExe).Append('"');
                    }
                    sb.Append(",\"capabilities\":[");
                    AppendQuotedList(sb, c.Capabilities);
                    sb.Append("]}");
                }
                sb.Append(']');
            }

            if (Requires.Count > 0)
            {
                sb.Append(",\"requires\":[");
                AppendQuotedList(sb, Requires);
                sb.Append(']');
            }
            sb.Append('}');
            return Encoding.UTF8.GetBytes(sb.ToString());
        }

        /// <summary>Validates a normalized lowercase `&lt;publisher&gt;.&lt;name&gt;` package identifier.</summary>
        /// <param name="pkgId">Candidate package ID.</param>
        internal static void ValidatePackageId(string pkgId)
        {
            if (string.IsNullOrEmpty(pkgId) || pkgId.Length < 3 || pkgId.Length > 47)
            {
                throw new InvalidOperationException($"Invalid package ID '{pkgId}'");
            }
            int dot = pkgId.IndexOf('.', StringComparison.Ordinal);
            if (dot <= 0 || dot >= pkgId.Length - 1 || pkgId.IndexOf('.', dot + 1) >= 0)
            {
                throw new InvalidOperationException($"Package ID '{pkgId}' must match <publisher>.<name>");
            }
            foreach (char ch in pkgId)
            {
                bool ok = (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '.';
                if (!ok)
                {
                    throw new InvalidOperationException($"Package ID '{pkgId}' contains invalid character '{ch}'");
                }
            }
        }

        /// <summary>Appends comma-separated JSON quoted strings to <paramref name="sb"/>.</summary>
        /// <param name="sb">Destination string builder.</param>
        /// <param name="items">Strings to append.</param>
        private static void AppendQuotedList(StringBuilder sb, List<string> items)
        {
            for (int i = 0; i < items.Count; i++)
            {
                if (i > 0)
                {
                    sb.Append(',');
                }
                sb.Append('"').Append(items[i]).Append('"');
            }
        }

        /// <summary>Reads a string property from a JSON object element.</summary>
        /// <param name="obj">Source JSON object.</param>
        /// <param name="name">Property name.</param>
        /// <param name="required">True to throw when absent.</param>
        /// <param name="defaultValue">Fallback string when optional and absent.</param>
        /// <returns>Property value.</returns>
        private static string ReadString(JsonElement obj, string name, bool required, string defaultValue = "")
        {
            if (obj.TryGetProperty(name, out JsonElement el) && el.ValueKind == JsonValueKind.String)
            {
                return el.GetString() ?? defaultValue;
            }
            if (required)
            {
                throw new InvalidOperationException($"basalt.pkg.json missing required string property '{name}'");
            }
            return defaultValue;
        }

        /// <summary>Reads an optional Boolean property from a JSON object element.</summary>
        /// <param name="obj">Source JSON object.</param>
        /// <param name="name">Property name.</param>
        /// <param name="defaultValue">Default value if absent.</param>
        /// <returns>Parsed Boolean value.</returns>
        private static bool ReadBool(JsonElement obj, string name, bool defaultValue)
        {
            if (obj.TryGetProperty(name, out JsonElement el) &&
                (el.ValueKind == JsonValueKind.True || el.ValueKind == JsonValueKind.False))
            {
                return el.GetBoolean();
            }
            return defaultValue;
        }

        /// <summary>Reads an optional JSON string array into <paramref name="destination"/>.</summary>
        /// <param name="obj">Source JSON object.</param>
        /// <param name="name">Array property name.</param>
        /// <param name="destination">Target list.</param>
        private static void ReadStringArray(JsonElement obj, string name, List<string> destination)
        {
            if (!obj.TryGetProperty(name, out JsonElement arr) || arr.ValueKind != JsonValueKind.Array)
            {
                return;
            }
            foreach (JsonElement item in arr.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.String)
                {
                    string s = item.GetString();
                    if (!string.IsNullOrEmpty(s))
                    {
                        destination.Add(s);
                    }
                }
            }
        }
    }
}
