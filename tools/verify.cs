using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml.Linq;

return Basalt.Tools.StageVerifier.Run(args);

namespace Basalt.Tools
{
    /// <summary>Represents one parsed @EVENT key-value telemetry record emitted over COM1.</summary>
    internal sealed class TelemetryEvent
    {
        /// <summary>Initializes a new <see cref="TelemetryEvent"/> with its parsed key-value fields.</summary>
        /// <param name="fields">Case-sensitive dictionary of parsed key-value tokens.</param>
        internal TelemetryEvent(Dictionary<string, string> fields)
        {
            Fields = fields;
        }

        /// <summary>Gets the dictionary of key-value pairs parsed from the telemetry line.</summary>
        internal Dictionary<string, string> Fields { get; }

        /// <summary>Gets the stage field value, or an empty string if absent.</summary>
        internal string Stage => Fields.TryGetValue("stage", out string? val) ? val : string.Empty;

        /// <summary>Gets the gate field value, or an empty string if absent.</summary>
        internal string Gate => Fields.TryGetValue("gate", out string? val) ? val : string.Empty;

        /// <summary>Gets the status field value, or an empty string if absent.</summary>
        internal string Status => Fields.TryGetValue("status", out string? val) ? val : string.Empty;

        /// <summary>Parses a required unsigned 64-bit decimal or hexadecimal field value.</summary>
        /// <param name="key">Telemetry field key.</param>
        /// <returns>The parsed 64-bit unsigned integer.</returns>
        internal ulong GetUInt64(string key)
        {
            if (!Fields.TryGetValue(key, out string? raw))
            {
                throw new InvalidOperationException($"Missing field '{key}' in @EVENT {Stage}/{Gate}");
            }
            if (raw.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            {
                return ulong.Parse(raw.Substring(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            }
            return ulong.Parse(raw, CultureInfo.InvariantCulture);
        }

        /// <summary>Retrieves a required string field value.</summary>
        /// <param name="key">Telemetry field key.</param>
        /// <returns>The raw string value.</returns>
        internal string GetString(string key)
        {
            if (!Fields.TryGetValue(key, out string? raw))
            {
                throw new InvalidOperationException($"Missing field '{key}' in @EVENT {Stage}/{Gate}");
            }
            return raw;
        }
    }

    /// <summary>Decodes ECMA-335 method and property signatures into Roslyn XML documentation ID type strings.</summary>
    internal sealed class XmlDocSignatureProvider : ISignatureTypeProvider<string, object?>
    {
        /// <summary>Initializes a new instance of <see cref="XmlDocSignatureProvider"/>.</summary>
        internal XmlDocSignatureProvider() { }

        /// <summary>Formats a primitive metadata type code as its full System type name.</summary>
        /// <param name="typeCode">ECMA-335 primitive type code.</param>
        /// <returns>The full primitive type name used in XML doc IDs.</returns>
        public string GetPrimitiveType(PrimitiveTypeCode typeCode) => typeCode switch
        {
            PrimitiveTypeCode.Void => "System.Void",
            PrimitiveTypeCode.Boolean => "System.Boolean",
            PrimitiveTypeCode.Char => "System.Char",
            PrimitiveTypeCode.SByte => "System.SByte",
            PrimitiveTypeCode.Byte => "System.Byte",
            PrimitiveTypeCode.Int16 => "System.Int16",
            PrimitiveTypeCode.UInt16 => "System.UInt16",
            PrimitiveTypeCode.Int32 => "System.Int32",
            PrimitiveTypeCode.UInt32 => "System.UInt32",
            PrimitiveTypeCode.Int64 => "System.Int64",
            PrimitiveTypeCode.UInt64 => "System.UInt64",
            PrimitiveTypeCode.Single => "System.Single",
            PrimitiveTypeCode.Double => "System.Double",
            PrimitiveTypeCode.IntPtr => "System.IntPtr",
            PrimitiveTypeCode.UIntPtr => "System.UIntPtr",
            PrimitiveTypeCode.Object => "System.Object",
            PrimitiveTypeCode.String => "System.String",
            PrimitiveTypeCode.TypedReference => "System.TypedReference",
            _ => typeCode.ToString()
        };

        /// <summary>Resolves a type defined in the current assembly into its full dotted XML doc type name.</summary>
        /// <param name="reader">Metadata reader for the current assembly.</param>
        /// <param name="handle">Type definition handle.</param>
        /// <param name="rawTypeKind">Raw signature kind byte.</param>
        /// <returns>Full dotted type name.</returns>
        public string GetTypeFromDefinition(MetadataReader reader, TypeDefinitionHandle handle, byte rawTypeKind)
        {
            return StageVerifier.GetFullTypeName(reader, handle);
        }

        /// <summary>Resolves an external type reference into its full dotted XML doc type name.</summary>
        /// <param name="reader">Metadata reader for the current assembly.</param>
        /// <param name="handle">Type reference handle.</param>
        /// <param name="rawTypeKind">Raw signature kind byte.</param>
        /// <returns>Full dotted type name.</returns>
        public string GetTypeFromReference(MetadataReader reader, TypeReferenceHandle handle, byte rawTypeKind)
        {
            TypeReference tr = reader.GetTypeReference(handle);
            string name = reader.GetString(tr.Name);
            string ns = reader.GetString(tr.Namespace);
            if (tr.ResolutionScope.Kind == HandleKind.TypeReference)
            {
                string parent = GetTypeFromReference(reader, (TypeReferenceHandle)tr.ResolutionScope, 0);
                return parent + "." + name;
            }
            return string.IsNullOrEmpty(ns) ? name : ns + "." + name;
        }

        /// <summary>Resolves a type specification handle.</summary>
        /// <param name="reader">Metadata reader.</param>
        /// <param name="genericContext">Unused generic context.</param>
        /// <param name="handle">Type specification handle.</param>
        /// <param name="rawTypeKind">Raw signature kind byte.</param>
        /// <returns>Decoded type string.</returns>
        public string GetTypeFromSpecification(MetadataReader reader, object? genericContext, TypeSpecificationHandle handle, byte rawTypeKind)
        {
            return reader.GetTypeSpecification(handle).DecodeSignature(this, genericContext);
        }

        /// <summary>Formats a single-dimensional zero-based array type.</summary>
        /// <param name="elementType">Formatted element type.</param>
        /// <returns>The array type string.</returns>
        public string GetSZArrayType(string elementType) => elementType + "[]";

        /// <summary>Formats a multi-dimensional array type.</summary>
        /// <param name="elementType">Formatted element type.</param>
        /// <param name="shape">Array rank and bounds descriptor.</param>
        /// <returns>The multi-dimensional array type string.</returns>
        public string GetArrayType(string elementType, ArrayShape shape) => elementType + "[" + new string(',', Math.Max(0, shape.Rank - 1)) + "]";

        /// <summary>Formats a by-reference parameter type with trailing @.</summary>
        /// <param name="elementType">Formatted target type.</param>
        /// <returns>The by-ref XML doc type string.</returns>
        public string GetByReferenceType(string elementType) => elementType + "@";

        /// <summary>Formats an unmanaged pointer type with trailing *.</summary>
        /// <param name="elementType">Formatted pointee type.</param>
        /// <returns>The pointer XML doc type string.</returns>
        public string GetPointerType(string elementType) => elementType + "*";

        /// <summary>Formats a constructed generic type instantiation using curly braces.</summary>
        /// <param name="genericType">Open generic type name.</param>
        /// <param name="typeArguments">Formatted generic arguments.</param>
        /// <returns>Constructed generic XML doc type string.</returns>
        public string GetGenericInstantiation(string genericType, ImmutableArray<string> typeArguments)
        {
            int tick = genericType.LastIndexOf('`');
            string baseName = tick >= 0 ? genericType.Substring(0, tick) : genericType;
            return baseName + "{" + string.Join(",", typeArguments) + "}";
        }

        /// <summary>Formats a type-level generic parameter reference.</summary>
        /// <param name="genericContext">Unused generic context.</param>
        /// <param name="index">Zero-based generic parameter index.</param>
        /// <returns>XML doc type parameter token.</returns>
        public string GetGenericTypeParameter(object? genericContext, int index) => "`" + index.ToString(CultureInfo.InvariantCulture);

        /// <summary>Formats a method-level generic parameter reference.</summary>
        /// <param name="genericContext">Unused generic context.</param>
        /// <param name="index">Zero-based generic method parameter index.</param>
        /// <returns>XML doc method generic parameter token.</returns>
        public string GetGenericMethodParameter(object? genericContext, int index) => "``" + index.ToString(CultureInfo.InvariantCulture);

        /// <summary>Strips custom modifiers (modreq/modopt) because XML doc IDs omit them.</summary>
        /// <param name="modifier">Modifier type name.</param>
        /// <param name="unmodifiedType">Underlying type name.</param>
        /// <param name="isRequired">True for modreq.</param>
        /// <returns>The unmodified type string.</returns>
        public string GetModifiedType(string modifier, string unmodifiedType, bool isRequired) => unmodifiedType;

        /// <summary>Unwraps pinned local types.</summary>
        /// <param name="elementType">Pinned element type.</param>
        /// <returns>The element type string.</returns>
        public string GetPinnedType(string elementType) => elementType;

        /// <summary>Formats an unmanaged function pointer signature.</summary>
        /// <param name="signature">Decoded function pointer signature.</param>
        /// <returns>Formatted function pointer placeholder.</returns>
        public string GetFunctionPointerType(MethodSignature<string> signature) => "System.IntPtr";
    }

    /// <summary>Runs the complete Basalt Wave 2 host test, determinism, 100% XML-doc audit, PE W^X, and multi-mode QEMU pipeline.</summary>
    internal static class StageVerifier
    {
        /// <summary>Maximum allowed size of BOOTX64.EFI in bytes.</summary>
        private const int MaxEfiBytes = 256 * 1024;

        /// <summary>Maximum allowed executable non-XML-doc Ring-0 lines across src/.</summary>
        private const int MaxRing0ExecutableLines = 5500;

        /// <summary>Default 64-bit PRNG seed passed to host and in-kernel fuzz workloads.</summary>
        private const ulong DefaultSeed = 0xBADA550000000001UL;

        /// <summary>Entry point executing host tests, /Brepro check, XML doc audit, static gates, and requested QEMU modes.</summary>
        /// <param name="args">Command-line arguments: optional mode (stage1, stage2, boot, all) and optional --seed 0x...</param>
        /// <returns>Zero when every gate passes, or 1 on failure.</returns>
        internal static int Run(string[] args)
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
                    Console.Error.WriteLine($"Unknown verify argument: {args[i]}");
                    return 1;
                }
            }

            if (mode != "stage1" && mode != "stage2" && mode != "boot" && mode != "all")
            {
                Console.Error.WriteLine($"Unsupported verification mode: {mode}");
                return 1;
            }

            string repoRoot = Directory.GetCurrentDirectory();
            string bootEfi = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BOOT", "BOOTX64.EFI");
            string reproEfi = Path.Combine(repoRoot, "artifacts", "obj", "BOOTX64.repro.EFI");
            string seedHex = $"0x{seed:X16}";

            try
            {
                RunChecked("dotnet", [
                    "run",
                    "--project", Path.Combine(repoRoot, "tests", "Basalt.Kernel.Tests", "Basalt.Kernel.Tests.csproj"),
                    "-c", "Release",
                    "--",
                    "--seed", seedHex
                ], repoRoot);

                RunChecked("dotnet", [
                    "run", "--file", Path.Combine(repoRoot, "tools", "mkimage.cs"),
                    "--", "--boot-cfg", $"mode=verify stage=2 seed={seedHex}"
                ], repoRoot);
                string hash1 = ComputeSha256(bootEfi);

                RunChecked("dotnet", [
                    "run", "--file", Path.Combine(repoRoot, "tools", "mkimage.cs"),
                    "--", "--no-incremental", "--out-efi", reproEfi
                ], repoRoot);
                string hash2 = ComputeSha256(reproEfi);

                if (!string.Equals(hash1, hash2, StringComparison.Ordinal))
                {
                    throw new InvalidOperationException($"Reproducible /Brepro build mismatch: {hash1} != {hash2}");
                }
                Console.WriteLine($"[VERIFY] Reproducible /Brepro build ok (sha256={hash1})");

                VerifyXmlDocumentationCoverage(repoRoot);
                VerifyPe32PlusWxAndSize(bootEfi, MaxEfiBytes);
                VerifyRing0LineBudget(Path.Combine(repoRoot, "src"), MaxRing0ExecutableLines);

                string[] modesToRun = mode == "all"
                    ? ["stage1", "stage2", "boot"]
                    : [mode];

                foreach (string runMode in modesToRun)
                {
                    RunQemuVerificationMode(repoRoot, bootEfi, runMode, seedHex, hash1);
                }

                string hashAfter = ComputeSha256(bootEfi);
                if (!string.Equals(hash1, hashAfter, StringComparison.Ordinal))
                {
                    throw new InvalidOperationException("BOOTX64.EFI hash changed across multi-mode QEMU runs");
                }

                Console.WriteLine($"[VERIFY] {mode} passed all gates (seed={seedHex})");
                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[FAIL] {ex.Message}");
                return 1;
            }
        }

        /// <summary>Repacks BOOT.CFG for a target mode without touching BOOTX64.EFI, boots QEMU, and asserts structured telemetry.</summary>
        /// <param name="repoRoot">Repository root path.</param>
        /// <param name="bootEfi">Path to the immutable BOOTX64.EFI binary.</param>
        /// <param name="runMode">One of stage1, stage2, or boot.</param>
        /// <param name="seedHex">Hexadecimal seed string.</param>
        /// <param name="expectedSha256">Expected immutable SHA-256 digest of BOOTX64.EFI.</param>
        private static void RunQemuVerificationMode(string repoRoot, string bootEfi, string runMode, string seedHex, string expectedSha256)
        {
            string bootCfg = runMode switch
            {
                "stage1" => $"mode=verify stage=1 seed={seedHex}",
                "stage2" => $"mode=verify stage=2 seed={seedHex}",
                "boot" => $"mode=boot boot_smoke=1 seed={seedHex}",
                _ => throw new InvalidOperationException($"Unsupported run mode {runMode}")
            };

            RunChecked("dotnet", [
                "run", "--file", Path.Combine(repoRoot, "tools", "mkimage.cs"),
                "--", "--repack-cfg-only", "--boot-cfg", bootCfg
            ], repoRoot);

            if (!string.Equals(ComputeSha256(bootEfi), expectedSha256, StringComparison.Ordinal))
            {
                throw new InvalidOperationException("Repack modified BOOTX64.EFI unexpectedly");
            }

            string espImg = Path.Combine(repoRoot, "artifacts", "basalt-esp.img");
            string ovmfCode = "/usr/share/edk2/x64/OVMF_CODE.4m.fd";
            string ovmfVarsSrc = "/usr/share/edk2/x64/OVMF_VARS.4m.fd";
            string ovmfVarsDst = Path.Combine(repoRoot, "artifacts", "OVMF_VARS.4m.fd");
            string serialLog = Path.Combine(repoRoot, "artifacts", $"serial-{runMode}.log");

            if (!File.Exists(ovmfCode) || !File.Exists(ovmfVarsSrc))
            {
                throw new InvalidOperationException("Missing OVMF firmware files under /usr/share/edk2/x64");
            }

            File.Copy(ovmfVarsSrc, ovmfVarsDst, overwrite: true);
            if (File.Exists(serialLog))
            {
                File.Delete(serialLog);
            }

            bool useKvm = CanAccessKvm();
            var qemuArgs = new List<string>
            {
                "-nodefaults",
                "-display", "none",
                "-vga", "std",
                "-monitor", "none",
                "-no-reboot",
                "-machine", "q35",
                "-m", "512M",
                "-drive", $"if=pflash,format=raw,readonly=on,file={ovmfCode}",
                "-drive", $"if=pflash,format=raw,file={ovmfVarsDst}",
                "-drive", $"if=none,id=esp,format=raw,file={espImg}",
                "-device", "ide-hd,drive=esp,bootindex=1",
                "-serial", $"file:{serialLog}",
                "-boot", "strict=on",
                "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04"
            };

            if (useKvm)
            {
                qemuArgs.AddRange(["-accel", "kvm", "-cpu", "host,+x2apic,+tsc-deadline"]);
            }
            else
            {
                qemuArgs.AddRange(["-accel", "tcg", "-cpu", "max"]);
            }

            Console.WriteLine($"[VERIFY] Launching QEMU ({(useKvm ? "KVM" : "TCG")}) for mode={runMode}...");
            var psi = new ProcessStartInfo("qemu-system-x86_64")
            {
                WorkingDirectory = repoRoot,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            };
            foreach (string a in qemuArgs)
            {
                psi.ArgumentList.Add(a);
            }

            using Process proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start qemu-system-x86_64");
            var stderrBuf = new StringBuilder();
            proc.OutputDataReceived += (_, _) => { };
            proc.ErrorDataReceived += (_, e) => { if (e.Data is not null) stderrBuf.AppendLine(e.Data); };
            proc.BeginOutputReadLine();
            proc.BeginErrorReadLine();

            if (!proc.WaitForExit(20000))
            {
                proc.Kill(entireProcessTree: true);
                if (File.Exists(serialLog))
                {
                    Console.Error.WriteLine(File.ReadAllText(serialLog));
                }
                Console.Error.WriteLine(stderrBuf.ToString());
                throw new InvalidOperationException($"QEMU {runMode} timed out after 20s");
            }

            proc.WaitForExit();
            string serialOutput = File.Exists(serialLog) ? File.ReadAllText(serialLog) : string.Empty;
            if (stderrBuf.Length > 0)
            {
                Console.Error.WriteLine(stderrBuf.ToString());
            }

            if (proc.ExitCode != 33)
            {
                Console.Error.WriteLine(serialOutput);
                throw new InvalidOperationException($"QEMU {runMode} expected exit code 33, got {proc.ExitCode}");
            }

            List<TelemetryEvent> events = ParseTelemetryEvents(serialOutput);
            AssertCommonStage1Events(events, runMode);

            if (runMode == "stage1")
            {
                TelemetryEvent cfg = RequireEvent(events, "boot", "config");
                if (cfg.GetString("mode") != "verify" || cfg.GetUInt64("stage_req") != 1 || cfg.GetUInt64("source") != 1)
                {
                    throw new InvalidOperationException("Stage 1 boot/config telemetry mismatch");
                }
                if (FindEvent(events, "stage2", "complete") != null)
                {
                    throw new InvalidOperationException("Stage 1 mode unexpectedly executed Stage 2");
                }
            }
            else if (runMode == "boot")
            {
                TelemetryEvent cfg = RequireEvent(events, "boot", "config");
                if (cfg.GetString("mode") != "boot" || cfg.GetUInt64("smoke") != 1 || cfg.GetUInt64("source") != 1)
                {
                    throw new InvalidOperationException("Boot mode config telemetry mismatch");
                }
                AssertAuditEvent(RequireEvent(events, "boot", "audit"), expectTasksZero: true, expectVmosZero: true);
                TelemetryEvent ready = RequireEvent(events, "boot", "ready");
                if (ready.GetUInt64("smoke") != 1)
                {
                    throw new InvalidOperationException("Boot mode ready event missing smoke=1");
                }
                if (FindEvent(events, "stage2", "complete") != null)
                {
                    throw new InvalidOperationException("Boot mode unexpectedly executed Stage 2");
                }
            }
            else if (runMode == "stage2")
            {
                TelemetryEvent cfg = RequireEvent(events, "boot", "config");
                if (cfg.GetString("mode") != "verify" || cfg.GetUInt64("stage_req") != 2 || cfg.GetUInt64("source") != 1)
                {
                    throw new InvalidOperationException("Stage 2 boot/config telemetry mismatch");
                }
                TelemetryEvent alloc2m = RequireEvent(events, "stage2", "alloc_2m");
                if (alloc2m.GetUInt64("leaked") != 0)
                {
                    throw new InvalidOperationException("Stage 2 2MiB alloc leaked frames");
                }
                RequireEvent(events, "stage2", "task_a_phase1");
                TelemetryEvent b1 = RequireEvent(events, "stage2", "task_b1_ro_pf");
                if (b1.GetUInt64("vec") != 14)
                {
                    throw new InvalidOperationException("Task B1 expected vec=14");
                }
                TelemetryEvent b2 = RequireEvent(events, "stage2", "task_b2_revoke_pf");
                if (b2.GetUInt64("vec") != 14)
                {
                    throw new InvalidOperationException("Task B2 expected vec=14");
                }
                TelemetryEvent b3 = RequireEvent(events, "stage2", "task_b3_freeze");
                if (b3.GetUInt64("token") == 0)
                {
                    throw new InvalidOperationException("Task B3 expected non-zero freeze token");
                }
                AssertAuditEvent(RequireEvent(events, "stage2", "audit_live"), expectTasksZero: false, expectVmosZero: false);
                TelemetryEvent td = RequireEvent(events, "stage2", "teardown");
                if (td.GetUInt64("leaked") != 0)
                {
                    throw new InvalidOperationException("Stage 2 teardown leaked frames");
                }
                TelemetryEvent fuzz = RequireEvent(events, "stage2", "seed_fuzz");
                if (fuzz.GetUInt64("ops") != 128 || fuzz.GetUInt64("leaked") != 0)
                {
                    throw new InvalidOperationException("Stage 2 seeded fuzz telemetry mismatch");
                }
                AssertAuditEvent(RequireEvent(events, "stage2", "audit"), expectTasksZero: true, expectVmosZero: true);
                RequireEvent(events, "stage2", "complete");
            }

            Console.WriteLine($"[VERIFY] QEMU mode={runMode} ok ({events.Count} @EVENT records verified, exit=33)");
        }

        /// <summary>Asserts all mandatory Stage 1 telemetry events and double-entry audit invariants.</summary>
        /// <param name="events">Parsed telemetry events from serial output.</param>
        /// <param name="runMode">Mode label for error diagnostics.</param>
        private static void AssertCommonStage1Events(List<TelemetryEvent> events, string runMode)
        {
            RequireEvent(events, "stage1", "cpuid_floor");
            RequireEvent(events, "stage1", "acpi_rsdp");
            RequireEvent(events, "stage1", "exit_boot_services");
            TelemetryEvent dt = RequireEvent(events, "stage1", "descriptor_tables");
            if (dt.GetUInt64("idt_gates") != 256)
            {
                throw new InvalidOperationException($"Mode {runMode}: expected 256 IDT gates");
            }
            TelemetryEvent pa = RequireEvent(events, "stage1", "phys_alloc");
            if (pa.GetUInt64("free") < 1024)
            {
                throw new InvalidOperationException($"Mode {runMode}: physical allocator free frames < 1024");
            }
            TelemetryEvent wx = RequireEvent(events, "stage1", "pml4_wx");
            if (wx.GetUInt64("rwx") != 0 || wx.GetUInt64("leaves") == 0)
            {
                throw new InvalidOperationException($"Mode {runMode}: PML4 W^X telemetry invalid");
            }
            if (RequireEvent(events, "stage1", "selftest_pf").GetUInt64("vec") != 14)
            {
                throw new InvalidOperationException($"Mode {runMode}: self-test #PF vec != 14");
            }
            if (RequireEvent(events, "stage1", "selftest_gp").GetUInt64("vec") != 13)
            {
                throw new InvalidOperationException($"Mode {runMode}: self-test #GP vec != 13");
            }
            AssertAuditEvent(RequireEvent(events, "stage1", "audit"), expectTasksZero: true, expectVmosZero: true);
            RequireEvent(events, "stage1", "complete");
        }

        /// <summary>Validates exact zero-violation double-entry conservation invariants on an audit event.</summary>
        /// <param name="ev">The parsed audit telemetry event.</param>
        /// <param name="expectTasksZero">True when all task frames must be zero.</param>
        /// <param name="expectVmosZero">True when all VMO frames must be zero.</param>
        private static void AssertAuditEvent(TelemetryEvent ev, bool expectTasksZero, bool expectVmosZero)
        {
            ulong total = ev.GetUInt64("total");
            ulong free = ev.GetUInt64("free");
            ulong popcount = ev.GetUInt64("popcount");
            ulong ktables = ev.GetUInt64("ktables");
            ulong tasks = ev.GetUInt64("tasks");
            ulong vmos = ev.GetUInt64("vmos");
            ulong rwx = ev.GetUInt64("rwx");
            ulong sup = ev.GetUInt64("sup");
            ulong handles = ev.GetUInt64("handles");
            ulong delta = ev.GetUInt64("delta");

            if (free != popcount || delta != 0 || rwx != 0 || sup != 0 || handles != 0 ||
                (free + ktables + tasks + vmos) != total)
            {
                throw new InvalidOperationException($"Audit failed on {ev.Stage}/{ev.Gate}: total={total} free={free} pop={popcount} ktables={ktables} tasks={tasks} vmos={vmos} rwx={rwx} sup={sup} handles={handles} delta={delta}");
            }
            if (expectTasksZero && tasks != 0)
            {
                throw new InvalidOperationException($"Audit {ev.Stage}/{ev.Gate} expected tasks=0, got {tasks}");
            }
            if (expectVmosZero && vmos != 0)
            {
                throw new InvalidOperationException($"Audit {ev.Stage}/{ev.Gate} expected vmos=0, got {vmos}");
            }
        }

        /// <summary>Parses all @EVENT lines from serial output into structured <see cref="TelemetryEvent"/> objects.</summary>
        /// <param name="serialOutput">Complete serial log text.</param>
        /// <returns>List of parsed telemetry events in emission order.</returns>
        private static List<TelemetryEvent> ParseTelemetryEvents(string serialOutput)
        {
            var result = new List<TelemetryEvent>();
            using var reader = new StringReader(serialOutput);
            string? line;
            while ((line = reader.ReadLine()) != null)
            {
                string trimmed = line.Trim();
                if (!trimmed.StartsWith("@EVENT ", StringComparison.Ordinal))
                {
                    continue;
                }
                var fields = new Dictionary<string, string>(StringComparer.Ordinal);
                string[] parts = trimmed.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                for (int i = 1; i < parts.Length; i++)
                {
                    int eq = parts[i].IndexOf('=');
                    if (eq > 0 && eq < parts[i].Length - 1)
                    {
                        fields[parts[i].Substring(0, eq)] = parts[i].Substring(eq + 1);
                    }
                }
                result.Add(new TelemetryEvent(fields));
            }
            return result;
        }

        /// <summary>Finds the first telemetry event matching stage and gate, or null if absent.</summary>
        /// <param name="events">Parsed event list.</param>
        /// <param name="stage">Stage field value.</param>
        /// <param name="gate">Gate field value.</param>
        /// <returns>The matching <see cref="TelemetryEvent"/> or null.</returns>
        private static TelemetryEvent? FindEvent(List<TelemetryEvent> events, string stage, string gate)
        {
            for (int i = 0; i < events.Count; i++)
            {
                if (events[i].Stage == stage && events[i].Gate == gate)
                {
                    return events[i];
                }
            }
            return null;
        }

        /// <summary>Finds a required telemetry event and asserts that its status equals pass.</summary>
        /// <param name="events">Parsed event list.</param>
        /// <param name="stage">Required stage value.</param>
        /// <param name="gate">Required gate value.</param>
        /// <returns>The validated passing <see cref="TelemetryEvent"/>.</returns>
        private static TelemetryEvent RequireEvent(List<TelemetryEvent> events, string stage, string gate)
        {
            TelemetryEvent ev = FindEvent(events, stage, gate)
                ?? throw new InvalidOperationException($"Missing required @EVENT stage={stage} gate={gate}");
            if (ev.Status != "pass")
            {
                throw new InvalidOperationException($"@EVENT stage={stage} gate={gate} reported status={ev.Status}");
            }
            return ev;
        }

        /// <summary>Verifies 100% XML documentation coverage across compiled assemblies and source hygiene across src/, tests/, and tools/.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        private static void VerifyXmlDocumentationCoverage(string repoRoot)
        {
            (string dll, string xml)[] targets =
            [
                (
                    Path.Combine(repoRoot, "src", "Basalt.ZeroCore", "bin", "Release", "net11.0", "Basalt.ZeroCore.dll"),
                    Path.Combine(repoRoot, "src", "Basalt.ZeroCore", "bin", "Release", "net11.0", "Basalt.ZeroCore.xml")
                ),
                (
                    Path.Combine(repoRoot, "src", "Basalt.Kernel", "bin", "Release", "net11.0", "Basalt.Kernel.dll"),
                    Path.Combine(repoRoot, "src", "Basalt.Kernel", "bin", "Release", "net11.0", "Basalt.Kernel.xml")
                ),
                (
                    Path.Combine(repoRoot, "tests", "Basalt.Kernel.Tests", "bin", "Release", "net11.0", "Basalt.Kernel.Tests.dll"),
                    Path.Combine(repoRoot, "tests", "Basalt.Kernel.Tests", "bin", "Release", "net11.0", "Basalt.Kernel.Tests.xml")
                )
            ];

            int totalVerifiedMembers = 0;
            var errors = new List<string>();

            foreach ((string dllPath, string xmlPath) in targets)
            {
                if (!File.Exists(dllPath) || !File.Exists(xmlPath))
                {
                    throw new InvalidOperationException($"Missing assembly or XML doc file: {dllPath} / {xmlPath}");
                }
                totalVerifiedMembers += AuditAssemblyXmlDocs(dllPath, xmlPath, errors);
            }

            AuditSourceCommentsAndToolsXml(repoRoot, errors);

            if (errors.Count > 0)
            {
                throw new InvalidOperationException($"XML documentation audit failed ({errors.Count} issues):\n" + string.Join("\n", errors.Take(25)));
            }

            Console.WriteLine($"[VERIFY] XML docs 100% coverage ok ({totalVerifiedMembers} metadata members verified across 3 assemblies + tools)");
        }

        /// <summary>Audits every non-compiler-generated type, enum member, field, property, constructor, and method in one assembly against its XML doc file.</summary>
        /// <param name="dllPath">Path to the compiled .dll assembly.</param>
        /// <param name="xmlPath">Path to the companion .xml documentation file.</param>
        /// <param name="errors">List receiving any missing or malformed documentation diagnostics.</param>
        /// <returns>Number of verified metadata symbols in the assembly.</returns>
        private static int AuditAssemblyXmlDocs(string dllPath, string xmlPath, List<string> errors)
        {
            XDocument doc = XDocument.Load(xmlPath);
            var members = new Dictionary<string, XElement>(StringComparer.Ordinal);
            foreach (XElement el in doc.Descendants("member"))
            {
                string? name = el.Attribute("name")?.Value;
                if (!string.IsNullOrEmpty(name))
                {
                    members[name] = el;
                }
            }

            var provider = new XmlDocSignatureProvider();
            int verifiedCount = 0;

            using var stream = File.OpenRead(dllPath);
            using var peReader = new PEReader(stream);
            MetadataReader reader = peReader.GetMetadataReader();

            foreach (TypeDefinitionHandle typeHandle in reader.TypeDefinitions)
            {
                TypeDefinition td = reader.GetTypeDefinition(typeHandle);
                string rawName = reader.GetString(td.Name);
                if (rawName == "<Module>" || rawName.StartsWith("<", StringComparison.Ordinal) || HasCompilerGeneratedAttribute(reader, td.GetCustomAttributes()))
                {
                    continue;
                }

                string fullTypeName = GetFullTypeName(reader, typeHandle);
                string typeDocId = "T:" + fullTypeName;
                verifiedCount++;

                if (!members.TryGetValue(typeDocId, out XElement? typeEl))
                {
                    errors.Add($"{Path.GetFileName(dllPath)}: missing XML doc for {typeDocId}");
                }
                else
                {
                    ValidateSummary(dllPath, typeDocId, typeEl, errors);
                    foreach (GenericParameterHandle gpHandle in td.GetGenericParameters())
                    {
                        string gpName = reader.GetString(reader.GetGenericParameter(gpHandle).Name);
                        ValidateNamedChild(dllPath, typeDocId, typeEl, "typeparam", gpName, errors);
                    }
                }

                bool isEnum = IsEnumType(reader, td);
                foreach (FieldDefinitionHandle fieldHandle in td.GetFields())
                {
                    FieldDefinition fd = reader.GetFieldDefinition(fieldHandle);
                    string fieldName = reader.GetString(fd.Name);
                    if (fieldName.StartsWith("<", StringComparison.Ordinal) ||
                        (isEnum && fieldName == "value__") ||
                        HasCompilerGeneratedAttribute(reader, fd.GetCustomAttributes()))
                    {
                        continue;
                    }

                    string fieldDocId = "F:" + fullTypeName + "." + fieldName;
                    verifiedCount++;
                    if (!members.TryGetValue(fieldDocId, out XElement? fieldEl))
                    {
                        errors.Add($"{Path.GetFileName(dllPath)}: missing XML doc for {fieldDocId}");
                    }
                    else
                    {
                        ValidateSummary(dllPath, fieldDocId, fieldEl, errors);
                    }
                }

                var propertyAccessorHandles = new HashSet<MethodDefinitionHandle>();
                foreach (PropertyDefinitionHandle propHandle in td.GetProperties())
                {
                    PropertyDefinition pd = reader.GetPropertyDefinition(propHandle);
                    PropertyAccessors acc = pd.GetAccessors();
                    if (!acc.Getter.IsNil) propertyAccessorHandles.Add(acc.Getter);
                    if (!acc.Setter.IsNil) propertyAccessorHandles.Add(acc.Setter);

                    if (HasCompilerGeneratedAttribute(reader, pd.GetCustomAttributes()))
                    {
                        continue;
                    }

                    string propName = reader.GetString(pd.Name);
                    MethodSignature<string> propSig = pd.DecodeSignature(provider, null);
                    string propDocId = "P:" + fullTypeName + "." + propName;
                    if (propSig.ParameterTypes.Length > 0)
                    {
                        propDocId += "(" + string.Join(",", propSig.ParameterTypes) + ")";
                    }

                    verifiedCount++;
                    if (!members.TryGetValue(propDocId, out XElement? propEl))
                    {
                        errors.Add($"{Path.GetFileName(dllPath)}: missing XML doc for {propDocId}");
                    }
                    else
                    {
                        ValidateSummary(dllPath, propDocId, propEl, errors);
                        if (propSig.ParameterTypes.Length > 0 && !acc.Getter.IsNil)
                        {
                            MethodDefinition getter = reader.GetMethodDefinition(acc.Getter);
                            foreach (ParameterHandle ph in getter.GetParameters())
                            {
                                Parameter p = reader.GetParameter(ph);
                                if (p.SequenceNumber > 0)
                                {
                                    ValidateNamedChild(dllPath, propDocId, propEl, "param", reader.GetString(p.Name), errors);
                                }
                            }
                            ValidateReturns(dllPath, propDocId, propEl, errors);
                        }
                    }
                }

                foreach (MethodDefinitionHandle methodHandle in td.GetMethods())
                {
                    if (propertyAccessorHandles.Contains(methodHandle))
                    {
                        continue;
                    }
                    MethodDefinition md = reader.GetMethodDefinition(methodHandle);
                    string methodName = reader.GetString(md.Name);
                    if (methodName == ".cctor" || methodName.StartsWith("<", StringComparison.Ordinal) || HasCompilerGeneratedAttribute(reader, md.GetCustomAttributes()))
                    {
                        continue;
                    }

                    string xmlMethodName = methodName == ".ctor" ? "#ctor" : methodName;
                    MethodSignature<string> sig = md.DecodeSignature(provider, null);
                    int genericArity = md.GetGenericParameters().Count;

                    var idBuilder = new StringBuilder();
                    idBuilder.Append("M:").Append(fullTypeName).Append('.').Append(xmlMethodName);
                    if (genericArity > 0)
                    {
                        idBuilder.Append("``").Append(genericArity.ToString(CultureInfo.InvariantCulture));
                    }
                    if (sig.ParameterTypes.Length > 0)
                    {
                        idBuilder.Append('(').Append(string.Join(",", sig.ParameterTypes)).Append(')');
                    }
                    string methodDocId = idBuilder.ToString();
                    verifiedCount++;

                    if (!members.TryGetValue(methodDocId, out XElement? methodEl))
                    {
                        errors.Add($"{Path.GetFileName(dllPath)}: missing XML doc for {methodDocId}");
                        continue;
                    }

                    ValidateSummary(dllPath, methodDocId, methodEl, errors);

                    foreach (GenericParameterHandle gpHandle in md.GetGenericParameters())
                    {
                        string gpName = reader.GetString(reader.GetGenericParameter(gpHandle).Name);
                        ValidateNamedChild(dllPath, methodDocId, methodEl, "typeparam", gpName, errors);
                    }

                    foreach (ParameterHandle paramHandle in md.GetParameters())
                    {
                        Parameter p = reader.GetParameter(paramHandle);
                        if (p.SequenceNumber == 0)
                        {
                            continue;
                        }
                        string paramName = reader.GetString(p.Name);
                        if (!string.IsNullOrEmpty(paramName))
                        {
                            ValidateNamedChild(dllPath, methodDocId, methodEl, "param", paramName, errors);
                        }
                    }

                    if (methodName != ".ctor" && sig.ReturnType != "System.Void")
                    {
                        ValidateReturns(dllPath, methodDocId, methodEl, errors);
                    }
                }
            }

            return verifiedCount;
        }

        /// <summary>Computes the Roslyn XML doc full dotted type name for a type definition handle.</summary>
        /// <param name="reader">Metadata reader owning the type.</param>
        /// <param name="handle">Type definition handle.</param>
        /// <returns>The full dotted type name including enclosing types.</returns>
        internal static string GetFullTypeName(MetadataReader reader, TypeDefinitionHandle handle)
        {
            TypeDefinition td = reader.GetTypeDefinition(handle);
            string name = reader.GetString(td.Name);
            if (td.IsNested)
            {
                return GetFullTypeName(reader, td.GetDeclaringType()) + "." + name;
            }
            string ns = reader.GetString(td.Namespace);
            return string.IsNullOrEmpty(ns) ? name : ns + "." + name;
        }

        /// <summary>Determines whether a type definition derives directly from System.Enum.</summary>
        /// <param name="reader">Metadata reader.</param>
        /// <param name="td">Type definition to inspect.</param>
        /// <returns>True when the type is an enumeration.</returns>
        private static bool IsEnumType(MetadataReader reader, TypeDefinition td)
        {
            if (td.BaseType.IsNil)
            {
                return false;
            }
            if (td.BaseType.Kind == HandleKind.TypeDefinition)
            {
                return GetFullTypeName(reader, (TypeDefinitionHandle)td.BaseType) == "System.Enum";
            }
            if (td.BaseType.Kind == HandleKind.TypeReference)
            {
                TypeReference tr = reader.GetTypeReference((TypeReferenceHandle)td.BaseType);
                return reader.GetString(tr.Namespace) == "System" && reader.GetString(tr.Name) == "Enum";
            }
            return false;
        }

        /// <summary>Checks whether a metadata element carries System.Runtime.CompilerServices.CompilerGeneratedAttribute.</summary>
        /// <param name="reader">Metadata reader.</param>
        /// <param name="attributes">Custom attribute handle collection.</param>
        /// <returns>True if marked compiler-generated.</returns>
        private static bool HasCompilerGeneratedAttribute(MetadataReader reader, CustomAttributeHandleCollection attributes)
        {
            foreach (CustomAttributeHandle ah in attributes)
            {
                CustomAttribute ca = reader.GetCustomAttribute(ah);
                if (ca.Constructor.Kind == HandleKind.MemberReference)
                {
                    MemberReference mr = reader.GetMemberReference((MemberReferenceHandle)ca.Constructor);
                    if (mr.Parent.Kind == HandleKind.TypeReference)
                    {
                        TypeReference tr = reader.GetTypeReference((TypeReferenceHandle)mr.Parent);
                        if (reader.GetString(tr.Name) == "CompilerGeneratedAttribute")
                        {
                            return true;
                        }
                    }
                }
                else if (ca.Constructor.Kind == HandleKind.MethodDefinition)
                {
                    MethodDefinition md = reader.GetMethodDefinition((MethodDefinitionHandle)ca.Constructor);
                    TypeDefinition td = reader.GetTypeDefinition(md.GetDeclaringType());
                    if (reader.GetString(td.Name) == "CompilerGeneratedAttribute")
                    {
                        return true;
                    }
                }
            }
            return false;
        }

        /// <summary>Validates that a member element contains a non-empty summary tag.</summary>
        /// <param name="dllPath">Assembly path for error reporting.</param>
        /// <param name="docId">XML doc member identifier.</param>
        /// <param name="element">Member XML element.</param>
        /// <param name="errors">Error accumulator list.</param>
        private static void ValidateSummary(string dllPath, string docId, XElement element, List<string> errors)
        {
            XElement? summary = element.Element("summary");
            if (summary == null || string.IsNullOrWhiteSpace(summary.Value))
            {
                errors.Add($"{Path.GetFileName(dllPath)}: empty <summary> for {docId}");
            }
        }

        /// <summary>Validates that a named param or typeparam element exists with non-empty text.</summary>
        /// <param name="dllPath">Assembly path for error reporting.</param>
        /// <param name="docId">XML doc member identifier.</param>
        /// <param name="element">Member XML element.</param>
        /// <param name="tagName">Tag name (param or typeparam).</param>
        /// <param name="expectedName">Expected name attribute value.</param>
        /// <param name="errors">Error accumulator list.</param>
        private static void ValidateNamedChild(string dllPath, string docId, XElement element, string tagName, string expectedName, List<string> errors)
        {
            XElement? match = element.Elements(tagName).FirstOrDefault(e => e.Attribute("name")?.Value == expectedName);
            if (match == null || string.IsNullOrWhiteSpace(match.Value))
            {
                errors.Add($"{Path.GetFileName(dllPath)}: missing <{tagName} name=\"{expectedName}\"> on {docId}");
            }
        }

        /// <summary>Validates that a non-void member contains a non-empty returns tag.</summary>
        /// <param name="dllPath">Assembly path for error reporting.</param>
        /// <param name="docId">XML doc member identifier.</param>
        /// <param name="element">Member XML element.</param>
        /// <param name="errors">Error accumulator list.</param>
        private static void ValidateReturns(string dllPath, string docId, XElement element, List<string> errors)
        {
            XElement? ret = element.Element("returns");
            if (ret == null || string.IsNullOrWhiteSpace(ret.Value))
            {
                errors.Add($"{Path.GetFileName(dllPath)}: missing <returns> on {docId}");
            }
        }

        /// <summary>Verifies zero non-XML comments, zero forbidden XML prose punctuation, and complete XML docs on tools/*.cs.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="errors">Error accumulator list.</param>
        private static void AuditSourceCommentsAndToolsXml(string repoRoot, List<string> errors)
        {
            string[] roots = [Path.Combine(repoRoot, "src"), Path.Combine(repoRoot, "tests"), Path.Combine(repoRoot, "tools")];
            var memberDeclRx = new Regex(@"^\s*(public|internal|private|protected)\s+(static\s+|sealed\s+|readonly\s+|unsafe\s+|const\s+|abstract\s+)*(class|struct|enum|interface|[A-Za-z0-9_<>\[\]\*\?]+\s+[A-Za-z_][A-Za-z0-9_]*)", RegexOptions.Compiled);

            foreach (string root in roots)
            {
                if (!Directory.Exists(root))
                {
                    continue;
                }
                foreach (string file in Directory.EnumerateFiles(root, "*.cs", SearchOption.AllDirectories))
                {
                    if (file.Contains("/obj/") || file.Contains("/bin/"))
                    {
                        continue;
                    }
                    string[] lines = File.ReadAllLines(file);
                    bool isToolFile = file.StartsWith(Path.Combine(repoRoot, "tools"), StringComparison.Ordinal);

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

                        if (isToolFile && memberDeclRx.IsMatch(lines[i]))
                        {
                            bool hasDoc = false;
                            for (int back = i - 1; back >= 0; back--)
                            {
                                string prev = lines[back].Trim();
                                if (prev.StartsWith("[", StringComparison.Ordinal))
                                {
                                    continue;
                                }
                                hasDoc = prev.StartsWith("///", StringComparison.Ordinal);
                                break;
                            }
                            if (!hasDoc)
                            {
                                errors.Add($"{file}:{i + 1}: missing XML doc on tool declaration");
                            }
                        }
                    }
                }
            }
        }

        /// <summary>Checks whether /dev/kvm is accessible for hardware-accelerated QEMU verification.</summary>
        /// <returns>True if /dev/kvm can be opened for read/write.</returns>
        private static bool CanAccessKvm()
        {
            try
            {
                using var fs = new FileStream("/dev/kvm", FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
                return true;
            }
            catch
            {
                return false;
            }
        }

        /// <summary>Computes the lowercase hexadecimal SHA-256 digest of a file.</summary>
        /// <param name="filePath">Path to the file to hash.</param>
        /// <returns>64-character lowercase hex SHA-256 string.</returns>
        private static string ComputeSha256(string filePath)
        {
            using FileStream fs = File.OpenRead(filePath);
            byte[] hash = SHA256.HashData(fs);
            return Convert.ToHexString(hash).ToLowerInvariant();
        }

        /// <summary>Statically verifies PE32+ headers, 4 KiB section alignment, strict W^X, and binary size budget.</summary>
        /// <param name="efiPath">Path to BOOTX64.EFI.</param>
        /// <param name="maxBytes">Maximum permitted binary size in bytes.</param>
        private static void VerifyPe32PlusWxAndSize(string efiPath, int maxBytes)
        {
            byte[] bytes = File.ReadAllBytes(efiPath);
            if (bytes.Length > maxBytes)
            {
                throw new InvalidOperationException($"BOOTX64.EFI size {bytes.Length} exceeds budget {maxBytes}");
            }
            if (BitConverter.ToUInt16(bytes, 0) != 0x5A4D)
            {
                throw new InvalidOperationException("BOOTX64.EFI missing MZ header");
            }
            int peOffset = BitConverter.ToInt32(bytes, 0x3C);
            if (BitConverter.ToUInt32(bytes, peOffset) != 0x00004550u)
            {
                throw new InvalidOperationException("BOOTX64.EFI missing PE signature");
            }
            ushort sectionCount = BitConverter.ToUInt16(bytes, peOffset + 6);
            ushort optHeaderSize = BitConverter.ToUInt16(bytes, peOffset + 20);
            uint sectionAlign = BitConverter.ToUInt32(bytes, peOffset + 24 + 32);
            if (sectionAlign < 4096)
            {
                throw new InvalidOperationException($"SectionAlignment {sectionAlign} < 4096");
            }
            int secTable = peOffset + 24 + optHeaderSize;
            for (int i = 0; i < sectionCount; i++)
            {
                int off = secTable + (i * 40);
                string name = Encoding.ASCII.GetString(bytes, off, 8).TrimEnd('\0');
                uint chars = BitConverter.ToUInt32(bytes, off + 36);
                bool exec = (chars & 0x20000000u) != 0;
                bool write = (chars & 0x80000000u) != 0;
                if (exec && write)
                {
                    throw new InvalidOperationException($"PE section {name} violates W^X (RWX)");
                }
            }
            Console.WriteLine($"[VERIFY] PE32+ W^X ok ({sectionCount} sections, align={sectionAlign}, size={bytes.Length} bytes)");
        }

        /// <summary>Verifies that Ring-0 executable lines (excluding blank and /// XML doc lines) stay within budget.</summary>
        /// <param name="srcDir">Path to the src/ directory.</param>
        /// <param name="maxLines">Maximum allowed executable Ring-0 lines.</param>
        private static void VerifyRing0LineBudget(string srcDir, int maxLines)
        {
            int execLines = 0;
            int docLines = 0;
            foreach (string file in Directory.EnumerateFiles(srcDir, "*.*", SearchOption.AllDirectories))
            {
                if (file.EndsWith(".cs", StringComparison.OrdinalIgnoreCase) || file.EndsWith(".S", StringComparison.Ordinal))
                {
                    if (file.Contains("/obj/") || file.Contains("/bin/"))
                    {
                        continue;
                    }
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
            }
            if (execLines > maxLines)
            {
                throw new InvalidOperationException($"Ring-0 executable LoC {execLines} exceeds budget {maxLines}");
            }
            Console.WriteLine($"[VERIFY] Ring-0 executable LoC ok ({execLines} / {maxLines} exec lines, {docLines} XML doc lines)");
        }

        /// <summary>Executes an external command and throws on non-zero exit status.</summary>
        /// <param name="fileName">Executable file name or path.</param>
        /// <param name="args">Ordered command arguments.</param>
        /// <param name="workDir">Working directory for the child process.</param>
        private static void RunChecked(string fileName, string[] args, string workDir)
        {
            var psi = new ProcessStartInfo(fileName)
            {
                WorkingDirectory = workDir,
                UseShellExecute = false
            };
            foreach (string arg in args)
            {
                psi.ArgumentList.Add(arg);
            }
            using Process proc = Process.Start(psi) ?? throw new InvalidOperationException($"Failed to launch {fileName}");
            proc.WaitForExit();
            if (proc.ExitCode != 0)
            {
                throw new InvalidOperationException($"{fileName} exited with code {proc.ExitCode}");
            }
        }
    }
}
