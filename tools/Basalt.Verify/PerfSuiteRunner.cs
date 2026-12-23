using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.Json;

namespace Basalt.Verify
{
    /// <summary>Runs the unified Ring-0, Pico trap-and-reflect, and Ring-3 command/service load-tier performance suite across idle, light, and heavy contention tiers and emits structured reports.</summary>
    internal static class PerfSuiteRunner
    {
        /// <summary>Dedicated deterministic seed selecting SystemPerfBenchRunner inside SYSQUAL.EXE.</summary>
        private const string PerfR3SeedHex = "0x5045524600000001";

        /// <summary>Canonical display names for load tiers 0, 1, and 2.</summary>
        private static readonly string[] TierNames = ["idle", "light", "heavy"];

        /// <summary>Indented JSON serialization options for performance baseline and report files.</summary>
        private static readonly JsonSerializerOptions JsonOptions = new()
        {
            WriteIndented = true
        };

        /// <summary>Executes x86_64 perf-r0 (kpti=off and kpti=on), x86_64 perf-r3, and optional ARM64 perf-r0 benchmarks against verified immutable EFI binaries.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="imageBuilderDll">Compiled Basalt.ImageBuilder.dll path.</param>
        /// <param name="bootEfi">Immutable BOOTX64.EFI path.</param>
        /// <param name="arm64BootEfi">Immutable BOOTAA64.EFI path.</param>
        /// <param name="expectedSha256">Verified SHA-256 digest of BOOTX64.EFI.</param>
        /// <param name="options">Parsed verifier and perf-suite options.</param>
        internal static void RunAll(
            string repoRoot,
            string imageBuilderDll,
            string bootEfi,
            string arm64BootEfi,
            string expectedSha256,
            VerifyOptions options)
        {
            string r0Serial = RunX64PerfProfile(
                repoRoot,
                imageBuilderDll,
                bootEfi,
                expectedSha256,
                "perf-r0",
                $"root=KERNCHK profile=12 seed={options.SeedHex}",
                attachStorage: false,
                allowExit67: false,
                timeoutMs: 60000);
            List<TelemetryEvent> r0Events = TelemetryParser.Parse(r0Serial);
            TelemetryParser.RequirePass(r0Events, "perf_r0", "complete");
            TelemetryEvent r0Audit = TelemetryParser.RequirePass(r0Events, "perf_r0", "audit");
            if (r0Audit.GetUInt64("delta") != 0UL)
            {
                throw new InvalidOperationException("perf-r0 (kpti=off) reported non-zero frame audit delta");
            }

            string r0KptiSerial = RunX64PerfProfile(
                repoRoot,
                imageBuilderDll,
                bootEfi,
                expectedSha256,
                "perf-r0-kpti",
                $"root=KERNCHK profile=12 kpti=on seed={options.SeedHex}",
                attachStorage: false,
                allowExit67: false,
                timeoutMs: 90000);
            List<TelemetryEvent> r0KptiEvents = TelemetryParser.Parse(r0KptiSerial);
            TelemetryParser.RequirePass(r0KptiEvents, "perf_r0", "complete");
            TelemetryEvent r0KptiCtx = TelemetryParser.RequirePass(r0KptiEvents, "smp", "context_isolation");
            if (r0KptiCtx.GetUInt64("kpti") != 1UL)
            {
                throw new InvalidOperationException("perf-r0-kpti expected context_isolation kpti=1");
            }
            TelemetryEvent r0KptiAudit = TelemetryParser.RequirePass(r0KptiEvents, "perf_r0", "audit");
            if (r0KptiAudit.GetUInt64("delta") != 0UL)
            {
                throw new InvalidOperationException("perf-r0-kpti reported non-zero frame audit delta");
            }

            string r3Serial = RunX64PerfProfile(
                repoRoot,
                imageBuilderDll,
                bootEfi,
                expectedSha256,
                "perf-r3",
                $"root=SUPERVISOR profile=default auto_halt=0 seed={PerfR3SeedHex}",
                attachStorage: true,
                allowExit67: false,
                timeoutMs: 120000);
            List<TelemetryEvent> r3Events = TelemetryParser.Parse(r3Serial);
            TelemetryParser.RequirePass(r3Events, "perf_r3", "complete");
            TelemetryEvent r3Audit = TelemetryParser.RequirePass(r3Events, "perf_r3", "audit");
            if (r3Audit.GetUInt64("delta") != 0UL)
            {
                throw new InvalidOperationException("perf-r3 reported non-zero live kernel audit delta");
            }

            List<PerfMetricSample> allSamples = [];
            CollectSamples(r0Events, "perf_r0", "x64", kpti: false, allSamples);
            CollectSamples(r0KptiEvents, "perf_r0", "x64", kpti: true, allSamples);
            CollectSamples(r3Events, "perf_r3", "x64", kpti: false, allSamples);

            if (options.SoakIncludeArm64)
            {
                string armSerial = QemuArm64CheckRunner.RunPerfR0(repoRoot, imageBuilderDll, arm64BootEfi, options.SeedHex);
                List<TelemetryEvent> armEvents = TelemetryParser.Parse(armSerial);
                TelemetryParser.RequirePass(armEvents, "perf_r0", "complete");
                TelemetryEvent armAudit = TelemetryParser.RequirePass(armEvents, "perf_r0", "audit");
                if (armAudit.GetUInt64("delta") != 0UL)
                {
                    throw new InvalidOperationException("arm64 perf-r0 reported non-zero frame audit delta");
                }
                CollectSamples(armEvents, "perf_r0", "arm64", kpti: false, allSamples);
            }

            ulong tscHz = TelemetryParser.RequirePass(r0Events, "perf_r0", "env").GetUInt64("tsc_hz");
            var report = new PerfSuiteReport
            {
                TimestampUtc = DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture),
                Seed = options.SeedHex,
                BootX64Sha256 = expectedSha256,
                TscHz = tscHz,
                Metrics = allSamples
            };

            PrintSummaryTables(allSamples);
            PrintBottleneckRanking(allSamples);

            string reportPath = Path.Combine(repoRoot, "artifacts", "perf-report.json");
            File.WriteAllText(reportPath, JsonSerializer.Serialize(report, JsonOptions));
            Console.WriteLine($"[PERF] Wrote structured report to {reportPath} ({allSamples.Count} tier samples)");

            if (options.PerfSaveBaseline)
            {
                string baselinePath = Path.Combine(repoRoot, "docs", "perf-baseline.json");
                File.WriteAllText(baselinePath, JsonSerializer.Serialize(report, JsonOptions));
                Console.WriteLine($"[PERF] Updated baseline at {baselinePath}");
            }

            if (!string.IsNullOrEmpty(options.PerfComparePath))
            {
                string comparePath = Path.IsPathRooted(options.PerfComparePath)
                    ? options.PerfComparePath
                    : Path.Combine(repoRoot, options.PerfComparePath);
                CompareAgainstBaseline(comparePath, allSamples);
            }
        }

        /// <summary>Repacks BOOT.CFG for one x86_64 perf profile, verifies BOOTX64.EFI immutability, and executes QEMU.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="imageBuilderDll">Compiled Basalt.ImageBuilder.dll path.</param>
        /// <param name="bootEfi">Immutable BOOTX64.EFI path.</param>
        /// <param name="expectedSha256">Expected immutable BOOTX64.EFI SHA-256 digest.</param>
        /// <param name="modeLabel">Log filename label.</param>
        /// <param name="bootCfg">BOOT.CFG payload string.</param>
        /// <param name="attachStorage">True to attach NVMe, VT-d, VirtIO-GPU, and I/O peripherals for Ring-3 service benchmarks.</param>
        /// <param name="allowExit67">True when Supervisor qualification sentinel exit code 67 is allowed.</param>
        /// <param name="timeoutMs">Maximum wall-clock milliseconds allowed for QEMU.</param>
        /// <returns>Complete captured COM1 serial output.</returns>
        private static string RunX64PerfProfile(
            string repoRoot,
            string imageBuilderDll,
            string bootEfi,
            string expectedSha256,
            string modeLabel,
            string bootCfg,
            bool attachStorage,
            bool allowExit67,
            int timeoutMs)
        {
            ProcessRunner.RunChecked("dotnet", [
                imageBuilderDll,
                "--repack-cfg-only",
                "--boot-cfg", bootCfg
            ], repoRoot);

            if (!string.Equals(ProcessRunner.ComputeSha256(bootEfi), expectedSha256, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Repack modified BOOTX64.EFI unexpectedly during {modeLabel}");
            }

            return QemuCheckRunner.LaunchQemuAndReadSerial(
                repoRoot,
                modeLabel,
                attachNvme: attachStorage,
                enableVtd: attachStorage,
                timeoutMs: timeoutMs,
                attachVirtioGpu: false,
                attachIoPeripherals: attachStorage,
                enableAmdVi: false,
                allowExit67: allowExit67);
        }

        /// <summary>Extracts every per-tier latency or throughput event from <paramref name="events"/> matching <paramref name="stage"/>.</summary>
        /// <param name="events">Parsed QEMU telemetry events.</param>
        /// <param name="stage">Target stage name (perf_r0 or perf_r3).</param>
        /// <param name="arch">Target architecture label (x64 or arm64).</param>
        /// <param name="kpti">True when KPTI page-table isolation was active.</param>
        /// <param name="dest">Destination metric list.</param>
        private static void CollectSamples(
            List<TelemetryEvent> events,
            string stage,
            string arch,
            bool kpti,
            List<PerfMetricSample> dest)
        {
            foreach (TelemetryEvent ev in events)
            {
                if (!string.Equals(ev.Stage, stage, StringComparison.Ordinal) ||
                    !string.Equals(ev.Status, "pass", StringComparison.Ordinal) ||
                    !ev.Fields.ContainsKey("tier"))
                {
                    continue;
                }

                ulong tierIdx = ev.GetUInt64("tier");
                string tierName = tierIdx < (ulong)TierNames.Length ? TierNames[tierIdx] : $"tier{tierIdx}";
                string metricName = StripTierSuffix(ev.Gate, tierName);
                ulong kmsgs = ev.Fields.ContainsKey("kmsgs_per_sec") ? ev.GetUInt64("kmsgs_per_sec") : 0UL;
                dest.Add(new PerfMetricSample
                {
                    Stage = stage,
                    Arch = arch,
                    Kpti = kpti,
                    Metric = metricName,
                    Tier = tierName,
                    Samples = ev.GetUInt64("samples"),
                    P50Cycles = ev.GetUInt64("p50_cyc"),
                    P95Cycles = ev.GetUInt64("p95_cyc"),
                    P99Cycles = ev.GetUInt64("p99_cyc"),
                    MaxCycles = ev.GetUInt64("max_cyc"),
                    P50Ns = ev.GetUInt64("p50_ns"),
                    P99Ns = ev.GetUInt64("p99_ns"),
                    MaxNs = ev.GetUInt64("max_ns"),
                    KMsgsPerSec = kmsgs
                });
            }
        }

        /// <summary>Strips a trailing <c>_idle</c>, <c>_light</c>, or <c>_heavy</c> suffix from a per-tier telemetry gate name.</summary>
        /// <param name="gate">Raw telemetry gate identifier.</param>
        /// <param name="tierName">Resolved tier label.</param>
        /// <returns>Base metric identifier.</returns>
        private static string StripTierSuffix(string gate, string tierName)
        {
            string suffix = "_" + tierName;
            return gate.EndsWith(suffix, StringComparison.Ordinal)
                ? gate[..^suffix.Length]
                : gate;
        }

        /// <summary>Prints aligned idle/light/heavy summary tables for Ring-0/Pico (with KPTI delta) and Ring-3 commands/services.</summary>
        /// <param name="samples">Collected performance samples.</param>
        private static void PrintSummaryTables(List<PerfMetricSample> samples)
        {
            Console.WriteLine();
            Console.WriteLine("[PERF] === Ring-0 & Pico Load-Tier Latency (x64 KVM, kpti=off vs kpti=on) ===");
            Console.WriteLine($"{"Metric",-24} {"Idle p50/p99 (ns)",20} {"Light p50/p99 (ns)",20} {"Heavy p50/p99 (ns)",20} {"KPTI Idle",12} {"Heavy/Idle",10}");

            string[] r0Metrics = samples
                .Where(s => s.Stage == "perf_r0" && s.Arch == "x64" && !s.Kpti)
                .Select(s => s.Metric)
                .Distinct(StringComparer.Ordinal)
                .ToArray();

            foreach (string m in r0Metrics)
            {
                PerfMetricSample? idle = Find(samples, "perf_r0", "x64", false, m, "idle");
                PerfMetricSample? light = Find(samples, "perf_r0", "x64", false, m, "light");
                PerfMetricSample? heavy = Find(samples, "perf_r0", "x64", false, m, "heavy");
                PerfMetricSample? kptiIdle = Find(samples, "perf_r0", "x64", true, m, "idle");
                string kptiDelta = FormatDeltaPct(idle?.P50Cycles ?? 0UL, kptiIdle?.P50Cycles ?? 0UL);
                string ratio = FormatRatio(idle?.P50Ns ?? 0UL, heavy?.P50Ns ?? 0UL);
                Console.WriteLine(
                    $"{m,-24} {FormatPair(idle),20} {FormatPair(light),20} {FormatPair(heavy),20} {kptiDelta,12} {ratio,10}");
            }

            Console.WriteLine();
            Console.WriteLine("[PERF] === Ring-3 Console Commands & Service RPCs (x64 KVM, microseconds) ===");
            Console.WriteLine($"{"Metric",-24} {"Idle p50/p99 (us)",20} {"Light p50/p99 (us)",20} {"Heavy p50/p99 (us)",20} {"Heavy Max",12} {"Heavy/Idle",10}");

            string[] r3Metrics = samples
                .Where(s => s.Stage == "perf_r3" && s.Arch == "x64")
                .Select(s => s.Metric)
                .Distinct(StringComparer.Ordinal)
                .ToArray();

            foreach (string m in r3Metrics)
            {
                PerfMetricSample? idle = Find(samples, "perf_r3", "x64", false, m, "idle");
                PerfMetricSample? light = Find(samples, "perf_r3", "x64", false, m, "light");
                PerfMetricSample? heavy = Find(samples, "perf_r3", "x64", false, m, "heavy");
                string heavyMaxUs = heavy != null ? $"{heavy.MaxNs / 1000.0:F1}us" : "n/a";
                string ratio = FormatRatio(idle?.P50Ns ?? 0UL, heavy?.P50Ns ?? 0UL);
                Console.WriteLine(
                    $"{m,-24} {FormatPairUs(idle),20} {FormatPairUs(light),20} {FormatPairUs(heavy),20} {heavyMaxUs,12} {ratio,10}");
            }

            string[] armMetrics = samples
                .Where(s => s.Stage == "perf_r0" && s.Arch == "arm64")
                .Select(s => s.Metric)
                .Distinct(StringComparer.Ordinal)
                .ToArray();
            if (armMetrics.Length > 0)
            {
                Console.WriteLine();
                Console.WriteLine("[PERF] === Ring-0 Load-Tier Latency (ARM64 TCG, nanoseconds) ===");
                Console.WriteLine($"{"Metric",-24} {"Idle p50/p99 (ns)",20} {"Light p50/p99 (ns)",20} {"Heavy p50/p99 (ns)",20} {"Heavy/Idle",10}");
                foreach (string m in armMetrics)
                {
                    PerfMetricSample? idle = Find(samples, "perf_r0", "arm64", false, m, "idle");
                    PerfMetricSample? light = Find(samples, "perf_r0", "arm64", false, m, "light");
                    PerfMetricSample? heavy = Find(samples, "perf_r0", "arm64", false, m, "heavy");
                    string ratio = FormatRatio(idle?.P50Ns ?? 0UL, heavy?.P50Ns ?? 0UL);
                    Console.WriteLine($"{m,-24} {FormatPair(idle),20} {FormatPair(light),20} {FormatPair(heavy),20} {ratio,10}");
                }
            }
        }

        /// <summary>Prints the top KPTI overheads and heavy-load tail-latency amplification hotspots.</summary>
        /// <param name="samples">Collected performance samples.</param>
        private static void PrintBottleneckRanking(List<PerfMetricSample> samples)
        {
            Console.WriteLine();
            Console.WriteLine("[PERF] === Top KPTI Overheads & Heavy-Load Tail Amplification ===");

            var kptiRanked = samples
                .Where(s => s.Stage == "perf_r0" && s.Arch == "x64" && !s.Kpti && s.Tier == "idle" && s.P50Cycles > 0UL)
                .Select(s =>
                {
                    PerfMetricSample? k = Find(samples, "perf_r0", "x64", true, s.Metric, "idle");
                    double pct = k != null ? ((double)k.P50Cycles - s.P50Cycles) * 100.0 / s.P50Cycles : 0.0;
                    long deltaCyc = k != null ? (long)k.P50Cycles - (long)s.P50Cycles : 0L;
                    return (s.Metric, pct, deltaCyc);
                })
                .OrderByDescending(x => x.pct)
                .Take(5);

            foreach ((string metric, double pct, long deltaCyc) in kptiRanked)
            {
                Console.WriteLine($"[PERF-KPTI] {metric,-24} delta={deltaCyc:+0;-0;0} cyc ({pct:+0.0;-0.0;0.0}%)");
            }

            var tailRanked = samples
                .Where(s => s.Arch == "x64" && !s.Kpti && s.Tier == "idle" && s.P50Ns > 0UL)
                .Select(s =>
                {
                    PerfMetricSample? h = Find(samples, s.Stage, "x64", false, s.Metric, "heavy");
                    double amp = h != null ? (double)h.P99Ns / s.P50Ns : 0.0;
                    return (s.Stage, s.Metric, amp, IdleP50Ns: s.P50Ns, HeavyP99Ns: h?.P99Ns ?? 0UL);
                })
                .OrderByDescending(x => x.amp)
                .Take(5);

            foreach ((string stage, string metric, double amp, ulong idleP50, ulong heavyP99) in tailRanked)
            {
                Console.WriteLine(
                    $"[PERF-TAIL] {stage}/{metric,-22} heavy_p99/idle_p50={amp:F2}x (idle_p50={idleP50}ns heavy_p99={heavyP99}ns)");
            }
        }

        /// <summary>Compares the current run against a prior saved JSON baseline and prints per-metric p50/p99 deltas.</summary>
        /// <param name="baselinePath">Path to the prior JSON baseline file.</param>
        /// <param name="current">Current run performance samples.</param>
        private static void CompareAgainstBaseline(string baselinePath, List<PerfMetricSample> current)
        {
            if (!File.Exists(baselinePath))
            {
                throw new FileNotFoundException($"Baseline file not found: {baselinePath}", baselinePath);
            }
            PerfSuiteReport? baseline = JsonSerializer.Deserialize<PerfSuiteReport>(File.ReadAllText(baselinePath));
            if (baseline == null || baseline.Metrics.Count == 0)
            {
                throw new InvalidOperationException($"Invalid or empty baseline JSON: {baselinePath}");
            }

            Console.WriteLine();
            Console.WriteLine($"[PERF] === Delta vs Baseline ({baselinePath}) ===");
            foreach (PerfMetricSample cur in current.Where(s => s.Tier == "idle" || s.Tier == "heavy"))
            {
                PerfMetricSample? prev = Find(baseline.Metrics, cur.Stage, cur.Arch, cur.Kpti, cur.Metric, cur.Tier);
                if (prev == null || prev.P50Ns == 0UL)
                {
                    continue;
                }
                string p50D = FormatDeltaPct(prev.P50Ns, cur.P50Ns);
                string p99D = FormatDeltaPct(prev.P99Ns, cur.P99Ns);
                string kptiTag = cur.Kpti ? "kpti" : "std";
                Console.WriteLine($"[PERF-DIFF] {cur.Stage}/{cur.Metric,-22} {cur.Tier,-5} {kptiTag,-4} p50={p50D,8} p99={p99D,8}");
            }
        }

        /// <summary>Looks up a matching metric sample by stage, architecture, KPTI mode, metric name, and load tier.</summary>
        /// <param name="list">Collection of samples.</param>
        /// <param name="stage">Stage name.</param>
        /// <param name="arch">Architecture name.</param>
        /// <param name="kpti">KPTI active flag.</param>
        /// <param name="metric">Metric gate name.</param>
        /// <param name="tier">Load tier name.</param>
        /// <returns>Matching sample, or null if absent.</returns>
        private static PerfMetricSample? Find(
            List<PerfMetricSample> list,
            string stage,
            string arch,
            bool kpti,
            string metric,
            string tier) =>
            list.FirstOrDefault(s =>
                s.Stage == stage &&
                s.Arch == arch &&
                s.Kpti == kpti &&
                s.Metric == metric &&
                s.Tier == tier);

        /// <summary>Formats a p50/p99 nanosecond pair for table display.</summary>
        /// <param name="s">Sample to format, or null.</param>
        /// <returns>Formatted string.</returns>
        private static string FormatPair(PerfMetricSample? s) =>
            s == null ? "n/a" : $"{s.P50Ns}/{s.P99Ns}";

        /// <summary>Formats a p50/p99 microsecond pair for table display.</summary>
        /// <param name="s">Sample to format, or null.</param>
        /// <returns>Formatted string.</returns>
        private static string FormatPairUs(PerfMetricSample? s) =>
            s == null ? "n/a" : $"{s.P50Ns / 1000.0:F1}/{s.P99Ns / 1000.0:F1}";

        /// <summary>Formats percentage delta from <paramref name="before"/> to <paramref name="after"/>.</summary>
        /// <param name="before">Baseline value.</param>
        /// <param name="after">Measured value.</param>
        /// <returns>Signed percentage string.</returns>
        private static string FormatDeltaPct(ulong before, ulong after)
        {
            if (before == 0UL || after == 0UL)
            {
                return "n/a";
            }
            double pct = ((double)after - before) * 100.0 / before;
            return $"{pct:+0.0;-0.0;0.0}%";
        }

        /// <summary>Formats the degradation ratio between <paramref name="idle"/> and <paramref name="heavy"/>.</summary>
        /// <param name="idle">Idle p50 value.</param>
        /// <param name="heavy">Heavy p50 value.</param>
        /// <returns>Multiplier string.</returns>
        private static string FormatRatio(ulong idle, ulong heavy)
        {
            if (idle == 0UL || heavy == 0UL)
            {
                return "n/a";
            }
            return $"{(double)heavy / idle:F2}x";
        }

        /// <summary>JSON root object written by perf-suite reports and baselines.</summary>
        internal sealed class PerfSuiteReport
        {
            /// <summary>Initializes an empty <see cref="PerfSuiteReport"/> instance.</summary>
            public PerfSuiteReport()
            {
            }

            /// <summary>Gets or sets the ISO-8601 UTC capture timestamp.</summary>
            public string TimestampUtc { get; set; } = string.Empty;

            /// <summary>Gets or sets the deterministic 64-bit hexadecimal seed.</summary>
            public string Seed { get; set; } = string.Empty;

            /// <summary>Gets or sets the immutable BOOTX64.EFI SHA-256 digest.</summary>
            public string BootX64Sha256 { get; set; } = string.Empty;

            /// <summary>Gets or sets the calibrated x86_64 TSC frequency in Hz.</summary>
            public ulong TscHz { get; set; }

            /// <summary>Gets or sets all collected per-tier performance samples.</summary>
            public List<PerfMetricSample> Metrics { get; set; } = [];
        }

        /// <summary>Single measured metric entry for one stage, architecture, KPTI posture, and load tier.</summary>
        internal sealed class PerfMetricSample
        {
            /// <summary>Initializes an empty <see cref="PerfMetricSample"/> instance.</summary>
            public PerfMetricSample()
            {
            }

            /// <summary>Gets or sets the benchmark stage (perf_r0 or perf_r3).</summary>
            public string Stage { get; set; } = string.Empty;

            /// <summary>Gets or sets the target architecture (x64 or arm64).</summary>
            public string Arch { get; set; } = string.Empty;

            /// <summary>Gets or sets a value indicating whether KPTI page-table isolation was active.</summary>
            public bool Kpti { get; set; }

            /// <summary>Gets or sets the metric identifier.</summary>
            public string Metric { get; set; } = string.Empty;

            /// <summary>Gets or sets the load tier name (idle, light, or heavy).</summary>
            public string Tier { get; set; } = string.Empty;

            /// <summary>Gets or sets the sample count.</summary>
            public ulong Samples { get; set; }

            /// <summary>Gets or sets median latency in TSC cycles.</summary>
            public ulong P50Cycles { get; set; }

            /// <summary>Gets or sets 95th-percentile latency in TSC cycles.</summary>
            public ulong P95Cycles { get; set; }

            /// <summary>Gets or sets 99th-percentile latency in TSC cycles.</summary>
            public ulong P99Cycles { get; set; }

            /// <summary>Gets or sets worst-case latency in TSC cycles.</summary>
            public ulong MaxCycles { get; set; }

            /// <summary>Gets or sets median latency in nanoseconds.</summary>
            public ulong P50Ns { get; set; }

            /// <summary>Gets or sets 99th-percentile latency in nanoseconds.</summary>
            public ulong P99Ns { get; set; }

            /// <summary>Gets or sets worst-case latency in nanoseconds.</summary>
            public ulong MaxNs { get; set; }

            /// <summary>Gets or sets throughput in thousands of messages per second when applicable.</summary>
            public ulong KMsgsPerSec { get; set; }
        }
    }
}
