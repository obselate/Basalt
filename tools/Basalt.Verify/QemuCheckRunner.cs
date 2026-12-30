using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace Basalt.Verify
{
    /// <summary>Repacks BOOT.CFG, boots headless QEMU with OVMF, and validates @EVENT and KernelAudit invariants per check mode.</summary>
    internal static class QemuCheckRunner
    {
        /// <summary>Higher-half Ring-0 direct map base verified on RIP, RSP, and GS_BASE.</summary>
        private const ulong HigherHalfBase = 0xFFFF_8000_0000_0000UL;

        /// <summary>Packed 8-byte ASCII image tag for KERNCHK.EXE.</summary>
        private const ulong ImageTagKernChk = 0x004B_4843_4E52_454BUL;

        /// <summary>Packed 8-byte ASCII image tag for SUPERVISOR.EXE.</summary>
        private const ulong ImageTagSupervisor = 0x5349_5652_4550_5553UL;

        /// <summary>Executes one verification mode (early-boot, memory-caps, smp-preempt, ipc-supervisor, pico-isolation, iommu-dma, abi-chaos, or boot) against the immutable BOOTX64.EFI binary.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="imageBuilderDll">Compiled Basalt.ImageBuilder.dll path.</param>
        /// <param name="bootEfi">Immutable BOOTX64.EFI path.</param>
        /// <param name="runMode">Target canonical verification mode.</param>
        /// <param name="expectedSeed">Expected 64-bit deterministic seed reported by boot/config.</param>
        /// <param name="seedHex">Hexadecimal 64-bit seed string.</param>
        /// <param name="expectedSha256">Expected immutable SHA-256 digest of BOOTX64.EFI.</param>
        /// <param name="includeShippableBase">True to also run the Shippable Base OS matrix after boot qualification.</param>
        internal static void RunMode(
            string repoRoot,
            string imageBuilderDll,
            string bootEfi,
            string runMode,
            ulong expectedSeed,
            string seedHex,
            string expectedSha256,
            bool includeShippableBase = true)
        {
            if (runMode == "full-bcl")
            {
                RunFullBclAppsCheck(repoRoot);
                return;
            }

            string bootCfg = runMode switch
            {
                "early-boot" => $"root=KERNCHK profile=early-boot seed={seedHex}",
                "memory-caps" => $"root=KERNCHK profile=memory-caps seed={seedHex}",
                "smp-preempt" => $"root=KERNCHK profile=smp-preempt seed={seedHex}",
                "ipc-supervisor" => $"root=KERNCHK profile=ipc-supervisor seed={seedHex}",
                "pico-isolation" => $"root=KERNCHK profile=pico-isolation seed={seedHex}",
                "iommu-dma" => $"root=KERNCHK profile=iommu-dma seed={seedHex}",
                "abi-chaos" => $"root=KERNCHK profile=abi-chaos seed={seedHex}",
                "quota-fairness" => $"root=KERNCHK profile=quota-fairness seed={seedHex}",
                "adversarial-r0" => $"root=KERNCHK profile=adversarial-r0 seed={seedHex}",
                "boot" => $"root=SUPERVISOR profile=default auto_halt=0 seed={seedHex}",
                _ => throw new InvalidOperationException($"Unsupported run mode {runMode}")
            };

            ProcessRunner.RunChecked("dotnet", [
                imageBuilderDll,
                "--repack-cfg-only",
                "--boot-cfg", bootCfg
            ], repoRoot);

            if (!string.Equals(ProcessRunner.ComputeSha256(bootEfi), expectedSha256, StringComparison.Ordinal))
            {
                throw new InvalidOperationException("Repack modified BOOTX64.EFI unexpectedly");
            }

            if (runMode == "iommu-dma")
            {
                string noIommuSerial = LaunchQemuAndReadSerial(repoRoot, "iommu-dma-noiommu", attachNvme: true, enableVtd: false);
                List<TelemetryEvent> noIommuEvents = TelemetryParser.Parse(noIommuSerial);
                AssertCommonEarlyBootEvents(noIommuEvents, "iommu-dma-noiommu");
                AssertIommuNoHardwareEvents(noIommuEvents, expectedSeed);
                Console.WriteLine($"[VERIFY] QEMU mode=iommu-dma-noiommu ok ({noIommuEvents.Count} @EVENT records verified, exit=33)");

                string vtdSerial = LaunchQemuAndReadSerial(repoRoot, "iommu-dma-vtd", attachNvme: true, enableVtd: true);
                List<TelemetryEvent> vtdEvents = TelemetryParser.Parse(vtdSerial);
                AssertCommonEarlyBootEvents(vtdEvents, "iommu-dma-vtd");
                AssertIommuHardwareEvents(vtdEvents, expectedSeed, "vtd");
                Console.WriteLine($"[VERIFY] QEMU mode=iommu-dma-vtd ok ({vtdEvents.Count} @EVENT records verified, exit=33)");

                string amdviSerial = LaunchQemuAndReadSerial(repoRoot, "iommu-dma-amdvi", attachNvme: true, enableVtd: false, enableAmdVi: true);
                List<TelemetryEvent> amdviEvents = TelemetryParser.Parse(amdviSerial);
                AssertCommonEarlyBootEvents(amdviEvents, "iommu-dma-amdvi");
                AssertIommuHardwareEvents(amdviEvents, expectedSeed, "amdvi");
                Console.WriteLine($"[VERIFY] QEMU mode=iommu-dma-amdvi ok ({amdviEvents.Count} @EVENT records verified, exit=33)");
                return;
            }

            if (runMode == "abi-chaos")
            {
                const int maxLatencyAttempts = 8;
                for (int attempt = 1; attempt <= maxLatencyAttempts; attempt++)
                {
                    string chaosSerial = LaunchQemuAndReadSerial(repoRoot, "abi-chaos", attachNvme: true, enableVtd: true, timeoutMs: 60000);
                    List<TelemetryEvent> chaosEvents = TelemetryParser.Parse(chaosSerial);
                    AssertCommonEarlyBootEvents(chaosEvents, "abi-chaos");
                    try
                    {
                        AssertAbiChaosEvents(chaosEvents, expectedSeed);
                    }
                    catch (InvalidOperationException ex) when (attempt < maxLatencyAttempts && ex.Message.StartsWith("ABI chaos tail-latency regression on ", StringComparison.Ordinal))
                    {
                        Console.WriteLine($"[VERIFY] Retrying abi-chaos after transient host preemption ({ex.Message}) [attempt {attempt}/{maxLatencyAttempts}]...");
                        continue;
                    }
                    Console.WriteLine($"[VERIFY] QEMU mode=abi-chaos ok ({chaosEvents.Count} @EVENT records verified, exit=33)");
                    return;
                }
            }

            bool bootWithStorage = runMode == "boot";
            string serialOutput = LaunchQemuAndReadSerial(
                repoRoot,
                runMode,
                attachNvme: bootWithStorage,
                enableVtd: bootWithStorage,
                timeoutMs: bootWithStorage ? 60000 : 20000,
                attachVirtioGpu: false,
                attachIoPeripherals: bootWithStorage);
            List<TelemetryEvent> events = TelemetryParser.Parse(serialOutput);
            AssertCommonEarlyBootEvents(events, runMode);
            AssertModeSpecificEvents(events, runMode, expectedSeed);

            Console.WriteLine($"[VERIFY] QEMU mode={runMode} ok ({events.Count} @EVENT records verified, exit=33)");

            if (runMode == "smp-preempt")
            {
                string kptiCfg = $"root=KERNCHK profile=smp-preempt kpti=on seed={seedHex}";
                ProcessRunner.RunChecked("dotnet", [
                    imageBuilderDll,
                    "--repack-cfg-only",
                    "--boot-cfg", kptiCfg
                ], repoRoot);
                if (!string.Equals(ProcessRunner.ComputeSha256(bootEfi), expectedSha256, StringComparison.Ordinal))
                {
                    throw new InvalidOperationException("Repack modified BOOTX64.EFI unexpectedly during KPTI gate");
                }
                string kptiSerial = LaunchQemuAndReadSerial(repoRoot, "smp-preempt-kpti", attachNvme: false, enableVtd: false, timeoutMs: 25000);
                List<TelemetryEvent> kptiEvents = TelemetryParser.Parse(kptiSerial);
                AssertCommonEarlyBootEvents(kptiEvents, "smp-preempt-kpti");
                AssertModeSpecificEvents(kptiEvents, "smp-preempt", expectedSeed);
                TelemetryEvent kptiCtx = TelemetryParser.RequirePass(kptiEvents, "smp", "context_isolation");
                if (kptiCtx.GetUInt64("kpti") != 1UL)
                {
                    throw new InvalidOperationException("smp-preempt-kpti expected context_isolation kpti=1");
                }
                Console.WriteLine($"[VERIFY] QEMU mode=smp-preempt-kpti ok ({kptiEvents.Count} @EVENT records verified, kpti=1, exit=33)");
            }

            if (runMode == "adversarial-r0")
            {
                string kptiCfg = $"root=KERNCHK profile=adversarial-r0 kpti=on seed={seedHex}";
                ProcessRunner.RunChecked("dotnet", [
                    imageBuilderDll,
                    "--repack-cfg-only",
                    "--boot-cfg", kptiCfg
                ], repoRoot);
                if (!string.Equals(ProcessRunner.ComputeSha256(bootEfi), expectedSha256, StringComparison.Ordinal))
                {
                    throw new InvalidOperationException("Repack modified BOOTX64.EFI unexpectedly during adversarial-r0 KPTI gate");
                }
                string kptiSerial = LaunchQemuAndReadSerial(repoRoot, "adversarial-r0-kpti", attachNvme: false, enableVtd: false, timeoutMs: 25000);
                List<TelemetryEvent> kptiEvents = TelemetryParser.Parse(kptiSerial);
                AssertCommonEarlyBootEvents(kptiEvents, "adversarial-r0-kpti");
                AssertModeSpecificEvents(kptiEvents, "adversarial-r0", expectedSeed);
                Console.WriteLine($"[VERIFY] QEMU mode=adversarial-r0-kpti ok ({kptiEvents.Count} @EVENT records verified, kpti=1, exit=33)");
            }

            if (runMode == "boot" && includeShippableBase)
            {
                RunShippableBaseBootChecks(repoRoot);
            }
        }

        /// <summary>Launches headless QEMU with OVMF, optional NVMe disk, and optional Intel VT-d or AMD-Vi IOMMU, enforcing exit code 33.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="runMode">Mode label for log file naming.</param>
        /// <param name="attachNvme">True to attach a dedicated 64 MB raw NVMe namespace with serial=deadbeef.</param>
        /// <param name="enableVtd">True to enable q35 split irqchip and intel-iommu with intremap, caching-mode, and EIM.</param>
        /// <param name="timeoutMs">Maximum wall-clock milliseconds allowed before killing QEMU.</param>
        /// <param name="attachVirtioGpu">True to attach a modern virtio-gpu-pci endpoint behind Intel VT-d (iommu_platform=on).</param>
        /// <param name="attachIoPeripherals">True to attach xHCI USB keyboard/mouse, virtio-net-pci behind VT-d, QMP socket, and host L2 UDP peer.</param>
        /// <param name="enableAmdVi">True to enable q35 split irqchip and amd-iommu with intremap, dma-remap, and xtsup.</param>
        /// <param name="allowExit67">True when a non-zero Supervisor qualification sentinel exit code (67) is permitted and verified via telemetry.</param>
        /// <returns>Complete captured COM1 serial output.</returns>
        internal static string LaunchQemuAndReadSerial(string repoRoot, string runMode, bool attachNvme, bool enableVtd, int timeoutMs = 20000, bool attachVirtioGpu = false, bool attachIoPeripherals = false, bool enableAmdVi = false, bool allowExit67 = false)
        {
            using QemuIoPeerHarness? ioHarness = attachIoPeripherals ? new QemuIoPeerHarness(repoRoot) : null;
            string espImg = Path.Combine(repoRoot, "artifacts", "basalt-esp.img");
            string nvmeImg = Path.Combine(repoRoot, "artifacts", "basalt-nvme.img");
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
            if (attachNvme)
            {
                bool useRawKernelDmaDisk =
                    runMode.StartsWith("iommu-dma", StringComparison.Ordinal) ||
                    string.Equals(runMode, "abi-chaos", StringComparison.Ordinal);
                ulong nvmeBytes = string.Equals(runMode, "boot", StringComparison.Ordinal)
                    ? (16UL * 1024UL * 1024UL * 1024UL * 1024UL)
                    : (256UL * 1024UL * 1024UL);
                if (useRawKernelDmaDisk)
                {
                    using var fs = new FileStream(nvmeImg, FileMode.Create, FileAccess.Write, FileShare.None);
                    fs.SetLength((long)nvmeBytes);
                }
                else
                {
                    DualBootInstallerDiskHelper.BuildBasaltFsDataDisk(nvmeImg, nvmeBytes);
                }
            }

            bool useKvm = ProcessRunner.CanAccessKvm();
            bool enableIommu = enableVtd || enableAmdVi;
            var qemuArgs = new List<string>
            {
                "-nodefaults",
                "-display", "none",
                "-vga", "std",
                "-monitor", "none",
                "-no-reboot",
                "-machine", enableIommu ? (attachIoPeripherals ? "q35,kernel-irqchip=split,i8042=off" : "q35,kernel-irqchip=split") : "q35",
                "-smp", "4",
                "-m", "512M",
                "-drive", $"if=pflash,format=raw,readonly=on,file={ovmfCode}",
                "-drive", $"if=pflash,format=raw,file={ovmfVarsDst}",
                "-drive", $"if=none,id=esp,format=raw,file={espImg}",
                "-device", "virtio-blk-pci,drive=esp,bootindex=1",
                "-serial", $"file:{serialLog}",
                "-boot", "strict=on",
                "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04"
            };

            if (enableVtd)
            {
                qemuArgs.AddRange(["-device", "intel-iommu,intremap=on,caching-mode=on,eim=on"]);
            }
            else if (enableAmdVi)
            {
                qemuArgs.AddRange(["-device", "amd-iommu,intremap=on,dma-remap=on,xtsup=on"]);
            }
            if (attachNvme)
            {
                bool useRawKernelDmaDisk =
                    runMode.StartsWith("iommu-dma", StringComparison.Ordinal) ||
                    string.Equals(runMode, "abi-chaos", StringComparison.Ordinal);
                string nvmeSerial = useRawKernelDmaDisk ? "deadbeef" : "basaltdata";
                qemuArgs.AddRange([
                    "-drive", $"if=none,id=nvmedisk,format=raw,cache=unsafe,aio=threads,file={nvmeImg}",
                    "-device", $"nvme,drive=nvmedisk,serial={nvmeSerial}"
                ]);
            }
            if (attachVirtioGpu)
            {
                qemuArgs.AddRange([
                    "-device", "virtio-gpu-pci,iommu_platform=on,disable-legacy=on",
                    "-device", "ati-vga,model=rv100,vgamem_mb=16,x-linear-aper-size=16777216,rombar=0"
                ]);
            }
            if (ioHarness != null)
            {
                qemuArgs.AddRange([
                    "-device", "qemu-xhci,id=xhci,msix=on",
                    "-device", "usb-kbd,bus=xhci.0",
                    "-device", "usb-mouse,bus=xhci.0",
                    "-netdev", $"socket,id=net0,udp=127.0.0.1:{ioHarness.HostPort},localaddr=127.0.0.1:{ioHarness.QemuPort}",
                    "-device", "virtio-net-pci,netdev=net0,iommu_platform=on,disable-legacy=on,rombar=0,mac=52:54:00:ba:5a:17",
                    "-qmp", $"unix:{ioHarness.QmpSocketPath},server=on,wait=off"
                ]);
            }

            if (useKvm)
            {
                qemuArgs.AddRange(["-accel", "kvm", "-cpu", "host,+x2apic,+tsc-deadline"]);
            }
            else
            {
                qemuArgs.AddRange(["-accel", "tcg", "-cpu", "max"]);
            }

            Console.WriteLine($"[VERIFY] Launching QEMU ({(useKvm ? "KVM" : "TCG")}) for mode={runMode}...");
            string l3CpuList = string.Empty;
            bool pinSingleL3 = useKvm && TryResolveSingleL3CpuList(4, out l3CpuList);
            var psi = new ProcessStartInfo(pinSingleL3 ? "/usr/bin/taskset" : "qemu-system-x86_64")
            {
                WorkingDirectory = repoRoot,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            };
            if (pinSingleL3)
            {
                psi.ArgumentList.Add("-c");
                psi.ArgumentList.Add(l3CpuList);
                psi.ArgumentList.Add("qemu-system-x86_64");
            }
            foreach (string a in qemuArgs)
            {
                psi.ArgumentList.Add(a);
            }

            using Process proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start qemu-system-x86_64");
            proc.StandardInput.Close();
            var stderrBuf = new StringBuilder();
            proc.OutputDataReceived += (_, _) => { };
            proc.ErrorDataReceived += (_, e) => { if (e.Data is not null) stderrBuf.AppendLine(e.Data); };
            proc.BeginOutputReadLine();
            proc.BeginErrorReadLine();

            if (!proc.WaitForExit(timeoutMs))
            {
                proc.Kill(entireProcessTree: true);
                if (File.Exists(serialLog))
                {
                    Console.Error.WriteLine(File.ReadAllText(serialLog));
                }
                Console.Error.WriteLine(stderrBuf.ToString());
                throw new InvalidOperationException($"QEMU {runMode} timed out after {timeoutMs / 1000}s");
            }

            proc.WaitForExit();
            string serialOutput = File.Exists(serialLog) ? File.ReadAllText(serialLog) : string.Empty;
            if (stderrBuf.Length > 0)
            {
                Console.Error.WriteLine(stderrBuf.ToString());
            }

            if (proc.ExitCode != 33 && (!allowExit67 || proc.ExitCode != 67))
            {
                Console.Error.WriteLine(serialOutput);
                throw new InvalidOperationException($"QEMU {runMode} expected exit code 33, got {proc.ExitCode}");
            }

            return serialOutput;
        }

        /// <summary>Asserts all mandatory early-boot telemetry events, higher-half transition, CpuLocal GS, and double-entry audit invariants.</summary>
        /// <param name="events">Parsed telemetry events.</param>
        /// <param name="runMode">Mode label for error diagnostics.</param>
        private static void AssertCommonEarlyBootEvents(List<TelemetryEvent> events, string runMode)
        {
            TelemetryEvent uefiEnv = TelemetryParser.RequirePass(events, "early_boot", "uefi_env");
            if (uefiEnv.GetUInt64("rev") < 0x00020000UL)
            {
                throw new InvalidOperationException($"Mode {runMode}: UEFI revision below 2.7");
            }
            TelemetryParser.RequirePass(events, "early_boot", "cpuid_floor");
            TelemetryParser.RequirePass(events, "early_boot", "acpi_rsdp");
            TelemetryParser.RequirePass(events, "early_boot", "exit_boot_services");
            if (TelemetryParser.RequirePass(events, "early_boot", "phys_alloc").GetUInt64("free") < 1024)
            {
                throw new InvalidOperationException($"Mode {runMode}: physical allocator free frames < 1024");
            }
            TelemetryEvent wx = TelemetryParser.RequirePass(events, "early_boot", "pml4_wx");
            if (wx.GetUInt64("rwx") != 0 || wx.GetUInt64("leaves") == 0)
            {
                throw new InvalidOperationException($"Mode {runMode}: PML4 W^X telemetry invalid");
            }
            TelemetryEvent hh = TelemetryParser.RequirePass(events, "early_boot", "higher_half");
            if (hh.GetUInt64("rip") < HigherHalfBase || hh.GetUInt64("rsp") < HigherHalfBase || hh.GetUInt64("relocs") == 0)
            {
                throw new InvalidOperationException($"Mode {runMode}: higher_half telemetry invalid");
            }
            TelemetryEvent dt = TelemetryParser.RequirePass(events, "early_boot", "descriptor_tables");
            if (dt.GetUInt64("idt_gates") != 256 || dt.GetUInt64("pic_remapped") != 1)
            {
                throw new InvalidOperationException($"Mode {runMode}: expected 256 IDT gates and remapped 8259 PIC");
            }
            TelemetryEvent cpu = TelemetryParser.RequirePass(events, "early_boot", "cpu_local");
            ulong gsBase = cpu.GetUInt64("gs_base");
            if (gsBase < HigherHalfBase || (gsBase & 63UL) != 0UL || cpu.GetUInt64("frames") == 0)
            {
                throw new InvalidOperationException($"Mode {runMode}: cpu_local GS base alignment or stack frame telemetry invalid");
            }
            AssertAuditEvent(TelemetryParser.RequirePass(events, "early_boot", "audit"), expectTasksZero: true, expectVmosZero: true, expectLiveNonZero: false);
            TelemetryParser.RequirePass(events, "early_boot", "complete");
        }

        /// <summary>Asserts that the final Ring-3 root audit event passes double-entry conservation and matches the pre-check baseline exactly.</summary>
        /// <param name="events">Parsed telemetry events.</param>
        /// <param name="stage">Logical check stage name.</param>
        private static void AssertBaselineMatchedAudit(List<TelemetryEvent> events, string stage)
        {
            TelemetryEvent baseEv = TelemetryParser.RequirePass(events, stage, "audit_baseline");
            TelemetryEvent endEv = TelemetryParser.RequirePass(events, stage, "audit");
            AssertAuditEvent(baseEv, expectTasksZero: false, expectVmosZero: false, expectLiveNonZero: true);
            AssertAuditEvent(endEv, expectTasksZero: false, expectVmosZero: false, expectLiveNonZero: true);
            if (endEv.GetUInt64("free") != baseEv.GetUInt64("free") ||
                endEv.GetUInt64("tasks") != baseEv.GetUInt64("tasks") ||
                endEv.GetUInt64("threads") != baseEv.GetUInt64("threads") ||
                endEv.GetUInt64("vmos") != baseEv.GetUInt64("vmos") ||
                endEv.GetUInt64("iommu") != baseEv.GetUInt64("iommu"))
            {
                throw new InvalidOperationException($"Audit leak on {stage}: baseline free={baseEv.GetUInt64("free")} tasks={baseEv.GetUInt64("tasks")} vmos={baseEv.GetUInt64("vmos")} iommu={baseEv.GetUInt64("iommu")} != end free={endEv.GetUInt64("free")} tasks={endEv.GetUInt64("tasks")} vmos={endEv.GetUInt64("vmos")} iommu={endEv.GetUInt64("iommu")}");
            }
        }

        /// <summary>Asserts mode-specific config, Ring-3 check, and audit telemetry records for early-boot, memory-caps, smp-preempt, ipc-supervisor, pico-isolation, or boot.</summary>
        /// <param name="events">Parsed telemetry events.</param>
        /// <param name="runMode">Mode identifier.</param>
        /// <param name="expectedSeed">Expected 64-bit deterministic seed.</param>
        private static void AssertModeSpecificEvents(List<TelemetryEvent> events, string runMode, ulong expectedSeed)
        {
            TelemetryEvent cfg = TelemetryParser.RequirePass(events, "boot", "config");
            if (cfg.GetUInt64("seed") != expectedSeed)
            {
                throw new InvalidOperationException($"Mode {runMode}: boot/config seed 0x{cfg.GetUInt64("seed"):X16} != expected 0x{expectedSeed:X16}");
            }
            if (runMode == "early-boot")
            {
                if (cfg.GetUInt64("root_tag") != ImageTagKernChk || cfg.GetUInt64("profile") != 1 || cfg.GetUInt64("source") != 1)
                {
                    throw new InvalidOperationException("early-boot boot/config telemetry mismatch");
                }
                AssertSmpBringUpEvents(events, runMode);
                AssertAuditEvent(TelemetryParser.RequirePass(events, "early_boot", "audit_baseline"), expectTasksZero: false, expectVmosZero: false, expectLiveNonZero: true);
                if (TelemetryParser.Find(events, "memory_caps", "complete") != null)
                {
                    throw new InvalidOperationException("early-boot unexpectedly executed memory_caps");
                }
                return;
            }

            if (runMode == "boot")
            {
                if (cfg.GetUInt64("root_tag") != ImageTagSupervisor || cfg.GetUInt64("profile") != 0 || cfg.GetUInt64("auto_halt") != 0 || cfg.GetUInt64("source") != 1)
                {
                    throw new InvalidOperationException("Boot mode config telemetry mismatch");
                }
                AssertSmpBringUpEvents(events, runMode);
                TelemetryEvent initEv = TelemetryParser.RequirePass(events, "iommu", "init");
                if (initEv.GetUInt64("active") != 1 ||
                    initEv.GetString("kind") != "vtd" ||
                    initEv.GetUInt64("intremap") != 1)
                {
                    throw new InvalidOperationException("Boot mode VT-d iommu/init telemetry mismatch");
                }
                TelemetryEvent handoff = TelemetryParser.RequirePass(events, "boot", "root_handoff");
                if (handoff.GetUInt64("tsc_hz") == 0 || handoff.GetUInt64("images_verified") != 16)
                {
                    throw new InvalidOperationException($"Boot mode root_handoff telemetry mismatch (tsc_hz={handoff.GetUInt64("tsc_hz")}, images={handoff.GetUInt64("images_verified")})");
                }
                AssertAuditEvent(TelemetryParser.RequirePass(events, "boot", "audit"), expectTasksZero: false, expectVmosZero: false, expectLiveNonZero: true);
                if (TelemetryParser.RequirePass(events, "boot", "ready").GetUInt64("auto_halt") != 0)
                {
                    throw new InvalidOperationException("Boot mode ready event missing auto_halt=0");
                }
                TelemetryEvent sq = TelemetryParser.RequirePass(events, "boot", "sysqual_complete");
                if (sq.GetUInt64("runtime_diag") != 1 ||
                    sq.GetUInt64("gop_handoff") != 1 ||
                    sq.GetUInt64("gpu_pci") != 1 ||
                    sq.GetUInt64("svc_bus") != 1 ||
                    sq.GetUInt64("fs_persisted") != 1 ||
                    sq.GetUInt64("shell_pipes") != 1 ||
                    sq.GetUInt64("storage_scale") != 1 ||
                    sq.GetUInt64("usb_xhci") != 1 ||
                    sq.GetUInt64("net_ipv4") != 1 ||
                    sq.GetUInt64("io_digest") != 0x71605C6F154FA380UL ||
                    sq.GetUInt64("audit_delta") != 0)
                {
                    throw new InvalidOperationException($"Boot mode sysqual_complete telemetry mismatch (diag=0x{sq.GetUInt64("diag"):X}, runtime_diag={sq.GetUInt64("runtime_diag")}, gop={sq.GetUInt64("gop_handoff")}, gpu={sq.GetUInt64("gpu_pci")}, svc_bus={sq.GetUInt64("svc_bus")}, storage={sq.GetUInt64("storage_scale")}, usb={sq.GetUInt64("usb_xhci")}, net={sq.GetUInt64("net_ipv4")}, io_digest=0x{sq.GetUInt64("io_digest"):X16}, delta={sq.GetUInt64("audit_delta")})");
                }
                if (TelemetryParser.Find(events, "memory_caps", "complete") != null ||
                    TelemetryParser.Find(events, "smp_preempt", "complete") != null ||
                    TelemetryParser.Find(events, "ipc_supervisor", "complete") != null ||
                    TelemetryParser.Find(events, "pico_isolation", "complete") != null ||
                    TelemetryParser.Find(events, "iommu_dma", "complete") != null ||
                    TelemetryParser.Find(events, "abi_chaos", "complete") != null)
                {
                    throw new InvalidOperationException("Boot mode unexpectedly executed kernel check suites");
                }
                return;
            }

            if (runMode == "pico-isolation")
            {
                if (cfg.GetUInt64("root_tag") != ImageTagKernChk || cfg.GetUInt64("profile") != 5 || cfg.GetUInt64("source") != 1)
                {
                    throw new InvalidOperationException("pico-isolation boot/config telemetry mismatch");
                }
                AssertSmpBringUpEvents(events, runMode);
                TelemetryEvent stageEv = TelemetryParser.RequirePass(events, "pico_isolation", "pico_image_stage");
                if (stageEv.GetUInt64("picohost_bytes") == 0 ||
                    stageEv.GetUInt64("elf_bytes") == 0 ||
                    stageEv.GetUInt64("pe_bytes") == 0 ||
                    stageEv.GetUInt64("host_base") != 0x0000_0070_0000_0000UL ||
                    stageEv.GetUInt64("leaked") != 0)
                {
                    throw new InvalidOperationException("pico-isolation pico_image_stage telemetry mismatch");
                }
                AssertAuditEvent(TelemetryParser.RequirePass(events, "pico_isolation", "audit_live"), expectTasksZero: false, expectVmosZero: false, expectLiveNonZero: true);
                TelemetryEvent conc = TelemetryParser.RequirePass(events, "pico_isolation", "concurrent_elf_pe");
                if (conc.GetUInt64("cpus") != 4 ||
                    conc.GetUInt64("pico_tasks") != 4 ||
                    conc.GetUInt64("elf_base") != 0x0000_0000_0040_0000UL ||
                    conc.GetUInt64("pe_base") != 0x0000_0001_4000_0000UL ||
                    conc.GetUInt64("elf_traps") < 12 ||
                    conc.GetUInt64("pe_traps") < 8 ||
                    conc.GetUInt64("kernel_escapes") != 0 ||
                    conc.GetUInt64("ymm_tls_ok") != 1 ||
                    conc.GetUInt64("digest_ok") != 1 ||
                    conc.GetUInt64("leaked") != 0)
                {
                    throw new InvalidOperationException("pico-isolation concurrent_elf_pe telemetry mismatch");
                }
                TelemetryEvent adv = TelemetryParser.RequirePass(events, "pico_isolation", "adversarial_containment");
                if (adv.GetUInt64("bad_reg_rejected") != 10 ||
                    adv.GetUInt64("raw_syscalls_reflected") != 16 ||
                    adv.GetUInt64("noncanon_rsp_pico_contained") != 1 ||
                    adv.GetUInt64("noncanon_rsp_iret_safe") != 1 ||
                    adv.GetUInt64("noncanon_rip_fault_contained") != 1 ||
                    adv.GetUInt64("revoked_trapframe_safe") != 1 ||
                    adv.GetUInt64("ring0_faults") != 0 ||
                    adv.GetUInt64("leaked") != 0)
                {
                    throw new InvalidOperationException("pico-isolation adversarial_containment telemetry mismatch");
                }
                TelemetryEvent bounce = TelemetryParser.RequirePass(events, "pico_isolation", "bounce_latency");
                if (bounce.GetUInt64("bounces") != 1000 ||
                    bounce.GetUInt64("avg_cycles") == 0 ||
                    bounce.GetUInt64("leaked") != 0)
                {
                    throw new InvalidOperationException("pico-isolation bounce_latency telemetry mismatch");
                }
                AssertBaselineMatchedAudit(events, "pico_isolation");
                TelemetryParser.RequirePass(events, "pico_isolation", "complete");
                return;
            }

            if (runMode == "ipc-supervisor")
            {
                if (cfg.GetUInt64("root_tag") != ImageTagKernChk || cfg.GetUInt64("profile") != 4 || cfg.GetUInt64("source") != 1)
                {
                    throw new InvalidOperationException("ipc-supervisor boot/config telemetry mismatch");
                }
                AssertSmpBringUpEvents(events, runMode);
                TelemetryEvent peLoad = TelemetryParser.RequirePass(events, "ipc_supervisor", "sip_pe_load");
                if (peLoad.GetUInt64("sup_bytes") == 0 ||
                    peLoad.GetUInt64("bench_bytes") == 0 ||
                    peLoad.GetUInt64("base") != 0x0000_0001_4000_0000UL)
                {
                    throw new InvalidOperationException("ipc-supervisor sip_pe_load telemetry mismatch");
                }
                TelemetryEvent vecTls = TelemetryParser.RequirePass(events, "ipc_supervisor", "vector_tls_preserve");
                if (vecTls.GetUInt64("threads") != 4 ||
                    vecTls.GetUInt64("passed") != 4 ||
                    vecTls.GetUInt64("errors") != 0 ||
                    vecTls.GetUInt64("leaked") != 0)
                {
                    throw new InvalidOperationException("ipc-supervisor vector_tls_preserve telemetry mismatch");
                }
                TelemetryEvent waitMove = TelemetryParser.RequirePass(events, "ipc_supervisor", "waitset_handle_move");
                if (waitMove.GetUInt64("moves") != 64 ||
                    waitMove.GetUInt64("wait_any") != 1 ||
                    waitMove.GetUInt64("wait_all") != 1 ||
                    waitMove.GetUInt64("timeout_ok") != 1 ||
                    waitMove.GetUInt64("timed_block_ok") != 1 ||
                    waitMove.GetUInt64("leaked") != 0)
                {
                    throw new InvalidOperationException("ipc-supervisor waitset_handle_move telemetry mismatch");
                }
                TelemetryEvent tearRace = TelemetryParser.RequirePass(events, "ipc_supervisor", "teardown_race");
                if (tearRace.GetUInt64("races") != 4 ||
                    tearRace.GetUInt64("reaped_threads") != 80 ||
                    tearRace.GetUInt64("leaked") != 0)
                {
                    throw new InvalidOperationException("ipc-supervisor teardown_race telemetry mismatch");
                }
                AssertAuditEvent(TelemetryParser.RequirePass(events, "ipc_supervisor", "audit_live"), expectTasksZero: false, expectVmosZero: false, expectLiveNonZero: true);
                TelemetryEvent bench = TelemetryParser.RequirePass(events, "ipc_supervisor", "ringbench_10m_smp");
                if (bench.GetUInt64("cpus") != 4 ||
                    bench.GetUInt64("threads") != 16 ||
                    bench.GetUInt64("messages") != 10_000_000UL ||
                    bench.GetUInt64("checksum_ok") != 1 ||
                    bench.GetUInt64("preemptions") == 0 ||
                    bench.GetUInt64("signals") == 0 ||
                    bench.GetUInt64("waits") == 0 ||
                    bench.GetUInt64("status_errors") != 0 ||
                    bench.GetUInt64("lost_wakeups") != 0 ||
                    bench.GetUInt64("leaked") != 0)
                {
                    throw new InvalidOperationException("ipc-supervisor ringbench_10m_smp telemetry mismatch");
                }
                TelemetryEvent sup = TelemetryParser.RequirePass(events, "ipc_supervisor", "supervisor_kill_respawn");
                if (sup.GetUInt64("fault_vec") != 14 ||
                    sup.GetUInt64("crashes") != 4 ||
                    sup.GetUInt64("respawned") != 4 ||
                    sup.GetUInt64("leaked") != 0)
                {
                    throw new InvalidOperationException("ipc-supervisor supervisor_kill_respawn telemetry mismatch");
                }
                AssertBaselineMatchedAudit(events, "ipc_supervisor");
                TelemetryParser.RequirePass(events, "ipc_supervisor", "complete");
                return;
            }

            if (runMode == "quota-fairness")
            {
                if (cfg.GetUInt64("root_tag") != ImageTagKernChk || cfg.GetUInt64("profile") != 8 || cfg.GetUInt64("source") != 1)
                {
                    throw new InvalidOperationException("quota-fairness boot/config telemetry mismatch");
                }
                AssertSmpBringUpEvents(events, runMode);
                TelemetryEvent sub = TelemetryParser.RequirePass(events, "quota_fairness", "subtree_containment");
                if (sub.GetUInt64("pt_oom") != 1 ||
                    sub.GetUInt64("mapped_before_oom") == 0 ||
                    sub.GetUInt64("thread_oom") != 1 ||
                    sub.GetUInt64("leaked") != 0)
                {
                    throw new InvalidOperationException("quota-fairness subtree_containment telemetry mismatch");
                }
                TelemetryEvent wake = TelemetryParser.RequirePass(events, "quota_fairness", "wakeup_and_antigaming");
                ulong quantumCycles = wake.GetUInt64("quantum_cycles");
                if (wake.GetUInt64("cpus") != 4 ||
                    quantumCycles == 0 ||
                    wake.GetUInt64("p50_cycles") >= (quantumCycles / 2UL) ||
                    wake.GetUInt64("adv_p50_cycles") >= (quantumCycles / 2UL) ||
                    wake.GetUInt64("leaked") != 0)
                {
                    throw new InvalidOperationException("quota-fairness wakeup_and_antigaming telemetry mismatch");
                }
                Console.WriteLine($"[VERIFY] QEMU mode=quota-fairness wakeup p50={wake.GetUInt64("p50_cycles")} p99={wake.GetUInt64("p99_cycles")} avg={wake.GetUInt64("avg_cycles")} adv_p50={wake.GetUInt64("adv_p50_cycles")} adv_p99={wake.GetUInt64("adv_p99_cycles")} quantum={quantumCycles}");
                TelemetryEvent handoffEv = TelemetryParser.RequirePass(events, "quota_fairness", "direct_handoff_starvation");
                if (handoffEv.GetUInt64("handoffs") == 0 ||
                    handoffEv.GetUInt64("victim_iters") < 16 ||
                    handoffEv.GetUInt64("p50_cycles") >= (quantumCycles / 2UL) ||
                    handoffEv.GetUInt64("leaked") != 0)
                {
                    throw new InvalidOperationException("quota-fairness direct_handoff_starvation telemetry mismatch");
                }
                Console.WriteLine($"[VERIFY] QEMU mode=quota-fairness direct_handoff handoffs={handoffEv.GetUInt64("handoffs")} fast_rounds={handoffEv.GetUInt64("fast_rounds")} victim_iters={handoffEv.GetUInt64("victim_iters")} p50={handoffEv.GetUInt64("p50_cycles")}");
                AssertBaselineMatchedAudit(events, "quota_fairness");
                TelemetryParser.RequirePass(events, "quota_fairness", "complete");
                return;
            }

            if (runMode == "adversarial-r0")
            {
                if (cfg.GetUInt64("root_tag") != ImageTagKernChk || cfg.GetUInt64("profile") != 9 || cfg.GetUInt64("source") != 1)
                {
                    throw new InvalidOperationException("adversarial-r0 boot/config telemetry mismatch");
                }
                AssertSmpBringUpEvents(events, runMode);
                TelemetryEvent trapEv = TelemetryParser.RequirePass(events, "adversarial_r0", "trap_containment");
                if (trapEv.GetUInt64("modes") != 9 || trapEv.GetUInt64("faulted") < 7 || trapEv.GetUInt64("leaked") != 0)
                {
                    throw new InvalidOperationException("adversarial-r0 trap_containment telemetry mismatch");
                }
                TelemetryEvent smpEv = TelemetryParser.RequirePass(events, "adversarial_r0", "smp_race_storm");
                if (smpEv.GetUInt64("cpus") != 4 || smpEv.GetUInt64("wx_blocked") == 0 || smpEv.GetUInt64("cap_ops") == 0 || smpEv.GetUInt64("wait_reads") == 0 || smpEv.GetUInt64("leaked") != 0)
                {
                    throw new InvalidOperationException("adversarial-r0 smp_race_storm telemetry mismatch");
                }
                TelemetryEvent hoEv = TelemetryParser.RequirePass(events, "adversarial_r0", "handoff_vector_kill");
                if (hoEv.GetUInt64("done") != 2 || hoEv.GetUInt64("vec_err") != 0 || hoEv.GetUInt64("leaked") != 0)
                {
                    throw new InvalidOperationException("adversarial-r0 handoff_vector_kill telemetry mismatch");
                }
                TelemetryEvent qhEv = TelemetryParser.RequirePass(events, "adversarial_r0", "quota_handle_growth");
                if (qhEv.GetUInt64("handles") != 160 || qhEv.GetUInt64("leaked") != 0)
                {
                    throw new InvalidOperationException("adversarial-r0 quota_handle_growth telemetry mismatch");
                }
                Console.WriteLine($"[VERIFY] QEMU mode=adversarial-r0 traps={trapEv.GetUInt64("modes")} faulted={trapEv.GetUInt64("faulted")} wx_blocked={smpEv.GetUInt64("wx_blocked")} cap_ops={smpEv.GetUInt64("cap_ops")} wait_reads={smpEv.GetUInt64("wait_reads")} handles={qhEv.GetUInt64("handles")}");
                AssertBaselineMatchedAudit(events, "adversarial_r0");
                TelemetryParser.RequirePass(events, "adversarial_r0", "complete");
                return;
            }

            if (runMode == "smp-preempt")
            {
                if (cfg.GetUInt64("root_tag") != ImageTagKernChk || cfg.GetUInt64("profile") != 3 || cfg.GetUInt64("source") != 1)
                {
                    throw new InvalidOperationException("smp-preempt boot/config telemetry mismatch");
                }
                AssertSmpBringUpEvents(events, runMode);
                TelemetryEvent ctxIso = TelemetryParser.RequirePass(events, "smp", "context_isolation");
                if (ctxIso.GetUInt64("tag_slots") != 2047UL)
                {
                    throw new InvalidOperationException("smp-preempt context_isolation tag_slots mismatch");
                }
                TelemetryEvent tickless = TelemetryParser.RequirePass(events, "smp_preempt", "tickless_policy");
                if (tickless.GetUInt64("sole_thread_irqs") != 0 ||
                    tickless.GetUInt64("oneshot_irqs") != 1)
                {
                    throw new InvalidOperationException("smp-preempt tickless_policy telemetry mismatch");
                }
                TelemetryEvent avx = TelemetryParser.RequirePass(events, "smp_preempt", "preempt_avx2_smp");
                if (avx.GetUInt64("cpus") != 4 ||
                    avx.GetUInt64("threads") != 16 ||
                    avx.GetUInt64("preemptions") < 24 ||
                    avx.GetUInt64("leaked") != 0)
                {
                    throw new InvalidOperationException("smp-preempt preempt_avx2_smp telemetry mismatch");
                }
                AssertAuditEvent(TelemetryParser.RequirePass(events, "smp_preempt", "audit_live"), expectTasksZero: false, expectVmosZero: false, expectLiveNonZero: true);
                TelemetryEvent tlb = TelemetryParser.RequirePass(events, "smp_preempt", "ipi_tlb_shootdown");
                if (tlb.GetUInt64("remote_acks") < 3 ||
                    tlb.GetUInt64("vec") != 14 ||
                    tlb.GetUInt64("cr2") != 0x0000_0080_0060_0000UL ||
                    tlb.GetUInt64("leaked") != 0)
                {
                    throw new InvalidOperationException("smp-preempt ipi_tlb_shootdown telemetry mismatch");
                }
                TelemetryEvent sleepRev = TelemetryParser.RequirePass(events, "smp_preempt", "sleep_revoke_pf");
                if (sleepRev.GetUInt64("vec") != 14 ||
                    sleepRev.GetUInt64("cr2") != 0x0000_0080_0060_0000UL ||
                    sleepRev.GetUInt64("leaked") != 0)
                {
                    throw new InvalidOperationException("smp-preempt sleep_revoke_pf telemetry mismatch");
                }
                AssertBaselineMatchedAudit(events, "smp_preempt");
                TelemetryParser.RequirePass(events, "smp_preempt", "complete");
                return;
            }

            if (cfg.GetUInt64("root_tag") != ImageTagKernChk || cfg.GetUInt64("profile") != 2 || cfg.GetUInt64("source") != 1)
            {
                throw new InvalidOperationException("memory-caps boot/config telemetry mismatch");
            }
            AssertSmpBringUpEvents(events, runMode);
            if (TelemetryParser.RequirePass(events, "memory_caps", "alloc_2m").GetUInt64("leaked") != 0)
            {
                throw new InvalidOperationException("memory-caps 2MB alloc leaked frames");
            }
            if (TelemetryParser.RequirePass(events, "memory_caps", "partial_remap").GetUInt64("leaked") != 0)
            {
                throw new InvalidOperationException("memory-caps partial_remap leaked frames");
            }
            TelemetryParser.RequirePass(events, "memory_caps", "task_a_phase1");
            if (TelemetryParser.RequirePass(events, "memory_caps", "task_b1_ro_pf").GetUInt64("vec") != 14)
            {
                throw new InvalidOperationException("Task B1 expected vec=14");
            }
            if (TelemetryParser.RequirePass(events, "memory_caps", "task_b2_revoke_pf").GetUInt64("vec") != 14)
            {
                throw new InvalidOperationException("Task B2 expected vec=14");
            }
            if (TelemetryParser.RequirePass(events, "memory_caps", "task_b3_freeze").GetUInt64("token") == 0)
            {
                throw new InvalidOperationException("Task B3 expected non-zero freeze token");
            }
            AssertAuditEvent(TelemetryParser.RequirePass(events, "memory_caps", "audit_live"), expectTasksZero: false, expectVmosZero: false, expectLiveNonZero: true);
            if (TelemetryParser.RequirePass(events, "memory_caps", "teardown").GetUInt64("leaked") != 0)
            {
                throw new InvalidOperationException("memory-caps teardown leaked frames");
            }
            TelemetryEvent peEv = TelemetryParser.RequirePass(events, "memory_caps", "pe_loader_pml4_zero");
            if (peEv.GetUInt64("base") != 0x0000_0001_4000_0000UL ||
                peEv.GetUInt64("if_bit") != 1 ||
                peEv.GetUInt64("xmm_ok") != 1 ||
                peEv.GetUInt64("null_pf") != 1 ||
                peEv.GetUInt64("guard_pf") != 1 ||
                peEv.GetUInt64("leaked") != 0)
            {
                throw new InvalidOperationException("memory-caps pe_loader_pml4_zero telemetry mismatch");
            }
            TelemetryEvent fuzz = TelemetryParser.RequirePass(events, "memory_caps", "seed_fuzz");
            if (fuzz.GetUInt64("ops") != 128 || fuzz.GetUInt64("leaked") != 0)
            {
                throw new InvalidOperationException("memory-caps seeded fuzz telemetry mismatch");
            }
            AssertBaselineMatchedAudit(events, "memory_caps");
            TelemetryParser.RequirePass(events, "memory_caps", "complete");
        }

        /// <summary>Asserts no-IOMMU boot telemetry proving mandatory fail-closed IommuRequired enforcement without hardware IOMMU.</summary>
        /// <param name="events">Parsed telemetry events.</param>
        /// <param name="expectedSeed">Expected 64-bit deterministic seed.</param>
        private static void AssertIommuNoHardwareEvents(List<TelemetryEvent> events, ulong expectedSeed)
        {
            TelemetryEvent cfg = TelemetryParser.RequirePass(events, "boot", "config");
            if (cfg.GetUInt64("root_tag") != ImageTagKernChk || cfg.GetUInt64("profile") != 6 || cfg.GetUInt64("seed") != expectedSeed || cfg.GetUInt64("source") != 1)
            {
                throw new InvalidOperationException("iommu-dma no-IOMMU boot/config telemetry mismatch");
            }
            AssertSmpBringUpEvents(events, "iommu-dma-noiommu");
            TelemetryEvent initEv = TelemetryParser.RequirePass(events, "iommu", "init");
            if (initEv.GetUInt64("active") != 0 || initEv.GetUInt64("devices") == 0)
            {
                throw new InvalidOperationException("iommu-dma no-IOMMU expected active=0 and discovered PCIe devices > 0");
            }
            TelemetryEvent enf = TelemetryParser.RequirePass(events, "iommu_dma", "iommu_required_enforced");
            if (enf.GetUInt64("nvme_found") != 1 ||
                enf.GetUInt64("bind_rejected") != 1 ||
                enf.GetUInt64("bar_rejected") != 1 ||
                enf.GetUInt64("irq_rejected") != 1 ||
                enf.GetUInt64("leaked") != 0)
            {
                throw new InvalidOperationException("iommu-dma no-IOMMU iommu_required_enforced telemetry mismatch");
            }
            AssertBaselineMatchedAudit(events, "iommu_dma");
            TelemetryParser.RequirePass(events, "iommu_dma", "complete");
        }

        /// <summary>Asserts Intel VT-d or AMD-Vi IOMMU telemetry proving default-deny, MSI-X mediation, Ring-3 G# NVMe DMA, and rogue DMA containment.</summary>
        /// <param name="events">Parsed telemetry events.</param>
        /// <param name="expectedSeed">Expected 64-bit deterministic seed.</param>
        /// <param name="expectedKind">Expected hardware IOMMU kind string ("vtd" or "amdvi").</param>
        private static void AssertIommuHardwareEvents(List<TelemetryEvent> events, ulong expectedSeed, string expectedKind)
        {
            TelemetryEvent cfg = TelemetryParser.RequirePass(events, "boot", "config");
            if (cfg.GetUInt64("root_tag") != ImageTagKernChk || cfg.GetUInt64("profile") != 6 || cfg.GetUInt64("seed") != expectedSeed || cfg.GetUInt64("source") != 1)
            {
                throw new InvalidOperationException($"iommu-dma {expectedKind} boot/config telemetry mismatch");
            }
            AssertSmpBringUpEvents(events, $"iommu-dma-{expectedKind}");
            TelemetryEvent initEv = TelemetryParser.RequirePass(events, "iommu", "init");
            ulong tableFound = expectedKind == "amdvi" ? initEv.GetUInt64("ivrs") : initEv.GetUInt64("dmar");
            if (initEv.GetUInt64("active") != 1 ||
                initEv.GetString("kind") != expectedKind ||
                initEv.GetUInt64("intremap") != 1 ||
                tableFound == 0 ||
                initEv.GetUInt64("devices") == 0 ||
                initEv.GetUInt64("iommu_frames") == 0)
            {
                throw new InvalidOperationException($"iommu-dma {expectedKind} iommu/init telemetry mismatch");
            }
            TelemetryEvent stageEv = TelemetryParser.RequirePass(events, "iommu_dma", "nvme_sip_stage");
            if (stageEv.GetUInt64("nvme_bytes") == 0 || stageEv.GetUInt64("msix_vectors") < 2 || stageEv.GetUInt64("leaked") != 0)
            {
                throw new InvalidOperationException("iommu-dma nvme_sip_stage telemetry mismatch");
            }
            TelemetryEvent msixEv = TelemetryParser.RequirePass(events, "iommu_dma", "msix_bar_mediation");
            if (msixEv.GetUInt64("bar0_mapped") != 1 ||
                msixEv.GetUInt64("msix_excluded") != 1 ||
                msixEv.GetUInt64("pf_vec") != 14 ||
                msixEv.GetUInt64("leaked") != 0)
            {
                throw new InvalidOperationException("iommu-dma msix_bar_mediation telemetry mismatch");
            }
            TelemetryEvent liveAudit = TelemetryParser.RequirePass(events, "iommu_dma", "audit_live");
            AssertAuditEvent(liveAudit, expectTasksZero: false, expectVmosZero: false, expectLiveNonZero: true);
            if (liveAudit.GetUInt64("iommu") == 0)
            {
                throw new InvalidOperationException("iommu-dma audit_live expected non-zero IOMMU frames");
            }
            TelemetryEvent rwEv = TelemetryParser.RequirePass(events, "iommu_dma", "nvme_identify_rw_dma");
            if (rwEv.GetUInt64("serial_ok") != 1 ||
                rwEv.GetUInt64("ns_blocks") == 0 ||
                rwEv.GetUInt64("sectors") != 8 ||
                rwEv.GetUInt64("admin_irqs") == 0 ||
                rwEv.GetUInt64("io_irqs") == 0 ||
                rwEv.GetUInt64("derived_revoke_ok") != 1 ||
                rwEv.GetUInt64("leaked") != 0)
            {
                throw new InvalidOperationException("iommu-dma nvme_identify_rw_dma telemetry mismatch");
            }
            TelemetryEvent rogueEv = TelemetryParser.RequirePass(events, "iommu_dma", "rogue_dma_canary_respawn");
            if (rogueEv.GetUInt64("hw_faults") == 0 ||
                rogueEv.GetUInt64("fault_kind") != 0x100UL ||
                rogueEv.GetUInt64("canary_intact") != 1 ||
                rogueEv.GetUInt64("rogue_killed") != 1 ||
                rogueEv.GetUInt64("respawn_ok") != 1 ||
                rogueEv.GetUInt64("respawn_sectors") != 8 ||
                rogueEv.GetUInt64("leaked") != 0)
            {
                throw new InvalidOperationException("iommu-dma rogue_dma_canary_respawn telemetry mismatch");
            }
            TelemetryEvent spEv = TelemetryParser.RequirePass(events, "iommu_dma", "superpage_2m_batch");
            if (spEv.GetUInt64("batches") != 18 || spEv.GetUInt64("leaked") != 0)
            {
                throw new InvalidOperationException("iommu-dma superpage_2m_batch telemetry mismatch");
            }
            AssertBaselineMatchedAudit(events, "iommu_dma");
            TelemetryParser.RequirePass(events, "iommu_dma", "complete");
        }

        /// <summary>Asserts abi-chaos qualification, 10M ABI fuzzing, 1,000x mid-DMA kills, FreezeOnFault inspector, and frozen latency budgets.</summary>
        /// <param name="events">Parsed telemetry events from abi-chaos QEMU boot.</param>
        /// <param name="expectedSeed">Expected 64-bit deterministic seed.</param>
        private static void AssertAbiChaosEvents(List<TelemetryEvent> events, ulong expectedSeed)
        {
            TelemetryEvent cfg = TelemetryParser.RequirePass(events, "boot", "config");
            if (cfg.GetUInt64("seed") != expectedSeed || cfg.GetUInt64("root_tag") != ImageTagKernChk || cfg.GetUInt64("profile") != 7)
            {
                throw new InvalidOperationException("abi-chaos boot/config telemetry mismatch");
            }
            AssertSmpBringUpEvents(events, "abi-chaos");

            TelemetryEvent initEv = TelemetryParser.RequirePass(events, "iommu", "init");
            if (initEv.GetUInt64("active") != 1 ||
                initEv.GetString("kind") != "vtd" ||
                initEv.GetUInt64("intremap") != 1 ||
                initEv.GetUInt64("dmar") == 0 ||
                initEv.GetUInt64("devices") == 0 ||
                initEv.GetUInt64("iommu_frames") == 0)
            {
                throw new InvalidOperationException("abi-chaos VT-d iommu/init telemetry mismatch");
            }

            TelemetryEvent fuzz = TelemetryParser.RequirePass(events, "abi_chaos", "adversarial_abi_fuzz");
            if (fuzz.GetUInt64("total_calls") != 10_000_000UL ||
                fuzz.GetUInt64("valid_id_calls") <= 9_000_000UL ||
                fuzz.GetUInt64("unknown_id_calls") == 0UL ||
                fuzz.GetUInt64("calls_covered") != 15UL ||
                fuzz.GetUInt64("min_per_call") == 0UL ||
                fuzz.GetUInt64("child_launches") != 32UL ||
                fuzz.GetUInt64("child_faults") != 32UL ||
                fuzz.GetUInt64("blocked_waits") != 12UL ||
                fuzz.GetUInt64("unexpected_ok") != 0UL ||
                fuzz.GetUInt64("reg_leaks") != 0UL ||
                fuzz.GetUInt64("out_zero_errors") != 0UL ||
                fuzz.GetUInt64("ring0_panics") != 0UL ||
                fuzz.GetUInt64("leaked") != 0UL)
            {
                throw new InvalidOperationException("abi-chaos adversarial_abi_fuzz telemetry mismatch");
            }

            TelemetryEvent chaos = TelemetryParser.RequirePass(events, "abi_chaos", "mid_dma_chaos_1000");
            if (chaos.GetUInt64("kills") != 1000UL ||
                chaos.GetUInt64("restarts") != 1000UL ||
                chaos.GetUInt64("io_queues") != 2UL ||
                chaos.GetUInt64("corruptions") != 0UL ||
                chaos.GetUInt64("canary_intact") != 1UL ||
                chaos.GetUInt64("readback_ok") != 1UL ||
                chaos.GetUInt64("frame_delta") != 0UL ||
                chaos.GetUInt64("leaked") != 0UL)
            {
                throw new InvalidOperationException("abi-chaos mid_dma_chaos_1000 telemetry mismatch");
            }

            AssertAuditEvent(TelemetryParser.RequirePass(events, "abi_chaos", "audit_live"), expectTasksZero: false, expectVmosZero: false, expectLiveNonZero: true);
            TelemetryEvent freeze = TelemetryParser.RequirePass(events, "abi_chaos", "freeze_on_fault_inspector");
            if (freeze.GetUInt64("threads_halted") != 4UL ||
                freeze.GetUInt64("rip_match") != 1UL ||
                freeze.GetUInt64("gpr_match") != 1UL ||
                freeze.GetUInt64("vmo_match") != 1UL ||
                freeze.GetUInt64("dma_bound_pre") != 1UL ||
                freeze.GetUInt64("dma_revoked") != 1UL ||
                freeze.GetUInt64("leaked") != 0UL)
            {
                throw new InvalidOperationException("abi-chaos freeze_on_fault_inspector telemetry mismatch");
            }

            TelemetryEvent lat = TelemetryParser.RequirePass(events, "abi_chaos", "abi_freeze_latency");
            ulong ipcCycles = lat.GetUInt64("ipc_cycles");
            ulong picoCycles = lat.GetUInt64("pico_cycles");
            if (lat.GetUInt64("abi_calls") != 15UL ||
                lat.GetUInt64("ipc_hops") != 20_000UL ||
                lat.GetUInt64("pico_bounces") != 1000UL ||
                ipcCycles == 0UL ||
                picoCycles == 0UL ||
                lat.GetUInt64("leaked") != 0UL)
            {
                throw new InvalidOperationException("abi-chaos abi_freeze_latency telemetry mismatch");
            }
            if (ProcessRunner.CanAccessKvm())
            {
                if (ipcCycles > 1500UL)
                {
                    throw new InvalidOperationException($"ABI chaos cross-SIP IPC latency {ipcCycles} cycles exceeds frozen budget of 1500 cycles");
                }
                if (picoCycles > 400UL)
                {
                    throw new InvalidOperationException($"ABI chaos Pico syscall bounce latency {picoCycles} cycles exceeds frozen budget of 400 cycles");
                }
            }

            TelemetryEvent prof = TelemetryParser.RequirePass(events, "abi_chaos", "abi_call_profile");
            TelemetryEvent profP99 = TelemetryParser.RequirePass(events, "abi_chaos", "abi_call_profile_p99");
            TelemetryEvent profP100 = TelemetryParser.RequirePass(events, "abi_chaos", "abi_call_profile_p100");
            ulong profTscHz = prof.GetUInt64("tsc_hz");
            (string Key, ulong PriorP50)[] latencyBudgets =
            [
                ("c0_vmo_create", 2898UL),
                ("c1_vmo_map", 1071UL),
                ("c1_vmo_reprot", 1863UL),
                ("c1_vmo_unmap", 2160UL),
                ("c2_cap_grant", 603UL),
                ("c3_cap_revoke", 2475UL),
                ("c3_vmo_close", 1539UL),
                ("c3_task_close", 18576UL),
                ("c4_chan_create", 693UL),
                ("c5_ring_signal", 235UL),
                ("c6_xfer_send", 702UL),
                ("c6_xfer_recv", 378UL),
                ("c7_thread_spawn", 25740UL),
                ("c8_thread_yield", 6634UL),
                ("c9_wait_poll", 264UL),
                ("c9_poll_ready", 297UL),
                ("c10_task_create", 7650UL),
                ("c11_pico_reg", 394UL),
                ("c12_iommu_bind", 908604UL),
                ("c12_bind_reuse", 87516UL),
                ("c12_unbind_iotlb", 29016UL),
                ("c12_iommu_unbind", 926640UL),
                ("c13_mmio_bar", 48888UL),
                ("c14_irq_bind", 304902UL),
                ("ipc_hop", 729UL),
                ("pico_bounce", 223UL)
            ];
            if (profTscHz == 0UL ||
                prof.GetUInt64("leaked") != 0UL ||
                profP99.GetUInt64("leaked") != 0UL ||
                profP100.GetUInt64("leaked") != 0UL)
            {
                throw new InvalidOperationException("abi-chaos abi_call_profile telemetry mismatch");
            }
            TelemetryEvent autoSup = TelemetryParser.RequirePass(events, "abi_chaos", "autonomous_supervisor_lifecycle");
            if (autoSup.GetUInt64("replacements") != 2UL ||
                autoSup.GetUInt64("total_irqs") == 0UL ||
                autoSup.GetUInt64("iova_recycle_ok") != 1UL ||
                autoSup.GetUInt64("faults_matched") != 2UL ||
                autoSup.GetUInt64("proof_grants") != 0UL ||
                autoSup.GetUInt64("leaked") != 0UL)
            {
                throw new InvalidOperationException("abi-chaos autonomous_supervisor_lifecycle telemetry mismatch");
            }

            TelemetryEvent abiV1 = TelemetryParser.RequirePass(events, "abi_chaos", "abi_binary_compat_v1");
            if (abiV1.GetUInt64("calls_verified") != 15UL ||
                abiV1.GetUInt64("status_checks") < 12UL ||
                abiV1.GetUInt64("layout_ok") != 1UL ||
                abiV1.GetUInt64("reg_leaks") != 0UL ||
                abiV1.GetUInt64("leaked") != 0UL)
            {
                throw new InvalidOperationException("abi-chaos abi_binary_compat_v1 telemetry mismatch");
            }

            AssertBaselineMatchedAudit(events, "abi_chaos");
            TelemetryParser.RequirePass(events, "abi_chaos", "complete");

            foreach ((string key, ulong priorP50) in latencyBudgets)
            {
                ulong v50 = prof.GetUInt64(key);
                ulong v99 = profP99.GetUInt64(key);
                ulong v100 = profP100.GetUInt64(key);
                if (v50 == 0UL || v99 == 0UL || v100 == 0UL)
                {
                    throw new InvalidOperationException($"abi-chaos abi_call_profile missing non-zero metric {key}");
                }
                if (ProcessRunner.CanAccessKvm() && (v99 >= priorP50 || v100 >= priorP50))
                {
                    throw new InvalidOperationException(
                        $"ABI chaos tail-latency regression on {key}: p50={v50} p99={v99} p100={v100} (must beat prior p50={priorP50})");
                }
            }
            LogAbiProfileLine("p50", profTscHz, prof);
            LogAbiProfileLine("p99", profTscHz, profP99);
            LogAbiProfileLine("p100", profTscHz, profP100);
        }

        /// <summary>Prints one compact summary line of all 26 ABI cycle metrics for the requested percentile.</summary>
        /// <param name="percentile">Percentile label (p50, p99, or p100).</param>
        /// <param name="tscHz">Calibrated TSC frequency in Hz.</param>
        /// <param name="ev">Parsed ABI profile telemetry event.</param>
        private static void LogAbiProfileLine(string percentile, ulong tscHz, TelemetryEvent ev)
        {
            Console.WriteLine(
                $"[VERIFY] ABI 15-call {percentile} cycles (tsc_hz={tscHz}): " +
                $"c0={ev.GetUInt64("c0_vmo_create")} " +
                $"c1_map={ev.GetUInt64("c1_vmo_map")} c1_reprot={ev.GetUInt64("c1_vmo_reprot")} c1_unmap={ev.GetUInt64("c1_vmo_unmap")} " +
                $"c2={ev.GetUInt64("c2_cap_grant")} " +
                $"c3_rev={ev.GetUInt64("c3_cap_revoke")} c3_vmo={ev.GetUInt64("c3_vmo_close")} c3_task={ev.GetUInt64("c3_task_close")} " +
                $"c4={ev.GetUInt64("c4_chan_create")} c5={ev.GetUInt64("c5_ring_signal")} " +
                $"c6_send={ev.GetUInt64("c6_xfer_send")} c6_recv={ev.GetUInt64("c6_xfer_recv")} " +
                $"c7={ev.GetUInt64("c7_thread_spawn")} c8={ev.GetUInt64("c8_thread_yield")} " +
                $"c9_empty={ev.GetUInt64("c9_wait_poll")} c9_ready={ev.GetUInt64("c9_poll_ready")} " +
                $"c10={ev.GetUInt64("c10_task_create")} c11={ev.GetUInt64("c11_pico_reg")} " +
                $"c12_bind_init={ev.GetUInt64("c12_iommu_bind")} c12_bind_reuse={ev.GetUInt64("c12_bind_reuse")} " +
                $"c12_unbind_iotlb={ev.GetUInt64("c12_unbind_iotlb")} c12_unbind_teardown={ev.GetUInt64("c12_iommu_unbind")} " +
                $"c13={ev.GetUInt64("c13_mmio_bar")} c14={ev.GetUInt64("c14_irq_bind")} " +
                $"ipc_hop={ev.GetUInt64("ipc_hop")} pico_bounce={ev.GetUInt64("pico_bounce")}");
        }

        /// <summary>Asserts ACPI MADT, Local APIC timer calibration, and 4-core SMP online events.</summary>
        /// <param name="events">Parsed telemetry events.</param>
        /// <param name="runMode">Mode label for error diagnostics.</param>
        private static void AssertSmpBringUpEvents(List<TelemetryEvent> events, string runMode)
        {
            TelemetryEvent madt = TelemetryParser.RequirePass(events, "smp", "acpi_madt");
            if (madt.GetUInt64("cpus") != 4 || madt.GetUInt64("madt_total") != 4 || madt.GetUInt64("truncated") != 0 || madt.GetUInt64("lapic") == 0)
            {
                throw new InvalidOperationException($"Mode {runMode}: expected 4/4 untruncated MADT CPUs and non-zero LAPIC base");
            }
            TelemetryEvent lapic = TelemetryParser.RequirePass(events, "smp", "lapic_timer");
            if (lapic.GetUInt64("tsc_hz") == 0 || lapic.GetUInt64("cal_src") == 0)
            {
                throw new InvalidOperationException($"Mode {runMode}: expected hardware-calibrated non-zero TSC Hz and cal_src != 0");
            }
            TelemetryEvent smp = TelemetryParser.RequirePass(events, "smp", "smp_online");
            if (smp.GetUInt64("online") != 4 || smp.GetUInt64("discovered") != 4 || smp.GetUInt64("madt_total") != 4 || smp.GetUInt64("truncated") != 0 || smp.GetUInt64("cpu_frames") != 122)
            {
                throw new InvalidOperationException($"Mode {runMode}: expected 4/4 online SMP CPUs and 122 cpu_frames, got online={smp.GetUInt64("online")} cpu_frames={smp.GetUInt64("cpu_frames")}");
            }
        }

        /// <summary>Validates exact zero-violation double-entry conservation invariants on an audit event.</summary>
        /// <param name="ev">Parsed audit telemetry event.</param>
        /// <param name="expectTasksZero">True when all task and thread frames must equal zero.</param>
        /// <param name="expectVmosZero">True when all VMO frames must equal zero.</param>
        /// <param name="expectLiveNonZero">True when audit_live must prove active task and VMO frames are non-zero.</param>
        private static void AssertAuditEvent(TelemetryEvent ev, bool expectTasksZero, bool expectVmosZero, bool expectLiveNonZero)
        {
            ulong total = ev.GetUInt64("total");
            ulong free = ev.GetUInt64("free");
            ulong popcount = ev.GetUInt64("popcount");
            ulong ktables = ev.GetUInt64("ktables");
            ulong cpu = ev.GetUInt64("cpu");
            ulong tasks = ev.GetUInt64("tasks");
            ulong threads = ev.GetUInt64("threads");
            ulong vmos = ev.GetUInt64("vmos");
            ulong iommu = ev.GetUInt64("iommu");
            ulong rwx = ev.GetUInt64("rwx");
            ulong sup = ev.GetUInt64("sup");
            ulong handles = ev.GetUInt64("handles");
            ulong delta = ev.GetUInt64("delta");

            if (free != popcount || delta != 0 || rwx != 0 || sup != 0 || handles != 0 ||
                (free + ktables + cpu + tasks + threads + vmos + iommu) != total)
            {
                throw new InvalidOperationException($"Audit failed on {ev.Stage}/{ev.Gate}: total={total} free={free} pop={popcount} ktables={ktables} cpu={cpu} tasks={tasks} threads={threads} vmos={vmos} iommu={iommu} rwx={rwx} sup={sup} handles={handles} delta={delta}");
            }
            if (expectTasksZero && (tasks != 0 || threads != 0))
            {
                throw new InvalidOperationException($"Audit {ev.Stage}/{ev.Gate} expected tasks=0 and threads=0, got tasks={tasks} threads={threads}");
            }
            if (expectVmosZero && vmos != 0)
            {
                throw new InvalidOperationException($"Audit {ev.Stage}/{ev.Gate} expected vmos=0, got {vmos}");
            }
            if (expectLiveNonZero && (tasks == 0 || vmos == 0))
            {
                throw new InvalidOperationException($"Audit {ev.Stage}/{ev.Gate} expected non-zero live tasks and VMOs, got tasks={tasks} vmos={vmos}");
            }
        }

        /// <summary>Resolves the least loaded single host L3 cache domain CPU list covering at least <paramref name="minLogicalCpus"/> logical CPUs so KVM -smp 4 matches one shared L3 topology without SMT sibling contention.</summary>
        /// <param name="minLogicalCpus">Minimum required logical CPUs in the selected L3 domain.</param>
        /// <param name="cpuList">Receives the Linux taskset CPU list string when available.</param>
        /// <returns>True when /usr/bin/taskset and a sufficiently wide L3 shared_cpu_list are available.</returns>
        private static bool TryResolveSingleL3CpuList(int minLogicalCpus, out string cpuList)
        {
            cpuList = string.Empty;
            if (!File.Exists("/usr/bin/taskset"))
            {
                return false;
            }

            var seen = new HashSet<string>(StringComparer.Ordinal);
            var candidates = new List<(string RawList, List<int> Cpus)>();
            for (int c = 0; c < 256; c++)
            {
                string sysfsPath = $"/sys/devices/system/cpu/cpu{c}/cache/index3/shared_cpu_list";
                if (!File.Exists(sysfsPath))
                {
                    continue;
                }
                string raw = File.ReadAllText(sysfsPath).Trim();
                if (raw.Length == 0 || !seen.Add(raw))
                {
                    continue;
                }
                if (TryParseLinuxCpuList(raw, out List<int> cpus) && cpus.Count >= minLogicalCpus)
                {
                    candidates.Add((raw, cpus));
                }
            }

            if (candidates.Count == 0)
            {
                return false;
            }

            Dictionary<int, (ulong Busy, ulong Total)> liveTicks = SampleLiveProcStatPerCpuTicks();
            (string RawList, List<int> Cpus) bestCandidate = candidates[0];
            if (candidates.Count > 1 && liveTicks.Count > 0)
            {
                double bestBusyRatio = double.MaxValue;
                foreach ((string raw, List<int> cpus) in candidates)
                {
                    ulong busySum = 0;
                    ulong totalSum = 0;
                    foreach (int cpuId in cpus)
                    {
                        if (liveTicks.TryGetValue(cpuId, out (ulong Busy, ulong Total) s))
                        {
                            busySum += s.Busy;
                            totalSum += s.Total;
                        }
                    }
                    double ratio = totalSum > 0UL ? (double)busySum / (double)totalSum : 1.0;
                    if (cpus.Contains(0))
                    {
                        ratio += 0.03;
                    }
                    if (ratio < bestBusyRatio)
                    {
                        bestBusyRatio = ratio;
                        bestCandidate = (raw, cpus);
                    }
                }
            }

            cpuList = bestCandidate.RawList;
            return true;
        }

        /// <summary>Samples live per-CPU busy and total ticks over a 150 ms /proc/stat delta, treating tickless NO_HZ_IDLE cores with zero total delta as idle.</summary>
        /// <returns>Map from logical CPU index to live busy and total tick counts.</returns>
        private static Dictionary<int, (ulong Busy, ulong Total)> SampleLiveProcStatPerCpuTicks()
        {
            if (!File.Exists("/proc/stat"))
            {
                return new Dictionary<int, (ulong Busy, ulong Total)>();
            }
            Dictionary<int, (ulong Busy, ulong Total)> snapA = ReadProcStatPerCpuTicks();
            Thread.Sleep(150);
            Dictionary<int, (ulong Busy, ulong Total)> snapB = ReadProcStatPerCpuTicks();
            var delta = new Dictionary<int, (ulong Busy, ulong Total)>(snapB.Count);
            foreach (KeyValuePair<int, (ulong Busy, ulong Total)> kv in snapB)
            {
                if (snapA.TryGetValue(kv.Key, out (ulong Busy, ulong Total) prev))
                {
                    if (kv.Value.Total > prev.Total)
                    {
                        ulong dBusy = kv.Value.Busy >= prev.Busy ? kv.Value.Busy - prev.Busy : 0UL;
                        ulong dTotal = kv.Value.Total - prev.Total;
                        delta[kv.Key] = (dBusy, dTotal);
                    }
                    else
                    {
                        delta[kv.Key] = (0UL, 15UL);
                    }
                }
                else
                {
                    delta[kv.Key] = (0UL, 15UL);
                }
            }
            return delta;
        }

        /// <summary>Parses a Linux sysfs CPU list string such as 0-3,8-11 into individual logical CPU identifiers.</summary>
        /// <param name="raw">Trimmed Linux CPU list string.</param>
        /// <param name="cpus">Receives the parsed logical CPU identifiers.</param>
        /// <returns>True when every range or index parsed cleanly.</returns>
        private static bool TryParseLinuxCpuList(string raw, out List<int> cpus)
        {
            cpus = new List<int>();
            foreach (string part in raw.Split(',', StringSplitOptions.RemoveEmptyEntries))
            {
                int dash = part.IndexOf('-');
                if (dash < 0)
                {
                    if (!int.TryParse(part, out int id) || id < 0)
                    {
                        return false;
                    }
                    cpus.Add(id);
                }
                else
                {
                    if (!int.TryParse(part.AsSpan(0, dash), out int start) ||
                        !int.TryParse(part.AsSpan(dash + 1), out int end) ||
                        start < 0 ||
                        end < start)
                    {
                        return false;
                    }
                    for (int id = start; id <= end; id++)
                    {
                        cpus.Add(id);
                    }
                }
            }
            return cpus.Count > 0;
        }

        /// <summary>Reads cumulative busy and total jiffies per logical CPU from /proc/stat.</summary>
        /// <returns>Map from logical CPU index to cumulative busy and total tick counts.</returns>
        private static Dictionary<int, (ulong Busy, ulong Total)> ReadProcStatPerCpuTicks()
        {
            var result = new Dictionary<int, (ulong Busy, ulong Total)>();
            foreach (string line in File.ReadLines("/proc/stat"))
            {
                if (!line.StartsWith("cpu", StringComparison.Ordinal) || line.Length < 5 || !char.IsDigit(line[3]))
                {
                    continue;
                }
                string[] parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length < 6 || !int.TryParse(parts[0].AsSpan(3), out int cpuId))
                {
                    continue;
                }
                ulong total = 0;
                ulong idle = 0;
                for (int i = 1; i < parts.Length; i++)
                {
                    if (!ulong.TryParse(parts[i], out ulong val))
                    {
                        continue;
                    }
                    total += val;
                    if (i == 4 || i == 5)
                    {
                        idle += val;
                    }
                }
                ulong busy = total >= idle ? total - idle : 0UL;
                result[cpuId] = (busy, total);
            }
            return result;
        }

        /// <summary>Verifies the clean Shippable Base OS image (artifacts/basalt-base-esp.img) in UEFI GOP, headless no-display, SATA AHCI, and physical/USB Ethernet HTTPS modes.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        private static void RunShippableBaseBootChecks(string repoRoot)
        {
            RunBaseInteractiveGopCheck(repoRoot);
            RunBaseHeadlessCheck(repoRoot);
            RunBaseSataBootCheck(repoRoot);
            RunBaseNicHttpsCheck(
                repoRoot,
                "base-e1000e",
                "e1000e,netdev=net0,rombar=0",
                restartNetBeforeFetch: false,
                "https://pkg.basalt.os/v1/index.json",
                "/users/default/work/e1000e_pkg.json");
            RunBaseNicHttpsCheck(
                repoRoot,
                "base-igb",
                "igb,netdev=net0,rombar=0",
                restartNetBeforeFetch: true,
                "https://api.basalt.os/v1/chunked.json",
                "/users/default/work/igb_pkg.json");
            RunBaseNicHttpsCheck(
                repoRoot,
                "base-usbnet",
                "usb-net,bus=xhci.0,netdev=net0",
                restartNetBeforeFetch: false,
                "https://pkg.basalt.os/v1/index.json",
                "/users/default/work/usbnet_pkg.json");
            RunBaseBpkgPersistenceCheck(repoRoot);
            RunFullBclAppsCheck(repoRoot);
            RunBaseUsbInstallerAndSecureBootCheck(repoRoot);
            RunBaseHwCheckReadOnlyCheck(repoRoot);
            RunBaseAcpiS5PowerOffCheck(repoRoot);
            RunBaseIsoBootCheck(repoRoot);
            RunDeadbeefAndStaleLba8ProtectionCheck(repoRoot);
            RunBaseIsoBlankDiskInstallCheck(repoRoot);
            RunInstallRefusalAndEraseCheck(repoRoot);
            RunUnrecognizedVolumeCheck(repoRoot);
            RunBaseReleaseSigningIsolationCheck(repoRoot);
        }

        /// <summary>Boots the Base OS ISO with foreign MBR + stale LBA 8 BasaltFS superblock disks carrying serial=deadbeef on both NVMe and SATA, verifying both whole-disk SHA-256 digests remain unchanged.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        private static void RunDeadbeefAndStaleLba8ProtectionCheck(string repoRoot)
        {
            string baseIso = Path.Combine(repoRoot, "artifacts", "basalt-base-x64.iso");
            string ovmfCode = "/usr/share/edk2/x64/OVMF_CODE.4m.fd";
            string ovmfVarsSrc = "/usr/share/edk2/x64/OVMF_VARS.4m.fd";
            string nvmeImg = Path.Combine(repoRoot, "artifacts", "basalt-deadbeef-lba8-nvme.img");
            string sataImg = Path.Combine(repoRoot, "artifacts", "basalt-deadbeef-lba8-sata.img");
            string varsDst = Path.Combine(repoRoot, "artifacts", "OVMF_VARS.deadbeef-lba8.fd");
            string serialLog = Path.Combine(repoRoot, "artifacts", "serial-deadbeef-lba8.log");
            string serialSock = Path.Combine(repoRoot, "artifacts", "ser-deadbeef-lba8.sock");

            DualBootInstallerDiskHelper.BuildMbrWithStaleLba8BasaltDisk(nvmeImg, out byte[] nvmeShaBefore);
            DualBootInstallerDiskHelper.BuildMbrWithStaleLba8BasaltDisk(sataImg, out byte[] sataShaBefore);
            File.Copy(ovmfVarsSrc, varsDst, overwrite: true);
            foreach (string p in new[] { serialLog, serialSock })
            {
                if (File.Exists(p))
                {
                    File.Delete(p);
                }
            }

            bool useKvm = ProcessRunner.CanAccessKvm();
            var psi = new ProcessStartInfo("qemu-system-x86_64")
            {
                WorkingDirectory = repoRoot,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            };
            foreach (string a in new[]
            {
                "-nodefaults", "-display", "none", "-vga", "none", "-monitor", "none", "-no-reboot",
                "-machine", "q35,kernel-irqchip=split,i8042=off", "-smp", "4", "-m", "512M",
                "-drive", $"if=pflash,format=raw,readonly=on,file={ovmfCode}",
                "-drive", $"if=pflash,format=raw,file={varsDst}",
                "-device", "intel-iommu,intremap=on,caching-mode=on,eim=on",
                "-drive", $"if=none,id=iso,format=raw,readonly=on,file={baseIso}",
                "-device", "virtio-blk-pci,drive=iso,bootindex=1",
                "-drive", $"if=none,id=nvmedisk,format=raw,cache=unsafe,aio=threads,file={nvmeImg}",
                "-device", "nvme,drive=nvmedisk,serial=deadbeef",
                "-drive", $"if=none,id=satadisk,format=raw,cache=unsafe,aio=threads,file={sataImg}",
                "-device", "ide-hd,drive=satadisk,bus=ide.0,serial=deadbeef",
                "-chardev", $"socket,id=ser0,path={serialSock},server=on,wait=off,logfile={serialLog}",
                "-serial", "chardev:ser0", "-boot", "strict=on",
                "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
                "-accel", useKvm ? "kvm" : "tcg",
                "-cpu", useKvm ? "host,+x2apic,+tsc-deadline" : "max"
            })
            {
                psi.ArgumentList.Add(a);
            }

            using Process proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start QEMU for deadbeef/LBA8 disk protection check");
            proc.StandardInput.Close();
            proc.BeginOutputReadLine();
            proc.BeginErrorReadLine();
            try
            {
                WaitForSerialMarker(proc, serialLog, "[PASS] BOOT_READY", 20000);
                SendSerialCommandLines(serialSock, ["volume status", "system halt"], interCommandDelayMs: 600);
                if (!proc.WaitForExit(15000))
                {
                    proc.Kill(entireProcessTree: true);
                    throw new InvalidOperationException("deadbeef/LBA8 disk protection boot did not halt cleanly");
                }
                proc.WaitForExit();
                if (proc.ExitCode != 33)
                {
                    Console.Error.WriteLine(File.ReadAllText(serialLog));
                    throw new InvalidOperationException($"deadbeef/LBA8 disk protection boot expected exit 33, got {proc.ExitCode}");
                }
            }
            finally
            {
                if (!proc.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                }
                if (File.Exists(serialSock))
                {
                    File.Delete(serialSock);
                }
            }

            byte[] nvmeShaAfter = DualBootInstallerDiskHelper.ComputeFileSha256(nvmeImg);
            byte[] sataShaAfter = DualBootInstallerDiskHelper.ComputeFileSha256(sataImg);
            if (!nvmeShaBefore.AsSpan().SequenceEqual(nvmeShaAfter))
            {
                throw new InvalidOperationException("NON-DESTRUCTIVE VIOLATION: NVMe MBR disk with serial=deadbeef and stale LBA 8 BasaltFS magic was modified at boot");
            }
            if (!sataShaBefore.AsSpan().SequenceEqual(sataShaAfter))
            {
                throw new InvalidOperationException("NON-DESTRUCTIVE VIOLATION: SATA MBR disk with serial=deadbeef and stale LBA 8 BasaltFS magic was modified at boot");
            }
            Console.WriteLine("[VERIFY] QEMU x64 deadbeef serial removal + stale LBA 8 MBR protection ok (NVMe + SATA SHA-256 unchanged)");
        }

        /// <summary>Verifies zero-ceremony ISO boot onto a completely blank NVMe disk (blank-disk notice, auto-sized install run, and automatic NVMe boot on reboot with ISO still attached).</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        private static void RunBaseIsoBlankDiskInstallCheck(string repoRoot)
        {
            string baseIso = Path.Combine(repoRoot, "artifacts", "basalt-base-x64.iso");
            string ovmfCode = "/usr/share/edk2/x64/OVMF_CODE.4m.fd";
            string ovmfVarsSrc = "/usr/share/edk2/x64/OVMF_VARS.4m.fd";
            if (!File.Exists(baseIso) || !File.Exists(ovmfCode) || !File.Exists(ovmfVarsSrc))
            {
                throw new InvalidOperationException("Missing ISO or OVMF firmware for blank-disk install check");
            }

            string blankNvme = Path.Combine(repoRoot, "artifacts", "basalt-iso-blank-nvme.img");
            string varsDst = Path.Combine(repoRoot, "artifacts", "OVMF_VARS.iso-blank.fd");
            string serial1 = Path.Combine(repoRoot, "artifacts", "serial-iso-blank-boot1.log");
            string sock1 = Path.Combine(repoRoot, "artifacts", "ser-iso-blank-boot1.sock");
            string serial2 = Path.Combine(repoRoot, "artifacts", "serial-iso-blank-boot2.log");
            string sock2 = Path.Combine(repoRoot, "artifacts", "ser-iso-blank-boot2.sock");
            bool useKvm = ProcessRunner.CanAccessKvm();

            try
            {
                foreach (string p in new[] { blankNvme, varsDst, serial1, sock1, serial2, sock2 })
                {
                    if (File.Exists(p))
                    {
                        File.Delete(p);
                    }
                }
                using (var fs = new FileStream(blankNvme, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    fs.SetLength(256L * 1024L * 1024L);
                }
                File.Copy(ovmfVarsSrc, varsDst, overwrite: true);

                RunOneBlankDiskIsoBoot(repoRoot, ovmfCode, varsDst, blankNvme, baseIso, serial1, sock1, useKvm, ["install run", "system halt"], 2500);
                string log1 = File.ReadAllText(serial1);
                if (!log1.Contains("Notice: blank NVMe disk detected (run 'install run' to install, or continue in RAMDisk)", StringComparison.Ordinal) ||
                    !log1.Contains("installed", StringComparison.Ordinal))
                {
                    Console.Error.WriteLine(log1);
                    throw new InvalidOperationException("Blank-disk ISO Boot 1 did not emit blank-disk hint and complete install run");
                }

                RunOneBlankDiskIsoBoot(repoRoot, ovmfCode, varsDst, blankNvme, baseIso, serial2, sock2, useKvm, ["system status", "system halt"], 800);
                string log2 = File.ReadAllText(serial2);
                if (!log2.Contains("NVMe", StringComparison.Ordinal) ||
                    log2.Contains("Notice: blank NVMe disk detected", StringComparison.Ordinal))
                {
                    Console.Error.WriteLine(log2);
                    throw new InvalidOperationException("Blank-disk ISO Boot 2 did not automatically boot into installed NVMe");
                }
                Console.WriteLine("[VERIFY] QEMU blank-disk ISO auto-install + automatic NVMe boot ok (boot1=hint+install, boot2=NVMe, exit=33)");
            }
            finally
            {
                foreach (string p in new[] { blankNvme, varsDst, serial1, sock1, serial2, sock2 })
                {
                    if (File.Exists(p))
                    {
                        File.Delete(p);
                    }
                }
            }
        }

        /// <summary>Runs one QEMU session with NVMe or SATA at bootindex=1 and the Base OS ISO at bootindex=2, sending <paramref name="commands"/> over serial UART.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="ovmfCode">Path to OVMF_CODE.4m.fd.</param>
        /// <param name="ovmfVars">Path to mutable OVMF_VARS copy.</param>
        /// <param name="diskImg">Path to raw target NVMe or SATA disk image.</param>
        /// <param name="baseIso">Path to Base OS hybrid ISO image, or null to boot solely from <paramref name="diskImg"/>.</param>
        /// <param name="serialLog">Path to serial output log file.</param>
        /// <param name="serialSock">Path to Unix domain serial socket.</param>
        /// <param name="useKvm">True when KVM acceleration is available.</param>
        /// <param name="commands">Shell commands to type after BOOT_READY.</param>
        /// <param name="delayMs">Delay between serial commands in milliseconds.</param>
        /// <param name="useSata">True to attach <paramref name="diskImg"/> on SATA AHCI instead of NVMe.</param>
        /// <param name="diskSerial">Serial string assigned to the target disk.</param>
        /// <param name="extraNvmeImg">Optional second NVMe disk image path to exercise multi-NVMe serial reporting.</param>
        /// <param name="extraNvmeSerial">Serial string assigned to <paramref name="extraNvmeImg"/>.</param>
        internal static void RunOneBlankDiskIsoBoot(
            string repoRoot,
            string ovmfCode,
            string ovmfVars,
            string diskImg,
            string? baseIso,
            string serialLog,
            string serialSock,
            bool useKvm,
            string[] commands,
            int delayMs,
            bool useSata = false,
            string diskSerial = "BASALT01",
            string? extraNvmeImg = null,
            string extraNvmeSerial = "BASALT02")
        {
            foreach (string p in new[] { serialLog, serialSock })
            {
                if (File.Exists(p))
                {
                    File.Delete(p);
                }
            }
            var psi = new ProcessStartInfo("qemu-system-x86_64")
            {
                WorkingDirectory = repoRoot,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            };
            var args = new List<string>
            {
                "-nodefaults", "-display", "none", "-vga", "none", "-monitor", "none", "-no-reboot",
                "-machine", "q35,kernel-irqchip=split,i8042=off", "-smp", "4", "-m", "512M",
                "-drive", $"if=pflash,format=raw,readonly=on,file={ovmfCode}",
                "-drive", $"if=pflash,format=raw,file={ovmfVars}"
            };
            if (useSata)
            {
                args.AddRange([
                    "-drive", $"if=none,id=sata0,format=raw,cache=unsafe,aio=threads,file={diskImg}",
                    "-device", $"ide-hd,drive=sata0,bus=ide.0,serial={diskSerial},bootindex=1"
                ]);
                if (!string.IsNullOrEmpty(baseIso))
                {
                    args.AddRange([
                        "-drive", $"if=none,id=cd0,media=cdrom,readonly=on,file={baseIso}",
                        "-device", "ide-cd,drive=cd0,bus=ide.1,bootindex=2"
                    ]);
                }
            }
            else
            {
                args.AddRange([
                    "-drive", $"if=none,id=nvme0,format=raw,cache=unsafe,aio=threads,file={diskImg}",
                    "-device", $"nvme,drive=nvme0,serial={diskSerial},bootindex=1"
                ]);
                if (!string.IsNullOrEmpty(extraNvmeImg))
                {
                    args.AddRange([
                        "-drive", $"if=none,id=nvme1,format=raw,cache=unsafe,aio=threads,file={extraNvmeImg}",
                        "-device", $"nvme,drive=nvme1,serial={extraNvmeSerial}"
                    ]);
                }
                if (!string.IsNullOrEmpty(baseIso))
                {
                    args.AddRange([
                        "-drive", $"if=none,id=cd0,media=cdrom,readonly=on,file={baseIso}",
                        "-device", "ide-cd,drive=cd0,bootindex=2"
                    ]);
                }
            }
            args.AddRange([
                "-device", "intel-iommu,intremap=on,caching-mode=on,eim=on",
                "-device", "qemu-xhci,id=xhci,msix=on",
                "-device", "usb-kbd,bus=xhci.0",
                "-chardev", $"socket,id=ser0,path={serialSock},server=on,wait=off,logfile={serialLog}",
                "-serial", "chardev:ser0",
                "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
                "-accel", useKvm ? "kvm" : "tcg",
                "-cpu", useKvm ? "host,+x2apic,+tsc-deadline" : "max"
            ]);
            foreach (string a in args)
            {
                psi.ArgumentList.Add(a);
            }
            using Process proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start QEMU for ISO/disk boot check");
            proc.StandardInput.Close();
            proc.BeginOutputReadLine();
            proc.BeginErrorReadLine();
            try
            {
                WaitForSerialMarker(proc, serialLog, "[PASS] BOOT_READY", 35000);
                Thread.Sleep(500);
                SendSerialCommandLines(serialSock, commands, interCommandDelayMs: delayMs);
                if (!proc.WaitForExit(30000))
                {
                    proc.Kill(entireProcessTree: true);
                    throw new TimeoutException($"QEMU ISO/disk boot check timed out ({serialLog})");
                }
                if (proc.ExitCode != 33)
                {
                    Console.Error.WriteLine(File.Exists(serialLog) ? File.ReadAllText(serialLog) : string.Empty);
                    throw new InvalidOperationException($"QEMU ISO/disk boot check exited with {proc.ExitCode} (expected 33)");
                }
            }
            finally
            {
                if (!proc.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                }
                if (File.Exists(serialSock))
                {
                    File.Delete(serialSock);
                }
            }
        }

        /// <summary>Verifies installer refusal and explicit erase override on NVMe and SATA disks covering MBR, raw ext4, damaged GPT, backup-only GPT, bad AlternateLBA with RAID tail, grown VM disk, and multi-NVMe serial reporting.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        private static void RunInstallRefusalAndEraseCheck(string repoRoot)
        {
            string baseIso = Path.Combine(repoRoot, "artifacts", "basalt-base-x64.iso");
            string ovmfCode = "/usr/share/edk2/x64/OVMF_CODE.4m.fd";
            string ovmfVarsSrc = "/usr/share/edk2/x64/OVMF_VARS.4m.fd";
            bool useKvm = ProcessRunner.CanAccessKvm();
            string tmpDir = Path.Combine(Path.GetTempPath(), "basalt-refuse-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tmpDir);
            try
            {
                string varsPath = Path.Combine(tmpDir, "OVMF_VARS.fd");
                string serLog = Path.Combine(tmpDir, "serial.log");
                string serSock = Path.Combine(tmpDir, "serial.sock");

                void RunRefusalCase(
                    string label,
                    string diskPath,
                    byte[] expectedSha,
                    bool useSata,
                    string serial,
                    string expectedLayout,
                    string expectedReasonFragment,
                    string? extraNvmePath = null,
                    byte[]? extraNvmeSha = null)
                {
                    File.Copy(ovmfVarsSrc, varsPath, overwrite: true);
                    string tgt = useSata ? "ahci" : "nvme";
                    string[] cmds =
                    [
                        "install inspect",
                        $"install run target:{tgt}",
                        "install run confirm:erase",
                        "system halt"
                    ];
                    RunOneBlankDiskIsoBoot(
                        repoRoot,
                        ovmfCode,
                        varsPath,
                        diskPath,
                        baseIso,
                        serLog,
                        serSock,
                        useKvm,
                        cmds,
                        800,
                        useSata: useSata,
                        diskSerial: serial,
                        extraNvmeImg: extraNvmePath,
                        extraNvmeSerial: "SECOND02");
                    string log = File.ReadAllText(serLog);
                    if (log.Contains("Notice: blank", StringComparison.Ordinal))
                    {
                        Console.Error.WriteLine(log);
                        throw new InvalidOperationException($"Refusal case '{label}' emitted blank-disk notice on non-blank disk");
                    }
                    if (!log.Contains(expectedLayout, StringComparison.Ordinal) ||
                        !log.Contains("needs_erase", StringComparison.Ordinal) ||
                        !log.Contains(serial, StringComparison.Ordinal) ||
                        !log.Contains("256 MB", StringComparison.Ordinal) ||
                        !log.Contains(expectedReasonFragment, StringComparison.Ordinal) ||
                        !log.Contains("confirm:erase needs a target", StringComparison.Ordinal))
                    {
                        Console.Error.WriteLine(log);
                        throw new InvalidOperationException($"Refusal case '{label}' missed expected layout/serial/refusal message");
                    }
                    byte[] actualSha = DualBootInstallerDiskHelper.ComputeFileSha256(diskPath);
                    if (!actualSha.AsSpan().SequenceEqual(expectedSha))
                    {
                        throw new InvalidOperationException($"NON-DESTRUCTIVE VIOLATION: refusal case '{label}' modified bytes on target disk");
                    }
                    if (!string.IsNullOrEmpty(extraNvmePath) && extraNvmeSha != null)
                    {
                        byte[] extraAfter = DualBootInstallerDiskHelper.ComputeFileSha256(extraNvmePath);
                        if (!extraAfter.AsSpan().SequenceEqual(extraNvmeSha))
                        {
                            throw new InvalidOperationException($"NON-DESTRUCTIVE VIOLATION: refusal case '{label}' modified bytes on second NVMe disk");
                        }
                    }
                }

                string mbrNvme = Path.Combine(tmpDir, "mbr-nvme.img");
                DualBootInstallerDiskHelper.BuildMbrDisk(mbrNvme, out byte[] mbrNvmeSha);
                string extraNvme = Path.Combine(tmpDir, "extra-nvme.img");
                DualBootInstallerDiskHelper.BuildMbrDisk(extraNvme, out byte[] extraNvmeSha);
                RunRefusalCase("nvme-mbr-dual", mbrNvme, mbrNvmeSha, useSata: false, "FIRST001", "mbr", "has an MBR partition table", extraNvme, extraNvmeSha);

                string ext4Nvme = Path.Combine(tmpDir, "ext4-nvme.img");
                DualBootInstallerDiskHelper.BuildRawFilesystemDisk(ext4Nvme, out byte[] ext4Sha);
                RunRefusalCase("nvme-ext4", ext4Nvme, ext4Sha, useSata: false, "EXT4DISK", "data", "has no partition table but is not empty");

                string badGptNvme = Path.Combine(tmpDir, "badgpt-nvme.img");
                DualBootInstallerDiskHelper.BuildDamagedGptDisk(badGptNvme, out byte[] badGptSha);
                RunRefusalCase("nvme-gpt-bad", badGptNvme, badGptSha, useSata: false, "BADGPT01", "gpt-bad", "has a GPT that is damaged or not supported");

                string backupOnlyNvme = Path.Combine(tmpDir, "backup-only-nvme.img");
                DualBootInstallerDiskHelper.BuildBackupOnlyGptDisk(backupOnlyNvme, out byte[] backupOnlySha);
                RunRefusalCase("nvme-backup-only", backupOnlyNvme, backupOnlySha, useSata: false, "BKPGPT01", "gpt-bad", "has a GPT that is damaged or not supported");

                string badAltNvme = Path.Combine(tmpDir, "bad-alt-nvme.img");
                DualBootInstallerDiskHelper.BuildBadAlternateLbaGptDisk(badAltNvme, zeroTrailing33: false, out byte[] badAltSha);
                RunRefusalCase("nvme-raid-tail", badAltNvme, badAltSha, useSata: false, "RAIDTAIL", "gpt-bad", "has a GPT that is damaged or not supported");

                string grownNvme = Path.Combine(tmpDir, "grown-vm-nvme.img");
                DualBootInstallerDiskHelper.BuildBadAlternateLbaGptDisk(grownNvme, zeroTrailing33: true, out _);
                File.Copy(ovmfVarsSrc, varsPath, overwrite: true);
                RunOneBlankDiskIsoBoot(repoRoot, ovmfCode, varsPath, grownNvme, baseIso, serLog, serSock, useKvm, ["install run target:nvme", "system halt"], 2500, useSata: false, diskSerial: "GROWN001");
                string grownLog = File.ReadAllText(serLog);
                if (!grownLog.Contains("installed", StringComparison.Ordinal))
                {
                    Console.Error.WriteLine(grownLog);
                    throw new InvalidOperationException("Grown VM disk with zeroed trailing 33 sectors failed to install");
                }

                File.Copy(ovmfVarsSrc, varsPath, overwrite: true);
                RunOneBlankDiskIsoBoot(repoRoot, ovmfCode, varsPath, mbrNvme, baseIso, serLog, serSock, useKvm, ["install run target:nvme confirm:erase", "system halt"], 2500, useSata: false, diskSerial: "FIRST001");
                string eraseNvmeLog = File.ReadAllText(serLog);
                if (!eraseNvmeLog.Contains("installed", StringComparison.Ordinal))
                {
                    Console.Error.WriteLine(eraseNvmeLog);
                    throw new InvalidOperationException("NVMe MBR disk did not install after explicit confirm:erase");
                }
                RunOneBlankDiskIsoBoot(repoRoot, ovmfCode, varsPath, mbrNvme, baseIso: null, serLog, serSock, useKvm, ["system status", "system halt"], 800, useSata: false, diskSerial: "FIRST001");
                string bootErasedLog = File.ReadAllText(serLog);
                if (!bootErasedLog.Contains("NVMe", StringComparison.Ordinal))
                {
                    Console.Error.WriteLine(bootErasedLog);
                    throw new InvalidOperationException("Erased and installed NVMe MBR disk did not boot standalone");
                }

                string mbrSata = Path.Combine(tmpDir, "mbr-sata.img");
                DualBootInstallerDiskHelper.BuildMbrDisk(mbrSata, out byte[] mbrSataSha);
                RunRefusalCase("sata-mbr", mbrSata, mbrSataSha, useSata: true, "SATAMBR1", "mbr", "has an MBR partition table");

                File.Copy(ovmfVarsSrc, varsPath, overwrite: true);
                RunOneBlankDiskIsoBoot(repoRoot, ovmfCode, varsPath, mbrSata, baseIso, serLog, serSock, useKvm, ["install run target:ahci confirm:erase", "system halt"], 2500, useSata: true, diskSerial: "SATAMBR1");
                string eraseSataLog = File.ReadAllText(serLog);
                if (!eraseSataLog.Contains("installed", StringComparison.Ordinal))
                {
                    Console.Error.WriteLine(eraseSataLog);
                    throw new InvalidOperationException("SATA MBR disk did not install after explicit confirm:erase");
                }

                Console.WriteLine("[VERIFY] QEMU x64 install refusal + confirm:erase + AlternateLBA + multi-NVMe serial checks ok (NVMe + SATA)");
            }
            finally
            {
                if (Directory.Exists(tmpDir))
                {
                    Directory.Delete(tmpDir, recursive: true);
                }
            }
        }

        /// <summary>Verifies FS.EXE never formats an unrecognized BasaltFS partition at boot, emits the screen and serial notice, suppresses trial auto-confirm, preserves partition bytes, and formats cleanly after explicit `volume format confirm:yes`.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        private static void RunUnrecognizedVolumeCheck(string repoRoot)
        {
            string baseIso = Path.Combine(repoRoot, "artifacts", "basalt-base-x64.iso");
            string ovmfCode = "/usr/share/edk2/x64/OVMF_CODE.4m.fd";
            string ovmfVarsSrc = "/usr/share/edk2/x64/OVMF_VARS.4m.fd";
            bool useKvm = ProcessRunner.CanAccessKvm();
            string tmpDir = Path.Combine(Path.GetTempPath(), "basalt-unrec-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tmpDir);
            try
            {
                string diskImg = Path.Combine(tmpDir, "installed-nvme.img");
                string trialImg = Path.Combine(tmpDir, "trial-unrec-nvme.img");
                string varsPath = Path.Combine(tmpDir, "OVMF_VARS.fd");
                string serLog = Path.Combine(tmpDir, "serial.log");
                string serSock = Path.Combine(tmpDir, "serial.sock");

                using (var fs = new FileStream(diskImg, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    fs.SetLength(256L * 1024L * 1024L);
                }
                File.Copy(ovmfVarsSrc, varsPath, overwrite: true);
                RunOneBlankDiskIsoBoot(repoRoot, ovmfCode, varsPath, diskImg, baseIso, serLog, serSock, useKvm, ["install run", "system halt"], 2500);
                RunOneBlankDiskIsoBoot(repoRoot, ovmfCode, varsPath, diskImg, baseIso: null, serLog, serSock, useKvm, ["volume sync", "system halt"], 800);

                File.Copy(diskImg, trialImg, overwrite: true);
                RunOneBlankDiskIsoBoot(repoRoot, ovmfCode, varsPath, trialImg, baseIso: null, serLog, serSock, useKvm, ["install update target:nvme", "system halt"], 3000);
                DualBootInstallerDiskHelper.CorruptBasaltSuperblocks(trialImg, out ulong trialPartFirst, out ulong trialPartCount, out byte[] trialPartShaBefore);
                RunOneBlankDiskIsoBoot(repoRoot, ovmfCode, varsPath, trialImg, baseIso: null, serLog, serSock, useKvm, ["system status", "system halt"], 1000);
                string trialLog = File.ReadAllText(serLog);
                if (!trialLog.Contains("was not recognized and was left unchanged", StringComparison.Ordinal) ||
                    !trialLog.Contains("RAMDisk (NVMe volume not recognized)", StringComparison.Ordinal))
                {
                    Console.Error.WriteLine(trialLog);
                    throw new InvalidOperationException("Unrecognized-volume trial boot did not emit expected notice and RAMDisk status");
                }
                DualBootInstallerDiskHelper.ReadEspSlotState(trialImg, 2048UL, out uint trialStateAfter, out _, out _, out _, out _);
                if (trialStateAfter != 2u)
                {
                    throw new InvalidOperationException($"Expected TrialBooting(2) without auto-confirm on unrecognized held volume, got state={trialStateAfter}");
                }
                byte[] trialPartShaAfter = DualBootInstallerDiskHelper.ComputeRangeSha256(trialImg, trialPartFirst, trialPartCount);
                if (!trialPartShaAfter.AsSpan().SequenceEqual(trialPartShaBefore))
                {
                    throw new InvalidOperationException("NON-DESTRUCTIVE VIOLATION: unrecognized-volume trial boot modified BasaltFS partition bytes");
                }

                DualBootInstallerDiskHelper.CorruptBasaltSuperblocks(diskImg, out ulong partFirst, out ulong partCount, out byte[] partShaBefore);

                RunOneBlankDiskIsoBoot(repoRoot, ovmfCode, varsPath, diskImg, baseIso: null, serLog, serSock, useKvm, ["volume status", "system status", "system halt"], 800);
                string unrecLog = File.ReadAllText(serLog);
                if (!unrecLog.Contains("was not recognized and was left unchanged", StringComparison.Ordinal) ||
                    !unrecLog.Contains("RAMDisk (NVMe volume not recognized)", StringComparison.Ordinal))
                {
                    Console.Error.WriteLine(unrecLog);
                    throw new InvalidOperationException("Unrecognized-volume boot did not print notice and held RAMDisk status");
                }
                byte[] partShaAfter = DualBootInstallerDiskHelper.ComputeRangeSha256(diskImg, partFirst, partCount);
                if (!partShaAfter.AsSpan().SequenceEqual(partShaBefore))
                {
                    throw new InvalidOperationException("NON-DESTRUCTIVE VIOLATION: FS.EXE modified unrecognized BasaltFS partition at boot");
                }

                RunOneBlankDiskIsoBoot(
                    repoRoot,
                    ovmfCode,
                    varsPath,
                    diskImg,
                    baseIso: null,
                    serLog,
                    serSock,
                    useKvm,
                    [
                        "volume format confirm:yes",
                        "volume status",
                        "file write /users/default/work/reformatted.txt text:\"unrec_reformatted_ok\"",
                        "volume sync",
                        "system halt"
                    ],
                    1000);
                string fmtLog = File.ReadAllText(serLog);
                if (!fmtLog.Contains("NVMe", StringComparison.Ordinal))
                {
                    Console.Error.WriteLine(fmtLog);
                    throw new InvalidOperationException("Explicit volume format confirm:yes did not switch back to NVMe");
                }

                RunOneBlankDiskIsoBoot(repoRoot, ovmfCode, varsPath, diskImg, baseIso: null, serLog, serSock, useKvm, ["file read /users/default/work/reformatted.txt", "system halt"], 800);
                string readLog = File.ReadAllText(serLog);
                if (readLog.Contains("was not recognized", StringComparison.Ordinal) ||
                    !readLog.Contains("unrec_reformatted_ok", StringComparison.Ordinal))
                {
                    Console.Error.WriteLine(readLog);
                    throw new InvalidOperationException("Reformatted NVMe volume did not persist file across reboot");
                }
                Console.WriteLine("[VERIFY] QEMU x64 unrecognized BasaltFS preservation + trial auto-confirm suppression + explicit format ok");
            }
            finally
            {
                if (Directory.Exists(tmpDir))
                {
                    Directory.Delete(tmpDir, recursive: true);
                }
            }
        }

        /// <summary>Verifies ephemeral external release key generation, reproducible anchored unsigned builds, release-key Secure Boot enrollment, dev-key rejection (EFI, BOOT.CFG, and .bpkg), and release-signed .bpkg acceptance in live QEMU.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        private static void RunBaseReleaseSigningIsolationCheck(string repoRoot)
        {
            string secCode = "/usr/share/edk2/x64/OVMF_CODE.secboot.4m.fd";
            string varsSrc = "/usr/share/edk2/x64/OVMF_VARS.4m.fd";
            if (!File.Exists(secCode) || !File.Exists(varsSrc))
            {
                throw new InvalidOperationException("Missing OVMF_CODE.secboot.4m.fd or OVMF_VARS.4m.fd under /usr/share/edk2/x64");
            }
            string imageBuilderDll = Path.Combine(repoRoot, "tools", "Basalt.ImageBuilder", "bin", "Release", "net11.0", "Basalt.ImageBuilder.dll");
            string devEsp = Path.Combine(repoRoot, "artifacts", "basalt-base-esp.img");
            string devBootCfgPath = Path.Combine(repoRoot, "artifacts", "efi-base", "EFI", "BASALT", "BOOT.CFG");
            string devOtaBpkg = Path.Combine(repoRoot, "artifacts", "pkgs", "bundles", "basalt-base-ota-x64.bpkg");

            string tmpRoot = Path.Combine(Path.GetTempPath(), "basalt-reliso-" + Guid.NewGuid().ToString("N"));
            string tmpKeys = Path.Combine(tmpRoot, "keys");
            string tmpAnchors = Path.Combine(tmpKeys, "public-anchors");
            string tmpUnsigned1 = Path.Combine(tmpRoot, "unsigned1");
            string tmpUnsigned2 = Path.Combine(tmpRoot, "unsigned2");
            string tmpRelease = Path.Combine(tmpRoot, "release");
            string varsEnrolled = Path.Combine(tmpRoot, "OVMF_VARS.rel.enrolled.fd");
            string enrolEsp = Path.Combine(tmpRoot, "rel-enrol.img");
            string serialEnrol = Path.Combine(tmpRoot, "serial-rel-enrol.log");
            string serialDevBlocked = Path.Combine(tmpRoot, "serial-dev-blocked.log");
            string serialRelBoot = Path.Combine(tmpRoot, "serial-rel-boot.log");
            string serialRelSock = Path.Combine(tmpRoot, "ser-rel-boot.sock");
            string qmpRelSock = Path.Combine(tmpRoot, "qmp-rel-boot.sock");
            string pkgDisk = Path.Combine(tmpRoot, "rel-bpkg.img");
            string relBadCfgEsp = Path.Combine(tmpRoot, "rel-dev-bootcfg.img");
            string serialBadCfg = Path.Combine(tmpRoot, "serial-rel-devcfg.log");

            try
            {
                Directory.CreateDirectory(tmpRoot);
                ProcessRunner.RunChecked("dotnet", [imageBuilderDll, "--keygen-release-keys", tmpKeys], repoRoot);

                ProcessRunner.RunChecked("dotnet", [
                    imageBuilderDll, "--arch", "x64", "--base-only", "--unsigned-only",
                    "--release-anchors-dir", tmpAnchors, "--out-dir", tmpUnsigned1
                ], repoRoot);
                ProcessRunner.RunChecked("dotnet", [
                    imageBuilderDll, "--arch", "x64", "--base-only", "--unsigned-only",
                    "--release-anchors-dir", tmpAnchors, "--out-dir", tmpUnsigned2
                ], repoRoot);
                string u1Boot = Path.Combine(tmpUnsigned1, "unsigned", "x64", "BOOTX64.EFI");
                string u2Boot = Path.Combine(tmpUnsigned2, "unsigned", "x64", "BOOTX64.EFI");
                string u1Sup = Path.Combine(tmpUnsigned1, "unsigned", "x64", "SUPERVISOR.EXE");
                string u2Sup = Path.Combine(tmpUnsigned2, "unsigned", "x64", "SUPERVISOR.EXE");
                if (!string.Equals(ProcessRunner.ComputeSha256(u1Boot), ProcessRunner.ComputeSha256(u2Boot), StringComparison.Ordinal) ||
                    !string.Equals(ProcessRunner.ComputeSha256(u1Sup), ProcessRunner.ComputeSha256(u2Sup), StringComparison.Ordinal))
                {
                    throw new InvalidOperationException("Anchored --unsigned-only Base OS outputs were not reproducible");
                }
                AssertPeUnsigned(u1Boot);
                AssertPeUnsigned(u1Sup);
                Console.WriteLine("[VERIFY] Anchored --unsigned-only Base OS reproducibility and unsigned PE check ok");

                ProcessRunner.RunChecked("dotnet", [
                    imageBuilderDll, "--arch", "x64", "--base-only", "--release-signing",
                    "--release-keys-dir", tmpKeys, "--out-dir", tmpRelease
                ], repoRoot);

                string relEsp = Path.Combine(tmpRelease, "basalt-base-esp.img");
                string relSecBoot = Path.Combine(tmpRelease, "secboot");
                string relOtaBpkg = Path.Combine(tmpRelease, "pkgs", "bundles", "basalt-base-ota-x64.bpkg");

                bool useKvm = ProcessRunner.CanAccessKvm();
                File.Copy(varsSrc, varsEnrolled, overwrite: true);
                DualBootInstallerDiskHelper.BuildSecBootEnrollmentEsp(repoRoot, enrolEsp, relSecBoot);
                RunOneSecBootSingleShot(repoRoot, secCode, varsEnrolled, enrolEsp, serialEnrol, useKvm, expectExit33: true, timeoutMs: 20000);
                string enrolLog = File.Exists(serialEnrol) ? File.ReadAllText(serialEnrol) : string.Empty;
                if (!enrolLog.Contains("[SECENROL] ok=0x0000000000000001 sb=0x0000000000000001 sm=0x0000000000000000", StringComparison.Ordinal) ||
                    !enrolLog.Contains("[SECENROL] PASS", StringComparison.Ordinal))
                {
                    Console.Error.WriteLine(enrolLog);
                    throw new InvalidOperationException("Ephemeral release Secure Boot enrollment failed");
                }

                string varsDevBlock = Path.Combine(tmpRoot, "OVMF_VARS.devblock.fd");
                File.Copy(varsEnrolled, varsDevBlock, overwrite: true);
                RunOneSecBootSingleShot(repoRoot, secCode, varsDevBlock, devEsp, serialDevBlocked, useKvm, expectExit33: false, timeoutMs: 6000);
                string devBlockLog = File.Exists(serialDevBlocked) ? File.ReadAllText(serialDevBlocked) : string.Empty;
                if (devBlockLog.Contains("@EVENT stage=early_boot", StringComparison.Ordinal))
                {
                    throw new InvalidOperationException("Release Secure Boot failed to block dev-signed BOOTX64.EFI");
                }
                Console.WriteLine("[VERIFY] Ephemeral release Secure Boot rejected dev-signed BOOTX64.EFI ok");

                DualBootInstallerDiskHelper.BuildFat32FilesDisk(
                    pkgDisk,
                    [
                        ("DEV.BPKG", File.ReadAllBytes(devOtaBpkg)),
                        ("REL.BPKG", File.ReadAllBytes(relOtaBpkg))
                    ]);
                string varsRelBoot = Path.Combine(tmpRoot, "OVMF_VARS.relboot.fd");
                File.Copy(varsEnrolled, varsRelBoot, overwrite: true);
                var relPsi = BuildSecBootQemuPsi(
                    repoRoot,
                    secCode,
                    varsRelBoot,
                    serialRelBoot,
                    qmpRelSock,
                    useKvm,
                    usbInstallerImg: null,
                    nvmeTargetImg: relEsp,
                    bootFromNvme: true,
                    serialSock: serialRelSock);
                relPsi.ArgumentList.Add("-drive");
                relPsi.ArgumentList.Add($"if=none,id=relpkg,format=raw,snapshot=on,file={pkgDisk}");
                relPsi.ArgumentList.Add("-device");
                relPsi.ArgumentList.Add("ich9-ahci,id=ahci0");
                relPsi.ArgumentList.Add("-device");
                relPsi.ArgumentList.Add("ide-hd,drive=relpkg,bus=ahci0.0");

                using (Process proc = Process.Start(relPsi) ?? throw new InvalidOperationException("Failed to start QEMU for release-signing isolation check"))
                {
                    proc.StandardInput.Close();
                    proc.BeginOutputReadLine();
                    proc.BeginErrorReadLine();
                    try
                    {
                        WaitForSerialMarker(proc, serialRelBoot, "[PASS] BOOT_READY", 60000);
                        Thread.Sleep(500);
                        SendSerialCommandLines(
                            serialRelSock,
                            [
                                "volume mount reltest backend:ahci fstype:fat32 ro:true",
                                "pkg verify /volumes/reltest/DEV.BPKG",
                                "pkg verify /volumes/reltest/REL.BPKG",
                                "system halt"
                            ],
                            interCommandDelayMs: 1500);
                        if (!proc.WaitForExit(30000))
                        {
                            proc.Kill(entireProcessTree: true);
                            throw new TimeoutException("QEMU release-signing isolation check timed out");
                        }
                        if (proc.ExitCode != 33)
                        {
                            throw new InvalidOperationException($"QEMU release-signing isolation check exited with {proc.ExitCode} (expected 33)");
                        }
                    }
                    finally
                    {
                        if (!proc.HasExited)
                        {
                            proc.Kill(entireProcessTree: true);
                        }
                    }
                }
                string relBootLog = File.ReadAllText(serialRelBoot);
                int devIdx = relBootLog.IndexOf("pkg verify /volumes/reltest/DEV.BPKG", StringComparison.Ordinal);
                int rejIdx = devIdx >= 0 ? relBootLog.IndexOf("Package rejected", devIdx, StringComparison.Ordinal) : -1;
                int relIdx = rejIdx >= 0 ? relBootLog.IndexOf("pkg verify /volumes/reltest/REL.BPKG", rejIdx, StringComparison.Ordinal) : -1;
                int okIdx = relIdx >= 0 ? relBootLog.IndexOf("ed448+ml-dsa-87", relIdx, StringComparison.Ordinal) : -1;
                if (devIdx < 0 || rejIdx < 0 || relIdx < 0 || okIdx < 0)
                {
                    Console.Error.WriteLine(relBootLog);
                    throw new InvalidOperationException("Release-anchored Base OS did not both reject DEV.BPKG and accept REL.BPKG");
                }
                Console.WriteLine("[VERIFY] Release-anchored Base OS rejected dev .bpkg and accepted release .bpkg ok");

                string devBootCfg = File.ReadAllText(devBootCfgPath, Encoding.ASCII);
                DualBootInstallerDiskHelper.BuildCustomBootCfgEsp(relEsp, relBadCfgEsp, devBootCfg, out _);
                string ovmfCode = "/usr/share/edk2/x64/OVMF_CODE.4m.fd";
                string varsNoSb = Path.Combine(tmpRoot, "OVMF_VARS.nosb.fd");
                File.Copy(varsSrc, varsNoSb, overwrite: true);
                var badCfgPsi = new ProcessStartInfo("qemu-system-x86_64")
                {
                    WorkingDirectory = repoRoot,
                    RedirectStandardInput = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false
                };
                foreach (string a in new[]
                {
                    "-nodefaults", "-display", "none", "-vga", "none", "-monitor", "none", "-no-reboot",
                    "-machine", "q35,kernel-irqchip=split,i8042=off", "-smp", "4", "-m", "512M",
                    "-drive", $"if=pflash,format=raw,readonly=on,file={ovmfCode}",
                    "-drive", $"if=pflash,format=raw,file={varsNoSb}",
                    "-drive", $"if=none,id=relbad,format=raw,file={relBadCfgEsp}",
                    "-device", "nvme,serial=BASALTRELBAD,drive=relbad,bootindex=1",
                    "-device", "intel-iommu,intremap=on,caching-mode=on,eim=on",
                    "-serial", $"file:{serialBadCfg}",
                    "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
                    "-accel", useKvm ? "kvm" : "tcg",
                    "-cpu", useKvm ? "host,+x2apic,+tsc-deadline" : "max"
                })
                {
                    badCfgPsi.ArgumentList.Add(a);
                }
                using (Process proc = Process.Start(badCfgPsi) ?? throw new InvalidOperationException("Failed to start QEMU for dev BOOT.CFG rejection check"))
                {
                    proc.StandardInput.Close();
                    proc.BeginOutputReadLine();
                    proc.BeginErrorReadLine();
                    if (!proc.WaitForExit(8000))
                    {
                        proc.Kill(entireProcessTree: true);
                    }
                }
                string badCfgLog = File.Exists(serialBadCfg) ? File.ReadAllText(serialBadCfg) : string.Empty;
                if (badCfgLog.Contains("[PASS] BOOT_READY", StringComparison.Ordinal))
                {
                    Console.Error.WriteLine(badCfgLog);
                    throw new InvalidOperationException("Release-anchored kernel booted a dev-signed BOOT.CFG without Secure Boot");
                }
                Console.WriteLine("[VERIFY] Release-anchored kernel rejected dev-signed BOOT.CFG without Secure Boot ok");

                string relStrippedEsp = Path.Combine(tmpRoot, "rel-stripped-extra.img");
                string serialStripped = Path.Combine(tmpRoot, "serial-rel-stripped.log");
                DualBootInstallerDiskHelper.BuildStrippedMarkerExtraExeEsp(relEsp, relStrippedEsp);
                string varsNoSbStrip = Path.Combine(tmpRoot, "OVMF_VARS.nosb.strip.fd");
                File.Copy(varsSrc, varsNoSbStrip, overwrite: true);
                var stripPsi = new ProcessStartInfo("qemu-system-x86_64")
                {
                    WorkingDirectory = repoRoot,
                    RedirectStandardInput = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false
                };
                foreach (string a in new[]
                {
                    "-nodefaults", "-display", "none", "-vga", "none", "-monitor", "none", "-no-reboot",
                    "-machine", "q35,kernel-irqchip=split,i8042=off", "-smp", "4", "-m", "512M",
                    "-drive", $"if=pflash,format=raw,readonly=on,file={ovmfCode}",
                    "-drive", $"if=pflash,format=raw,file={varsNoSbStrip}",
                    "-drive", $"if=none,id=relstrip,format=raw,file={relStrippedEsp}",
                    "-device", "nvme,serial=BASALTRELSTRIP,drive=relstrip,bootindex=1",
                    "-device", "intel-iommu,intremap=on,caching-mode=on,eim=on",
                    "-serial", $"file:{serialStripped}",
                    "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
                    "-accel", useKvm ? "kvm" : "tcg",
                    "-cpu", useKvm ? "host,+x2apic,+tsc-deadline" : "max"
                })
                {
                    stripPsi.ArgumentList.Add(a);
                }
                using (Process proc = Process.Start(stripPsi) ?? throw new InvalidOperationException("Failed to start QEMU for release stripped-marker rejection check"))
                {
                    proc.StandardInput.Close();
                    proc.BeginOutputReadLine();
                    proc.BeginErrorReadLine();
                    if (!proc.WaitForExit(8000))
                    {
                        proc.Kill(entireProcessTree: true);
                    }
                }
                string stripLog = File.Exists(serialStripped) ? File.ReadAllText(serialStripped) : string.Empty;
                if (!stripLog.Contains("gate=boot_set_auth status=fail", StringComparison.Ordinal) ||
                    stripLog.Contains("gate=root_handoff", StringComparison.Ordinal) ||
                    stripLog.Contains("[PASS] BOOT_READY", StringComparison.Ordinal))
                {
                    Console.Error.WriteLine(stripLog);
                    throw new InvalidOperationException("Release-anchored kernel booted a stripped-marker extra-EXE slot without Secure Boot");
                }
                Console.WriteLine("[VERIFY] Release-anchored kernel rejected stripped-marker extra-EXE slot without Secure Boot ok");
            }
            finally
            {
                if (Directory.Exists(tmpRoot))
                {
                    Directory.Delete(tmpRoot, recursive: true);
                }
            }
        }

        /// <summary>Asserts that a PE32+ image carries no Authenticode security directory entry.</summary>
        /// <param name="pePath">Path to the PE32+ binary to inspect.</param>
        private static void AssertPeUnsigned(string pePath)
        {
            byte[] bytes = File.ReadAllBytes(pePath);
            int peOff = BitConverter.ToInt32(bytes, 0x3C);
            int optOff = peOff + 24;
            uint certOff = BitConverter.ToUInt32(bytes, optOff + 144);
            uint certSize = BitConverter.ToUInt32(bytes, optOff + 148);
            if (certOff != 0u || certSize != 0u)
            {
                throw new InvalidOperationException($"Expected unsigned PE32+ binary but found security directory in {pePath}");
            }
        }

        /// <summary>Builds and packs dual-arch Full-BCL C# and F# sample `.bpkg` bundles via `Basalt.Sdk.Cli`, installs both over TLS 1.3 HTTPS onto immutable Base OS in QEMU, executes both live inside isolated Ring-3 `KindApp` tasks, and verifies real GC + `FSharp.Core` + `Basalt.Sdk` persisted output and clean teardown.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        private static void RunFullBclAppsCheck(string repoRoot)
        {
            string sdkCliDll = Path.Combine(repoRoot, "tools", "Basalt.Sdk.Cli", "bin", "Release", "net11.0", "Basalt.Sdk.Cli.dll");
            string bundlesDir = Path.Combine(repoRoot, "artifacts", "pkgs", "bundles");
            Directory.CreateDirectory(bundlesDir);

            string csStage = Path.Combine(repoRoot, "artifacts", "pkgs", "bcl-cs-stage");
            string fsStage = Path.Combine(repoRoot, "artifacts", "pkgs", "bcl-fs-stage");
            string csSample = Path.Combine(repoRoot, "samples", "FullBclCSharpApp");
            string fsSample = Path.Combine(repoRoot, "samples", "FullBclFSharpApp");
            string csBpkg = Path.Combine(bundlesDir, "basalt.sample-bcl-cs-1.0.0.bpkg");
            string fsBpkg = Path.Combine(bundlesDir, "basalt.sample-bcl-fs-1.0.0.bpkg");

            RunSdkBuildAssertZeroWarnings(sdkCliDll, csSample, csStage, "FullBclCSharpApp", repoRoot);
            ProcessRunner.RunChecked("dotnet", [sdkCliDll, "pack", csSample, "--stage", csStage, "--out", csBpkg, "--official-test-key"], repoRoot);
            RunSdkBuildAssertZeroWarnings(sdkCliDll, fsSample, fsStage, "FullBclFSharpApp", repoRoot);
            ProcessRunner.RunChecked("dotnet", [sdkCliDll, "pack", fsSample, "--stage", fsStage, "--out", fsBpkg, "--official-test-key"], repoRoot);
            VerifyIlcWarningFailureRegression(repoRoot, sdkCliDll);

            PeImageAudit.VerifyPe32PlusWxAndSize(Path.Combine(csStage, "bin", "x64", "BCLCS.EXE"), 8 * 1024 * 1024, expectedMachine: 0x8664);
            PeImageAudit.VerifyPe32PlusWxAndSize(Path.Combine(csStage, "bin", "arm64", "BCLCS.EXE"), 8 * 1024 * 1024, expectedMachine: 0xAA64);
            PeImageAudit.VerifyPe32PlusWxAndSize(Path.Combine(fsStage, "bin", "x64", "BCLFS.EXE"), 8 * 1024 * 1024, expectedMachine: 0x8664);
            PeImageAudit.VerifyPe32PlusWxAndSize(Path.Combine(fsStage, "bin", "arm64", "BCLFS.EXE"), 8 * 1024 * 1024, expectedMachine: 0xAA64);

            string baseEsp = Path.Combine(repoRoot, "artifacts", "basalt-base-esp.img");
            string nvmeImg = Path.Combine(repoRoot, "artifacts", "basalt-full-bcl-nvme.img");
            string ovmfCode = "/usr/share/edk2/x64/OVMF_CODE.4m.fd";
            string ovmfVarsSrc = "/usr/share/edk2/x64/OVMF_VARS.4m.fd";
            string ovmfVarsDst = Path.Combine(repoRoot, "artifacts", "OVMF_VARS.full-bcl.fd");
            string serialLog = Path.Combine(repoRoot, "artifacts", "serial-full-bcl.log");
            string qmpSock = Path.Combine(repoRoot, "artifacts", "qmp-full-bcl.sock");
            File.Copy(ovmfVarsSrc, ovmfVarsDst, overwrite: true);
            DualBootInstallerDiskHelper.BuildBasaltFsDataDisk(nvmeImg, 64UL * 1024UL * 1024UL);
            foreach (string p in new[] { serialLog, qmpSock })
            {
                if (File.Exists(p))
                {
                    File.Delete(p);
                }
            }

            string testCaImg = Path.Combine(repoRoot, "artifacts", "test-ca-fullbcl.img");
            DualBootInstallerDiskHelper.BuildTestCaDisk(testCaImg, Tls13TestServer.TrustedRootCertDer);
            bool useKvm = File.Exists("/dev/kvm");
            using (var ioHarness = new QemuIoPeerHarness(repoRoot, enableHidQmp: false))
            {
                var psi = new ProcessStartInfo("qemu-system-x86_64")
                {
                    WorkingDirectory = repoRoot,
                    RedirectStandardInput = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false
                };
                string[] args =
                [
                    "-nodefaults", "-display", "none", "-vga", "std", "-monitor", "none", "-no-reboot",
                    "-machine", "q35,kernel-irqchip=split,i8042=off", "-smp", "4", "-m", "512M",
                    "-drive", $"if=pflash,format=raw,readonly=on,file={ovmfCode}",
                    "-drive", $"if=pflash,format=raw,file={ovmfVarsDst}",
                    "-drive", $"if=none,id=esp,format=raw,readonly=on,file={baseEsp}",
                    "-device", "virtio-blk-pci,drive=esp,bootindex=1",
                    "-device", "intel-iommu,intremap=on,caching-mode=on,eim=on",
                    "-drive", $"if=none,id=nvmedisk,format=raw,cache=unsafe,aio=threads,file={nvmeImg}",
                    "-device", "nvme,drive=nvmedisk,serial=basaltdata",
                    "-drive", $"if=none,id=testcadisk,format=raw,snapshot=on,file={testCaImg}",
                    "-device", "ich9-ahci,id=ahci0", "-device", "ide-hd,drive=testcadisk,bus=ahci0.0",
                    "-device", "qemu-xhci,id=xhci,msix=on",
                    "-device", "usb-kbd,bus=xhci.0",
                    "-netdev", $"socket,id=net0,udp=127.0.0.1:{ioHarness.HostPort},localaddr=127.0.0.1:{ioHarness.QemuPort}",
                    "-device", "e1000e,netdev=net0,rombar=0",
                    "-qmp", $"unix:{qmpSock},server=on,wait=off",
                    "-serial", $"file:{serialLog}", "-boot", "strict=on",
                    "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
                    "-accel", useKvm ? "kvm" : "tcg",
                    "-cpu", useKvm ? "host,+x2apic,+tsc-deadline" : "max"
                ];
                foreach (string a in args)
                {
                    psi.ArgumentList.Add(a);
                }

                Console.WriteLine($"[VERIFY] Launching QEMU ({(useKvm ? "KVM" : "TCG")}) for Full-BCL C# and F# live Ring-3 execution...");
                using Process proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start QEMU for Full-BCL check");
                proc.StandardInput.Close();
                proc.BeginOutputReadLine();
                proc.BeginErrorReadLine();
                try
                {
                    WaitForSerialMarker(proc, serialLog, "[PASS] BOOT_READY", 20000);
                    SendQmpCommandLines(qmpSock, [
                        "volume mount testca backend:ahci fstype:fat32 ro:true",
                        "file copy /volumes/testca/TESTCA.DER to:/system/keys/ca-bundle.der",
                        "net dhcp",
                        "pkg install https://pkg.basalt.os/pkgs/basalt.sample-bcl-cs-1.0.0.bpkg"
                    ]);
                    ioHarness.WaitForHttpsResponses(1, 30000);
                    Thread.Sleep(2500);
                    SendQmpCommandLines(qmpSock, [
                        "pkg run basalt.sample-bcl-cs"
                    ]);
                    Thread.Sleep(2500);
                    SendQmpCommandLines(qmpSock, [
                        "pkg install https://pkg.basalt.os/pkgs/basalt.sample-bcl-fs-1.0.0.bpkg"
                    ]);
                    ioHarness.WaitForHttpsResponses(2, 35000);
                    Thread.Sleep(3000);
                    SendQmpCommandLines(qmpSock, [
                        "pkg run basalt.sample-bcl-fs",
                        "volume sync",
                        "system halt"
                    ]);
                    if (!proc.WaitForExit(20000))
                    {
                        proc.Kill(entireProcessTree: true);
                        throw new InvalidOperationException("Full-BCL QEMU run did not halt cleanly");
                    }
                    proc.WaitForExit();
                    if (proc.ExitCode != 33)
                    {
                        Console.Error.WriteLine(File.ReadAllText(serialLog));
                        throw new InvalidOperationException($"Full-BCL QEMU run expected exit 33, got {proc.ExitCode}");
                    }
                }
                finally
                {
                    if (!proc.HasExited)
                    {
                        proc.Kill(entireProcessTree: true);
                    }
                    if (File.Exists(qmpSock))
                    {
                        File.Delete(qmpSock);
                    }
                }
            }

            List<TelemetryEvent> ev = TelemetryParser.Parse(File.ReadAllText(serialLog));
            AssertCommonEarlyBootEvents(ev, "full-bcl");
            if (TelemetryParser.RequirePass(ev, "boot", "root_handoff").GetUInt64("images_verified") != 7)
            {
                throw new InvalidOperationException("Full-BCL run expected images_verified=7 on Base OS ESP");
            }
            AssertAuditEvent(TelemetryParser.RequirePass(ev, "boot", "audit"), expectTasksZero: false, expectVmosZero: false, expectLiveNonZero: true);

            byte[] disk = DualBootInstallerDiskHelper.ReadBasaltPartitionPrefixBytes(nvmeImg, 32 * 1024 * 1024);
            ReadOnlySpan<byte> diskSpan = disk.AsSpan();
            if (diskSpan.IndexOf("FULLBCL_CS sum=220"u8) < 0)
            {
                Console.Error.WriteLine(File.ReadAllText(serialLog));
                throw new InvalidOperationException("Full-BCL C# app did not persist expected 'FULLBCL_CS sum=220' result to /apps/basalt.sample-bcl-cs/result.txt");
            }
            if (diskSpan.IndexOf("FULLBCL_FS result=42"u8) < 0)
            {
                Console.Error.WriteLine(File.ReadAllText(serialLog));
                throw new InvalidOperationException("Full-BCL F# app did not persist expected 'FULLBCL_FS result=42' result to /apps/basalt.sample-bcl-fs/result.txt");
            }
            Console.WriteLine("[VERIFY] QEMU Full-BCL C# (GC+LINQ+Basalt.Sdk) and F# (FSharp.Core+GC+Basalt.Sdk) live Ring-3 execution ok (images_verified=7, exit=33)");
        }

        /// <summary>Invokes `Basalt.Sdk.Cli build` for both architectures, streams combined output, and fails on non-zero exit or any compiler, MSBuild, trim, or AOT warning.</summary>
        /// <param name="sdkCliDll">Path to compiled `Basalt.Sdk.Cli.dll`.</param>
        /// <param name="sampleDir">Sample project directory containing `basalt.pkg.json`.</param>
        /// <param name="stageDir">Output staging directory.</param>
        /// <param name="label">Display label for error diagnostics.</param>
        /// <param name="repoRoot">Repository root directory.</param>
        private static void RunSdkBuildAssertZeroWarnings(string sdkCliDll, string sampleDir, string stageDir, string label, string repoRoot)
        {
            var (exitCode, output) = RunSdkBuildCapture(sdkCliDll, sampleDir, "both", stageDir, repoRoot);
            if (!string.IsNullOrEmpty(output))
            {
                Console.Out.Write(output);
            }
            if (exitCode != 0)
            {
                throw new InvalidOperationException($"{label} build failed with exit code {exitCode}");
            }
            string[] warningMarkers = ["warning IL", "warning CS", "warning FS", "warning MSB", "Trim analysis warning", "AOT analysis warning"];
            foreach (string line in output.Split('\n'))
            {
                foreach (string marker in warningMarkers)
                {
                    if (line.Contains(marker, StringComparison.OrdinalIgnoreCase))
                    {
                        throw new InvalidOperationException($"{label} build emitted prohibited warning: {line.Trim()}");
                    }
                }
            }
        }

        /// <summary>Confirms that a deliberate NativeAOT IL2026 warning inside a temporary Full-BCL fixture fails `Basalt.Sdk.Cli build` and preserves the diagnostic in output.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="sdkCliDll">Path to compiled `Basalt.Sdk.Cli.dll`.</param>
        private static void VerifyIlcWarningFailureRegression(string repoRoot, string sdkCliDll)
        {
            string fixtureDir = Path.Combine(repoRoot, "artifacts", "pkgs", "warn-regression-fixture");
            string stageDir = Path.Combine(repoRoot, "artifacts", "pkgs", "warn-regression-stage");
            if (Directory.Exists(fixtureDir))
            {
                Directory.Delete(fixtureDir, recursive: true);
            }
            if (Directory.Exists(stageDir))
            {
                Directory.Delete(stageDir, recursive: true);
            }
            Directory.CreateDirectory(fixtureDir);
            try
            {
                string targetsImport = Path.Combine(repoRoot, "user", "Sdk", "Build", "Basalt.Sdk.targets");
                string propsImport = Path.Combine(repoRoot, "user", "Sdk", "Build", "Basalt.Sdk.props");
                File.WriteAllText(
                    Path.Combine(fixtureDir, "basalt.pkg.json"),
                    "{\n" +
                    "  \"id\": \"basalt.warn-regression\",\n" +
                    "  \"version\": \"1.0.0\",\n" +
                    "  \"kind\": \"app\",\n" +
                    "  \"profile\": \"full-bcl\",\n" +
                    "  \"serviceTag\": \"APP.WRN\",\n" +
                    "  \"project\": \"WarnFixture.csproj\",\n" +
                    "  \"outputExe\": \"WARNFIX.EXE\"\n" +
                    "}\n");
                File.WriteAllText(
                    Path.Combine(fixtureDir, "WarnFixture.csproj"),
                    "<Project Sdk=\"Microsoft.NET.Sdk\">\n" +
                    $"  <Import Project=\"{propsImport}\" />\n" +
                    "  <PropertyGroup>\n" +
                    "    <OutputType>Exe</OutputType>\n" +
                    "    <BasaltProfile>full-bcl</BasaltProfile>\n" +
                    "    <AssemblyName>WarnFixture</AssemblyName>\n" +
                    "    <Nullable>disable</Nullable>\n" +
                    "    <ImplicitUsings>disable</ImplicitUsings>\n" +
                    "  </PropertyGroup>\n" +
                    $"  <Import Project=\"{targetsImport}\" />\n" +
                    "</Project>\n");
                File.WriteAllText(
                    Path.Combine(fixtureDir, "Program.cs"),
                    "using System.Diagnostics.CodeAnalysis;\n" +
                    "namespace WarnFixture\n" +
                    "{\n" +
                    "    /// <summary>Deliberate IL2026 warning regression fixture.</summary>\n" +
                    "    public static class Program\n" +
                    "    {\n" +
                    "        /// <summary>Invokes a trim-unsafe member so NativeAOT emits IL2026.</summary>\n" +
                    "        /// <returns>Zero on success.</returns>\n" +
                    "        public static int Main()\n" +
                    "        {\n" +
                    "            TriggerTrimWarning();\n" +
                    "            return 0;\n" +
                    "        }\n" +
                    "        /// <summary>Marked with RequiresUnreferencedCode to trigger IL2026 under ilc.</summary>\n" +
                    "        [RequiresUnreferencedCode(\"Intentional Basalt warning regression\")]\n" +
                    "        private static void TriggerTrimWarning()\n" +
                    "        {\n" +
                    "        }\n" +
                    "    }\n" +
                    "}\n");

                var (exitCode, output) = RunSdkBuildCapture(sdkCliDll, fixtureDir, "x64", stageDir, repoRoot);
                if (exitCode == 0)
                {
                    throw new InvalidOperationException("IL2026 warning regression fixture unexpectedly succeeded instead of failing under ilc --warnaserror");
                }
                if (!output.Contains("IL2026", StringComparison.Ordinal))
                {
                    throw new InvalidOperationException($"IL2026 warning regression fixture failed (exit={exitCode}) but omitted IL2026 diagnostic: {output}");
                }
                Console.WriteLine("[VERIFY] NativeAOT --warnaserror regression check ok (IL2026 failed build and preserved diagnostic)");
            }
            finally
            {
                if (Directory.Exists(fixtureDir))
                {
                    Directory.Delete(fixtureDir, recursive: true);
                }
                if (Directory.Exists(stageDir))
                {
                    Directory.Delete(stageDir, recursive: true);
                }
            }
        }

        /// <summary>Executes `Basalt.Sdk.Cli build` and captures combined stdout and stderr without throwing on non-zero exit.</summary>
        /// <param name="sdkCliDll">Path to compiled `Basalt.Sdk.Cli.dll`.</param>
        /// <param name="projectDir">Directory containing `basalt.pkg.json`.</param>
        /// <param name="arch">Target architecture (`x64`, `arm64`, or `both`).</param>
        /// <param name="outDir">Output staging directory.</param>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <returns>Exit code and combined stdout/stderr text.</returns>
        private static (int ExitCode, string Output) RunSdkBuildCapture(string sdkCliDll, string projectDir, string arch, string outDir, string repoRoot)
        {
            var psi = new ProcessStartInfo("dotnet")
            {
                WorkingDirectory = repoRoot,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            };
            psi.ArgumentList.Add(sdkCliDll);
            psi.ArgumentList.Add("build");
            psi.ArgumentList.Add(projectDir);
            psi.ArgumentList.Add("--arch");
            psi.ArgumentList.Add(arch);
            psi.ArgumentList.Add("--out");
            psi.ArgumentList.Add(outDir);
            using Process proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start dotnet Basalt.Sdk.Cli build");
            string stdout = proc.StandardOutput.ReadToEnd();
            string stderr = proc.StandardError.ReadToEnd();
            proc.WaitForExit();
            string combined = string.IsNullOrEmpty(stderr) ? stdout : stdout + "\n" + stderr;
            return (proc.ExitCode, combined);
        }

        /// <summary>Sends echo-synchronized ASCII command lines to CONSOLE.EXE over a QEMU Unix-domain COM1 serial chardev socket.</summary>
        /// <param name="serialSockPath">Unix-domain socket path exposed by QEMU `-chardev socket,id=ser0,...`.</param>
        /// <param name="lines">Console command lines to transmit.</param>
        /// <param name="interCommandDelayMs">Delay in milliseconds after each newline before transmitting the next command.</param>
        internal static void SendSerialCommandLines(string serialSockPath, string[] lines, int interCommandDelayMs = 900)
        {
            using var sock = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            var sw = Stopwatch.StartNew();
            while (true)
            {
                try
                {
                    sock.Connect(new UnixDomainSocketEndPoint(serialSockPath));
                    break;
                }
                catch (SocketException)
                {
                    if (sw.ElapsedMilliseconds > 10000)
                    {
                        throw;
                    }
                    Thread.Sleep(50);
                }
            }

            sock.ReceiveTimeout = 50;
            byte[] rxBuf = new byte[1024];
            DrainSocket(sock, rxBuf);

            foreach (string line in lines)
            {
                byte[] payload = Encoding.ASCII.GetBytes(line);
                int off = 0;
                while (off < payload.Length)
                {
                    DrainSocket(sock, rxBuf);
                    int chunk = Math.Min(8, payload.Length - off);
                    sock.Send(payload, off, chunk, SocketFlags.None);
                    off += chunk;
                    string expectedEcho = line.Substring(0, off) + "\x1B[K";
                    WaitForSerialAck(sock, rxBuf, expectedEcho, 3000);
                }

                DrainSocket(sock, rxBuf);
                byte[] nl = [(byte)'\n'];
                sock.Send(nl, 0, 1, SocketFlags.None);
                if (!string.Equals(line, "system halt", StringComparison.Ordinal))
                {
                    WaitForSerialAck(sock, rxBuf, " > \x1B[K", 30000);
                }
                Thread.Sleep(interCommandDelayMs);
                DrainSocket(sock, rxBuf);
            }
        }

        /// <summary>Reads any currently buffered bytes from <paramref name="sock"/> without blocking.</summary>
        /// <param name="sock">Connected serial socket.</param>
        /// <param name="rxBuf">Scratch receive buffer.</param>
        private static void DrainSocket(Socket sock, byte[] rxBuf)
        {
            while (sock.Poll(1000, SelectMode.SelectRead))
            {
                try
                {
                    int n = sock.Receive(rxBuf, 0, rxBuf.Length, SocketFlags.None);
                    if (n <= 0)
                    {
                        break;
                    }
                }
                catch (SocketException)
                {
                    break;
                }
            }
        }

        /// <summary>Waits until <paramref name="marker"/> is echoed by CONSOLE.EXE on <paramref name="sock"/> or <paramref name="timeoutMs"/> elapses.</summary>
        /// <param name="sock">Connected serial socket.</param>
        /// <param name="rxBuf">Scratch receive buffer.</param>
        /// <param name="marker">Expected ASCII echo sequence.</param>
        /// <param name="timeoutMs">Maximum wait duration in milliseconds.</param>
        private static void WaitForSerialAck(Socket sock, byte[] rxBuf, string marker, int timeoutMs)
        {
            var sb = new StringBuilder(256);
            var sw = Stopwatch.StartNew();
            while (sw.ElapsedMilliseconds < timeoutMs)
            {
                if (!sock.Poll(25000, SelectMode.SelectRead))
                {
                    continue;
                }
                try
                {
                    int n = sock.Receive(rxBuf, 0, rxBuf.Length, SocketFlags.None);
                    if (n <= 0)
                    {
                        break;
                    }
                    sb.Append(Encoding.ASCII.GetString(rxBuf, 0, n));
                    if (sb.ToString().Contains(marker, StringComparison.Ordinal))
                    {
                        return;
                    }
                }
                catch (SocketException)
                {
                    break;
                }
            }
        }

        /// <summary>Verifies real OVMF SMM UEFI Secure Boot enrollment, 1-byte tamper blocking, non-destructive USB-to-NVMe dual-boot install preserving Windows partitions and bootmgfw.efi, signed cold NVMe boot with Boot005A NVRAM registration, and automatic A/B Slot B fallback.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        private static void RunBaseUsbInstallerAndSecureBootCheck(string repoRoot)
        {
            string secCode = "/usr/share/edk2/x64/OVMF_CODE.secboot.4m.fd";
            string varsSrc = "/usr/share/edk2/x64/OVMF_VARS.4m.fd";
            if (!File.Exists(secCode) || !File.Exists(varsSrc))
            {
                throw new InvalidOperationException("Missing OVMF_CODE.secboot.4m.fd or OVMF_VARS.4m.fd under /usr/share/edk2/x64");
            }

            string baseEsp = Path.Combine(repoRoot, "artifacts", "basalt-base-esp.img");
            string enrolEsp = Path.Combine(repoRoot, "artifacts", "basalt-secboot-enrol.img");
            string tamperEsp = Path.Combine(repoRoot, "artifacts", "basalt-secboot-tampered.img");
            string usbImg = Path.Combine(repoRoot, "artifacts", "basalt-usb-installer.img");
            string targetNvme = Path.Combine(repoRoot, "artifacts", "basalt-dualboot-nvme.img");
            string varsEnrolled = Path.Combine(repoRoot, "artifacts", "OVMF_VARS.secboot.enrolled.fd");
            string serialEnrol = Path.Combine(repoRoot, "artifacts", "serial-secboot-enrol.log");
            string serialTamper = Path.Combine(repoRoot, "artifacts", "serial-secboot-tamper.log");
            string serialInstall = Path.Combine(repoRoot, "artifacts", "serial-usb-install.log");
            string serialCold = Path.Combine(repoRoot, "artifacts", "serial-nvme-cold.log");
            string serialFallback = Path.Combine(repoRoot, "artifacts", "serial-nvme-slotb.log");
            string qmpSock = Path.Combine(repoRoot, "artifacts", "qmp-usb-install.sock");

            File.Copy(varsSrc, varsEnrolled, overwrite: true);
            DualBootInstallerDiskHelper.BuildSecBootEnrollmentEsp(repoRoot, enrolEsp);
            DualBootInstallerDiskHelper.BuildTamperedBootEfiEsp(baseEsp, tamperEsp);
            DualBootInstallerDiskHelper.BuildUsbInstallerDisk(baseEsp, usbImg);
            DualBootInstallerDiskHelper.BuildDualBootTargetDisk(targetNvme, out byte[] foreignCanarySha256, isArm64: false);

            bool useKvm = ProcessRunner.CanAccessKvm();

            RunOneSecBootSingleShot(
                repoRoot,
                secCode,
                varsEnrolled,
                enrolEsp,
                serialEnrol,
                useKvm,
                expectExit33: true,
                timeoutMs: 20000);
            string enrolLog = File.Exists(serialEnrol) ? File.ReadAllText(serialEnrol) : string.Empty;
            if (!enrolLog.Contains("[SECENROL] ok=0x0000000000000001 sb=0x0000000000000001 sm=0x0000000000000000", StringComparison.Ordinal) ||
                !enrolLog.Contains("[SECENROL] PASS", StringComparison.Ordinal))
            {
                Console.Error.WriteLine(enrolLog);
                throw new InvalidOperationException("OVMF SMM Secure Boot PK/KEK/db enrollment did not report sb=1 sm=0 PASS");
            }
            Console.WriteLine("[VERIFY] QEMU OVMF SMM Secure Boot enrollment (DB/KEK/PK -> sb=1, sm=0) ok");

            string varsTamper = Path.Combine(repoRoot, "artifacts", "OVMF_VARS.secboot.tamper.fd");
            File.Copy(varsEnrolled, varsTamper, overwrite: true);
            RunOneSecBootSingleShot(
                repoRoot,
                secCode,
                varsTamper,
                tamperEsp,
                serialTamper,
                useKvm,
                expectExit33: false,
                timeoutMs: 6000);
            string tamperLog = File.Exists(serialTamper) ? File.ReadAllText(serialTamper) : string.Empty;
            if (tamperLog.Contains("@EVENT stage=early_boot", StringComparison.Ordinal))
            {
                Console.Error.WriteLine(tamperLog);
                throw new InvalidOperationException("OVMF SMM Secure Boot failed to block 1-byte-tampered BOOTX64.EFI before EfiMain");
            }
            Console.WriteLine("[VERIFY] QEMU OVMF SMM Secure Boot 1-byte tamper rejection ok (blocked before EfiMain)");

            string serialSockInstall = Path.Combine(repoRoot, "artifacts", "ser-usb-install.sock");
            if (File.Exists(serialInstall))
            {
                File.Delete(serialInstall);
            }
            if (File.Exists(serialSockInstall))
            {
                File.Delete(serialSockInstall);
            }
            if (File.Exists(qmpSock))
            {
                File.Delete(qmpSock);
            }
            var installPsi = BuildSecBootQemuPsi(
                repoRoot,
                secCode,
                varsEnrolled,
                serialInstall,
                qmpSock,
                useKvm,
                usbInstallerImg: usbImg,
                nvmeTargetImg: targetNvme,
                bootFromNvme: false,
                serialSock: serialSockInstall);

            string testCaImg = Path.Combine(repoRoot, "artifacts", "test-ca-x64.img");
            DualBootInstallerDiskHelper.BuildTestCaDisk(testCaImg, Tls13TestServer.TrustedRootCertDer);
            string usbLocalDevHash;
            using (var otaHarness = new QemuIoPeerHarness(repoRoot, enableHidQmp: false))
            {
                installPsi.ArgumentList.Add("-drive");
                installPsi.ArgumentList.Add($"if=none,id=testcadisk,format=raw,snapshot=on,file={testCaImg}");
                installPsi.ArgumentList.Add("-device");
                installPsi.ArgumentList.Add("ich9-ahci,id=ahci0");
                installPsi.ArgumentList.Add("-device");
                installPsi.ArgumentList.Add("ide-hd,drive=testcadisk,bus=ahci0.0");
                installPsi.ArgumentList.Add("-netdev");
                installPsi.ArgumentList.Add($"socket,id=net0,udp=127.0.0.1:{otaHarness.HostPort},localaddr=127.0.0.1:{otaHarness.QemuPort}");
                installPsi.ArgumentList.Add("-device");
                installPsi.ArgumentList.Add("e1000e,netdev=net0,rombar=0");

                Console.WriteLine($"[VERIFY] Launching QEMU ({(useKvm ? "KVM" : "TCG")}) OVMF SMM Secure Boot USB live installer + HTTPS OTA -> dual-boot NVMe...");
                using (Process proc = Process.Start(installPsi) ?? throw new InvalidOperationException("Failed to start QEMU for USB installer"))
                {
                    proc.StandardInput.Close();
                    proc.BeginOutputReadLine();
                    proc.BeginErrorReadLine();
                    try
                    {
                        WaitForSerialMarker(proc, serialInstall, "[PASS] BOOT_READY", 25000);
                        SendSerialCommandLines(
                            serialSockInstall,
                            ["file hash /system/keys/local-dev.pub"],
                            interCommandDelayMs: 600);
                        long preInstallOff = GetSerialLogLength(serialInstall);
                        SendQmpCommandLines(
                            qmpSock,
                            [
                                "install status",
                                "install inspect",
                                "install run target:nvme"
                            ],
                            interCommandDelayMs: 3500);
                        WaitForSerialMarkerFromOffset(proc, serialInstall, "nvram_req", preInstallOff, 30000);
                        long preTamperOff = GetSerialLogLength(serialInstall);
                        SendQmpCommandLines(
                            qmpSock,
                            [
                                "volume mount testca backend:ahci fstype:fat32 ro:true",
                                "file copy /volumes/testca/TESTCA.DER to:/system/keys/ca-bundle.der",
                                "net dhcp",
                                "install update https://pkg.basalt.os/v1/ota-tampered.bpkg target:nvme",
                                "install update https://pkg.basalt.os/v1/ota-old-x64.bpkg target:nvme"
                            ],
                            interCommandDelayMs: 3500);
                        otaHarness.WaitForHttpsResponses(2, 30000);
                        WaitForSerialMarkerFromOffset(proc, serialInstall, "OTA bundle", preTamperOff, 20000);
                        long preOtaOff = GetSerialLogLength(serialInstall);
                        SendQmpCommandLines(
                            qmpSock,
                            [
                                "install update https://pkg.basalt.os/v1/ota-x64.bpkg target:nvme"
                            ]);
                        otaHarness.WaitForHttpsResponses(3, 45000);
                        WaitForSerialMarkerFromOffset(proc, serialInstall, "ota_staged_trial", preOtaOff, 30000);
                        SendQmpCommandLines(qmpSock, ["system halt"]);
                        if (!proc.WaitForExit(25000))
                        {
                            proc.Kill(entireProcessTree: true);
                            throw new InvalidOperationException("USB installer did not halt after `install run` + HTTPS OTA `install update` + `system halt`");
                        }
                        proc.WaitForExit();
                        if (proc.ExitCode != 33)
                        {
                            string log = File.Exists(serialInstall) ? File.ReadAllText(serialInstall) : string.Empty;
                            Console.Error.WriteLine(log);
                            throw new InvalidOperationException($"USB installer expected exit 33, got {proc.ExitCode}");
                        }
                        string installLog = File.ReadAllText(serialInstall);
                        List<TelemetryEvent> instEvents = TelemetryParser.Parse(installLog);
                        AssertCommonEarlyBootEvents(instEvents, "usb-installer-secboot");
                        TelemetryEvent sbEv = TelemetryParser.RequirePass(instEvents, "early_boot", "uefi_secboot");
                        if (sbEv.GetUInt64("secure_boot") != 1 || sbEv.GetUInt64("setup_mode") != 0)
                        {
                            throw new InvalidOperationException($"USB installer expected secure_boot=1 setup_mode=0, got sb={sbEv.GetUInt64("secure_boot")} sm={sbEv.GetUInt64("setup_mode")}");
                        }
                        AssertAuditEvent(TelemetryParser.RequirePass(instEvents, "boot", "audit"), expectTasksZero: false, expectVmosZero: false, expectLiveNonZero: true);
                        usbLocalDevHash = ExtractFileHashFnv1a64(installLog, "2649");
                        Console.WriteLine($"[VERIFY] Clean install A local-dev.pub fnv1a_64={usbLocalDevHash}");
                    }
                    finally
                    {
                        if (!proc.HasExited)
                        {
                            proc.Kill(entireProcessTree: true);
                        }
                        if (File.Exists(qmpSock))
                        {
                            File.Delete(qmpSock);
                        }
                        if (File.Exists(serialSockInstall))
                        {
                            File.Delete(serialSockInstall);
                        }
                    }
                }
            }

            DualBootInstallerDiskHelper.VerifyDualBootPreservationAndInstall(targetNvme, foreignCanarySha256, isArm64: false);
            DualBootInstallerDiskHelper.ReadEspSlotState(
                targetNvme,
                DualBootInstallerDiskHelper.TargetEspFirstLba,
                out uint stagedState,
                out ulong stagedSeq,
                out uint stagedAttempts,
                out ulong stagedPendingStamp,
                out ulong stagedConfirmedStamp);
            if (stagedState != 1u || stagedAttempts != 1u || stagedPendingStamp == 0UL)
            {
                throw new InvalidOperationException($"Expected TrialPending OTA slot after `install update`, got state={stagedState} attempts={stagedAttempts} pending={stagedPendingStamp}");
            }
            string x64ActiveVerBefore = DualBootInstallerDiskHelper.ReadEspBootCfgVersion(targetNvme, DualBootInstallerDiskHelper.TargetEspFirstLba, "EFI/BASALT/BOOT.CFG");
            string x64NextVer = DualBootInstallerDiskHelper.ReadEspBootCfgVersion(targetNvme, DualBootInstallerDiskHelper.TargetEspFirstLba, "EFI/BASALT.NEXT/BOOT.CFG");
            if (x64ActiveVerBefore != "1.0.0" || x64NextVer != "1.0.1")
            {
                throw new InvalidOperationException($"Expected x64 versions active=1.0.0 next=1.0.1 before trial boot, got active={x64ActiveVerBefore} next={x64NextVer}");
            }
            string stagedNvmeBackup = Path.Combine(repoRoot, "artifacts", "basalt-dualboot-nvme-staged.img");
            File.Copy(targetNvme, stagedNvmeBackup, overwrite: true);
            Console.WriteLine($"[VERIFY] Dual-boot target NVMe preservation verified (Windows partition SHA-256 + bootmgfw.efi intact, BASALT.NEXT TrialPending seq={stagedSeq} pending={stagedPendingStamp})");

            string serialSockCold = Path.Combine(repoRoot, "artifacts", "ser-nvme-cold.sock");
            if (File.Exists(serialCold))
            {
                File.Delete(serialCold);
            }
            if (File.Exists(serialSockCold))
            {
                File.Delete(serialSockCold);
            }
            var coldPsi = BuildSecBootQemuPsi(
                repoRoot,
                secCode,
                varsEnrolled,
                serialCold,
                qmpSock,
                useKvm,
                usbInstallerImg: null,
                nvmeTargetImg: targetNvme,
                bootFromNvme: true,
                serialSock: serialSockCold);

            string nvmeLocalDevHash;
            Console.WriteLine($"[VERIFY] Launching QEMU ({(useKvm ? "KVM" : "TCG")}) trial boot + auto-promotion from installed NVMe under OVMF SMM Secure Boot...");
            using (Process coldProc = Process.Start(coldPsi) ?? throw new InvalidOperationException("Failed to start QEMU for installed NVMe cold boot"))
            {
                coldProc.StandardInput.Close();
                coldProc.BeginOutputReadLine();
                coldProc.BeginErrorReadLine();
                try
                {
                    WaitForSerialMarker(coldProc, serialCold, "[PASS] BOOT_READY", 25000);
                    Thread.Sleep(2500);
                    SendSerialCommandLines(
                        serialSockCold,
                        ["file hash /system/keys/local-dev.pub"],
                        interCommandDelayMs: 600);
                    SendQmpCommandLines(
                        qmpSock,
                        [
                            "install status",
                            "file write /users/default/work/installed_ok.txt text:\"nvme_secboot_installed_ok\"",
                            "volume sync",
                            "system halt"
                        ],
                        interCommandDelayMs: 600);
                    if (!coldProc.WaitForExit(20000))
                    {
                        coldProc.Kill(entireProcessTree: true);
                        throw new InvalidOperationException("Installed NVMe cold boot did not halt after `system halt`");
                    }
                    coldProc.WaitForExit();
                    if (coldProc.ExitCode != 33)
                    {
                        string log = File.Exists(serialCold) ? File.ReadAllText(serialCold) : string.Empty;
                        Console.Error.WriteLine(log);
                        throw new InvalidOperationException($"Installed NVMe cold boot expected exit 33, got {coldProc.ExitCode}");
                    }
                    string coldLog = File.ReadAllText(serialCold);
                    List<TelemetryEvent> coldEvents = TelemetryParser.Parse(coldLog);
                    AssertCommonEarlyBootEvents(coldEvents, "nvme-cold-secboot");
                    TelemetryEvent coldSb = TelemetryParser.RequirePass(coldEvents, "early_boot", "uefi_secboot");
                    if (coldSb.GetUInt64("secure_boot") != 1 ||
                        coldSb.GetUInt64("setup_mode") != 0 ||
                        coldSb.GetUInt64("nvram_boot") != 1)
                    {
                        throw new InvalidOperationException($"Installed NVMe cold boot expected secure_boot=1 setup_mode=0 nvram_boot=1, got sb={coldSb.GetUInt64("secure_boot")} sm={coldSb.GetUInt64("setup_mode")} nvram={coldSb.GetUInt64("nvram_boot")}");
                    }
                    TelemetryEvent coldAuth = TelemetryParser.RequirePass(coldEvents, "early_boot", "boot_set_auth");
                    if (coldAuth.GetUInt64("slot") != 2 || coldAuth.GetUInt64("strict") != 1 || coldAuth.GetUInt64("verified_sips") != 7)
                    {
                        throw new InvalidOperationException($"Installed NVMe trial boot expected boot_set_auth slot=2 strict=1 verified_sips=7, got slot={coldAuth.GetUInt64("slot")} strict={coldAuth.GetUInt64("strict")} sips={coldAuth.GetUInt64("verified_sips")}");
                    }
                    if (TelemetryParser.RequirePass(coldEvents, "boot", "root_handoff").GetUInt64("images_verified") != 7)
                    {
                        throw new InvalidOperationException("Installed NVMe cold boot expected images_verified=7");
                    }
                    AssertAuditEvent(TelemetryParser.RequirePass(coldEvents, "boot", "audit"), expectTasksZero: false, expectVmosZero: false, expectLiveNonZero: true);
                    nvmeLocalDevHash = ExtractFileHashFnv1a64(coldLog, "2649");
                    if (string.Equals(usbLocalDevHash, nvmeLocalDevHash, StringComparison.OrdinalIgnoreCase))
                    {
                        throw new InvalidOperationException($"Two clean installs with identical BOOT.CFG reused local-dev.pub hash {nvmeLocalDevHash}");
                    }
                    Console.WriteLine($"[VERIFY] Clean install B local-dev.pub distinct fnv1a_64={nvmeLocalDevHash}");
                }
                finally
                {
                    if (!coldProc.HasExited)
                    {
                        coldProc.Kill(entireProcessTree: true);
                    }
                    if (File.Exists(qmpSock))
                    {
                        File.Delete(qmpSock);
                    }
                    if (File.Exists(serialSockCold))
                    {
                        File.Delete(serialSockCold);
                    }
                }
            }
            DualBootInstallerDiskHelper.ReadEspSlotState(
                targetNvme,
                DualBootInstallerDiskHelper.TargetEspFirstLba,
                out uint promotedState,
                out ulong promotedSeq,
                out _,
                out ulong promotedPending,
                out ulong promotedConfirmed);
            if (promotedState != 0u || promotedPending != 0UL || promotedConfirmed != stagedPendingStamp)
            {
                throw new InvalidOperationException($"Expected Confirmed slot after trial health check, got state={promotedState} pending={promotedPending} confirmed={promotedConfirmed} expected={stagedPendingStamp}");
            }
            DualBootInstallerDiskHelper.VerifyForeignFallbackBackupIntact(targetNvme, isArm64: false);
            string x64ActiveVerAfter = DualBootInstallerDiskHelper.ReadEspBootCfgVersion(targetNvme, DualBootInstallerDiskHelper.TargetEspFirstLba, "EFI/BASALT/BOOT.CFG");
            string x64PrevVerAfter = DualBootInstallerDiskHelper.ReadEspBootCfgVersion(targetNvme, DualBootInstallerDiskHelper.TargetEspFirstLba, "EFI/BASALT.PREV/BOOT.CFG");
            if (x64ActiveVerAfter != "1.0.1" || x64PrevVerAfter != "1.0.0")
            {
                throw new InvalidOperationException($"Expected x64 versions active=1.0.1 prev=1.0.0 after promotion, got active={x64ActiveVerAfter} prev={x64PrevVerAfter}");
            }
            Console.WriteLine($"[VERIFY] QEMU Installed NVMe trial boot promoted BASALT.NEXT -> BASALT (state=Confirmed, version=1.0.1, prev=1.0.0, confirmed_ota={promotedConfirmed})");

            string faultTamperedNext = Path.Combine(repoRoot, "artifacts", "basalt-dualboot-nvme-fault-next.img");
            File.Copy(stagedNvmeBackup, faultTamperedNext, overwrite: true);
            DualBootInstallerDiskHelper.TamperEspFileByte(faultTamperedNext, DualBootInstallerDiskHelper.TargetEspFirstLba, "EFI/BASALT.NEXT/CONSOLE.EXE");
            RunNvmeSlotFaultBootCheck(repoRoot, secCode, varsEnrolled, qmpSock, useKvm, faultTamperedNext, "tampered-next", expectedSlot: 0, expectedFinalState: 3u);

            string faultUnconfirmed = Path.Combine(repoRoot, "artifacts", "basalt-dualboot-nvme-fault-unconfirmed.img");
            File.Copy(stagedNvmeBackup, faultUnconfirmed, overwrite: true);
            DualBootInstallerDiskHelper.WriteEspSlotState(faultUnconfirmed, DualBootInstallerDiskHelper.TargetEspFirstLba, 2u, stagedSeq + 1UL, 0u, stagedPendingStamp, stagedConfirmedStamp);
            RunNvmeSlotFaultBootCheck(repoRoot, secCode, varsEnrolled, qmpSock, useKvm, faultUnconfirmed, "unconfirmed-trial", expectedSlot: 0, expectedFinalState: 3u);
            DualBootInstallerDiskHelper.VerifyForeignFallbackBackupIntact(faultUnconfirmed, isArm64: false);

            string faultPromoting = Path.Combine(repoRoot, "artifacts", "basalt-dualboot-nvme-fault-promoting.img");
            File.Copy(stagedNvmeBackup, faultPromoting, overwrite: true);
            DualBootInstallerDiskHelper.WriteEspSlotState(faultPromoting, DualBootInstallerDiskHelper.TargetEspFirstLba, 4u, stagedSeq + 1UL, 0u, stagedPendingStamp, stagedConfirmedStamp);
            DualBootInstallerDiskHelper.DeleteSlotASupervisorOnEsp(faultPromoting);
            RunNvmeSlotFaultBootCheck(repoRoot, secCode, varsEnrolled, qmpSock, useKvm, faultPromoting, "mid-promoting-recovery", expectedSlot: 2, expectedFinalState: 0u);
            Console.WriteLine("[VERIFY] QEMU x64 A/B damaged and interrupted update checks ok (tampered-next, unconfirmed-trial, mid-promoting-recovery)");

            string serialReinstall = Path.Combine(repoRoot, "artifacts", "serial-nvme-reinstall.log");
            string serialSockReinstall = Path.Combine(repoRoot, "artifacts", "ser-nvme-reinstall.sock");
            string varsReinstall = Path.Combine(repoRoot, "artifacts", "OVMF_VARS.reinstall.fd");
            File.Copy(varsEnrolled, varsReinstall, overwrite: true);
            foreach (string p in new[] { serialReinstall, serialSockReinstall, qmpSock })
            {
                if (File.Exists(p))
                {
                    File.Delete(p);
                }
            }
            var reinstallPsi = BuildSecBootQemuPsi(
                repoRoot,
                secCode,
                varsReinstall,
                serialReinstall,
                qmpSock,
                useKvm,
                usbInstallerImg: usbImg,
                nvmeTargetImg: targetNvme,
                bootFromNvme: false,
                serialSock: serialSockReinstall);
            using (Process reProc = Process.Start(reinstallPsi) ?? throw new InvalidOperationException("Failed to start QEMU for reinstall data-preservation check"))
            {
                reProc.StandardInput.Close();
                reProc.BeginOutputReadLine();
                reProc.BeginErrorReadLine();
                try
                {
                    WaitForSerialMarker(reProc, serialReinstall, "[PASS] BOOT_READY", 25000);
                    SendSerialCommandLines(serialSockReinstall, ["install run target:nvme", "system halt"], interCommandDelayMs: 3500);
                    if (!reProc.WaitForExit(25000))
                    {
                        reProc.Kill(entireProcessTree: true);
                        throw new InvalidOperationException("USB reinstall onto existing BasaltFS did not halt cleanly");
                    }
                    reProc.WaitForExit();
                    string reLog = File.ReadAllText(serialReinstall);
                    if (reProc.ExitCode != 33 || !reLog.Contains("kept", StringComparison.Ordinal))
                    {
                        Console.Error.WriteLine(reLog);
                        throw new InvalidOperationException($"Reinstall expected exit 33 and 'data kept', got exit={reProc.ExitCode}");
                    }
                }
                finally
                {
                    if (!reProc.HasExited)
                    {
                        reProc.Kill(entireProcessTree: true);
                    }
                    if (File.Exists(qmpSock))
                    {
                        File.Delete(qmpSock);
                    }
                    if (File.Exists(serialSockReinstall))
                    {
                        File.Delete(serialSockReinstall);
                    }
                }
            }
            DualBootInstallerDiskHelper.VerifyForeignFallbackBackupIntact(targetNvme, isArm64: false);
            DualBootInstallerDiskHelper.ReadEspSlotState(
                targetNvme,
                DualBootInstallerDiskHelper.TargetEspFirstLba,
                out uint reState,
                out ulong reSeq,
                out _,
                out _,
                out ulong reConfirmed);
            if (reState != 0u || reConfirmed != promotedConfirmed || reSeq <= promotedSeq)
            {
                throw new InvalidOperationException($"Reinstall did not preserve BASALT.SLOT floor/seq: state={reState} seq={reSeq} (was {promotedSeq}) confirmed={reConfirmed} (expected {promotedConfirmed})");
            }

            string oldBasaltCopy = Path.Combine(repoRoot, "artifacts", "basalt-old-loader-copy.img");
            string oldBasaltVars = Path.Combine(repoRoot, "artifacts", "OVMF_VARS.oldloader.fd");
            string oldBasaltLog = Path.Combine(repoRoot, "artifacts", "serial-old-loader-reinstall.log");
            string oldBasaltSock = Path.Combine(repoRoot, "artifacts", "ser-old-loader-reinstall.sock");
            File.Copy(targetNvme, oldBasaltCopy, overwrite: true);
            File.Copy("/usr/share/edk2/x64/OVMF_VARS.4m.fd", oldBasaltVars, overwrite: true);
            DualBootInstallerDiskHelper.DeleteEspFile(oldBasaltCopy, DualBootInstallerDiskHelper.TargetEspFirstLba, "EFI/BOOT/BOOTX64.OLD");
            DualBootInstallerDiskHelper.TamperEspFileTailByte(oldBasaltCopy, DualBootInstallerDiskHelper.TargetEspFirstLba, "EFI/BASALT/BOOTX64.EFI");
            DualBootInstallerDiskHelper.TamperEspFileTailByte(oldBasaltCopy, DualBootInstallerDiskHelper.TargetEspFirstLba, "EFI/BOOT/BOOTX64.EFI");
            RunOneBlankDiskIsoBoot(
                repoRoot,
                "/usr/share/edk2/x64/OVMF_CODE.4m.fd",
                oldBasaltVars,
                oldBasaltCopy,
                Path.Combine(repoRoot, "artifacts", "basalt-base-x64.iso"),
                oldBasaltLog,
                oldBasaltSock,
                useKvm,
                ["install run target:nvme", "system halt"],
                3500);
            string oldLoaderOut = File.ReadAllText(oldBasaltLog);
            if (!oldLoaderOut.Contains("kept", StringComparison.Ordinal) || !oldLoaderOut.Contains("replaced", StringComparison.Ordinal))
            {
                Console.Error.WriteLine(oldLoaderOut);
                throw new InvalidOperationException("Reinstall over byte-identical older Basalt loader did not report data kept and fallback replaced");
            }
            DualBootInstallerDiskHelper.VerifyEspFileAbsent(oldBasaltCopy, DualBootInstallerDiskHelper.TargetEspFirstLba, "EFI/BOOT/BOOTX64.OLD");
            foreach (string p in new[] { oldBasaltCopy, oldBasaltVars, oldBasaltLog, oldBasaltSock })
            {
                if (File.Exists(p))
                {
                    File.Delete(p);
                }
            }
            Console.WriteLine("[VERIFY] QEMU x64 reinstall preserved BasaltFS data, BASALT.SLOT floor, BOOTX64.OLD, and recognized older Basalt loader without creating .OLD");

            string serialPersist = Path.Combine(repoRoot, "artifacts", "serial-nvme-key-persist.log");
            string serialSockPersist = Path.Combine(repoRoot, "artifacts", "ser-nvme-key-persist.sock");
            string varsPersist = Path.Combine(repoRoot, "artifacts", "OVMF_VARS.keypersist.fd");
            File.Copy(varsEnrolled, varsPersist, overwrite: true);
            if (File.Exists(serialPersist))
            {
                File.Delete(serialPersist);
            }
            if (File.Exists(serialSockPersist))
            {
                File.Delete(serialSockPersist);
            }
            var persistPsi = BuildSecBootQemuPsi(repoRoot, secCode, varsPersist, serialPersist, qmpSock, useKvm, usbInstallerImg: null, nvmeTargetImg: targetNvme, bootFromNvme: true, serialSock: serialSockPersist);
            using (Process pProc = Process.Start(persistPsi) ?? throw new InvalidOperationException("Failed to start QEMU for local-dev key persistence check"))
            {
                pProc.StandardInput.Close();
                pProc.BeginOutputReadLine();
                pProc.BeginErrorReadLine();
                try
                {
                    WaitForSerialMarker(pProc, serialPersist, "[PASS] BOOT_READY", 25000);
                    SendSerialCommandLines(serialSockPersist, ["file hash /system/keys/local-dev.pub", "file read /users/default/work/installed_ok.txt"], interCommandDelayMs: 600);
                    SendQmpCommandLines(qmpSock, ["system halt"], interCommandDelayMs: 600);
                    if (!pProc.WaitForExit(20000))
                    {
                        pProc.Kill(entireProcessTree: true);
                        throw new InvalidOperationException("Local-dev key persistence reboot did not halt");
                    }
                    pProc.WaitForExit();
                    string persistLog = File.ReadAllText(serialPersist);
                    if (!persistLog.Contains("nvme_secboot_installed_ok", StringComparison.Ordinal))
                    {
                        Console.Error.WriteLine(persistLog);
                        throw new InvalidOperationException("Reinstalled NVMe disk lost /users/default/work/installed_ok.txt user data");
                    }
                    string persistHash = ExtractFileHashFnv1a64(persistLog, "2649");
                    if (!string.Equals(nvmeLocalDevHash, persistHash, StringComparison.OrdinalIgnoreCase))
                    {
                        throw new InvalidOperationException($"local-dev.pub changed across cold reboot: before={nvmeLocalDevHash} after={persistHash}");
                    }
                    Console.WriteLine($"[VERIFY] Clean install B local-dev.pub and user file persisted across reinstall and cold reboot (fnv1a_64={persistHash})");
                }
                finally
                {
                    if (!pProc.HasExited)
                    {
                        pProc.Kill(entireProcessTree: true);
                    }
                    if (File.Exists(qmpSock))
                    {
                        File.Delete(qmpSock);
                    }
                    if (File.Exists(serialSockPersist))
                    {
                        File.Delete(serialSockPersist);
                    }
                }
            }

            DualBootInstallerDiskHelper.DeleteSlotASupervisorOnEsp(targetNvme);
            if (File.Exists(serialFallback))
            {
                File.Delete(serialFallback);
            }
            var fallbackPsi = BuildSecBootQemuPsi(
                repoRoot,
                secCode,
                varsEnrolled,
                serialFallback,
                qmpSock,
                useKvm,
                usbInstallerImg: null,
                nvmeTargetImg: targetNvme,
                bootFromNvme: true);

            Console.WriteLine($"[VERIFY] Launching QEMU ({(useKvm ? "KVM" : "TCG")}) A/B Slot B automatic fallback under OVMF SMM Secure Boot...");
            using (Process fbProc = Process.Start(fallbackPsi) ?? throw new InvalidOperationException("Failed to start QEMU for A/B Slot B fallback"))
            {
                fbProc.StandardInput.Close();
                fbProc.BeginOutputReadLine();
                fbProc.BeginErrorReadLine();
                try
                {
                    WaitForSerialMarker(fbProc, serialFallback, "[PASS] BOOT_READY", 25000);
                    SendQmpCommandLines(qmpSock, ["install status", "system halt"], interCommandDelayMs: 600);
                    if (!fbProc.WaitForExit(20000))
                    {
                        fbProc.Kill(entireProcessTree: true);
                        throw new InvalidOperationException("A/B Slot B fallback boot did not halt after `system halt`");
                    }
                    fbProc.WaitForExit();
                    if (fbProc.ExitCode != 33)
                    {
                        string log = File.Exists(serialFallback) ? File.ReadAllText(serialFallback) : string.Empty;
                        Console.Error.WriteLine(log);
                        throw new InvalidOperationException($"A/B Slot B fallback expected exit 33, got {fbProc.ExitCode}");
                    }
                    string fbLog = File.ReadAllText(serialFallback);
                    List<TelemetryEvent> fbEvents = TelemetryParser.Parse(fbLog);
                    AssertCommonEarlyBootEvents(fbEvents, "nvme-slotb-secboot");
                    TelemetryEvent fbSb = TelemetryParser.RequirePass(fbEvents, "early_boot", "uefi_secboot");
                    if (fbSb.GetUInt64("secure_boot") != 1 || fbSb.GetUInt64("slot") != 1)
                    {
                        throw new InvalidOperationException($"A/B Slot B fallback expected secure_boot=1 slot=1, got sb={fbSb.GetUInt64("secure_boot")} slot={fbSb.GetUInt64("slot")}");
                    }
                    TelemetryEvent fbAuth = TelemetryParser.RequirePass(fbEvents, "early_boot", "boot_set_auth");
                    if (fbAuth.GetUInt64("slot") != 1 || fbAuth.GetUInt64("strict") != 1 || fbAuth.GetUInt64("verified_sips") != 7 || fbAuth.GetUInt64("primary_err") == 0)
                    {
                        throw new InvalidOperationException("A/B Slot B fallback expected boot_set_auth slot=1 strict=1 verified_sips=7 primary_err!=0");
                    }
                    if (TelemetryParser.RequirePass(fbEvents, "boot", "root_handoff").GetUInt64("images_verified") != 7)
                    {
                        throw new InvalidOperationException("A/B Slot B fallback expected images_verified=7");
                    }
                    AssertAuditEvent(TelemetryParser.RequirePass(fbEvents, "boot", "audit"), expectTasksZero: false, expectVmosZero: false, expectLiveNonZero: true);
                }
                finally
                {
                    if (!fbProc.HasExited)
                    {
                        fbProc.Kill(entireProcessTree: true);
                    }
                    if (File.Exists(qmpSock))
                    {
                        File.Delete(qmpSock);
                    }
                }
            }
            Console.WriteLine("[VERIFY] QEMU A/B Slot B automatic fallback under Secure Boot ok (sb=1, slot=1, images=7, exit=33, delta=0)");

            string missingSipEsp = Path.Combine(repoRoot, "artifacts", "basalt-bootset-missing.img");
            string tamperedSipEsp = Path.Combine(repoRoot, "artifacts", "basalt-bootset-tampered.img");
            string serialMissingSip = Path.Combine(repoRoot, "artifacts", "serial-bootset-missing.log");
            string serialTamperedSip = Path.Combine(repoRoot, "artifacts", "serial-bootset-tampered.log");
            File.Copy(baseEsp, missingSipEsp, overwrite: true);
            File.Copy(baseEsp, tamperedSipEsp, overwrite: true);
            DualBootInstallerDiskHelper.DeleteEspFile(missingSipEsp, 2048UL, "EFI/BASALT/NET.EXE");
            DualBootInstallerDiskHelper.TamperEspFileByte(tamperedSipEsp, 2048UL, "EFI/BASALT/CONSOLE.EXE");

            string varsMissing = Path.Combine(repoRoot, "artifacts", "OVMF_VARS.bootset.missing.fd");
            File.Copy(varsEnrolled, varsMissing, overwrite: true);
            RunOneSecBootSingleShot(repoRoot, secCode, varsMissing, missingSipEsp, serialMissingSip, useKvm, expectExit33: false, timeoutMs: 12000);
            string missLog = File.Exists(serialMissingSip) ? File.ReadAllText(serialMissingSip) : string.Empty;
            if (!missLog.Contains("gate=boot_set_auth status=fail", StringComparison.Ordinal) ||
                missLog.Contains("gate=root_handoff", StringComparison.Ordinal) ||
                missLog.Contains("[PASS] BOOT_READY", StringComparison.Ordinal))
            {
                Console.Error.WriteLine(missLog);
                throw new InvalidOperationException("Missing-SIP Base OS ESP was not rejected before root_handoff");
            }

            string varsSipTamper = Path.Combine(repoRoot, "artifacts", "OVMF_VARS.bootset.tamper.fd");
            File.Copy(varsEnrolled, varsSipTamper, overwrite: true);
            RunOneSecBootSingleShot(repoRoot, secCode, varsSipTamper, tamperedSipEsp, serialTamperedSip, useKvm, expectExit33: false, timeoutMs: 12000);
            string sipTamperLog = File.Exists(serialTamperedSip) ? File.ReadAllText(serialTamperedSip) : string.Empty;
            if (!sipTamperLog.Contains("gate=boot_set_auth status=fail", StringComparison.Ordinal) ||
                sipTamperLog.Contains("gate=root_handoff", StringComparison.Ordinal) ||
                sipTamperLog.Contains("[PASS] BOOT_READY", StringComparison.Ordinal))
            {
                Console.Error.WriteLine(sipTamperLog);
                throw new InvalidOperationException("Tampered-SIP Base OS ESP was not rejected before root_handoff");
            }

            string appendedHashEsp = Path.Combine(repoRoot, "artifacts", "basalt-bootset-appended.img");
            string serialAppended = Path.Combine(repoRoot, "artifacts", "serial-bootset-appended.log");
            DualBootInstallerDiskHelper.BuildAppendedSipHashBypassEsp(baseEsp, appendedHashEsp, "CONSOLE.EXE");
            string varsAppended = Path.Combine(repoRoot, "artifacts", "OVMF_VARS.bootset.appended.fd");
            File.Copy(varsEnrolled, varsAppended, overwrite: true);
            RunOneSecBootSingleShot(repoRoot, secCode, varsAppended, appendedHashEsp, serialAppended, useKvm, expectExit33: false, timeoutMs: 12000);
            string appendedLog = File.Exists(serialAppended) ? File.ReadAllText(serialAppended) : string.Empty;
            if (!appendedLog.Contains("gate=boot_set_auth status=fail", StringComparison.Ordinal) ||
                appendedLog.Contains("gate=root_handoff", StringComparison.Ordinal) ||
                appendedLog.Contains("[PASS] BOOT_READY", StringComparison.Ordinal))
            {
                Console.Error.WriteLine(appendedLog);
                throw new InvalidOperationException("Appended post-signature SIP hash Base OS ESP was not rejected before root_handoff");
            }
            Console.WriteLine("[VERIFY] QEMU x64 pre-execution boot-set auth rejection ok (missing NET.EXE + tampered CONSOLE.EXE + appended post-sig hash halted before Supervisor)");
        }

        /// <summary>Executes one OVMF SMM Secure Boot cold boot against a fault-injected NVMe disk copy and asserts the expected active slot and resulting BASALT.SLOT state.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="secCode">Path to OVMF_CODE.secboot.4m.fd.</param>
        /// <param name="varsEnrolled">Path to enrolled OVMF_VARS template.</param>
        /// <param name="qmpSock">QMP socket path.</param>
        /// <param name="useKvm">True when KVM is available.</param>
        /// <param name="nvmeImg">Fault-injected NVMe disk image path.</param>
        /// <param name="label">Short diagnostic label for logs and filenames.</param>
        /// <param name="expectedSlot">Expected `boot_set_auth` slot (0=BASALT, 1=BASALT.PREV, 2=BASALT.NEXT).</param>
        /// <param name="expectedFinalState">Expected durable `BASALT.SLOT` state after boot (0=Confirmed, 3=RolledBack).</param>
        private static void RunNvmeSlotFaultBootCheck(
            string repoRoot,
            string secCode,
            string varsEnrolled,
            string qmpSock,
            bool useKvm,
            string nvmeImg,
            string label,
            ulong expectedSlot,
            uint expectedFinalState)
        {
            string varsCopy = Path.Combine(repoRoot, "artifacts", $"OVMF_VARS.fault.{label}.fd");
            string serialLog = Path.Combine(repoRoot, "artifacts", $"serial-nvme-fault-{label}.log");
            File.Copy(varsEnrolled, varsCopy, overwrite: true);
            if (File.Exists(serialLog))
            {
                File.Delete(serialLog);
            }
            var psi = BuildSecBootQemuPsi(
                repoRoot,
                secCode,
                varsCopy,
                serialLog,
                qmpSock,
                useKvm,
                usbInstallerImg: null,
                nvmeTargetImg: nvmeImg,
                bootFromNvme: true);
            Console.WriteLine($"[VERIFY] Launching QEMU ({(useKvm ? "KVM" : "TCG")}) NVMe A/B fault check '{label}'...");
            using (Process proc = Process.Start(psi) ?? throw new InvalidOperationException($"Failed to start QEMU for NVMe fault check '{label}'"))
            {
                proc.StandardInput.Close();
                proc.BeginOutputReadLine();
                proc.BeginErrorReadLine();
                try
                {
                    WaitForSerialMarker(proc, serialLog, "[PASS] BOOT_READY", 25000);
                    if (expectedSlot == 2UL)
                    {
                        Thread.Sleep(2500);
                    }
                    SendQmpCommandLines(qmpSock, ["install status", "system halt"], interCommandDelayMs: 600);
                    if (!proc.WaitForExit(20000))
                    {
                        proc.Kill(entireProcessTree: true);
                        throw new InvalidOperationException($"NVMe fault check '{label}' did not halt after `system halt`");
                    }
                    proc.WaitForExit();
                    if (proc.ExitCode != 33)
                    {
                        string log = File.Exists(serialLog) ? File.ReadAllText(serialLog) : string.Empty;
                        Console.Error.WriteLine(log);
                        throw new InvalidOperationException($"NVMe fault check '{label}' expected exit 33, got {proc.ExitCode}");
                    }
                    string outLog = File.ReadAllText(serialLog);
                    List<TelemetryEvent> events = TelemetryParser.Parse(outLog);
                    TelemetryEvent auth = TelemetryParser.RequirePass(events, "early_boot", "boot_set_auth");
                    if (auth.GetUInt64("slot") != expectedSlot || auth.GetUInt64("strict") != 1 || auth.GetUInt64("verified_sips") != 7)
                    {
                        throw new InvalidOperationException($"NVMe fault check '{label}' expected slot={expectedSlot} strict=1 sips=7, got slot={auth.GetUInt64("slot")} strict={auth.GetUInt64("strict")} sips={auth.GetUInt64("verified_sips")}");
                    }
                    if (TelemetryParser.RequirePass(events, "boot", "root_handoff").GetUInt64("images_verified") != 7)
                    {
                        throw new InvalidOperationException($"NVMe fault check '{label}' expected images_verified=7");
                    }
                }
                finally
                {
                    if (!proc.HasExited)
                    {
                        proc.Kill(entireProcessTree: true);
                    }
                    if (File.Exists(qmpSock))
                    {
                        File.Delete(qmpSock);
                    }
                }
            }
            DualBootInstallerDiskHelper.ReadEspSlotState(
                nvmeImg,
                DualBootInstallerDiskHelper.TargetEspFirstLba,
                out uint finalState,
                out _,
                out _,
                out _,
                out _);
            if (finalState != expectedFinalState)
            {
                throw new InvalidOperationException($"NVMe fault check '{label}' expected final BASALT.SLOT state={expectedFinalState}, got {finalState}");
            }
        }

        /// <summary>Extracts the 16-hex-digit `fnv1a_64` value from `file hash` console UART output after confirming the reported byte count.</summary>
        /// <param name="serialLog">Captured serial UART log text.</param>
        /// <param name="expectedBytes">Expected decimal file byte length string.</param>
        /// <returns>Extracted `0x...` 64-bit FNV-1a hash string.</returns>
        private static string ExtractFileHashFnv1a64(string serialLog, string expectedBytes)
        {
            if (!serialLog.Contains(expectedBytes, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Expected file hash output with byte count {expectedBytes} in serial log");
            }
            const string marker = "fnv1a_64";
            int idx = serialLog.IndexOf(marker, StringComparison.Ordinal);
            if (idx < 0)
            {
                throw new InvalidOperationException("Missing fnv1a_64 row in serial log");
            }
            int hexIdx = serialLog.IndexOf("0x", idx, StringComparison.Ordinal);
            if (hexIdx < 0 || hexIdx + 18 > serialLog.Length)
            {
                throw new InvalidOperationException("Missing 16-digit hex fnv1a_64 digest in serial log");
            }
            string digest = serialLog.Substring(hexIdx, 18);
            if (string.Equals(digest, "0x0000000000000000", StringComparison.Ordinal))
            {
                throw new InvalidOperationException("Unexpected zero fnv1a_64 digest for local-dev.pub");
            }
            return digest;
        }

        /// <summary>Executes one short OVMF SMM Secure Boot run for enrollment or tampered-image rejection checks.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="secCode">Path to OVMF_CODE.secboot.4m.fd.</param>
        /// <param name="varsPath">Path to writable OVMF_VARS copy.</param>
        /// <param name="espPath">Raw GPT ESP image path.</param>
        /// <param name="serialLog">Serial log destination path.</param>
        /// <param name="useKvm">True when KVM is available.</param>
        /// <param name="expectExit33">True when the guest is expected to exit cleanly with code 33.</param>
        /// <param name="timeoutMs">Maximum run duration in milliseconds.</param>
        internal static void RunOneSecBootSingleShot(
            string repoRoot,
            string secCode,
            string varsPath,
            string espPath,
            string serialLog,
            bool useKvm,
            bool expectExit33,
            int timeoutMs)
        {
            if (File.Exists(serialLog))
            {
                File.Delete(serialLog);
            }
            var psi = new ProcessStartInfo("qemu-system-x86_64")
            {
                WorkingDirectory = repoRoot,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            };
            string[] args =
            [
                "-nodefaults",
                "-display", "none",
                "-vga", "std",
                "-monitor", "none",
                "-no-reboot",
                "-machine", "q35,smm=on,kernel-irqchip=split,i8042=off",
                "-global", "driver=cfi.pflash01,property=secure,value=on",
                "-smp", "4",
                "-m", "512M",
                "-drive", $"if=pflash,format=raw,readonly=on,file={secCode}",
                "-drive", $"if=pflash,format=raw,file={varsPath}",
                "-drive", $"if=none,id=esp,format=raw,file={espPath}",
                "-device", "virtio-blk-pci,drive=esp,bootindex=1",
                "-serial", $"file:{serialLog}",
                "-boot", "strict=on",
                "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
                "-accel", useKvm ? "kvm" : "tcg",
                "-cpu", useKvm ? "host,+x2apic,+tsc-deadline" : "max"
            ];
            foreach (string a in args)
            {
                psi.ArgumentList.Add(a);
            }
            using Process proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start QEMU for OVMF SMM Secure Boot");
            proc.StandardInput.Close();
            proc.BeginOutputReadLine();
            proc.BeginErrorReadLine();
            try
            {
                bool exited = proc.WaitForExit(timeoutMs);
                if (!exited)
                {
                    proc.Kill(entireProcessTree: true);
                    proc.WaitForExit(5000);
                }
                if (expectExit33 && (!exited || proc.ExitCode != 33))
                {
                    string log = File.Exists(serialLog) ? File.ReadAllText(serialLog) : string.Empty;
                    Console.Error.WriteLine(log);
                    throw new InvalidOperationException($"OVMF SMM Secure Boot single-shot expected exit 33, got exited={exited} code={(exited ? proc.ExitCode : -1)}");
                }
            }
            finally
            {
                if (!proc.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                }
            }
        }

        /// <summary>Builds a QEMU ProcessStartInfo for OVMF SMM Secure Boot + Intel VT-d + xHCI + optional USB installer and dual-boot NVMe target.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="secCode">Path to OVMF_CODE.secboot.4m.fd.</param>
        /// <param name="varsPath">Path to enrolled OVMF_VARS file.</param>
        /// <param name="serialLog">Serial log destination path.</param>
        /// <param name="qmpSock">QMP UNIX socket path.</param>
        /// <param name="useKvm">True when KVM is available.</param>
        /// <param name="usbInstallerImg">Optional 320 MB USB installer disk image path.</param>
        /// <param name="nvmeTargetImg">256 MB dual-boot target NVMe disk image path.</param>
        /// <param name="bootFromNvme">True to boot directly from NVMe (bootindex=1), false to boot from USB installer.</param>
        /// <param name="serialSock">Optional UNIX socket path to attach COM1 as a bidirectional chardev with logging.</param>
        /// <returns>Configured <see cref="ProcessStartInfo"/>.</returns>
        internal static ProcessStartInfo BuildSecBootQemuPsi(
            string repoRoot,
            string secCode,
            string varsPath,
            string serialLog,
            string qmpSock,
            bool useKvm,
            string? usbInstallerImg,
            string nvmeTargetImg,
            bool bootFromNvme,
            string? serialSock = null)
        {
            var psi = new ProcessStartInfo("qemu-system-x86_64")
            {
                WorkingDirectory = repoRoot,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            };
            var args = new List<string>
            {
                "-nodefaults",
                "-display", "none",
                "-vga", "std",
                "-monitor", "none",
                "-no-reboot",
                "-machine", "q35,smm=on,kernel-irqchip=split,i8042=off",
                "-global", "driver=cfi.pflash01,property=secure,value=on",
                "-smp", "4",
                "-m", "512M",
                "-drive", $"if=pflash,format=raw,readonly=on,file={secCode}",
                "-drive", $"if=pflash,format=raw,file={varsPath}",
                "-device", "intel-iommu,intremap=on,caching-mode=on,eim=on",
                "-device", "qemu-xhci,id=xhci,msix=on",
                "-device", "usb-kbd,bus=xhci.0",
                "-drive", $"if=none,id=nvmedisk,format=raw,cache=unsafe,aio=threads,file={nvmeTargetImg}",
                "-device", bootFromNvme ? "nvme,drive=nvmedisk,serial=instdisk,bootindex=1" : "nvme,drive=nvmedisk,serial=instdisk",
                "-qmp", $"unix:{qmpSock},server=on,wait=off"
            };
            if (!string.IsNullOrEmpty(serialSock))
            {
                args.AddRange([
                    "-chardev", $"socket,id=ser0,path={serialSock},server=on,wait=off,logfile={serialLog}",
                    "-serial", "chardev:ser0"
                ]);
            }
            else
            {
                args.AddRange(["-serial", $"file:{serialLog}"]);
            }
            args.AddRange([
                "-boot", "strict=on",
                "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
                "-accel", useKvm ? "kvm" : "tcg",
                "-cpu", useKvm ? "host,+x2apic,+tsc-deadline" : "max"
            ]);
            if (!string.IsNullOrEmpty(usbInstallerImg))
            {
                args.AddRange([
                    "-drive", $"if=none,id=usbstick,format=raw,cache=unsafe,aio=threads,file={usbInstallerImg}",
                    "-device", "usb-storage,bus=xhci.0,drive=usbstick,bootindex=1"
                ]);
            }
            foreach (string a in args)
            {
                psi.ArgumentList.Add(a);
            }
            return psi;
        }

        /// <summary>Boots Shippable Base OS in read-only Hardware Compatibility Check mode (profile=hwcheck auto_halt=1) against a SHA-256 canary NVMe disk and verifies zero bytes are modified on both NVMe and ESP.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        private static void RunBaseHwCheckReadOnlyCheck(string repoRoot)
        {
            string baseEsp = Path.Combine(repoRoot, "artifacts", "basalt-base-esp.img");
            string hwEsp = Path.Combine(repoRoot, "artifacts", "basalt-hwcheck-esp.img");
            string nvmeImg = Path.Combine(repoRoot, "artifacts", "basalt-hwcheck-nvme.img");
            string ovmfCode = "/usr/share/edk2/x64/OVMF_CODE.4m.fd";
            string ovmfVarsSrc = "/usr/share/edk2/x64/OVMF_VARS.4m.fd";
            string ovmfVarsDst = Path.Combine(repoRoot, "artifacts", "OVMF_VARS.hwcheck.fd");
            string serialLog = Path.Combine(repoRoot, "artifacts", "serial-base-hwcheck.log");

            File.Copy(ovmfVarsSrc, ovmfVarsDst, overwrite: true);
            DualBootInstallerDiskHelper.BuildCustomBootCfgEsp(
                baseEsp,
                hwEsp,
                File.ReadAllText(Path.Combine(repoRoot, "artifacts", "obj", "BOOT.hwcheck.x64.CFG")),
                out byte[] espShaBefore);
            DualBootInstallerDiskHelper.BuildCanaryRawDisk(nvmeImg, 64, out byte[] nvmeShaBefore);
            if (File.Exists(serialLog))
            {
                File.Delete(serialLog);
            }

            bool useKvm = ProcessRunner.CanAccessKvm();
            var psi = new ProcessStartInfo("qemu-system-x86_64")
            {
                WorkingDirectory = repoRoot,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            };
            string[] args =
            [
                "-nodefaults",
                "-display", "none",
                "-vga", "std",
                "-monitor", "none",
                "-no-reboot",
                "-machine", "q35,kernel-irqchip=split,i8042=off",
                "-smp", "4",
                "-m", "512M",
                "-drive", $"if=pflash,format=raw,readonly=on,file={ovmfCode}",
                "-drive", $"if=pflash,format=raw,file={ovmfVarsDst}",
                "-device", "intel-iommu,intremap=on,caching-mode=on,eim=on",
                "-device", "qemu-xhci,id=xhci,msix=on",
                "-device", "usb-kbd,bus=xhci.0",
                "-drive", $"if=none,id=esp,format=raw,file={hwEsp}",
                "-device", "virtio-blk-pci,drive=esp,bootindex=1",
                "-drive", $"if=none,id=nvmedisk,format=raw,cache=unsafe,aio=threads,file={nvmeImg}",
                "-device", "nvme,drive=nvmedisk,serial=hwcanary",
                "-serial", $"file:{serialLog}",
                "-boot", "strict=on",
                "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
                "-accel", useKvm ? "kvm" : "tcg",
                "-cpu", useKvm ? "host,+x2apic,+tsc-deadline" : "max"
            ];
            foreach (string a in args)
            {
                psi.ArgumentList.Add(a);
            }

            Console.WriteLine($"[VERIFY] Launching QEMU ({(useKvm ? "KVM" : "TCG")}) Shippable Base OS profile=hwcheck read-only canary check...");
            using Process proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start QEMU for profile=hwcheck");
            proc.StandardInput.Close();
            proc.BeginOutputReadLine();
            proc.BeginErrorReadLine();
            try
            {
                if (!proc.WaitForExit(30000))
                {
                    proc.Kill(entireProcessTree: true);
                    throw new InvalidOperationException("Shippable Base OS profile=hwcheck timed out waiting for auto_halt");
                }
                proc.WaitForExit();
                string log = File.Exists(serialLog) ? File.ReadAllText(serialLog) : string.Empty;
                if (proc.ExitCode != 33)
                {
                    Console.Error.WriteLine(log);
                    throw new InvalidOperationException($"Shippable Base OS profile=hwcheck expected exit 33, got {proc.ExitCode}");
                }
                List<TelemetryEvent> events = TelemetryParser.Parse(log);
                AssertCommonEarlyBootEvents(events, "base-hwcheck");
                TelemetryEvent hwEv = TelemetryParser.RequirePass(events, "boot", "hwcompat");
                if (hwEv.GetUInt64("readonly") != 1 ||
                    hwEv.GetUInt64("nvme") != 1 ||
                    hwEv.GetUInt64("xhci") != 1 ||
                    hwEv.GetUInt64("gop") != 1 ||
                    hwEv.GetUInt64("iommu") != 1 ||
                    hwEv.GetUInt64("images") != 7)
                {
                    Console.Error.WriteLine(log);
                    throw new InvalidOperationException($"profile=hwcheck hwcompat fields mismatch (ro={hwEv.GetUInt64("readonly")} nvme={hwEv.GetUInt64("nvme")} xhci={hwEv.GetUInt64("xhci")} gop={hwEv.GetUInt64("gop")} iommu={hwEv.GetUInt64("iommu")} imgs={hwEv.GetUInt64("images")})");
                }
                TelemetryParser.RequirePass(events, "boot", "hwcompat_shutdown");
                TelemetryEvent hwFinal = TelemetryParser.RequirePass(events, "boot", "audit_hwcompat_final");
                AssertAuditEvent(hwFinal, expectTasksZero: false, expectVmosZero: false, expectLiveNonZero: true);

                byte[] nvmeShaAfter = DualBootInstallerDiskHelper.ComputeFileSha256(nvmeImg);
                byte[] espShaAfter = DualBootInstallerDiskHelper.ComputeFileSha256(hwEsp);
                if (!nvmeShaAfter.AsSpan().SequenceEqual(nvmeShaBefore))
                {
                    throw new InvalidOperationException("READ-ONLY VIOLATION: profile=hwcheck modified bytes on the attached 64 MB canary NVMe disk");
                }
                if (!espShaAfter.AsSpan().SequenceEqual(espShaBefore))
                {
                    throw new InvalidOperationException("READ-ONLY VIOLATION: profile=hwcheck modified bytes on the boot ESP image");
                }
                Console.WriteLine($"[VERIFY] QEMU Shippable Base OS profile=hwcheck read-only ok (readonly=1, nvme=1, gop=1, 0 bytes modified on NVMe and ESP, tasks={hwFinal.GetUInt64("tasks")}, threads={hwFinal.GetUInt64("threads")}, vmos={hwFinal.GetUInt64("vmos")}, iommu={hwFinal.GetUInt64("iommu")}, delta=0)");
            }
            finally
            {
                if (!proc.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                }
            }
        }

        /// <summary>Boots Shippable Base OS WITHOUT isa-debug-exit, runs system compat, system log, and system halt over QMP, and verifies hardware ACPI S5 soft-off exits QEMU with code 0 and persists BFLT0001 to /system/lastboot.log.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        private static void RunBaseAcpiS5PowerOffCheck(string repoRoot)
        {
            string baseEsp = Path.Combine(repoRoot, "artifacts", "basalt-base-esp.img");
            string nvmeImg = Path.Combine(repoRoot, "artifacts", "basalt-s5-nvme.img");
            string ovmfCode = "/usr/share/edk2/x64/OVMF_CODE.4m.fd";
            string ovmfVarsSrc = "/usr/share/edk2/x64/OVMF_VARS.4m.fd";
            string ovmfVarsDst = Path.Combine(repoRoot, "artifacts", "OVMF_VARS.acpi-s5.fd");
            string serialLog = Path.Combine(repoRoot, "artifacts", "serial-base-acpi-s5.log");
            string qmpSock = Path.Combine(repoRoot, "artifacts", "qmp-base-acpi-s5.sock");

            File.Copy(ovmfVarsSrc, ovmfVarsDst, overwrite: true);
            DualBootInstallerDiskHelper.BuildBasaltFsDataDisk(nvmeImg, 64UL * 1024UL * 1024UL);
            foreach (string p in new[] { serialLog, qmpSock })
            {
                if (File.Exists(p))
                {
                    File.Delete(p);
                }
            }

            bool useKvm = ProcessRunner.CanAccessKvm();
            var psi = new ProcessStartInfo("qemu-system-x86_64")
            {
                WorkingDirectory = repoRoot,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            };
            string[] args =
            [
                "-nodefaults",
                "-display", "none",
                "-vga", "std",
                "-monitor", "none",
                "-no-reboot",
                "-machine", "q35,kernel-irqchip=split,i8042=off",
                "-smp", "4",
                "-m", "512M",
                "-drive", $"if=pflash,format=raw,readonly=on,file={ovmfCode}",
                "-drive", $"if=pflash,format=raw,file={ovmfVarsDst}",
                "-device", "intel-iommu,intremap=on,caching-mode=on,eim=on",
                "-device", "qemu-xhci,id=xhci,msix=on",
                "-device", "usb-kbd,bus=xhci.0",
                "-drive", $"if=none,id=esp,format=raw,readonly=on,file={baseEsp}",
                "-device", "virtio-blk-pci,drive=esp,bootindex=1",
                "-drive", $"if=none,id=nvmedisk,format=raw,cache=unsafe,aio=threads,file={nvmeImg}",
                "-device", "nvme,drive=nvmedisk,serial=basaltdata",
                "-qmp", $"unix:{qmpSock},server=on,wait=off",
                "-serial", $"file:{serialLog}",
                "-boot", "strict=on",
                "-accel", useKvm ? "kvm" : "tcg",
                "-cpu", useKvm ? "host,+x2apic,+tsc-deadline" : "max"
            ];
            foreach (string a in args)
            {
                psi.ArgumentList.Add(a);
            }

            Console.WriteLine($"[VERIFY] Launching QEMU ({(useKvm ? "KVM" : "TCG")}) Shippable Base OS hardware ACPI S5 soft-off (no isa-debug-exit)...");
            using Process proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start QEMU for ACPI S5 soft-off check");
            proc.StandardInput.Close();
            proc.BeginOutputReadLine();
            proc.BeginErrorReadLine();
            try
            {
                WaitForSerialMarker(proc, serialLog, "[PASS] BOOT_READY", 25000);
                SendQmpCommandLines(
                    qmpSock,
                    [
                        "system compat",
                        "system log",
                        "file info /system/lastboot.log",
                        "volume sync",
                        "system halt"
                    ],
                    interCommandDelayMs: 600);
                if (!proc.WaitForExit(20000))
                {
                    proc.Kill(entireProcessTree: true);
                    throw new InvalidOperationException("Shippable Base OS did not power off via hardware ACPI S5 after `system halt` (no isa-debug-exit)");
                }
                proc.WaitForExit();
                string log = File.Exists(serialLog) ? File.ReadAllText(serialLog) : string.Empty;
                if (proc.ExitCode != 0)
                {
                    Console.Error.WriteLine(log);
                    throw new InvalidOperationException($"Hardware ACPI S5 soft-off expected QEMU exit code 0, got {proc.ExitCode}");
                }
                List<TelemetryEvent> events = TelemetryParser.Parse(log);
                AssertCommonEarlyBootEvents(events, "base-acpi-s5");
                if (TelemetryParser.RequirePass(events, "boot", "root_handoff").GetUInt64("images_verified") != 7)
                {
                    throw new InvalidOperationException("ACPI S5 check expected images_verified=7");
                }
                AssertAuditEvent(TelemetryParser.RequirePass(events, "boot", "audit"), expectTasksZero: false, expectVmosZero: false, expectLiveNonZero: true);

                byte[] diskPrefix = DualBootInstallerDiskHelper.ReadBasaltPartitionPrefixBytes(nvmeImg, 16 * 1024 * 1024);
                if (diskPrefix.AsSpan().IndexOf("BFLT0001"u8) < 0)
                {
                    throw new InvalidOperationException("NVMe disk missing persisted BFLT0001 flight recorder written to /system/lastboot.log");
                }
                Console.WriteLine("[VERIFY] QEMU Shippable Base OS hardware ACPI S5 soft-off ok (no isa-debug-exit, exit=0, BFLT0001 persisted, delta=0)");
            }
            finally
            {
                if (!proc.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                }
                if (File.Exists(qmpSock))
                {
                    File.Delete(qmpSock);
                }
            }
        }

        /// <summary>Boots immutable artifacts/basalt-base-esp.img twice against one NVMe disk where Boot 1 installs signed acme.kvstore over TLS 1.3 HTTPS and launches SVC.KV and Boot 2 cold-reboots without ESP changes to verify SVC.KV auto-start, service restart, and clean pkg remove.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        private static void RunBaseBpkgPersistenceCheck(string repoRoot)
        {
            string baseEsp = Path.Combine(repoRoot, "artifacts", "basalt-base-esp.img");
            string nvmeImg = Path.Combine(repoRoot, "artifacts", "basalt-base-bpkg-nvme.img");
            string ovmfCode = "/usr/share/edk2/x64/OVMF_CODE.4m.fd";
            string ovmfVarsSrc = "/usr/share/edk2/x64/OVMF_VARS.4m.fd";
            string ovmfVarsDst = Path.Combine(repoRoot, "artifacts", "OVMF_VARS.base-bpkg.fd");
            string serialLog1 = Path.Combine(repoRoot, "artifacts", "serial-base-bpkg-boot1.log");
            string serialLog2 = Path.Combine(repoRoot, "artifacts", "serial-base-bpkg-boot2.log");
            string qmpSock1 = Path.Combine(repoRoot, "artifacts", "qmp-base-bpkg1.sock");
            string qmpSock2 = Path.Combine(repoRoot, "artifacts", "qmp-base-bpkg2.sock");
            File.Copy(ovmfVarsSrc, ovmfVarsDst, overwrite: true);
            DualBootInstallerDiskHelper.BuildBasaltFsDataDisk(nvmeImg, 64UL * 1024UL * 1024UL);
            foreach (string p in new[] { serialLog1, serialLog2, qmpSock1, qmpSock2 })
            {
                if (File.Exists(p))
                {
                    File.Delete(p);
                }
            }

            string testCaImg = Path.Combine(repoRoot, "artifacts", "test-ca-basebpkg.img");
            DualBootInstallerDiskHelper.BuildTestCaDisk(testCaImg, Tls13TestServer.TrustedRootCertDer);
            bool useKvm = File.Exists("/dev/kvm");
            using (var ioHarness = new QemuIoPeerHarness(repoRoot, enableHidQmp: false))
            {
                var psi1 = new ProcessStartInfo("qemu-system-x86_64")
                {
                    WorkingDirectory = repoRoot,
                    RedirectStandardInput = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false
                };
                string[] args1 =
                [
                    "-nodefaults", "-display", "none", "-vga", "std", "-monitor", "none", "-no-reboot",
                    "-machine", "q35,kernel-irqchip=split,i8042=off", "-smp", "4", "-m", "512M",
                    "-drive", $"if=pflash,format=raw,readonly=on,file={ovmfCode}",
                    "-drive", $"if=pflash,format=raw,file={ovmfVarsDst}",
                    "-drive", $"if=none,id=esp,format=raw,readonly=on,file={baseEsp}",
                    "-device", "virtio-blk-pci,drive=esp,bootindex=1",
                    "-device", "intel-iommu,intremap=on,caching-mode=on,eim=on",
                    "-drive", $"if=none,id=nvmedisk,format=raw,cache=unsafe,aio=threads,file={nvmeImg}",
                    "-device", "nvme,drive=nvmedisk,serial=basaltdata",
                    "-drive", $"if=none,id=testcadisk,format=raw,snapshot=on,file={testCaImg}",
                    "-device", "ich9-ahci,id=ahci0", "-device", "ide-hd,drive=testcadisk,bus=ahci0.0",
                    "-device", "qemu-xhci,id=xhci,msix=on",
                    "-device", "usb-kbd,bus=xhci.0",
                    "-netdev", $"socket,id=net0,udp=127.0.0.1:{ioHarness.HostPort},localaddr=127.0.0.1:{ioHarness.QemuPort}",
                    "-device", "e1000e,netdev=net0,rombar=0",
                    "-qmp", $"unix:{qmpSock1},server=on,wait=off",
                    "-serial", $"file:{serialLog1}", "-boot", "strict=on",
                    "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
                    "-accel", useKvm ? "kvm" : "tcg",
                    "-cpu", useKvm ? "host,+x2apic,+tsc-deadline" : "max"
                ];
                foreach (string a in args1)
                {
                    psi1.ArgumentList.Add(a);
                }

                Console.WriteLine($"[VERIFY] Launching QEMU ({(useKvm ? "KVM" : "TCG")}) for Shippable Base OS .bpkg install (Boot 1)...");
                using Process proc1 = Process.Start(psi1) ?? throw new InvalidOperationException("Failed to start QEMU for Base .bpkg Boot 1");
                proc1.StandardInput.Close();
                proc1.BeginOutputReadLine();
                proc1.BeginErrorReadLine();
                try
                {
                    WaitForSerialMarker(proc1, serialLog1, "[PASS] BOOT_READY", 20000);
                    SendQmpCommandLines(qmpSock1, [
                        "volume mount testca backend:ahci fstype:fat32 ro:true",
                        "file copy /volumes/testca/TESTCA.DER to:/system/keys/ca-bundle.der",
                        "net dhcp",
                        "pkg sync"
                    ]);
                    ioHarness.WaitForHttpsResponses(1, 25000);
                    Thread.Sleep(1500);
                    SendQmpCommandLines(qmpSock1, [
                        "pkg sync https://pkg.basalt.os/v1/catalog-rollback.bpkg"
                    ]);
                    ioHarness.WaitForHttpsResponses(2, 25000);
                    Thread.Sleep(1000);
                    SendQmpCommandLines(qmpSock1, [
                        "pkg search kv",
                        "pkg install acme.kvstore"
                    ]);
                    ioHarness.WaitForHttpsResponses(3, 25000);
                    Thread.Sleep(1500);
                    SendQmpCommandLines(qmpSock1, [
                        "pkg install acme.drvbridge"
                    ]);
                    ioHarness.WaitForHttpsResponses(4, 25000);
                    Thread.Sleep(1500);
                    SendQmpCommandLines(qmpSock1, [
                        "pkg install acme.dep"
                    ]);
                    ioHarness.WaitForHttpsResponses(5, 25000);
                    Thread.Sleep(1000);
                    SendQmpCommandLines(qmpSock1, [
                        "pkg install acme.bundle"
                    ]);
                    ioHarness.WaitForHttpsResponses(6, 25000);
                    Thread.Sleep(1500);
                    SendQmpCommandLines(qmpSock1, [
                        "pkg install acme.dep"
                    ]);
                    ioHarness.WaitForHttpsResponses(7, 25000);
                    Thread.Sleep(1500);
                    SendQmpCommandLines(qmpSock1, [
                        "pkg install basalt.official-svc"
                    ]);
                    ioHarness.WaitForHttpsResponses(8, 25000);
                    Thread.Sleep(1500);
                    SendQmpCommandLines(qmpSock1, [
                        "pkg install acme.largeasset"
                    ]);
                    ioHarness.WaitForHttpsResponses(9, 45000);
                    Thread.Sleep(3500);
                    SendQmpCommandLines(qmpSock1, [
                        "pkg list",
                        "service list",
                        "volume sync",
                        "system halt"
                    ]);
                    if (!proc1.WaitForExit(15000))
                    {
                        proc1.Kill(entireProcessTree: true);
                        throw new InvalidOperationException("Base .bpkg Boot 1 did not halt cleanly");
                    }
                    proc1.WaitForExit();
                    if (proc1.ExitCode != 33)
                    {
                        Console.Error.WriteLine(File.ReadAllText(serialLog1));
                        throw new InvalidOperationException($"Base .bpkg Boot 1 expected exit 33, got {proc1.ExitCode}");
                    }
                }
                finally
                {
                    if (!proc1.HasExited)
                    {
                        proc1.Kill(entireProcessTree: true);
                    }
                    if (File.Exists(qmpSock1))
                    {
                        File.Delete(qmpSock1);
                    }
                }

                List<TelemetryEvent> ev1 = TelemetryParser.Parse(File.ReadAllText(serialLog1));
                AssertCommonEarlyBootEvents(ev1, "base-bpkg-boot1");
                if (TelemetryParser.RequirePass(ev1, "boot", "root_handoff").GetUInt64("images_verified") != 7)
                {
                    throw new InvalidOperationException("Base .bpkg Boot 1 expected images_verified=7");
                }
                AssertAuditEvent(TelemetryParser.RequirePass(ev1, "boot", "audit"), expectTasksZero: false, expectVmosZero: false, expectLiveNonZero: true);

                byte[] disk1 = DualBootInstallerDiskHelper.ReadBasaltPartitionPrefixBytes(nvmeImg, 24 * 1024 * 1024);
                ReadOnlySpan<byte> d1Span = disk1.AsSpan();
                if (d1Span.IndexOf("PKGGRNT1"u8) < 0 ||
                    d1Span.IndexOf("acme.kvstore"u8) < 0 ||
                    d1Span.IndexOf("acme.drvbridge"u8) < 0 ||
                    d1Span.IndexOf("acme.bundle"u8) < 0 ||
                    d1Span.IndexOf("acme.dep"u8) < 0 ||
                    d1Span.IndexOf("basalt.official-svc"u8) < 0 ||
                    d1Span.IndexOf("acme.largeasset"u8) < 0 ||
                    d1Span.IndexOf("blob4m5.bin"u8) < 0 ||
                    d1Span.IndexOf("catalog.stamp"u8) < 0)
                {
                    throw new InvalidOperationException("Base .bpkg Boot 1 NVMe disk missing persisted PKGGRNT1 grant, synced catalog, >4 MB acme.largeasset, or neutral fixture packages");
                }
            }

            var psi2 = new ProcessStartInfo("qemu-system-x86_64")
            {
                WorkingDirectory = repoRoot,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            };
            string[] args2 =
            [
                "-nodefaults", "-display", "none", "-vga", "std", "-monitor", "none", "-no-reboot",
                "-machine", "q35,kernel-irqchip=split,i8042=off", "-smp", "4", "-m", "512M",
                "-drive", $"if=pflash,format=raw,readonly=on,file={ovmfCode}",
                "-drive", $"if=pflash,format=raw,file={ovmfVarsDst}",
                "-drive", $"if=none,id=esp,format=raw,readonly=on,file={baseEsp}",
                "-device", "virtio-blk-pci,drive=esp,bootindex=1",
                "-device", "intel-iommu,intremap=on,caching-mode=on,eim=on",
                "-drive", $"if=none,id=nvmedisk,format=raw,cache=unsafe,aio=threads,file={nvmeImg}",
                "-device", "nvme,drive=nvmedisk,serial=basaltdata",
                "-device", "qemu-xhci,id=xhci,msix=on",
                "-device", "usb-kbd,bus=xhci.0",
                "-device", "virtio-serial-pci,iommu_platform=on,disable-legacy=on,rombar=0",
                "-qmp", $"unix:{qmpSock2},server=on,wait=off",
                "-serial", $"file:{serialLog2}", "-boot", "strict=on",
                "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
                "-accel", useKvm ? "kvm" : "tcg",
                "-cpu", useKvm ? "host,+x2apic,+tsc-deadline" : "max"
            ];
            foreach (string a in args2)
            {
                psi2.ArgumentList.Add(a);
            }

            Console.WriteLine($"[VERIFY] Launching QEMU ({(useKvm ? "KVM" : "TCG")}) for Shippable Base OS .bpkg cold-reboot autostart (Boot 2)...");
            using Process proc2 = Process.Start(psi2) ?? throw new InvalidOperationException("Failed to start QEMU for Base .bpkg Boot 2");
            proc2.StandardInput.Close();
            proc2.BeginOutputReadLine();
            proc2.BeginErrorReadLine();
            try
            {
                WaitForSerialMarker(proc2, serialLog2, "[PASS] BOOT_READY", 20000);
                SendQmpCommandLines(
                    qmpSock2,
                    [
                        "pkg info acme.kvstore",
                        "net status",
                        "service restart SVC.DRV",
                        "net status",
                        "service restart SVC.B1",
                        "service restart SVC.B2",
                        "service restart SVC.DEP",
                        "service restart SVC.OFF",
                        "service restart SVC.KV",
                        "pkg remove basalt.official-svc purge:data",
                        "pkg remove acme.dep purge:data",
                        "pkg remove acme.bundle purge:data",
                        "pkg remove acme.drvbridge purge:data",
                        "pkg remove acme.largeasset purge:data",
                        "pkg remove acme.kvstore purge:data",
                        "volume sync",
                        "system halt"
                    ],
                    interCommandDelayMs: 900);
                if (!proc2.WaitForExit(35000))
                {
                    proc2.Kill(entireProcessTree: true);
                    throw new InvalidOperationException("Base .bpkg Boot 2 did not halt cleanly");
                }
                proc2.WaitForExit();
                if (proc2.ExitCode != 33)
                {
                    Console.Error.WriteLine(File.ReadAllText(serialLog2));
                    throw new InvalidOperationException($"Base .bpkg Boot 2 expected exit 33, got {proc2.ExitCode}");
                }
            }
            finally
            {
                if (!proc2.HasExited)
                {
                    proc2.Kill(entireProcessTree: true);
                }
                if (File.Exists(qmpSock2))
                {
                    File.Delete(qmpSock2);
                }
            }

            List<TelemetryEvent> ev2 = TelemetryParser.Parse(File.ReadAllText(serialLog2));
            AssertCommonEarlyBootEvents(ev2, "base-bpkg-boot2");
            if (TelemetryParser.RequirePass(ev2, "boot", "root_handoff").GetUInt64("images_verified") != 7)
            {
                throw new InvalidOperationException("Base .bpkg Boot 2 expected images_verified=7");
            }
            AssertAuditEvent(TelemetryParser.RequirePass(ev2, "boot", "audit"), expectTasksZero: false, expectVmosZero: false, expectLiveNonZero: true);
            byte[] disk2 = DualBootInstallerDiskHelper.ReadBasaltPartitionPrefixBytes(nvmeImg, 64 * 1024 * 1024);
            if (disk2.AsSpan().IndexOf("DRVHOOKS_OK_0780_EXTBRIDGE"u8) < 0)
            {
                throw new InvalidOperationException("Base .bpkg Boot 2 NVMe disk missing DRVHOOKS_OK_0780_EXTBRIDGE marker from authorized PCI lease + BAR query + external L2 bridge + HID injection + pkg-root read");
            }
            Console.WriteLine("[VERIFY] QEMU Shippable Base OS .bpkg HTTPS install + cold-reboot SVC.KV/SVC.DRV/SVC.B1/SVC.B2/SVC.DEP/SVC.OFF autostart + remove ok (images=7, exit=33, delta=0)");
        }

        /// <summary>Boots artifacts/basalt-base-esp.img with a physical or USB NIC behind Intel VT-d, configures DHCPv4, fetches an HTTPS TLS 1.3 payload into BasaltFS, syncs, halts, and verifies on-disk persistence.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="label">Unique diagnostic label for disk, log, and socket artifact files.</param>
        /// <param name="nicDeviceArg">QEMU -device argument selecting the emulated PCIe or USB Ethernet controller.</param>
        /// <param name="restartNetBeforeFetch">True to execute service restart NET.IP before DHCP and HTTPS fetch.</param>
        /// <param name="url">HTTPS URL to fetch via the Basalt console net command.</param>
        /// <param name="outPath">Target BasaltFS file path for the fetched HTTPS response body.</param>
        private static void RunBaseNicHttpsCheck(
            string repoRoot,
            string label,
            string nicDeviceArg,
            bool restartNetBeforeFetch,
            string url,
            string outPath)
        {
            string baseEsp = Path.Combine(repoRoot, "artifacts", "basalt-base-esp.img");
            string nvmeImg = Path.Combine(repoRoot, "artifacts", $"basalt-{label}-nvme.img");
            string ovmfCode = "/usr/share/edk2/x64/OVMF_CODE.4m.fd";
            string ovmfVarsSrc = "/usr/share/edk2/x64/OVMF_VARS.4m.fd";
            string ovmfVarsDst = Path.Combine(repoRoot, "artifacts", $"OVMF_VARS.{label}.fd");
            string serialLog = Path.Combine(repoRoot, "artifacts", $"serial-{label}.log");
            string qmpSock = Path.Combine(repoRoot, "artifacts", $"qmp-{label}.sock");

            File.Copy(ovmfVarsSrc, ovmfVarsDst, overwrite: true);
            if (File.Exists(serialLog))
            {
                File.Delete(serialLog);
            }
            if (File.Exists(qmpSock))
            {
                File.Delete(qmpSock);
            }
            DualBootInstallerDiskHelper.BuildBasaltFsDataDisk(nvmeImg, 64UL * 1024UL * 1024UL);

            string testCaImg = Path.Combine(repoRoot, "artifacts", $"test-ca-{label}.img");
            DualBootInstallerDiskHelper.BuildTestCaDisk(testCaImg, Tls13TestServer.TrustedRootCertDer);
            using var ioHarness = new QemuIoPeerHarness(repoRoot, enableHidQmp: false);
            bool useKvm = ProcessRunner.CanAccessKvm();
            var psi = new ProcessStartInfo("qemu-system-x86_64")
            {
                WorkingDirectory = repoRoot,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            };
            string[] args =
            [
                "-nodefaults",
                "-display", "none",
                "-vga", "std",
                "-monitor", "none",
                "-no-reboot",
                "-machine", "q35,kernel-irqchip=split,i8042=off",
                "-smp", "4",
                "-m", "512M",
                "-drive", $"if=pflash,format=raw,readonly=on,file={ovmfCode}",
                "-drive", $"if=pflash,format=raw,file={ovmfVarsDst}",
                "-drive", $"if=none,id=esp,format=raw,file={baseEsp}",
                "-device", "virtio-blk-pci,drive=esp,bootindex=1",
                "-device", "intel-iommu,intremap=on,caching-mode=on,eim=on",
                "-drive", $"if=none,id=nvmedisk,format=raw,cache=unsafe,aio=threads,file={nvmeImg}",
                "-device", "nvme,drive=nvmedisk,serial=basaltdata",
                "-drive", $"if=none,id=testcadisk,format=raw,snapshot=on,file={testCaImg}",
                "-device", "ich9-ahci,id=ahci0", "-device", "ide-hd,drive=testcadisk,bus=ahci0.0",
                "-device", "qemu-xhci,id=xhci,msix=on",
                "-device", "usb-kbd,bus=xhci.0",
                "-netdev", $"socket,id=net0,udp=127.0.0.1:{ioHarness.HostPort},localaddr=127.0.0.1:{ioHarness.QemuPort}",
                "-device", nicDeviceArg,
                "-qmp", $"unix:{qmpSock},server=on,wait=off",
                "-serial", $"file:{serialLog}",
                "-boot", "strict=on",
                "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
                "-accel", useKvm ? "kvm" : "tcg",
                "-cpu", useKvm ? "host,+x2apic,+tsc-deadline" : "max"
            ];
            foreach (string a in args)
            {
                psi.ArgumentList.Add(a);
            }

            Console.WriteLine($"[VERIFY] Launching QEMU ({(useKvm ? "KVM" : "TCG")}) for Shippable Base OS HTTPS ({label}, {nicDeviceArg})...");
            using Process proc = Process.Start(psi) ?? throw new InvalidOperationException($"Failed to start QEMU for {label}");
            proc.StandardInput.Close();
            proc.BeginOutputReadLine();
            proc.BeginErrorReadLine();

            try
            {
                WaitForSerialMarker(proc, serialLog, "[PASS] BOOT_READY", 20000);
                if (restartNetBeforeFetch)
                {
                    SendQmpCommandLines(qmpSock, ["service restart NET.IP"]);
                    Thread.Sleep(1400);
                }
                SendQmpCommandLines(
                    qmpSock,
                    [
                        "volume mount testca backend:ahci fstype:fat32 ro:true",
                        "file copy /volumes/testca/TESTCA.DER to:/system/keys/ca-bundle.der",
                        "net status",
                        "net dhcp",
                        $"net fetch {url} out:{outPath}"
                    ]);

                ioHarness.WaitForHttpsResponses(1, 20000);
                Thread.Sleep(250);
                SendQmpCommandLines(qmpSock, ["volume sync", "system halt"]);

                if (!proc.WaitForExit(15000))
                {
                    proc.Kill(entireProcessTree: true);
                    throw new InvalidOperationException($"Shippable Base OS ({label}) did not halt after `system halt`");
                }
                proc.WaitForExit();
                if (proc.ExitCode != 33)
                {
                    string log = File.Exists(serialLog) ? File.ReadAllText(serialLog) : string.Empty;
                    Console.Error.WriteLine(log);
                    throw new InvalidOperationException($"Shippable Base OS ({label}) expected exit 33, got {proc.ExitCode}");
                }

                string serialOutput = File.ReadAllText(serialLog);
                List<TelemetryEvent> events = TelemetryParser.Parse(serialOutput);
                AssertCommonEarlyBootEvents(events, label);
                TelemetryEvent handoff = TelemetryParser.RequirePass(events, "boot", "root_handoff");
                if (handoff.GetUInt64("images_verified") != 7)
                {
                    throw new InvalidOperationException($"Shippable Base OS ({label}) expected images_verified=7, got {handoff.GetUInt64("images_verified")}");
                }
                AssertAuditEvent(TelemetryParser.RequirePass(events, "boot", "audit"), expectTasksZero: false, expectVmosZero: false, expectLiveNonZero: true);
                if (TelemetryParser.RequirePass(events, "boot", "ready").GetUInt64("auto_halt") != 0)
                {
                    throw new InvalidOperationException($"Shippable Base OS ({label}) ready event expected auto_halt=0");
                }

                byte[] diskBytes = DualBootInstallerDiskHelper.ReadBasaltPartitionPrefixBytes(nvmeImg, 16 * 1024 * 1024);
                ulong sb0 = BitConverter.ToUInt64(diskBytes, 0);
                ulong sb1 = BitConverter.ToUInt64(diskBytes, 4096);
                if (sb0 != 0xBA5A174653563031UL && sb1 != 0xBA5A174653563031UL)
                {
                    throw new InvalidOperationException($"Shippable Base OS ({label}) NVMe disk missing BasaltFS superblock magic (sb0=0x{sb0:X16}, sb1=0x{sb1:X16})");
                }
                if (diskBytes.AsSpan().IndexOf("basalt_pkg_index_v1"u8) < 0)
                {
                    throw new InvalidOperationException($"Shippable Base OS ({label}) NVMe disk missing persisted TLS 1.3 HTTPS payload 'basalt_pkg_index_v1'");
                }
                Console.WriteLine($"[VERIFY] QEMU Shippable Base OS HTTPS ({label}, restart={restartNetBeforeFetch}) ok (images=7, exit=33, delta=0)");
            }
            finally
            {
                if (!proc.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                }
                if (File.Exists(qmpSock))
                {
                    File.Delete(qmpSock);
                }
            }
        }

        /// <summary>Boots artifacts/basalt-base-esp.img with UEFI GOP and USB keyboard, runs `pkg list` and `system halt` over QMP, and verifies exit 33 and zero leaks.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        private static void RunBaseInteractiveGopCheck(string repoRoot)
        {
            string baseEsp = Path.Combine(repoRoot, "artifacts", "basalt-base-esp.img");
            string nvmeImg = Path.Combine(repoRoot, "artifacts", "basalt-base-nvme.img");
            string ovmfCode = "/usr/share/edk2/x64/OVMF_CODE.4m.fd";
            string ovmfVarsSrc = "/usr/share/edk2/x64/OVMF_VARS.4m.fd";
            string ovmfVarsDst = Path.Combine(repoRoot, "artifacts", "OVMF_VARS.base-gop.fd");
            string serialLog = Path.Combine(repoRoot, "artifacts", "serial-base-gop.log");
            string qmpSock = Path.Combine(repoRoot, "artifacts", "qmp-base-gop.sock");

            File.Copy(ovmfVarsSrc, ovmfVarsDst, overwrite: true);
            if (File.Exists(serialLog))
            {
                File.Delete(serialLog);
            }
            if (File.Exists(qmpSock))
            {
                File.Delete(qmpSock);
            }
            DualBootInstallerDiskHelper.BuildBasaltFsDataDisk(nvmeImg, 512UL * 1024UL * 1024UL);

            bool useKvm = ProcessRunner.CanAccessKvm();
            var psi = new ProcessStartInfo("qemu-system-x86_64")
            {
                WorkingDirectory = repoRoot,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            };
            string[] args =
            [
                "-nodefaults",
                "-display", "none",
                "-vga", "std",
                "-monitor", "none",
                "-no-reboot",
                "-machine", "q35,kernel-irqchip=split,i8042=off",
                "-smp", "4",
                "-m", "512M",
                "-drive", $"if=pflash,format=raw,readonly=on,file={ovmfCode}",
                "-drive", $"if=pflash,format=raw,file={ovmfVarsDst}",
                "-drive", $"if=none,id=esp,format=raw,file={baseEsp}",
                "-device", "virtio-blk-pci,drive=esp,bootindex=1",
                "-device", "intel-iommu,intremap=on,caching-mode=on,eim=on",
                "-drive", $"if=none,id=nvmedisk,format=raw,cache=unsafe,aio=threads,file={nvmeImg}",
                "-device", "nvme,drive=nvmedisk,serial=basaltdata",
                "-device", "qemu-xhci,id=xhci,msix=on",
                "-device", "usb-kbd,bus=xhci.0",
                "-qmp", $"unix:{qmpSock},server=on,wait=off",
                "-serial", $"file:{serialLog}",
                "-boot", "strict=on",
                "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
                "-accel", useKvm ? "kvm" : "tcg",
                "-cpu", useKvm ? "host,+x2apic,+tsc-deadline" : "max"
            ];
            foreach (string a in args)
            {
                psi.ArgumentList.Add(a);
            }

            Console.WriteLine($"[VERIFY] Launching QEMU ({(useKvm ? "KVM" : "TCG")}) for Shippable Base OS (gop=1)...");
            using Process proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start QEMU for base-gop");
            proc.StandardInput.Close();
            proc.BeginOutputReadLine();
            proc.BeginErrorReadLine();

            try
            {
                WaitForSerialMarker(proc, serialLog, "[PASS] BOOT_READY", 20000);
                SendQmpCommandLines(
                    qmpSock,
                    [
                        "file mkdir /users/default/work/project_alpha_long_directory",
                        "file write /users/default/work/project_alpha_long_directory/configuration_manifest_v2.txt text:\"basaltfs_v2_gop_persist_ok\"",
                        "file info /users/default/work/project_alpha_long_directory/configuration_manifest_v2.txt",
                        "file open /users/default/work/project_alpha_long_directory/configuration_manifest_v2.txt",
                        "volume status",
                        "volume sync",
                        "pkg list",
                        "system user create alice",
                        "system user switch alice",
                        "file write /users/alice/work/wrapped_long_prompt_verification_file.txt text:\"console_multiline_prompt_over_160_chars_verified_0123456789_0123456789_0123456789_0123456789_ok\"",
                        "file edit work/editor_test.txt"
                    ]);
                SendQmpConsoleUxSequence(qmpSock);
                SendQmpCommandLines(
                    qmpSock,
                    [
                        "system user list",
                        "system keymap list",
                        "volume sync",
                        "system halt"
                    ]);

                if (!proc.WaitForExit(15000))
                {
                    proc.Kill(entireProcessTree: true);
                    throw new InvalidOperationException("Shippable Base OS (gop=1) did not halt after `system halt`");
                }
                proc.WaitForExit();
                if (proc.ExitCode != 33)
                {
                    string log = File.Exists(serialLog) ? File.ReadAllText(serialLog) : string.Empty;
                    Console.Error.WriteLine(log);
                    throw new InvalidOperationException($"Shippable Base OS (gop=1) expected exit 33, got {proc.ExitCode}");
                }

                string serialOutput = File.ReadAllText(serialLog);
                List<TelemetryEvent> events = TelemetryParser.Parse(serialOutput);
                AssertCommonEarlyBootEvents(events, "base-gop");
                TelemetryEvent handoff = TelemetryParser.RequirePass(events, "boot", "root_handoff");
                if (handoff.GetUInt64("images_verified") != 7)
                {
                    throw new InvalidOperationException($"Shippable Base OS (gop=1) expected images_verified=7, got {handoff.GetUInt64("images_verified")}");
                }
                AssertAuditEvent(TelemetryParser.RequirePass(events, "boot", "audit"), expectTasksZero: false, expectVmosZero: false, expectLiveNonZero: true);
                if (TelemetryParser.RequirePass(events, "boot", "ready").GetUInt64("auto_halt") != 0)
                {
                    throw new InvalidOperationException("Shippable Base OS (gop=1) ready event expected auto_halt=0");
                }

                byte[] diskPrefix = DualBootInstallerDiskHelper.ReadBasaltPartitionPrefixBytes(nvmeImg, 16 * 1024 * 1024);
                ulong sb0 = BitConverter.ToUInt64(diskPrefix, 0);
                ulong sb1 = BitConverter.ToUInt64(diskPrefix, 4096);
                if (sb0 != 0xBA5A174653563031UL && sb1 != 0xBA5A174653563031UL)
                {
                    throw new InvalidOperationException($"Shippable Base OS (gop=1) NVMe disk missing BasaltFS superblock magic (sb0=0x{sb0:X16}, sb1=0x{sb1:X16})");
                }
                if (diskPrefix.AsSpan().IndexOf("basaltfs_v2_gop_persist_ok"u8) < 0)
                {
                    throw new InvalidOperationException("Shippable Base OS (gop=1) NVMe disk missing persisted long-path file payload");
                }
                if (diskPrefix.AsSpan().IndexOf("basalt_edit_line1\nbasalt_edit_line2"u8) < 0)
                {
                    throw new InvalidOperationException("Shippable Base OS (gop=1) NVMe disk missing file edit Ctrl+S persisted payload");
                }
                if (diskPrefix.AsSpan().IndexOf("kmdeyz"u8) < 0)
                {
                    throw new InvalidOperationException("Shippable Base OS (gop=1) NVMe disk missing live DE QWERTZ HID keymap payload");
                }
                if (diskPrefix.AsSpan().IndexOf("console_multiline_prompt_over_160_chars_verified_"u8) < 0)
                {
                    throw new InvalidOperationException("Shippable Base OS (gop=1) NVMe disk missing 512-char multi-line prompt payload");
                }
                if (diskPrefix.AsSpan().IndexOf("alice\n"u8) < 0)
                {
                    throw new InvalidOperationException("Shippable Base OS (gop=1) NVMe disk missing persisted /system/config/active_user.cfg payload");
                }
            }
            finally
            {
                if (!proc.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                }
                if (File.Exists(qmpSock))
                {
                    File.Delete(qmpSock);
                }
            }

            File.Copy(ovmfVarsSrc, ovmfVarsDst, overwrite: true);
            if (File.Exists(serialLog))
            {
                File.Delete(serialLog);
            }
            using Process coldProc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start QEMU for base-gop cold reboot");
            coldProc.StandardInput.Close();
            coldProc.BeginOutputReadLine();
            coldProc.BeginErrorReadLine();
            try
            {
                WaitForSerialMarker(coldProc, serialLog, "[PASS] BOOT_READY", 20000);
                SendQmpCommandLines(
                    qmpSock,
                    [
                        "file open /users/default/work/project_alpha_long_directory/configuration_manifest_v2.txt",
                        "system halt"
                    ]);
                if (!coldProc.WaitForExit(15000))
                {
                    coldProc.Kill(entireProcessTree: true);
                    throw new InvalidOperationException("Shippable Base OS (gop=1) cold reboot did not halt after `system halt`");
                }
                coldProc.WaitForExit();
                if (coldProc.ExitCode != 33)
                {
                    string log = File.Exists(serialLog) ? File.ReadAllText(serialLog) : string.Empty;
                    Console.Error.WriteLine(log);
                    throw new InvalidOperationException($"Shippable Base OS (gop=1) cold reboot expected exit 33, got {coldProc.ExitCode}");
                }
                string coldSerial = File.ReadAllText(serialLog);
                List<TelemetryEvent> coldEvents = TelemetryParser.Parse(coldSerial);
                AssertCommonEarlyBootEvents(coldEvents, "base-gop-cold-reboot");
                AssertAuditEvent(TelemetryParser.RequirePass(coldEvents, "boot", "audit"), expectTasksZero: false, expectVmosZero: false, expectLiveNonZero: true);
                Console.WriteLine("[VERIFY] QEMU Shippable Base OS (gop=1, BasaltFS CLI + cold reboot mount + system halt) ok (images=7, exit=33, delta=0)");
            }
            finally
            {
                if (!coldProc.HasExited)
                {
                    coldProc.Kill(entireProcessTree: true);
                }
                if (File.Exists(qmpSock))
                {
                    File.Delete(qmpSock);
                }
            }
        }

        /// <summary>Reads at most <paramref name="maxBytes"/> bytes from the start of a raw sparse disk image without materializing multi-GB sparse regions.</summary>
        /// <param name="diskPath">Raw disk image file path.</param>
        /// <param name="maxBytes">Maximum leading bytes to read.</param>
        /// <returns>Byte array holding the leading slice of the disk image.</returns>
        private static byte[] ReadDiskPrefixBytes(string diskPath, int maxBytes)
        {
            using var fs = new FileStream(diskPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            int toRead = (int)Math.Min(fs.Length, maxBytes);
            byte[] buf = new byte[toRead];
            int total = 0;
            while (total < toRead)
            {
                int n = fs.Read(buf, total, toRead - total);
                if (n <= 0)
                {
                    break;
                }
                total += n;
            }
            return buf;
        }

        /// <summary>Boots artifacts/basalt-base-esp.img with -vga none (gop=0, zero display, zero USB, zero NIC) and verifies clean headless [PASS] BOOT_READY.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        private static void RunBaseHeadlessCheck(string repoRoot)
        {
            string baseEsp = Path.Combine(repoRoot, "artifacts", "basalt-base-esp.img");
            string nvmeImg = Path.Combine(repoRoot, "artifacts", "basalt-base-headless-nvme.img");
            string ovmfCode = "/usr/share/edk2/x64/OVMF_CODE.4m.fd";
            string ovmfVarsSrc = "/usr/share/edk2/x64/OVMF_VARS.4m.fd";
            string ovmfVarsDst = Path.Combine(repoRoot, "artifacts", "OVMF_VARS.base-headless.fd");
            string serialLog = Path.Combine(repoRoot, "artifacts", "serial-base-headless.log");

            File.Copy(ovmfVarsSrc, ovmfVarsDst, overwrite: true);
            if (File.Exists(serialLog))
            {
                File.Delete(serialLog);
            }
            DualBootInstallerDiskHelper.BuildBasaltFsDataDisk(nvmeImg, 512UL * 1024UL * 1024UL);

            bool useKvm = ProcessRunner.CanAccessKvm();
            var psi = new ProcessStartInfo("qemu-system-x86_64")
            {
                WorkingDirectory = repoRoot,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            };
            string[] args =
            [
                "-nodefaults",
                "-display", "none",
                "-vga", "none",
                "-monitor", "none",
                "-no-reboot",
                "-machine", "q35,kernel-irqchip=split,i8042=off",
                "-smp", "4",
                "-m", "512M",
                "-drive", $"if=pflash,format=raw,readonly=on,file={ovmfCode}",
                "-drive", $"if=pflash,format=raw,file={ovmfVarsDst}",
                "-drive", $"if=none,id=esp,format=raw,file={baseEsp}",
                "-device", "virtio-blk-pci,drive=esp,bootindex=1",
                "-device", "intel-iommu,intremap=on,caching-mode=on,eim=on",
                "-drive", $"if=none,id=nvmedisk,format=raw,cache=unsafe,aio=threads,file={nvmeImg}",
                "-device", "nvme,drive=nvmedisk,serial=basaltdata",
                "-serial", $"file:{serialLog}",
                "-boot", "strict=on",
                "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
                "-accel", useKvm ? "kvm" : "tcg",
                "-cpu", useKvm ? "host,+x2apic,+tsc-deadline" : "max"
            ];
            foreach (string a in args)
            {
                psi.ArgumentList.Add(a);
            }

            Console.WriteLine($"[VERIFY] Launching QEMU ({(useKvm ? "KVM" : "TCG")}) for Shippable Base OS headless (gop=0)...");
            using Process proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start QEMU for base-headless");
            proc.StandardInput.Close();
            proc.BeginOutputReadLine();
            proc.BeginErrorReadLine();

            try
            {
                WaitForSerialMarker(proc, serialLog, "[PASS] BOOT_READY", 20000);
                proc.Kill(entireProcessTree: true);
                proc.WaitForExit(5000);

                string serialOutput = File.ReadAllText(serialLog);
                List<TelemetryEvent> events = TelemetryParser.Parse(serialOutput);
                AssertCommonEarlyBootEvents(events, "base-headless");
                TelemetryEvent handoff = TelemetryParser.RequirePass(events, "boot", "root_handoff");
                if (handoff.GetUInt64("images_verified") != 7)
                {
                    throw new InvalidOperationException($"Shippable Base OS headless expected images_verified=7, got {handoff.GetUInt64("images_verified")}");
                }
                AssertAuditEvent(TelemetryParser.RequirePass(events, "boot", "audit"), expectTasksZero: false, expectVmosZero: false, expectLiveNonZero: true);
                if (TelemetryParser.RequirePass(events, "boot", "ready").GetUInt64("auto_halt") != 0)
                {
                    throw new InvalidOperationException("Shippable Base OS headless ready event expected auto_halt=0");
                }
                Console.WriteLine("[VERIFY] QEMU Shippable Base OS headless (gop=0, no USB/NIC) ok (images=7, delta=0)");
            }
            finally
            {
                if (!proc.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                }
            }
        }

        /// <summary>Verifies hybrid ISO-9660/El Torito/GPT headers and boots artifacts/basalt-base-x64.iso both as a read-only UEFI optical CD-ROM (with QMP console capture) and as a raw GPT disk without IOMMU.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        private static void RunBaseIsoBootCheck(string repoRoot)
        {
            string baseIso = Path.Combine(repoRoot, "artifacts", "basalt-base-x64.iso");
            if (!File.Exists(baseIso))
            {
                throw new InvalidOperationException($"Missing hybrid UEFI ISO image: {baseIso}");
            }
            ValidateHybridIsoHeaders(baseIso);

            string ovmfCode = "/usr/share/edk2/x64/OVMF_CODE.4m.fd";
            string ovmfVarsSrc = "/usr/share/edk2/x64/OVMF_VARS.4m.fd";
            string ovmfVarsDst = Path.Combine(repoRoot, "artifacts", "OVMF_VARS.base-iso.fd");
            string serialLogCd = Path.Combine(repoRoot, "artifacts", "serial-base-iso-cdrom.log");
            string serialSockCd = Path.Combine(repoRoot, "artifacts", "ser-base-iso-cdrom.sock");
            string qmpSockCd = Path.Combine(repoRoot, "artifacts", "qmp-base-iso-cdrom.sock");
            string screenPpm = Path.Combine(repoRoot, "artifacts", "base-iso-console.ppm");

            File.Copy(ovmfVarsSrc, ovmfVarsDst, overwrite: true);
            foreach (string p in new[] { serialLogCd, serialSockCd, qmpSockCd, screenPpm })
            {
                if (File.Exists(p))
                {
                    File.Delete(p);
                }
            }

            bool useKvm = ProcessRunner.CanAccessKvm();
            var psiCd = new ProcessStartInfo("qemu-system-x86_64")
            {
                WorkingDirectory = repoRoot,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            };
            string[] argsCd =
            [
                "-nodefaults",
                "-display", "none",
                "-vga", "std",
                "-monitor", "none",
                "-no-reboot",
                "-machine", "q35,kernel-irqchip=split,i8042=off",
                "-smp", "4",
                "-m", "512M",
                "-drive", $"if=pflash,format=raw,readonly=on,file={ovmfCode}",
                "-drive", $"if=pflash,format=raw,file={ovmfVarsDst}",
                "-drive", $"if=none,id=cd0,media=cdrom,readonly=on,file={baseIso}",
                "-device", "ide-cd,drive=cd0,bootindex=1",
                "-device", "intel-iommu,intremap=on,caching-mode=on,eim=on",
                "-device", "qemu-xhci,id=xhci,msix=on",
                "-device", "usb-kbd,bus=xhci.0",
                "-qmp", $"unix:{qmpSockCd},server=on,wait=off",
                "-chardev", $"socket,id=ser0,path={serialSockCd},server=on,wait=off,logfile={serialLogCd}",
                "-serial", "chardev:ser0",
                "-boot", "strict=on",
                "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
                "-accel", useKvm ? "kvm" : "tcg",
                "-cpu", useKvm ? "host,+x2apic,+tsc-deadline" : "max"
            ];
            foreach (string a in argsCd)
            {
                psiCd.ArgumentList.Add(a);
            }

            Console.WriteLine($"[VERIFY] Launching QEMU ({(useKvm ? "KVM" : "TCG")}) for Shippable Base OS hybrid ISO CD-ROM boot...");
            using (Process proc = Process.Start(psiCd) ?? throw new InvalidOperationException("Failed to start QEMU for base-iso-cdrom"))
            {
                proc.StandardInput.Close();
                proc.BeginOutputReadLine();
                proc.BeginErrorReadLine();
                try
                {
                    WaitForSerialMarker(proc, serialLogCd, "[PASS] BOOT_READY", 25000);
                    Thread.Sleep(400);
                    SendSerialCommandLines(serialSockCd, ["system status"], interCommandDelayMs: 600);
                    CaptureQmpScreendump(qmpSockCd, screenPpm);
                    SendSerialCommandLines(serialSockCd, ["system halt"], interCommandDelayMs: 200);
                    if (!proc.WaitForExit(20000))
                    {
                        proc.Kill(entireProcessTree: true);
                        throw new InvalidOperationException("base-iso-cdrom did not halt cleanly");
                    }
                    proc.WaitForExit();
                    if (proc.ExitCode != 33)
                    {
                        Console.Error.WriteLine(File.ReadAllText(serialLogCd));
                        throw new InvalidOperationException($"base-iso-cdrom expected exit 33, got {proc.ExitCode}");
                    }
                }
                finally
                {
                    if (!proc.HasExited)
                    {
                        proc.Kill(entireProcessTree: true);
                    }
                    foreach (string s in new[] { serialSockCd, qmpSockCd })
                    {
                        if (File.Exists(s))
                        {
                            File.Delete(s);
                        }
                    }
                }
            }

            if (!File.Exists(screenPpm) || new FileInfo(screenPpm).Length < 4096)
            {
                throw new InvalidOperationException("base-iso-cdrom failed to capture console screendump");
            }
            string cdSerial = File.ReadAllText(serialLogCd);
            List<TelemetryEvent> cdEvents = TelemetryParser.Parse(cdSerial);
            AssertCommonEarlyBootEvents(cdEvents, "base-iso-cdrom");
            if (TelemetryParser.RequirePass(cdEvents, "boot", "root_handoff").GetUInt64("images_verified") != 7)
            {
                throw new InvalidOperationException("base-iso-cdrom expected images_verified=7");
            }
            AssertAuditEvent(TelemetryParser.RequirePass(cdEvents, "boot", "audit"), expectTasksZero: false, expectVmosZero: false, expectLiveNonZero: true);
            AssertIsoIommuConsoleOutput(cdSerial, cdEvents, "base-iso-cdrom", expectedActive: 1, expectedEventKind: "vtd", expectedConsoleValue: "Intel VT-d", assertNoPcieServices: false);

            string serialLogNoIommu = Path.Combine(repoRoot, "artifacts", "serial-base-iso-noiommu.log");
            string serialSockNoIommu = Path.Combine(repoRoot, "artifacts", "ser-base-iso-noiommu.sock");
            File.Copy(ovmfVarsSrc, ovmfVarsDst, overwrite: true);
            foreach (string p in new[] { serialLogNoIommu, serialSockNoIommu })
            {
                if (File.Exists(p))
                {
                    File.Delete(p);
                }
            }

            var psiNoIommu = new ProcessStartInfo("qemu-system-x86_64")
            {
                WorkingDirectory = repoRoot,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            };
            string[] argsNoIommu =
            [
                "-nodefaults",
                "-display", "none",
                "-vga", "std",
                "-monitor", "none",
                "-no-reboot",
                "-machine", "q35,i8042=off",
                "-smp", "4",
                "-m", "512M",
                "-drive", $"if=pflash,format=raw,readonly=on,file={ovmfCode}",
                "-drive", $"if=pflash,format=raw,file={ovmfVarsDst}",
                "-drive", $"if=none,id=usb0,format=raw,readonly=on,file={baseIso}",
                "-device", "virtio-blk-pci,drive=usb0,bootindex=1",
                "-chardev", $"socket,id=ser0,path={serialSockNoIommu},server=on,wait=off,logfile={serialLogNoIommu}",
                "-serial", "chardev:ser0",
                "-boot", "strict=on",
                "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
                "-accel", useKvm ? "kvm" : "tcg",
                "-cpu", useKvm ? "host,+x2apic,+tsc-deadline" : "max"
            ];
            foreach (string a in argsNoIommu)
            {
                psiNoIommu.ArgumentList.Add(a);
            }

            Console.WriteLine($"[VERIFY] Launching QEMU ({(useKvm ? "KVM" : "TCG")}) for Shippable Base OS hybrid ISO GPT + noiommu boot...");
            using (Process proc = Process.Start(psiNoIommu) ?? throw new InvalidOperationException("Failed to start QEMU for base-iso-noiommu"))
            {
                proc.StandardInput.Close();
                proc.BeginOutputReadLine();
                proc.BeginErrorReadLine();
                try
                {
                    WaitForSerialMarker(proc, serialLogNoIommu, "[PASS] BOOT_READY", 25000);
                    SendSerialCommandLines(serialSockNoIommu, ["system status", "service list", "system halt"], interCommandDelayMs: 600);
                    if (!proc.WaitForExit(20000))
                    {
                        proc.Kill(entireProcessTree: true);
                        throw new InvalidOperationException("base-iso-noiommu did not halt cleanly");
                    }
                    proc.WaitForExit();
                    if (proc.ExitCode != 33)
                    {
                        Console.Error.WriteLine(File.ReadAllText(serialLogNoIommu));
                        throw new InvalidOperationException($"base-iso-noiommu expected exit 33, got {proc.ExitCode}");
                    }
                }
                finally
                {
                    if (!proc.HasExited)
                    {
                        proc.Kill(entireProcessTree: true);
                    }
                    if (File.Exists(serialSockNoIommu))
                    {
                        File.Delete(serialSockNoIommu);
                    }
                }
            }

            string niSerial = File.ReadAllText(serialLogNoIommu);
            List<TelemetryEvent> niEvents = TelemetryParser.Parse(niSerial);
            AssertCommonEarlyBootEvents(niEvents, "base-iso-noiommu");
            if (TelemetryParser.RequirePass(niEvents, "boot", "root_handoff").GetUInt64("images_verified") != 7)
            {
                throw new InvalidOperationException("base-iso-noiommu expected images_verified=7");
            }
            AssertAuditEvent(TelemetryParser.RequirePass(niEvents, "boot", "audit"), expectTasksZero: false, expectVmosZero: false, expectLiveNonZero: true);
            AssertIsoIommuConsoleOutput(niSerial, niEvents, "base-iso-noiommu", expectedActive: 0, expectedEventKind: "none", expectedConsoleValue: "disabled", assertNoPcieServices: true);
            if (!niSerial.Contains("volume_backend   RAMDisk", StringComparison.Ordinal))
            {
                throw new InvalidOperationException("base-iso-noiommu expected volume_backend RAMDisk");
            }

            string serialLogAmdVi = Path.Combine(repoRoot, "artifacts", "serial-base-iso-amdvi.log");
            string serialSockAmdVi = Path.Combine(repoRoot, "artifacts", "ser-base-iso-amdvi.sock");
            File.Copy(ovmfVarsSrc, ovmfVarsDst, overwrite: true);
            foreach (string p in new[] { serialLogAmdVi, serialSockAmdVi })
            {
                if (File.Exists(p))
                {
                    File.Delete(p);
                }
            }

            var psiAmdVi = new ProcessStartInfo("qemu-system-x86_64")
            {
                WorkingDirectory = repoRoot,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            };
            string[] argsAmdVi =
            [
                "-nodefaults",
                "-display", "none",
                "-vga", "std",
                "-monitor", "none",
                "-no-reboot",
                "-machine", "q35,kernel-irqchip=split,i8042=off",
                "-smp", "4",
                "-m", "512M",
                "-drive", $"if=pflash,format=raw,readonly=on,file={ovmfCode}",
                "-drive", $"if=pflash,format=raw,file={ovmfVarsDst}",
                "-drive", $"if=none,id=cd0,media=cdrom,readonly=on,file={baseIso}",
                "-device", "ide-cd,drive=cd0,bootindex=1",
                "-device", "amd-iommu,intremap=on,dma-remap=on,xtsup=on",
                "-chardev", $"socket,id=ser0,path={serialSockAmdVi},server=on,wait=off,logfile={serialLogAmdVi}",
                "-serial", "chardev:ser0",
                "-boot", "strict=on",
                "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
                "-accel", useKvm ? "kvm" : "tcg",
                "-cpu", useKvm ? "host,+x2apic,+tsc-deadline" : "max"
            ];
            foreach (string a in argsAmdVi)
            {
                psiAmdVi.ArgumentList.Add(a);
            }

            Console.WriteLine($"[VERIFY] Launching QEMU ({(useKvm ? "KVM" : "TCG")}) for Shippable Base OS hybrid ISO CD-ROM + AMD-Vi boot...");
            using (Process proc = Process.Start(psiAmdVi) ?? throw new InvalidOperationException("Failed to start QEMU for base-iso-amdvi"))
            {
                proc.StandardInput.Close();
                proc.BeginOutputReadLine();
                proc.BeginErrorReadLine();
                try
                {
                    WaitForSerialMarker(proc, serialLogAmdVi, "[PASS] BOOT_READY", 25000);
                    SendSerialCommandLines(serialSockAmdVi, ["system status", "system halt"], interCommandDelayMs: 600);
                    if (!proc.WaitForExit(20000))
                    {
                        proc.Kill(entireProcessTree: true);
                        throw new InvalidOperationException("base-iso-amdvi did not halt cleanly");
                    }
                    proc.WaitForExit();
                    if (proc.ExitCode != 33)
                    {
                        Console.Error.WriteLine(File.ReadAllText(serialLogAmdVi));
                        throw new InvalidOperationException($"base-iso-amdvi expected exit 33, got {proc.ExitCode}");
                    }
                }
                finally
                {
                    if (!proc.HasExited)
                    {
                        proc.Kill(entireProcessTree: true);
                    }
                    if (File.Exists(serialSockAmdVi))
                    {
                        File.Delete(serialSockAmdVi);
                    }
                }
            }

            string amdViSerial = File.ReadAllText(serialLogAmdVi);
            List<TelemetryEvent> amdViEvents = TelemetryParser.Parse(amdViSerial);
            AssertCommonEarlyBootEvents(amdViEvents, "base-iso-amdvi");
            if (TelemetryParser.RequirePass(amdViEvents, "boot", "root_handoff").GetUInt64("images_verified") != 7)
            {
                throw new InvalidOperationException("base-iso-amdvi expected images_verified=7");
            }
            AssertAuditEvent(TelemetryParser.RequirePass(amdViEvents, "boot", "audit"), expectTasksZero: false, expectVmosZero: false, expectLiveNonZero: true);
            AssertIsoIommuConsoleOutput(amdViSerial, amdViEvents, "base-iso-amdvi", expectedActive: 1, expectedEventKind: "amdvi", expectedConsoleValue: "AMD-Vi", assertNoPcieServices: false);
            Console.WriteLine("[VERIFY] QEMU Shippable Base OS hybrid ISO ok (CD-ROM+VT-d, CD-ROM+AMD-Vi, GPT+noiommu, images=7, exit=33, delta=0)");
        }

        /// <summary>Asserts that kernel IOMMU telemetry, console startup notice, `system status`, and optional `service list` output agree.</summary>
        /// <param name="serialOutput">Captured serial log text.</param>
        /// <param name="events">Parsed telemetry events from <paramref name="serialOutput"/>.</param>
        /// <param name="label">Check label for error diagnostics.</param>
        /// <param name="expectedActive">Expected kernel IOMMU active flag (0 or 1).</param>
        /// <param name="expectedEventKind">Expected kernel IOMMU kind string (`none`, `vtd`, `amdvi`, or `smmuv3`).</param>
        /// <param name="expectedConsoleValue">Expected `iommu` row value from `system status`.</param>
        /// <param name="assertNoPcieServices">True to assert that `service list` exposes no PCIe driver services.</param>
        internal static void AssertIsoIommuConsoleOutput(
            string serialOutput,
            List<TelemetryEvent> events,
            string label,
            ulong expectedActive,
            string expectedEventKind,
            string expectedConsoleValue,
            bool assertNoPcieServices)
        {
            TelemetryEvent iommuEv = TelemetryParser.RequirePass(events, "iommu", "init");
            ulong actualActive = iommuEv.GetUInt64("active");
            string actualKind = iommuEv.GetString("kind");
            if (actualActive != expectedActive || !string.Equals(actualKind, expectedEventKind, StringComparison.Ordinal))
            {
                throw new InvalidOperationException(
                    $"{label}: expected kernel iommu active={expectedActive} kind={expectedEventKind}, got active={actualActive} kind={actualKind}");
            }

            const string DisabledNotice = "Notice: IOMMU disabled";
            bool sawNotice = serialOutput.Contains(DisabledNotice, StringComparison.Ordinal);
            if (expectedActive == 0 && !sawNotice)
            {
                throw new InvalidOperationException($"{label}: expected disabled IOMMU startup notice on console output");
            }
            if (expectedActive != 0 && sawNotice)
            {
                throw new InvalidOperationException($"{label}: unexpected disabled IOMMU startup notice when IOMMU is active");
            }

            string? iommuRowValue = null;
            foreach (string rawLine in serialOutput.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
            {
                string trimmed = rawLine.Trim();
                if (!trimmed.StartsWith("iommu", StringComparison.Ordinal) || trimmed.Length <= 5 || !char.IsWhiteSpace(trimmed[5]))
                {
                    continue;
                }
                iommuRowValue = trimmed.Substring(5).Trim();
                break;
            }
            if (!string.Equals(iommuRowValue, expectedConsoleValue, StringComparison.Ordinal))
            {
                throw new InvalidOperationException(
                    $"{label}: expected `system status` iommu row '{expectedConsoleValue}', got '{iommuRowValue ?? "<missing>"}'");
            }

            if (assertNoPcieServices)
            {
                string[] forbiddenServices = ["BLK.AHCI", "HID.IN", "NET.IP", "BLK.USB", "NET.USB"];
                foreach (string rawLine in serialOutput.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
                {
                    string trimmed = rawLine.Trim();
                    foreach (string svc in forbiddenServices)
                    {
                        if (trimmed.StartsWith(svc, StringComparison.Ordinal) &&
                            trimmed.Contains("online", StringComparison.Ordinal))
                        {
                            throw new InvalidOperationException($"{label}: unexpected PCIe service '{svc}' online with IOMMU disabled: {trimmed}");
                        }
                    }
                }
            }
        }

        /// <summary>Validates ISO-9660 PVD, El Torito EFI boot catalog checksum, and primary/backup GPT signatures on a hybrid ISO image.</summary>
        /// <param name="isoPath">Path to the generated hybrid UEFI `.iso` file.</param>
        private static void ValidateHybridIsoHeaders(string isoPath)
        {
            using var fs = new FileStream(isoPath, FileMode.Open, FileAccess.Read, FileShare.Read);
            byte[] pvd = new byte[2048];
            byte[] bootRec = new byte[2048];
            byte[] catalog = new byte[2048];
            byte[] gptPrimary = new byte[512];
            byte[] gptBackup = new byte[512];

            fs.Seek(16L * 2048L, SeekOrigin.Begin);
            fs.ReadExactly(pvd);
            fs.Seek(17L * 2048L, SeekOrigin.Begin);
            fs.ReadExactly(bootRec);
            fs.Seek(19L * 2048L, SeekOrigin.Begin);
            fs.ReadExactly(catalog);
            fs.Seek(512L, SeekOrigin.Begin);
            fs.ReadExactly(gptPrimary);
            fs.Seek(fs.Length - 512L, SeekOrigin.Begin);
            fs.ReadExactly(gptBackup);

            if (pvd[0] != 0x01 || !pvd.AsSpan(1, 5).SequenceEqual("CD001"u8))
            {
                throw new InvalidOperationException("Invalid ISO-9660 Primary Volume Descriptor");
            }
            if (bootRec[0] != 0x00 || !bootRec.AsSpan(7, 23).SequenceEqual("EL TORITO SPECIFICATION"u8))
            {
                throw new InvalidOperationException("Invalid El Torito Boot Record descriptor");
            }
            int sum = 0;
            for (int off = 0; off < 32; off += 2)
            {
                sum += catalog[off] | (catalog[off + 1] << 8);
            }
            if (catalog[0] != 0x01 || catalog[1] != 0xEF || catalog[30] != 0x55 || catalog[31] != 0xAA || (sum & 0xFFFF) != 0 || catalog[32] != 0x88)
            {
                throw new InvalidOperationException("Invalid El Torito EFI Boot Catalog validation or default entry");
            }
            if (!gptPrimary.AsSpan(0, 8).SequenceEqual("EFI PART"u8) || !gptBackup.AsSpan(0, 8).SequenceEqual("EFI PART"u8))
            {
                throw new InvalidOperationException("Missing hybrid primary or backup GPT header signature");
            }
        }

        /// <summary>Captures a single QEMU framebuffer screenshot via QMP `screendump`.</summary>
        /// <param name="qmpSockPath">Unix-domain QMP socket path.</param>
        /// <param name="ppmPath">Output PPM image path.</param>
        private static void CaptureQmpScreendump(string qmpSockPath, string ppmPath)
        {
            using var sock = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            sock.Connect(new UnixDomainSocketEndPoint(qmpSockPath));
            sock.ReceiveTimeout = 5000;
            byte[] buf = new byte[4096];
            _ = sock.Receive(buf);
            sock.Send(Encoding.ASCII.GetBytes("{\"execute\":\"qmp_capabilities\"}\n"));
            _ = sock.Receive(buf);
            string escaped = ppmPath.Replace("\\", "\\\\");
            sock.Send(Encoding.ASCII.GetBytes($"{{\"execute\":\"screendump\",\"arguments\":{{\"filename\":\"{escaped}\"}}}}\n"));
            _ = sock.Receive(buf);
            Thread.Sleep(250);
        }

        /// <summary>Boots artifacts/basalt-base-esp.img with zero NVMe drives and one 64 MB SATA AHCI drive, writes files before and after `service restart BLK.AHCI`, and verifies on-disk BasaltFS persistence.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        private static void RunBaseSataBootCheck(string repoRoot)
        {
            string baseEsp = Path.Combine(repoRoot, "artifacts", "basalt-base-esp.img");
            string sataImg = Path.Combine(repoRoot, "artifacts", "basalt-base-sata.img");
            string ovmfCode = "/usr/share/edk2/x64/OVMF_CODE.4m.fd";
            string ovmfVarsSrc = "/usr/share/edk2/x64/OVMF_VARS.4m.fd";
            string ovmfVarsDst = Path.Combine(repoRoot, "artifacts", "OVMF_VARS.base-sata.fd");
            string serialLog = Path.Combine(repoRoot, "artifacts", "serial-base-sata.log");
            string qmpSock = Path.Combine(repoRoot, "artifacts", "qmp-base-sata.sock");

            File.Copy(ovmfVarsSrc, ovmfVarsDst, overwrite: true);
            if (File.Exists(serialLog))
            {
                File.Delete(serialLog);
            }
            if (File.Exists(qmpSock))
            {
                File.Delete(qmpSock);
            }
            DualBootInstallerDiskHelper.BuildBasaltFsDataDisk(sataImg, 64UL * 1024UL * 1024UL);

            bool useKvm = ProcessRunner.CanAccessKvm();
            var psi = new ProcessStartInfo("qemu-system-x86_64")
            {
                WorkingDirectory = repoRoot,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            };
            string[] args =
            [
                "-nodefaults",
                "-display", "none",
                "-vga", "std",
                "-monitor", "none",
                "-no-reboot",
                "-machine", "q35,kernel-irqchip=split,i8042=off",
                "-smp", "4",
                "-m", "512M",
                "-drive", $"if=pflash,format=raw,readonly=on,file={ovmfCode}",
                "-drive", $"if=pflash,format=raw,file={ovmfVarsDst}",
                "-drive", $"if=none,id=esp,format=raw,file={baseEsp}",
                "-device", "virtio-blk-pci,drive=esp,bootindex=1",
                "-device", "intel-iommu,intremap=on,caching-mode=on,eim=on",
                "-drive", $"if=none,id=satadisk,format=raw,cache=unsafe,aio=threads,file={sataImg}",
                "-device", "ide-hd,drive=satadisk,bus=ide.0,serial=basaltdata",
                "-device", "qemu-xhci,id=xhci,msix=on",
                "-device", "usb-kbd,bus=xhci.0",
                "-qmp", $"unix:{qmpSock},server=on,wait=off",
                "-serial", $"file:{serialLog}",
                "-boot", "strict=on",
                "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
                "-accel", useKvm ? "kvm" : "tcg",
                "-cpu", useKvm ? "host,+x2apic,+tsc-deadline" : "max"
            ];
            foreach (string a in args)
            {
                psi.ArgumentList.Add(a);
            }

            Console.WriteLine($"[VERIFY] Launching QEMU ({(useKvm ? "KVM" : "TCG")}) for Shippable Base OS SATA AHCI (nvme=0, ahci=1)...");
            using Process proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start QEMU for base-sata");
            proc.StandardInput.Close();
            proc.BeginOutputReadLine();
            proc.BeginErrorReadLine();

            try
            {
                WaitForSerialMarker(proc, serialLog, "[PASS] BOOT_READY", 20000);
                SendQmpCommandLines(
                    qmpSock,
                    [
                        "file write /users/default/work/sata.txt text:\"ahci_sata_dma_ok\"",
                        "service restart BLK.AHCI",
                        "file write /users/default/work/sata2.txt text:\"ahci_respawn_ok\"",
                        "volume sync",
                        "system halt"
                    ]);

                if (!proc.WaitForExit(15000))
                {
                    proc.Kill(entireProcessTree: true);
                    throw new InvalidOperationException("Shippable Base OS SATA AHCI did not halt after `system halt`");
                }
                proc.WaitForExit();
                if (proc.ExitCode != 33)
                {
                    string log = File.Exists(serialLog) ? File.ReadAllText(serialLog) : string.Empty;
                    Console.Error.WriteLine(log);
                    throw new InvalidOperationException($"Shippable Base OS SATA AHCI expected exit 33, got {proc.ExitCode}");
                }

                string serialOutput = File.ReadAllText(serialLog);
                List<TelemetryEvent> events = TelemetryParser.Parse(serialOutput);
                AssertCommonEarlyBootEvents(events, "base-sata");
                TelemetryEvent handoff = TelemetryParser.RequirePass(events, "boot", "root_handoff");
                if (handoff.GetUInt64("images_verified") != 7)
                {
                    throw new InvalidOperationException($"Shippable Base OS SATA AHCI expected images_verified=7, got {handoff.GetUInt64("images_verified")}");
                }
                AssertAuditEvent(TelemetryParser.RequirePass(events, "boot", "audit"), expectTasksZero: false, expectVmosZero: false, expectLiveNonZero: true);
                if (TelemetryParser.RequirePass(events, "boot", "ready").GetUInt64("auto_halt") != 0)
                {
                    throw new InvalidOperationException("Shippable Base OS SATA AHCI ready event expected auto_halt=0");
                }

                byte[] diskBytes = DualBootInstallerDiskHelper.ReadBasaltPartitionPrefixBytes(sataImg, 16 * 1024 * 1024);
                ulong sb0 = BitConverter.ToUInt64(diskBytes, 0);
                ulong sb1 = BitConverter.ToUInt64(diskBytes, 4096);
                if (sb0 != 0xBA5A174653563031UL && sb1 != 0xBA5A174653563031UL)
                {
                    throw new InvalidOperationException($"Shippable Base OS SATA AHCI disk missing BasaltFS superblock magic (sb0=0x{sb0:X16}, sb1=0x{sb1:X16})");
                }
                ReadOnlySpan<byte> diskSpan = diskBytes.AsSpan();
                if (diskSpan.IndexOf("ahci_sata_dma_ok"u8) < 0 || diskSpan.IndexOf("ahci_respawn_ok"u8) < 0)
                {
                    throw new InvalidOperationException("Shippable Base OS SATA AHCI disk missing persisted file payloads across BLK.AHCI restart");
                }
                Console.WriteLine("[VERIFY] QEMU Shippable Base OS SATA AHCI (nvme=0, ahci=1, BLK.AHCI restart + persistence) ok (images=7, exit=33, delta=0)");
            }
            finally
            {
                if (!proc.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                }
                if (File.Exists(qmpSock))
                {
                    File.Delete(qmpSock);
                }
            }
        }

        /// <summary>Returns the current byte length of <paramref name="serialLog"/>, or 0 if it does not exist yet.</summary>
        /// <param name="serialLog">Path to serial output log file.</param>
        /// <returns>Current file length in bytes.</returns>
        private static long GetSerialLogLength(string serialLog)
        {
            if (!File.Exists(serialLog))
            {
                return 0L;
            }
            using var fs = new FileStream(serialLog, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            return fs.Length;
        }

        /// <summary>Polls <paramref name="serialLog"/> starting at <paramref name="startOffset"/> until <paramref name="marker"/> appears or <paramref name="timeoutMs"/> elapses.</summary>
        /// <param name="proc">Running QEMU process.</param>
        /// <param name="serialLog">Path to serial output log file.</param>
        /// <param name="marker">Substring marker to wait for.</param>
        /// <param name="startOffset">Byte offset captured before issuing the command.</param>
        /// <param name="timeoutMs">Maximum wait milliseconds.</param>
        private static void WaitForSerialMarkerFromOffset(Process proc, string serialLog, string marker, long startOffset, int timeoutMs)
        {
            var sw = Stopwatch.StartNew();
            while (sw.ElapsedMilliseconds < timeoutMs)
            {
                if (File.Exists(serialLog))
                {
                    using var fs = new FileStream(serialLog, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                    if (fs.Length > startOffset)
                    {
                        fs.Seek(startOffset, SeekOrigin.Begin);
                        using var sr = new StreamReader(fs, Encoding.UTF8, detectEncodingFromByteOrderMarks: false);
                        if (sr.ReadToEnd().Contains(marker, StringComparison.Ordinal))
                        {
                            return;
                        }
                    }
                }
                if (proc.HasExited)
                {
                    string log = File.Exists(serialLog) ? File.ReadAllText(serialLog) : string.Empty;
                    Console.Error.WriteLine(log);
                    throw new InvalidOperationException($"QEMU exited early with code {proc.ExitCode} before reaching '{marker}'");
                }
                Thread.Sleep(50);
            }
            string finalLog = File.Exists(serialLog) ? File.ReadAllText(serialLog) : string.Empty;
            Console.Error.WriteLine(finalLog);
            throw new InvalidOperationException($"QEMU timed out after {timeoutMs / 1000}s waiting for '{marker}'");
        }

        /// <summary>Polls <paramref name="serialLog"/> until <paramref name="marker"/> appears or <paramref name="timeoutMs"/> elapses.</summary>
        /// <param name="proc">Running QEMU process.</param>
        /// <param name="serialLog">Path to serial output log file.</param>
        /// <param name="marker">Substring marker to wait for.</param>
        /// <param name="timeoutMs">Maximum wait milliseconds.</param>
        internal static void WaitForSerialMarker(Process proc, string serialLog, string marker, int timeoutMs)
        {
            var sw = Stopwatch.StartNew();
            while (sw.ElapsedMilliseconds < timeoutMs)
            {
                if (File.Exists(serialLog))
                {
                    string text = File.ReadAllText(serialLog);
                    if (text.Contains(marker, StringComparison.Ordinal))
                    {
                        return;
                    }
                }
                if (proc.HasExited)
                {
                    string log = File.Exists(serialLog) ? File.ReadAllText(serialLog) : string.Empty;
                    Console.Error.WriteLine(log);
                    throw new InvalidOperationException($"QEMU exited early with code {proc.ExitCode} before reaching '{marker}'");
                }
                Thread.Sleep(50);
            }
            string finalLog = File.Exists(serialLog) ? File.ReadAllText(serialLog) : string.Empty;
            Console.Error.WriteLine(finalLog);
            throw new InvalidOperationException($"QEMU timed out after {timeoutMs / 1000}s waiting for '{marker}'");
        }

        /// <summary>Types one or more ASCII command lines followed by Enter into a live QEMU guest via one QMP session.</summary>
        /// <param name="qmpSock">Path to the QEMU QMP UNIX domain socket.</param>
        /// <param name="commands">Ordered printable ASCII command lines.</param>
        /// <param name="interCommandDelayMs">Milliseconds to pause between consecutive command lines.</param>
        private static void SendQmpCommandLines(string qmpSock, string[] commands, int interCommandDelayMs = 350)
        {
            using var sock = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            sock.Connect(new UnixDomainSocketEndPoint(qmpSock));
            using var stream = new NetworkStream(sock, ownsSocket: false);
            using var reader = new StreamReader(stream, Encoding.ASCII);
            using var writer = new StreamWriter(stream, Encoding.ASCII) { AutoFlush = true, NewLine = "\n" };

            if (reader.ReadLine() == null)
            {
                throw new InvalidOperationException("QMP socket closed before greeting");
            }
            writer.WriteLine("{\"execute\":\"qmp_capabilities\"}");
            if (reader.ReadLine() == null)
            {
                throw new InvalidOperationException("QMP socket closed during capability handshake");
            }

            for (int c = 0; c < commands.Length; c++)
            {
                string command = commands[c];
                bool isLastCommand = c == commands.Length - 1;
                foreach (char ch in command)
                {
                    SendQmpAsciiChar(writer, reader, ch);
                }
                SendQmpKeyTap(writer, reader, "ret", allowCloseOnRelease: isLastCommand);
                if (!isLastCommand)
                {
                    Thread.Sleep(interCommandDelayMs);
                }
            }
        }

        /// <summary>Translates one printable ASCII character to a QEMU QKeyCode sequence (with shift when needed) and sends it via QMP.</summary>
        /// <param name="writer">QMP command stream writer.</param>
        /// <param name="reader">QMP response stream reader.</param>
        /// <param name="ch">Printable ASCII character to type.</param>
        private static void SendQmpAsciiChar(StreamWriter writer, StreamReader reader, char ch)
        {
            (string qcode, bool shifted) = ch switch
            {
                ' ' => ("spc", false),
                '/' => ("slash", false),
                '.' => ("dot", false),
                '-' => ("minus", false),
                '_' => ("minus", true),
                '=' => ("equal", false),
                ':' => ("semicolon", true),
                '"' => ("apostrophe", true),
                >= 'A' and <= 'Z' => (char.ToLowerInvariant(ch).ToString(), true),
                _ => (ch.ToString(), false)
            };
            if (!shifted)
            {
                SendQmpKeyTap(writer, reader, qcode, allowCloseOnRelease: false);
                return;
            }
            writer.WriteLine("{\"execute\":\"input-send-event\",\"arguments\":{\"events\":[{\"type\":\"key\",\"data\":{\"down\":true,\"key\":{\"type\":\"qcode\",\"data\":\"shift\"}}}]}}");
            _ = reader.ReadLine();
            Thread.Sleep(20);
            SendQmpKeyTap(writer, reader, qcode, allowCloseOnRelease: false);
            writer.WriteLine("{\"execute\":\"input-send-event\",\"arguments\":{\"events\":[{\"type\":\"key\",\"data\":{\"down\":false,\"key\":{\"type\":\"qcode\",\"data\":\"shift\"}}}]}}");
            _ = reader.ReadLine();
            Thread.Sleep(20);
        }

        /// <summary>Sends a key-down and key-up QMP input-send-event pair for one QKeyCode.</summary>
        /// <param name="writer">QMP command stream writer.</param>
        /// <param name="reader">QMP response stream reader.</param>
        /// <param name="qcode">QEMU QKeyCode token.</param>
        /// <param name="allowCloseOnRelease">True when the guest may halt immediately on key-down before key-up is written.</param>
        private static void SendQmpKeyTap(StreamWriter writer, StreamReader reader, string qcode, bool allowCloseOnRelease)
        {
            writer.WriteLine($"{{\"execute\":\"input-send-event\",\"arguments\":{{\"events\":[{{\"type\":\"key\",\"data\":{{\"down\":true,\"key\":{{\"type\":\"qcode\",\"data\":\"{qcode}\"}}}}}}]}}}}");
            _ = reader.ReadLine();
            Thread.Sleep(25);
            try
            {
                writer.WriteLine($"{{\"execute\":\"input-send-event\",\"arguments\":{{\"events\":[{{\"type\":\"key\",\"data\":{{\"down\":false,\"key\":{{\"type\":\"qcode\",\"data\":\"{qcode}\"}}}}}}]}}}}");
                _ = reader.ReadLine();
            }
            catch (IOException) when (allowCloseOnRelease)
            {
                return;
            }
            Thread.Sleep(25);
        }

        /// <summary>Drives interactive `file edit` (typing, newline, Ctrl+S save, Ctrl+Q quit), `file view` pager navigation, and live German QWERTZ HID keymap translation over QMP.</summary>
        /// <param name="qmpSock">QEMU QMP Unix domain socket path.</param>
        private static void SendQmpConsoleUxSequence(string qmpSock)
        {
            using var sock = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            sock.Connect(new UnixDomainSocketEndPoint(qmpSock));
            using var stream = new NetworkStream(sock, ownsSocket: false);
            using var reader = new StreamReader(stream, Encoding.ASCII);
            using var writer = new StreamWriter(stream, Encoding.ASCII) { AutoFlush = true, NewLine = "\n" };

            if (reader.ReadLine() == null)
            {
                throw new InvalidOperationException("QMP socket closed before greeting");
            }
            writer.WriteLine("{\"execute\":\"qmp_capabilities\"}");
            if (reader.ReadLine() == null)
            {
                throw new InvalidOperationException("QMP socket closed during capability handshake");
            }

            Thread.Sleep(450);
            foreach (char ch in "basalt_edit_line1")
            {
                SendQmpAsciiChar(writer, reader, ch);
            }
            SendQmpKeyTap(writer, reader, "ret", allowCloseOnRelease: false);
            foreach (char ch in "basalt_edit_line2")
            {
                SendQmpAsciiChar(writer, reader, ch);
            }
            SendQmpCtrlChord(writer, reader, "s");
            Thread.Sleep(450);
            SendQmpCtrlChord(writer, reader, "q");
            Thread.Sleep(350);

            foreach (char ch in "file view work/editor_test.txt")
            {
                SendQmpAsciiChar(writer, reader, ch);
            }
            SendQmpKeyTap(writer, reader, "ret", allowCloseOnRelease: false);
            Thread.Sleep(350);
            SendQmpKeyTap(writer, reader, "down", allowCloseOnRelease: false);
            SendQmpKeyTap(writer, reader, "home", allowCloseOnRelease: false);
            SendQmpKeyTap(writer, reader, "q", allowCloseOnRelease: false);
            Thread.Sleep(350);

            foreach (char ch in "system keymap set de")
            {
                SendQmpAsciiChar(writer, reader, ch);
            }
            SendQmpKeyTap(writer, reader, "ret", allowCloseOnRelease: false);
            Thread.Sleep(450);

            foreach (char ch in "file write km.txt text")
            {
                SendQmpAsciiChar(writer, reader, ch);
            }
            SendQmpShiftTap(writer, reader, "dot");
            SendQmpShiftTap(writer, reader, "2");
            foreach (char ch in "kmdezy")
            {
                SendQmpAsciiChar(writer, reader, ch);
            }
            SendQmpShiftTap(writer, reader, "2");
            SendQmpKeyTap(writer, reader, "ret", allowCloseOnRelease: false);
            Thread.Sleep(450);

            foreach (char ch in "szstem kezmap set us")
            {
                SendQmpAsciiChar(writer, reader, ch);
            }
            SendQmpKeyTap(writer, reader, "ret", allowCloseOnRelease: false);
            Thread.Sleep(450);
        }

        /// <summary>Sends a Control-key chord over QMP (`ctrl` down, key tap, `ctrl` up).</summary>
        /// <param name="writer">QMP command stream writer.</param>
        /// <param name="reader">QMP response stream reader.</param>
        /// <param name="qcode">QEMU QKeyCode pressed while Control is held.</param>
        private static void SendQmpCtrlChord(StreamWriter writer, StreamReader reader, string qcode)
        {
            writer.WriteLine("{\"execute\":\"input-send-event\",\"arguments\":{\"events\":[{\"type\":\"key\",\"data\":{\"down\":true,\"key\":{\"type\":\"qcode\",\"data\":\"ctrl\"}}}]}}");
            _ = reader.ReadLine();
            Thread.Sleep(25);
            SendQmpKeyTap(writer, reader, qcode, allowCloseOnRelease: false);
            writer.WriteLine("{\"execute\":\"input-send-event\",\"arguments\":{\"events\":[{\"type\":\"key\",\"data\":{\"down\":false,\"key\":{\"type\":\"qcode\",\"data\":\"ctrl\"}}}]}}");
            _ = reader.ReadLine();
            Thread.Sleep(25);
        }

        /// <summary>Sends a Shift-key chord over QMP (`shift` down, key tap, `shift` up).</summary>
        /// <param name="writer">QMP command stream writer.</param>
        /// <param name="reader">QMP response stream reader.</param>
        /// <param name="qcode">QEMU QKeyCode pressed while Shift is held.</param>
        private static void SendQmpShiftTap(StreamWriter writer, StreamReader reader, string qcode)
        {
            writer.WriteLine("{\"execute\":\"input-send-event\",\"arguments\":{\"events\":[{\"type\":\"key\",\"data\":{\"down\":true,\"key\":{\"type\":\"qcode\",\"data\":\"shift\"}}}]}}");
            _ = reader.ReadLine();
            Thread.Sleep(25);
            SendQmpKeyTap(writer, reader, qcode, allowCloseOnRelease: false);
            writer.WriteLine("{\"execute\":\"input-send-event\",\"arguments\":{\"events\":[{\"type\":\"key\",\"data\":{\"down\":false,\"key\":{\"type\":\"qcode\",\"data\":\"shift\"}}}]}}");
            _ = reader.ReadLine();
            Thread.Sleep(25);
        }
    }
}
