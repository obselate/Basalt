using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace Basalt.Verify
{
    /// <summary>Runs live headless qemu-system-aarch64 verification against BOOTAA64.EFI across kernel check modes, SMMUv3 DMA isolation, and ARM64 Shippable Base OS.</summary>
    internal static class QemuArm64CheckRunner
    {
        /// <summary>Higher-half Ring-0 direct map base verified on PC, SP, and TPIDR_EL1.</summary>
        private const ulong HigherHalfBase = 0xFFFF_8000_0000_0000UL;

        /// <summary>Packed 8-byte ASCII image tag for KERNCHK.EXE.</summary>
        private const ulong ImageTagKernChk = 0x004B_4843_4E52_454BUL;

        /// <summary>Packed 8-byte ASCII image tag for SUPERVISOR.EXE.</summary>
        private const ulong ImageTagSupervisor = 0x5349_5652_4550_5553UL;

        /// <summary>Expected serial exit banner emitted by ArchHalArm64 before PSCI SYSTEM_OFF on clean pass.</summary>
        private const string PassExitMarker = "[BASALT-EXIT] code=0x0000000000000010";

        /// <summary>Executes the full live ARM64 QEMU verification suite when qemu-system-aarch64 and edk2-aarch64 are available on the host.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="imageBuilderDll">Compiled Basalt.ImageBuilder.dll path.</param>
        /// <param name="bootArm64Efi">Immutable BOOTAA64.EFI path.</param>
        /// <param name="expectedSeed">Expected 64-bit deterministic seed reported by boot/config.</param>
        /// <param name="seedHex">Hexadecimal 64-bit seed string.</param>
        /// <param name="explicitArm64Mode">True when arm64-checks was explicitly requested and missing QEMU must fail.</param>
        internal static void RunAll(
            string repoRoot,
            string imageBuilderDll,
            string bootArm64Efi,
            ulong expectedSeed,
            string seedHex,
            bool explicitArm64Mode)
        {
            if (!TryLocateArm64QemuAndFirmware(out string qemuPath, out string firmwarePath, out bool isPflashRaw))
            {
                if (explicitArm64Mode)
                {
                    throw new InvalidOperationException("ARM64 verification requested, but qemu-system-aarch64 or edk2-aarch64 firmware was not found on host");
                }
                Console.WriteLine("[VERIFY] Skipping live ARM64 QEMU checks (qemu-system-aarch64 or edk2-aarch64 not installed on host)");
                return;
            }

            string expectedSha256 = ProcessRunner.ComputeSha256(bootArm64Efi);

            string[] checkModes =
            [
                "early-boot",
                "memory-caps",
                "smp-preempt",
                "ipc-supervisor",
                "pico-isolation",
                "iommu-dma",
                "abi-chaos",
                "quota-fairness",
                "adversarial-r0"
            ];

            foreach (string mode in checkModes)
            {
                RunKernelCheckMode(repoRoot, imageBuilderDll, bootArm64Efi, expectedSha256, qemuPath, firmwarePath, isPflashRaw, mode, expectedSeed, seedHex);
            }

            RunArm64ShippableBaseChecks(repoRoot, imageBuilderDll, bootArm64Efi, expectedSha256, qemuPath, firmwarePath, isPflashRaw);

            if (!string.Equals(ProcessRunner.ComputeSha256(bootArm64Efi), expectedSha256, StringComparison.Ordinal))
            {
                throw new InvalidOperationException("BOOTAA64.EFI digest changed across multi-mode ARM64 QEMU runs");
            }
            Console.WriteLine($"[VERIFY] ARM64 live QEMU suite passed all modes (boot={expectedSha256.Substring(0, 12)})");
        }

        /// <summary>Boots a staged ARM64 release ISO as read-only optical CD-ROM behind SMMUv3 and asserts strict 7-SIP boot auth and matching version/commit output.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="isoPath">Staged release ARM64 ISO path.</param>
        /// <param name="expectedVersion">Expected OS version string.</param>
        /// <param name="expectedCommit">Expected 12-hex commit identifier.</param>
        internal static void RunReleaseIsoBootCheck(string repoRoot, string isoPath, string expectedVersion, string expectedCommit)
        {
            if (!TryLocateArm64QemuAndFirmware(out string qemuPath, out string firmwarePath, out bool isPflashRaw))
            {
                throw new InvalidOperationException("ARM64 release-iso check requires qemu-system-aarch64 and edk2-aarch64 firmware on host");
            }
            string tmpDir = Path.Combine(Path.GetTempPath(), "basalt-arm64-reliso-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tmpDir);
            try
            {
                string serialLog = Path.Combine(tmpDir, "serial-arm64-release-iso.log");
                string serialSock = Path.Combine(tmpDir, "ser-arm64-release-iso.sock");
                var args = new List<string>
                {
                    "-nodefaults", "-display", "none", "-monitor", "none", "-no-reboot",
                    "-machine", "virt,gic-version=3,its=on,iommu=smmuv3",
                    "-cpu", "max", "-smp", "4", "-m", "512M"
                };
                if (isPflashRaw)
                {
                    args.AddRange(["-drive", $"if=pflash,format=raw,readonly=on,file={firmwarePath}"]);
                }
                else
                {
                    args.AddRange(["-bios", firmwarePath]);
                }
                args.AddRange([
                    "-device", "virtio-scsi-pci,id=scsi0",
                    "-drive", $"if=none,id=cd0,media=cdrom,readonly=on,file={isoPath}",
                    "-device", "scsi-cd,bus=scsi0.0,drive=cd0,bootindex=1",
                    "-chardev", $"socket,id=ser0,path={serialSock},server=on,wait=off,logfile={serialLog}",
                    "-serial", "chardev:ser0"
                ]);
                Console.WriteLine($"[VERIFY] Booting release ARM64 ISO {Path.GetFileName(isoPath)}...");
                using Process proc = StartQemu(qemuPath, args, repoRoot);
                try
                {
                    WaitForSerialMarker(proc, serialLog, "[PASS] BOOT_READY", 150000);
                    QemuCheckRunner.SendSerialCommandLines(serialSock, ["system version", "system halt"], interCommandDelayMs: 1200);
                    if (!proc.WaitForExit(60000))
                    {
                        proc.Kill(entireProcessTree: true);
                        throw new InvalidOperationException("Release ARM64 ISO did not halt cleanly after `system halt`");
                    }
                    proc.WaitForExit();
                    string serialOut = File.ReadAllText(serialLog);
                    if (proc.ExitCode != 0 || !serialOut.Contains(PassExitMarker, StringComparison.Ordinal))
                    {
                        Console.Error.WriteLine(serialOut);
                        throw new InvalidOperationException($"Release ARM64 ISO expected exit 0 and pass banner, got exit={proc.ExitCode}");
                    }
                    ReleaseIsoCheckRunner.AssertStrictReleaseBootLog(serialOut, "release-arm64-iso", expectedVersion, expectedCommit);
                }
                finally
                {
                    if (!proc.HasExited)
                    {
                        proc.Kill(entireProcessTree: true);
                    }
                }
                Console.WriteLine($"[VERIFY] Release ARM64 ISO ok (version={expectedVersion}, commit={expectedCommit})");
            }
            finally
            {
                if (Directory.Exists(tmpDir))
                {
                    Directory.Delete(tmpDir, recursive: true);
                }
            }
        }

        /// <summary>Verifies live ARM64 upgrade from a published prior release ISO to the staged OTA bundle, downgrade refusal, and `BASALT.PREV` fallback running prior services under the new kernel.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="prevArm64Iso">Published prior release ARM64 ISO path.</param>
        /// <param name="prevVersion">Prior semantic version string.</param>
        /// <param name="newVersion">Target semantic version string.</param>
        /// <param name="newCommit">Expected 12-hex short commit string for <paramref name="newVersion"/>.</param>
        /// <param name="newStamp">Expected monotonic OTA timestamp for <paramref name="newVersion"/>.</param>
        internal static void RunReleaseUpgradeCheck(
            string repoRoot,
            string prevArm64Iso,
            string prevVersion,
            string newVersion,
            string newCommit,
            ulong newStamp)
        {
            if (!TryLocateArm64QemuAndFirmware(out string qemuPath, out string firmwarePath, out bool isPflashRaw))
            {
                throw new InvalidOperationException("ARM64 release upgrade check requires qemu-system-aarch64 and edk2-aarch64 firmware on host");
            }

            string tmpDir = Path.Combine(Path.GetTempPath(), "basalt-arm64-upgrade-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tmpDir);
            try
            {
                string nvmeImg = Path.Combine(tmpDir, "upgrade-arm64-nvme.img");
                string testCaImg = Path.Combine(tmpDir, "test-ca-upgrade-arm64.img");
                using (var fs = new FileStream(nvmeImg, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    fs.SetLength(256L * 1024L * 1024L);
                }
                DualBootInstallerDiskHelper.BuildTestCaDisk(testCaImg, Tls13TestServer.TrustedRootCertDer);

                Console.WriteLine($"[VERIFY] ARM64 upgrade Boot 1: installing v{prevVersion} ISO onto blank NVMe...");
                string log1 = RunOneArm64UpgradeBoot(
                    repoRoot,
                    qemuPath,
                    firmwarePath,
                    isPflashRaw,
                    nvmeImg,
                    isoPath: prevArm64Iso,
                    testCaImg: null,
                    netHarness: null,
                    Path.Combine(tmpDir, "serial-up-arm64-b1.log"),
                    Path.Combine(tmpDir, "ser-up-arm64-b1.sock"),
                    ["install run"],
                    delayMs: 5000,
                    expectedHttpsResponses: 0,
                    postWaitMs: 6000);
                if (!log1.Contains("installed", StringComparison.Ordinal))
                {
                    Console.Error.WriteLine(log1);
                    throw new InvalidOperationException($"ARM64 upgrade Boot 1 failed to install v{prevVersion}");
                }
                if (!DualBootInstallerDiskHelper.TryFindEspStartLba(nvmeImg, out ulong espLba))
                {
                    throw new InvalidOperationException("ARM64 upgrade Boot 1 NVMe missing GPT ESP");
                }

                Console.WriteLine($"[VERIFY] ARM64 upgrade Boot 2: staging v{newVersion} OTA bundle from live v{prevVersion}...");
                using (var netHarness = new QemuIoPeerHarness(repoRoot, enableHidQmp: false))
                {
                    _ = RunOneArm64UpgradeBoot(
                        repoRoot,
                        qemuPath,
                        firmwarePath,
                        isPflashRaw,
                        nvmeImg,
                        isoPath: null,
                        testCaImg: testCaImg,
                        netHarness: netHarness,
                        Path.Combine(tmpDir, "serial-up-arm64-b2.log"),
                        Path.Combine(tmpDir, "ser-up-arm64-b2.sock"),
                        [
                            "volume mount testca backend:ahci fstype:fat32 ro:true",
                            "file copy /volumes/testca/TESTCA.DER to:/system/keys/ca-bundle.der",
                            "volume sync",
                            "net dhcp",
                            "install update https://pkg.basalt.os/v1/ota-arm64.bpkg target:nvme"
                        ],
                        delayMs: 4000,
                        expectedHttpsResponses: 1,
                        postWaitMs: 8000);
                }
                DualBootInstallerDiskHelper.ReadEspSlotState(nvmeImg, espLba, out uint st2, out _, out uint att2, out ulong pend2, out _);
                string nextVer = DualBootInstallerDiskHelper.ReadEspBootCfgVersion(nvmeImg, espLba, "EFI/BASALT.NEXT/BOOT.CFG");
                if (st2 != 1u || att2 != 1u || pend2 != newStamp || nextVer != newVersion)
                {
                    throw new InvalidOperationException($"ARM64 upgrade Boot 2 expected TrialPending v{newVersion} stamp={newStamp}, got state={st2} att={att2} pend={pend2} ver={nextVer}");
                }

                Console.WriteLine($"[VERIFY] ARM64 upgrade Boot 3: booting v{newVersion} trial slot and verifying auto-promotion...");
                string log3 = RunOneArm64UpgradeBoot(
                    repoRoot,
                    qemuPath,
                    firmwarePath,
                    isPflashRaw,
                    nvmeImg,
                    isoPath: null,
                    testCaImg: null,
                    netHarness: null,
                    Path.Combine(tmpDir, "serial-up-arm64-b3.log"),
                    Path.Combine(tmpDir, "ser-up-arm64-b3.sock"),
                    ["system version"],
                    delayMs: 2000,
                    expectedHttpsResponses: 0,
                    postWaitMs: 6000);
                ReleaseIsoCheckRunner.AssertStrictReleaseBootLog(log3, "upgrade-arm64-trial", newVersion, newCommit);
                TelemetryEvent auth3 = TelemetryParser.RequirePass(TelemetryParser.Parse(log3), "early_boot", "boot_set_auth");
                if (auth3.GetUInt64("slot") != 2)
                {
                    throw new InvalidOperationException($"ARM64 upgrade Boot 3 expected slot=2, got {auth3.GetUInt64("slot")}");
                }
                DualBootInstallerDiskHelper.ReadEspSlotState(nvmeImg, espLba, out uint st3, out _, out _, out ulong pend3, out ulong conf3);
                string actVer3 = DualBootInstallerDiskHelper.ReadEspBootCfgVersion(nvmeImg, espLba, "EFI/BASALT/BOOT.CFG");
                string prevVer3 = DualBootInstallerDiskHelper.ReadEspBootCfgVersion(nvmeImg, espLba, "EFI/BASALT.PREV/BOOT.CFG");
                if (st3 != 0u || pend3 != 0UL || conf3 != newStamp || actVer3 != newVersion || prevVer3 != prevVersion)
                {
                    throw new InvalidOperationException($"ARM64 upgrade Boot 3 promotion mismatch: state={st3} pend={pend3} conf={conf3} act={actVer3} prev={prevVer3}");
                }

                Console.WriteLine($"[VERIFY] ARM64 upgrade Boot 4: verifying v{newVersion} refuses real v{prevVersion} OTA downgrade...");
                using (var netHarness = new QemuIoPeerHarness(repoRoot, enableHidQmp: false))
                {
                    string log4 = RunOneArm64UpgradeBoot(
                        repoRoot,
                        qemuPath,
                        firmwarePath,
                        isPflashRaw,
                        nvmeImg,
                        isoPath: null,
                        testCaImg: null,
                        netHarness: netHarness,
                        Path.Combine(tmpDir, "serial-up-arm64-b4.log"),
                        Path.Combine(tmpDir, "ser-up-arm64-b4.sock"),
                        [
                            "system version",
                            "net dhcp",
                            "install update https://pkg.basalt.os/v1/ota-old-arm64.bpkg target:nvme"
                        ],
                        delayMs: 4000,
                        expectedHttpsResponses: 1,
                        postWaitMs: 4000);
                    ReleaseIsoCheckRunner.AssertStrictReleaseBootLog(log4, "upgrade-arm64-downgrade", newVersion, newCommit);
                    TelemetryEvent auth4 = TelemetryParser.RequirePass(TelemetryParser.Parse(log4), "early_boot", "boot_set_auth");
                    if (auth4.GetUInt64("slot") != 0)
                    {
                        throw new InvalidOperationException($"ARM64 upgrade Boot 4 expected slot=0, got {auth4.GetUInt64("slot")}");
                    }
                }
                DualBootInstallerDiskHelper.ReadEspSlotState(nvmeImg, espLba, out uint st4, out _, out _, out ulong pend4, out ulong conf4);
                if (st4 != 0u || pend4 != 0UL || conf4 != newStamp)
                {
                    throw new InvalidOperationException($"ARM64 upgrade Boot 4 did not refuse v{prevVersion} downgrade: state={st4} pend={pend4} conf={conf4}");
                }

                Console.WriteLine($"[VERIFY] ARM64 upgrade Boot 5: corrupting Slot A and verifying v{newVersion} kernel boots real v{prevVersion} services from BASALT.PREV...");
                DualBootInstallerDiskHelper.DeleteEspFile(nvmeImg, espLba, "EFI/BASALT/SUPERVISOR.EXE");
                string log5 = RunOneArm64UpgradeBoot(
                    repoRoot,
                    qemuPath,
                    firmwarePath,
                    isPflashRaw,
                    nvmeImg,
                    isoPath: null,
                    testCaImg: null,
                    netHarness: null,
                    Path.Combine(tmpDir, "serial-up-arm64-b5.log"),
                    Path.Combine(tmpDir, "ser-up-arm64-b5.sock"),
                    ["system status"],
                    delayMs: 2000,
                    expectedHttpsResponses: 0,
                    postWaitMs: 2000);
                List<TelemetryEvent> ev5 = TelemetryParser.Parse(log5);
                TelemetryEvent auth5 = TelemetryParser.RequirePass(ev5, "early_boot", "boot_set_auth");
                if (auth5.GetUInt64("slot") != 1 || auth5.GetUInt64("strict") != 1 || auth5.GetUInt64("verified_sips") != 7)
                {
                    Console.Error.WriteLine(log5);
                    throw new InvalidOperationException($"ARM64 BASALT.PREV fallback expected slot=1 strict=1 sips=7, got slot={auth5.GetUInt64("slot")} strict={auth5.GetUInt64("strict")} sips={auth5.GetUInt64("verified_sips")}");
                }
                if (!log5.Contains("[PASS] BOOT_READY", StringComparison.Ordinal) ||
                    TelemetryParser.RequirePass(ev5, "boot", "root_handoff").GetUInt64("images_verified") != 7 ||
                    TelemetryParser.RequirePass(ev5, "boot", "audit").GetUInt64("delta") != 0)
                {
                    Console.Error.WriteLine(log5);
                    throw new InvalidOperationException("ARM64 BASALT.PREV fallback did not reach clean BOOT_READY with 7 images and delta=0");
                }
                Console.WriteLine($"[VERIFY] Live ARM64 v{prevVersion} -> v{newVersion} upgrade, downgrade refusal, and BASALT.PREV fallback ok");
            }
            finally
            {
                if (Directory.Exists(tmpDir))
                {
                    Directory.Delete(tmpDir, recursive: true);
                }
            }
        }

        /// <summary>Runs one ARM64 QEMU session over PL011 serial UART with optional CD-ROM ISO, AHCI CA disk, and L2 HTTPS peer harness.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="qemuPath">Resolved qemu-system-aarch64 executable path.</param>
        /// <param name="firmwarePath">Resolved edk2-aarch64 firmware path.</param>
        /// <param name="isPflashRaw">True when firmware attaches via raw pflash rather than -bios.</param>
        /// <param name="nvmeImg">Path to target NVMe disk image.</param>
        /// <param name="isoPath">Optional ISO path attached as bootindex=2 SCSI CD-ROM.</param>
        /// <param name="testCaImg">Optional FAT32 AHCI disk holding TESTCA.DER.</param>
        /// <param name="netHarness">Optional host L2 UDP peer harness attached via e1000e.</param>
        /// <param name="serialLog">Path to captured serial log.</param>
        /// <param name="serialSock">Path to Unix domain serial socket.</param>
        /// <param name="commands">Commands sent before waiting for HTTPS responses and halting.</param>
        /// <param name="delayMs">Inter-command delay in milliseconds.</param>
        /// <param name="expectedHttpsResponses">Number of completed HTTPS responses to await before halting.</param>
        /// <param name="postWaitMs">Extra settle delay in milliseconds before sending `system halt`.</param>
        /// <returns>Complete captured serial output.</returns>
        private static string RunOneArm64UpgradeBoot(
            string repoRoot,
            string qemuPath,
            string firmwarePath,
            bool isPflashRaw,
            string nvmeImg,
            string? isoPath,
            string? testCaImg,
            QemuIoPeerHarness? netHarness,
            string serialLog,
            string serialSock,
            string[] commands,
            int delayMs,
            int expectedHttpsResponses,
            int postWaitMs)
        {
            foreach (string p in new[] { serialLog, serialSock })
            {
                if (File.Exists(p))
                {
                    File.Delete(p);
                }
            }

            var args = new List<string>
            {
                "-nodefaults", "-display", "none", "-monitor", "none", "-no-reboot",
                "-machine", "virt,gic-version=3,its=on,iommu=smmuv3",
                "-cpu", "max", "-smp", "4", "-m", "512M"
            };
            if (isPflashRaw)
            {
                args.AddRange(["-drive", $"if=pflash,format=raw,readonly=on,file={firmwarePath}"]);
            }
            else
            {
                args.AddRange(["-bios", firmwarePath]);
            }
            args.AddRange([
                "-device", "qemu-xhci,id=xhci,msix=on",
                "-device", "usb-kbd,bus=xhci.0",
                "-drive", $"if=none,id=nvme0,format=raw,cache=unsafe,aio=threads,file={nvmeImg}",
                "-device", "nvme,drive=nvme0,serial=BASALT01,bootindex=1"
            ]);
            if (!string.IsNullOrEmpty(isoPath))
            {
                args.AddRange([
                    "-device", "virtio-scsi-pci,id=scsi0",
                    "-drive", $"if=none,id=cd0,media=cdrom,readonly=on,file={isoPath}",
                    "-device", "scsi-cd,bus=scsi0.0,drive=cd0,bootindex=2"
                ]);
            }
            if (!string.IsNullOrEmpty(testCaImg))
            {
                args.AddRange([
                    "-drive", $"if=none,id=testcadisk,format=raw,snapshot=on,file={testCaImg}",
                    "-device", "ich9-ahci,id=ahci0",
                    "-device", "ide-hd,drive=testcadisk,bus=ahci0.0"
                ]);
            }
            if (netHarness != null)
            {
                args.AddRange([
                    "-netdev", $"socket,id=net0,udp=127.0.0.1:{netHarness.HostPort},localaddr=127.0.0.1:{netHarness.QemuPort}",
                    "-device", "e1000e,netdev=net0,rombar=0"
                ]);
            }
            args.AddRange([
                "-chardev", $"socket,id=ser0,path={serialSock},server=on,wait=off,logfile={serialLog}",
                "-serial", "chardev:ser0"
            ]);

            using Process proc = StartQemu(qemuPath, args, repoRoot);
            try
            {
                WaitForSerialMarker(proc, serialLog, "[PASS] BOOT_READY", 150000);
                Thread.Sleep(2000);
                if (commands.Length > 0)
                {
                    QemuCheckRunner.SendSerialCommandLines(serialSock, commands, interCommandDelayMs: delayMs);
                }
                if (netHarness != null && expectedHttpsResponses > 0)
                {
                    netHarness.WaitForHttpsResponses(expectedHttpsResponses, 120000);
                }
                if (postWaitMs > 0)
                {
                    Thread.Sleep(postWaitMs);
                }
                QemuCheckRunner.SendSerialCommandLines(serialSock, ["system halt"], interCommandDelayMs: 1000);
                if (!proc.WaitForExit(120000))
                {
                    proc.Kill(entireProcessTree: true);
                    Console.Error.WriteLine(File.Exists(serialLog) ? File.ReadAllText(serialLog) : string.Empty);
                    throw new TimeoutException($"ARM64 upgrade QEMU boot timed out ({serialLog})");
                }
                proc.WaitForExit();
                string serialOut = File.ReadAllText(serialLog);
                if (proc.ExitCode != 0 || !serialOut.Contains(PassExitMarker, StringComparison.Ordinal))
                {
                    Console.Error.WriteLine(serialOut);
                    throw new InvalidOperationException($"ARM64 upgrade QEMU boot expected exit 0 and pass banner, got exit={proc.ExitCode}");
                }
                return serialOut;
            }
            catch
            {
                if (File.Exists(serialLog))
                {
                    Console.Error.WriteLine(File.ReadAllText(serialLog));
                }
                throw;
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

        /// <summary>Executes one randomized adversarial soak round on ARM64 covering abi-chaos and adversarial-r0 against immutable BOOTAA64.EFI.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="imageBuilderDll">Compiled Basalt.ImageBuilder.dll path.</param>
        /// <param name="bootArm64Efi">Immutable BOOTAA64.EFI path.</param>
        /// <param name="expectedSeed">Expected 64-bit deterministic seed for this round.</param>
        /// <param name="seedHex">Hexadecimal 64-bit seed string.</param>
        internal static void RunSoakRound(
            string repoRoot,
            string imageBuilderDll,
            string bootArm64Efi,
            ulong expectedSeed,
            string seedHex)
        {
            if (!TryLocateArm64QemuAndFirmware(out string qemuPath, out string firmwarePath, out bool isPflashRaw))
            {
                throw new InvalidOperationException("ARM64 soak requested, but qemu-system-aarch64 or edk2-aarch64 firmware was not found on host");
            }

            string expectedSha256 = ProcessRunner.ComputeSha256(bootArm64Efi);
            string[] soakModes = ["abi-chaos", "adversarial-r0"];
            foreach (string mode in soakModes)
            {
                RunKernelCheckMode(repoRoot, imageBuilderDll, bootArm64Efi, expectedSha256, qemuPath, firmwarePath, isPflashRaw, mode, expectedSeed, seedHex);
            }

            if (!string.Equals(ProcessRunner.ComputeSha256(bootArm64Efi), expectedSha256, StringComparison.Ordinal))
            {
                throw new InvalidOperationException("BOOTAA64.EFI digest changed during ARM64 soak round");
            }
        }

        /// <summary>Executes the ARM64 Ring-0 load-tier performance benchmark (profile=12) against immutable BOOTAA64.EFI and returns the captured serial output.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="imageBuilderDll">Compiled Basalt.ImageBuilder.dll path.</param>
        /// <param name="bootArm64Efi">Immutable BOOTAA64.EFI path.</param>
        /// <param name="seedHex">Hexadecimal 64-bit seed string.</param>
        /// <returns>Complete captured PL011 serial output containing perf_r0 telemetry events.</returns>
        internal static string RunPerfR0(
            string repoRoot,
            string imageBuilderDll,
            string bootArm64Efi,
            string seedHex)
        {
            if (!TryLocateArm64QemuAndFirmware(out string qemuPath, out string firmwarePath, out bool isPflashRaw))
            {
                throw new InvalidOperationException("ARM64 perf-suite requested, but qemu-system-aarch64 or edk2-aarch64 firmware was not found on host");
            }

            string expectedSha256 = ProcessRunner.ComputeSha256(bootArm64Efi);
            string bootCfg = $"root=KERNCHK profile=12 seed={seedHex}";
            ProcessRunner.RunChecked("dotnet", [
                imageBuilderDll,
                "--arch", "arm64",
                "--repack-cfg-only",
                "--boot-cfg", bootCfg
            ], repoRoot);

            if (!string.Equals(ProcessRunner.ComputeSha256(bootArm64Efi), expectedSha256, StringComparison.Ordinal))
            {
                throw new InvalidOperationException("ARM64 repack modified BOOTAA64.EFI unexpectedly during perf-suite");
            }

            string espImg = Path.Combine(repoRoot, "artifacts", "basalt-arm64-esp.img");
            string serialOut = LaunchArm64QemuAndReadSerial(
                repoRoot,
                qemuPath,
                firmwarePath,
                isPflashRaw,
                espImg,
                "arm64-perf-r0",
                attachNvme: false,
                enableSmmuV3: false,
                timeoutMs: 120000);
            if (!string.Equals(ProcessRunner.ComputeSha256(bootArm64Efi), expectedSha256, StringComparison.Ordinal))
            {
                throw new InvalidOperationException("BOOTAA64.EFI digest changed during ARM64 perf-r0 run");
            }
            return serialOut;
        }

        /// <summary>Locates qemu-system-aarch64 on PATH and an edk2-aarch64 UEFI firmware image on the host.</summary>
        /// <param name="qemuPath">Resolved path to qemu-system-aarch64.</param>
        /// <param name="firmwarePath">Resolved path to QEMU_EFI.fd or QEMU_EFI-pflash.raw.</param>
        /// <param name="isPflashRaw">True when the firmware must be attached as a 64 MB read-only pflash drive instead of -bios.</param>
        /// <returns>True when both qemu-system-aarch64 and edk2-aarch64 firmware exist.</returns>
        private static bool TryLocateArm64QemuAndFirmware(out string qemuPath, out string firmwarePath, out bool isPflashRaw)
        {
            qemuPath = string.Empty;
            firmwarePath = string.Empty;
            isPflashRaw = false;

            string pathEnv = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
            foreach (string dir in pathEnv.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
            {
                string candidate = Path.Combine(dir, "qemu-system-aarch64");
                if (File.Exists(candidate))
                {
                    qemuPath = candidate;
                    break;
                }
            }
            if (qemuPath.Length == 0)
            {
                return false;
            }

            string[] fdCandidates =
            [
                "/usr/share/edk2/aarch64/QEMU_EFI.fd",
                "/usr/share/edk2-armvirt/aarch64/QEMU_EFI.fd",
                "/usr/share/AAVMF/AAVMF_CODE.fd",
                "/usr/share/qemu-efi-aarch64/QEMU_EFI.fd",
                "/usr/share/edk2/aarch64/QEMU_CODE.fd"
            ];
            foreach (string fw in fdCandidates)
            {
                if (File.Exists(fw))
                {
                    firmwarePath = fw;
                    isPflashRaw = false;
                    return true;
                }
            }

            string[] rawCandidates =
            [
                "/usr/share/edk2/aarch64/QEMU_EFI-pflash.raw",
                "/usr/share/edk2-armvirt/aarch64/QEMU_EFI-pflash.raw"
            ];
            foreach (string fw in rawCandidates)
            {
                if (File.Exists(fw))
                {
                    firmwarePath = fw;
                    isPflashRaw = true;
                    return true;
                }
            }

            return false;
        }

        /// <summary>Repacks BOOT.CFG for one ARM64 kernel check profile, executes QEMU, and validates @EVENT telemetry and double-entry audits.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="imageBuilderDll">Compiled Basalt.ImageBuilder.dll path.</param>
        /// <param name="bootArm64Efi">Immutable BOOTAA64.EFI path.</param>
        /// <param name="expectedSha256">Expected immutable SHA-256 digest of BOOTAA64.EFI.</param>
        /// <param name="qemuPath">Path to qemu-system-aarch64.</param>
        /// <param name="firmwarePath">Path to edk2-aarch64 firmware.</param>
        /// <param name="isPflashRaw">True to attach firmware via pflash.</param>
        /// <param name="runMode">Kernel check mode name.</param>
        /// <param name="expectedSeed">Expected 64-bit deterministic seed.</param>
        /// <param name="seedHex">Hexadecimal seed string.</param>
        private static void RunKernelCheckMode(
            string repoRoot,
            string imageBuilderDll,
            string bootArm64Efi,
            string expectedSha256,
            string qemuPath,
            string firmwarePath,
            bool isPflashRaw,
            string runMode,
            ulong expectedSeed,
            string seedHex)
        {
            string bootCfg = $"root=KERNCHK profile={runMode} seed={seedHex}";
            ProcessRunner.RunChecked("dotnet", [
                imageBuilderDll,
                "--arch", "arm64",
                "--repack-cfg-only",
                "--boot-cfg", bootCfg
            ], repoRoot);

            if (!string.Equals(ProcessRunner.ComputeSha256(bootArm64Efi), expectedSha256, StringComparison.Ordinal))
            {
                throw new InvalidOperationException("ARM64 repack modified BOOTAA64.EFI unexpectedly");
            }

            string espImg = Path.Combine(repoRoot, "artifacts", "basalt-arm64-esp.img");

            if (runMode == "iommu-dma")
            {
                string noSmmuSerial = LaunchArm64QemuAndReadSerial(repoRoot, qemuPath, firmwarePath, isPflashRaw, espImg, "arm64-iommu-dma-noiommu", attachNvme: true, enableSmmuV3: false, timeoutMs: 120000);
                List<TelemetryEvent> noSmmuEvents = TelemetryParser.Parse(noSmmuSerial);
                AssertCommonArm64EarlyBootEvents(noSmmuEvents, "arm64-iommu-dma-noiommu");
                AssertArm64SmpEvents(noSmmuEvents, "arm64-iommu-dma-noiommu", 4);
                TelemetryEvent noInit = TelemetryParser.RequirePass(noSmmuEvents, "iommu", "init");
                if (noInit.GetUInt64("active") != 0 || noInit.GetString("kind") != "none")
                {
                    throw new InvalidOperationException("ARM64 iommu-dma-noiommu expected active=0 kind=none");
                }
                AssertBaselineMatchedAudit(noSmmuEvents, "iommu_dma");
                TelemetryParser.RequirePass(noSmmuEvents, "iommu_dma", "complete");
                Console.WriteLine($"[VERIFY] QEMU ARM64 mode=iommu-dma-noiommu ok ({noSmmuEvents.Count} @EVENT records verified)");

                string smmuSerial = LaunchArm64QemuAndReadSerial(repoRoot, qemuPath, firmwarePath, isPflashRaw, espImg, "arm64-iommu-dma-smmuv3", attachNvme: true, enableSmmuV3: true, timeoutMs: 120000);
                List<TelemetryEvent> smmuEvents = TelemetryParser.Parse(smmuSerial);
                AssertCommonArm64EarlyBootEvents(smmuEvents, "arm64-iommu-dma-smmuv3");
                AssertArm64SmpEvents(smmuEvents, "arm64-iommu-dma-smmuv3", 4);
                TelemetryEvent smmuInit = TelemetryParser.RequirePass(smmuEvents, "iommu", "init");
                if (smmuInit.GetUInt64("active") != 1 || smmuInit.GetString("kind") != "smmuv3" || smmuInit.GetUInt64("iort") != 1 || smmuInit.GetUInt64("intremap") != 1)
                {
                    throw new InvalidOperationException($"ARM64 iommu-dma-smmuv3 telemetry mismatch: active={smmuInit.GetUInt64("active")} kind={smmuInit.GetString("kind")} iort={smmuInit.GetUInt64("iort")} intremap={smmuInit.GetUInt64("intremap")}");
                }
                TelemetryEvent spEv = TelemetryParser.RequirePass(smmuEvents, "iommu_dma", "superpage_2m_batch");
                if (spEv.GetUInt64("batches") != 18 || spEv.GetUInt64("leaked") != 0)
                {
                    throw new InvalidOperationException("ARM64 iommu-dma-smmuv3 superpage_2m_batch telemetry mismatch");
                }
                AssertBaselineMatchedAudit(smmuEvents, "iommu_dma");
                TelemetryParser.RequirePass(smmuEvents, "iommu_dma", "complete");
                Console.WriteLine($"[VERIFY] QEMU ARM64 mode=iommu-dma-smmuv3 ok ({smmuEvents.Count} @EVENT records verified)");
                return;
            }

            bool withSmmuNvme = runMode == "abi-chaos";
            string serial = LaunchArm64QemuAndReadSerial(repoRoot, qemuPath, firmwarePath, isPflashRaw, espImg, "arm64-" + runMode, attachNvme: withSmmuNvme, enableSmmuV3: withSmmuNvme, timeoutMs: 120000);
            List<TelemetryEvent> events = TelemetryParser.Parse(serial);
            AssertCommonArm64EarlyBootEvents(events, "arm64-" + runMode);
            AssertArm64SmpEvents(events, "arm64-" + runMode, 4);

            TelemetryEvent cfg = TelemetryParser.RequirePass(events, "boot", "config");
            if (cfg.GetUInt64("root_tag") != ImageTagKernChk || cfg.GetUInt64("seed") != expectedSeed)
            {
                throw new InvalidOperationException($"ARM64 mode={runMode} boot/config tag or seed mismatch");
            }

            if (runMode == "early-boot")
            {
                AssertAuditEvent(TelemetryParser.RequirePass(events, "early_boot", "audit_baseline"), expectTasksZero: false, expectVmosZero: false, expectLiveNonZero: true);
            }
            else if (runMode == "memory-caps")
            {
                AssertBaselineMatchedAudit(events, "memory_caps");
                TelemetryParser.RequirePass(events, "memory_caps", "complete");
            }
            else if (runMode == "smp-preempt")
            {
                TelemetryEvent ctxIso = TelemetryParser.RequirePass(events, "smp", "context_isolation");
                ulong expectedTagSlots = ctxIso.GetUInt64("asid16") != 0UL ? 4096UL : 255UL;
                if (ctxIso.GetUInt64("tag_slots") != expectedTagSlots || ctxIso.GetUInt64("kpti") != 0UL)
                {
                    throw new InvalidOperationException("ARM64 smp-preempt context_isolation telemetry mismatch");
                }
                TelemetryEvent sleepRev = TelemetryParser.RequirePass(events, "smp_preempt", "sleep_revoke_pf");
                if (sleepRev.GetUInt64("vec") != 14UL ||
                    sleepRev.GetUInt64("cr2") != 0x0000_0080_0060_0000UL ||
                    sleepRev.GetUInt64("leaked") != 0UL)
                {
                    throw new InvalidOperationException("ARM64 smp-preempt sleep_revoke_pf telemetry mismatch");
                }
                AssertBaselineMatchedAudit(events, "smp_preempt");
                TelemetryParser.RequirePass(events, "smp_preempt", "complete");
            }
            else if (runMode == "ipc-supervisor")
            {
                AssertBaselineMatchedAudit(events, "ipc_supervisor");
                TelemetryParser.RequirePass(events, "ipc_supervisor", "complete");
            }
            else if (runMode == "pico-isolation")
            {
                TelemetryEvent adv = TelemetryParser.RequirePass(events, "pico_isolation", "arm64_pico_adversarial");
                if (adv.GetUInt64("bad_rsp") != 1 ||
                    adv.GetUInt64("bad_rip") != 1 ||
                    adv.GetUInt64("non_pico") != 1 ||
                    adv.GetUInt64("revoked_tf") != 1 ||
                    adv.GetUInt64("leaked") != 0)
                {
                    throw new InvalidOperationException("ARM64 pico_isolation arm64_pico_adversarial telemetry mismatch");
                }
                AssertBaselineMatchedAudit(events, "pico_isolation");
                TelemetryParser.RequirePass(events, "pico_isolation", "complete");
            }
            else if (runMode == "abi-chaos")
            {
                TelemetryParser.RequirePass(events, "abi_chaos", "abi_binary_compat_v1");
                AssertBaselineMatchedAudit(events, "abi_chaos");
                TelemetryParser.RequirePass(events, "abi_chaos", "complete");
            }
            else if (runMode == "quota-fairness")
            {
                TelemetryEvent sub = TelemetryParser.RequirePass(events, "quota_fairness", "subtree_containment");
                if (sub.GetUInt64("pt_oom") != 1 ||
                    sub.GetUInt64("thread_oom") != 1 ||
                    sub.GetUInt64("leaked") != 0)
                {
                    throw new InvalidOperationException("ARM64 quota_fairness subtree_containment telemetry mismatch");
                }
                TelemetryEvent wake = TelemetryParser.RequirePass(events, "quota_fairness", "wakeup_and_antigaming");
                ulong quantumCycles = wake.GetUInt64("quantum_cycles");
                if (quantumCycles == 0 ||
                    wake.GetUInt64("p50_cycles") >= (quantumCycles / 2UL) ||
                    wake.GetUInt64("adv_p50_cycles") >= (quantumCycles / 2UL) ||
                    wake.GetUInt64("leaked") != 0)
                {
                    throw new InvalidOperationException("ARM64 quota_fairness wakeup_and_antigaming telemetry mismatch");
                }
                Console.WriteLine($"[VERIFY] QEMU ARM64 mode=quota-fairness wakeup p50={wake.GetUInt64("p50_cycles")} p99={wake.GetUInt64("p99_cycles")} adv_p50={wake.GetUInt64("adv_p50_cycles")} quantum={quantumCycles}");
                TelemetryEvent handoffEv = TelemetryParser.RequirePass(events, "quota_fairness", "direct_handoff_starvation");
                if (handoffEv.GetUInt64("handoffs") == 0 ||
                    handoffEv.GetUInt64("victim_iters") < 16 ||
                    handoffEv.GetUInt64("p50_cycles") >= (quantumCycles / 2UL) ||
                    handoffEv.GetUInt64("leaked") != 0)
                {
                    throw new InvalidOperationException("ARM64 quota_fairness direct_handoff_starvation telemetry mismatch");
                }
                Console.WriteLine($"[VERIFY] QEMU ARM64 mode=quota-fairness direct_handoff handoffs={handoffEv.GetUInt64("handoffs")} fast_rounds={handoffEv.GetUInt64("fast_rounds")} victim_iters={handoffEv.GetUInt64("victim_iters")} p50={handoffEv.GetUInt64("p50_cycles")}");
                AssertBaselineMatchedAudit(events, "quota_fairness");
                TelemetryParser.RequirePass(events, "quota_fairness", "complete");
            }

            else if (runMode == "adversarial-r0")
            {
                TelemetryEvent trapEv = TelemetryParser.RequirePass(events, "adversarial_r0", "trap_containment");
                if (trapEv.GetUInt64("modes") != 9 || trapEv.GetUInt64("faulted") < 7 || trapEv.GetUInt64("leaked") != 0)
                {
                    throw new InvalidOperationException("ARM64 adversarial_r0 trap_containment telemetry mismatch");
                }
                TelemetryEvent smpEv = TelemetryParser.RequirePass(events, "adversarial_r0", "smp_race_storm");
                if (smpEv.GetUInt64("wx_blocked") == 0 || smpEv.GetUInt64("cap_ops") == 0 || smpEv.GetUInt64("wait_reads") == 0 || smpEv.GetUInt64("leaked") != 0)
                {
                    throw new InvalidOperationException("ARM64 adversarial_r0 smp_race_storm telemetry mismatch");
                }
                TelemetryEvent hoEv = TelemetryParser.RequirePass(events, "adversarial_r0", "handoff_vector_kill");
                if (hoEv.GetUInt64("done") != 2 || hoEv.GetUInt64("vec_err") != 0 || hoEv.GetUInt64("leaked") != 0)
                {
                    throw new InvalidOperationException("ARM64 adversarial_r0 handoff_vector_kill telemetry mismatch");
                }
                TelemetryEvent qhEv = TelemetryParser.RequirePass(events, "adversarial_r0", "quota_handle_growth");
                if (qhEv.GetUInt64("handles") != 160 || qhEv.GetUInt64("leaked") != 0)
                {
                    throw new InvalidOperationException("ARM64 adversarial_r0 quota_handle_growth telemetry mismatch");
                }
                Console.WriteLine($"[VERIFY] QEMU ARM64 mode=adversarial-r0 traps={trapEv.GetUInt64("modes")} faulted={trapEv.GetUInt64("faulted")} wx_blocked={smpEv.GetUInt64("wx_blocked")} cap_ops={smpEv.GetUInt64("cap_ops")} wait_reads={smpEv.GetUInt64("wait_reads")} handles={qhEv.GetUInt64("handles")}");
                AssertBaselineMatchedAudit(events, "adversarial_r0");
                TelemetryParser.RequirePass(events, "adversarial_r0", "complete");
            }

            Console.WriteLine($"[VERIFY] QEMU ARM64 mode={runMode} ok ({events.Count} @EVENT records verified)");
        }

        /// <summary>Runs the three ARM64 Shippable Base OS checks (headless recovery boot, interactive NVMe persistence + halt, and SATA AHCI persistence + respawn).</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="imageBuilderDll">Compiled Basalt.ImageBuilder.dll path.</param>
        /// <param name="bootArm64Efi">Immutable BOOTAA64.EFI path.</param>
        /// <param name="expectedSha256">Expected immutable SHA-256 digest of BOOTAA64.EFI.</param>
        /// <param name="qemuPath">Path to qemu-system-aarch64.</param>
        /// <param name="firmwarePath">Path to edk2-aarch64 firmware.</param>
        /// <param name="isPflashRaw">True to attach firmware via pflash.</param>
        private static void RunArm64ShippableBaseChecks(
            string repoRoot,
            string imageBuilderDll,
            string bootArm64Efi,
            string expectedSha256,
            string qemuPath,
            string firmwarePath,
            bool isPflashRaw)
        {
            string baseEsp = Path.Combine(repoRoot, "artifacts", "basalt-arm64-base-esp.img");

            ProcessRunner.RunChecked("dotnet", [
                imageBuilderDll,
                "--arch", "arm64",
                "--repack-cfg-only",
                "--base-only",
                "--boot-cfg", "root=SUPERVISOR profile=default auto_halt=0"
            ], repoRoot);

            RunArm64BaseHeadlessCheck(repoRoot, qemuPath, firmwarePath, isPflashRaw, baseEsp);
            RunArm64BaseInteractiveNvmeCheck(repoRoot, qemuPath, firmwarePath, isPflashRaw, baseEsp);
            RunArm64BaseSataAhciCheck(repoRoot, qemuPath, firmwarePath, isPflashRaw, baseEsp);
            RunArm64UsbInstallerCheck(repoRoot, qemuPath, firmwarePath, isPflashRaw, baseEsp);
            RunArm64BaseHwCheckReadOnlyCheck(repoRoot, qemuPath, firmwarePath, isPflashRaw, baseEsp);
            RunArm64BaseIsoCdromCheck(repoRoot, qemuPath, firmwarePath, isPflashRaw);
            RunArm64DeadbeefAndStaleLba8ProtectionCheck(repoRoot, qemuPath, firmwarePath, isPflashRaw, baseEsp);
            RunArm64InstallRefusalAndUnrecognizedVolumeCheck(repoRoot, qemuPath, firmwarePath, isPflashRaw);
            RunArm64BootSetRejectionCheck(repoRoot, qemuPath, firmwarePath, isPflashRaw, baseEsp);

            if (!string.Equals(ProcessRunner.ComputeSha256(bootArm64Efi), expectedSha256, StringComparison.Ordinal))
            {
                throw new InvalidOperationException("ARM64 Base OS repacks modified BOOTAA64.EFI unexpectedly");
            }
        }

        /// <summary>Boots ARM64 Shippable Base OS completely headless (no display, no USB, no NIC) and verifies clean [PASS] BOOT_READY.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="qemuPath">Path to qemu-system-aarch64.</param>
        /// <param name="firmwarePath">Path to edk2-aarch64 firmware.</param>
        /// <param name="isPflashRaw">True to attach firmware via pflash.</param>
        /// <param name="baseEsp">Path to artifacts/basalt-arm64-base-esp.img.</param>
        private static void RunArm64BaseHeadlessCheck(
            string repoRoot,
            string qemuPath,
            string firmwarePath,
            bool isPflashRaw,
            string baseEsp)
        {
            string nvmeImg = Path.Combine(repoRoot, "artifacts", "basalt-arm64-base-headless-nvme.img");
            string serialLog = Path.Combine(repoRoot, "artifacts", "serial-arm64-base-headless.log");
            PrepareDiskAndLog(nvmeImg, serialLog);

            List<string> args = BuildCommonArm64Args(firmwarePath, isPflashRaw, baseEsp, serialLog, enableSmmuV3: true);
            args.AddRange([
                "-drive", $"if=none,id=nvmedisk,format=raw,cache=unsafe,aio=threads,file={nvmeImg}",
                "-device", "nvme,drive=nvmedisk,serial=basaltdata"
            ]);

            Console.WriteLine("[VERIFY] Launching QEMU ARM64 (TCG) for Shippable Base OS headless (gop=0)...");
            using Process proc = StartQemu(qemuPath, args, repoRoot);
            try
            {
                WaitForSerialMarker(proc, serialLog, "[PASS] BOOT_READY", 90000);
                proc.Kill(entireProcessTree: true);
                proc.WaitForExit(5000);

                string serialOutput = File.ReadAllText(serialLog);
                List<TelemetryEvent> events = TelemetryParser.Parse(serialOutput);
                AssertCommonArm64EarlyBootEvents(events, "arm64-base-headless");
                TelemetryEvent handoff = TelemetryParser.RequirePass(events, "boot", "root_handoff");
                if (handoff.GetUInt64("images_verified") != 7)
                {
                    throw new InvalidOperationException($"ARM64 Base OS headless expected images_verified=7, got {handoff.GetUInt64("images_verified")}");
                }
                AssertAuditEvent(TelemetryParser.RequirePass(events, "boot", "audit"), expectTasksZero: false, expectVmosZero: false, expectLiveNonZero: true);
                Console.WriteLine("[VERIFY] QEMU ARM64 Shippable Base OS headless (gop=0) ok (images=7, delta=0)");
            }
            finally
            {
                if (!proc.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                }
            }
        }

        /// <summary>Boots ARM64 artifacts/basalt-arm64-base.iso strictly as a read-only optical CD-ROM via virtio-scsi behind SMMUv3 and verifies [PASS] BOOT_READY.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="qemuPath">Path to qemu-system-aarch64.</param>
        /// <param name="firmwarePath">Path to edk2-aarch64 firmware.</param>
        /// <param name="isPflashRaw">True to attach firmware via pflash.</param>
        private static void RunArm64BaseIsoCdromCheck(
            string repoRoot,
            string qemuPath,
            string firmwarePath,
            bool isPflashRaw)
        {
            string baseIso = Path.Combine(repoRoot, "artifacts", "basalt-arm64-base.iso");
            if (!File.Exists(baseIso))
            {
                throw new InvalidOperationException($"Missing ARM64 hybrid UEFI ISO image: {baseIso}");
            }
            string serialLog = Path.Combine(repoRoot, "artifacts", "serial-arm64-base-iso-cdrom.log");
            string serialSock = Path.Combine(repoRoot, "artifacts", "ser-arm64-base-iso-cdrom.sock");
            foreach (string p in new[] { serialLog, serialSock })
            {
                if (File.Exists(p))
                {
                    File.Delete(p);
                }
            }

            var args = new List<string>
            {
                "-nodefaults",
                "-display", "none",
                "-monitor", "none",
                "-no-reboot",
                "-machine", "virt,gic-version=3,its=on,iommu=smmuv3",
                "-cpu", "max",
                "-smp", "4",
                "-m", "512M"
            };
            if (isPflashRaw)
            {
                args.AddRange(["-drive", $"if=pflash,format=raw,readonly=on,file={firmwarePath}"]);
            }
            else
            {
                args.AddRange(["-bios", firmwarePath]);
            }
            args.AddRange([
                "-device", "virtio-scsi-pci,id=scsi0",
                "-drive", $"if=none,id=cd0,media=cdrom,readonly=on,file={baseIso}",
                "-device", "scsi-cd,bus=scsi0.0,drive=cd0,bootindex=1",
                "-chardev", $"socket,id=ser0,path={serialSock},server=on,wait=off,logfile={serialLog}",
                "-serial", "chardev:ser0"
            ]);

            Console.WriteLine("[VERIFY] Launching QEMU ARM64 (TCG+SMMUv3) for Shippable Base OS hybrid ISO CD-ROM boot...");
            using (Process proc = StartQemu(qemuPath, args, repoRoot))
            {
                try
                {
                    WaitForSerialMarker(proc, serialLog, "[PASS] BOOT_READY", 90000);
                    QemuCheckRunner.SendSerialCommandLines(serialSock, ["system status", "system halt"], interCommandDelayMs: 600);
                    if (!proc.WaitForExit(30000))
                    {
                        proc.Kill(entireProcessTree: true);
                        throw new InvalidOperationException("ARM64 Base OS ISO CD-ROM did not halt cleanly after `system halt`");
                    }
                    proc.WaitForExit();
                    string serialOutput = File.ReadAllText(serialLog);
                    if (proc.ExitCode != 0 || !serialOutput.Contains(PassExitMarker, StringComparison.Ordinal))
                    {
                        Console.Error.WriteLine(serialOutput);
                        throw new InvalidOperationException($"ARM64 Base OS ISO CD-ROM expected exit 0 and pass banner, got exit={proc.ExitCode}");
                    }
                    List<TelemetryEvent> events = TelemetryParser.Parse(serialOutput);
                    AssertCommonArm64EarlyBootEvents(events, "arm64-base-iso-cdrom");
                    TelemetryEvent handoff = TelemetryParser.RequirePass(events, "boot", "root_handoff");
                    if (handoff.GetUInt64("images_verified") != 7)
                    {
                        throw new InvalidOperationException($"ARM64 Base OS ISO CD-ROM expected images_verified=7, got {handoff.GetUInt64("images_verified")}");
                    }
                    AssertAuditEvent(TelemetryParser.RequirePass(events, "boot", "audit"), expectTasksZero: false, expectVmosZero: false, expectLiveNonZero: true);
                    QemuCheckRunner.AssertIsoIommuConsoleOutput(serialOutput, events, "arm64-base-iso-cdrom", expectedActive: 1, expectedEventKind: "smmuv3", expectedConsoleValue: "ARM SMMUv3", assertNoPcieServices: false);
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

            string serialLogNoIommu = Path.Combine(repoRoot, "artifacts", "serial-arm64-base-iso-noiommu.log");
            string serialSockNoIommu = Path.Combine(repoRoot, "artifacts", "ser-arm64-base-iso-noiommu.sock");
            foreach (string p in new[] { serialLogNoIommu, serialSockNoIommu })
            {
                if (File.Exists(p))
                {
                    File.Delete(p);
                }
            }

            var noIommuArgs = new List<string>
            {
                "-nodefaults",
                "-display", "none",
                "-monitor", "none",
                "-no-reboot",
                "-machine", "virt,gic-version=3,its=on",
                "-cpu", "max",
                "-smp", "4",
                "-m", "512M"
            };
            if (isPflashRaw)
            {
                noIommuArgs.AddRange(["-drive", $"if=pflash,format=raw,readonly=on,file={firmwarePath}"]);
            }
            else
            {
                noIommuArgs.AddRange(["-bios", firmwarePath]);
            }
            noIommuArgs.AddRange([
                "-device", "virtio-scsi-pci,id=scsi0",
                "-drive", $"if=none,id=cd0,media=cdrom,readonly=on,file={baseIso}",
                "-device", "scsi-cd,bus=scsi0.0,drive=cd0,bootindex=1",
                "-chardev", $"socket,id=ser0,path={serialSockNoIommu},server=on,wait=off,logfile={serialLogNoIommu}",
                "-serial", "chardev:ser0"
            ]);

            Console.WriteLine("[VERIFY] Launching QEMU ARM64 (TCG+noiommu) for Shippable Base OS hybrid ISO CD-ROM boot...");
            using (Process proc = StartQemu(qemuPath, noIommuArgs, repoRoot))
            {
                try
                {
                    WaitForSerialMarker(proc, serialLogNoIommu, "[PASS] BOOT_READY", 90000);
                    QemuCheckRunner.SendSerialCommandLines(serialSockNoIommu, ["system status", "service list", "system halt"], interCommandDelayMs: 600);
                    if (!proc.WaitForExit(30000))
                    {
                        proc.Kill(entireProcessTree: true);
                        throw new InvalidOperationException("ARM64 Base OS ISO noiommu did not halt cleanly after `system halt`");
                    }
                    proc.WaitForExit();
                    string serialOutput = File.ReadAllText(serialLogNoIommu);
                    if (proc.ExitCode != 0 || !serialOutput.Contains(PassExitMarker, StringComparison.Ordinal))
                    {
                        Console.Error.WriteLine(serialOutput);
                        throw new InvalidOperationException($"ARM64 Base OS ISO noiommu expected exit 0 and pass banner, got exit={proc.ExitCode}");
                    }
                    List<TelemetryEvent> events = TelemetryParser.Parse(serialOutput);
                    AssertCommonArm64EarlyBootEvents(events, "arm64-base-iso-noiommu");
                    TelemetryEvent handoff = TelemetryParser.RequirePass(events, "boot", "root_handoff");
                    if (handoff.GetUInt64("images_verified") != 7)
                    {
                        throw new InvalidOperationException($"ARM64 Base OS ISO noiommu expected images_verified=7, got {handoff.GetUInt64("images_verified")}");
                    }
                    AssertAuditEvent(TelemetryParser.RequirePass(events, "boot", "audit"), expectTasksZero: false, expectVmosZero: false, expectLiveNonZero: true);
                    QemuCheckRunner.AssertIsoIommuConsoleOutput(serialOutput, events, "arm64-base-iso-noiommu", expectedActive: 0, expectedEventKind: "none", expectedConsoleValue: "disabled", assertNoPcieServices: true);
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
            Console.WriteLine("[VERIFY] QEMU ARM64 Shippable Base OS hybrid ISO CD-ROM ok (SMMUv3+noiommu, images=7, delta=0)");
        }

        /// <summary>Verifies ARM64 does not modify an MBR + stale LBA 8 BasaltFS superblock NVMe disk carrying serial=deadbeef at boot.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="qemuPath">Path to qemu-system-aarch64.</param>
        /// <param name="firmwarePath">Path to edk2-aarch64 firmware.</param>
        /// <param name="isPflashRaw">True to attach firmware via pflash.</param>
        /// <param name="baseEsp">Path to artifacts/basalt-arm64-base-esp.img.</param>
        private static void RunArm64DeadbeefAndStaleLba8ProtectionCheck(
            string repoRoot,
            string qemuPath,
            string firmwarePath,
            bool isPflashRaw,
            string baseEsp)
        {
            string nvmeImg = Path.Combine(repoRoot, "artifacts", "basalt-arm64-deadbeef-lba8.img");
            string serialLog = Path.Combine(repoRoot, "artifacts", "serial-arm64-deadbeef-lba8.log");
            DualBootInstallerDiskHelper.BuildMbrWithStaleLba8BasaltDisk(nvmeImg, out byte[] nvmeShaBefore);
            if (File.Exists(serialLog))
            {
                File.Delete(serialLog);
            }

            List<string> args = BuildCommonArm64Args(firmwarePath, isPflashRaw, baseEsp, serialLog, enableSmmuV3: true);
            args.AddRange([
                "-drive", $"if=none,id=nvmedisk,format=raw,cache=unsafe,aio=threads,file={nvmeImg}",
                "-device", "nvme,drive=nvmedisk,serial=deadbeef"
            ]);

            using Process proc = StartQemu(qemuPath, args, repoRoot);
            try
            {
                WaitForSerialMarker(proc, serialLog, "[PASS] BOOT_READY", 90000);
                proc.Kill(entireProcessTree: true);
                proc.WaitForExit(5000);
            }
            finally
            {
                if (!proc.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                }
            }

            byte[] nvmeShaAfter = DualBootInstallerDiskHelper.ComputeFileSha256(nvmeImg);
            if (!nvmeShaBefore.AsSpan().SequenceEqual(nvmeShaAfter))
            {
                throw new InvalidOperationException("NON-DESTRUCTIVE VIOLATION: ARM64 modified NVMe MBR disk with serial=deadbeef and stale LBA 8 BasaltFS magic at boot");
            }
            Console.WriteLine("[VERIFY] QEMU ARM64 deadbeef serial removal + stale LBA 8 MBR protection ok (NVMe SHA-256 unchanged)");
        }

        /// <summary>Verifies ARM64 pre-execution boot-set authentication rejects a missing Base SIP and a tampered Base SIP before root_handoff.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="qemuPath">Path to qemu-system-aarch64.</param>
        /// <param name="firmwarePath">Path to edk2-aarch64 firmware.</param>
        /// <param name="isPflashRaw">True to attach firmware via pflash.</param>
        /// <param name="baseEsp">Path to artifacts/basalt-arm64-base-esp.img.</param>
        private static void RunArm64BootSetRejectionCheck(
            string repoRoot,
            string qemuPath,
            string firmwarePath,
            bool isPflashRaw,
            string baseEsp)
        {
            string missingEsp = Path.Combine(repoRoot, "artifacts", "basalt-arm64-bootset-missing.img");
            string tamperEsp = Path.Combine(repoRoot, "artifacts", "basalt-arm64-bootset-tampered.img");
            string appendedEsp = Path.Combine(repoRoot, "artifacts", "basalt-arm64-bootset-appended.img");
            string missingLog = Path.Combine(repoRoot, "artifacts", "serial-arm64-bootset-missing.log");
            string tamperLog = Path.Combine(repoRoot, "artifacts", "serial-arm64-bootset-tampered.log");
            string appendedLog = Path.Combine(repoRoot, "artifacts", "serial-arm64-bootset-appended.log");
            File.Copy(baseEsp, missingEsp, overwrite: true);
            File.Copy(baseEsp, tamperEsp, overwrite: true);
            DualBootInstallerDiskHelper.DeleteEspFile(missingEsp, 2048UL, "EFI/BASALT/NET.EXE");
            DualBootInstallerDiskHelper.TamperEspFileByte(tamperEsp, 2048UL, "EFI/BASALT/CONSOLE.EXE");
            DualBootInstallerDiskHelper.BuildAppendedSipHashBypassEsp(baseEsp, appendedEsp, "CONSOLE.EXE");
            foreach (string p in new[] { missingLog, tamperLog, appendedLog })
            {
                if (File.Exists(p))
                {
                    File.Delete(p);
                }
            }

            foreach ((string label, string espPath, string logPath) in new[]
            {
                ("missing NET.EXE", missingEsp, missingLog),
                ("tampered CONSOLE.EXE", tamperEsp, tamperLog),
                ("appended post-signature CONSOLE.EXE hash", appendedEsp, appendedLog)
            })
            {
                List<string> args = BuildCommonArm64Args(firmwarePath, isPflashRaw, espPath, logPath, enableSmmuV3: true);
                using Process proc = StartQemu(qemuPath, args, repoRoot);
                try
                {
                    var sw = Stopwatch.StartNew();
                    string output = string.Empty;
                    while (sw.ElapsedMilliseconds < 20000)
                    {
                        if (File.Exists(logPath))
                        {
                            using var sr = new StreamReader(new FileStream(logPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite));
                            output = sr.ReadToEnd();
                            if (output.Contains("gate=boot_set_auth status=fail", StringComparison.Ordinal))
                            {
                                break;
                            }
                        }
                        if (proc.HasExited)
                        {
                            break;
                        }
                        Thread.Sleep(200);
                    }
                    if (!proc.HasExited)
                    {
                        proc.Kill(entireProcessTree: true);
                        proc.WaitForExit(3000);
                    }
                    if (File.Exists(logPath))
                    {
                        using var sr = new StreamReader(new FileStream(logPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite));
                        output = sr.ReadToEnd();
                    }
                    if (!output.Contains("gate=boot_set_auth status=fail", StringComparison.Ordinal) ||
                        output.Contains("gate=root_handoff", StringComparison.Ordinal) ||
                        output.Contains("[PASS] BOOT_READY", StringComparison.Ordinal))
                    {
                        Console.Error.WriteLine(output);
                        throw new InvalidOperationException($"ARM64 pre-execution boot-set auth failed to reject {label} before root_handoff");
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
            Console.WriteLine("[VERIFY] QEMU ARM64 pre-execution boot-set auth rejection ok (missing NET.EXE + tampered CONSOLE.EXE halted before Supervisor)");
        }

        /// <summary>Boots ARM64 Shippable Base OS with NVMe, Intel e1000e behind SMMUv3, xHCI USB keyboard, and QMP, fetches an HTTPS TLS 1.3 payload and writes a file to BasaltFS, syncs, halts cleanly, and verifies on-disk persistence.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="qemuPath">Path to qemu-system-aarch64.</param>
        /// <param name="firmwarePath">Path to edk2-aarch64 firmware.</param>
        /// <param name="isPflashRaw">True to attach firmware via pflash.</param>
        /// <param name="baseEsp">Path to artifacts/basalt-arm64-base-esp.img.</param>
        private static void RunArm64BaseInteractiveNvmeCheck(
            string repoRoot,
            string qemuPath,
            string firmwarePath,
            bool isPflashRaw,
            string baseEsp)
        {
            string nvmeImg = Path.Combine(repoRoot, "artifacts", "basalt-arm64-base-nvme.img");
            string serialLog = Path.Combine(repoRoot, "artifacts", "serial-arm64-base-boot.log");
            string qmpSock = Path.Combine(repoRoot, "artifacts", "qmp-arm64-base-boot.sock");
            PrepareDiskAndLog(nvmeImg, serialLog);
            if (File.Exists(qmpSock))
            {
                File.Delete(qmpSock);
            }

            string testCaImg = Path.Combine(repoRoot, "artifacts", "test-ca-arm64.img");
            DualBootInstallerDiskHelper.BuildTestCaDisk(testCaImg, Tls13TestServer.TrustedRootCertDer);
            using var ioHarness = new QemuIoPeerHarness(repoRoot, enableHidQmp: false);
            List<string> args = BuildCommonArm64Args(firmwarePath, isPflashRaw, baseEsp, serialLog, enableSmmuV3: true);
            args.AddRange([
                "-device", "ramfb",
                "-drive", $"if=none,id=nvmedisk,format=raw,cache=unsafe,aio=threads,file={nvmeImg}",
                "-device", "nvme,drive=nvmedisk,serial=basaltdata",
                "-netdev", $"socket,id=net0,udp=127.0.0.1:{ioHarness.HostPort},localaddr=127.0.0.1:{ioHarness.QemuPort}",
                "-device", "e1000e,netdev=net0,rombar=0",
                "-device", "qemu-xhci,id=xhci,msix=on",
                "-device", "usb-kbd,bus=xhci.0",
                "-drive", $"if=none,id=testcadisk,format=raw,snapshot=on,file={testCaImg}",
                "-device", "ich9-ahci,id=ahci0",
                "-device", "ide-hd,drive=testcadisk,bus=ahci0.0",
                "-qmp", $"unix:{qmpSock},server=on,wait=off"
            ]);

            Console.WriteLine("[VERIFY] Launching QEMU ARM64 (TCG) for Shippable Base OS interactive (ramfb+NVMe+e1000e+xHCI)...");
            using Process proc = StartQemu(qemuPath, args, repoRoot);
            try
            {
                WaitForSerialMarker(proc, serialLog, "[PASS] BOOT_READY", 90000);
                SendQmpCommandLines(
                    qmpSock,
                    [
                        "volume mount testca backend:ahci fstype:fat32 ro:true",
                        "file copy /volumes/testca/TESTCA.DER to:/system/keys/ca-bundle.der",
                        "net dhcp",
                        "net fetch https://pkg.basalt.os/v1/index.json out:/users/default/work/arm64_https.json",
                        "pkg install https://pkg.basalt.os/pkgs/acme.kvstore-1.0.0.bpkg"
                    ]);
                ioHarness.WaitForHttpsResponses(2, 60000);
                Thread.Sleep(2500);
                SendQmpCommandLines(
                    qmpSock,
                    [
                        "pkg info acme.kvstore",
                        "service list",
                        "file write /users/default/work/arm64_long_persistence_check.txt text:\"arm64_nvme_ok\"",
                        "file info /users/default/work/arm64_long_persistence_check.txt",
                        "volume sync",
                        "system halt"
                    ]);

                if (!proc.WaitForExit(30000))
                {
                    proc.Kill(entireProcessTree: true);
                    throw new InvalidOperationException("ARM64 Shippable Base OS did not halt after `system halt`");
                }
                proc.WaitForExit();
                string serialOutput = File.ReadAllText(serialLog);
                if (proc.ExitCode != 0 || !serialOutput.Contains(PassExitMarker, StringComparison.Ordinal))
                {
                    Console.Error.WriteLine(serialOutput);
                    throw new InvalidOperationException($"ARM64 Shippable Base OS expected exit 0 and pass banner, got exit={proc.ExitCode}");
                }

                List<TelemetryEvent> events = TelemetryParser.Parse(serialOutput);
                AssertCommonArm64EarlyBootEvents(events, "arm64-base-boot");
                TelemetryEvent handoff = TelemetryParser.RequirePass(events, "boot", "root_handoff");
                if (handoff.GetUInt64("images_verified") != 7)
                {
                    throw new InvalidOperationException($"ARM64 Base OS interactive expected images_verified=7, got {handoff.GetUInt64("images_verified")}");
                }
                AssertAuditEvent(TelemetryParser.RequirePass(events, "boot", "audit"), expectTasksZero: false, expectVmosZero: false, expectLiveNonZero: true);

                byte[] diskBytes = DualBootInstallerDiskHelper.ReadBasaltPartitionPrefixBytes(nvmeImg, 16 * 1024 * 1024);
                ulong sb0 = BitConverter.ToUInt64(diskBytes, 0);
                ulong sb1 = BitConverter.ToUInt64(diskBytes, 4096);
                if (sb0 != 0xBA5A174653563031UL && sb1 != 0xBA5A174653563031UL)
                {
                    throw new InvalidOperationException($"ARM64 Base OS NVMe disk missing BasaltFS superblock magic (sb0=0x{sb0:X16}, sb1=0x{sb1:X16})");
                }
                ReadOnlySpan<byte> diskSpan = diskBytes.AsSpan();
                if (diskSpan.IndexOf("arm64_nvme_ok"u8) < 0 ||
                    diskSpan.IndexOf("basalt_pkg_index_v1"u8) < 0 ||
                    diskSpan.IndexOf("PKGGRNT1"u8) < 0 ||
                    diskSpan.IndexOf("acme.kvstore"u8) < 0)
                {
                    throw new InvalidOperationException("ARM64 Base OS NVMe disk missing persisted file, HTTPS payload, or signed acme.kvstore package");
                }
                Console.WriteLine("[VERIFY] QEMU ARM64 Shippable Base OS interactive (ramfb+NVMe+e1000e HTTPS+xHCI+BasaltFS persistence) ok (images=7, delta=0)");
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

        /// <summary>Boots ARM64 Shippable Base OS with SATA AHCI, xHCI USB keyboard, and QMP, writes files across BLK.AHCI restart, syncs, halts cleanly, and verifies on-disk persistence.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="qemuPath">Path to qemu-system-aarch64.</param>
        /// <param name="firmwarePath">Path to edk2-aarch64 firmware.</param>
        /// <param name="isPflashRaw">True to attach firmware via pflash.</param>
        /// <param name="baseEsp">Path to artifacts/basalt-arm64-base-esp.img.</param>
        private static void RunArm64BaseSataAhciCheck(
            string repoRoot,
            string qemuPath,
            string firmwarePath,
            bool isPflashRaw,
            string baseEsp)
        {
            string sataImg = Path.Combine(repoRoot, "artifacts", "basalt-arm64-base-sata.img");
            string serialLog = Path.Combine(repoRoot, "artifacts", "serial-arm64-base-sata.log");
            string qmpSock = Path.Combine(repoRoot, "artifacts", "qmp-arm64-base-sata.sock");
            PrepareDiskAndLog(sataImg, serialLog);
            if (File.Exists(qmpSock))
            {
                File.Delete(qmpSock);
            }

            List<string> args = BuildCommonArm64Args(firmwarePath, isPflashRaw, baseEsp, serialLog, enableSmmuV3: true);
            args.AddRange([
                "-device", "ramfb",
                "-device", "ich9-ahci,id=ahci",
                "-drive", $"if=none,id=satadisk,format=raw,cache=unsafe,aio=threads,file={sataImg}",
                "-device", "ide-hd,drive=satadisk,bus=ahci.0,serial=basaltdata",
                "-device", "qemu-xhci,id=xhci,msix=on",
                "-device", "usb-kbd,bus=xhci.0",
                "-qmp", $"unix:{qmpSock},server=on,wait=off"
            ]);

            Console.WriteLine("[VERIFY] Launching QEMU ARM64 (TCG) for Shippable Base OS SATA AHCI (ramfb+AHCI+xHCI)...");
            using Process proc = StartQemu(qemuPath, args, repoRoot);
            try
            {
                WaitForSerialMarker(proc, serialLog, "[PASS] BOOT_READY", 90000);
                SendQmpCommandLines(
                    qmpSock,
                    [
                        "file write /users/default/work/sata.txt text:\"arm64_ahci_ok\"",
                        "service restart BLK.AHCI",
                        "file write /users/default/work/sata2.txt text:\"arm64_respawn_ok\"",
                        "volume sync",
                        "system halt"
                    ]);

                if (!proc.WaitForExit(30000))
                {
                    proc.Kill(entireProcessTree: true);
                    throw new InvalidOperationException("ARM64 Shippable Base OS SATA AHCI did not halt after `system halt`");
                }
                proc.WaitForExit();
                string serialOutput = File.ReadAllText(serialLog);
                if (proc.ExitCode != 0 || !serialOutput.Contains(PassExitMarker, StringComparison.Ordinal))
                {
                    Console.Error.WriteLine(serialOutput);
                    throw new InvalidOperationException($"ARM64 Shippable Base OS SATA AHCI expected exit 0 and pass banner, got exit={proc.ExitCode}");
                }

                List<TelemetryEvent> events = TelemetryParser.Parse(serialOutput);
                AssertCommonArm64EarlyBootEvents(events, "arm64-base-sata");
                TelemetryEvent handoff = TelemetryParser.RequirePass(events, "boot", "root_handoff");
                if (handoff.GetUInt64("images_verified") != 7)
                {
                    throw new InvalidOperationException($"ARM64 Base OS SATA AHCI expected images_verified=7, got {handoff.GetUInt64("images_verified")}");
                }
                AssertAuditEvent(TelemetryParser.RequirePass(events, "boot", "audit"), expectTasksZero: false, expectVmosZero: false, expectLiveNonZero: true);

                byte[] diskBytes = DualBootInstallerDiskHelper.ReadBasaltPartitionPrefixBytes(sataImg, 16 * 1024 * 1024);
                ulong sb0 = BitConverter.ToUInt64(diskBytes, 0);
                ulong sb1 = BitConverter.ToUInt64(diskBytes, 4096);
                if (sb0 != 0xBA5A174653563031UL && sb1 != 0xBA5A174653563031UL)
                {
                    throw new InvalidOperationException($"ARM64 Base OS SATA disk missing BasaltFS superblock magic (sb0=0x{sb0:X16}, sb1=0x{sb1:X16})");
                }
                ReadOnlySpan<byte> diskSpan = diskBytes.AsSpan();
                if (diskSpan.IndexOf("arm64_ahci_ok"u8) < 0 || diskSpan.IndexOf("arm64_respawn_ok"u8) < 0)
                {
                    throw new InvalidOperationException("ARM64 Base OS SATA disk missing persisted file payloads");
                }
                Console.WriteLine("[VERIFY] QEMU ARM64 Shippable Base OS SATA AHCI (ramfb+AHCI+xHCI+BasaltFS persistence) ok (images=7, delta=0)");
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

        /// <summary>Boots ARM64 Shippable Base OS from usb-storage behind SMMUv3, installs non-destructively onto a dual-boot GPT NVMe disk preserving Windows partitions and bootmgfw.efi, detaches USB, and cold-boots BOOTAA64.EFI directly from NVMe.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="qemuPath">Path to qemu-system-aarch64.</param>
        /// <param name="firmwarePath">Path to edk2-aarch64 firmware.</param>
        /// <param name="isPflashRaw">True to attach firmware via pflash.</param>
        /// <param name="baseEsp">Path to artifacts/basalt-arm64-base-esp.img.</param>
        private static void RunArm64UsbInstallerCheck(
            string repoRoot,
            string qemuPath,
            string firmwarePath,
            bool isPflashRaw,
            string baseEsp)
        {
            string usbImg = Path.Combine(repoRoot, "artifacts", "basalt-arm64-usb-installer.img");
            string targetNvme = Path.Combine(repoRoot, "artifacts", "basalt-arm64-dualboot-nvme.img");
            string serialInstall = Path.Combine(repoRoot, "artifacts", "serial-arm64-usb-install.log");
            string serialCold = Path.Combine(repoRoot, "artifacts", "serial-arm64-nvme-cold.log");
            string qmpSock = Path.Combine(repoRoot, "artifacts", "qmp-arm64-usb-install.sock");

            DualBootInstallerDiskHelper.BuildUsbInstallerDisk(baseEsp, usbImg);
            DualBootInstallerDiskHelper.BuildDualBootTargetDisk(targetNvme, out byte[] foreignCanarySha256, isArm64: true);

            if (File.Exists(serialInstall))
            {
                File.Delete(serialInstall);
            }
            if (File.Exists(qmpSock))
            {
                File.Delete(qmpSock);
            }

            string armTestCaImg = Path.Combine(repoRoot, "artifacts", "test-ca-arm64-ota.img");
            DualBootInstallerDiskHelper.BuildTestCaDisk(armTestCaImg, Tls13TestServer.TrustedRootCertDer);
            using (var otaHarness = new QemuIoPeerHarness(repoRoot, enableHidQmp: false))
            {
                List<string> installArgs = BuildArm64UsbOrNvmeArgs(firmwarePath, isPflashRaw, serialInstall, qmpSock, usbImg, targetNvme, bootFromNvme: false);
                installArgs.AddRange([
                    "-drive", $"if=none,id=testcadisk,format=raw,snapshot=on,file={armTestCaImg}",
                    "-device", "ich9-ahci,id=ahci0",
                    "-device", "ide-hd,drive=testcadisk,bus=ahci0.0",
                    "-netdev", $"socket,id=net0,udp=127.0.0.1:{otaHarness.HostPort},localaddr=127.0.0.1:{otaHarness.QemuPort}",
                    "-device", "e1000e,netdev=net0,rombar=0"
                ]);
                Console.WriteLine("[VERIFY] Launching QEMU ARM64 (TCG+SMMUv3) USB live installer + HTTPS OTA -> dual-boot NVMe...");
                using (Process proc = StartQemu(qemuPath, installArgs, repoRoot))
                {
                    try
                    {
                        WaitForSerialMarker(proc, serialInstall, "[PASS] BOOT_READY", 150000);
                        SendQmpCommandLines(
                            qmpSock,
                            [
                                "install inspect",
                                "install run target:nvme"
                            ],
                            interCommandDelayMs: 6000);
                        Thread.Sleep(10000);
                        SendQmpCommandLines(
                            qmpSock,
                            [
                                "volume mount testca backend:ahci fstype:fat32 ro:true",
                                "file copy /volumes/testca/TESTCA.DER to:/system/keys/ca-bundle.der",
                                "net dhcp",
                                "install update https://pkg.basalt.os/v1/ota-tampered.bpkg target:nvme",
                                "install update https://pkg.basalt.os/v1/ota-old-arm64.bpkg target:nvme"
                            ],
                            interCommandDelayMs: 6000);
                        otaHarness.WaitForHttpsResponses(2, 60000);
                        Thread.Sleep(2000);
                        SendQmpCommandLines(
                            qmpSock,
                            [
                                "install update https://pkg.basalt.os/v1/ota-arm64.bpkg target:nvme"
                            ]);
                        otaHarness.WaitForHttpsResponses(3, 90000);
                        Thread.Sleep(8000);
                        SendQmpCommandLines(qmpSock, ["system halt"]);
                        if (!proc.WaitForExit(120000))
                        {
                            proc.Kill(entireProcessTree: true);
                            throw new InvalidOperationException("ARM64 USB installer did not power off after `install run` + HTTPS OTA `install update` + `system halt`");
                        }
                        proc.WaitForExit();
                        string serialOut = File.ReadAllText(serialInstall);
                        if (proc.ExitCode != 0 || !serialOut.Contains(PassExitMarker, StringComparison.Ordinal))
                        {
                            Console.Error.WriteLine(serialOut);
                            throw new InvalidOperationException($"ARM64 USB installer expected exit 0 and pass banner, got exit={proc.ExitCode}");
                        }
                        List<TelemetryEvent> events = TelemetryParser.Parse(serialOut);
                        AssertCommonArm64EarlyBootEvents(events, "arm64-usb-install");
                        AssertAuditEvent(TelemetryParser.RequirePass(events, "boot", "audit"), expectTasksZero: false, expectVmosZero: false, expectLiveNonZero: true);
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
            }

            DualBootInstallerDiskHelper.VerifyDualBootPreservationAndInstall(targetNvme, foreignCanarySha256, isArm64: true);
            DualBootInstallerDiskHelper.ReadEspSlotState(
                targetNvme,
                DualBootInstallerDiskHelper.TargetEspFirstLba,
                out uint armStagedState,
                out ulong armStagedSeq,
                out uint armStagedAttempts,
                out ulong armStagedPending,
                out ulong armStagedConfirmed);
            if (armStagedState != 1u || armStagedAttempts != 1u || armStagedPending == 0UL)
            {
                throw new InvalidOperationException($"ARM64 expected TrialPending OTA slot after `install update`, got state={armStagedState} attempts={armStagedAttempts} pending={armStagedPending}");
            }
            string armActiveVerBefore = DualBootInstallerDiskHelper.ReadEspBootCfgVersion(targetNvme, DualBootInstallerDiskHelper.TargetEspFirstLba, "EFI/BASALT/BOOT.CFG");
            string armNextVer = DualBootInstallerDiskHelper.ReadEspBootCfgVersion(targetNvme, DualBootInstallerDiskHelper.TargetEspFirstLba, "EFI/BASALT.NEXT/BOOT.CFG");
            if (armActiveVerBefore != "1.0.0" || armNextVer != "1.0.1")
            {
                throw new InvalidOperationException($"ARM64 expected versions active=1.0.0 next=1.0.1 before trial boot, got active={armActiveVerBefore} next={armNextVer}");
            }
            string armStagedBackup = Path.Combine(repoRoot, "artifacts", "basalt-arm64-dualboot-nvme-staged.img");
            File.Copy(targetNvme, armStagedBackup, overwrite: true);
            Console.WriteLine($"[VERIFY] ARM64 dual-boot NVMe preservation verified (Windows partition SHA-256 + bootmgfw.efi intact, BASALT.NEXT TrialPending seq={armStagedSeq})");

            if (File.Exists(serialCold))
            {
                File.Delete(serialCold);
            }
            List<string> coldArgs = BuildArm64UsbOrNvmeArgs(firmwarePath, isPflashRaw, serialCold, qmpSock, null, targetNvme, bootFromNvme: true);
            Console.WriteLine("[VERIFY] Launching QEMU ARM64 (TCG+SMMUv3) trial boot + auto-promotion from installed NVMe alone...");
            using (Process coldProc = StartQemu(qemuPath, coldArgs, repoRoot))
            {
                try
                {
                    WaitForSerialMarker(coldProc, serialCold, "[PASS] BOOT_READY", 150000);
                    Thread.Sleep(6000);
                    SendQmpCommandLines(
                        qmpSock,
                        [
                            "install status",
                            "file write /users/default/work/arm64_keep.txt text:\"arm64_reinstall_kept\"",
                            "volume sync",
                            "system halt"
                        ],
                        interCommandDelayMs: 3000);
                    if (!coldProc.WaitForExit(90000))
                    {
                        coldProc.Kill(entireProcessTree: true);
                        throw new InvalidOperationException("ARM64 installed NVMe cold boot did not power off after `system halt`");
                    }
                    coldProc.WaitForExit();
                    string coldOut = File.ReadAllText(serialCold);
                    if (coldProc.ExitCode != 0 || !coldOut.Contains(PassExitMarker, StringComparison.Ordinal))
                    {
                        Console.Error.WriteLine(coldOut);
                        throw new InvalidOperationException($"ARM64 installed NVMe cold boot expected exit 0 and pass banner, got exit={coldProc.ExitCode}");
                    }
                    List<TelemetryEvent> coldEvents = TelemetryParser.Parse(coldOut);
                    AssertCommonArm64EarlyBootEvents(coldEvents, "arm64-nvme-cold");
                    TelemetryEvent coldAuth = TelemetryParser.RequirePass(coldEvents, "early_boot", "boot_set_auth");
                    if (coldAuth.GetUInt64("slot") != 2 || coldAuth.GetUInt64("strict") != 1 || coldAuth.GetUInt64("verified_sips") != 7)
                    {
                        throw new InvalidOperationException($"ARM64 trial boot expected boot_set_auth slot=2 strict=1 verified_sips=7, got slot={coldAuth.GetUInt64("slot")}");
                    }
                    if (TelemetryParser.RequirePass(coldEvents, "boot", "root_handoff").GetUInt64("images_verified") != 7)
                    {
                        throw new InvalidOperationException("ARM64 installed NVMe cold boot expected images_verified=7");
                    }
                    AssertAuditEvent(TelemetryParser.RequirePass(coldEvents, "boot", "audit"), expectTasksZero: false, expectVmosZero: false, expectLiveNonZero: true);
                    Console.WriteLine("[VERIFY] QEMU ARM64 USB-to-NVMe dual-boot install + trial NVMe boot behind SMMUv3 ok (slot=2, images=7, delta=0)");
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
            DualBootInstallerDiskHelper.ReadEspSlotState(
                targetNvme,
                DualBootInstallerDiskHelper.TargetEspFirstLba,
                out uint armPromotedState,
                out ulong armPromotedSeq,
                out _,
                out ulong armPromotedPending,
                out ulong armPromotedConfirmed);
            if (armPromotedState != 0u || armPromotedPending != 0UL || armPromotedConfirmed != armStagedPending)
            {
                throw new InvalidOperationException($"ARM64 expected Confirmed slot after trial boot health check, got state={armPromotedState} pending={armPromotedPending} confirmed={armPromotedConfirmed} expected={armStagedPending}");
            }
            DualBootInstallerDiskHelper.VerifyForeignFallbackBackupIntact(targetNvme, isArm64: true);
            string armActiveVerAfter = DualBootInstallerDiskHelper.ReadEspBootCfgVersion(targetNvme, DualBootInstallerDiskHelper.TargetEspFirstLba, "EFI/BASALT/BOOT.CFG");
            string armPrevVerAfter = DualBootInstallerDiskHelper.ReadEspBootCfgVersion(targetNvme, DualBootInstallerDiskHelper.TargetEspFirstLba, "EFI/BASALT.PREV/BOOT.CFG");
            if (armActiveVerAfter != "1.0.1" || armPrevVerAfter != "1.0.0")
            {
                throw new InvalidOperationException($"ARM64 expected versions active=1.0.1 prev=1.0.0 after promotion, got active={armActiveVerAfter} prev={armPrevVerAfter}");
            }

            string serialArmReinstall = Path.Combine(repoRoot, "artifacts", "serial-arm64-reinstall.log");
            string sockArmReinstall = Path.Combine(repoRoot, "artifacts", "ser-arm64-reinstall.sock");
            foreach (string p in new[] { serialArmReinstall, sockArmReinstall, qmpSock })
            {
                if (File.Exists(p))
                {
                    File.Delete(p);
                }
            }
            List<string> armReArgs = BuildArm64UsbOrNvmeArgs(firmwarePath, isPflashRaw, serialArmReinstall, qmpSock, usbImg, targetNvme, bootFromNvme: false, serialSock: sockArmReinstall);
            Console.WriteLine("[VERIFY] Launching QEMU ARM64 (TCG+SMMUv3) USB reinstall onto existing dual-boot NVMe...");
            using (Process reProc = StartQemu(qemuPath, armReArgs, repoRoot))
            {
                try
                {
                    WaitForSerialMarker(reProc, serialArmReinstall, "[PASS] BOOT_READY", 150000);
                    QemuCheckRunner.SendSerialCommandLines(sockArmReinstall, ["install run target:nvme", "system halt"], interCommandDelayMs: 6000);
                    if (!reProc.WaitForExit(120000))
                    {
                        reProc.Kill(entireProcessTree: true);
                        throw new InvalidOperationException("ARM64 reinstall did not power off cleanly");
                    }
                    reProc.WaitForExit();
                    string reOut = File.ReadAllText(serialArmReinstall);
                    if (reProc.ExitCode != 0 || !reOut.Contains("kept", StringComparison.Ordinal))
                    {
                        Console.Error.WriteLine(reOut);
                        throw new InvalidOperationException($"ARM64 reinstall expected exit 0 and 'data kept', got exit={reProc.ExitCode}");
                    }
                }
                finally
                {
                    if (!reProc.HasExited)
                    {
                        reProc.Kill(entireProcessTree: true);
                    }
                    foreach (string p in new[] { qmpSock, sockArmReinstall })
                    {
                        if (File.Exists(p))
                        {
                            File.Delete(p);
                        }
                    }
                }
            }
            DualBootInstallerDiskHelper.VerifyForeignFallbackBackupIntact(targetNvme, isArm64: true);
            DualBootInstallerDiskHelper.ReadEspSlotState(
                targetNvme,
                DualBootInstallerDiskHelper.TargetEspFirstLba,
                out uint armReState,
                out ulong armReSeq,
                out _,
                out _,
                out ulong armReConfirmed);
            if (armReState != 0u || armReConfirmed != armPromotedConfirmed || armReSeq <= armPromotedSeq)
            {
                throw new InvalidOperationException($"ARM64 reinstall lost BASALT.SLOT floor/seq: state={armReState} seq={armReSeq} confirmed={armReConfirmed}");
            }

            string serialArmVerifyKeep = Path.Combine(repoRoot, "artifacts", "serial-arm64-reinstall-keep.log");
            string sockArmVerifyKeep = Path.Combine(repoRoot, "artifacts", "ser-arm64-reinstall-keep.sock");
            foreach (string p in new[] { serialArmVerifyKeep, sockArmVerifyKeep, qmpSock })
            {
                if (File.Exists(p))
                {
                    File.Delete(p);
                }
            }
            List<string> armKeepArgs = BuildArm64UsbOrNvmeArgs(firmwarePath, isPflashRaw, serialArmVerifyKeep, qmpSock, null, targetNvme, bootFromNvme: true, serialSock: sockArmVerifyKeep);
            using (Process keepProc = StartQemu(qemuPath, armKeepArgs, repoRoot))
            {
                try
                {
                    WaitForSerialMarker(keepProc, serialArmVerifyKeep, "[PASS] BOOT_READY", 150000);
                    QemuCheckRunner.SendSerialCommandLines(sockArmVerifyKeep, ["file read /users/default/work/arm64_keep.txt", "system halt"], interCommandDelayMs: 2000);
                    if (!keepProc.WaitForExit(90000))
                    {
                        keepProc.Kill(entireProcessTree: true);
                        throw new InvalidOperationException("ARM64 post-reinstall verification boot did not power off cleanly");
                    }
                    keepProc.WaitForExit();
                    string keepOut = File.ReadAllText(serialArmVerifyKeep);
                    if (keepProc.ExitCode != 0 || !keepOut.Contains("arm64_reinstall_kept", StringComparison.Ordinal))
                    {
                        Console.Error.WriteLine(keepOut);
                        throw new InvalidOperationException("ARM64 reinstall lost /users/default/work/arm64_keep.txt");
                    }
                }
                finally
                {
                    if (!keepProc.HasExited)
                    {
                        keepProc.Kill(entireProcessTree: true);
                    }
                    foreach (string p in new[] { qmpSock, sockArmVerifyKeep })
                    {
                        if (File.Exists(p))
                        {
                            File.Delete(p);
                        }
                    }
                }
            }
            Console.WriteLine("[VERIFY] QEMU ARM64 reinstall preserved BasaltFS user file, BASALT.SLOT floor, and BOOTAA64.OLD ok");

            string armFaultUnconfirmed = Path.Combine(repoRoot, "artifacts", "basalt-arm64-dualboot-nvme-unconfirmed.img");
            string serialArmRollback = Path.Combine(repoRoot, "artifacts", "serial-arm64-nvme-rollback.log");
            File.Copy(armStagedBackup, armFaultUnconfirmed, overwrite: true);
            DualBootInstallerDiskHelper.WriteEspSlotState(armFaultUnconfirmed, DualBootInstallerDiskHelper.TargetEspFirstLba, 2u, armStagedSeq + 1UL, 0u, armStagedPending, armStagedConfirmed);
            if (File.Exists(serialArmRollback))
            {
                File.Delete(serialArmRollback);
            }
            List<string> rbArgs = BuildArm64UsbOrNvmeArgs(firmwarePath, isPflashRaw, serialArmRollback, qmpSock, null, armFaultUnconfirmed, bootFromNvme: true);
            Console.WriteLine("[VERIFY] Launching QEMU ARM64 (TCG+SMMUv3) unconfirmed trial automatic rollback check...");
            using (Process rbProc = StartQemu(qemuPath, rbArgs, repoRoot))
            {
                try
                {
                    WaitForSerialMarker(rbProc, serialArmRollback, "[PASS] BOOT_READY", 150000);
                    SendQmpCommandLines(qmpSock, ["system halt"], interCommandDelayMs: 1000);
                    if (!rbProc.WaitForExit(90000))
                    {
                        rbProc.Kill(entireProcessTree: true);
                        throw new InvalidOperationException("ARM64 unconfirmed trial rollback did not power off after `system halt`");
                    }
                    rbProc.WaitForExit();
                    string rbOut = File.ReadAllText(serialArmRollback);
                    List<TelemetryEvent> rbEvents = TelemetryParser.Parse(rbOut);
                    TelemetryEvent rbAuth = TelemetryParser.RequirePass(rbEvents, "early_boot", "boot_set_auth");
                    if (rbAuth.GetUInt64("slot") != 0 || rbAuth.GetUInt64("strict") != 1 || rbAuth.GetUInt64("verified_sips") != 7)
                    {
                        throw new InvalidOperationException($"ARM64 rollback expected slot=0 strict=1 verified_sips=7, got slot={rbAuth.GetUInt64("slot")}");
                    }
                }
                finally
                {
                    if (!rbProc.HasExited)
                    {
                        rbProc.Kill(entireProcessTree: true);
                    }
                    if (File.Exists(qmpSock))
                    {
                        File.Delete(qmpSock);
                    }
                }
            }
            DualBootInstallerDiskHelper.ReadEspSlotState(
                armFaultUnconfirmed,
                DualBootInstallerDiskHelper.TargetEspFirstLba,
                out uint armRbState,
                out _,
                out _,
                out _,
                out _);
            if (armRbState != 3u)
            {
                throw new InvalidOperationException($"ARM64 rollback expected BASALT.SLOT state=RolledBack(3), got {armRbState}");
            }
            DualBootInstallerDiskHelper.VerifyForeignFallbackBackupIntact(armFaultUnconfirmed, isArm64: true);
            Console.WriteLine("[VERIFY] QEMU ARM64 unconfirmed trial automatic rollback ok (slot=0, state=RolledBack, BOOTAA64.OLD intact)");
        }

        /// <summary>Verifies ARM64 blank-disk ISO install, MBR refusal with unchanged SHA-256, confirm:erase override, unrecognized BasaltFS volume preservation, and explicit format.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="qemuPath">Path to qemu-system-aarch64.</param>
        /// <param name="firmwarePath">Path to edk2-aarch64 firmware.</param>
        /// <param name="isPflashRaw">True to attach firmware via pflash.</param>
        private static void RunArm64InstallRefusalAndUnrecognizedVolumeCheck(
            string repoRoot,
            string qemuPath,
            string firmwarePath,
            bool isPflashRaw)
        {
            string baseIso = Path.Combine(repoRoot, "artifacts", "basalt-arm64-base.iso");
            string tmpDir = Path.Combine(Path.GetTempPath(), "basalt-arm64-safety-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tmpDir);
            try
            {
                string serLog = Path.Combine(tmpDir, "serial.log");
                string serSock = Path.Combine(tmpDir, "serial.sock");

                string RunArm64IsoOrNvme(string nvmePath, bool attachIso, string[] cmds, int delayMs)
                {
                    foreach (string p in new[] { serLog, serSock })
                    {
                        if (File.Exists(p))
                        {
                            File.Delete(p);
                        }
                    }
                    var args = new List<string>
                    {
                        "-nodefaults", "-display", "none", "-monitor", "none", "-no-reboot",
                        "-machine", "virt,gic-version=3,its=on,iommu=smmuv3",
                        "-cpu", "max", "-smp", "4", "-m", "512M"
                    };
                    if (isPflashRaw)
                    {
                        args.AddRange(["-drive", $"if=pflash,format=raw,readonly=on,file={firmwarePath}"]);
                    }
                    else
                    {
                        args.AddRange(["-bios", firmwarePath]);
                    }
                    args.AddRange([
                        "-drive", $"if=none,id=nvmedisk,format=raw,cache=unsafe,aio=threads,file={nvmePath}",
                        "-device", "nvme,drive=nvmedisk,serial=ARM64001,bootindex=1"
                    ]);
                    if (attachIso)
                    {
                        args.AddRange([
                            "-device", "virtio-scsi-pci,id=scsi0",
                            "-drive", $"if=none,id=cd0,media=cdrom,readonly=on,file={baseIso}",
                            "-device", "scsi-cd,bus=scsi0.0,drive=cd0,bootindex=2"
                        ]);
                    }
                    args.AddRange([
                        "-chardev", $"socket,id=ser0,path={serSock},server=on,wait=off,logfile={serLog}",
                        "-serial", "chardev:ser0"
                    ]);
                    using Process proc = StartQemu(qemuPath, args, repoRoot);
                    try
                    {
                        WaitForSerialMarker(proc, serLog, "[PASS] BOOT_READY", 150000);
                        Thread.Sleep(1500);
                        QemuCheckRunner.SendSerialCommandLines(serSock, cmds, interCommandDelayMs: delayMs);
                        if (!proc.WaitForExit(120000))
                        {
                            proc.Kill(entireProcessTree: true);
                            throw new InvalidOperationException($"ARM64 disk safety boot timed out ({serLog})");
                        }
                        proc.WaitForExit();
                        string log = File.ReadAllText(serLog);
                        if (proc.ExitCode != 0 || !log.Contains(PassExitMarker, StringComparison.Ordinal))
                        {
                            Console.Error.WriteLine(log);
                            throw new InvalidOperationException($"ARM64 disk safety boot failed with exit={proc.ExitCode}");
                        }
                        return log;
                    }
                    finally
                    {
                        if (!proc.HasExited)
                        {
                            proc.Kill(entireProcessTree: true);
                        }
                        if (File.Exists(serSock))
                        {
                            File.Delete(serSock);
                        }
                    }
                }

                string blankNvme = Path.Combine(tmpDir, "arm64-blank.img");
                using (var fs = new FileStream(blankNvme, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    fs.SetLength(256L * 1024L * 1024L);
                }
                string blankLog = RunArm64IsoOrNvme(blankNvme, attachIso: true, ["install run", "system halt"], 5000);
                if (!blankLog.Contains("Notice: blank NVMe disk detected", StringComparison.Ordinal) ||
                    !blankLog.Contains("installed", StringComparison.Ordinal))
                {
                    Console.Error.WriteLine(blankLog);
                    throw new InvalidOperationException("ARM64 blank-disk ISO install did not emit hint and install cleanly");
                }

                string mbrNvme = Path.Combine(tmpDir, "arm64-mbr.img");
                DualBootInstallerDiskHelper.BuildMbrDisk(mbrNvme, out byte[] mbrShaBefore);
                string mbrRefuseLog = RunArm64IsoOrNvme(mbrNvme, attachIso: true, ["install inspect", "install run target:nvme", "system halt"], 2500);
                if (mbrRefuseLog.Contains("Notice: blank", StringComparison.Ordinal) ||
                    !mbrRefuseLog.Contains("mbr", StringComparison.Ordinal) ||
                    !mbrRefuseLog.Contains("needs_erase", StringComparison.Ordinal) ||
                    !mbrRefuseLog.Contains("has an MBR partition table", StringComparison.Ordinal))
                {
                    Console.Error.WriteLine(mbrRefuseLog);
                    throw new InvalidOperationException("ARM64 MBR disk refusal did not emit expected layout and refusal text");
                }
                if (!DualBootInstallerDiskHelper.ComputeFileSha256(mbrNvme).AsSpan().SequenceEqual(mbrShaBefore))
                {
                    throw new InvalidOperationException("NON-DESTRUCTIVE VIOLATION: ARM64 plain install modified MBR disk bytes");
                }

                string mbrEraseLog = RunArm64IsoOrNvme(mbrNvme, attachIso: true, ["install run target:nvme confirm:erase", "system halt"], 5000);
                if (!mbrEraseLog.Contains("installed", StringComparison.Ordinal))
                {
                    Console.Error.WriteLine(mbrEraseLog);
                    throw new InvalidOperationException("ARM64 confirm:erase failed to install onto MBR disk");
                }
                _ = RunArm64IsoOrNvme(mbrNvme, attachIso: false, ["volume sync", "system halt"], 2000);

                DualBootInstallerDiskHelper.CorruptBasaltSuperblocks(mbrNvme, out ulong pFirst, out ulong pCount, out byte[] partShaBefore);
                string unrecLog = RunArm64IsoOrNvme(mbrNvme, attachIso: false, ["volume status", "system status", "system halt"], 2000);
                if (!unrecLog.Contains("was not recognized and was left unchanged", StringComparison.Ordinal) ||
                    !unrecLog.Contains("RAMDisk (NVMe volume not recognized)", StringComparison.Ordinal))
                {
                    Console.Error.WriteLine(unrecLog);
                    throw new InvalidOperationException("ARM64 unrecognized BasaltFS did not print notice and held RAMDisk status");
                }
                if (!DualBootInstallerDiskHelper.ComputeRangeSha256(mbrNvme, pFirst, pCount).AsSpan().SequenceEqual(partShaBefore))
                {
                    throw new InvalidOperationException("NON-DESTRUCTIVE VIOLATION: ARM64 FS.EXE modified unrecognized BasaltFS partition");
                }

                _ = RunArm64IsoOrNvme(
                    mbrNvme,
                    attachIso: false,
                    [
                        "volume format confirm:yes",
                        "file write /users/default/work/arm64_fmt.txt text:\"arm64_unrec_fmt_ok\"",
                        "volume sync",
                        "system halt"
                    ],
                    2500);
                string verifyFmtLog = RunArm64IsoOrNvme(mbrNvme, attachIso: false, ["file read /users/default/work/arm64_fmt.txt", "system halt"], 2000);
                if (verifyFmtLog.Contains("was not recognized", StringComparison.Ordinal) ||
                    !verifyFmtLog.Contains("arm64_unrec_fmt_ok", StringComparison.Ordinal))
                {
                    Console.Error.WriteLine(verifyFmtLog);
                    throw new InvalidOperationException("ARM64 reformatted volume did not persist file across reboot");
                }
                Console.WriteLine("[VERIFY] QEMU ARM64 blank-disk ISO install + MBR refusal + confirm:erase + unrecognized BasaltFS protection ok");
            }
            finally
            {
                if (Directory.Exists(tmpDir))
                {
                    Directory.Delete(tmpDir, recursive: true);
                }
            }
        }

        /// <summary>Builds a qemu-system-aarch64 argument vector with SMMUv3, xHCI, usb-kbd, optional usb-storage live media, and dual-boot target NVMe disk.</summary>
        /// <param name="firmwarePath">Path to edk2-aarch64 firmware.</param>
        /// <param name="isPflashRaw">True to attach firmware via pflash.</param>
        /// <param name="serialLog">Serial log destination path.</param>
        /// <param name="qmpSock">QMP socket path.</param>
        /// <param name="usbInstallerImg">Optional 320 MB USB installer disk path.</param>
        /// <param name="nvmeTargetImg">256 MB target NVMe disk path.</param>
        /// <param name="bootFromNvme">True to boot directly from NVMe, false to boot from USB installer.</param>
        /// <param name="serialSock">Optional UNIX socket path for bidirectional serial UART commands.</param>
        /// <returns>Configured QEMU argument list.</returns>
        private static List<string> BuildArm64UsbOrNvmeArgs(
            string firmwarePath,
            bool isPflashRaw,
            string serialLog,
            string qmpSock,
            string? usbInstallerImg,
            string nvmeTargetImg,
            bool bootFromNvme,
            string? serialSock = null)
        {
            var args = new List<string>
            {
                "-nodefaults",
                "-display", "none",
                "-monitor", "none",
                "-no-reboot",
                "-machine", "virt,gic-version=3,its=on,iommu=smmuv3",
                "-cpu", "max",
                "-smp", "4",
                "-m", "512M"
            };
            if (isPflashRaw)
            {
                args.AddRange(["-drive", $"if=pflash,format=raw,readonly=on,file={firmwarePath}"]);
            }
            else
            {
                args.AddRange(["-bios", firmwarePath]);
            }
            args.AddRange([
                "-device", "ramfb",
                "-device", "qemu-xhci,id=xhci,msix=on",
                "-device", "usb-kbd,bus=xhci.0",
                "-drive", $"if=none,id=nvmedisk,format=raw,cache=unsafe,aio=threads,file={nvmeTargetImg}",
                "-device", bootFromNvme ? "nvme,drive=nvmedisk,serial=instdisk,bootindex=1" : "nvme,drive=nvmedisk,serial=instdisk",
                "-qmp", $"unix:{qmpSock},server=on,wait=off"
            ]);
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
            if (!string.IsNullOrEmpty(usbInstallerImg))
            {
                args.AddRange([
                    "-drive", $"if=none,id=usbstick,format=raw,cache=unsafe,aio=threads,file={usbInstallerImg}",
                    "-device", "usb-storage,bus=xhci.0,drive=usbstick,bootindex=1"
                ]);
            }
            return args;
        }

        /// <summary>Boots ARM64 Shippable Base OS in read-only Hardware Compatibility Check mode (profile=hwcheck auto_halt=1) behind SMMUv3 against a 64 MB SHA-256 canary NVMe disk and verifies zero bytes are modified on NVMe and ESP.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="qemuPath">Path to qemu-system-aarch64.</param>
        /// <param name="firmwarePath">Path to edk2-aarch64 firmware.</param>
        /// <param name="isPflashRaw">True to attach firmware via pflash.</param>
        /// <param name="baseEsp">Path to artifacts/basalt-arm64-base-esp.img.</param>
        private static void RunArm64BaseHwCheckReadOnlyCheck(
            string repoRoot,
            string qemuPath,
            string firmwarePath,
            bool isPflashRaw,
            string baseEsp)
        {
            string hwEsp = Path.Combine(repoRoot, "artifacts", "basalt-arm64-hwcheck-esp.img");
            string nvmeImg = Path.Combine(repoRoot, "artifacts", "basalt-arm64-hwcheck-nvme.img");
            string serialLog = Path.Combine(repoRoot, "artifacts", "serial-arm64-hwcheck.log");
            DualBootInstallerDiskHelper.BuildCustomBootCfgEsp(
                baseEsp,
                hwEsp,
                File.ReadAllText(Path.Combine(repoRoot, "artifacts", "obj", "BOOT.hwcheck.arm64.CFG")),
                out byte[] espShaBefore);
            DualBootInstallerDiskHelper.BuildCanaryRawDisk(nvmeImg, 64, out byte[] nvmeShaBefore);
            if (File.Exists(serialLog))
            {
                File.Delete(serialLog);
            }

            List<string> args = BuildCommonArm64Args(firmwarePath, isPflashRaw, hwEsp, serialLog, enableSmmuV3: true);
            args.AddRange([
                "-device", "ramfb",
                "-device", "qemu-xhci,id=xhci,msix=on",
                "-device", "usb-kbd,bus=xhci.0",
                "-drive", $"if=none,id=nvmedisk,format=raw,cache=unsafe,aio=threads,file={nvmeImg}",
                "-device", "nvme,drive=nvmedisk,serial=hwcanary"
            ]);

            Console.WriteLine("[VERIFY] Launching QEMU ARM64 (TCG+SMMUv3) Shippable Base OS profile=hwcheck read-only canary check...");
            using Process proc = StartQemu(qemuPath, args, repoRoot);
            try
            {
                if (!proc.WaitForExit(150000))
                {
                    proc.Kill(entireProcessTree: true);
                    throw new InvalidOperationException("ARM64 Shippable Base OS profile=hwcheck timed out waiting for PSCI auto_halt");
                }
                proc.WaitForExit();
                string serialOut = File.Exists(serialLog) ? File.ReadAllText(serialLog) : string.Empty;
                if (proc.ExitCode != 0 || !serialOut.Contains(PassExitMarker, StringComparison.Ordinal))
                {
                    Console.Error.WriteLine(serialOut);
                    throw new InvalidOperationException($"ARM64 profile=hwcheck expected exit 0 and pass banner, got exit={proc.ExitCode}");
                }
                List<TelemetryEvent> events = TelemetryParser.Parse(serialOut);
                AssertCommonArm64EarlyBootEvents(events, "arm64-hwcheck");
                TelemetryEvent hwEv = TelemetryParser.RequirePass(events, "boot", "hwcompat");
                if (hwEv.GetUInt64("readonly") != 1 ||
                    hwEv.GetUInt64("nvme") != 1 ||
                    hwEv.GetUInt64("xhci") != 1 ||
                    hwEv.GetUInt64("iommu") != 1 ||
                    hwEv.GetUInt64("images") != 7)
                {
                    Console.Error.WriteLine(serialOut);
                    throw new InvalidOperationException($"ARM64 profile=hwcheck hwcompat fields mismatch (ro={hwEv.GetUInt64("readonly")} nvme={hwEv.GetUInt64("nvme")} xhci={hwEv.GetUInt64("xhci")} iommu={hwEv.GetUInt64("iommu")} imgs={hwEv.GetUInt64("images")})");
                }
                TelemetryParser.RequirePass(events, "boot", "hwcompat_shutdown");
                AssertAuditEvent(TelemetryParser.RequirePass(events, "boot", "audit_hwcompat_final"), expectTasksZero: false, expectVmosZero: false, expectLiveNonZero: true);

                byte[] nvmeShaAfter = DualBootInstallerDiskHelper.ComputeFileSha256(nvmeImg);
                byte[] espShaAfter = DualBootInstallerDiskHelper.ComputeFileSha256(hwEsp);
                if (!nvmeShaAfter.AsSpan().SequenceEqual(nvmeShaBefore))
                {
                    throw new InvalidOperationException("READ-ONLY VIOLATION: ARM64 profile=hwcheck modified bytes on the 64 MB canary NVMe disk");
                }
                if (!espShaAfter.AsSpan().SequenceEqual(espShaBefore))
                {
                    throw new InvalidOperationException("READ-ONLY VIOLATION: ARM64 profile=hwcheck modified bytes on the boot ESP image");
                }
                Console.WriteLine("[VERIFY] QEMU ARM64 Shippable Base OS profile=hwcheck read-only ok (readonly=1, nvme=1, SMMUv3=1, 0 bytes modified on NVMe and ESP, delta=0)");
            }
            finally
            {
                if (!proc.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                }
            }
        }

        /// <summary>Launches one headless qemu-system-aarch64 run, enforces exit code 0 and clean pass exit banner, and returns full PL011 serial output.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="qemuPath">Path to qemu-system-aarch64.</param>
        /// <param name="firmwarePath">Path to edk2-aarch64 firmware.</param>
        /// <param name="isPflashRaw">True to attach firmware via pflash.</param>
        /// <param name="espImg">Raw FAT32 ESP image path.</param>
        /// <param name="runLabel">Diagnostic label for log file naming.</param>
        /// <param name="attachNvme">True to attach an emulated 64 MB NVMe PCIe drive.</param>
        /// <param name="enableSmmuV3">True to enable QEMU ARM SMMUv3 in the virt machine.</param>
        /// <param name="timeoutMs">Maximum run duration in milliseconds.</param>
        /// <returns>Complete captured PL011 serial output.</returns>
        private static string LaunchArm64QemuAndReadSerial(
            string repoRoot,
            string qemuPath,
            string firmwarePath,
            bool isPflashRaw,
            string espImg,
            string runLabel,
            bool attachNvme,
            bool enableSmmuV3,
            int timeoutMs)
        {
            string serialLog = Path.Combine(repoRoot, "artifacts", $"serial-{runLabel}.log");
            if (File.Exists(serialLog))
            {
                File.Delete(serialLog);
            }

            List<string> args = BuildCommonArm64Args(firmwarePath, isPflashRaw, espImg, serialLog, enableSmmuV3);
            if (attachNvme)
            {
                string nvmeImg = Path.Combine(repoRoot, "artifacts", $"nvme-{runLabel}.img");
                using (var fs = new FileStream(nvmeImg, FileMode.Create, FileAccess.Write, FileShare.None))
                {
                    fs.SetLength(64L * 1024L * 1024L);
                }
                args.AddRange([
                    "-drive", $"if=none,id=nvmedisk,format=raw,cache=unsafe,aio=threads,file={nvmeImg}",
                    "-device", "nvme,drive=nvmedisk,serial=deadbeef"
                ]);
            }

            Console.WriteLine($"[VERIFY] Launching QEMU ARM64 (TCG) for mode={runLabel}...");
            using Process proc = StartQemu(qemuPath, args, repoRoot);
            if (!proc.WaitForExit(timeoutMs))
            {
                proc.Kill(entireProcessTree: true);
                if (File.Exists(serialLog))
                {
                    Console.Error.WriteLine(File.ReadAllText(serialLog));
                }
                throw new InvalidOperationException($"QEMU ARM64 {runLabel} timed out after {timeoutMs / 1000}s");
            }
            proc.WaitForExit();
            string serialOutput = File.Exists(serialLog) ? File.ReadAllText(serialLog) : string.Empty;
            if (proc.ExitCode != 0)
            {
                Console.Error.WriteLine(serialOutput);
                throw new InvalidOperationException($"QEMU ARM64 {runLabel} expected exit code 0, got {proc.ExitCode}");
            }
            if (!serialOutput.Contains(PassExitMarker, StringComparison.Ordinal) ||
                serialOutput.Contains("[PANIC]", StringComparison.Ordinal) ||
                serialOutput.Contains("[FAIL]", StringComparison.Ordinal))
            {
                Console.Error.WriteLine(serialOutput);
                throw new InvalidOperationException($"QEMU ARM64 {runLabel} failed or missed pass exit banner");
            }
            return serialOutput;
        }

        /// <summary>Builds the baseline qemu-system-aarch64 argument vector for QEMU virt with GICv3, ITS, optional SMMUv3, UEFI firmware, and ESP disk.</summary>
        /// <param name="firmwarePath">Path to edk2-aarch64 firmware.</param>
        /// <param name="isPflashRaw">True to attach firmware via pflash.</param>
        /// <param name="espImg">Raw FAT32 ESP image path.</param>
        /// <param name="serialLog">Serial log destination path.</param>
        /// <param name="enableSmmuV3">True to enable QEMU SMMUv3.</param>
        /// <returns>Mutable list of QEMU CLI arguments.</returns>
        private static List<string> BuildCommonArm64Args(
            string firmwarePath,
            bool isPflashRaw,
            string espImg,
            string serialLog,
            bool enableSmmuV3)
        {
            string machine = enableSmmuV3
                ? "virt,gic-version=3,its=on,iommu=smmuv3"
                : "virt,gic-version=3,its=on";
            var args = new List<string>
            {
                "-nodefaults",
                "-display", "none",
                "-monitor", "none",
                "-no-reboot",
                "-machine", machine,
                "-cpu", "max",
                "-smp", "4",
                "-m", "512M"
            };
            if (isPflashRaw)
            {
                args.AddRange(["-drive", $"if=pflash,format=raw,readonly=on,file={firmwarePath}"]);
            }
            else
            {
                args.AddRange(["-bios", firmwarePath]);
            }
            args.AddRange([
                "-drive", $"if=none,id=esp,format=raw,file={espImg}",
                "-device", "virtio-blk-pci,drive=esp,bootindex=1",
                "-serial", $"file:{serialLog}"
            ]);
            return args;
        }

        /// <summary>Creates a fresh 256 MB sparse GPT BasaltFS data disk image and deletes any stale serial log file.</summary>
        /// <param name="diskPath">Target 256 MB disk image path.</param>
        /// <param name="serialLog">Serial log path to clear.</param>
        private static void PrepareDiskAndLog(string diskPath, string serialLog)
        {
            if (File.Exists(serialLog))
            {
                File.Delete(serialLog);
            }
            DualBootInstallerDiskHelper.BuildBasaltFsDataDisk(diskPath, 256UL * 1024UL * 1024UL);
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

        /// <summary>Starts a headless qemu-system-aarch64 child process with redirected stdio drained asynchronously.</summary>
        /// <param name="qemuPath">Path to qemu-system-aarch64.</param>
        /// <param name="args">QEMU CLI argument list.</param>
        /// <param name="repoRoot">Working directory.</param>
        /// <returns>Started <see cref="Process"/> handle.</returns>
        private static Process StartQemu(string qemuPath, List<string> args, string repoRoot)
        {
            var psi = new ProcessStartInfo(qemuPath)
            {
                WorkingDirectory = repoRoot,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            };
            foreach (string a in args)
            {
                psi.ArgumentList.Add(a);
            }
            Process proc = Process.Start(psi) ?? throw new InvalidOperationException($"Failed to start {qemuPath}");
            proc.StandardInput.Close();
            proc.OutputDataReceived += (_, _) => { };
            proc.ErrorDataReceived += (_, _) => { };
            proc.BeginOutputReadLine();
            proc.BeginErrorReadLine();
            return proc;
        }

        /// <summary>Asserts mandatory ARM64 early-boot telemetry events, VMSAv8-64 W^X audit, higher-half transition, TPIDR_EL1, and double-entry frame conservation.</summary>
        /// <param name="events">Parsed telemetry events.</param>
        /// <param name="runLabel">Diagnostic mode label.</param>
        private static void AssertCommonArm64EarlyBootEvents(List<TelemetryEvent> events, string runLabel)
        {
            TelemetryEvent uefiEnv = TelemetryParser.RequirePass(events, "early_boot", "uefi_env");
            if (uefiEnv.GetUInt64("rev") < 0x00020000UL)
            {
                throw new InvalidOperationException($"Mode {runLabel}: UEFI revision below 2.0");
            }
            TelemetryEvent floor = TelemetryParser.RequirePass(events, "early_boot", "cpu_floor");
            if (floor.GetString("arch") != "arm64")
            {
                throw new InvalidOperationException($"Mode {runLabel}: expected cpu_floor arch=arm64");
            }
            TelemetryParser.RequirePass(events, "early_boot", "acpi_rsdp");
            TelemetryParser.RequirePass(events, "early_boot", "exit_boot_services");
            if (TelemetryParser.RequirePass(events, "early_boot", "phys_alloc").GetUInt64("free") < 1024)
            {
                throw new InvalidOperationException($"Mode {runLabel}: physical allocator free frames < 1024");
            }
            TelemetryEvent wx = TelemetryParser.RequirePass(events, "early_boot", "pml4_wx");
            if (wx.GetUInt64("rwx") != 0 || wx.GetUInt64("sup") != 0 || wx.GetUInt64("leaves") == 0)
            {
                throw new InvalidOperationException($"Mode {runLabel}: ARM64 VMSAv8-64 W^X telemetry invalid");
            }
            TelemetryEvent hh = TelemetryParser.RequirePass(events, "early_boot", "higher_half");
            if (hh.GetUInt64("rip") < HigherHalfBase || hh.GetUInt64("rsp") < HigherHalfBase || hh.GetUInt64("relocs") == 0)
            {
                throw new InvalidOperationException($"Mode {runLabel}: ARM64 higher_half telemetry invalid");
            }
            TelemetryEvent cpu = TelemetryParser.RequirePass(events, "early_boot", "cpu_local");
            if (cpu.GetUInt64("tpidr_el1") < HigherHalfBase || cpu.GetUInt64("frames") == 0)
            {
                throw new InvalidOperationException($"Mode {runLabel}: ARM64 cpu_local TPIDR_EL1 invalid");
            }
            AssertAuditEvent(TelemetryParser.RequirePass(events, "early_boot", "audit"), expectTasksZero: true, expectVmosZero: true, expectLiveNonZero: false);
            TelemetryParser.RequirePass(events, "early_boot", "complete");
        }

        /// <summary>Asserts ARM64 ACPI MADT, ARM Generic Timer, and PSCI SMP online bring-up telemetry.</summary>
        /// <param name="events">Parsed telemetry events.</param>
        /// <param name="runLabel">Diagnostic mode label.</param>
        /// <param name="expectedCpus">Expected online processor count.</param>
        private static void AssertArm64SmpEvents(List<TelemetryEvent> events, string runLabel, ulong expectedCpus)
        {
            TelemetryEvent madt = TelemetryParser.RequirePass(events, "smp", "acpi_madt");
            if (madt.GetUInt64("cpus") != expectedCpus)
            {
                throw new InvalidOperationException($"Mode {runLabel}: expected {expectedCpus} MADT GICC CPUs, got {madt.GetUInt64("cpus")}");
            }
            TelemetryEvent timer = TelemetryParser.RequirePass(events, "smp", "lapic_timer");
            if (timer.GetUInt64("tsc_hz") == 0)
            {
                throw new InvalidOperationException($"Mode {runLabel}: ARM Generic Timer CNTFRQ_EL0 is zero");
            }
            TelemetryEvent online = TelemetryParser.RequirePass(events, "smp", "smp_online");
            if (online.GetUInt64("online") != expectedCpus)
            {
                throw new InvalidOperationException($"Mode {runLabel}: expected {expectedCpus} online ARM64 CPUs, got {online.GetUInt64("online")}");
            }
        }

        /// <summary>Asserts a double-entry kernel audit record reports zero delta, zero RWX/supervisor/handle violations, and expected task/VMO state.</summary>
        /// <param name="ev">Parsed audit telemetry event.</param>
        /// <param name="expectTasksZero">True when live tasks must be zero.</param>
        /// <param name="expectVmosZero">True when live VMOs must be zero.</param>
        /// <param name="expectLiveNonZero">True when live tasks and VMOs must be non-zero.</param>
        private static void AssertAuditEvent(TelemetryEvent ev, bool expectTasksZero, bool expectVmosZero, bool expectLiveNonZero)
        {
            if (ev.GetUInt64("delta") != 0 ||
                ev.GetUInt64("rwx") != 0 ||
                ev.GetUInt64("sup") != 0 ||
                ev.GetUInt64("handles") != 0)
            {
                throw new InvalidOperationException($"ARM64 audit failure: delta={ev.GetUInt64("delta")} rwx={ev.GetUInt64("rwx")} sup={ev.GetUInt64("sup")} handles={ev.GetUInt64("handles")}");
            }
            if (expectTasksZero && ev.GetUInt64("tasks") != 0)
            {
                throw new InvalidOperationException($"ARM64 audit expected 0 tasks, got {ev.GetUInt64("tasks")}");
            }
            if (expectVmosZero && ev.GetUInt64("vmos") != 0)
            {
                throw new InvalidOperationException($"ARM64 audit expected 0 VMOs, got {ev.GetUInt64("vmos")}");
            }
            if (expectLiveNonZero && (ev.GetUInt64("tasks") == 0 || ev.GetUInt64("vmos") == 0))
            {
                throw new InvalidOperationException($"ARM64 audit expected live tasks and VMOs, got tasks={ev.GetUInt64("tasks")} vmos={ev.GetUInt64("vmos")}");
            }
        }

        /// <summary>Asserts final Ring-3 root audit matches pre-check baseline with zero frame or object leaks.</summary>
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
                throw new InvalidOperationException($"ARM64 audit leak on {stage}: baseline free={baseEv.GetUInt64("free")} != end free={endEv.GetUInt64("free")}");
            }
        }

        /// <summary>Polls <paramref name="serialLog"/> until <paramref name="marker"/> appears or <paramref name="timeoutMs"/> elapses.</summary>
        /// <param name="proc">Running QEMU process.</param>
        /// <param name="serialLog">Path to serial output log file.</param>
        /// <param name="marker">Substring marker to wait for.</param>
        /// <param name="timeoutMs">Maximum wait milliseconds.</param>
        private static void WaitForSerialMarker(Process proc, string serialLog, string marker, int timeoutMs)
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
                    throw new InvalidOperationException($"QEMU ARM64 exited early with code {proc.ExitCode} before reaching '{marker}'");
                }
                Thread.Sleep(50);
            }
            string finalLog = File.Exists(serialLog) ? File.ReadAllText(serialLog) : string.Empty;
            Console.Error.WriteLine(finalLog);
            throw new InvalidOperationException($"QEMU ARM64 timed out after {timeoutMs / 1000}s waiting for '{marker}'");
        }

        /// <summary>Types one or more ASCII command lines followed by Enter into a live QEMU guest via one QMP session.</summary>
        /// <param name="qmpSock">Path to the QEMU QMP UNIX domain socket.</param>
        /// <param name="commands">Ordered printable ASCII command lines.</param>
        /// <param name="interCommandDelayMs">Milliseconds to pause between consecutive command lines.</param>
        private static void SendQmpCommandLines(string qmpSock, string[] commands, int interCommandDelayMs = 500)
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
                bool isLast = c == commands.Length - 1;
                foreach (char ch in command)
                {
                    SendQmpAsciiChar(writer, reader, ch);
                }
                SendQmpKeyTap(writer, reader, "ret", allowCloseOnRelease: isLast);
                if (!isLast)
                {
                    Thread.Sleep(interCommandDelayMs);
                }
            }
        }

        /// <summary>Translates one printable ASCII character to a QEMU QKeyCode sequence and sends it via QMP.</summary>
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
            Thread.Sleep(25);
            SendQmpKeyTap(writer, reader, qcode, allowCloseOnRelease: false);
            writer.WriteLine("{\"execute\":\"input-send-event\",\"arguments\":{\"events\":[{\"type\":\"key\",\"data\":{\"down\":false,\"key\":{\"type\":\"qcode\",\"data\":\"shift\"}}}]}}");
            _ = reader.ReadLine();
            Thread.Sleep(25);
        }

        /// <summary>Sends a key-down and key-up QMP input-send-event pair for one QKeyCode.</summary>
        /// <param name="writer">QMP command stream writer.</param>
        /// <param name="reader">QMP response stream reader.</param>
        /// <param name="qcode">QEMU QKeyCode token.</param>
        /// <param name="allowCloseOnRelease">True when the guest may power off immediately on key-down.</param>
        private static void SendQmpKeyTap(StreamWriter writer, StreamReader reader, string qcode, bool allowCloseOnRelease)
        {
            writer.WriteLine($"{{\"execute\":\"input-send-event\",\"arguments\":{{\"events\":[{{\"type\":\"key\",\"data\":{{\"down\":true,\"key\":{{\"type\":\"qcode\",\"data\":\"{qcode}\"}}}}}}]}}}}");
            _ = reader.ReadLine();
            Thread.Sleep(30);
            try
            {
                writer.WriteLine($"{{\"execute\":\"input-send-event\",\"arguments\":{{\"events\":[{{\"type\":\"key\",\"data\":{{\"down\":false,\"key\":{{\"type\":\"qcode\",\"data\":\"{qcode}\"}}}}}}]}}}}");
                _ = reader.ReadLine();
            }
            catch (IOException) when (allowCloseOnRelease)
            {
                return;
            }
            Thread.Sleep(30);
        }
    }
}
