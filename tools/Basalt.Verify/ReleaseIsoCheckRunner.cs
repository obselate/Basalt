using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using Basalt.ImageBuilder;

namespace Basalt.Verify
{
    /// <summary>Verifies staged signed release ISOs, OTA bundles, and Secure Boot enrollment media offline and in live QEMU without rebuilding images.</summary>
    internal static class ReleaseIsoCheckRunner
    {
        /// <summary>Leading 8-byte ASCII magic of `.bpkg` archive headers (`BSLTBPKG`).</summary>
        private const ulong BpkgArchiveMagic = 0x474B5042544C5342UL;

        /// <summary>Leading 8-byte ASCII magic of `signature.sig` records (`BSLTSIG1`).</summary>
        private const ulong BpkgSignatureMagic = 0x31474953544C5342UL;

        /// <summary>Runs offline signature, inventory, and timestamp checks plus live x64 and ARM64 QEMU boot checks against a staged release directory.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="releaseDir">Directory holding staged release files (`basalt-v&lt;ver&gt;-*.iso`, `*.bpkg`, `*-secboot.zip`, `ANCHORS.txt`).</param>
        /// <param name="version">Expected semantic release version (without leading `v`).</param>
        /// <param name="expectedCommit">Expected 12-character lowercase hexadecimal short commit identifier.</param>
        /// <param name="upgradeFromDir">Optional prior release directory to run live cross-version OTA upgrade, downgrade refusal, and `BASALT.PREV` checks.</param>
        /// <param name="prevVersion">Optional prior release semver string paired with <paramref name="upgradeFromDir"/>.</param>
        internal static void Run(
            string repoRoot,
            string releaseDir,
            string version,
            string expectedCommit,
            string? upgradeFromDir = null,
            string? prevVersion = null)
        {
            string fullReleaseDir = Path.GetFullPath(releaseDir);
            if (!Directory.Exists(fullReleaseDir))
            {
                throw new InvalidOperationException($"Release directory does not exist: {fullReleaseDir}");
            }
            string cleanVer = version.Trim().TrimStart('v', 'V');
            ulong expectedStamp = ReleaseStamp.FromVersion(cleanVer, allowPrerelease: false);

            string x64Iso = Path.Combine(fullReleaseDir, $"basalt-v{cleanVer}-x64.iso");
            string arm64Iso = Path.Combine(fullReleaseDir, $"basalt-v{cleanVer}-arm64.iso");
            string x64Ota = Path.Combine(fullReleaseDir, $"basalt-v{cleanVer}-ota-x64.bpkg");
            string arm64Ota = Path.Combine(fullReleaseDir, $"basalt-v{cleanVer}-ota-arm64.bpkg");
            string secBootZip = Path.Combine(fullReleaseDir, $"basalt-v{cleanVer}-secboot.zip");
            string anchorsTxt = Path.Combine(fullReleaseDir, "ANCHORS.txt");

            foreach (string req in new[] { x64Iso, arm64Iso, x64Ota, arm64Ota, secBootZip, anchorsTxt })
            {
                if (!File.Exists(req))
                {
                    throw new InvalidOperationException($"Missing required release asset for release-iso check: {req}");
                }
            }

            string tmpDir = Path.Combine(Path.GetTempPath(), "basalt-release-iso-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tmpDir);
            try
            {
                string secBootExtracted = Path.Combine(tmpDir, "secboot");
                Directory.CreateDirectory(secBootExtracted);
                ZipFile.ExtractToDirectory(secBootZip, secBootExtracted);

                string dbModPath = Path.Combine(secBootExtracted, "public-anchors", "db.modulus.bin");
                if (!File.Exists(dbModPath))
                {
                    throw new InvalidOperationException($"Release secboot zip missing public-anchors/db.modulus.bin: {secBootZip}");
                }
                byte[] dbModulus = File.ReadAllBytes(dbModPath);
                if (dbModulus.Length != 256)
                {
                    throw new InvalidOperationException($"Expected 256-byte RSA-2048 db.modulus.bin, got {dbModulus.Length} bytes");
                }
                string actualDbModSha = Convert.ToHexStringLower(SHA256.HashData(dbModulus));
                string anchorsText = File.ReadAllText(anchorsTxt);
                if (!anchorsText.Contains($"db.modulus.bin sha256={actualDbModSha}", StringComparison.Ordinal))
                {
                    throw new InvalidOperationException($"ANCHORS.txt does not match db.modulus.bin digest {actualDbModSha}");
                }

                VerifyIsoOffline(x64Iso, isArm64: false, cleanVer, dbModulus);
                VerifyIsoOffline(arm64Iso, isArm64: true, cleanVer, dbModulus);
                VerifyOtaBundleStampOffline(x64Ota, expectedStamp, "x64");
                VerifyOtaBundleStampOffline(arm64Ota, expectedStamp, "arm64");
                Console.WriteLine($"[VERIFY] Release offline checks ok (version={cleanVer}, stamp={expectedStamp}, db_mod={actualDbModSha.Substring(0, 12)})");

                RunLiveX64ReleaseIsoCheck(repoRoot, tmpDir, x64Iso, secBootExtracted, cleanVer, expectedCommit);
                QemuArm64CheckRunner.RunReleaseIsoBootCheck(repoRoot, arm64Iso, cleanVer, expectedCommit);

                if (!string.IsNullOrWhiteSpace(upgradeFromDir) && !string.IsNullOrWhiteSpace(prevVersion))
                {
                    string prevDir = Path.GetFullPath(upgradeFromDir);
                    string cleanPrev = prevVersion.Trim().TrimStart('v', 'V');
                    string prevX64Iso = Path.Combine(prevDir, $"basalt-v{cleanPrev}-x64.iso");
                    string prevArm64Iso = Path.Combine(prevDir, $"basalt-v{cleanPrev}-arm64.iso");
                    string prevX64Ota = Path.Combine(prevDir, $"basalt-v{cleanPrev}-ota-x64.bpkg");
                    string prevArm64Ota = Path.Combine(prevDir, $"basalt-v{cleanPrev}-ota-arm64.bpkg");
                    foreach (string reqPrev in new[] { prevX64Iso, prevArm64Iso, prevX64Ota, prevArm64Ota })
                    {
                        if (!File.Exists(reqPrev))
                        {
                            throw new InvalidOperationException($"Missing required prior release asset for upgrade check: {reqPrev}");
                        }
                    }

                    Tls13TestServer.OtaX64OverridePath = x64Ota;
                    Tls13TestServer.OtaArm64OverridePath = arm64Ota;
                    Tls13TestServer.OtaOldX64OverridePath = prevX64Ota;
                    Tls13TestServer.OtaOldArm64OverridePath = prevArm64Ota;
                    try
                    {
                        RunLiveX64UpgradeCheck(repoRoot, tmpDir, prevX64Iso, cleanPrev, cleanVer, expectedCommit, expectedStamp);
                        QemuArm64CheckRunner.RunReleaseUpgradeCheck(repoRoot, prevArm64Iso, cleanPrev, cleanVer, expectedCommit, expectedStamp);
                    }
                    finally
                    {
                        Tls13TestServer.OtaX64OverridePath = null;
                        Tls13TestServer.OtaArm64OverridePath = null;
                        Tls13TestServer.OtaOldX64OverridePath = null;
                        Tls13TestServer.OtaOldArm64OverridePath = null;
                    }
                }

                Console.WriteLine($"[VERIFY] release-iso passed all offline and live x64 + ARM64 checks (version={cleanVer}, commit={expectedCommit})");
            }
            finally
            {
                if (Directory.Exists(tmpDir))
                {
                    Directory.Delete(tmpDir, recursive: true);
                }
            }
        }

        /// <summary>Verifies an ISO's embedded ESP file inventory, PE32+ machine types, strict trailing-byte-free BOOT.CFG layout, and RSA-2048 signature against the published db modulus.</summary>
        /// <param name="isoPath">Release hybrid ISO path.</param>
        /// <param name="isArm64">True for ARM64, false for x64.</param>
        /// <param name="expectedVersion">Expected `# version=` value.</param>
        /// <param name="dbModulus256">256-byte big-endian RSA-2048 modulus from `public-anchors/db.modulus.bin`.</param>
        private static void VerifyIsoOffline(string isoPath, bool isArm64, string expectedVersion, byte[] dbModulus256)
        {
            string arch = isArm64 ? "arm64" : "x64";
            if (!DualBootInstallerDiskHelper.TryFindEspStartLba(isoPath, out ulong espLba))
            {
                throw new InvalidOperationException($"Release {arch} ISO missing GPT EFI System Partition");
            }
            DualBootInstallerDiskHelper.VerifyBaseEspInventoryAndMachines(isoPath, espLba, isArm64, $"release-{arch}-iso");

            byte[] cfgBytes = DualBootInstallerDiskHelper.ReadEspFileBytes(isoPath, espLba, "EFI/BASALT/BOOT.CFG");
            string cfgText = Encoding.ASCII.GetString(cfgBytes);
            string marker = "# sig_rsa2048=";
            int sigIdx = cfgText.IndexOf(marker, StringComparison.Ordinal);
            if (sigIdx <= 0 || cfgText.IndexOf(marker, sigIdx + marker.Length, StringComparison.Ordinal) >= 0)
            {
                throw new InvalidOperationException($"Release {arch} ISO BOOT.CFG must contain exactly one # sig_rsa2048= line");
            }

            int hexStart = sigIdx + marker.Length;
            int hexEnd = hexStart + 512;
            if (hexEnd > cfgBytes.Length)
            {
                throw new InvalidOperationException($"Release {arch} ISO BOOT.CFG signature line truncated");
            }
            int tailPos = hexEnd;
            if (tailPos < cfgBytes.Length && cfgBytes[tailPos] == (byte)'\r')
            {
                tailPos++;
            }
            if (tailPos < cfgBytes.Length && cfgBytes[tailPos] == (byte)'\n')
            {
                tailPos++;
            }
            if (tailPos != cfgBytes.Length)
            {
                throw new InvalidOperationException($"Release {arch} ISO BOOT.CFG has trailing bytes after # sig_rsa2048= ({cfgBytes.Length - tailPos} extra bytes)");
            }

            string signedPrefix = cfgText.Substring(0, sigIdx);
            if (!signedPrefix.Contains($"# version={expectedVersion}", StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Release {arch} ISO BOOT.CFG missing expected # version={expectedVersion}");
            }

            string sigHex = cfgText.Substring(hexStart, 512);
            byte[] sigBytes = Convert.FromHexString(sigHex);
            byte[] signedBytes = new byte[sigIdx];
            Buffer.BlockCopy(cfgBytes, 0, signedBytes, 0, sigIdx);

            using RSA rsa = RSA.Create();
            rsa.ImportParameters(new RSAParameters
            {
                Modulus = dbModulus256,
                Exponent = [0x01, 0x00, 0x01]
            });
            if (!rsa.VerifyData(signedBytes, sigBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))
            {
                throw new InvalidOperationException($"Release {arch} ISO BOOT.CFG RSA-2048 signature did not verify against published db.modulus.bin");
            }
        }

        /// <summary>Verifies an OTA `.bpkg` bundle header and checks that its Tier-1 `signature.sig` timestamp equals <paramref name="expectedStamp"/>.</summary>
        /// <param name="otaPath">Path to `basalt-v&lt;ver&gt;-ota-&lt;arch&gt;.bpkg`.</param>
        /// <param name="expectedStamp">Expected timestamp computed by <see cref="ReleaseStamp.FromVersion"/>.</param>
        /// <param name="arch">Architecture label for diagnostics.</param>
        private static void VerifyOtaBundleStampOffline(string otaPath, ulong expectedStamp, string arch)
        {
            byte[] data = File.ReadAllBytes(otaPath);
            if (data.Length < 96 || BinaryPrimitives.ReadUInt64LittleEndian(data.AsSpan(0, 8)) != BpkgArchiveMagic)
            {
                throw new InvalidOperationException($"Release {arch} OTA bundle has invalid BSLTBPKG header: {otaPath}");
            }
            uint fileCount = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(12, 4));
            ulong dirOff = BinaryPrimitives.ReadUInt64LittleEndian(data.AsSpan(24, 8));
            for (uint i = 0; i < fileCount; i++)
            {
                int entOff = (int)(dirOff + (i * 128UL));
                if (entOff + 128 > data.Length)
                {
                    break;
                }
                ushort pathLen = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(entOff + 0x30, 2));
                if (pathLen == 0 || pathLen > 64)
                {
                    continue;
                }
                string path = Encoding.UTF8.GetString(data, entOff + 0x40, pathLen);
                if (!string.Equals(path, "signature.sig", StringComparison.Ordinal))
                {
                    continue;
                }
                ulong sigOff = BinaryPrimitives.ReadUInt64LittleEndian(data.AsSpan(entOff + 0x00, 8));
                ulong sigLen = BinaryPrimitives.ReadUInt64LittleEndian(data.AsSpan(entOff + 0x08, 8));
                if (sigLen < 32UL || sigOff + sigLen > (ulong)data.Length)
                {
                    throw new InvalidOperationException($"Release {arch} OTA signature.sig bounds invalid");
                }
                int sBase = (int)sigOff;
                ulong sigMagic = BinaryPrimitives.ReadUInt64LittleEndian(data.AsSpan(sBase, 8));
                uint tier = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(sBase + 8, 4));
                ulong stamp = BinaryPrimitives.ReadUInt64LittleEndian(data.AsSpan(sBase + 16, 8));
                if (sigMagic != BpkgSignatureMagic || tier != 1u || stamp != expectedStamp)
                {
                    throw new InvalidOperationException($"Release {arch} OTA bundle signature metadata mismatch (magic=0x{sigMagic:X16}, tier={tier}, stamp={stamp}, expected={expectedStamp})");
                }
                return;
            }
            throw new InvalidOperationException($"Release {arch} OTA bundle missing signature.sig entry: {otaPath}");
        }

        /// <summary>Boots the signed x64 release ISO on a blank NVMe disk, verifies strict auth and version/commit output, installs to NVMe, reboots from NVMe, and boots with Secure Boot enrolled from the release zip.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="tmpDir">Temporary working directory.</param>
        /// <param name="x64Iso">Staged x64 release ISO path.</param>
        /// <param name="secBootDir">Extracted release `secboot.zip` directory.</param>
        /// <param name="expectedVersion">Expected OS version string.</param>
        /// <param name="expectedCommit">Expected 12-hex commit string.</param>
        private static void RunLiveX64ReleaseIsoCheck(
            string repoRoot,
            string tmpDir,
            string x64Iso,
            string secBootDir,
            string expectedVersion,
            string expectedCommit)
        {
            string ovmfCode = "/usr/share/edk2/x64/OVMF_CODE.4m.fd";
            string ovmfSecCode = "/usr/share/edk2/x64/OVMF_CODE.secboot.4m.fd";
            string ovmfVarsSrc = "/usr/share/edk2/x64/OVMF_VARS.4m.fd";
            bool useKvm = ProcessRunner.CanAccessKvm();

            string blankNvme = Path.Combine(tmpDir, "release-x64-nvme.img");
            string varsPath = Path.Combine(tmpDir, "OVMF_VARS.release.fd");
            string serIso = Path.Combine(tmpDir, "serial-release-x64-iso.log");
            string sockIso = Path.Combine(tmpDir, "ser-release-x64-iso.sock");
            string serNvme = Path.Combine(tmpDir, "serial-release-x64-nvme.log");
            string sockNvme = Path.Combine(tmpDir, "ser-release-x64-nvme.sock");

            using (var fs = new FileStream(blankNvme, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                fs.SetLength(256L * 1024L * 1024L);
            }
            File.Copy(ovmfVarsSrc, varsPath, overwrite: true);

            Console.WriteLine($"[VERIFY] Booting release x64 ISO {Path.GetFileName(x64Iso)} + blank NVMe install...");
            QemuCheckRunner.RunOneBlankDiskIsoBoot(
                repoRoot,
                ovmfCode,
                varsPath,
                blankNvme,
                x64Iso,
                serIso,
                sockIso,
                useKvm,
                ["system version", "install run", "system halt"],
                2500);
            string isoLog = File.ReadAllText(serIso);
            AssertStrictReleaseBootLog(isoLog, "release-x64-iso", expectedVersion, expectedCommit);
            if (!isoLog.Contains("installed", StringComparison.Ordinal))
            {
                Console.Error.WriteLine(isoLog);
                throw new InvalidOperationException("Release x64 ISO failed to install onto blank NVMe disk");
            }

            Console.WriteLine("[VERIFY] Rebooting installed release x64 NVMe standalone...");
            QemuCheckRunner.RunOneBlankDiskIsoBoot(
                repoRoot,
                ovmfCode,
                varsPath,
                blankNvme,
                baseIso: null,
                serNvme,
                sockNvme,
                useKvm,
                ["system version", "system status", "system halt"],
                800);
            string nvmeLog = File.ReadAllText(serNvme);
            AssertStrictReleaseBootLog(nvmeLog, "release-x64-nvme", expectedVersion, expectedCommit);
            if (!nvmeLog.Contains("NVMe", StringComparison.Ordinal))
            {
                Console.Error.WriteLine(nvmeLog);
                throw new InvalidOperationException("Installed release x64 NVMe did not report NVMe storage backend");
            }

            string secEnrolEfi = Path.Combine(repoRoot, "artifacts", "obj", "SECENROL.EFI");
            if (File.Exists(secEnrolEfi) && File.Exists(ovmfSecCode))
            {
                string varsSec = Path.Combine(tmpDir, "OVMF_VARS.release-secboot.fd");
                string enrolEsp = Path.Combine(tmpDir, "release-secboot-enrol.img");
                string serEnrol = Path.Combine(tmpDir, "serial-release-enrol.log");
                string serSecBoot = Path.Combine(tmpDir, "serial-release-secboot.log");
                string sockSecBoot = Path.Combine(tmpDir, "ser-release-secboot.sock");
                string qmpSec = Path.Combine(tmpDir, "qmp-release-secboot.sock");

                File.Copy(ovmfVarsSrc, varsSec, overwrite: true);
                DualBootInstallerDiskHelper.BuildSecBootEnrollmentEsp(repoRoot, enrolEsp, secBootDir);
                QemuCheckRunner.RunOneSecBootSingleShot(repoRoot, ovmfSecCode, varsSec, enrolEsp, serEnrol, useKvm, expectExit33: true, timeoutMs: 20000);
                string enrolLog = File.ReadAllText(serEnrol);
                if (!enrolLog.Contains("[SECENROL] PASS", StringComparison.Ordinal))
                {
                    Console.Error.WriteLine(enrolLog);
                    throw new InvalidOperationException("Release secboot.zip enrollment failed");
                }

                Console.WriteLine("[VERIFY] Booting installed release x64 NVMe under OVMF SMM Secure Boot...");
                ProcessStartInfo secPsi = QemuCheckRunner.BuildSecBootQemuPsi(
                    repoRoot,
                    ovmfSecCode,
                    varsSec,
                    serSecBoot,
                    qmpSec,
                    useKvm,
                    usbInstallerImg: null,
                    nvmeTargetImg: blankNvme,
                    bootFromNvme: true,
                    serialSock: sockSecBoot);
                using Process proc = Process.Start(secPsi) ?? throw new InvalidOperationException("Failed to start QEMU for release Secure Boot check");
                proc.StandardInput.Close();
                proc.BeginOutputReadLine();
                proc.BeginErrorReadLine();
                try
                {
                    QemuCheckRunner.WaitForSerialMarker(proc, serSecBoot, "[PASS] BOOT_READY", 25000);
                    QemuCheckRunner.SendSerialCommandLines(sockSecBoot, ["system version", "system halt"], interCommandDelayMs: 600);
                    if (!proc.WaitForExit(20000))
                    {
                        proc.Kill(entireProcessTree: true);
                        throw new InvalidOperationException("Release x64 Secure Boot run did not halt cleanly");
                    }
                    proc.WaitForExit();
                    if (proc.ExitCode != 33)
                    {
                        Console.Error.WriteLine(File.ReadAllText(serSecBoot));
                        throw new InvalidOperationException($"Release x64 Secure Boot expected exit 33, got {proc.ExitCode}");
                    }
                    string secLog = File.ReadAllText(serSecBoot);
                    AssertStrictReleaseBootLog(secLog, "release-x64-secboot", expectedVersion, expectedCommit);
                    List<TelemetryEvent> events = TelemetryParser.Parse(secLog);
                    TelemetryEvent sb = TelemetryParser.RequirePass(events, "early_boot", "uefi_secboot");
                    if (sb.GetUInt64("secure_boot") != 1 || sb.GetUInt64("setup_mode") != 0)
                    {
                        throw new InvalidOperationException($"Release x64 Secure Boot expected sb=1 sm=0, got sb={sb.GetUInt64("secure_boot")} sm={sb.GetUInt64("setup_mode")}");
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
            Console.WriteLine($"[VERIFY] Release x64 ISO + NVMe install + Secure Boot ok (version={expectedVersion}, commit={expectedCommit})");
        }

        /// <summary>Verifies live x64 upgrade from a published prior release ISO to the staged OTA bundle, downgrade refusal, and `BASALT.PREV` fallback running prior services under the new kernel.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="tmpDir">Temporary working directory.</param>
        /// <param name="prevX64Iso">Published prior release x64 ISO path.</param>
        /// <param name="prevVersion">Prior semantic version string.</param>
        /// <param name="newVersion">Target semantic version string.</param>
        /// <param name="newCommit">Expected 12-hex short commit string for <paramref name="newVersion"/>.</param>
        /// <param name="newStamp">Expected monotonic OTA timestamp for <paramref name="newVersion"/>.</param>
        private static void RunLiveX64UpgradeCheck(
            string repoRoot,
            string tmpDir,
            string prevX64Iso,
            string prevVersion,
            string newVersion,
            string newCommit,
            ulong newStamp)
        {
            string ovmfCode = "/usr/share/edk2/x64/OVMF_CODE.4m.fd";
            string ovmfVarsSrc = "/usr/share/edk2/x64/OVMF_VARS.4m.fd";
            bool useKvm = ProcessRunner.CanAccessKvm();

            string nvmeImg = Path.Combine(tmpDir, "upgrade-x64-nvme.img");
            string varsPath = Path.Combine(tmpDir, "OVMF_VARS.upgrade-x64.fd");
            string testCaImg = Path.Combine(tmpDir, "test-ca-upgrade-x64.img");
            using (var fs = new FileStream(nvmeImg, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                fs.SetLength(256L * 1024L * 1024L);
            }
            File.Copy(ovmfVarsSrc, varsPath, overwrite: true);
            DualBootInstallerDiskHelper.BuildTestCaDisk(testCaImg, Tls13TestServer.TrustedRootCertDer);

            Console.WriteLine($"[VERIFY] x64 upgrade Boot 1: installing v{prevVersion} ISO onto blank NVMe...");
            string log1 = RunOneX64UpgradeBoot(
                repoRoot,
                ovmfCode,
                varsPath,
                nvmeImg,
                baseIso: prevX64Iso,
                testCaImg: null,
                netHarness: null,
                Path.Combine(tmpDir, "serial-up-x64-b1.log"),
                Path.Combine(tmpDir, "ser-up-x64-b1.sock"),
                useKvm,
                ["install run"],
                delayMs: 3000,
                expectedHttpsResponses: 0,
                postWaitMs: 3000);
            if (!log1.Contains("installed", StringComparison.Ordinal))
            {
                Console.Error.WriteLine(log1);
                throw new InvalidOperationException($"x64 upgrade Boot 1 failed to install v{prevVersion}");
            }
            if (!DualBootInstallerDiskHelper.TryFindEspStartLba(nvmeImg, out ulong espLba))
            {
                throw new InvalidOperationException("x64 upgrade Boot 1 NVMe missing GPT ESP");
            }

            Console.WriteLine($"[VERIFY] x64 upgrade Boot 2: staging v{newVersion} OTA bundle from live v{prevVersion}...");
            using (var netHarness = new QemuIoPeerHarness(repoRoot, enableHidQmp: false))
            {
                _ = RunOneX64UpgradeBoot(
                    repoRoot,
                    ovmfCode,
                    varsPath,
                    nvmeImg,
                    baseIso: null,
                    testCaImg: testCaImg,
                    netHarness: netHarness,
                    Path.Combine(tmpDir, "serial-up-x64-b2.log"),
                    Path.Combine(tmpDir, "ser-up-x64-b2.sock"),
                    useKvm,
                    [
                        "volume mount testca backend:ahci fstype:fat32 ro:true",
                        "file copy /volumes/testca/TESTCA.DER to:/system/keys/ca-bundle.der",
                        "volume sync",
                        "net dhcp",
                        "install update https://pkg.basalt.os/v1/ota-x64.bpkg target:nvme"
                    ],
                    delayMs: 2500,
                    expectedHttpsResponses: 1,
                    postWaitMs: 5000);
            }
            DualBootInstallerDiskHelper.ReadEspSlotState(nvmeImg, espLba, out uint st2, out _, out uint att2, out ulong pend2, out _);
            string nextVer = DualBootInstallerDiskHelper.ReadEspBootCfgVersion(nvmeImg, espLba, "EFI/BASALT.NEXT/BOOT.CFG");
            if (st2 != 1u || att2 != 1u || pend2 != newStamp || nextVer != newVersion)
            {
                throw new InvalidOperationException($"x64 upgrade Boot 2 expected TrialPending v{newVersion} stamp={newStamp}, got state={st2} att={att2} pend={pend2} ver={nextVer}");
            }

            Console.WriteLine($"[VERIFY] x64 upgrade Boot 3: booting v{newVersion} trial slot and verifying auto-promotion...");
            string log3 = RunOneX64UpgradeBoot(
                repoRoot,
                ovmfCode,
                varsPath,
                nvmeImg,
                baseIso: null,
                testCaImg: null,
                netHarness: null,
                Path.Combine(tmpDir, "serial-up-x64-b3.log"),
                Path.Combine(tmpDir, "ser-up-x64-b3.sock"),
                useKvm,
                ["system version"],
                delayMs: 1200,
                expectedHttpsResponses: 0,
                postWaitMs: 3000);
            AssertStrictReleaseBootLog(log3, "upgrade-x64-trial", newVersion, newCommit);
            TelemetryEvent auth3 = TelemetryParser.RequirePass(TelemetryParser.Parse(log3), "early_boot", "boot_set_auth");
            if (auth3.GetUInt64("slot") != 2)
            {
                throw new InvalidOperationException($"x64 upgrade Boot 3 expected slot=2, got {auth3.GetUInt64("slot")}");
            }
            DualBootInstallerDiskHelper.ReadEspSlotState(nvmeImg, espLba, out uint st3, out _, out _, out ulong pend3, out ulong conf3);
            string actVer3 = DualBootInstallerDiskHelper.ReadEspBootCfgVersion(nvmeImg, espLba, "EFI/BASALT/BOOT.CFG");
            string prevVer3 = DualBootInstallerDiskHelper.ReadEspBootCfgVersion(nvmeImg, espLba, "EFI/BASALT.PREV/BOOT.CFG");
            if (st3 != 0u || pend3 != 0UL || conf3 != newStamp || actVer3 != newVersion || prevVer3 != prevVersion)
            {
                throw new InvalidOperationException($"x64 upgrade Boot 3 promotion mismatch: state={st3} pend={pend3} conf={conf3} act={actVer3} prev={prevVer3}");
            }

            Console.WriteLine($"[VERIFY] x64 upgrade Boot 4: verifying v{newVersion} refuses real v{prevVersion} OTA downgrade...");
            using (var netHarness = new QemuIoPeerHarness(repoRoot, enableHidQmp: false))
            {
                string log4 = RunOneX64UpgradeBoot(
                    repoRoot,
                    ovmfCode,
                    varsPath,
                    nvmeImg,
                    baseIso: null,
                    testCaImg: null,
                    netHarness: netHarness,
                    Path.Combine(tmpDir, "serial-up-x64-b4.log"),
                    Path.Combine(tmpDir, "ser-up-x64-b4.sock"),
                    useKvm,
                    [
                        "system version",
                        "net dhcp",
                        "install update https://pkg.basalt.os/v1/ota-old-x64.bpkg target:nvme"
                    ],
                    delayMs: 2500,
                    expectedHttpsResponses: 1,
                    postWaitMs: 2500);
                AssertStrictReleaseBootLog(log4, "upgrade-x64-downgrade", newVersion, newCommit);
                TelemetryEvent auth4 = TelemetryParser.RequirePass(TelemetryParser.Parse(log4), "early_boot", "boot_set_auth");
                if (auth4.GetUInt64("slot") != 0)
                {
                    throw new InvalidOperationException($"x64 upgrade Boot 4 expected slot=0, got {auth4.GetUInt64("slot")}");
                }
            }
            DualBootInstallerDiskHelper.ReadEspSlotState(nvmeImg, espLba, out uint st4, out _, out _, out ulong pend4, out ulong conf4);
            if (st4 != 0u || pend4 != 0UL || conf4 != newStamp)
            {
                throw new InvalidOperationException($"x64 upgrade Boot 4 did not refuse v{prevVersion} downgrade: state={st4} pend={pend4} conf={conf4}");
            }

            Console.WriteLine($"[VERIFY] x64 upgrade Boot 5: corrupting Slot A and verifying v{newVersion} kernel boots real v{prevVersion} services from BASALT.PREV...");
            DualBootInstallerDiskHelper.DeleteEspFile(nvmeImg, espLba, "EFI/BASALT/SUPERVISOR.EXE");
            string log5 = RunOneX64UpgradeBoot(
                repoRoot,
                ovmfCode,
                varsPath,
                nvmeImg,
                baseIso: null,
                testCaImg: null,
                netHarness: null,
                Path.Combine(tmpDir, "serial-up-x64-b5.log"),
                Path.Combine(tmpDir, "ser-up-x64-b5.sock"),
                useKvm,
                ["system status"],
                delayMs: 1000,
                expectedHttpsResponses: 0,
                postWaitMs: 1000);
            List<TelemetryEvent> ev5 = TelemetryParser.Parse(log5);
            TelemetryEvent auth5 = TelemetryParser.RequirePass(ev5, "early_boot", "boot_set_auth");
            if (auth5.GetUInt64("slot") != 1 || auth5.GetUInt64("strict") != 1 || auth5.GetUInt64("verified_sips") != 7)
            {
                Console.Error.WriteLine(log5);
                throw new InvalidOperationException($"x64 BASALT.PREV fallback expected slot=1 strict=1 sips=7, got slot={auth5.GetUInt64("slot")} strict={auth5.GetUInt64("strict")} sips={auth5.GetUInt64("verified_sips")}");
            }
            if (!log5.Contains("[PASS] BOOT_READY", StringComparison.Ordinal) ||
                TelemetryParser.RequirePass(ev5, "boot", "root_handoff").GetUInt64("images_verified") != 7 ||
                TelemetryParser.RequirePass(ev5, "boot", "audit").GetUInt64("delta") != 0)
            {
                Console.Error.WriteLine(log5);
                throw new InvalidOperationException("x64 BASALT.PREV fallback did not reach clean BOOT_READY with 7 images and delta=0");
            }
            Console.WriteLine($"[VERIFY] Live x64 v{prevVersion} -> v{newVersion} upgrade, downgrade refusal, and BASALT.PREV fallback ok");
        }

        /// <summary>Runs one x64 QEMU session over serial UART with optional CD-ROM ISO, AHCI CA disk, and L2 HTTPS peer harness.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="ovmfCode">Path to OVMF_CODE.4m.fd.</param>
        /// <param name="ovmfVars">Path to mutable OVMF_VARS copy.</param>
        /// <param name="nvmeImg">Path to target NVMe disk image.</param>
        /// <param name="baseIso">Optional ISO path attached as bootindex=2 CD-ROM.</param>
        /// <param name="testCaImg">Optional FAT32 AHCI disk holding TESTCA.DER.</param>
        /// <param name="netHarness">Optional host L2 UDP peer harness attached via e1000e.</param>
        /// <param name="serialLog">Path to captured serial log.</param>
        /// <param name="serialSock">Path to Unix domain serial socket.</param>
        /// <param name="useKvm">True when KVM acceleration is available.</param>
        /// <param name="commands">Commands sent before waiting for HTTPS responses and halting.</param>
        /// <param name="delayMs">Inter-command delay in milliseconds.</param>
        /// <param name="expectedHttpsResponses">Number of completed HTTPS responses to await before halting.</param>
        /// <param name="postWaitMs">Extra settle delay in milliseconds before sending `system halt`.</param>
        /// <returns>Complete captured serial output.</returns>
        private static string RunOneX64UpgradeBoot(
            string repoRoot,
            string ovmfCode,
            string ovmfVars,
            string nvmeImg,
            string? baseIso,
            string? testCaImg,
            QemuIoPeerHarness? netHarness,
            string serialLog,
            string serialSock,
            bool useKvm,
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
                "-drive", $"if=pflash,format=raw,file={ovmfVars}",
                "-device", "intel-iommu,intremap=on,caching-mode=on,eim=on",
                "-device", "qemu-xhci,id=xhci,msix=on",
                "-device", "usb-kbd,bus=xhci.0",
                "-drive", $"if=none,id=nvme0,format=raw,cache=unsafe,aio=threads,file={nvmeImg}",
                "-device", "nvme,drive=nvme0,serial=BASALT01,bootindex=1"
            };
            if (!string.IsNullOrEmpty(baseIso))
            {
                args.AddRange([
                    "-drive", $"if=none,id=cd0,media=cdrom,readonly=on,file={baseIso}",
                    "-device", "ide-cd,drive=cd0,bus=ide.1,bootindex=2"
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
                "-serial", "chardev:ser0",
                "-boot", "strict=on",
                "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
                "-accel", useKvm ? "kvm" : "tcg",
                "-cpu", useKvm ? "host,+x2apic,+tsc-deadline" : "max"
            ]);
            foreach (string a in args)
            {
                psi.ArgumentList.Add(a);
            }

            using Process proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start x64 QEMU for upgrade check");
            proc.StandardInput.Close();
            proc.BeginOutputReadLine();
            proc.BeginErrorReadLine();
            try
            {
                QemuCheckRunner.WaitForSerialMarker(proc, serialLog, "[PASS] BOOT_READY", 35000);
                Thread.Sleep(500);
                if (commands.Length > 0)
                {
                    QemuCheckRunner.SendSerialCommandLines(serialSock, commands, interCommandDelayMs: delayMs);
                }
                if (netHarness != null && expectedHttpsResponses > 0)
                {
                    netHarness.WaitForHttpsResponses(expectedHttpsResponses, 60000);
                }
                if (postWaitMs > 0)
                {
                    Thread.Sleep(postWaitMs);
                }
                QemuCheckRunner.SendSerialCommandLines(serialSock, ["system halt"], interCommandDelayMs: 500);
                if (!proc.WaitForExit(30000))
                {
                    proc.Kill(entireProcessTree: true);
                    Console.Error.WriteLine(File.Exists(serialLog) ? File.ReadAllText(serialLog) : string.Empty);
                    throw new TimeoutException($"x64 upgrade QEMU boot timed out ({serialLog})");
                }
                proc.WaitForExit();
                string serialOut = File.ReadAllText(serialLog);
                if (proc.ExitCode != 33)
                {
                    Console.Error.WriteLine(serialOut);
                    throw new InvalidOperationException($"x64 upgrade QEMU boot exited with {proc.ExitCode} (expected 33)");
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

        /// <summary>Asserts strict 7-SIP boot authentication, clean BOOT_READY, and matching `system version` output.</summary>
        /// <param name="serialLog">Captured guest serial log text.</param>
        /// <param name="label">Diagnostic boot stage label.</param>
        /// <param name="expectedVersion">Expected OS version string.</param>
        /// <param name="expectedCommit">Expected 12-hex commit string.</param>
        internal static void AssertStrictReleaseBootLog(string serialLog, string label, string expectedVersion, string expectedCommit)
        {
            List<TelemetryEvent> events = TelemetryParser.Parse(serialLog);
            TelemetryEvent auth = TelemetryParser.RequirePass(events, "early_boot", "boot_set_auth");
            if (auth.GetUInt64("strict") != 1 || auth.GetUInt64("verified_sips") != 7)
            {
                Console.Error.WriteLine(serialLog);
                throw new InvalidOperationException($"{label}: expected boot_set_auth strict=1 verified_sips=7, got strict={auth.GetUInt64("strict")} sips={auth.GetUInt64("verified_sips")}");
            }
            TelemetryEvent handoff = TelemetryParser.RequirePass(events, "boot", "root_handoff");
            if (handoff.GetUInt64("images_verified") != 7)
            {
                Console.Error.WriteLine(serialLog);
                throw new InvalidOperationException($"{label}: expected root_handoff images_verified=7, got {handoff.GetUInt64("images_verified")}");
            }
            if (!serialLog.Contains("[PASS] BOOT_READY", StringComparison.Ordinal) ||
                !serialLog.Contains(expectedVersion, StringComparison.Ordinal) ||
                !serialLog.Contains(expectedCommit, StringComparison.Ordinal))
            {
                Console.Error.WriteLine(serialLog);
                throw new InvalidOperationException($"{label}: missing BOOT_READY or expected version '{expectedVersion}' / commit '{expectedCommit}' in output");
            }
        }
    }
}
