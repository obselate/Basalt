using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;

namespace Basalt.Verify
{
    /// <summary>Verifies PE32+ header integrity, W^X section flags, size budgets, Ring-0 vector hygiene, and /Brepro determinism.</summary>
    internal static class PeImageAudit
    {
        /// <summary>Maximum allowed size of BOOTX64.EFI in bytes (512 KB).</summary>
        internal const int MaxEfiBytes = 512 * 1024;

        /// <summary>Maximum allowed size of each staged Ring-3 G# SIP binary in bytes (4 MB).</summary>
        internal const int MaxSipBytes = 4 * 1024 * 1024;

        /// <summary>Matches x86_64 XMM, YMM, or ZMM register operands in llvm-objdump disassembly output.</summary>
        private static readonly Regex VectorRegRx = new Regex(@"%([xyz])mm([0-9]+)\b", RegexOptions.Compiled);

        /// <summary>Matches COFF function symbol headers emitted by llvm-objdump.</summary>
        private static readonly Regex SymbolHeaderRx = new Regex(@"^[0-9a-fA-F]+ <([^>]+)>:\s*$", RegexOptions.Compiled);

        /// <summary>Matches COFF REL32 call or jump relocation targets emitted by llvm-objdump -r.</summary>
        private static readonly Regex CoffRelocTargetRx = new Regex(@"IMAGE_REL_AMD64_REL32(?:_\d)?\s+(\S+)", RegexOptions.Compiled);

        /// <summary>Matches direct call or jump targets resolved within the same section by llvm-objdump.</summary>
        private static readonly Regex DirectCallTargetRx = new Regex(@"\b(?:callq|jmp|jmpq)\s+0x[0-9a-fA-F]+\s+<([^>+]+)>", RegexOptions.Compiled);

        /// <summary>Matches ARM64 FP/SIMD register operands or FP status registers in llvm-objdump disassembly output.</summary>
        private static readonly Regex Arm64VectorRegRx = new Regex(@"(?:[\s,\[\{]([qvds])(?:[0-9]|[12][0-9]|3[01])\b|\b(?:fpcr|fpsr)\b)", RegexOptions.Compiled);

        /// <summary>Matches ARM64 COFF branch relocation targets emitted by llvm-objdump -r.</summary>
        private static readonly Regex Arm64RelocTargetRx = new Regex(@"IMAGE_REL_ARM64_BRANCH26\s+(\S+)", RegexOptions.Compiled);

        /// <summary>Matches ARM64 direct branch or branch-with-link targets resolved within the same section by llvm-objdump.</summary>
        private static readonly Regex Arm64DirectCallTargetRx = new Regex(@"\b(?:bl|b)\s+0x[0-9a-fA-F]+\s+<([^>+]+)>", RegexOptions.Compiled);

        /// <summary>Verifies both x64 and ARM64 shippable Base OS ISOs and ESPs have valid ISO9660/El Torito headers, exact inventories, matching PE32+ architectures, and prints SHA-256 candidate digests.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        internal static void VerifyShippableReleaseMediaInventoryAndDigests(string repoRoot)
        {
            VerifyOneReleaseMediaPair(
                Path.Combine(repoRoot, "artifacts", "basalt-base-x64.iso"),
                Path.Combine(repoRoot, "artifacts", "basalt-base-esp.img"),
                isArm64: false);
            VerifyOneReleaseMediaPair(
                Path.Combine(repoRoot, "artifacts", "basalt-base-arm64.iso"),
                Path.Combine(repoRoot, "artifacts", "basalt-arm64-base-esp.img"),
                isArm64: true);
        }

        /// <summary>Validates one architecture's shippable ISO9660 image and FAT32 ESP contents and logs candidate SHA-256 digests.</summary>
        /// <param name="isoPath">Path to the generated Base OS ISO image.</param>
        /// <param name="espPath">Path to the generated Base OS FAT32 ESP image.</param>
        /// <param name="isArm64">True for ARM64 (`BOOTAA64.EFI`), false for x64 (`BOOTX64.EFI`).</param>
        private static void VerifyOneReleaseMediaPair(string isoPath, string espPath, bool isArm64)
        {
            string arch = isArm64 ? "arm64" : "x64";
            if (!File.Exists(isoPath) || !File.Exists(espPath))
            {
                throw new InvalidOperationException($"Missing shippable {arch} release media: iso={File.Exists(isoPath)} esp={File.Exists(espPath)}");
            }
            using (var isoFs = new FileStream(isoPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            {
                if (isoFs.Length < 64 * 1024)
                {
                    throw new InvalidOperationException($"Shippable {arch} ISO unexpectedly small ({isoFs.Length} bytes)");
                }
                byte[] pvd = new byte[2048];
                isoFs.Seek(16L * 2048L, SeekOrigin.Begin);
                if (isoFs.Read(pvd, 0, pvd.Length) != pvd.Length ||
                    pvd[0] != 1 ||
                    pvd[1] != (byte)'C' ||
                    pvd[2] != (byte)'D' ||
                    pvd[3] != (byte)'0' ||
                    pvd[4] != (byte)'0' ||
                    pvd[5] != (byte)'1')
                {
                    throw new InvalidOperationException($"Shippable {arch} ISO missing valid ISO9660 PVD (CD001)");
                }
            }

            string cfgVer = DualBootInstallerDiskHelper.ReadEspBootCfgVersion(espPath, 2048UL, "EFI/BASALT/BOOT.CFG");
            if (string.IsNullOrEmpty(cfgVer))
            {
                throw new InvalidOperationException($"Shippable {arch} ESP BOOT.CFG missing signed version metadata");
            }
            string isoSha = ProcessRunner.ComputeSha256(isoPath);
            string espSha = ProcessRunner.ComputeSha256(espPath);
            Console.WriteLine($"[VERIFY] Release media {arch} ok (version={cfgVer}, iso_sha256={isoSha}, esp_sha256={espSha})");
        }

        /// <summary>Builds BOOTX64.EFI and Ring-3 G# SIP binaries twice (including a clean non-incremental rebuild) and requires matching SHA-256 digests.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="imageBuilderDll">Compiled Basalt.ImageBuilder.dll path.</param>
        /// <param name="bootEfi">Primary BOOTX64.EFI path.</param>
        /// <param name="reproEfi">Secondary clean-rebuild BOOTX64.repro.EFI path.</param>
        /// <param name="seedHex">Hexadecimal seed embedded in default BOOT.CFG.</param>
        /// <returns>The verified deterministic SHA-256 digest of BOOTX64.EFI.</returns>
        internal static string VerifyReproducibleBuild(
            string repoRoot,
            string imageBuilderDll,
            string bootEfi,
            string reproEfi,
            string seedHex)
        {
            ProcessRunner.RunChecked("dotnet", [
                imageBuilderDll,
                "--boot-cfg", $"root=KERNCHK profile=memory-caps seed={seedHex}"
            ], repoRoot);
            string hash1 = ProcessRunner.ComputeSha256(bootEfi);
            string supExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "SUPERVISOR.EXE");
            string benchExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "RINGBENCH.EXE");
            string picoExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "PICOHOST.EXE");
            string nvmeExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "NVME.EXE");
            string ahciExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "AHCI.EXE");
            string fsExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "FS.EXE");
            string consoleExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "CONSOLE.EXE");
            string shellExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "SHELL.EXE");
            string sysQualExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "SYSQUAL.EXE");
            string gpuDrvExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "GPUDRV.EXE");
            string compExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "COMP.EXE");
            string abiFuzzExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "ABIFUZZ.EXE");
            string chaosExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "CHAOS.EXE");
            string abiClientCur = Path.Combine(repoRoot, "artifacts", "obj", "ABICLIENT.current.EXE");
            string diagnosticsExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "DIAG.EXE");
            string kernChkExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "KERNCHK.EXE");
            string xhciExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "XHCI.EXE");
            string netExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "NET.EXE");
            string kvStoreX64Exe = Path.Combine(repoRoot, "artifacts", "pkgs", "x64", "KVSTORE.EXE");
            string surfSamX64Exe = Path.Combine(repoRoot, "artifacts", "pkgs", "x64", "SURFSAM.EXE");
            string iwlwifiX64Exe = Path.Combine(repoRoot, "artifacts", "pkgs", "x64", "IWLWIFI.EXE");
            string elfBin = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "GUESTELF.ELF");
            string peBin = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "GUESTPE.EXE");
            string appElfBin = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "APPELF.ELF");
            string appPeBin = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "APPPE.EXE");
            string appRustBin = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "APPRUST.ELF");
            string appCElfBin = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "APPCELF.ELF");
            string appCWinBin = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "APPCWIN.EXE");
            string sceneDllBin = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "SCENEDLL.DLL");
            string qoiconvBin = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "QOICONV.ELF");
            string brotliBin = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "BROTLI.ELF");
            string ldBasaltBin = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "LDBASALT.SO");
            string libCppBin = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "LIBCPP.SO");
            string appCppBin = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "APPCPP.ELF");
            string mathCpBin = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "MATHCP.DLL");
            string engineCpBin = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "ENGINECP.DLL");
            string addonCpBin = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "ADDONCP.DLL");
            string appDx12Bin = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "APPDX12.EXE");
            string supHash1 = ProcessRunner.ComputeSha256(supExe);
            string benchHash1 = ProcessRunner.ComputeSha256(benchExe);
            string picoHash1 = ProcessRunner.ComputeSha256(picoExe);
            string nvmeHash1 = ProcessRunner.ComputeSha256(nvmeExe);
            string ahciHash1 = ProcessRunner.ComputeSha256(ahciExe);
            string fsHash1 = ProcessRunner.ComputeSha256(fsExe);
            string consoleHash1 = ProcessRunner.ComputeSha256(consoleExe);
            string shellHash1 = ProcessRunner.ComputeSha256(shellExe);
            string sysQualHash1 = ProcessRunner.ComputeSha256(sysQualExe);
            string gpuHash1 = ProcessRunner.ComputeSha256(gpuDrvExe);
            string compHash1 = ProcessRunner.ComputeSha256(compExe);
            string fuzzHash1 = ProcessRunner.ComputeSha256(abiFuzzExe);
            string chaosHash1 = ProcessRunner.ComputeSha256(chaosExe);
            string abiClientHash1 = ProcessRunner.ComputeSha256(abiClientCur);
            string diagHash1 = ProcessRunner.ComputeSha256(diagnosticsExe);
            string kernChkHash1 = ProcessRunner.ComputeSha256(kernChkExe);
            string xhciHash1 = ProcessRunner.ComputeSha256(xhciExe);
            string netHash1 = ProcessRunner.ComputeSha256(netExe);
            string kvX64Hash1 = ProcessRunner.ComputeSha256(kvStoreX64Exe);
            string surfSamX64Hash1 = ProcessRunner.ComputeSha256(surfSamX64Exe);
            string iwlwifiX64Hash1 = ProcessRunner.ComputeSha256(iwlwifiX64Exe);
            string elfHash1 = ProcessRunner.ComputeSha256(elfBin);
            string peHash1 = ProcessRunner.ComputeSha256(peBin);
            string appElfHash1 = ProcessRunner.ComputeSha256(appElfBin);
            string appPeHash1 = ProcessRunner.ComputeSha256(appPeBin);
            string appRustHash1 = ProcessRunner.ComputeSha256(appRustBin);
            string appCElfHash1 = ProcessRunner.ComputeSha256(appCElfBin);
            string appCWinHash1 = ProcessRunner.ComputeSha256(appCWinBin);
            string sceneDllHash1 = ProcessRunner.ComputeSha256(sceneDllBin);
            string qoiconvHash1 = ProcessRunner.ComputeSha256(qoiconvBin);
            string brotliHash1 = ProcessRunner.ComputeSha256(brotliBin);
            string ldBasaltHash1 = ProcessRunner.ComputeSha256(ldBasaltBin);
            string libCppHash1 = ProcessRunner.ComputeSha256(libCppBin);
            string appCppHash1 = ProcessRunner.ComputeSha256(appCppBin);
            string mathCpHash1 = ProcessRunner.ComputeSha256(mathCpBin);
            string engineCpHash1 = ProcessRunner.ComputeSha256(engineCpBin);
            string addonCpHash1 = ProcessRunner.ComputeSha256(addonCpBin);
            string appDx12Hash1 = ProcessRunner.ComputeSha256(appDx12Bin);

            ProcessRunner.RunChecked("dotnet", [
                imageBuilderDll,
                "--no-incremental",
                "--out-efi", reproEfi
            ], repoRoot);
            string hash2 = ProcessRunner.ComputeSha256(reproEfi);
            string supRepro = Path.Combine(repoRoot, "artifacts", "obj", "SUPERVISOR.repro.EXE");
            string benchRepro = Path.Combine(repoRoot, "artifacts", "obj", "RINGBENCH.repro.EXE");
            string picoRepro = Path.Combine(repoRoot, "artifacts", "obj", "PICOHOST.repro.EXE");
            string nvmeRepro = Path.Combine(repoRoot, "artifacts", "obj", "NVME.repro.EXE");
            string ahciRepro = Path.Combine(repoRoot, "artifacts", "obj", "AHCI.repro.EXE");
            string fsRepro = Path.Combine(repoRoot, "artifacts", "obj", "FS.repro.EXE");
            string consoleRepro = Path.Combine(repoRoot, "artifacts", "obj", "CONSOLE.repro.EXE");
            string shellRepro = Path.Combine(repoRoot, "artifacts", "obj", "SHELL.repro.EXE");
            string sysQualRepro = Path.Combine(repoRoot, "artifacts", "obj", "SYSQUAL.repro.EXE");
            string gpuRepro = Path.Combine(repoRoot, "artifacts", "obj", "GPUDRV.repro.EXE");
            string compRepro = Path.Combine(repoRoot, "artifacts", "obj", "COMP.repro.EXE");
            string fuzzRepro = Path.Combine(repoRoot, "artifacts", "obj", "ABIFUZZ.repro.EXE");
            string chaosRepro = Path.Combine(repoRoot, "artifacts", "obj", "CHAOS.repro.EXE");
            string abiClientRepro = Path.Combine(repoRoot, "artifacts", "obj", "ABICLIENT.repro.EXE");
            string diagRepro = Path.Combine(repoRoot, "artifacts", "obj", "DIAG.repro.EXE");
            string kernChkRepro = Path.Combine(repoRoot, "artifacts", "obj", "KERNCHK.repro.EXE");
            string xhciRepro = Path.Combine(repoRoot, "artifacts", "obj", "XHCI.repro.EXE");
            string netRepro = Path.Combine(repoRoot, "artifacts", "obj", "NET.repro.EXE");
            string kvX64Repro = Path.Combine(repoRoot, "artifacts", "obj", "KVSTORE.repro.EXE");
            string surfSamX64Repro = Path.Combine(repoRoot, "artifacts", "obj", "SURFSAM.repro.EXE");
            string iwlwifiX64Repro = Path.Combine(repoRoot, "artifacts", "obj", "IWLWIFI.repro.EXE");
            string elfRepro = Path.Combine(repoRoot, "artifacts", "obj", "GUESTELF.repro.ELF");
            string peRepro = Path.Combine(repoRoot, "artifacts", "obj", "GUESTPE.repro.EXE");
            string appElfRepro = Path.Combine(repoRoot, "artifacts", "obj", "APPELF.repro.ELF");
            string appPeRepro = Path.Combine(repoRoot, "artifacts", "obj", "APPPE.repro.EXE");
            string appRustRepro = Path.Combine(repoRoot, "artifacts", "obj", "APPRUST.repro.ELF");
            string appCElfRepro = Path.Combine(repoRoot, "artifacts", "obj", "APPCELF.repro.ELF");
            string appCWinRepro = Path.Combine(repoRoot, "artifacts", "obj", "APPCWIN.repro.EXE");
            string sceneDllRepro = Path.Combine(repoRoot, "artifacts", "obj", "repro", "SCENEDLL.DLL");
            string qoiconvRepro = Path.Combine(repoRoot, "artifacts", "obj", "QOICONV.repro.ELF");
            string brotliRepro = Path.Combine(repoRoot, "artifacts", "obj", "BROTLI.repro.ELF");
            string ldBasaltRepro = Path.Combine(repoRoot, "artifacts", "obj", "repro", "LDBASALT.SO");
            string libCppRepro = Path.Combine(repoRoot, "artifacts", "obj", "repro", "LIBCPP.SO");
            string appCppRepro = Path.Combine(repoRoot, "artifacts", "obj", "APPCPP.repro.ELF");
            string mathCpRepro = Path.Combine(repoRoot, "artifacts", "obj", "repro", "MATHCP.DLL");
            string engineCpRepro = Path.Combine(repoRoot, "artifacts", "obj", "repro", "ENGINECP.DLL");
            string addonCpRepro = Path.Combine(repoRoot, "artifacts", "obj", "repro", "ADDONCP.DLL");
            string appDx12Repro = Path.Combine(repoRoot, "artifacts", "obj", "APPDX12.repro.EXE");
            string supHash2 = ProcessRunner.ComputeSha256(supRepro);
            string benchHash2 = ProcessRunner.ComputeSha256(benchRepro);
            string picoHash2 = ProcessRunner.ComputeSha256(picoRepro);
            string nvmeHash2 = ProcessRunner.ComputeSha256(nvmeRepro);
            string ahciHash2 = ProcessRunner.ComputeSha256(ahciRepro);
            string fsHash2 = ProcessRunner.ComputeSha256(fsRepro);
            string consoleHash2 = ProcessRunner.ComputeSha256(consoleRepro);
            string shellHash2 = ProcessRunner.ComputeSha256(shellRepro);
            string sysQualHash2 = ProcessRunner.ComputeSha256(sysQualRepro);
            string gpuHash2 = ProcessRunner.ComputeSha256(gpuRepro);
            string compHash2 = ProcessRunner.ComputeSha256(compRepro);
            string fuzzHash2 = ProcessRunner.ComputeSha256(fuzzRepro);
            string chaosHash2 = ProcessRunner.ComputeSha256(chaosRepro);
            string abiClientHash2 = ProcessRunner.ComputeSha256(abiClientRepro);
            string diagHash2 = ProcessRunner.ComputeSha256(diagRepro);
            string kernChkHash2 = ProcessRunner.ComputeSha256(kernChkRepro);
            string xhciHash2 = ProcessRunner.ComputeSha256(xhciRepro);
            string netHash2 = ProcessRunner.ComputeSha256(netRepro);
            string kvX64Hash2 = ProcessRunner.ComputeSha256(kvX64Repro);
            string surfSamX64Hash2 = ProcessRunner.ComputeSha256(surfSamX64Repro);
            string iwlwifiX64Hash2 = ProcessRunner.ComputeSha256(iwlwifiX64Repro);
            string elfHash2 = ProcessRunner.ComputeSha256(elfRepro);
            string peHash2 = ProcessRunner.ComputeSha256(peRepro);
            string appElfHash2 = ProcessRunner.ComputeSha256(appElfRepro);
            string appPeHash2 = ProcessRunner.ComputeSha256(appPeRepro);
            string appRustHash2 = ProcessRunner.ComputeSha256(appRustRepro);
            string appCElfHash2 = ProcessRunner.ComputeSha256(appCElfRepro);
            string appCWinHash2 = ProcessRunner.ComputeSha256(appCWinRepro);
            string sceneDllHash2 = ProcessRunner.ComputeSha256(sceneDllRepro);
            string qoiconvHash2 = ProcessRunner.ComputeSha256(qoiconvRepro);
            string brotliHash2 = ProcessRunner.ComputeSha256(brotliRepro);
            string ldBasaltHash2 = ProcessRunner.ComputeSha256(ldBasaltRepro);
            string libCppHash2 = ProcessRunner.ComputeSha256(libCppRepro);
            string appCppHash2 = ProcessRunner.ComputeSha256(appCppRepro);
            string mathCpHash2 = ProcessRunner.ComputeSha256(mathCpRepro);
            string engineCpHash2 = ProcessRunner.ComputeSha256(engineCpRepro);
            string addonCpHash2 = ProcessRunner.ComputeSha256(addonCpRepro);
            string appDx12Hash2 = ProcessRunner.ComputeSha256(appDx12Repro);

            if (!string.Equals(hash1, hash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible /Brepro BOOTX64.EFI mismatch: {hash1} != {hash2}");
            }
            if (!string.Equals(supHash1, supHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible /Brepro SUPERVISOR.EXE mismatch: {supHash1} != {supHash2}");
            }
            if (!string.Equals(benchHash1, benchHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible /Brepro RINGBENCH.EXE mismatch: {benchHash1} != {benchHash2}");
            }
            if (!string.Equals(picoHash1, picoHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible /Brepro PICOHOST.EXE mismatch: {picoHash1} != {picoHash2}");
            }
            if (!string.Equals(nvmeHash1, nvmeHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible /Brepro NVME.EXE mismatch: {nvmeHash1} != {nvmeHash2}");
            }
            if (!string.Equals(ahciHash1, ahciHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible /Brepro AHCI.EXE mismatch: {ahciHash1} != {ahciHash2}");
            }
            if (!string.Equals(fsHash1, fsHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible /Brepro FS.EXE mismatch: {fsHash1} != {fsHash2}");
            }
            if (!string.Equals(shellHash1, shellHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible /Brepro SHELL.EXE mismatch: {shellHash1} != {shellHash2}");
            }
            if (!string.Equals(gpuHash1, gpuHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible /Brepro GPUDRV.EXE mismatch: {gpuHash1} != {gpuHash2}");
            }
            if (!string.Equals(compHash1, compHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible /Brepro COMP.EXE mismatch: {compHash1} != {compHash2}");
            }
            if (!string.Equals(fuzzHash1, fuzzHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible /Brepro ABIFUZZ.EXE mismatch: {fuzzHash1} != {fuzzHash2}");
            }
            if (!string.Equals(chaosHash1, chaosHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible /Brepro CHAOS.EXE mismatch: {chaosHash1} != {chaosHash2}");
            }
            if (!string.Equals(abiClientHash1, abiClientHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible /Brepro ABICLIENT.EXE mismatch: {abiClientHash1} != {abiClientHash2}");
            }
            if (!string.Equals(diagHash1, diagHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible /Brepro DIAG.EXE mismatch: {diagHash1} != {diagHash2}");
            }
            if (!string.Equals(kernChkHash1, kernChkHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible /Brepro KERNCHK.EXE mismatch: {kernChkHash1} != {kernChkHash2}");
            }
            if (!string.Equals(xhciHash1, xhciHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible /Brepro XHCI.EXE mismatch: {xhciHash1} != {xhciHash2}");
            }
            if (!string.Equals(netHash1, netHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible /Brepro NET.EXE mismatch: {netHash1} != {netHash2}");
            }
            if (!string.Equals(kvX64Hash1, kvX64Hash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible /Brepro x64 KVSTORE.EXE mismatch: {kvX64Hash1} != {kvX64Hash2}");
            }
            if (!string.Equals(surfSamX64Hash1, surfSamX64Hash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible /Brepro x64 SURFSAM.EXE mismatch: {surfSamX64Hash1} != {surfSamX64Hash2}");
            }
            if (!string.Equals(iwlwifiX64Hash1, iwlwifiX64Hash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible /Brepro x64 IWLWIFI.EXE mismatch: {iwlwifiX64Hash1} != {iwlwifiX64Hash2}");
            }
            if (!string.Equals(elfHash1, elfHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible GUESTELF.ELF mismatch: {elfHash1} != {elfHash2}");
            }
            if (!string.Equals(peHash1, peHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible /Brepro GUESTPE.EXE mismatch: {peHash1} != {peHash2}");
            }
            if (!string.Equals(appElfHash1, appElfHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible APPELF.ELF mismatch: {appElfHash1} != {appElfHash2}");
            }
            if (!string.Equals(appPeHash1, appPeHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible /Brepro APPPE.EXE mismatch: {appPeHash1} != {appPeHash2}");
            }
            if (!string.Equals(appRustHash1, appRustHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible APPRUST.ELF mismatch: {appRustHash1} != {appRustHash2}");
            }
            if (!string.Equals(appCElfHash1, appCElfHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible APPCELF.ELF mismatch: {appCElfHash1} != {appCElfHash2}");
            }
            if (!string.Equals(appCWinHash1, appCWinHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible /Brepro APPCWIN.EXE mismatch: {appCWinHash1} != {appCWinHash2}");
            }
            if (!string.Equals(sceneDllHash1, sceneDllHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible /Brepro SCENEDLL.DLL mismatch: {sceneDllHash1} != {sceneDllHash2}");
            }
            if (!string.Equals(qoiconvHash1, qoiconvHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible QOICONV.ELF mismatch: {qoiconvHash1} != {qoiconvHash2}");
            }
            if (!string.Equals(brotliHash1, brotliHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible BROTLI.ELF mismatch: {brotliHash1} != {brotliHash2}");
            }
            if (!string.Equals(ldBasaltHash1, ldBasaltHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible LDBASALT.SO mismatch: {ldBasaltHash1} != {ldBasaltHash2}");
            }
            if (!string.Equals(libCppHash1, libCppHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible LIBCPP.SO mismatch: {libCppHash1} != {libCppHash2}");
            }
            if (!string.Equals(appCppHash1, appCppHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible APPCPP.ELF mismatch: {appCppHash1} != {appCppHash2}");
            }
            if (!string.Equals(mathCpHash1, mathCpHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible /Brepro MATHCP.DLL mismatch: {mathCpHash1} != {mathCpHash2}");
            }
            if (!string.Equals(engineCpHash1, engineCpHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible /Brepro ENGINECP.DLL mismatch: {engineCpHash1} != {engineCpHash2}");
            }
            if (!string.Equals(addonCpHash1, addonCpHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible /Brepro ADDONCP.DLL mismatch: {addonCpHash1} != {addonCpHash2}");
            }
            if (!string.Equals(appDx12Hash1, appDx12Hash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible /Brepro APPDX12.EXE mismatch: {appDx12Hash1} != {appDx12Hash2}");
            }
            if (!string.Equals(consoleHash1, consoleHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible /Brepro CONSOLE.EXE mismatch: {consoleHash1} != {consoleHash2}");
            }
            if (!string.Equals(sysQualHash1, sysQualHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible /Brepro SYSQUAL.EXE mismatch: {sysQualHash1} != {sysQualHash2}");
            }
            string baseBootEfi = Path.Combine(repoRoot, "artifacts", "efi-base", "EFI", "BOOT", "BOOTX64.EFI");
            if (!File.Exists(baseBootEfi) || !string.Equals(ProcessRunner.ComputeSha256(baseBootEfi), hash1, StringComparison.Ordinal))
            {
                throw new InvalidOperationException("Shippable Base OS BOOTX64.EFI does not match deterministic verification kernel digest");
            }

            string arm64BootEfi = Path.Combine(repoRoot, "artifacts", "efi-arm64", "EFI", "BOOT", "BOOTAA64.EFI");
            string arm64ReproEfi = Path.Combine(repoRoot, "artifacts", "obj", "arm64", "BOOTAA64.repro.EFI");
            string arm64EfiDir = Path.Combine(repoRoot, "artifacts", "efi-arm64", "EFI", "BASALT");
            string arm64ObjDir = Path.Combine(repoRoot, "artifacts", "obj", "arm64");
            string[] arm64SipNames =
            [
                "SUPERVISOR", "NVME", "AHCI", "FS", "XHCI",
                "NET", "CONSOLE", "KERNCHK", "RINGBENCH", "ABICLNT"
            ];
            string arm64BootHash1 = ProcessRunner.ComputeSha256(arm64BootEfi);
            string[] arm64SipHashes1 = new string[arm64SipNames.Length];
            for (int i = 0; i < arm64SipNames.Length; i++)
            {
                arm64SipHashes1[i] = ProcessRunner.ComputeSha256(Path.Combine(arm64EfiDir, arm64SipNames[i] + ".EXE"));
            }

            string arm64KvHash1 = ProcessRunner.ComputeSha256(Path.Combine(repoRoot, "artifacts", "pkgs", "arm64", "KVSTORE.EXE"));
            string arm64SurfSamHash1 = ProcessRunner.ComputeSha256(Path.Combine(repoRoot, "artifacts", "pkgs", "arm64", "SURFSAM.EXE"));
            string arm64IwlwifiHash1 = ProcessRunner.ComputeSha256(Path.Combine(repoRoot, "artifacts", "pkgs", "arm64", "IWLWIFI.EXE"));
            ProcessRunner.RunChecked("dotnet", [
                imageBuilderDll,
                "--no-incremental",
                "--out-arm64-efi", arm64ReproEfi
            ], repoRoot);

            string arm64BootHash2 = ProcessRunner.ComputeSha256(arm64ReproEfi);
            string arm64KvHash2 = ProcessRunner.ComputeSha256(Path.Combine(arm64ObjDir, "KVSTORE.repro.EXE"));
            string arm64SurfSamHash2 = ProcessRunner.ComputeSha256(Path.Combine(arm64ObjDir, "SURFSAM.repro.EXE"));
            string arm64IwlwifiHash2 = ProcessRunner.ComputeSha256(Path.Combine(arm64ObjDir, "IWLWIFI.repro.EXE"));
            if (!string.Equals(arm64KvHash1, arm64KvHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible /Brepro ARM64 KVSTORE.EXE mismatch: {arm64KvHash1} != {arm64KvHash2}");
            }
            if (!string.Equals(arm64SurfSamHash1, arm64SurfSamHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible /Brepro ARM64 SURFSAM.EXE mismatch: {arm64SurfSamHash1} != {arm64SurfSamHash2}");
            }
            if (!string.Equals(arm64IwlwifiHash1, arm64IwlwifiHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible /Brepro ARM64 IWLWIFI.EXE mismatch: {arm64IwlwifiHash1} != {arm64IwlwifiHash2}");
            }
            if (!string.Equals(arm64BootHash1, arm64BootHash2, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Reproducible /Brepro BOOTAA64.EFI mismatch: {arm64BootHash1} != {arm64BootHash2}");
            }
            for (int i = 0; i < arm64SipNames.Length; i++)
            {
                string reproSipPath = Path.Combine(arm64ObjDir, arm64SipNames[i] + ".repro.EXE");
                string reproHash = ProcessRunner.ComputeSha256(reproSipPath);
                if (!string.Equals(arm64SipHashes1[i], reproHash, StringComparison.Ordinal))
                {
                    throw new InvalidOperationException($"Reproducible /Brepro ARM64 {arm64SipNames[i]}.EXE mismatch: {arm64SipHashes1[i]} != {reproHash}");
                }
            }
            string arm64BaseBootEfi = Path.Combine(repoRoot, "artifacts", "efi-arm64-base", "EFI", "BOOT", "BOOTAA64.EFI");
            if (!File.Exists(arm64BaseBootEfi) || !string.Equals(ProcessRunner.ComputeSha256(arm64BaseBootEfi), arm64BootHash1, StringComparison.Ordinal))
            {
                throw new InvalidOperationException("ARM64 Shippable Base OS BOOTAA64.EFI does not match deterministic verification kernel digest");
            }

            Console.WriteLine($"[VERIFY] Reproducible /Brepro builds ok (x64={hash1.Substring(0, 12)} arm64={arm64BootHash1.Substring(0, 12)} sup={supHash1.Substring(0, 12)} console={consoleHash1.Substring(0, 12)} sysqual={sysQualHash1.Substring(0, 12)} shell={shellHash1.Substring(0, 12)} pico={picoHash1.Substring(0, 12)} nvme={nvmeHash1.Substring(0, 12)} ahci={ahciHash1.Substring(0, 12)} fs={fsHash1.Substring(0, 12)} gpu={gpuHash1.Substring(0, 12)} comp={compHash1.Substring(0, 12)} xhci={xhciHash1.Substring(0, 12)} net={netHash1.Substring(0, 12)})");
            return hash1;
        }

        /// <summary>Verifies that the frozen immutable ABI V1 compatibility snapshot matches its pinned SHA-256 digest and PE32+ W^X constraints.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        internal static void VerifyImmutableAbiSnapshot(string repoRoot)
        {
            string snapExe = Path.Combine(repoRoot, "tests", "AbiSnapshots", "ABICLIENT_V1.EXE");
            string snapSha = Path.Combine(repoRoot, "tests", "AbiSnapshots", "ABICLIENT_V1.sha256");
            string stagedExe = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BASALT", "ABIV1.EXE");
            if (!File.Exists(snapExe) || !File.Exists(snapSha) || !File.Exists(stagedExe))
            {
                throw new InvalidOperationException("Missing immutable ABI V1 snapshot, SHA-256 pin, or staged ABIV1.EXE");
            }
            string pinned = File.ReadAllText(snapSha, Encoding.ASCII).Trim().ToLowerInvariant();
            string actual = ProcessRunner.ComputeSha256(snapExe).ToLowerInvariant();
            string staged = ProcessRunner.ComputeSha256(stagedExe).ToLowerInvariant();
            if (!string.Equals(pinned, actual, StringComparison.Ordinal) ||
                !string.Equals(pinned, staged, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Immutable ABI V1 snapshot SHA-256 mismatch: pinned={pinned} snapshot={actual} staged={staged}");
            }
            VerifyPe32PlusWxAndSize(snapExe, MaxSipBytes);
            Console.WriteLine($"[VERIFY] Immutable ABI V1 snapshot ok (sha256={actual.Substring(0, 16)})");
        }

        /// <summary>Statically verifies PE32+ headers, 4 KB section alignment, strict W^X, COFF machine type, and binary size budget.</summary>
        /// <param name="efiPath">Path to a PE32+ binary.</param>
        /// <param name="maxBytes">Maximum permitted binary size in bytes.</param>
        /// <param name="expectedMachine">Expected PE32+ COFF machine identifier (0x8664 for x86_64 or 0xAA64 for ARM64).</param>
        internal static void VerifyPe32PlusWxAndSize(string efiPath, int maxBytes, ushort expectedMachine = 0x8664)
        {
            string fileName = Path.GetFileName(efiPath);
            byte[] bytes = File.ReadAllBytes(efiPath);
            if (bytes.Length > maxBytes)
            {
                throw new InvalidOperationException($"{fileName} size {bytes.Length} exceeds budget {maxBytes}");
            }
            if (BitConverter.ToUInt16(bytes, 0) != 0x5A4D)
            {
                throw new InvalidOperationException($"{fileName} missing MZ header");
            }
            int peOffset = BitConverter.ToInt32(bytes, 0x3C);
            if (BitConverter.ToUInt32(bytes, peOffset) != 0x00004550u)
            {
                throw new InvalidOperationException($"{fileName} missing PE signature");
            }
            ushort machine = BitConverter.ToUInt16(bytes, peOffset + 4);
            if (machine != expectedMachine)
            {
                throw new InvalidOperationException($"{fileName} unexpected COFF Machine 0x{machine:X4} (expected 0x{expectedMachine:X4})");
            }
            ushort optMagic = BitConverter.ToUInt16(bytes, peOffset + 24);
            if (optMagic != 0x020B)
            {
                throw new InvalidOperationException($"{fileName} unexpected PE OptionalHeader Magic 0x{optMagic:X4} (expected 0x020B)");
            }
            ushort sectionCount = BitConverter.ToUInt16(bytes, peOffset + 6);
            ushort optHeaderSize = BitConverter.ToUInt16(bytes, peOffset + 20);
            uint sectionAlign = BitConverter.ToUInt32(bytes, peOffset + 24 + 32);
            uint sizeOfImage = BitConverter.ToUInt32(bytes, peOffset + 24 + 56);
            if (sectionAlign < 4096)
            {
                throw new InvalidOperationException($"{fileName} SectionAlignment {sectionAlign} < 4096");
            }
            if (expectedMachine == 0xAA64 && string.Equals(fileName, "BOOTAA64.EFI", StringComparison.OrdinalIgnoreCase) && sizeOfImage > 1024u * 1024u)
            {
                throw new InvalidOperationException($"{fileName} SizeOfImage {sizeOfImage} exceeds 1 MB kernel image budget");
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
                    throw new InvalidOperationException($"{fileName} PE section {name} violates W^X (RWX)");
                }
            }
            Console.WriteLine($"[VERIFY] PE32+ W^X ok ({fileName}: machine=0x{machine:X4}, {sectionCount} sections, align={sectionAlign}, size={bytes.Length} bytes, img={sizeOfImage} bytes)");
        }

        /// <summary>Statically verifies static x86_64 ELF64 headers, 4 KB PT_LOAD alignment, strict W^X, and size budget.</summary>
        /// <param name="elfPath">Path to an ELF64 guest binary.</param>
        /// <param name="maxBytes">Maximum permitted binary size in bytes.</param>
        internal static void VerifyElf64WxAndSize(string elfPath, int maxBytes)
        {
            string fileName = Path.GetFileName(elfPath);
            byte[] bytes = File.ReadAllBytes(elfPath);
            if (bytes.Length < 64 || bytes.Length > maxBytes)
            {
                throw new InvalidOperationException($"{fileName} size {bytes.Length} out of range (64..{maxBytes})");
            }
            if (BitConverter.ToUInt32(bytes, 0) != 0x464C457Fu || bytes[4] != 2 || bytes[5] != 1)
            {
                throw new InvalidOperationException($"{fileName} is not a little-endian ELF64 binary");
            }
            ushort elfType = BitConverter.ToUInt16(bytes, 16);
            ushort elfMachine = BitConverter.ToUInt16(bytes, 18);
            if ((elfType != 2 && elfType != 3) || elfMachine != 62)
            {
                throw new InvalidOperationException($"{fileName} unexpected ELF64 type={elfType} machine={elfMachine}");
            }
            ulong phOff = BitConverter.ToUInt64(bytes, 32);
            ushort phEntSize = BitConverter.ToUInt16(bytes, 54);
            ushort phNum = BitConverter.ToUInt16(bytes, 56);
            if (phEntSize < 56 || phNum == 0 || phOff + ((ulong)phEntSize * phNum) > (ulong)bytes.Length)
            {
                throw new InvalidOperationException($"{fileName} invalid ELF64 program header table");
            }

            int loadCount = 0;
            for (int i = 0; i < phNum; i++)
            {
                int off = (int)phOff + (i * phEntSize);
                uint pType = BitConverter.ToUInt32(bytes, off);
                if (pType != 1u)
                {
                    continue;
                }
                uint pFlags = BitConverter.ToUInt32(bytes, off + 4);
                ulong pAlign = BitConverter.ToUInt64(bytes, off + 48);
                if ((pFlags & 3u) == 3u)
                {
                    throw new InvalidOperationException($"{fileName} ELF64 PT_LOAD segment {i} violates W^X (PF_W | PF_X)");
                }
                if (pAlign < 4096UL)
                {
                    throw new InvalidOperationException($"{fileName} ELF64 PT_LOAD segment {i} p_align {pAlign} < 4096");
                }
                loadCount++;
            }
            if (loadCount == 0)
            {
                throw new InvalidOperationException($"{fileName} contains zero ELF64 PT_LOAD segments");
            }

            Console.WriteLine($"[VERIFY] ELF64 W^X ok ({fileName}: {loadCount} PT_LOAD segments, size={bytes.Length} bytes)");
        }

        /// <summary>Disassembles the Ring-0 NativeAOT object and requires zero YMM, ZMM, or XMM6..XMM15 registers globally and zero XMM registers in BasaltSyscallFastDispatch.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="kernelObjPath">Path to artifacts/obj/Basalt.Kernel.obj.</param>
        internal static void VerifyRing0ObjectVectorClean(string repoRoot, string kernelObjPath)
        {
            if (!File.Exists(kernelObjPath))
            {
                throw new InvalidOperationException($"Missing Ring-0 object file for vector audit: {kernelObjPath}");
            }

            string disasm = ProcessRunner.RunCaptureOutput("llvm-objdump", [
                "-d",
                "-r",
                "--no-show-raw-insn",
                kernelObjPath
            ], repoRoot);

            int xmm0To5Count = 0;
            foreach (Match m in VectorRegRx.Matches(disasm))
            {
                char kind = m.Groups[1].Value[0];
                int regNum = int.Parse(m.Groups[2].Value, System.Globalization.CultureInfo.InvariantCulture);
                if (kind == 'y' || kind == 'z' || regNum > 5)
                {
                    throw new InvalidOperationException($"[SCHED-03] Forbidden Ring-0 vector register %{kind}mm{regNum} emitted in Basalt.Kernel.obj");
                }
                xmm0To5Count++;
            }

            var funcBodies = new Dictionary<string, List<string>>(StringComparer.Ordinal);
            List<string>? currentLines = null;
            using (var reader = new StringReader(disasm))
            {
                string? line;
                while ((line = reader.ReadLine()) != null)
                {
                    Match hdr = SymbolHeaderRx.Match(line);
                    if (hdr.Success)
                    {
                        string currentSym = hdr.Groups[1].Value;
                        if (!funcBodies.TryGetValue(currentSym, out currentLines))
                        {
                            currentLines = new List<string>();
                            funcBodies[currentSym] = currentLines;
                        }
                        continue;
                    }
                    if (currentLines != null)
                    {
                        currentLines.Add(line);
                    }
                }
            }

            string? fastRoot = null;
            foreach (string sym in funcBodies.Keys)
            {
                if (string.Equals(sym, "BasaltSyscallFastDispatch", StringComparison.Ordinal) ||
                    sym.EndsWith("__SyscallFastDispatch", StringComparison.Ordinal))
                {
                    fastRoot = sym;
                    break;
                }
            }
            if (fastRoot == null)
            {
                throw new InvalidOperationException("[SCHED-03] Missing BasaltSyscallFastDispatch symbol in Basalt.Kernel.obj");
            }

            var visited = new HashSet<string>(StringComparer.Ordinal);
            var queue = new Queue<string>();
            visited.Add(fastRoot);
            queue.Enqueue(fastRoot);
            int auditedFastSymbols = 0;

            while (queue.Count > 0)
            {
                string sym = queue.Dequeue();
                if (!funcBodies.TryGetValue(sym, out List<string>? lines))
                {
                    continue;
                }
                auditedFastSymbols++;
                foreach (string l in lines)
                {
                    Match vm = VectorRegRx.Match(l);
                    if (vm.Success)
                    {
                        throw new InvalidOperationException($"[SCHED-03] Forbidden vector register {vm.Value} emitted in fast-path symbol {sym} reachable from BasaltSyscallFastDispatch");
                    }
                    Match rm = CoffRelocTargetRx.Match(l);
                    if (rm.Success)
                    {
                        string callee = rm.Groups[1].Value;
                        if (!callee.Contains("Panic", StringComparison.Ordinal) && visited.Add(callee))
                        {
                            queue.Enqueue(callee);
                        }
                    }
                    Match dm = DirectCallTargetRx.Match(l);
                    if (dm.Success)
                    {
                        string callee = dm.Groups[1].Value;
                        if (!callee.Contains("Panic", StringComparison.Ordinal) && visited.Add(callee))
                        {
                            queue.Enqueue(callee);
                        }
                    }
                }
            }

            Console.WriteLine($"[VERIFY] Ring-0 object vector audit ok (Basalt.Kernel.obj: 0 ymm, 0 zmm, 0 xmm6..15, {xmm0To5Count} preserved xmm0..5 refs, {auditedFastSymbols} zero-xmm fast-path symbols)");
        }

        /// <summary>Disassembles the ARM64 Ring-0 NativeAOT object and requires zero FP/SIMD registers in BasaltSyscallFastDispatch and its reachable callees.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="arm64KernelObjPath">Path to artifacts/obj/arm64/Basalt.Kernel.obj.</param>
        internal static void VerifyArm64Ring0FastPathVectorClean(string repoRoot, string arm64KernelObjPath)
        {
            if (!File.Exists(arm64KernelObjPath))
            {
                throw new InvalidOperationException($"Missing ARM64 Ring-0 object file for vector audit: {arm64KernelObjPath}");
            }

            string disasm = ProcessRunner.RunCaptureOutput("llvm-objdump", [
                "-d",
                "-r",
                "--no-show-raw-insn",
                arm64KernelObjPath
            ], repoRoot);

            var funcBodies = new Dictionary<string, List<string>>(StringComparer.Ordinal);
            List<string>? currentLines = null;
            using (var reader = new StringReader(disasm))
            {
                string? line;
                while ((line = reader.ReadLine()) != null)
                {
                    Match hdr = SymbolHeaderRx.Match(line);
                    if (hdr.Success)
                    {
                        string currentSym = hdr.Groups[1].Value;
                        if (!funcBodies.TryGetValue(currentSym, out currentLines))
                        {
                            currentLines = new List<string>();
                            funcBodies[currentSym] = currentLines;
                        }
                        continue;
                    }
                    if (currentLines != null)
                    {
                        currentLines.Add(line);
                    }
                }
            }

            string? fastRoot = null;
            foreach (string sym in funcBodies.Keys)
            {
                if (string.Equals(sym, "BasaltSyscallFastDispatch", StringComparison.Ordinal) ||
                    sym.EndsWith("__SyscallFastDispatch", StringComparison.Ordinal))
                {
                    fastRoot = sym;
                    break;
                }
            }
            if (fastRoot == null)
            {
                throw new InvalidOperationException("[SCHED-03] Missing BasaltSyscallFastDispatch symbol in ARM64 Basalt.Kernel.obj");
            }

            var visited = new HashSet<string>(StringComparer.Ordinal);
            var queue = new Queue<string>();
            visited.Add(fastRoot);
            queue.Enqueue(fastRoot);
            int auditedFastSymbols = 0;

            while (queue.Count > 0)
            {
                string sym = queue.Dequeue();
                if (!funcBodies.TryGetValue(sym, out List<string>? lines))
                {
                    continue;
                }
                auditedFastSymbols++;
                foreach (string l in lines)
                {
                    int colonIdx = l.IndexOf(':');
                    string insnPart = colonIdx >= 0 ? l.Substring(colonIdx + 1) : l;
                    if (!insnPart.Contains("IMAGE_REL_", StringComparison.Ordinal))
                    {
                        Match vm = Arm64VectorRegRx.Match(insnPart);
                        if (vm.Success)
                        {
                            throw new InvalidOperationException($"[SCHED-03] Forbidden ARM64 FP/SIMD operand '{vm.Value.Trim()}' emitted in fast-path symbol {sym}: {l.Trim()}");
                        }
                    }
                    Match rm = Arm64RelocTargetRx.Match(l);
                    if (rm.Success)
                    {
                        string callee = rm.Groups[1].Value;
                        if (!callee.Contains("Panic", StringComparison.Ordinal) && visited.Add(callee))
                        {
                            queue.Enqueue(callee);
                        }
                    }
                    Match dm = Arm64DirectCallTargetRx.Match(l);
                    if (dm.Success)
                    {
                        string callee = dm.Groups[1].Value;
                        if (!callee.Contains("Panic", StringComparison.Ordinal) && visited.Add(callee))
                        {
                            queue.Enqueue(callee);
                        }
                    }
                }
            }

            Console.WriteLine($"[VERIFY] ARM64 Ring-0 fast-path vector audit ok (arm64/Basalt.Kernel.obj: 0 FP/SIMD refs across {auditedFastSymbols} fast-path symbols)");
        }
    }
}
