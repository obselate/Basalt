package Basalt.Sip.Shell

import Basalt.Sip.Common

/// Executes the Basalt Console `install` noun (`status`, `inspect`, `run`, `update`, `rollback`) with Ring-3 Authenticode verification and non-destructive GPT/FAT32 provisioning.
public shared class InstallCommandHandler {
    /// Virtual base address for the transient 4 KB admin block session ring VMO.
    private const AdminBlkRingBase uint64 = 0x0000008012000000UL

    /// Virtual base address for mapping one staged boot PE32+ image during Authenticode verification and ESP installation (up to 4 MB).
    private const BootImageMapBase uint64 = 0x0000008012400000UL

    /// Virtual base address for the transient 2 MB file copy buffer used by `install update` and `install rollback`.
    private const CopyStagingBase uint64 = 0x0000008012900000UL

    /// Virtual base address for mapping a downloaded Tier-1 Base OS OTA `.bpkg` release bundle (up to 16 MB).
    private const OtaBundleMapBase uint64 = 0x0000008014000000UL

    /// Maximum supported single PE32+ boot image byte size for Ring-3 verification and A/B copy (2 MB).
    private const MaxBootImageBytes uint64 = 2097152UL

    /// Magic word identifying an 80-byte pre-ExitBootServices NVRAM.REQ payload ("BASALTNV").
    private const NvramReqMagic uint64 = 0x564E544C41534142UL

    /// Reusable parsed manifest container for `install update https://...` OTA bundle validation.
    private var _otaParsed BpkgParsedManifest = BpkgParsedManifest()

    /// Reusable empty 2,649-byte key buffer for Tier-1 OTA signature verification.
    private var _otaEmptyPub[]uint8 = [2649]uint8{}

    /// Executes the `install` console noun (`status`, `inspect`, `run`, `update`, `rollback`).
    /// @param exec Owning CommandExecutor providing SUP.DIR and key-value option helpers.
    /// @param line Input ASCII command line buffer.
    /// @param st Parsed command stage.
    /// @param result Reusable output table populated with structured installer diagnostics.
    public func Execute(exec CommandExecutor, line[]uint8, st ParsedCommandStage, result ConsoleTable) void {
        let hasVerb = st.VerbTok >= 0
        let vOff = if hasVerb {
            st.TokOffs[st.VerbTok]
        } else {
            0
        }
        let vLen = if hasVerb {
            st.TokLens[st.VerbTok]
        } else {
            0
        }

        if !hasVerb || TextBuf.EqualsIgnoreCase(line, vOff, vLen, "status") {
            ExecuteStatus(exec, result)
            return
        }
        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "inspect") {
            ExecuteInspect(exec, result)
            return
        }
        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "run") {
            ExecuteInstallRun(exec, line, st, result)
            return
        }
        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "update") {
            ExecuteInstallUpdate(exec, line, st, result)
            return
        }
        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "rollback") {
            ExecuteInstallRollback(exec, line, st, result)
            return
        }

        result.SetError("Unknown install verb. Try: status, inspect, run, update, rollback")
    }

    /// Executes `install status` displaying UEFI Secure Boot, A/B slot, NVRAM registration, and live kernel Authenticode verification status.
    /// @param exec Owning CommandExecutor.
    /// @param result Output structured key-value table.
    private func ExecuteStatus(exec CommandExecutor, result ConsoleTable) void {
        var imgVmo uint64 = 0UL
        var imgBytes uint64 = 0UL
        var bootFlags uint64 = 0UL
        var archKind uint64 = 0UL
        var kernSigOk = false
        if FetchBootImageVmo(exec, 0UL, out imgVmo, out imgBytes, out bootFlags, out archKind) {
            kernSigOk = VerifyMappedBootImageVmo(imgVmo, imgBytes)
            let _ = SipAbi.CapRevoke(imgVmo, 1UL)
        }

        result.Reset(ConsoleTable.KindTable)
        let _ = result.AddColumn("property", false)
        let _ = result.AddColumn("value", false)

        let archLabel = if archKind == 2UL {
            "arm64"
        } else {
            "x86_64"
        }
        AppendKvRow(result, "arch", archLabel)
        AppendKvRow(
            result,
            "secure_boot",
            if (bootFlags & 2UL) != 0UL {
                "enabled"
            } else {
                "disabled"
            }
        )
        AppendKvRow(
            result,
            "setup_mode",
            if (bootFlags & 4UL) != 0UL {
                "yes"
            } else {
                "no"
            }
        )
        AppendKvRow(
            result,
            "active_slot",
            if (bootFlags & 8UL) != 0UL {
                "B (BASALT.PREV)"
            } else {
                "A (BASALT)"
            }
        )
        AppendKvRow(
            result,
            "nvram_boot",
            if (bootFlags & 16UL) != 0UL {
                "registered"
            } else {
                "unchanged"
            }
        )
        AppendKvRow(
            result,
            "kernel_authenticode",
            if kernSigOk {
                "verified"
            } else {
                "unverified"
            }
        )
    }

    /// Executes `install inspect` enumerating candidate physical block devices, foreign partition protection counts, ESP geometry, and free unallocated space.
    /// @param exec Owning CommandExecutor.
    /// @param result Output structured disk inspection table.
    private func ExecuteInspect(exec CommandExecutor, result ConsoleTable) void {
        result.Reset(ConsoleTable.KindTable)
        let _ = result.AddColumn("target", false)
        let _ = result.AddColumn("size_mib", true)
        let _ = result.AddColumn("gpt", false)
        let _ = result.AddColumn("esp_mib", true)
        let _ = result.AddColumn("foreign", true)
        let _ = result.AddColumn("free_mib", true)
        let _ = result.AddColumn("status", false)

        InspectOneBlockTarget(exec, SipServiceProtocol.ServiceTagBlockNvme, "nvme", true, result)
        InspectOneBlockTarget(exec, SipServiceProtocol.ServiceTagBlockAhci, "ahci", true, result)
        InspectOneBlockTarget(exec, SipServiceProtocol.ServiceTagBlockUsb, "usb", false, result)
    }

    /// Connects an admin inspection session to one block service tag and appends its GPT layout row to <paramref name="result"/>.
    /// @param exec Owning CommandExecutor.
    /// @param serviceTag Target block service tag.
    /// @param label Display target name (nvme, ahci, or usb).
    /// @param writableTarget True when the target supports installation writes (nvme or ahci).
    /// @param result Destination inspection table.
    private func InspectOneBlockTarget(
        exec CommandExecutor,
        serviceTag uint64,
        label string,
        writableTarget bool,
        result ConsoleTable
    ) void {
        var blkEp uint64 = 0UL
        var blkRingVmo uint64 = 0UL
        var dmaVmo uint64 = 0UL
        var bufSlot uint64 = 0UL
        var totalSec uint64 = 0UL
        var foreignDriver uint32 = 0U
        var basaltVis uint64 = 0UL
        if !OpenAdminBlockSession(
            exec,
            serviceTag,
            out blkEp,
            out blkRingVmo,
            out dmaVmo,
            out bufSlot,
            out totalSec,
            out foreignDriver,
            out basaltVis
        ) {
            return
        }

        let prov = Fat32EspProvisioner(blkEp, AdminBlkRingBase, bufSlot, totalSec, 10UL)
        let ok = prov.InspectDisk()
        CloseAdminBlockSession(blkEp, blkRingVmo, dmaVmo, bufSlot)
        if !ok {
            return
        }

        let r = result.AddRow()
        if r < 0 {
            return
        }
        result.SetCellLiteral(r, 0, label, 0UL)
        result.SetCellU64(r, 1, totalSec >> 11)
        result.SetCellLiteral(
            r,
            2,
            if prov.HasValidGpt {
                "yes"
            } else {
                "blank"
            },
            0UL
        )
        result.SetCellU64(r, 3, prov.EspSectorCount >> 11)
        let fCount = if prov.ForeignPartCount > foreignDriver {
            prov.ForeignPartCount
        } else {
            foreignDriver
        }
        result.SetCellU64(r, 4, uint64(fCount))
        result.SetCellU64(r, 5, prov.FreeGapSectors >> 11)
        let readyStr = if !writableTarget {
            "source_ro"
        } else if prov.BasaltSectorCount >= 32768UL || prov.FreeGapSectors >= 32768UL {
            "ready"
        } else {
            "no_space"
        }
        result.SetCellLiteral(r, 6, readyStr, 0UL)
    }

    /// Executes `install run [target:nvme|ahci]` verifying all 8 PE32+ images, carving GPT non-destructively, installing Base OS + BOOT.CFG + NVRAM.REQ, and initializing BasaltFS v2.
    /// @param exec Owning CommandExecutor.
    /// @param line Input ASCII command line buffer.
    /// @param st Parsed command stage.
    /// @param result Output structured install result table.
    private func ExecuteInstallRun(exec CommandExecutor, line[]uint8, st ParsedCommandStage, result ConsoleTable) void {
        var targetTag uint64 = 0UL
        var targetLabel = "nvme"
        if !ResolveInstallTarget(line, st, out targetTag, out targetLabel) {
            result.SetError("Invalid target. Specify target:nvme or target:ahci")
            return
        }

        var archKind uint64 = 1UL
        if !VerifyAllStagedBaseImages(exec, out archKind) {
            result.SetError("Authenticode verification failed on staged boot images; install aborted")
            return
        }

        var blkEp uint64 = 0UL
        var blkRingVmo uint64 = 0UL
        var dmaVmo uint64 = 0UL
        var bufSlot uint64 = 0UL
        var totalSec uint64 = 0UL
        var foreignDriver uint32 = 0U
        var basaltVis uint64 = 0UL
        if !OpenAdminBlockSession(
            exec,
            targetTag,
            out blkEp,
            out blkRingVmo,
            out dmaVmo,
            out bufSlot,
            out totalSec,
            out foreignDriver,
            out basaltVis
        ) {
            result.SetError("Failed to connect admin provisioning session to target disk")
            return
        }

        let prov = Fat32EspProvisioner(blkEp, AdminBlkRingBase, bufSlot, totalSec, 10UL)
        var ok = prov.EnsureGptAndMountEsp()
        var efiCl uint32 = 0U
        var basaltCl uint32 = 0U
        var bootCl uint32 = 0U
        if ok {
            ok = prov.EnsureSubdirectory(prov.GetRootCluster(), "EFI", out efiCl)
        }
        if ok {
            ok = prov.EnsureSubdirectory(efiCl, "BASALT", out basaltCl)
        }
        if ok {
            ok = prov.EnsureSubdirectory(efiCl, "BOOT", out bootCl)
        }
        if ok {
            ok = WriteVerifiedBaseImagesToEsp(exec, prov, basaltCl, bootCl, archKind)
        }
        if ok {
            ok = WriteDefaultBootConfig(exec, prov, basaltCl)
        }
        if ok {
            ok = WriteNvramRequestFile(prov, basaltCl, archKind)
        }
        if ok {
            ok = prov.InitializeFreshBasaltPartition()
        }
        if ok {
            ok = prov.FlushDisk()
        }
        CloseAdminBlockSession(blkEp, blkRingVmo, dmaVmo, bufSlot)

        if !ok {
            result.SetError("Non-destructive disk installation failed (insufficient free space or I/O error)")
            return
        }

        result.Reset(ConsoleTable.KindTable)
        let _ = result.AddColumn("property", false)
        let _ = result.AddColumn("value", false)
        AppendKvRow(result, "status", "installed")
        AppendKvRow(result, "target", targetLabel)
        AppendKvU64Row(result, "esp_lba", prov.EspFirstLba)
        AppendKvU64Row(result, "basalt_lba", prov.BasaltFirstLba)
        AppendKvU64Row(result, "foreign_preserved", uint64(prov.ForeignPartCount))
        AppendKvU64Row(result, "images_verified", 8UL)
        AppendKvRow(result, "nvram_req", "written")
    }

    /// Executes `install update [target:nvme|ahci]` backing up active `\EFI\BASALT\` to `\EFI\BASALT.PREV\` before writing verified Base OS images.
    /// @param exec Owning CommandExecutor.
    /// @param line Input ASCII command line buffer.
    /// @param st Parsed command stage.
    /// @param result Output structured update result table.
    private func ExecuteInstallUpdate(
        exec CommandExecutor,
        line[]uint8,
        st ParsedCommandStage,
        result ConsoleTable
    ) void {
        var targetTag uint64 = 0UL
        var targetLabel = "nvme"
        if !ResolveInstallTarget(line, st, out targetTag, out targetLabel) {
            result.SetError("Invalid target. Specify target:nvme or target:ahci")
            return
        }

        if st.TargetTok >= 0 {
            let tOff = st.TokOffs[st.TargetTok]
            let tLen = st.TokLens[st.TargetTok]
            if tLen > 8 && TextBuf.EqualsIgnoreCase(line, tOff, 8, "https://") {
                ExecuteOtaBundleUpdate(exec, line, tOff, tLen, targetTag, targetLabel, result)
                return
            }
        }

        var archKind uint64 = 1UL
        if !VerifyAllStagedBaseImages(exec, out archKind) {
            result.SetError("Authenticode verification failed on staged update images")
            return
        }

        var blkEp uint64 = 0UL
        var blkRingVmo uint64 = 0UL
        var dmaVmo uint64 = 0UL
        var bufSlot uint64 = 0UL
        var totalSec uint64 = 0UL
        var foreignDriver uint32 = 0U
        var basaltVis uint64 = 0UL
        if !OpenAdminBlockSession(
            exec,
            targetTag,
            out blkEp,
            out blkRingVmo,
            out dmaVmo,
            out bufSlot,
            out totalSec,
            out foreignDriver,
            out basaltVis
        ) {
            result.SetError("Failed to connect admin provisioning session to target disk")
            return
        }

        var copyVmo uint64 = 0UL
        var mapped uint64 = 0UL
        var ok = SipAbi.VmoCreate(MaxBootImageBytes, out copyVmo) == 0L && SipAbi.VmoMap(
            0UL,
            copyVmo,
            CopyStagingBase,
            0UL,
            MaxBootImageBytes,
            SipAbi.ProtReadWrite,
            out mapped
        ) == 0L

        let prov = Fat32EspProvisioner(blkEp, AdminBlkRingBase, bufSlot, totalSec, 10UL)
        var efiCl uint32 = 0U
        var basaltCl uint32 = 0U
        var prevCl uint32 = 0U
        var bootCl uint32 = 0U
        if ok {
            ok = prov.MountExistingEspOnly()
        }
        if ok {
            ok = prov.EnsureSubdirectory(prov.GetRootCluster(), "EFI", out efiCl)
        }
        if ok {
            ok = prov.EnsureSubdirectory(efiCl, "BASALT", out basaltCl)
        }
        if ok {
            ok = prov.EnsureSubdirectory(efiCl, "BASALT.PREV", out prevCl)
        }
        if ok {
            ok = prov.EnsureSubdirectory(efiCl, "BOOT", out bootCl)
        }
        if ok {
            ok = CopySlotFiles(prov, basaltCl, prevCl, archKind, false)
        }
        if ok {
            ok = WriteVerifiedBaseImagesToEsp(exec, prov, basaltCl, bootCl, archKind)
        }
        if ok {
            ok = WriteDefaultBootConfig(exec, prov, basaltCl)
        }
        if ok {
            ok = prov.FlushDisk()
        }

        if copyVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, copyVmo, CopyStagingBase, 0UL, MaxBootImageBytes)
            let _ = SipAbi.CapRevoke(copyVmo, 1UL)
        }
        CloseAdminBlockSession(blkEp, blkRingVmo, dmaVmo, bufSlot)

        if !ok {
            result.SetError("A/B slot update failed on target ESP")
            return
        }

        result.Reset(ConsoleTable.KindTable)
        let _ = result.AddColumn("property", false)
        let _ = result.AddColumn("value", false)
        AppendKvRow(result, "status", "updated")
        AppendKvRow(result, "target", targetLabel)
        AppendKvRow(result, "backup_slot", "BASALT.PREV")
        AppendKvU64Row(result, "images_verified", 8UL)
    }

    /// Executes `install update https://... [target:nvme|ahci]` streaming a Tier-1 signed Base OS OTA `.bpkg`, verifying hybrid `BSLTSIG2` + per-image Authenticode, backing up `\EFI\BASALT\` to `\EFI\BASALT.PREV\`, and atomically writing all 8 updated images.
    /// @param exec Owning CommandExecutor.
    /// @param line Source ASCII command line buffer.
    /// @param urlOff Starting byte offset of the `https://` OTA bundle URL.
    /// @param urlLen Byte length of the OTA bundle URL.
    /// @param targetTag Target block service tag (`BLK.NVME` or `BLK.AHCI`).
    /// @param targetLabel Human-readable target label.
    /// @param result Output structured OTA update report or error.
    private func ExecuteOtaBundleUpdate(
        exec CommandExecutor,
        line[]uint8,
        urlOff int32,
        urlLen int32,
        targetTag uint64,
        targetLabel string,
        result ConsoleTable
    ) void {
        var imgVmo uint64 = 0UL
        var imgBytes uint64 = 0UL
        var bootFlags uint64 = 0UL
        var archKind uint64 = 1UL
        if FetchBootImageVmo(exec, 0UL, out imgVmo, out imgBytes, out bootFlags, out archKind) {
            let _ = SipAbi.CapRevoke(imgVmo, 1UL)
        }

        var otaVmo uint64 = 0UL
        var otaBytes uint64 = 0UL
        if !PkgCommandHandler.DownloadHttpsBpkg(exec, line, urlOff, urlLen, result, out otaVmo, out otaBytes) {
            return
        }
        if otaBytes > BpkgProtocol.MaxOtaBundleBytes {
            let _ = SipAbi.CapRevoke(otaVmo, 1UL)
            result.SetError("OTA bundle exceeds 16 MB limit")
            return
        }

        let mapBytes = (otaBytes + 4095UL) & 0xFFFFFFFFFFFFF000UL
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, otaVmo, OtaBundleMapBase, 0UL, mapBytes, SipAbi.ProtRead, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(otaVmo, 1UL)
            result.SetError("Failed to map downloaded OTA bundle")
            return
        }

        let archSt = BpkgArchiveAndManifest.ValidateArchiveAndManifest(OtaBundleMapBase, otaBytes, _otaParsed)
        var sigSt = archSt
        if archSt == SipServiceProtocol.RpcOk {
            let otaStamp = ReadOtaStampSec(exec)
            var rotated = false
            sigSt = BpkgArchiveAndManifest.VerifyHybridSignature(
                OtaBundleMapBase,
                _otaParsed,
                otaStamp,
                false,
                _otaEmptyPub,
                false,
                _otaEmptyPub,
                out rotated
            )
        }
        if sigSt == SipServiceProtocol.RpcOk {
            if _otaParsed.Tier != BpkgProtocol.TierOfficialRelease || !TextBuf.EqualsIgnoreCase(
                _otaParsed.Id,
                0,
                _otaParsed.IdLen,
                "basalt.base-os"
            ) {
                sigSt = BpkgProtocol.RpcErrPkgBadSignature
            }
        }
        if sigSt != SipServiceProtocol.RpcOk {
            let _ = SipAbi.VmoUnmap(0UL, otaVmo, OtaBundleMapBase, 0UL, mapBytes)
            let _ = SipAbi.CapRevoke(otaVmo, 1UL)
            result.SetError("OTA bundle Tier-1 Ed448+ML-DSA-87 signature or rollback verification failed")
            return
        }

        let entOff = [8]uint64{}
        let entLen = [8]uint64{}
        let pathTmp = [48]uint8{}
        var i int32 = 0
        while i < 8 {
            var pLen int32 = 0
            TextBuf.AppendLiteral(pathTmp, ref pLen, 48, "esp/")
            TextBuf.AppendLiteral(pathTmp, ref pLen, 48, BaseImageFileName(i, archKind))
            let idx = BpkgArchiveAndManifest.FindEntryByPath(OtaBundleMapBase, _otaParsed.FileCount, pathTmp, pLen)
            if idx < 0 {
                let _ = SipAbi.VmoUnmap(0UL, otaVmo, OtaBundleMapBase, 0UL, mapBytes)
                let _ = SipAbi.CapRevoke(otaVmo, 1UL)
                result.SetError("OTA bundle missing required Base OS binary for host architecture")
                return
            }
            let dirRec = OtaBundleMapBase + BpkgProtocol.HeaderBytes + (uint64(idx) * BpkgProtocol.DirEntryBytes)
            let dOff = SipAbi.ReadU64(dirRec + 0x00UL)
            let dLen = SipAbi.ReadU64(dirRec + 0x08UL)
            if dLen < 128UL || dLen > MaxBootImageBytes || !PeAuthenticodeVerifier.VerifyMappedPe(
                OtaBundleMapBase + dOff,
                dLen
            ) {
                let _ = SipAbi.VmoUnmap(0UL, otaVmo, OtaBundleMapBase, 0UL, mapBytes)
                let _ = SipAbi.CapRevoke(otaVmo, 1UL)
                result.SetError("OTA bundle Authenticode verification failed; ESP untouched")
                return
            }
            entOff[i] = dOff
            entLen[i] = dLen
            i = i + 1
        }

        var blkEp uint64 = 0UL
        var blkRingVmo uint64 = 0UL
        var dmaVmo uint64 = 0UL
        var bufSlot uint64 = 0UL
        var totalSec uint64 = 0UL
        var foreignDriver uint32 = 0U
        var basaltVis uint64 = 0UL
        if !OpenAdminBlockSession(
            exec,
            targetTag,
            out blkEp,
            out blkRingVmo,
            out dmaVmo,
            out bufSlot,
            out totalSec,
            out foreignDriver,
            out basaltVis
        ) {
            let _ = SipAbi.VmoUnmap(0UL, otaVmo, OtaBundleMapBase, 0UL, mapBytes)
            let _ = SipAbi.CapRevoke(otaVmo, 1UL)
            result.SetError("Failed to connect admin provisioning session to target disk")
            return
        }

        var copyVmo uint64 = 0UL
        var ok = SipAbi.VmoCreate(MaxBootImageBytes, out copyVmo) == 0L && SipAbi.VmoMap(
            0UL,
            copyVmo,
            CopyStagingBase,
            0UL,
            MaxBootImageBytes,
            SipAbi.ProtReadWrite,
            out mapped
        ) == 0L

        let prov = Fat32EspProvisioner(blkEp, AdminBlkRingBase, bufSlot, totalSec, 10UL)
        var efiCl uint32 = 0U
        var basaltCl uint32 = 0U
        var prevCl uint32 = 0U
        var bootCl uint32 = 0U
        if ok {
            ok = prov.MountExistingEspOnly()
        }
        if ok {
            ok = prov.EnsureSubdirectory(prov.GetRootCluster(), "EFI", out efiCl)
        }
        if ok {
            ok = prov.EnsureSubdirectory(efiCl, "BASALT", out basaltCl)
        }
        if ok {
            ok = prov.EnsureSubdirectory(efiCl, "BASALT.PREV", out prevCl)
        }
        if ok {
            ok = prov.EnsureSubdirectory(efiCl, "BOOT", out bootCl)
        }
        if ok {
            ok = CopySlotFiles(prov, basaltCl, prevCl, archKind, false)
        }
        i = 0
        while ok && i < 8 {
            let fname = BaseImageFileName(i, archKind)
            let imgAddr = OtaBundleMapBase + entOff[i]
            let imgLen32 = uint32(entLen[i])
            ok = prov.WriteOrReplaceFile(basaltCl, fname, imgAddr, imgLen32)
            if ok && i == 0 {
                ok = prov.WriteOrReplaceFile(bootCl, fname, imgAddr, imgLen32)
            }
            i = i + 1
        }
        let cfgPathBuf = [16]uint8{}
        var cfgPathLen int32 = 0
        TextBuf.AppendLiteral(cfgPathBuf, ref cfgPathLen, 16, "esp/BOOT.CFG")
        let cfgIdx = BpkgArchiveAndManifest.FindEntryByPath(
            OtaBundleMapBase,
            _otaParsed.FileCount,
            cfgPathBuf,
            cfgPathLen
        )
        if ok && cfgIdx >= 0 {
            let cfgRec = OtaBundleMapBase + BpkgProtocol.HeaderBytes + (uint64(cfgIdx) * BpkgProtocol.DirEntryBytes)
            let cfgOff = SipAbi.ReadU64(cfgRec + 0x00UL)
            let cfgLen = SipAbi.ReadU64(cfgRec + 0x08UL)
            if cfgLen > 0UL && cfgLen <= 4096UL {
                ok = prov.WriteOrReplaceFile(basaltCl, "BOOT.CFG", OtaBundleMapBase + cfgOff, uint32(cfgLen))
            } else {
                ok = false
            }
        }
        if ok {
            ok = prov.FlushDisk()
        }

        if copyVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, copyVmo, CopyStagingBase, 0UL, MaxBootImageBytes)
            let _ = SipAbi.CapRevoke(copyVmo, 1UL)
        }
        CloseAdminBlockSession(blkEp, blkRingVmo, dmaVmo, bufSlot)
        let _ = SipAbi.VmoUnmap(0UL, otaVmo, OtaBundleMapBase, 0UL, mapBytes)
        let _ = SipAbi.CapRevoke(otaVmo, 1UL)

        if !ok {
            result.SetError("OTA A/B slot update failed while staging target ESP")
            return
        }
        let _ = WriteOtaStampSec(exec, _otaParsed.TimestampUnixSec)

        result.Reset(ConsoleTable.KindTable)
        let _ = result.AddColumn("property", false)
        let _ = result.AddColumn("value", false)
        AppendKvRow(result, "status", "ota_updated")
        AppendKvRow(result, "target", targetLabel)
        AppendKvRow(result, "backup_slot", "BASALT.PREV")
        AppendKvU64Row(result, "images_verified", 8UL)
        AppendKvU64Row(result, "timestamp", _otaParsed.TimestampUnixSec)
    }

    /// Reads the persisted 8-byte Base OS OTA anti-rollback stamp from `/system/keys/ota.stamp` (returns 0 if absent).
    /// @param exec Owning CommandExecutor.
    /// @returns Last accepted OTA UNIX timestamp in seconds, or 0.
    private func ReadOtaStampSec(exec CommandExecutor) uint64 {
        let pBuf = [32]uint8{}
        var pLen int32 = 0
        TextBuf.AppendLiteral(pBuf, ref pLen, 32, "/system/keys/ota.stamp")
        var pIno uint32 = 0U
        var ino uint32 = 0U
        var k uint32 = 0U
        var b uint64 = 0UL
        var lOff int32 = 0
        var lLen int32 = 0
        if !exec.ResolvePathUtf8(pBuf, 0, pLen, out pIno, out ino, out k, out b, out lOff, out lLen) ||
            ino == 0U ||
            k != 2U ||
            b != 8UL {
            return 0UL
        }
        var roVmo uint64 = 0UL
        var fBytes uint64 = 0UL
        if !PicoProcessLauncher.FsReadRoVmo(exec.Ctx, ino, out roVmo, out fBytes) || roVmo == 0UL || fBytes != 8UL {
            if roVmo != 0UL {
                let _ = SipAbi.CapRevoke(roVmo, 1UL)
            }
            return 0UL
        }
        var mapped uint64 = 0UL
        var ts uint64 = 0UL
        if SipAbi.VmoMap(0UL, roVmo, BootImageMapBase, 0UL, 4096UL, SipAbi.ProtRead, out mapped) == 0L {
            ts = SipAbi.ReadU64(BootImageMapBase)
            let _ = SipAbi.VmoUnmap(0UL, roVmo, BootImageMapBase, 0UL, 4096UL)
        }
        let _ = SipAbi.CapRevoke(roVmo, 1UL)
        return ts
    }

    /// Persists the verified Base OS OTA UNIX timestamp into `/system/keys/ota.stamp`.
    /// @param exec Owning CommandExecutor.
    /// @param stampSec Verified OTA bundle UNIX timestamp.
    /// @returns True when written cleanly.
    private func WriteOtaStampSec(exec CommandExecutor, stampSec uint64) bool {
        let pBuf = [16]uint8{}
        var pLen int32 = 0
        TextBuf.AppendLiteral(pBuf, ref pLen, 16, "/system/keys")
        var pIno uint32 = 0U
        var keysIno uint32 = 0U
        var k uint32 = 0U
        var b uint64 = 0UL
        var lOff int32 = 0
        var lLen int32 = 0
        if !exec.ResolvePathUtf8(pBuf, 0, pLen, out pIno, out keysIno, out k, out b, out lOff, out lLen) ||
            keysIno == 0U ||
            k != 1U {
            return false
        }
        var vmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out vmo) != 0L || SipAbi.VmoMap(
            0UL,
            vmo,
            BootImageMapBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if vmo != 0UL {
                let _ = SipAbi.CapRevoke(vmo, 1UL)
            }
            return false
        }
        SipAbi.WriteU64(BootImageMapBase, stampSec)
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, vmo, BootImageMapBase, 0UL, 4096UL)
        let fName = [16]uint8{}
        var fLen int32 = 0
        TextBuf.AppendLiteral(fName, ref fLen, 16, "ota.stamp")
        let ok = exec.WriteExistingVmoUtf8(keysIno, fName, 0, fLen, vmo, 8UL)
        let _ = SipAbi.CapRevoke(vmo, 1UL)
        return ok
    }

    /// Executes `install rollback [target:nvme|ahci]` restoring Authenticode-verified images from `\EFI\BASALT.PREV\` into `\EFI\BASALT\`.
    /// @param exec Owning CommandExecutor.
    /// @param line Input ASCII command line buffer.
    /// @param st Parsed command stage.
    /// @param result Output structured rollback result table.
    private func ExecuteInstallRollback(
        exec CommandExecutor,
        line[]uint8,
        st ParsedCommandStage,
        result ConsoleTable
    ) void {
        var targetTag uint64 = 0UL
        var targetLabel = "nvme"
        if !ResolveInstallTarget(line, st, out targetTag, out targetLabel) {
            result.SetError("Invalid target. Specify target:nvme or target:ahci")
            return
        }

        var imgVmo uint64 = 0UL
        var imgBytes uint64 = 0UL
        var bootFlags uint64 = 0UL
        var archKind uint64 = 1UL
        if FetchBootImageVmo(exec, 0UL, out imgVmo, out imgBytes, out bootFlags, out archKind) {
            let _ = SipAbi.CapRevoke(imgVmo, 1UL)
        }

        var blkEp uint64 = 0UL
        var blkRingVmo uint64 = 0UL
        var dmaVmo uint64 = 0UL
        var bufSlot uint64 = 0UL
        var totalSec uint64 = 0UL
        var foreignDriver uint32 = 0U
        var basaltVis uint64 = 0UL
        if !OpenAdminBlockSession(
            exec,
            targetTag,
            out blkEp,
            out blkRingVmo,
            out dmaVmo,
            out bufSlot,
            out totalSec,
            out foreignDriver,
            out basaltVis
        ) {
            result.SetError("Failed to connect admin provisioning session to target disk")
            return
        }

        var copyVmo uint64 = 0UL
        var mapped uint64 = 0UL
        var ok = SipAbi.VmoCreate(MaxBootImageBytes, out copyVmo) == 0L && SipAbi.VmoMap(
            0UL,
            copyVmo,
            CopyStagingBase,
            0UL,
            MaxBootImageBytes,
            SipAbi.ProtReadWrite,
            out mapped
        ) == 0L

        let prov = Fat32EspProvisioner(blkEp, AdminBlkRingBase, bufSlot, totalSec, 10UL)
        var efiCl uint32 = 0U
        var basaltCl uint32 = 0U
        var prevCl uint32 = 0U
        var bootCl uint32 = 0U
        if ok {
            ok = prov.MountExistingEspOnly()
        }
        if ok {
            ok = prov.EnsureSubdirectory(prov.GetRootCluster(), "EFI", out efiCl)
        }
        if ok {
            ok = prov.EnsureSubdirectory(efiCl, "BASALT", out basaltCl)
        }
        if ok {
            ok = prov.EnsureSubdirectory(efiCl, "BASALT.PREV", out prevCl)
        }
        if ok {
            ok = prov.EnsureSubdirectory(efiCl, "BOOT", out bootCl)
        }
        if ok {
            ok = CopySlotFiles(prov, prevCl, basaltCl, archKind, true)
        }
        if ok {
            let kernName = KernelFileNameForArch(archKind)
            var kernSize uint32 = 0U
            if prov.ReadFileFromDirectory(basaltCl, kernName, CopyStagingBase, MaxBootImageBytes, out kernSize) &&
                kernSize > 0U {
                ok = prov.WriteOrReplaceFile(bootCl, kernName, CopyStagingBase, kernSize)
            }
        }
        if ok {
            ok = prov.FlushDisk()
        }

        if copyVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, copyVmo, CopyStagingBase, 0UL, MaxBootImageBytes)
            let _ = SipAbi.CapRevoke(copyVmo, 1UL)
        }
        CloseAdminBlockSession(blkEp, blkRingVmo, dmaVmo, bufSlot)

        if !ok {
            result.SetError("Rollback failed (BASALT.PREV missing or Authenticode check failed)")
            return
        }

        result.Reset(ConsoleTable.KindTable)
        let _ = result.AddColumn("property", false)
        let _ = result.AddColumn("value", false)
        AppendKvRow(result, "status", "rolled_back")
        AppendKvRow(result, "target", targetLabel)
        AppendKvRow(result, "restored_from", "BASALT.PREV")
    }

    /// Verifies PE32+ Authenticode signatures on the running kernel EFI binary and all 7 Base OS SIPs before writing any disk sectors.
    /// @param exec Owning CommandExecutor.
    /// @param outArchKind Receives the active BasaltBootInfo ArchKind (1=x64, 2=arm64).
    /// @returns True when all 8 images passed Ring-3 RSA-2048 Authenticode verification.
    private func VerifyAllStagedBaseImages(exec CommandExecutor, out outArchKind uint64) bool {
        outArchKind = 1UL
        let tags = GetBaseImageTags()
        var i int32 = 0
        while i < 8 {
            var vmo uint64 = 0UL
            var bytes uint64 = 0UL
            var bFlags uint64 = 0UL
            var aKind uint64 = 1UL
            if !FetchBootImageVmo(exec, tags[i], out vmo, out bytes, out bFlags, out aKind) {
                return false
            }
            if i == 0 {
                outArchKind = aKind
            }
            let sigOk = VerifyMappedBootImageVmo(vmo, bytes)
            let _ = SipAbi.CapRevoke(vmo, 1UL)
            if !sigOk {
                return false
            }
            i = i + 1
        }
        return true
    }

    /// Fetches, Authenticode-verifies, and writes the kernel EFI binary plus all 7 Base OS SIPs into `\EFI\BASALT` and `\EFI\BOOT`.
    /// @param exec Owning CommandExecutor.
    /// @param prov Mounted FAT32 ESP provisioner.
    /// @param basaltCl Starting cluster of `\EFI\BASALT`.
    /// @param bootCl Starting cluster of `\EFI\BOOT`.
    /// @param archKind Target architecture identifier (1=x64, 2=arm64).
    /// @returns True when all 8 verified binaries were written cleanly.
    private func WriteVerifiedBaseImagesToEsp(
        exec CommandExecutor,
        prov Fat32EspProvisioner,
        basaltCl uint32,
        bootCl uint32,
        archKind uint64
    ) bool {
        let tags = GetBaseImageTags()
        var i int32 = 0
        while i < 8 {
            var vmo uint64 = 0UL
            var bytes uint64 = 0UL
            var bFlags uint64 = 0UL
            var aKind uint64 = 1UL
            if !FetchBootImageVmo(exec, tags[i], out vmo, out bytes, out bFlags, out aKind) {
                return false
            }
            if bytes == 0UL || bytes > MaxBootImageBytes {
                let _ = SipAbi.CapRevoke(vmo, 1UL)
                return false
            }
            let mapBytes = (bytes + 4095UL) & ~4095UL
            var mapped uint64 = 0UL
            if SipAbi.VmoMap(0UL, vmo, BootImageMapBase, 0UL, mapBytes, SipAbi.ProtRead, out mapped) != 0L {
                let _ = SipAbi.CapRevoke(vmo, 1UL)
                return false
            }
            var ok = PeAuthenticodeVerifier.VerifyMappedPe(BootImageMapBase, bytes)
            if ok {
                let fname = BaseImageFileName(i, archKind)
                ok = prov.WriteOrReplaceFile(basaltCl, fname, BootImageMapBase, uint32(bytes))
                if ok && i == 0 {
                    ok = prov.WriteOrReplaceFile(bootCl, fname, BootImageMapBase, uint32(bytes))
                }
            }
            let _ = SipAbi.VmoUnmap(0UL, vmo, BootImageMapBase, 0UL, mapBytes)
            let _ = SipAbi.CapRevoke(vmo, 1UL)
            if !ok {
                return false
            }
            i = i + 1
        }
        return true
    }

    /// Copies all Base OS images and BOOT.CFG between `\EFI\BASALT` and `\EFI\BASALT.PREV` using <see cref="CopyStagingBase"/>.
    /// @param prov Mounted FAT32 ESP provisioner.
    /// @param srcCl Source slot directory cluster.
    /// @param dstCl Destination slot directory cluster.
    /// @param archKind Target architecture identifier (1=x64, 2=arm64).
    /// @param requireVerify True on rollback to enforce Authenticode verification on every restored PE image.
    /// @returns True when all slot files were copied cleanly.
    private func CopySlotFiles(
        prov Fat32EspProvisioner,
        srcCl uint32,
        dstCl uint32,
        archKind uint64,
        requireVerify bool
    ) bool {
        var i int32 = 0
        while i < 8 {
            let fname = BaseImageFileName(i, archKind)
            var fSize uint32 = 0U
            if !prov.ReadFileFromDirectory(srcCl, fname, CopyStagingBase, MaxBootImageBytes, out fSize) || fSize == 0U {
                return false
            }
            if requireVerify && !PeAuthenticodeVerifier.VerifyMappedPe(CopyStagingBase, uint64(fSize)) {
                return false
            }
            if !prov.WriteOrReplaceFile(dstCl, fname, CopyStagingBase, fSize) {
                return false
            }
            i = i + 1
        }
        var cfgSize uint32 = 0U
        if prov.ReadFileFromDirectory(srcCl, "BOOT.CFG", CopyStagingBase, 4096UL, out cfgSize) && cfgSize > 0U {
            if !prov.WriteOrReplaceFile(dstCl, "BOOT.CFG", CopyStagingBase, cfgSize) {
                return false
            }
        }
        return true
    }

    /// Writes the active slot's authenticated signed `\EFI\BASALT\BOOT.CFG` file to the target ESP.
    /// @param exec Owning CommandExecutor used to request the authenticated `BOOT.CFG` VMO from Supervisor.
    /// @param prov Mounted FAT32 ESP provisioner.
    /// @param basaltCl Starting cluster of `\EFI\BASALT`.
    /// @returns True when the signed BOOT.CFG was written cleanly.
    private func WriteDefaultBootConfig(exec CommandExecutor, prov Fat32EspProvisioner, basaltCl uint32) bool {
        var cfgVmo uint64 = 0UL
        var cfgBytes uint64 = 0UL
        var cfgFlags uint64 = 0UL
        var cfgArch uint64 = 0UL
        if !FetchBootImageVmo(exec, 0x00474643544F4F42UL, out cfgVmo, out cfgBytes, out cfgFlags, out cfgArch) ||
            cfgVmo == 0UL ||
            cfgBytes == 0UL ||
            cfgBytes > 4096UL {
            if cfgVmo != 0UL {
                let _ = SipAbi.CapRevoke(cfgVmo, 1UL)
            }
            return false
        }
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, cfgVmo, BootImageMapBase, 0UL, 4096UL, SipAbi.ProtRead, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(cfgVmo, 1UL)
            return false
        }
        let ok = prov.WriteOrReplaceFile(basaltCl, "BOOT.CFG", BootImageMapBase, uint32(cfgBytes))
        let _ = SipAbi.VmoUnmap(0UL, cfgVmo, BootImageMapBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(cfgVmo, 1UL)
        return ok
    }

    /// Writes the 80-byte pre-ExitBootServices `\EFI\BASALT\NVRAM.REQ` descriptor so first cold boot registers `Boot005A` and prepends `BootOrder`.
    /// @param prov Mounted FAT32 ESP provisioner containing ESP GPT partition metadata.
    /// @param basaltCl Starting cluster of `\EFI\BASALT`.
    /// @param archKind Target architecture identifier (1=x64, 2=arm64).
    /// @returns True when NVRAM.REQ was written cleanly.
    private func WriteNvramRequestFile(prov Fat32EspProvisioner, basaltCl uint32, archKind uint64) bool {
        var vmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out vmo) != 0L || SipAbi.VmoMap(
            0UL,
            vmo,
            BootImageMapBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if vmo != 0UL {
                let _ = SipAbi.CapRevoke(vmo, 1UL)
            }
            return false
        }
        SipAbi.MemZero(BootImageMapBase, 80UL)
        SipAbi.WriteU64(BootImageMapBase + 0x00UL, NvramReqMagic)
        SipAbi.WriteU32(BootImageMapBase + 0x08UL, prov.EspPartNumber)
        SipAbi.WriteU32(BootImageMapBase + 0x0CUL, 0x005AU)
        SipAbi.WriteU64(BootImageMapBase + 0x10UL, prov.EspFirstLba)
        SipAbi.WriteU64(BootImageMapBase + 0x18UL, prov.EspSectorCount)
        var g int32 = 0
        while g < 16 {
            SipAbi.WriteU8(BootImageMapBase + 0x20UL + uint64(g), prov.EspUniqueGuid[g])
            g = g + 1
        }
        let pathStr = if archKind == 2UL {
            "\\EFI\\BASALT\\BOOTAA64.EFI"
        } else {
            "\\EFI\\BASALT\\BOOTX64.EFI"
        }
        var p int32 = 0
        while p < pathStr.Length && p < 31 {
            SipAbi.WriteU8(BootImageMapBase + 0x30UL + uint64(p), uint8(pathStr[p]))
            p = p + 1
        }
        let ok = prov.WriteOrReplaceFile(basaltCl, "NVRAM.REQ", BootImageMapBase, 80U)
        let _ = SipAbi.VmoUnmap(0UL, vmo, BootImageMapBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(vmo, 1UL)
        return ok
    }

    /// Maps a staged boot image VMO read-only at <see cref="BootImageMapBase"/>, verifies its Authenticode signature, and unmaps it cleanly.
    /// @param vmo Read-only boot image VMO grant handle.
    /// @param byteLen Exact PE32+ image byte length.
    /// @returns True when the image passed RSA-2048 Authenticode verification.
    private func VerifyMappedBootImageVmo(vmo uint64, byteLen uint64) bool {
        if vmo == 0UL || byteLen == 0UL || byteLen > MaxBootImageBytes {
            return false
        }
        let mapBytes = (byteLen + 4095UL) & ~4095UL
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, vmo, BootImageMapBase, 0UL, mapBytes, SipAbi.ProtRead, out mapped) != 0L {
            return false
        }
        let ok = PeAuthenticodeVerifier.VerifyMappedPe(BootImageMapBase, byteLen)
        let _ = SipAbi.VmoUnmap(0UL, vmo, BootImageMapBase, 0UL, mapBytes)
        return ok
    }

    /// Requests an attenuated read-only VMO grant for one staged boot image from Supervisor via DirOpGetBootImageVmo.
    /// @param exec Owning CommandExecutor.
    /// @param imageTag 0 for the running kernel EFI binary, or an 8-byte ASCII BasaltBootImageEntry tag.
    /// @param outVmo Receives the read-only VMO grant handle (caller must revoke).
    /// @param outBytes Receives the exact image byte length.
    /// @param outBootFlags Receives the BasaltBootInfo BootFlags byte.
    /// @param outArchKind Receives the BasaltBootInfo ArchKind byte (1=x64, 2=arm64).
    /// @returns True when Supervisor returned RpcOk and delivered the VMO grant.
    private func FetchBootImageVmo(
        exec CommandExecutor,
        imageTag uint64,
        out outVmo uint64,
        out outBytes uint64,
        out outBootFlags uint64,
        out outArchKind uint64
    ) bool {
        outVmo = 0UL
        outBytes = 0UL
        outBootFlags = 0UL
        outArchKind = 1UL
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            exec.Ctx.DirEp,
            exec.Ctx.DirRingVaddr,
            SipServiceProtocol.DirOpGetBootImageVmo,
            0U,
            exec.Ctx.AllocReqId(),
            imageTag,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if st != SipServiceProtocol.RpcOk {
            return false
        }
        if !SipServiceProtocol.RecvHandleBlocking(exec.Ctx.DirEp, out outVmo) {
            return false
        }
        outBytes = r0
        outBootFlags = r1
        outArchKind = r2
        return outVmo != 0UL && outBytes > 0UL
    }

    /// Opens an admin provisioning block session over DirOpConnectAdminBlock, registers a 512 KB DMA staging VMO, and queries disk layout.
    /// @param exec Owning CommandExecutor.
    /// @param serviceTag Target block service tag (BLK.NVME, BLK.AHCI, or BLK.USB).
    /// @param outBlkEp Receives client block channel endpoint handle.
    /// @param outBlkRingVmo Receives client-owned 4 KB block session ring VMO handle.
    /// @param outDmaVmo Receives client-owned 512 KB DMA staging VMO handle mapped at <see cref="Fat32EspProvisioner.DmaStagingBase"/>.
    /// @param outBufSlot Receives registered DMA buffer slot index.
    /// @param outTotalSectors Receives total physical 512-byte disk sectors.
    /// @param outForeignCount Receives driver-reported pre-existing foreign partition count.
    /// @param outBasaltVisible Receives current BasaltFS visible sector count.
    /// @returns True when the admin block session and DMA staging buffer are ready.
    private func OpenAdminBlockSession(
        exec CommandExecutor,
        serviceTag uint64,
        out outBlkEp uint64,
        out outBlkRingVmo uint64,
        out outDmaVmo uint64,
        out outBufSlot uint64,
        out outTotalSectors uint64,
        out outForeignCount uint32,
        out outBasaltVisible uint64
    ) bool {
        outBlkEp = 0UL
        outBlkRingVmo = 0UL
        outDmaVmo = 0UL
        outBufSlot = 0UL
        outTotalSectors = 0UL
        outForeignCount = 0U
        outBasaltVisible = 0UL

        var cliEp uint64 = 0UL
        var srvEp uint64 = 0UL
        var ringVmo uint64 = 0UL
        var cliGrant uint64 = 0UL
        var mapped uint64 = 0UL
        let cliRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap
        if SipAbi.VmoCreate(4096UL, out ringVmo) != 0L || SipAbi.VmoGrant(ringVmo, cliRights, out cliGrant) != 0L ||
            SipAbi.VmoMap(0UL, cliGrant, AdminBlkRingBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
            SipAbi.ChannelCreate(ringVmo, 16UL, out cliEp, out srvEp) != 0L {
            if cliEp != 0UL {
                let _ = SipAbi.CapRevoke(cliEp, 0UL)
            }
            if srvEp != 0UL {
                let _ = SipAbi.CapRevoke(srvEp, 0UL)
            }
            if cliGrant != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, cliGrant, AdminBlkRingBase, 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(cliGrant, 1UL)
            }
            if ringVmo != 0UL {
                let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            }
            return false
        }

        SipServiceProtocol.InitSessionRing(AdminBlkRingBase, 1U)
        if !SipServiceProtocol.SendHandleBlocking(exec.Ctx.DirEp, srvEp) {
            let _ = SipAbi.CapRevoke(srvEp, 0UL)
            let _ = SipAbi.CapRevoke(cliEp, 0UL)
            let _ = SipAbi.VmoUnmap(0UL, cliGrant, AdminBlkRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(cliGrant, 1UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return false
        }
        if !SipServiceProtocol.SendHandleBlocking(exec.Ctx.DirEp, ringVmo) {
            let _ = SipAbi.CapRevoke(cliEp, 0UL)
            let _ = SipAbi.VmoUnmap(0UL, cliGrant, AdminBlkRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(cliGrant, 1UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return false
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let connSt = SipServiceProtocol.CallSessionBlocking(
            exec.Ctx.DirEp,
            exec.Ctx.DirRingVaddr,
            SipServiceProtocol.DirOpConnectAdminBlock,
            0U,
            exec.Ctx.AllocReqId(),
            serviceTag,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if connSt != SipServiceProtocol.RpcOk {
            let _ = SipAbi.CapRevoke(cliEp, 0UL)
            let _ = SipAbi.VmoUnmap(0UL, cliGrant, AdminBlkRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(cliGrant, 1UL)
            return false
        }
        ringVmo = cliGrant

        let laySt = SipServiceProtocol.CallSessionBlocking(
            cliEp,
            AdminBlkRingBase,
            SipServiceProtocol.BlkOpQueryDiskLayout,
            0U,
            1UL,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if laySt != SipServiceProtocol.RpcOk || r0 < 131072UL {
            let _ = SipAbi.CapRevoke(cliEp, 0UL)
            let _ = SipAbi.VmoUnmap(0UL, ringVmo, AdminBlkRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return false
        }
        outTotalSectors = r0
        outForeignCount = uint32(r1 >> 32)
        outBasaltVisible = r2

        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        var dmaVmo uint64 = 0UL
        var dmaGrant uint64 = 0UL
        if SipAbi.VmoCreate(Fat32EspProvisioner.DmaStagingBytes, out dmaVmo) != 0L || SipAbi.VmoMap(
            0UL,
            dmaVmo,
            Fat32EspProvisioner.DmaStagingBase,
            0UL,
            Fat32EspProvisioner.DmaStagingBytes,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.VmoGrant(dmaVmo, rwGrant, out dmaGrant) != 0L || !SipServiceProtocol.SendHandleBlocking(
            cliEp,
            dmaGrant
        ) {
            if dmaVmo != 0UL {
                let _ = SipAbi.VmoUnmap(
                    0UL,
                    dmaVmo,
                    Fat32EspProvisioner.DmaStagingBase,
                    0UL,
                    Fat32EspProvisioner.DmaStagingBytes
                )
                let _ = SipAbi.CapRevoke(dmaVmo, 1UL)
            }
            let _ = SipAbi.CapRevoke(cliEp, 0UL)
            let _ = SipAbi.VmoUnmap(0UL, ringVmo, AdminBlkRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return false
        }

        let regSt = SipServiceProtocol.CallSessionBlocking(
            cliEp,
            AdminBlkRingBase,
            SipServiceProtocol.BlkOpRegisterBuffer,
            0U,
            2UL,
            Fat32EspProvisioner.DmaStagingBytes,
            SipAbi.DmaReadWrite,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if regSt != SipServiceProtocol.RpcOk {
            let _ = SipAbi.VmoUnmap(
                0UL,
                dmaVmo,
                Fat32EspProvisioner.DmaStagingBase,
                0UL,
                Fat32EspProvisioner.DmaStagingBytes
            )
            let _ = SipAbi.CapRevoke(dmaVmo, 1UL)
            let _ = SipAbi.CapRevoke(cliEp, 0UL)
            let _ = SipAbi.VmoUnmap(0UL, ringVmo, AdminBlkRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return false
        }

        outBlkEp = cliEp
        outBlkRingVmo = ringVmo
        outDmaVmo = dmaVmo
        outBufSlot = r0
        return true
    }

    /// Unregisters the 512 KB DMA staging buffer and closes all handles associated with an admin block session.
    /// @param blkEp Admin block channel endpoint handle.
    /// @param blkRingVmo Client-owned 4 KB block session ring VMO handle.
    /// @param dmaVmo Client-owned 512 KB DMA staging VMO handle.
    /// @param bufSlot Registered DMA buffer slot index.
    private func CloseAdminBlockSession(blkEp uint64, blkRingVmo uint64, dmaVmo uint64, bufSlot uint64) void {
        if blkEp != 0UL {
            var r0 uint64 = 0UL
            var r1 uint64 = 0UL
            var r2 uint64 = 0UL
            var r3 uint64 = 0UL
            let _ = SipServiceProtocol.CallSessionBlocking(
                blkEp,
                AdminBlkRingBase,
                SipServiceProtocol.BlkOpUnregisterBuffer,
                0U,
                999999UL,
                bufSlot,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            )
            let _ = SipAbi.CapRevoke(blkEp, 0UL)
        }
        if dmaVmo != 0UL {
            let _ = SipAbi.VmoUnmap(
                0UL,
                dmaVmo,
                Fat32EspProvisioner.DmaStagingBase,
                0UL,
                Fat32EspProvisioner.DmaStagingBytes
            )
            let _ = SipAbi.CapRevoke(dmaVmo, 1UL)
        }
        if blkRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, blkRingVmo, AdminBlkRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(blkRingVmo, 1UL)
        }
    }

    /// Resolves the optional `target:<nvme|ahci>` option from <paramref name="st"/> (defaulting to nvme).
    /// @param line Input ASCII command line buffer.
    /// @param st Parsed command stage.
    /// @param outServiceTag Receives ServiceTagBlockNvme or ServiceTagBlockAhci.
    /// @param outLabel Receives `"nvme"` or `"ahci"`.
    /// @returns True when the target argument is valid.
    private func ResolveInstallTarget(
        line[]uint8,
        st ParsedCommandStage,
        out outServiceTag uint64,
        out outLabel string
    ) bool {
        outServiceTag = SipServiceProtocol.ServiceTagBlockNvme
        outLabel = "nvme"
        var vOff int32 = 0
        var vLen int32 = 0
        if !FindKvOption(line, st, "target", out vOff, out vLen) {
            return true
        }
        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "nvme") {
            outServiceTag = SipServiceProtocol.ServiceTagBlockNvme
            outLabel = "nvme"
            return true
        }
        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "ahci") || TextBuf.EqualsIgnoreCase(line, vOff, vLen, "sata") {
            outServiceTag = SipServiceProtocol.ServiceTagBlockAhci
            outLabel = "ahci"
            return true
        }
        return false
    }

    /// Finds a `key:value` option inside <paramref name="st"/> and returns the slice of `value`.
    /// @param line Input ASCII command line buffer.
    /// @param st Parsed command stage.
    /// @param key Target option key name.
    /// @param outValOff Receives value starting offset in <paramref name="line"/>.
    /// @param outValLen Receives value byte length.
    /// @returns True when the key option was present.
    private func FindKvOption(
        line[]uint8,
        st ParsedCommandStage,
        key string,
        out outValOff int32,
        out outValLen int32
    ) bool -> st.TryGetOption(line, key, out outValOff, out outValLen)

    /// Returns the ordered 8-entry list of Base OS boot image tags (0 for kernel EFI followed by the 7 Base OS SIPs).
    /// @returns 8-element array of boot image tags.
    private func GetBaseImageTags()[]uint64 -> [8]uint64{
        0UL,
        SipServiceProtocol.ImageTagSupervisor,
        SipServiceProtocol.ImageTagNvme,
        SipServiceProtocol.ImageTagAhci,
        SipServiceProtocol.ImageTagFs,
        InputNetworkProtocol.ImageTagXhci,
        InputNetworkProtocol.ImageTagNet,
        SipServiceProtocol.ImageTagConsole
    }

    /// Returns the UEFI filename for the running kernel EFI binary matching <paramref name="archKind"/>.
    /// @param archKind Target architecture identifier (1=x64, 2=arm64).
    /// @returns `"BOOTAA64.EFI"` for ARM64 or `"BOOTX64.EFI"` for x86_64.
    private func KernelFileNameForArch(archKind uint64) string ->
    if archKind == 2UL {
        "BOOTAA64.EFI"
    } else {
        "BOOTX64.EFI"
    }

    /// Returns the ESP filename for Base OS image index <paramref name="index"/> (0..7).
    /// @param index Zero-based Base OS image index.
    /// @param archKind Target architecture identifier (1=x64, 2=arm64).
    /// @returns Target uppercase FAT32 filename.
    private func BaseImageFileName(index int32, archKind uint64) string {
        if index == 0 {
            return KernelFileNameForArch(archKind)
        }
        if index == 1 {
            return "SUPERVISOR.EXE"
        }
        if index == 2 {
            return "NVME.EXE"
        }
        if index == 3 {
            return "AHCI.EXE"
        }
        if index == 4 {
            return "FS.EXE"
        }
        if index == 5 {
            return "XHCI.EXE"
        }
        if index == 6 {
            return "NET.EXE"
        }
        return "CONSOLE.EXE"
    }

    /// Appends one string key-value row to a 2-column ConsoleTable.
    /// @param result Destination table.
    /// @param key Property name.
    /// @param val Property string value.
    private func AppendKvRow(result ConsoleTable, key string, val string) void {
        let r = result.AddRow()
        if r >= 0 {
            result.SetCellLiteral(r, 0, key, 0UL)
            result.SetCellLiteral(r, 1, val, 0UL)
        }
    }

    /// Appends one unsigned-integer key-value row to a 2-column ConsoleTable.
    /// @param result Destination table.
    /// @param key Property name.
    /// @param val Unsigned 64-bit property value.
    private func AppendKvU64Row(result ConsoleTable, key string, val uint64) void {
        let r = result.AddRow()
        if r >= 0 {
            result.SetCellLiteral(r, 0, key, 0UL)
            result.SetCellU64(r, 1, val)
        }
    }
}
