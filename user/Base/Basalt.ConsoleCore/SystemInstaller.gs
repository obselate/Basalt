package Basalt.ConsoleCore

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

    /// Magic word identifying a 512-byte `\EFI\BOOT\BASALT.SLOT` A/B state record ("BSLTSLT1").
    private const SlotStateMagic uint64 = 0x31544C53544C5342UL

    /// Supported `\EFI\BOOT\BASALT.SLOT` on-disk record version.
    private const SlotStateVersion uint32 = 1U

    /// Exact byte length of `\EFI\BOOT\BASALT.SLOT`.
    private const SlotStateBytes uint64 = 512UL

    /// Slot lifecycle state: primary `\EFI\BASALT` is confirmed healthy.
    private const SlotStateConfirmed uint32 = 0U

    /// Slot lifecycle state: `\EFI\BASALT.NEXT` is staged and awaiting trial boot.
    private const SlotStateTrialPending uint32 = 1U

    /// Slot lifecycle state: `\EFI\BASALT.NEXT` trial boot is running prior to health confirmation.
    private const SlotStateTrialBooting uint32 = 2U

    /// Slot lifecycle state: trial failed and reverted to `\EFI\BASALT`.
    private const SlotStateRolledBack uint32 = 3U

    /// Slot lifecycle state: `\EFI\BASALT.NEXT` is being promoted into `\EFI\BASALT`.
    private const SlotStatePromoting uint32 = 4U

    /// Reusable parsed manifest container for `install update https://...` OTA bundle validation.
    private var _otaParsed BpkgParsedManifest = BpkgParsedManifest()

    /// Reusable empty 2,649-byte key buffer for Tier-1 OTA signature verification.
    private var _otaEmptyPub[]uint8 = [2649]uint8{}

    /// Reusable 32-byte expected SHA-256 digest buffer for ESP readback verification.
    private var _shaExpected[]uint8 = [32]uint8{}

    /// Reusable 32-byte readback SHA-256 digest buffer for ESP readback verification.
    private var _shaActual[]uint8 = [32]uint8{}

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
        if TextBuf.EqualsIgnoreCase(line, vOff, vLen, "confirm") {
            ExecuteInstallConfirm(exec, line, st, result)
            return
        }

        result.SetError("Unknown install verb. Try: status, inspect, run, update, rollback, confirm")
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
            if (bootFlags & 64UL) != 0UL {
                "NEXT (BASALT.NEXT)"
            } else if (bootFlags & 8UL) != 0UL {
                "B (BASALT.PREV)"
            } else {
                "A (BASALT)"
            }
        )
        AppendKvRow(
            result,
            "slot_state",
            if (bootFlags & 128UL) != 0UL {
                "promoting"
            } else if (bootFlags & 64UL) != 0UL {
                "trial_booting"
            } else {
                "confirmed"
            }
        )
        AppendKvU64Row(result, "ota_stamp", ReadOtaStampSec(exec))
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

    /// Executes `install inspect` enumerating candidate physical block devices, serial prefixes, layout states, foreign partition protection counts, ESP geometry, and free unallocated space.
    /// @param exec Owning CommandExecutor.
    /// @param result Output structured disk inspection table.
    private func ExecuteInspect(exec CommandExecutor, result ConsoleTable) void {
        result.Reset(ConsoleTable.KindTable)
        let _ = result.AddColumn("target", false)
        let _ = result.AddColumn("serial", false)
        let _ = result.AddColumn("size_mb", true)
        let _ = result.AddColumn("layout", false)
        let _ = result.AddColumn("esp_mb", true)
        let _ = result.AddColumn("foreign", true)
        let _ = result.AddColumn("free_mb", true)
        let _ = result.AddColumn("status", false)

        InspectOneBlockTarget(exec, SipServiceProtocol.ServiceTagBlockNvme, "nvme", true, result)
        InspectOneBlockTarget(exec, SipServiceProtocol.ServiceTagBlockAhci, "ahci", true, result)
        InspectOneBlockTarget(exec, SipServiceProtocol.ServiceTagBlockUsb, "usb", false, result)
    }

    /// Probes for a completely blank NVMe or SATA disk when booted from RAMDisk and returns a concise first-boot install hint.
    /// @param exec Owning CommandExecutor.
    /// @param hint Receives the first-boot console notice when a blank install target is found, or empty string otherwise.
    /// @returns True when booted on RAMDisk and an unpartitioned blank NVMe or SATA target disk is available.
    public func TryDetectBlankInstallTarget(exec CommandExecutor, out hint string) bool {
        hint = ""
        if exec.CachedVolumeKind != 3U || exec.IsHeldUnrecognizedVolume {
            return false
        }
        if ProbeBlankTarget(exec, SipServiceProtocol.ServiceTagBlockNvme) {
            hint = "Notice: blank NVMe disk detected (run 'install run' to install, or continue in RAMDisk)"
            return true
        }
        if ProbeBlankTarget(exec, SipServiceProtocol.ServiceTagBlockAhci) {
            hint = "Notice: blank SATA disk detected (run 'install run target:ahci' to install, or continue in RAMDisk)"
            return true
        }
        return false
    }

    /// Opens a transient admin inspection session on one block service and reports whether the driver classified it as a blank disk with zero foreign partitions.
    /// @param exec Owning CommandExecutor.
    /// @param serviceTag Target block service tag (`BLK.NVME` or `BLK.AHCI`).
    /// @returns True when the driver reported DiskLayoutBlank, total size is at least 128 MB, and zero foreign partitions are locked.
    private func ProbeBlankTarget(exec CommandExecutor, serviceTag uint64) bool {
        var blkEp uint64 = 0UL
        var blkRingVmo uint64 = 0UL
        var dmaVmo uint64 = 0UL
        var bufSlot uint64 = 0UL
        var totalSec uint64 = 0UL
        var foreignDriver uint32 = 0U
        var basaltVis uint64 = 0UL
        var layoutState uint32 = 0U
        var serialWord uint64 = 0UL
        if !OpenAdminBlockSession(
            exec,
            serviceTag,
            out blkEp,
            out blkRingVmo,
            out dmaVmo,
            out bufSlot,
            out totalSec,
            out foreignDriver,
            out basaltVis,
            out layoutState,
            out serialWord
        ) {
            return false
        }
        CloseAdminBlockSession(blkEp, blkRingVmo, dmaVmo, bufSlot)
        return layoutState == SipServiceProtocol.DiskLayoutBlank && totalSec >= 262144UL && foreignDriver == 0U
    }

    /// Connects an admin inspection session to one block service tag and appends its disk layout row to <paramref name="result"/>.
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
        var layoutState uint32 = 0U
        var serialWord uint64 = 0UL
        if !OpenAdminBlockSession(
            exec,
            serviceTag,
            out blkEp,
            out blkRingVmo,
            out dmaVmo,
            out bufSlot,
            out totalSec,
            out foreignDriver,
            out basaltVis,
            out layoutState,
            out serialWord
        ) {
            return
        }

        let prov = Fat32EspProvisioner(blkEp, AdminBlkRingBase, bufSlot, totalSec, layoutState, 10UL)
        let ok = prov.InspectDisk()
        CloseAdminBlockSession(blkEp, blkRingVmo, dmaVmo, bufSlot)

        let r = result.AddRow()
        if r < 0 {
            return
        }
        result.SetCellLiteral(r, 0, label, 0UL)
        let serBuf = [16]uint8{}
        var serLen int32 = 0
        AppendDiskSerial(serBuf, ref serLen, 16, serialWord)
        result.SetCellSlice(r, 1, serBuf, 0, serLen, 0UL)
        result.SetCellU64(r, 2, totalSec >> 11)
        result.SetCellLiteral(r, 3, LayoutStateName(layoutState), 0UL)
        result.SetCellU64(
            r,
            4,
            if ok && prov.HasValidGpt {
                prov.EspSectorCount >> 11
            } else {
                0UL
            }
        )
        let fCount = if ok && prov.ForeignPartCount > foreignDriver {
            prov.ForeignPartCount
        } else {
            foreignDriver
        }
        result.SetCellU64(r, 5, uint64(fCount))
        let freeMb = if ok &&
            (layoutState == SipServiceProtocol.DiskLayoutBlank || layoutState == SipServiceProtocol.DiskLayoutGpt) {
            prov.FreeGapSectors >> 11
        } else {
            0UL
        }
        result.SetCellU64(r, 6, freeMb)
        let statusStr = if !writableTarget {
            "source_ro"
        } else if !ok || layoutState == SipServiceProtocol.DiskLayoutUnreadable {
            "unreadable"
        } else if layoutState == SipServiceProtocol.DiskLayoutMbr ||
            layoutState == SipServiceProtocol.DiskLayoutGptBad ||
            layoutState == SipServiceProtocol.DiskLayoutData {
            "needs_erase"
        } else if prov.HasValidGpt && prov.EspPartNumber != 0U && prov.BasaltSectorCount >= 32768UL {
            "installed"
        } else {
            let needSec = if !prov.HasValidGpt || (prov.EspPartNumber == 0U && prov.BasaltFirstLba == 0UL) {
                163840UL
            } else if prov.EspPartNumber == 0U {
                131072UL
            } else {
                32768UL
            }
            if prov.FreeGapSectors >= needSec {
                "ready"
            } else {
                "no_space"
            }
        }
        result.SetCellLiteral(r, 7, statusStr, 0UL)
    }

    /// Executes `install run [target:nvme|ahci] [confirm:erase]` verifying all 8 PE32+ images, enforcing disk-layout safety, preserving existing BasaltFS data and foreign fallback loaders, and writing Base OS + BOOT.CFG + NVRAM.REQ.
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

        var cOff int32 = 0
        var cLen int32 = 0
        var confirmErase = false
        if FindKvOption(line, st, "confirm", out cOff, out cLen) {
            if !TextBuf.EqualsIgnoreCase(line, cOff, cLen, "erase") {
                result.SetError("Invalid confirm option. Use 'confirm:erase' to erase a non-blank disk")
                return
            }
            confirmErase = true
        }

        var tOff int32 = 0
        var tLen int32 = 0
        let hasExplicitTarget = FindKvOption(line, st, "target", out tOff, out tLen)
        if confirmErase && !hasExplicitTarget {
            result.SetError("Refused: confirm:erase needs a target. Use 'install run target:nvme confirm:erase'")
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
        var layoutState uint32 = 0U
        var serialWord uint64 = 0UL
        if !OpenAdminBlockSession(
            exec,
            targetTag,
            out blkEp,
            out blkRingVmo,
            out dmaVmo,
            out bufSlot,
            out totalSec,
            out foreignDriver,
            out basaltVis,
            out layoutState,
            out serialWord
        ) {
            result.SetError("Failed to connect admin provisioning session to target disk")
            return
        }

        let diskKindName = if targetTag == SipServiceProtocol.ServiceTagBlockAhci {
            "SATA"
        } else {
            "NVMe"
        }
        let diskMb = totalSec >> 11

        if layoutState == SipServiceProtocol.DiskLayoutUnreadable || totalSec < 131072UL {
            CloseAdminBlockSession(blkEp, blkRingVmo, dmaVmo, bufSlot)
            SetDiskRefusalError(
                result,
                diskKindName,
                diskMb,
                serialWord,
                "could not be checked (read error or unsupported sector size). Nothing was written",
                ""
            )
            return
        }

        if confirmErase && layoutState == SipServiceProtocol.DiskLayoutGpt {
            CloseAdminBlockSession(blkEp, blkRingVmo, dmaVmo, bufSlot)
            result.Reset(ConsoleTable.KindError)
            var eLen int32 = 0
            TextBuf.AppendLiteral(
                result.TextPool,
                ref eLen,
                4096,
                "Refused: confirm:erase does not remove partitions from a disk with a valid GPT. Run 'install run target:"
            )
            TextBuf.AppendLiteral(result.TextPool, ref eLen, 4096, targetLabel)
            TextBuf.AppendLiteral(result.TextPool, ref eLen, 4096, "' to use its free space")
            result.TextLen = eLen
            return
        }

        if confirmErase && basaltVis > 0UL {
            CloseAdminBlockSession(blkEp, blkRingVmo, dmaVmo, bufSlot)
            SetDiskRefusalError(
                result,
                diskKindName,
                diskMb,
                serialWord,
                "holds a BasaltFS volume that is in use. Nothing was written",
                ""
            )
            return
        }

        if !confirmErase && layoutState == SipServiceProtocol.DiskLayoutMbr {
            CloseAdminBlockSession(blkEp, blkRingVmo, dmaVmo, bufSlot)
            SetDiskRefusalError(
                result,
                diskKindName,
                diskMb,
                serialWord,
                "has an MBR partition table. Nothing was written. To erase the whole disk and install, run 'install run target:",
                targetLabel
            )
            return
        }
        if !confirmErase && layoutState == SipServiceProtocol.DiskLayoutGptBad {
            CloseAdminBlockSession(blkEp, blkRingVmo, dmaVmo, bufSlot)
            SetDiskRefusalError(
                result,
                diskKindName,
                diskMb,
                serialWord,
                "has a GPT that is damaged or not supported. Nothing was written. To erase the whole disk and install, run 'install run target:",
                targetLabel
            )
            return
        }
        if !confirmErase && layoutState == SipServiceProtocol.DiskLayoutData {
            CloseAdminBlockSession(blkEp, blkRingVmo, dmaVmo, bufSlot)
            SetDiskRefusalError(
                result,
                diskKindName,
                diskMb,
                serialWord,
                "has no partition table but is not empty. It may hold a filesystem or encrypted data. Nothing was written. To erase the whole disk and install, run 'install run target:",
                targetLabel
            )
            return
        }

        var eraseAuthorized = false
        if confirmErase {
            var er0 uint64 = 0UL
            var er1 uint64 = 0UL
            var er2 uint64 = 0UL
            var er3 uint64 = 0UL
            let erSt = SipServiceProtocol.CallSessionBlocking(
                blkEp,
                AdminBlkRingBase,
                SipServiceProtocol.BlkOpAuthorizeErase,
                0U,
                5UL,
                SipServiceProtocol.EraseDiskConfirmMagic,
                totalSec,
                0UL,
                0UL,
                0UL,
                0UL,
                out er0,
                out er1,
                out er2,
                out er3
            )
            if erSt != SipServiceProtocol.RpcOk {
                CloseAdminBlockSession(blkEp, blkRingVmo, dmaVmo, bufSlot)
                SetDiskRefusalError(
                    result,
                    diskKindName,
                    diskMb,
                    serialWord,
                    "holds a BasaltFS volume that is in use or refused erase authorization. Nothing was written",
                    ""
                )
                return
            }
            eraseAuthorized = true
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

        let prov = Fat32EspProvisioner(blkEp, AdminBlkRingBase, bufSlot, totalSec, layoutState, 10UL)
        var writesStarted = false
        if ok {
            ok = prov.EnsureGptAndMountEsp(eraseAuthorized)
            if ok {
                writesStarted = true
            }
        }
        var efiCl uint32 = 0U
        var basaltCl uint32 = 0U
        var prevCl uint32 = 0U
        var bootCl uint32 = 0U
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

        var fallbackExists = false
        var fallbackIsOurs = true
        var fallbackResult uint32 = Fat32EspProvisioner.FallbackWritten
        let kernName = KernelFileNameForArch(archKind)
        if ok {
            fallbackIsOurs = IsFallbackLoaderOurs(prov, bootCl, basaltCl, prevCl, kernName, out fallbackExists)
        }

        var prevSlotSeq uint64 = 0UL
        var prevSlotConfirmed uint64 = 0UL
        if ok {
            var oldSt uint32 = 0U
            var oldAtt uint32 = 0U
            var oldPend uint64 = 0UL
            if !ReadEspSlotState(
                prov,
                bootCl,
                out oldSt,
                out prevSlotSeq,
                out oldAtt,
                out oldPend,
                out prevSlotConfirmed
            ) {
                prevSlotSeq = 0UL
                prevSlotConfirmed = 0UL
            }
        }

        if ok {
            ok = WriteVerifiedBaseImagesToEsp(
                exec,
                prov,
                basaltCl,
                bootCl,
                archKind,
                fallbackIsOurs,
                out fallbackResult
            )
        }
        if ok {
            ok = WriteDefaultBootConfig(exec, prov, basaltCl)
        }
        if ok {
            ok = WriteNvramRequestFile(prov, basaltCl, archKind)
        }
        if ok {
            ok = WriteVerifiedBaseImagesToEspSlotOnly(exec, prov, prevCl, archKind)
        }
        if ok {
            ok = WriteDefaultBootConfig(exec, prov, prevCl)
        }
        if ok {
            let nextSeq = if prevSlotSeq > 0UL {
                prevSlotSeq + 1UL
            } else {
                1UL
            }
            let runStamp = BaseBuildInfo.GetReleaseStamp()
            let installFloor = if prevSlotConfirmed > runStamp {
                prevSlotConfirmed
            } else {
                runStamp
            }
            ok = WriteEspSlotState(prov, bootCl, SlotStateConfirmed, nextSeq, 0U, 0UL, installFloor)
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
            if prov.LastErrorReason == Fat32EspProvisioner.ErrNoSpace {
                result.Reset(ConsoleTable.KindError)
                var eLen int32 = 0
                TextBuf.AppendLiteral(result.TextPool, ref eLen, 4096, "Refused: the ")
                TextBuf.AppendLiteral(result.TextPool, ref eLen, 4096, diskKindName)
                TextBuf.AppendLiteral(result.TextPool, ref eLen, 4096, " disk (")
                TextBuf.AppendU64(result.TextPool, ref eLen, 4096, diskMb)
                TextBuf.AppendLiteral(result.TextPool, ref eLen, 4096, " MB, serial ")
                AppendDiskSerial(result.TextPool, ref eLen, 4096, serialWord)
                TextBuf.AppendLiteral(result.TextPool, ref eLen, 4096, ") needs ")
                TextBuf.AppendU64(result.TextPool, ref eLen, 4096, prov.NeededMb)
                TextBuf.AppendLiteral(
                    result.TextPool,
                    ref eLen,
                    4096,
                    " MB of free space in one block. Largest free block is "
                )
                TextBuf.AppendU64(result.TextPool, ref eLen, 4096, prov.AvailableMb)
                TextBuf.AppendLiteral(result.TextPool, ref eLen, 4096, " MB. Nothing was written")
                result.TextLen = eLen
                return
            }
            if prov.LastErrorReason == Fat32EspProvisioner.ErrEspNotFat32 {
                SetDiskRefusalError(
                    result,
                    diskKindName,
                    diskMb,
                    serialWord,
                    "has an EFI partition that is not FAT32. Nothing was written",
                    ""
                )
                return
            }
            if prov.LastErrorReason == Fat32EspProvisioner.ErrBackupConflict {
                result.SetError(
                    "Install stopped because an existing .OLD fallback loader backup points to another file. Remove or rename it on the EFI partition before reinstalling"
                )
                return
            }
            if writesStarted || prov.LastErrorReason == Fat32EspProvisioner.ErrWriteAfterStart {
                result.SetError(
                    "Install stopped after writing began (disk error or EFI partition full). Other partitions were not changed. Run 'install run' again"
                )
                return
            }
            SetDiskRefusalError(
                result,
                diskKindName,
                diskMb,
                serialWord,
                "could not be checked (read error or unsupported sector size). Nothing was written",
                ""
            )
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
        AppendKvRow(
            result,
            "data",
            if prov.CreatedFreshBasalt {
                "new"
            } else {
                "kept"
            }
        )
        let fallbackStr = if fallbackResult == Fat32EspProvisioner.FallbackSavedBackup {
            if archKind == 2UL {
                "saved as BOOTAA64.OLD"
            } else {
                "saved as BOOTX64.OLD"
            }
        } else if fallbackResult == Fat32EspProvisioner.FallbackReplaced {
            "replaced"
        } else {
            "written"
        }
        AppendKvRow(result, "fallback", fallbackStr)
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
        var layoutState uint32 = 0U
        var serialWord uint64 = 0UL
        if !OpenAdminBlockSession(
            exec,
            targetTag,
            out blkEp,
            out blkRingVmo,
            out dmaVmo,
            out bufSlot,
            out totalSec,
            out foreignDriver,
            out basaltVis,
            out layoutState,
            out serialWord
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

        let prov = Fat32EspProvisioner(blkEp, AdminBlkRingBase, bufSlot, totalSec, layoutState, 10UL)
        var efiCl uint32 = 0U
        var nextCl uint32 = 0U
        var bootCl uint32 = 0U
        var curState uint32 = SlotStateConfirmed
        var curSeq uint64 = 0UL
        var curAttempts uint32 = 0U
        var curPending uint64 = 0UL
        var curConfirmed uint64 = 0UL
        if ok {
            ok = prov.MountExistingEspOnly()
        }
        if ok {
            ok = prov.EnsureSubdirectory(prov.GetRootCluster(), "EFI", out efiCl)
        }
        if ok {
            ok = prov.EnsureSubdirectory(efiCl, "BASALT.NEXT", out nextCl)
        }
        if ok {
            ok = prov.EnsureSubdirectory(efiCl, "BOOT", out bootCl)
        }
        if ok {
            let _ = ReadEspSlotState(
                prov,
                bootCl,
                out curState,
                out curSeq,
                out curAttempts,
                out curPending,
                out curConfirmed
            )
            ok = WriteVerifiedBaseImagesToEspSlotOnly(exec, prov, nextCl, archKind)
        }
        if ok {
            ok = WriteDefaultBootConfigVerified(exec, prov, nextCl)
        }
        if ok {
            ok = prov.FlushDisk()
        }
        if ok {
            ok = WriteEspSlotState(prov, bootCl, SlotStateTrialPending, curSeq + 1UL, 1U, 0UL, curConfirmed)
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
            result.SetError("Inactive slot staging or activation failed on target ESP")
            return
        }

        result.Reset(ConsoleTable.KindTable)
        let _ = result.AddColumn("property", false)
        let _ = result.AddColumn("value", false)
        AppendKvRow(result, "status", "staged_trial")
        AppendKvRow(result, "target", targetLabel)
        AppendKvRow(result, "staged_slot", "BASALT.NEXT")
        AppendKvU64Row(result, "images_verified", 8UL)
    }

    /// Executes `install update https://... [target:nvme|ahci]` streaming a Tier-1 signed Base OS OTA `.bpkg`, verifying hybrid `BSLTSIG1` + per-image Authenticode, backing up `\EFI\BASALT\` to `\EFI\BASALT.PREV\`, and atomically writing all 8 updated images.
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
            let fsStamp = ReadOtaStampSec(exec)
            let runStamp = BaseBuildInfo.GetReleaseStamp()
            let otaStamp = if fsStamp > runStamp {
                fsStamp
            } else {
                runStamp
            }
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

        let cfgPathBuf = [16]uint8{}
        var cfgPathLen int32 = 0
        TextBuf.AppendLiteral(cfgPathBuf, ref cfgPathLen, 16, "esp/BOOT.CFG")
        let cfgIdx = BpkgArchiveAndManifest.FindEntryByPath(
            OtaBundleMapBase,
            _otaParsed.FileCount,
            cfgPathBuf,
            cfgPathLen
        )
        if cfgIdx < 0 {
            let _ = SipAbi.VmoUnmap(0UL, otaVmo, OtaBundleMapBase, 0UL, mapBytes)
            let _ = SipAbi.CapRevoke(otaVmo, 1UL)
            result.SetError("OTA bundle missing required signed esp/BOOT.CFG manifest")
            return
        }
        let cfgRec = OtaBundleMapBase + BpkgProtocol.HeaderBytes + (uint64(cfgIdx) * BpkgProtocol.DirEntryBytes)
        let cfgOff = SipAbi.ReadU64(cfgRec + 0x00UL)
        let cfgLen = SipAbi.ReadU64(cfgRec + 0x08UL)
        if cfgLen == 0UL || cfgLen > 4096UL || !HasBootSetMarker(OtaBundleMapBase + cfgOff, cfgLen) {
            let _ = SipAbi.VmoUnmap(0UL, otaVmo, OtaBundleMapBase, 0UL, mapBytes)
            let _ = SipAbi.CapRevoke(otaVmo, 1UL)
            result.SetError("OTA bundle esp/BOOT.CFG is invalid or unsigned")
            return
        }

        var blkEp uint64 = 0UL
        var blkRingVmo uint64 = 0UL
        var dmaVmo uint64 = 0UL
        var bufSlot uint64 = 0UL
        var totalSec uint64 = 0UL
        var foreignDriver uint32 = 0U
        var basaltVis uint64 = 0UL
        var layoutState uint32 = 0U
        var serialWord uint64 = 0UL
        if !OpenAdminBlockSession(
            exec,
            targetTag,
            out blkEp,
            out blkRingVmo,
            out dmaVmo,
            out bufSlot,
            out totalSec,
            out foreignDriver,
            out basaltVis,
            out layoutState,
            out serialWord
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

        let prov = Fat32EspProvisioner(blkEp, AdminBlkRingBase, bufSlot, totalSec, layoutState, 10UL)
        var efiCl uint32 = 0U
        var nextCl uint32 = 0U
        var bootCl uint32 = 0U
        var curState uint32 = SlotStateConfirmed
        var curSeq uint64 = 0UL
        var curAttempts uint32 = 0U
        var curPending uint64 = 0UL
        var curConfirmed uint64 = 0UL
        var rollbackRejected = false
        if ok {
            ok = prov.MountExistingEspOnly()
        }
        if ok {
            ok = prov.EnsureSubdirectory(prov.GetRootCluster(), "EFI", out efiCl)
        }
        if ok {
            ok = prov.EnsureSubdirectory(efiCl, "BASALT.NEXT", out nextCl)
        }
        if ok {
            ok = prov.EnsureSubdirectory(efiCl, "BOOT", out bootCl)
        }
        if ok {
            let _ = ReadEspSlotState(
                prov,
                bootCl,
                out curState,
                out curSeq,
                out curAttempts,
                out curPending,
                out curConfirmed
            )
            let fsStamp = ReadOtaStampSec(exec)
            let runStamp = BaseBuildInfo.GetReleaseStamp()
            let minStamp = if fsStamp > runStamp {
                fsStamp
            } else {
                runStamp
            }
            let floorStamp = if curConfirmed > minStamp {
                curConfirmed
            } else {
                minStamp
            }
            if _otaParsed.TimestampUnixSec < floorStamp {
                rollbackRejected = true
                ok = false
            }
        }
        i = 0
        while ok && i < 8 {
            let fname = BaseImageFileName(i, archKind)
            let imgAddr = OtaBundleMapBase + entOff[i]
            let imgLen32 = uint32(entLen[i])
            ok = WriteAndVerifyEspFile(prov, nextCl, fname, imgAddr, imgLen32)
            i = i + 1
        }
        if ok {
            ok = WriteAndVerifyEspFile(prov, nextCl, "BOOT.CFG", OtaBundleMapBase + cfgOff, uint32(cfgLen))
        }
        if ok {
            ok = prov.FlushDisk()
        }
        if ok {
            ok = WriteEspSlotState(
                prov,
                bootCl,
                SlotStateTrialPending,
                curSeq + 1UL,
                1U,
                _otaParsed.TimestampUnixSec,
                curConfirmed
            )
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

        if rollbackRejected {
            result.SetError("OTA bundle rejected: timestamp below confirmed ESP rollback floor")
            return
        }
        if !ok {
            result.SetError("OTA inactive slot staging or activation failed on target ESP")
            return
        }

        result.Reset(ConsoleTable.KindTable)
        let _ = result.AddColumn("property", false)
        let _ = result.AddColumn("value", false)
        AppendKvRow(result, "status", "ota_staged_trial")
        AppendKvRow(result, "target", targetLabel)
        AppendKvRow(result, "staged_slot", "BASALT.NEXT")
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
        if !FsRootClient.FsReadRoVmo(exec.Ctx, ino, out roVmo, out fBytes) || roVmo == 0UL || fBytes != 8UL {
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
        let tmpName = [16]uint8{}
        var tLen int32 = 0
        TextBuf.AppendLiteral(tmpName, ref tLen, 16, "ota.stamp.tmp")
        let fName = [16]uint8{}
        var fLen int32 = 0
        TextBuf.AppendLiteral(fName, ref fLen, 16, "ota.stamp")
        let ok = exec.WriteExistingVmoUtf8(keysIno, tmpName, 0, tLen, vmo, 8UL)
        let _ = SipAbi.CapRevoke(vmo, 1UL)
        if !ok {
            return false
        }
        if !SyncFsVolumeOnExec(exec) {
            return false
        }
        var tIno uint32 = 0U
        var tKind uint32 = 0U
        var tBytes uint64 = 0UL
        let tPath = [32]uint8{}
        var tpLen int32 = 0
        TextBuf.AppendLiteral(tPath, ref tpLen, 32, "/system/keys/ota.stamp.tmp")
        var tpIno uint32 = 0U
        var leafOff int32 = 0
        var leafLen int32 = 0
        if !exec.ResolvePathUtf8(
            tPath,
            0,
            tpLen,
            out tpIno,
            out tIno,
            out tKind,
            out tBytes,
            out leafOff,
            out leafLen
        ) ||
            tIno == 0U {
            return false
        }
        if !SipServiceProtocol.WriteRingPathSlice(exec.Ctx.FsRingVaddr, fName, 0, fLen) {
            return false
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let rnSt = SipServiceProtocol.CallSessionBlocking(
            exec.Ctx.FsEp,
            exec.Ctx.FsRingVaddr,
            SipServiceProtocol.FsOpRename,
            SipServiceProtocol.FsFlagRingPath | SipServiceProtocol.FsFlagReplaceExisting,
            exec.Ctx.AllocReqId(),
            uint64(tIno),
            uint64(keysIno),
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(fLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        if rnSt != SipServiceProtocol.RpcOk {
            return false
        }
        return SyncFsVolumeOnExec(exec)
    }

    /// Commits a durable BasaltFS volume sync through the active FS.ROOT session.
    /// @param exec Owning CommandExecutor.
    /// @returns True when FsOpSyncVolume succeeded.
    private func SyncFsVolumeOnExec(exec CommandExecutor) bool {
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            exec.Ctx.FsEp,
            exec.Ctx.FsRingVaddr,
            SipServiceProtocol.FsOpSyncVolume,
            0U,
            exec.Ctx.AllocReqId(),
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
        return st == SipServiceProtocol.RpcOk
    }

    /// Automatically promotes a healthy `TrialBooting` or `Promoting` `\EFI\BASALT.NEXT` boot slot into `\EFI\BASALT`.
    /// @param exec Owning CommandExecutor.
    /// @param outStatus Receives a short operator status message.
    /// @returns True when a pending trial or promotion was confirmed cleanly.
    public func TryConfirmPendingTrialBoot(exec CommandExecutor, out outStatus string) bool {
        outStatus = "No pending trial slot"
        if ConfirmTrialOnTarget(exec, SipServiceProtocol.ServiceTagBlockNvme, out outStatus) {
            return true
        }
        return ConfirmTrialOnTarget(exec, SipServiceProtocol.ServiceTagBlockAhci, out outStatus)
    }

    /// Executes `install confirm [target:nvme|ahci]` promoting a healthy `\EFI\BASALT.NEXT` trial boot into `\EFI\BASALT`.
    /// @param exec Owning CommandExecutor.
    /// @param line Input ASCII command line buffer.
    /// @param st Parsed command stage.
    /// @param result Output structured confirmation result table.
    private func ExecuteInstallConfirm(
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
        var msg = ""
        if !ConfirmTrialOnTarget(exec, targetTag, out msg) {
            result.SetError(msg)
            return
        }
        result.Reset(ConsoleTable.KindTable)
        let _ = result.AddColumn("property", false)
        let _ = result.AddColumn("value", false)
        AppendKvRow(result, "status", "confirmed")
        AppendKvRow(result, "target", targetLabel)
        AppendKvRow(result, "detail", msg)
    }

    /// Runs the crash-safe promotion sequence (`BASALT -> BASALT.PREV`, `Promoting`, `BASALT.NEXT -> BASALT+BOOT`, `ota.stamp`, `Confirmed`) on <paramref name="targetTag"/>.
    /// @param exec Owning CommandExecutor.
    /// @param targetTag Target block service tag (`BLK.NVME` or `BLK.AHCI`).
    /// @param outStatus Receives a short diagnostic message.
    /// @returns True when promotion and durable confirmation completed cleanly.
    private func ConfirmTrialOnTarget(exec CommandExecutor, targetTag uint64, out outStatus string) bool {
        outStatus = "Trial confirmation unavailable on target"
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
        var layoutState uint32 = 0U
        var serialWord uint64 = 0UL
        if !OpenAdminBlockSession(
            exec,
            targetTag,
            out blkEp,
            out blkRingVmo,
            out dmaVmo,
            out bufSlot,
            out totalSec,
            out foreignDriver,
            out basaltVis,
            out layoutState,
            out serialWord
        ) {
            return false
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

        let prov = Fat32EspProvisioner(blkEp, AdminBlkRingBase, bufSlot, totalSec, layoutState, 10UL)
        var efiCl uint32 = 0U
        var basaltCl uint32 = 0U
        var prevCl uint32 = 0U
        var nextCl uint32 = 0U
        var bootCl uint32 = 0U
        var curState uint32 = SlotStateConfirmed
        var curSeq uint64 = 0UL
        var curAttempts uint32 = 0U
        var curPending uint64 = 0UL
        var curConfirmed uint64 = 0UL
        if ok {
            ok = prov.MountExistingEspOnly()
        }
        if ok {
            ok = prov.EnsureSubdirectory(prov.GetRootCluster(), "EFI", out efiCl)
        }
        if ok {
            ok = prov.EnsureSubdirectory(efiCl, "BOOT", out bootCl)
        }
        if ok {
            if !ReadEspSlotState(
                prov,
                bootCl,
                out curState,
                out curSeq,
                out curAttempts,
                out curPending,
                out curConfirmed
            ) ||
                (curState != SlotStateTrialBooting && curState != SlotStatePromoting) {
                outStatus = "No TrialBooting or Promoting slot on target ESP"
                ok = false
            }
        }
        if ok {
            ok = prov.EnsureSubdirectory(efiCl, "BASALT", out basaltCl) && prov.EnsureSubdirectory(
                efiCl,
                "BASALT.PREV",
                out prevCl
            ) &&
                prov.EnsureSubdirectory(efiCl, "BASALT.NEXT", out nextCl)
        }
        if ok && curState == SlotStateTrialBooting {
            ok = CopySlotFiles(prov, basaltCl, prevCl, archKind, false)
            if ok {
                ok = prov.FlushDisk()
            }
            if ok {
                curSeq = curSeq + 1UL
                ok = WriteEspSlotState(prov, bootCl, SlotStatePromoting, curSeq, 0U, curPending, curConfirmed)
            }
            if ok {
                ok = prov.FlushDisk()
            }
        }
        if ok {
            ok = CopySlotFiles(prov, nextCl, basaltCl, archKind, true)
        }
        if ok {
            let kernName = KernelFileNameForArch(archKind)
            var fbExists = false
            let fbOurs = IsFallbackLoaderOurs(prov, bootCl, basaltCl, prevCl, kernName, out fbExists)
            if !fbExists || fbOurs {
                var kernSize uint32 = 0U
                if prov.ReadFileFromDirectory(nextCl, kernName, CopyStagingBase, MaxBootImageBytes, out kernSize) &&
                    kernSize > 0U &&
                    PeAuthenticodeVerifier
                    .VerifyMappedPe(CopyStagingBase, uint64(kernSize)) {
                    ok = WriteAndVerifyEspFile(prov, bootCl, kernName, CopyStagingBase, kernSize)
                } else {
                    ok = false
                }
            }
        }
        if ok {
            ok = prov.FlushDisk()
        }
        if ok && curPending > 0UL && curPending > ReadOtaStampSec(exec) {
            if !WriteOtaStampSec(exec, curPending) {
                outStatus = "Failed to persist /system/keys/ota.stamp during trial confirmation"
                ok = false
            }
        }
        if ok {
            let newConfirmed = if curPending > curConfirmed {
                curPending
            } else {
                curConfirmed
            }
            ok = WriteEspSlotState(prov, bootCl, SlotStateConfirmed, curSeq + 1UL, 0U, 0UL, newConfirmed)
        }
        if ok {
            ok = prov.FlushDisk()
        }

        if copyVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, copyVmo, CopyStagingBase, 0UL, MaxBootImageBytes)
            let _ = SipAbi.CapRevoke(copyVmo, 1UL)
        }
        CloseAdminBlockSession(blkEp, blkRingVmo, dmaVmo, bufSlot)
        if ok {
            outStatus = "Promoted BASALT.NEXT into BASALT and confirmed healthy"
        } else if outStatus.Length == 0 {
            outStatus = "Trial slot promotion failed"
        }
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
        var layoutState uint32 = 0U
        var serialWord uint64 = 0UL
        if !OpenAdminBlockSession(
            exec,
            targetTag,
            out blkEp,
            out blkRingVmo,
            out dmaVmo,
            out bufSlot,
            out totalSec,
            out foreignDriver,
            out basaltVis,
            out layoutState,
            out serialWord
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

        let prov = Fat32EspProvisioner(blkEp, AdminBlkRingBase, bufSlot, totalSec, layoutState, 10UL)
        var efiCl uint32 = 0U
        var basaltCl uint32 = 0U
        var prevCl uint32 = 0U
        var nextCl uint32 = 0U
        var bootCl uint32 = 0U
        var curState uint32 = SlotStateConfirmed
        var curSeq uint64 = 0UL
        var curAttempts uint32 = 0U
        var curPending uint64 = 0UL
        var curConfirmed uint64 = 0UL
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
            ok = prov.EnsureSubdirectory(efiCl, "BASALT.NEXT", out nextCl)
        }
        if ok {
            ok = prov.EnsureSubdirectory(efiCl, "BOOT", out bootCl)
        }
        if ok {
            let _ = ReadEspSlotState(
                prov,
                bootCl,
                out curState,
                out curSeq,
                out curAttempts,
                out curPending,
                out curConfirmed
            )
            ok = CopySlotFiles(prov, prevCl, nextCl, archKind, true)
        }
        if ok {
            ok = prov.FlushDisk()
        }
        if ok {
            curSeq = curSeq + 1UL
            ok = WriteEspSlotState(prov, bootCl, SlotStatePromoting, curSeq, 0U, 0UL, curConfirmed)
        }
        if ok {
            ok = prov.FlushDisk()
        }
        if ok {
            ok = CopySlotFiles(prov, nextCl, basaltCl, archKind, true)
        }
        if ok {
            let kernName = KernelFileNameForArch(archKind)
            var fbExists = false
            let fbOurs = IsFallbackLoaderOurs(prov, bootCl, basaltCl, prevCl, kernName, out fbExists)
            if !fbExists || fbOurs {
                var kernSize uint32 = 0U
                if prov.ReadFileFromDirectory(nextCl, kernName, CopyStagingBase, MaxBootImageBytes, out kernSize) &&
                    kernSize > 0U &&
                    PeAuthenticodeVerifier
                    .VerifyMappedPe(CopyStagingBase, uint64(kernSize)) {
                    ok = WriteAndVerifyEspFile(prov, bootCl, kernName, CopyStagingBase, kernSize)
                } else {
                    ok = false
                }
            }
        }
        if ok {
            ok = prov.FlushDisk()
        }
        if ok {
            ok = WriteEspSlotState(prov, bootCl, SlotStateConfirmed, curSeq + 1UL, 0U, 0UL, curConfirmed)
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

    /// Fetches, Authenticode-verifies, and writes the kernel EFI binary plus all 7 Base OS SIPs into `\EFI\BASALT` and `\EFI\BOOT`, preserving any foreign fallback loader as `.OLD`.
    /// @param exec Owning CommandExecutor.
    /// @param prov Mounted FAT32 ESP provisioner.
    /// @param basaltCl Starting cluster of `\EFI\BASALT`.
    /// @param bootCl Starting cluster of `\EFI\BOOT`.
    /// @param archKind Target architecture identifier (1=x64, 2=arm64).
    /// @param fallbackIsOurs True when an existing `\EFI\BOOT` loader was verified as ours prior to overwriting `\EFI\BASALT`.
    /// @param outFallbackResult Receives Fat32EspProvisioner.Fallback* status for `\EFI\BOOT`.
    /// @returns True when all 8 verified binaries were written cleanly.
    private func WriteVerifiedBaseImagesToEsp(
        exec CommandExecutor,
        prov Fat32EspProvisioner,
        basaltCl uint32,
        bootCl uint32,
        archKind uint64,
        fallbackIsOurs bool,
        out outFallbackResult uint32
    ) bool {
        outFallbackResult = Fat32EspProvisioner.FallbackWritten
        let backupName = if archKind == 2UL {
            "BOOTAA64.OLD"
        } else {
            "BOOTX64.OLD"
        }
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
                ok = prov.WriteFileAtomicReplace(basaltCl, fname, BootImageMapBase, uint32(bytes))
                if ok && i == 0 {
                    ok = prov.ReplaceFileKeepingBackup(
                        bootCl,
                        fname,
                        backupName,
                        fallbackIsOurs,
                        BootImageMapBase,
                        uint32(bytes),
                        out outFallbackResult
                    )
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

    /// Checks whether an existing `\EFI\BOOT` fallback loader is ours by Authenticode verification or exact comparison against `\EFI\BASALT` or `\EFI\BASALT.PREV`.
    /// @param prov Mounted FAT32 ESP provisioner.
    /// @param bootCl Starting cluster of `\EFI\BOOT`.
    /// @param basaltCl Starting cluster of `\EFI\BASALT`.
    /// @param prevCl Starting cluster of `\EFI\BASALT.PREV`.
    /// @param kernName Architecture loader filename (`BOOTX64.EFI` or `BOOTAA64.EFI`).
    /// @param outExists Receives true when a fallback loader currently exists in `\EFI\BOOT`.
    /// @returns True when no fallback loader exists or the existing fallback loader is recognized as ours.
    private func IsFallbackLoaderOurs(
        prov Fat32EspProvisioner,
        bootCl uint32,
        basaltCl uint32,
        prevCl uint32,
        kernName string,
        out outExists bool
    ) bool {
        outExists = false
        var fbCl uint32 = 0U
        var fbSize uint32 = 0U
        var fbIsDir = false
        if !prov.InspectDirectoryEntry(bootCl, kernName, out fbCl, out fbSize, out fbIsDir) {
            return true
        }
        outExists = true
        if fbIsDir || fbSize == 0U || uint64(fbSize) > MaxBootImageBytes {
            return false
        }
        var readLen uint32 = 0U
        if !prov.ReadFileFromDirectory(bootCl, kernName, CopyStagingBase, MaxBootImageBytes, out readLen) ||
            readLen != fbSize {
            return false
        }
        if PeAuthenticodeVerifier.VerifyMappedPe(CopyStagingBase, uint64(fbSize)) {
            return true
        }
        if MatchesSlotKernelBytes(prov, basaltCl, kernName, fbSize) {
            return true
        }
        if MatchesSlotKernelBytes(prov, prevCl, kernName, fbSize) {
            return true
        }
        return false
    }

    /// Compares <paramref name="expectedSize"/> bytes loaded at <see cref="CopyStagingBase"/> against <paramref name="kernName"/> inside <paramref name="slotCl"/>.
    /// @param prov Mounted FAT32 ESP provisioner.
    /// @param slotCl Slot directory starting cluster (`\EFI\BASALT` or `\EFI\BASALT.PREV`).
    /// @param kernName Architecture loader filename.
    /// @param expectedSize Expected file byte length already loaded at <see cref="CopyStagingBase"/>.
    /// @returns True when the slot file exists with the exact same size and content.
    private func MatchesSlotKernelBytes(
        prov Fat32EspProvisioner,
        slotCl uint32,
        kernName string,
        expectedSize uint32
    ) bool {
        if slotCl < 2U || expectedSize == 0U || uint64(expectedSize) > MaxBootImageBytes {
            return false
        }
        var slotClNum uint32 = 0U
        var slotSize uint32 = 0U
        var slotIsDir = false
        if !prov.InspectDirectoryEntry(slotCl, kernName, out slotClNum, out slotSize, out slotIsDir) ||
            slotIsDir ||
            slotSize != expectedSize {
            return false
        }
        let mapBytes = (uint64(expectedSize) + 4095UL) & ~4095UL
        var cmpVmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(mapBytes, out cmpVmo) != 0L || SipAbi.VmoMap(
            0UL,
            cmpVmo,
            BootImageMapBase,
            0UL,
            mapBytes,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if cmpVmo != 0UL {
                let _ = SipAbi.CapRevoke(cmpVmo, 1UL)
            }
            return false
        }
        var cmpLen uint32 = 0U
        var equal = prov.ReadFileFromDirectory(slotCl, kernName, BootImageMapBase, mapBytes, out cmpLen) &&
            cmpLen == expectedSize
        if equal {
            var off uint64 = 0UL
            while off < uint64(expectedSize) {
                if SipAbi.ReadU8(CopyStagingBase + off) != SipAbi.ReadU8(BootImageMapBase + off) {
                    equal = false
                    break
                }
                off = off + 1UL
            }
        }
        let _ = SipAbi.VmoUnmap(0UL, cmpVmo, BootImageMapBase, 0UL, mapBytes)
        let _ = SipAbi.CapRevoke(cmpVmo, 1UL)
        return equal
    }

    /// Formats a standardized disk refusal message naming the bus, size in MB, and serial into <paramref name="result"/>.
    /// @param result Destination console table receiving the error text.
    /// @param diskKindName Bus display label (`NVMe` or `SATA`).
    /// @param diskMb Disk capacity in MB.
    /// @param serialWord Little-endian 8-byte ASCII serial prefix from the block driver.
    /// @param reasonSuffix Descriptive refusal sentence following the disk identity.
    /// @param eraseTargetLabel Non-empty target label (`nvme` or `ahci`) when appending ` confirm:erase'`.
    private func SetDiskRefusalError(
        result ConsoleTable,
        diskKindName string,
        diskMb uint64,
        serialWord uint64,
        reasonSuffix string,
        eraseTargetLabel string
    ) void {
        result.Reset(ConsoleTable.KindError)
        var eLen int32 = 0
        TextBuf.AppendLiteral(result.TextPool, ref eLen, 4096, "Refused: the ")
        TextBuf.AppendLiteral(result.TextPool, ref eLen, 4096, diskKindName)
        TextBuf.AppendLiteral(result.TextPool, ref eLen, 4096, " disk (")
        TextBuf.AppendU64(result.TextPool, ref eLen, 4096, diskMb)
        TextBuf.AppendLiteral(result.TextPool, ref eLen, 4096, " MB, serial ")
        AppendDiskSerial(result.TextPool, ref eLen, 4096, serialWord)
        TextBuf.AppendLiteral(result.TextPool, ref eLen, 4096, ") ")
        TextBuf.AppendLiteral(result.TextPool, ref eLen, 4096, reasonSuffix)
        if eraseTargetLabel.Length > 0 {
            TextBuf.AppendLiteral(result.TextPool, ref eLen, 4096, eraseTargetLabel)
            TextBuf.AppendLiteral(result.TextPool, ref eLen, 4096, " confirm:erase'")
        }
        result.TextLen = eLen
    }

    /// Appends printable trimmed ASCII characters from an 8-byte little-endian serial word, or `"unknown"` when empty.
    /// @param dst Destination ASCII byte buffer.
    /// @param len Current valid byte count updated in place.
    /// @param cap Maximum capacity of <paramref name="dst"/>.
    /// @param serialWord Packed 8-byte little-endian serial prefix.
    private func AppendDiskSerial(dst[]uint8, ref len int32, cap int32, serialWord uint64) void {
        let tmp = [8]uint8{}
        var rawLen int32 = 0
        var i int32 = 0
        while i < 8 {
            let ch = uint8((serialWord >> (i * 8)) & 0xFFUL)
            if ch == 0U {
                break
            }
            if ch >= 32U && ch <= 126U {
                tmp[rawLen] = ch
                rawLen = rawLen + 1
            }
            i = i + 1
        }
        while rawLen > 0 && tmp[rawLen - 1] == 32U {
            rawLen = rawLen - 1
        }
        var start int32 = 0
        while start < rawLen && tmp[start] == 32U {
            start = start + 1
        }
        if start >= rawLen {
            TextBuf.AppendLiteral(dst, ref len, cap, "unknown")
            return
        }
        TextBuf.AppendSlice(dst, ref len, cap, tmp, start, rawLen - start)
    }

    /// Maps a SipServiceProtocol.DiskLayout* numeric constant to its concise display token.
    /// @param layoutState Driver layout classification constant.
    /// @returns Display token (`blank`, `gpt`, `mbr`, `gpt-bad`, `data`, or `unreadable`).
    private func LayoutStateName(layoutState uint32) string {
        if layoutState == SipServiceProtocol.DiskLayoutBlank {
            return "blank"
        }
        if layoutState == SipServiceProtocol.DiskLayoutGpt {
            return "gpt"
        }
        if layoutState == SipServiceProtocol.DiskLayoutMbr {
            return "mbr"
        }
        if layoutState == SipServiceProtocol.DiskLayoutGptBad {
            return "gpt-bad"
        }
        if layoutState == SipServiceProtocol.DiskLayoutData {
            return "data"
        }
        return "unreadable"
    }

    /// Fetches, Authenticode-verifies, writes, and SHA-256-readback-verifies the kernel EFI binary and all 7 Base OS SIPs into a single slot directory.
    /// @param exec Owning CommandExecutor.
    /// @param prov Mounted FAT32 ESP provisioner.
    /// @param slotCl Starting cluster of the target slot directory.
    /// @param archKind Target architecture identifier (1=x64, 2=arm64).
    /// @returns True when all 8 verified binaries were written and read back cleanly.
    private func WriteVerifiedBaseImagesToEspSlotOnly(
        exec CommandExecutor,
        prov Fat32EspProvisioner,
        slotCl uint32,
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
                ok = WriteAndVerifyEspFile(prov, slotCl, fname, BootImageMapBase, uint32(bytes))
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

    /// Writes a file using crash-safe cluster replacement and verifies persisted bytes by reading them back into <see cref="CopyStagingBase"/> and comparing SHA-256 digests.
    /// @param prov Mounted FAT32 ESP provisioner.
    /// @param dirCl Target directory cluster.
    /// @param fname Target filename.
    /// @param srcVaddr Source payload virtual address.
    /// @param fileSize Exact payload byte length.
    /// @returns True when write and readback SHA-256 verification both succeeded.
    private func WriteAndVerifyEspFile(
        prov Fat32EspProvisioner,
        dirCl uint32,
        fname string,
        srcVaddr uint64,
        fileSize uint32
    ) bool {
        if fileSize == 0U || uint64(fileSize) > MaxBootImageBytes {
            return false
        }
        BpkgShaAndEd25519.Sha256Mem(srcVaddr, uint64(fileSize), _shaExpected, 0)
        if !prov.WriteFileAtomicReplace(dirCl, fname, srcVaddr, fileSize) {
            return false
        }
        var readLen uint32 = 0U
        if !prov.ReadFileFromDirectory(dirCl, fname, CopyStagingBase, MaxBootImageBytes, out readLen) ||
            readLen != fileSize {
            return false
        }
        BpkgShaAndEd25519.Sha256Mem(CopyStagingBase, uint64(readLen), _shaActual, 0)
        var i int32 = 0
        while i < 32 {
            if _shaExpected[i] != _shaActual[i] {
                return false
            }
            i = i + 1
        }
        return true
    }

    /// Copies all Base OS images and BOOT.CFG between slot directories using <see cref="CopyStagingBase"/> with atomic replacement and SHA-256 readback verification.
    /// @param prov Mounted FAT32 ESP provisioner.
    /// @param srcCl Source slot directory cluster.
    /// @param dstCl Destination slot directory cluster.
    /// @param archKind Target architecture identifier (1=x64, 2=arm64).
    /// @param requireVerify True on rollback and promotion to enforce Authenticode verification on every PE image.
    /// @returns True when all slot files were copied and verified cleanly.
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
            if !WriteAndVerifyEspFile(prov, dstCl, fname, CopyStagingBase, fSize) {
                return false
            }
            i = i + 1
        }
        var cfgSize uint32 = 0U
        if !prov.ReadFileFromDirectory(srcCl, "BOOT.CFG", CopyStagingBase, 4096UL, out cfgSize) || cfgSize == 0U {
            return false
        }
        if requireVerify && !HasBootSetMarker(CopyStagingBase, uint64(cfgSize)) {
            return false
        }
        return WriteAndVerifyEspFile(prov, dstCl, "BOOT.CFG", CopyStagingBase, cfgSize)
    }

    /// Checks whether a mapped ASCII `BOOT.CFG` buffer contains `# BASALT-BOOTSET-V1`.
    /// @param addr Readable virtual address of `BOOT.CFG`.
    /// @param byteLen Exact byte length of `BOOT.CFG`.
    /// @returns True when the signed boot-set manifest header line is present.
    private func HasBootSetMarker(addr uint64, byteLen uint64) bool {
        let marker = "# BASALT-BOOTSET-V1"
        let mLen = uint64(marker.Length)
        if byteLen < mLen {
            return false
        }
        var pos uint64 = 0UL
        while pos < byteLen {
            let start = pos
            while pos < byteLen && SipAbi.ReadU8(addr + pos) != 10U {
                pos = pos + 1UL
            }
            var lineLen = pos - start
            if lineLen > 0UL && SipAbi.ReadU8(addr + start + lineLen - 1UL) == 13U {
                lineLen = lineLen - 1UL
            }
            if lineLen == mLen {
                var matched = true
                var k uint64 = 0UL
                while k < mLen {
                    if SipAbi.ReadU8(addr + start + k) != uint8(marker[int32(k)]) {
                        matched = false
                        break
                    }
                    k = k + 1UL
                }
                if matched {
                    return true
                }
            }
            if pos < byteLen {
                pos = pos + 1UL
            }
        }
        return false
    }

    /// Reads and validates `\EFI\BOOT\BASALT.SLOT` using a temporary 4 KB mapping at <see cref="BootImageMapBase"/>.
    /// @param prov Mounted FAT32 ESP provisioner.
    /// @param bootCl Starting cluster of `\EFI\BOOT`.
    /// @param outState Receives slot lifecycle state code.
    /// @param outSeq Receives monotonic state sequence number.
    /// @param outAttempts Receives remaining trial boot attempts.
    /// @param outPendingStamp Receives pending OTA timestamp.
    /// @param outConfirmedStamp Receives confirmed OTA anti-rollback timestamp.
    /// @returns True when a valid CRC-32-protected slot record was read.
    private func ReadEspSlotState(
        prov Fat32EspProvisioner,
        bootCl uint32,
        out outState uint32,
        out outSeq uint64,
        out outAttempts uint32,
        out outPendingStamp uint64,
        out outConfirmedStamp uint64
    ) bool {
        outState = SlotStateConfirmed
        outSeq = 0UL
        outAttempts = 0U
        outPendingStamp = 0UL
        outConfirmedStamp = 0UL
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
        var readLen uint32 = 0U
        var valid = prov.ReadFileFromDirectory(bootCl, "BASALT.SLOT", BootImageMapBase, SlotStateBytes, out readLen) &&
            uint64(readLen) == SlotStateBytes
        if valid {
            let storedCrc = SipAbi.ReadU32(BootImageMapBase + 508UL)
            let actualCrc = prov.ComputeCrc32Bytes(BootImageMapBase, 508UL)
            let magic = SipAbi.ReadU64(BootImageMapBase + 0x00UL)
            let ver = SipAbi.ReadU32(BootImageMapBase + 0x08UL)
            let st = SipAbi.ReadU32(BootImageMapBase + 0x0CUL)
            if storedCrc != actualCrc || magic != SlotStateMagic || ver != SlotStateVersion || st > SlotStatePromoting {
                valid = false
            } else {
                outState = st
                outSeq = SipAbi.ReadU64(BootImageMapBase + 0x10UL)
                outAttempts = SipAbi.ReadU32(BootImageMapBase + 0x18UL)
                outPendingStamp = SipAbi.ReadU64(BootImageMapBase + 0x20UL)
                outConfirmedStamp = SipAbi.ReadU64(BootImageMapBase + 0x28UL)
            }
        }
        let _ = SipAbi.VmoUnmap(0UL, vmo, BootImageMapBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(vmo, 1UL)
        return valid
    }

    /// Writes a 512-byte CRC-32-protected `\EFI\BOOT\BASALT.SLOT` record using crash-safe cluster replacement.
    /// @param prov Mounted FAT32 ESP provisioner.
    /// @param bootCl Starting cluster of `\EFI\BOOT`.
    /// @param state Lifecycle state code to record.
    /// @param seq Monotonic sequence number.
    /// @param attempts Remaining trial boot attempts.
    /// @param pendingStamp Pending OTA timestamp or 0.
    /// @param confirmedStamp Confirmed OTA anti-rollback floor timestamp.
    /// @returns True when the slot state file was written and replaced cleanly.
    private func WriteEspSlotState(
        prov Fat32EspProvisioner,
        bootCl uint32,
        state uint32,
        seq uint64,
        attempts uint32,
        pendingStamp uint64,
        confirmedStamp uint64
    ) bool {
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
        SipAbi.MemZero(BootImageMapBase, SlotStateBytes)
        SipAbi.WriteU64(BootImageMapBase + 0x00UL, SlotStateMagic)
        SipAbi.WriteU32(BootImageMapBase + 0x08UL, SlotStateVersion)
        SipAbi.WriteU32(BootImageMapBase + 0x0CUL, state)
        SipAbi.WriteU64(BootImageMapBase + 0x10UL, seq)
        SipAbi.WriteU32(BootImageMapBase + 0x18UL, attempts)
        SipAbi.WriteU32(BootImageMapBase + 0x1CUL, 0U)
        SipAbi.WriteU64(BootImageMapBase + 0x20UL, pendingStamp)
        SipAbi.WriteU64(BootImageMapBase + 0x28UL, confirmedStamp)
        let crc = prov.ComputeCrc32Bytes(BootImageMapBase, 508UL)
        SipAbi.WriteU32(BootImageMapBase + 508UL, crc)
        let ok = prov.WriteFileAtomicReplace(bootCl, "BASALT.SLOT", BootImageMapBase, uint32(SlotStateBytes))
        let _ = SipAbi.VmoUnmap(0UL, vmo, BootImageMapBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(vmo, 1UL)
        return ok
    }

    /// Writes the active slot's authenticated signed `BOOT.CFG` to <paramref name="slotCl"/> with atomic replace and SHA-256 readback verification.
    /// @param exec Owning CommandExecutor.
    /// @param prov Mounted FAT32 ESP provisioner.
    /// @param slotCl Target slot directory cluster.
    /// @returns True when the signed BOOT.CFG was written and verified cleanly.
    private func WriteDefaultBootConfigVerified(exec CommandExecutor, prov Fat32EspProvisioner, slotCl uint32) bool {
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
        let ok = WriteAndVerifyEspFile(prov, slotCl, "BOOT.CFG", BootImageMapBase, uint32(cfgBytes))
        let _ = SipAbi.VmoUnmap(0UL, cfgVmo, BootImageMapBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(cfgVmo, 1UL)
        return ok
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
    /// @param outLayoutState Receives driver-classified SipServiceProtocol.DiskLayout* state.
    /// @param outSerialWord Receives packed 8-byte little-endian ASCII serial prefix.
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
        out outBasaltVisible uint64,
        out outLayoutState uint32,
        out outSerialWord uint64
    ) bool {
        outBlkEp = 0UL
        outBlkRingVmo = 0UL
        outDmaVmo = 0UL
        outBufSlot = 0UL
        outTotalSectors = 0UL
        outForeignCount = 0U
        outBasaltVisible = 0UL
        outLayoutState = SipServiceProtocol.DiskLayoutUnreadable
        outSerialWord = 0UL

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
        if laySt != SipServiceProtocol.RpcOk {
            let _ = SipAbi.CapRevoke(cliEp, 0UL)
            let _ = SipAbi.VmoUnmap(0UL, ringVmo, AdminBlkRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return false
        }
        outTotalSectors = r0
        outForeignCount = uint32((r1 >> 32) & 0xFFFFUL)
        outLayoutState = uint32((r1 >> 48) & 0xFFUL)
        outBasaltVisible = r2
        outSerialWord = r3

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
