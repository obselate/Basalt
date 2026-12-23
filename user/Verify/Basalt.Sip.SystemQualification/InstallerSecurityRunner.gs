package Basalt.Sip.SystemQualification

import Basalt.ConsoleCore
import Basalt.Sip.Common

/// Ring-3 qualification suite verifying live PE32+ Authenticode verification, 1-bit tamper rejection, unprivileged block-provisioning denial, and foreign-partition write lockout.
public shared class InstallerSecurityRunner {
    /// Virtual mapping base for verifying staged kernel and supervisor PE32+ images (up to 4 MB).
    private const ImgVerifyBase uint64 = 0x0000008013000000UL

    /// Virtual mapping base for the temporary writable tamper-test copy of SUPERVISOR.EXE (up to 4 MB).
    private const TamperCopyBase uint64 = 0x0000008013800000UL

    /// Virtual mapping base for the temporary unprivileged BLK.NVME session ring.
    private const UnprivBlkRingBase uint64 = 0x0000008013F00000UL

    /// Virtual mapping base for synthetic 32 KB MBR and GPT disk layout classification test buffers.
    private const LayoutScratchBase uint64 = 0x0000008013F10000UL

    /// Runs all Ring-3 Authenticode, privilege-separation, disk-layout classification, and partition-guard checks with zero VMO leaks.
    /// @param ctx Active shell execution context holding SUP.DIR.
    /// @returns 0UL on complete pass, or a non-zero 0xDEAD94xx diagnostic failure code.
    public func ExecuteAndVerify(ctx ShellContext) uint64 {
        let kernSt = VerifyStagedBootImage(ctx, 0UL, false)
        if kernSt != 0UL {
            return kernSt
        }
        let supSt = VerifyStagedBootImage(ctx, SipServiceProtocol.ImageTagSupervisor, true)
        if supSt != 0UL {
            return supSt
        }
        let privSt = VerifyUnprivilegedBlockProvisionDenied(ctx)
        if privSt != 0UL {
            return privSt
        }
        if !VerifyDiskProvisionGuardPolicy() {
            return 0xDEAD9420UL
        }
        if !VerifyDiskLayoutClassification() {
            return 0xDEAD9421UL
        }
        return 0UL
    }

    /// Fetches one staged boot PE32+ image via DirOpGetBootImageVmo, verifies its Authenticode signature, and optionally tests 1-bit code and signature tamper rejection.
    /// @param ctx Active shell execution context.
    /// @param imageTag 0 for the running kernel EFI binary, or an 8-byte ASCII SIP tag.
    /// @param testTamper True to copy the image into a temporary RW VMO and assert 1-bit code and PKCS#7 tamper rejection.
    /// @returns 0UL on success, or a 0xDEAD94xx diagnostic code.
    private func VerifyStagedBootImage(ctx ShellContext, imageTag uint64, testTamper bool) uint64 {
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            ctx.DirEp,
            ctx.DirRingVaddr,
            SipServiceProtocol.DirOpGetBootImageVmo,
            0U,
            ctx.AllocReqId(),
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
        if st != SipServiceProtocol.RpcOk || r0 < 1024UL || r0 > 4194304UL {
            return 0xDEAD9401UL
        }
        var imgVmo uint64 = 0UL
        if !SipServiceProtocol.RecvHandleBlocking(ctx.DirEp, out imgVmo) || imgVmo == 0UL {
            return 0xDEAD9402UL
        }
        let mapBytes = (r0 + 4095UL) & ~4095UL
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, imgVmo, ImgVerifyBase, 0UL, mapBytes, SipAbi.ProtRead, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(imgVmo, 1UL)
            return 0xDEAD9403UL
        }
        let validOk = PeAuthenticodeVerifier.VerifyMappedPe(ImgVerifyBase, r0)
        var errCode uint64 = if validOk {
            0UL
        } else if imageTag == 0UL {
            0xDEAD9404UL
        } else {
            0xDEAD9405UL
        }

        if errCode == 0UL && testTamper {
            var copyVmo uint64 = 0UL
            if SipAbi.VmoCreate(mapBytes, out copyVmo) != 0L || SipAbi.VmoMap(
                0UL,
                copyVmo,
                TamperCopyBase,
                0UL,
                mapBytes,
                SipAbi.ProtReadWrite,
                out mapped
            ) != 0L {
                if copyVmo != 0UL {
                    let _ = SipAbi.CapRevoke(copyVmo, 1UL)
                }
                errCode = 0xDEAD9406UL
            } else {
                SipAbi.MemCopy(TamperCopyBase, ImgVerifyBase, r0)
                let origCode = SipAbi.ReadU8(TamperCopyBase + 0x1004UL)
                SipAbi.WriteU8(TamperCopyBase + 0x1004UL, origCode ^ 0x01U)
                if PeAuthenticodeVerifier.VerifyMappedPe(TamperCopyBase, r0) {
                    errCode = 0xDEAD9407UL
                }
                SipAbi.WriteU8(TamperCopyBase + 0x1004UL, origCode)
                if errCode == 0UL {
                    let sigOff = r0 - 24UL
                    let origSig = SipAbi.ReadU8(TamperCopyBase + sigOff)
                    SipAbi.WriteU8(TamperCopyBase + sigOff, origSig ^ 0x80U)
                    if PeAuthenticodeVerifier.VerifyMappedPe(TamperCopyBase, r0) {
                        errCode = 0xDEAD9408UL
                    }
                    SipAbi.WriteU8(TamperCopyBase + sigOff, origSig)
                }
                let _ = SipAbi.VmoUnmap(0UL, copyVmo, TamperCopyBase, 0UL, mapBytes)
                let _ = SipAbi.CapRevoke(copyVmo, 1UL)
            }
        }

        let _ = SipAbi.VmoUnmap(0UL, imgVmo, ImgVerifyBase, 0UL, mapBytes)
        let _ = SipAbi.CapRevoke(imgVmo, 1UL)
        return errCode
    }

    /// Connects a normal unprivileged BLK.NVME session and verifies every admin disk provisioning opcode returns RpcErrDenied.
    /// @param ctx Active shell execution context.
    /// @returns 0UL when all admin opcodes were strictly denied on the unprivileged session, or a 0xDEAD941x diagnostic code.
    private func VerifyUnprivilegedBlockProvisionDenied(ctx ShellContext) uint64 {
        var blkEp uint64 = 0UL
        var blkRing uint64 = 0UL
        if !ShellServiceConnector.ConnectService(
            ctx.DirEp,
            ctx.DirRingVaddr,
            SipServiceProtocol.ServiceTagBlockNvme,
            UnprivBlkRingBase,
            ctx.AllocReqId(),
            out blkEp,
            out blkRing
        ) {
            return 0xDEAD9410UL
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        var errCode uint64 = 0UL

        let st1 = SipServiceProtocol.CallSessionBlocking(
            blkEp,
            UnprivBlkRingBase,
            SipServiceProtocol.BlkOpQueryDiskLayout,
            0U,
            ctx.AllocReqId(),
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
        if st1 != SipServiceProtocol.RpcErrDenied {
            errCode = 0xDEAD9411UL
        }
        if errCode == 0UL {
            let st2 = SipServiceProtocol.CallSessionBlocking(
                blkEp,
                UnprivBlkRingBase,
                SipServiceProtocol.BlkOpReadDiskRaw,
                0U,
                ctx.AllocReqId(),
                0UL,
                0UL,
                0UL,
                1UL,
                0UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            )
            if st2 != SipServiceProtocol.RpcErrDenied {
                errCode = 0xDEAD9412UL
            }
        }
        if errCode == 0UL {
            let st3 = SipServiceProtocol.CallSessionBlocking(
                blkEp,
                UnprivBlkRingBase,
                SipServiceProtocol.BlkOpWriteDiskProvision,
                0U,
                ctx.AllocReqId(),
                0UL,
                0UL,
                0UL,
                1UL,
                0UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            )
            if st3 != SipServiceProtocol.RpcErrDenied {
                errCode = 0xDEAD9413UL
            }
        }
        if errCode == 0UL {
            let st4 = SipServiceProtocol.CallSessionBlocking(
                blkEp,
                UnprivBlkRingBase,
                SipServiceProtocol.BlkOpRebindBasaltPartition,
                0U,
                ctx.AllocReqId(),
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
            if st4 != SipServiceProtocol.RpcErrDenied {
                errCode = 0xDEAD9414UL
            }
        }
        if errCode == 0UL {
            let st5 = SipServiceProtocol.CallSessionBlocking(
                blkEp,
                UnprivBlkRingBase,
                SipServiceProtocol.BlkOpAuthorizeErase,
                0U,
                ctx.AllocReqId(),
                SipServiceProtocol.EraseDiskConfirmMagic,
                524288UL,
                0UL,
                0UL,
                0UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            )
            if st5 != SipServiceProtocol.RpcErrDenied {
                errCode = 0xDEAD9415UL
            }
        }

        let _ = SipAbi.CapRevoke(blkEp, 0UL)
        let _ = SipAbi.VmoUnmap(0UL, blkRing, UnprivBlkRingBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(blkRing, 1UL)
        return errCode
    }

    /// Verifies DiskProvisionGuard blocks writes overlapping foreign or pre-existing BasaltFS partitions, enforces layout-gated table writes, and resets erase authorization on rebind.
    /// @returns True when all positive and negative range checks pass.
    private func VerifyDiskProvisionGuardPolicy() bool {
        let totalSec uint64 = 524288UL
        let dg = DiskProvisionGuard()
        dg.BeginScan()
        dg.LayoutState = SipServiceProtocol.DiskLayoutGpt
        dg.RecordPartitionEntry(
            SipServiceProtocol.EspPartitionGuidLow,
            SipServiceProtocol.EspPartitionGuidHigh,
            2048UL,
            100351UL,
            totalSec
        )
        dg.RecordPartitionEntry(0x4433B9E5EBD0A0A2UL, 0xC79926B7B668C087UL, 100352UL, 165887UL, totalSec)
        dg.RecordPartitionEntry(
            SipServiceProtocol.BasaltFsPartitionGuidLow,
            SipServiceProtocol.BasaltFsPartitionGuidHigh,
            165888UL,
            524220UL,
            totalSec
        )
        dg.LockForeignIntervals()

        var ok = dg.ForeignCount == 1 && dg.IsWriteRangeAllowed(0UL, 34UL, totalSec) && dg.IsWriteRangeAllowed(
            totalSec - 33UL,
            33UL,
            totalSec
        ) &&
            dg.IsWriteRangeAllowed(2048UL, 8UL, totalSec) && !dg.IsWriteRangeAllowed(165888UL, 128UL, totalSec) &&
            !dg.IsWriteRangeAllowed(100352UL, 1UL, totalSec) && !dg.IsWriteRangeAllowed(120000UL, 8UL, totalSec) &&
            !dg.IsWriteRangeAllowed(100348UL, 8UL, totalSec) && !dg.IsWriteRangeAllowed(165880UL, 16UL, totalSec)
        SipHeap.Release(dg)
        if !ok {
            return false
        }

        let dgNew = DiskProvisionGuard()
        dgNew.BeginScan()
        dgNew.LayoutState = SipServiceProtocol.DiskLayoutGpt
        dgNew.RecordPartitionEntry(
            SipServiceProtocol.EspPartitionGuidLow,
            SipServiceProtocol.EspPartitionGuidHigh,
            2048UL,
            100351UL,
            totalSec
        )
        dgNew.LockForeignIntervals()
        dgNew.BeginScan()
        dgNew.LayoutState = SipServiceProtocol.DiskLayoutGpt
        dgNew.RecordPartitionEntry(
            SipServiceProtocol.EspPartitionGuidLow,
            SipServiceProtocol.EspPartitionGuidHigh,
            2048UL,
            100351UL,
            totalSec
        )
        dgNew.RecordPartitionEntry(
            SipServiceProtocol.BasaltFsPartitionGuidLow,
            SipServiceProtocol.BasaltFsPartitionGuidHigh,
            165888UL,
            524220UL,
            totalSec
        )
        ok = dgNew.IsWriteRangeAllowed(165888UL, 128UL, totalSec)
        SipHeap.Release(dgNew)
        if !ok {
            return false
        }

        let dgStates = DiskProvisionGuard()
        dgStates.BeginScan()
        dgStates.LayoutState = SipServiceProtocol.DiskLayoutMbr
        ok = !dgStates.IsWriteRangeAllowed(0UL, 34UL, totalSec) && !dgStates.IsWriteRangeAllowed(
            totalSec - 33UL,
            33UL,
            totalSec
        )
        dgStates.LayoutState = SipServiceProtocol.DiskLayoutGptBad
        ok = ok && !dgStates.IsWriteRangeAllowed(0UL, 34UL, totalSec)
        dgStates.LayoutState = SipServiceProtocol.DiskLayoutData
        ok = ok && !dgStates.IsWriteRangeAllowed(0UL, 34UL, totalSec)
        dgStates.LayoutState = SipServiceProtocol.DiskLayoutUnreadable
        ok = ok && !dgStates.IsWriteRangeAllowed(0UL, 34UL, totalSec)
        dgStates.LayoutState = SipServiceProtocol.DiskLayoutMbr
        dgStates.AuthorizeErase()
        ok = ok && dgStates.IsWriteRangeAllowed(0UL, 34UL, totalSec) && dgStates.IsWriteRangeAllowed(
            totalSec - 33UL,
            33UL,
            totalSec
        )
        dgStates.BeginScan()
        dgStates.LayoutState = SipServiceProtocol.DiskLayoutMbr
        ok = ok && !dgStates.IsWriteRangeAllowed(0UL, 34UL, totalSec)
        SipHeap.Release(dgStates)
        return ok
    }

    /// Exercises DiskProvisionGuard header parsing, CRC-32 checks, and layout classification across synthetic blank, MBR, GPT, damaged GPT, AlternateLBA, raw filesystem, and unreadable cases.
    /// @returns True when every synthetic layout matches its expected SipServiceProtocol.DiskLayout* constant.
    private func VerifyDiskLayoutClassification() bool {
        var vmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(32768UL, out vmo) != 0L || SipAbi.VmoMap(
            0UL,
            vmo,
            LayoutScratchBase,
            0UL,
            32768UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if vmo != 0UL {
                let _ = SipAbi.CapRevoke(vmo, 1UL)
            }
            return false
        }

        let totalSec uint64 = 524288UL
        let mbrAddr = LayoutScratchBase
        let hdrAddr = LayoutScratchBase + 512UL
        let entAddr = LayoutScratchBase + 1024UL
        let dg = DiskProvisionGuard()
        var ok = true

        ok = ok && ClassifySynthetic(dg, mbrAddr, hdrAddr, entAddr, totalSec, true, true, false, false, false, true) ==
        SipServiceProtocol.DiskLayoutBlank

        SipAbi.MemZero(LayoutScratchBase, 32768UL)
        SipAbi.WriteU16(mbrAddr + 510UL, 0xAA55U)
        SipAbi.WriteU8(mbrAddr + 0x1BEUL + 4UL, 0x83U)
        ok = ok && ClassifySynthetic(dg, mbrAddr, hdrAddr, entAddr, totalSec, true, true, false, false, false, false) ==
        SipServiceProtocol.DiskLayoutMbr

        WriteValidSyntheticGpt(dg, hdrAddr, entAddr, totalSec, totalSec - 1UL, 128U, 2048UL, 100351UL)
        ok = ok && ClassifySynthetic(dg, mbrAddr, hdrAddr, entAddr, totalSec, true, true, false, false, true, false) ==
        SipServiceProtocol.DiskLayoutMbr

        SipAbi.MemZero(LayoutScratchBase, 32768UL)
        SipAbi.WriteU16(mbrAddr + 510UL, 0xAA55U)
        SipAbi.WriteU8(mbrAddr + 0x1BEUL + 4UL, 0xEEU)
        ok = ok && ClassifySynthetic(dg, mbrAddr, hdrAddr, entAddr, totalSec, true, true, false, false, false, false) ==
        SipServiceProtocol.DiskLayoutGptBad

        WriteValidSyntheticGpt(dg, hdrAddr, entAddr, totalSec, totalSec - 1UL, 128U, 2048UL, 100351UL)
        ok = ok && ClassifySynthetic(dg, mbrAddr, hdrAddr, entAddr, totalSec, true, true, false, false, true, false) ==
        SipServiceProtocol.DiskLayoutGpt

        WriteValidSyntheticGpt(dg, hdrAddr, entAddr, totalSec, totalSec - 1UL, 128U, 2048UL, 100351UL)
        SipAbi.WriteU8(hdrAddr + 8UL, SipAbi.ReadU8(hdrAddr + 8UL) ^ 0xFFU)
        ok = ok && ClassifySynthetic(dg, mbrAddr, hdrAddr, entAddr, totalSec, true, true, false, false, true, false) ==
        SipServiceProtocol.DiskLayoutGptBad

        WriteValidSyntheticGpt(dg, hdrAddr, entAddr, totalSec, totalSec - 1UL, 128U, 2048UL, 100351UL)
        SipAbi.WriteU8(entAddr + 60UL, SipAbi.ReadU8(entAddr + 60UL) ^ 0x01U)
        ok = ok && ClassifySynthetic(dg, mbrAddr, hdrAddr, entAddr, totalSec, true, true, false, false, true, false) ==
        SipServiceProtocol.DiskLayoutGptBad

        SipAbi.MemZero(LayoutScratchBase, 32768UL)
        ok = ok && ClassifySynthetic(dg, mbrAddr, hdrAddr, entAddr, totalSec, true, true, false, false, true, false) ==
        SipServiceProtocol.DiskLayoutGptBad

        SipAbi.MemZero(LayoutScratchBase, 32768UL)
        SipAbi.WriteU16(mbrAddr + 510UL, 0xAA55U)
        SipAbi.WriteU8(mbrAddr + 0x1BEUL + 4UL, 0xEEU)
        WriteValidSyntheticGpt(dg, hdrAddr, entAddr, totalSec, totalSec - 1UL, 256U, 2048UL, 100351UL)
        ok = ok && ClassifySynthetic(dg, mbrAddr, hdrAddr, entAddr, totalSec, true, true, false, false, true, false) ==
        SipServiceProtocol.DiskLayoutGptBad

        WriteValidSyntheticGpt(dg, hdrAddr, entAddr, totalSec, totalSec - 1UL, 128U, 2048UL, totalSec - 10UL)
        ok = ok && ClassifySynthetic(dg, mbrAddr, hdrAddr, entAddr, totalSec, true, true, false, false, true, false) ==
        SipServiceProtocol.DiskLayoutGptBad && dg.HasForeignOverflow()

        WriteValidSyntheticGpt(dg, hdrAddr, entAddr, totalSec, 393215UL, 128U, 2048UL, 100351UL)
        ok = ok && ClassifySynthetic(dg, mbrAddr, hdrAddr, entAddr, totalSec, true, true, false, false, false, false) ==
        SipServiceProtocol.DiskLayoutGptBad
        ok = ok && ClassifySynthetic(dg, mbrAddr, hdrAddr, entAddr, totalSec, true, true, false, true, false, false) ==
        SipServiceProtocol.DiskLayoutGpt

        SipAbi.MemZero(LayoutScratchBase, 32768UL)
        SipAbi.WriteU16(mbrAddr + 1080UL, 0xEF53U)
        ok = ok && ClassifySynthetic(dg, mbrAddr, hdrAddr, entAddr, totalSec, true, true, false, false, false, false) ==
        SipServiceProtocol.DiskLayoutData
        ok = ok && ClassifySynthetic(dg, mbrAddr, hdrAddr, entAddr, totalSec, true, true, true, false, false, false) ==
        SipServiceProtocol.DiskLayoutData
        ok = ok && ClassifySynthetic(dg, mbrAddr, hdrAddr, entAddr, totalSec, false, true, false, false, false, true) ==
        SipServiceProtocol.DiskLayoutUnreadable
        ok = ok && ClassifySynthetic(dg, mbrAddr, hdrAddr, entAddr, totalSec, true, false, false, false, false, true) ==
        SipServiceProtocol.DiskLayoutUnreadable

        SipHeap.Release(dg)
        let _ = SipAbi.VmoUnmap(0UL, vmo, LayoutScratchBase, 0UL, 32768UL)
        let _ = SipAbi.CapRevoke(vmo, 1UL)
        return ok
    }

    /// Writes a checksummed synthetic primary GPT header and single-entry partition table into the scratch buffer.
    /// @param dg Provisioning guard providing IEEE CRC-32 helpers.
    /// @param hdrAddr Destination address for the 512-byte GPT header.
    /// @param entAddr Destination address for the 16 KB partition entry array.
    /// @param totalSec Total synthetic disk sectors.
    /// @param altLba AlternateLBA value to place in the header.
    /// @param numEntries Entry count field to place in the header.
    /// @param partFirst Starting LBA of entry 0.
    /// @param partLast Inclusive ending LBA of entry 0.
    private func WriteValidSyntheticGpt(
        dg DiskProvisionGuard,
        hdrAddr uint64,
        entAddr uint64,
        totalSec uint64,
        altLba uint64,
        numEntries uint32,
        partFirst uint64,
        partLast uint64
    ) void {
        SipAbi.MemZero(hdrAddr, 512UL)
        SipAbi.MemZero(entAddr, 16384UL)
        SipAbi.WriteU64(entAddr + 0UL, SipServiceProtocol.EspPartitionGuidLow)
        SipAbi.WriteU64(entAddr + 8UL, SipServiceProtocol.EspPartitionGuidHigh)
        SipAbi.WriteU64(entAddr + 32UL, partFirst)
        SipAbi.WriteU64(entAddr + 40UL, partLast)
        let entCrc = dg.Crc32Finish(dg.Crc32Update(dg.Crc32Init(), entAddr, 16384UL))

        SipAbi.WriteU64(hdrAddr + 0UL, SipServiceProtocol.GptHeaderMagic)
        SipAbi.WriteU32(hdrAddr + 8UL, 0x00010000U)
        SipAbi.WriteU32(hdrAddr + 12UL, 92U)
        SipAbi.WriteU64(hdrAddr + 24UL, 1UL)
        SipAbi.WriteU64(hdrAddr + 32UL, altLba)
        SipAbi.WriteU64(hdrAddr + 40UL, 34UL)
        SipAbi.WriteU64(hdrAddr + 48UL, totalSec - 34UL)
        SipAbi.WriteU64(hdrAddr + 72UL, 2UL)
        SipAbi.WriteU32(hdrAddr + 80UL, numEntries)
        SipAbi.WriteU32(hdrAddr + 84UL, 128U)
        SipAbi.WriteU32(hdrAddr + 88UL, entCrc)
        let hdrCrc = dg.Crc32Finish(dg.Crc32Update(dg.Crc32Init(), hdrAddr, 92UL))
        SipAbi.WriteU32(hdrAddr + 16UL, hdrCrc)
    }

    /// Runs the exact DiskProvisionGuard scan and ClassifyLayout pipeline over synthetic MBR, GPT header, and entry array buffers.
    /// @param dg Provisioning guard instance.
    /// @param mbrAddr Address of 512-byte synthetic LBA 0.
    /// @param hdrAddr Address of 512-byte synthetic LBA 1.
    /// @param entAddr Address of 16 KB synthetic partition entry array.
    /// @param totalSec Total synthetic disk sectors.
    /// @param sectorSizeOk Simulated 512-byte sector-size status.
    /// @param readOk Simulated disk read success flag.
    /// @param wholeDiskBasalt Simulated whole-disk BasaltFS detection flag.
    /// @param trailing33AllZero Simulated zero state of the trailing 33 sectors.
    /// @param hasBackupGptSig Simulated backup GPT header signature presence at the last sector.
    /// @param headAndTail1MbAllZero Simulated zero state of the leading and trailing 1 MB regions.
    /// @returns Classified SipServiceProtocol.DiskLayout* constant.
    private func ClassifySynthetic(
        dg DiskProvisionGuard,
        mbrAddr uint64,
        hdrAddr uint64,
        entAddr uint64,
        totalSec uint64,
        sectorSizeOk bool,
        readOk bool,
        wholeDiskBasalt bool,
        trailing33AllZero bool,
        hasBackupGptSig bool,
        headAndTail1MbAllZero bool
    ) uint32 {
        dg.BeginScan()
        dg.SectorSizeOk = sectorSizeOk
        var hasMbrSig = false
        var hasEe = false
        dg.InspectMbr(mbrAddr, out hasMbrSig, out hasEe)
        let hasPrimarySig = SipAbi.ReadU64(hdrAddr + 0UL) == SipServiceProtocol.GptHeaderMagic
        var altLba uint64 = 0UL
        var firstUsable uint64 = 0UL
        var lastUsable uint64 = 0UL
        var expectedEntCrc uint32 = 0U
        var primaryValid = dg.VerifyPrimaryGptHeader(
            hdrAddr,
            totalSec,
            out altLba,
            out firstUsable,
            out lastUsable,
            out expectedEntCrc
        )
        if primaryValid {
            let actualEntCrc = dg.Crc32Finish(dg.Crc32Update(dg.Crc32Init(), entAddr, 16384UL))
            if actualEntCrc != expectedEntCrc {
                primaryValid = false
            } else {
                var e uint64 = 0UL
                while e < 128UL {
                    let off = entAddr + (e * 128UL)
                    dg.RecordPartitionEntry(
                        SipAbi.ReadU64(off + 0UL),
                        SipAbi.ReadU64(off + 8UL),
                        SipAbi.ReadU64(off + 32UL),
                        SipAbi.ReadU64(off + 40UL),
                        totalSec
                    )
                    e = e + 1UL
                }
            }
        }
        return dg.ClassifyLayout(
            sectorSizeOk,
            readOk,
            totalSec,
            wholeDiskBasalt,
            hasMbrSig,
            hasEe,
            hasPrimarySig,
            primaryValid,
            altLba,
            trailing33AllZero,
            hasBackupGptSig,
            headAndTail1MbAllZero
        )
    }
}
