package Basalt.Sip.SystemQualification

import Basalt.Sip.Common
import Basalt.Sip.Shell

/// Ring-3 qualification suite verifying live PE32+ Authenticode verification, 1-bit tamper rejection, unprivileged block-provisioning denial, and foreign-partition write lockout.
public shared class InstallerSecurityRunner {
    /// Virtual mapping base for verifying staged kernel and supervisor PE32+ images (up to 4 MB).
    private const ImgVerifyBase uint64 = 0x0000008013000000UL

    /// Virtual mapping base for the temporary writable tamper-test copy of SUPERVISOR.EXE (up to 4 MB).
    private const TamperCopyBase uint64 = 0x0000008013800000UL

    /// Virtual mapping base for the temporary unprivileged BLK.NVME session ring.
    private const UnprivBlkRingBase uint64 = 0x0000008013F00000UL

    /// Runs all Milestone 4 Ring-3 Authenticode, privilege-separation, and foreign-partition guard checks with zero VMO leaks.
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

        let _ = SipAbi.CapRevoke(blkEp, 0UL)
        let _ = SipAbi.VmoUnmap(0UL, blkRing, UnprivBlkRingBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(blkRing, 1UL)
        return errCode
    }

    /// Verifies DiskProvisionGuard blocks writes overlapping foreign GPT partitions while allowing GPT, ESP, and BasaltFS ranges.
    /// @returns True when all positive and negative range checks pass.
    private func VerifyDiskProvisionGuardPolicy() bool {
        let totalSec uint64 = 524288UL
        let dg = DiskProvisionGuard()
        dg.BeginScan()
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

        if dg.ForeignCount != 1 {
            return false
        }
        if !dg.IsWriteRangeAllowed(0UL, 34UL, totalSec) {
            return false
        }
        if !dg.IsWriteRangeAllowed(totalSec - 33UL, 33UL, totalSec) {
            return false
        }
        if !dg.IsWriteRangeAllowed(2048UL, 8UL, totalSec) {
            return false
        }
        if !dg.IsWriteRangeAllowed(165888UL, 128UL, totalSec) {
            return false
        }
        if dg.IsWriteRangeAllowed(100352UL, 1UL, totalSec) {
            return false
        }
        if dg.IsWriteRangeAllowed(120000UL, 8UL, totalSec) {
            return false
        }
        if dg.IsWriteRangeAllowed(100348UL, 8UL, totalSec) {
            return false
        }
        if dg.IsWriteRangeAllowed(165880UL, 16UL, totalSec) {
            return false
        }
        return true
    }
}
