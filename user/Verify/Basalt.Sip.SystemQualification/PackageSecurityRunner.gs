package Basalt.Sip.Shell

import Basalt.Sip.Common
import Basalt.Sip.Heap

/// End-to-end Ring-3 qualification runner verifying FIPS 204 ML-DSA-65 KAT, hybrid `.bpkg` tamper/hijack/rollback/traversal rejections, Tier-3 local-dev packing, live `SVC.KV` activation and crash respawn from BasaltFS v2, capability-diff upgrade gating, publisher key rotation, declarative `file open` QOI resolution, and clean revocation.
public shared class PackageSecurityRunner {
    /// Disjoint 4 KB NET.IP client session ring base.
    private const PkgNetRingBase uint64 = 0x0000008020830000UL

    /// Disjoint 4 KB SVC.KV client session ring base.
    private const PkgKvRingBase uint64 = 0x0000008020840000UL

    /// Disjoint 4 KB scratch window for directory/service listing and QOI file staging.
    private const PkgScratchBase uint64 = 0x0000008020850000UL

    /// Disjoint 2 MB HTTPS download and tamper-mutation VMO mapping base.
    private const PkgDlBufBase uint64 = 0x0000008022000000UL

    /// Disjoint 2 MB local-dev pack output VMO mapping base.
    private const PkgPackOutBase uint64 = 0x0000008022400000UL

    /// Byte size of the reusable HTTPS download and local-pack VMOs (2 MB).
    private const BpkgBufBytes uint64 = 2097152UL

    /// Runs offline cryptographic self-tests and Tier-3 local developer `.bpkg` pack/install/tamper/remove checks without requiring a network NIC.
    /// @param ctx Active shell IPC context connected to SUP.DIR and FS.ROOT.
    /// @returns 0 on full pass, or a non-zero `0xDEAD92xx` diagnostic error code.
    public func RunOfflineChecks(ctx ShellContext) uint64 {
        if !BpkgShaAndEd25519.RunSelfTest() {
            return 0xDEAD9201UL
        }
        if !MlDsa65.RunSelfTest() {
            return 0xDEAD9202UL
        }
        return VerifyLocalDevPackAndTamperRejections(ctx)
    }

    /// Runs the complete Milestone 3 offline + HTTPS TLS 1.3 + dynamic service + respawn + capability-diff + rotation + Tier-1 + declarative handler + revocation suite.
    /// @param ctx Active shell IPC context connected to SUP.DIR and FS.ROOT.
    /// @returns 0 on full pass, or a non-zero `0xDEAD92xx` diagnostic error code.
    public func RunAll(ctx ShellContext) uint64 {
        let offErr = RunOfflineChecks(ctx)
        if offErr != 0UL {
            return offErr
        }

        var netEp uint64 = 0UL
        var netRingVmo uint64 = 0UL
        if !ShellServiceConnector.ConnectService(
            ctx.DirEp,
            ctx.DirRingVaddr,
            InputNetworkProtocol.ServiceTagNetIp,
            PkgNetRingBase,
            ctx.AllocReqId(),
            out netEp,
            out netRingVmo
        ) {
            return 0xDEAD9210UL
        }

        var dlVmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(BpkgBufBytes, out dlVmo) != 0L || SipAbi.VmoMap(
            0UL,
            dlVmo,
            PkgDlBufBase,
            0UL,
            BpkgBufBytes,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if dlVmo != 0UL {
                let _ = SipAbi.CapRevoke(dlVmo, 1UL)
            }
            CloseNet(netEp, netRingVmo)
            return 0xDEAD9211UL
        }

        let err = ExecuteOnlineChecks(ctx, netEp, dlVmo)

        let _ = SipAbi.VmoUnmap(0UL, dlVmo, PkgDlBufBase, 0UL, BpkgBufBytes)
        let _ = SipAbi.CapRevoke(dlVmo, 1UL)
        CloseNet(netEp, netRingVmo)
        return err
    }

    /// Executes all online HTTPS `.bpkg` verification, dynamic `SVC.KV` execution, respawn, upgrade, rotation, Tier-1, and revocation checks.
    /// @param ctx Active shell IPC context.
    /// @param netEp Connected NET.IP client endpoint.
    /// @param dlVmo Reusable 2 MB download VMO mapped RW at <see cref="PkgDlBufBase"/>.
    /// @returns 0 on full pass, or a `0xDEAD92xx` diagnostic error code.
    private func ExecuteOnlineChecks(ctx ShellContext, netEp uint64, dlVmo uint64) uint64 {
        var bpkgBytes uint64 = 0UL
        if !HttpsFetchBundle(ctx, netEp, dlVmo, "/pkgs/acme.kvstore-1.0.0.bpkg", out bpkgBytes) {
            return 0xDEAD9212UL
        }

        let tamperErr = VerifyHybridTamperRejections(ctx, dlVmo, bpkgBytes)
        if tamperErr != 0UL {
            return tamperErr
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let inst1 = CallPkgInstall(ctx, dlVmo, bpkgBytes, 0U, out r0, out r1, out r2, out r3)
        if inst1 != SipServiceProtocol.RpcOk ||
            r0 != uint64(BpkgProtocol.TierPublisher) ||
            r1 != uint64(BpkgProtocol.KindService) ||
            r2 != BpkgProtocol.ServiceTagSvcKv ||
            r3 != uint64(BpkgProtocol.CapStorageApp) {
            return 0xDEAD9218UL
        }

        let kvV1Err = VerifyKvServiceV1AndCrashRespawn(ctx)
        if kvV1Err != 0UL {
            let _ = CallPkgRemove(ctx, "acme.kvstore", BpkgProtocol.PkgFlagPurgeAppData)
            return kvV1Err
        }

        if !HttpsFetchBundle(ctx, netEp, dlVmo, "/pkgs/acme.kvstore-2.0.0.bpkg", out bpkgBytes) {
            let _ = CallPkgRemove(ctx, "acme.kvstore", BpkgProtocol.PkgFlagPurgeAppData)
            return 0xDEAD9228UL
        }
        let escSt = CallPkgInstall(ctx, dlVmo, bpkgBytes, 0U, out r0, out r1, out r2, out r3)
        if escSt != BpkgProtocol.RpcErrPkgCapEscalation || r0 != uint64(BpkgProtocol.CapNetClient) {
            let _ = CallPkgRemove(ctx, "acme.kvstore", BpkgProtocol.PkgFlagPurgeAppData)
            return 0xDEAD9229UL
        }
        let upgSt = CallPkgInstall(
            ctx,
            dlVmo,
            bpkgBytes,
            BpkgProtocol.PkgFlagApproveCapDiff,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if upgSt != SipServiceProtocol.RpcOk || r3 != uint64(BpkgProtocol.CapStorageApp | BpkgProtocol.CapNetClient) {
            let _ = CallPkgRemove(ctx, "acme.kvstore", BpkgProtocol.PkgFlagPurgeAppData)
            return 0xDEAD922AUL
        }

        let kvV2Err = VerifyKvServiceV2PostUpgrade(ctx)
        if kvV2Err != 0UL {
            let _ = CallPkgRemove(ctx, "acme.kvstore", BpkgProtocol.PkgFlagPurgeAppData)
            return kvV2Err
        }

        if !HttpsFetchBundle(ctx, netEp, dlVmo, "/pkgs/acme.kvstore-hijack.bpkg", out bpkgBytes) {
            let _ = CallPkgRemove(ctx, "acme.kvstore", BpkgProtocol.PkgFlagPurgeAppData)
            return 0xDEAD9230UL
        }
        let hijackSt = CallPkgInstall(
            ctx,
            dlVmo,
            bpkgBytes,
            BpkgProtocol.PkgFlagApproveCapDiff,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if hijackSt != BpkgProtocol.RpcErrPkgPublisherPinMismatch {
            let _ = CallPkgRemove(ctx, "acme.kvstore", BpkgProtocol.PkgFlagPurgeAppData)
            return 0xDEAD9231UL
        }

        if !HttpsFetchBundle(ctx, netEp, dlVmo, "/pkgs/acme.kvstore-2.1.0-rotated.bpkg", out bpkgBytes) {
            let _ = CallPkgRemove(ctx, "acme.kvstore", BpkgProtocol.PkgFlagPurgeAppData)
            return 0xDEAD9232UL
        }
        let rotSt = CallPkgInstall(ctx, dlVmo, bpkgBytes, 0U, out r0, out r1, out r2, out r3)
        if rotSt != SipServiceProtocol.RpcOk {
            let _ = CallPkgRemove(ctx, "acme.kvstore", BpkgProtocol.PkgFlagPurgeAppData)
            return 0xDEAD9233UL
        }

        if !HttpsFetchBundle(ctx, netEp, dlVmo, "/pkgs/basalt.qoi-inspector-1.0.0.bpkg", out bpkgBytes) {
            let _ = CallPkgRemove(ctx, "acme.kvstore", BpkgProtocol.PkgFlagPurgeAppData)
            return 0xDEAD9234UL
        }
        let t1St = CallPkgInstall(ctx, dlVmo, bpkgBytes, 0U, out r0, out r1, out r2, out r3)
        if t1St != SipServiceProtocol.RpcOk || r0 != uint64(BpkgProtocol.TierOfficialRelease) {
            let _ = CallPkgRemove(ctx, "acme.kvstore", BpkgProtocol.PkgFlagPurgeAppData)
            return 0xDEAD9235UL
        }

        if !HttpsFetchBundle(ctx, netEp, dlVmo, "/pkgs/basalt.qoi-inspector-rollback.bpkg", out bpkgBytes) {
            let _ = CallPkgRemove(ctx, "basalt.qoi-inspector", BpkgProtocol.PkgFlagPurgeAppData)
            let _ = CallPkgRemove(ctx, "acme.kvstore", BpkgProtocol.PkgFlagPurgeAppData)
            return 0xDEAD9236UL
        }
        let rbSt = CallPkgInstall(ctx, dlVmo, bpkgBytes, 0U, out r0, out r1, out r2, out r3)
        if rbSt != BpkgProtocol.RpcErrPkgRollback {
            let _ = CallPkgRemove(ctx, "basalt.qoi-inspector", BpkgProtocol.PkgFlagPurgeAppData)
            let _ = CallPkgRemove(ctx, "acme.kvstore", BpkgProtocol.PkgFlagPurgeAppData)
            return 0xDEAD9237UL
        }

        let qoiErr = VerifyDeclarativeQoiFileOpen(ctx)
        let rmQoi = CallPkgRemove(ctx, "basalt.qoi-inspector", BpkgProtocol.PkgFlagPurgeAppData)
        let rmKv = CallPkgRemove(ctx, "acme.kvstore", BpkgProtocol.PkgFlagPurgeAppData)
        if qoiErr != 0UL {
            return qoiErr
        }
        if rmQoi != SipServiceProtocol.RpcOk || rmKv != SipServiceProtocol.RpcOk {
            return 0xDEAD923EUL
        }
        var dummyHealthy uint32 = 0U
        var dummyRestarts uint32 = 0U
        if FindServiceStatus(ctx, BpkgProtocol.ServiceTagSvcKv, out dummyHealthy, out dummyRestarts) {
            return 0xDEAD923FUL
        }
        return 0UL
    }

    /// Exercises Tier-3 local-dev packing, valid install, traversal/tamper rejections, and clean removal offline.
    /// @param ctx Active shell IPC context.
    /// @returns 0 on pass, or a `0xDEAD920x` diagnostic error code.
    private func VerifyLocalDevPackAndTamperRejections(ctx ShellContext) uint64 {
        var exeVmo uint64 = 0UL
        var packVmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out exeVmo) != 0L || SipAbi.VmoMap(
            0UL,
            exeVmo,
            PkgScratchBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if exeVmo != 0UL {
                let _ = SipAbi.CapRevoke(exeVmo, 1UL)
            }
            return 0xDEAD9203UL
        }
        SipAbi.MemZero(PkgScratchBase, 4096UL)
        SipAbi.WriteU16(PkgScratchBase + 0x00UL, 0x5A4DU)
        SipAbi.WriteU32(PkgScratchBase + 0x3CUL, 0x40U)
        SipAbi.WriteU32(PkgScratchBase + 0x40UL, 0x00004550U)
        SipAbi.WriteU16(PkgScratchBase + 0x44UL, 0x8664U)
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, exeVmo, PkgScratchBase, 0UL, 4096UL)

        if SipAbi.VmoCreate(BpkgBufBytes, out packVmo) != 0L || SipAbi.VmoMap(
            0UL,
            packVmo,
            PkgPackOutBase,
            0UL,
            BpkgBufBytes,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if packVmo != 0UL {
                let _ = SipAbi.CapRevoke(packVmo, 1UL)
            }
            let _ = SipAbi.CapRevoke(exeVmo, 1UL)
            return 0xDEAD9204UL
        }

        var exeGrant uint64 = 0UL
        var outGrant uint64 = 0UL
        let roGrant = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoGrant(exeVmo, roGrant, out exeGrant) != 0L || SipAbi.VmoGrant(
            packVmo,
            rwGrant,
            out outGrant
        ) != 0L ||
            !WriteDirRingLiteral(ctx.DirRingVaddr, "local.devtool") ||
            !SipServiceProtocol.SendHandleBlocking(ctx.DirEp, exeGrant) || !SipServiceProtocol.SendHandleBlocking(
            ctx.DirEp,
            outGrant
        ) {
            let _ = SipAbi.VmoUnmap(0UL, packVmo, PkgPackOutBase, 0UL, BpkgBufBytes)
            let _ = SipAbi.CapRevoke(packVmo, 1UL)
            let _ = SipAbi.CapRevoke(exeVmo, 1UL)
            return 0xDEAD9205UL
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let packSt = SipServiceProtocol.CallSessionBlocking(
            ctx.DirEp,
            ctx.DirRingVaddr,
            BpkgProtocol.DirOpPkgPackLocal,
            0U,
            ctx.AllocReqId(),
            256UL,
            uint64(BpkgProtocol.KindApp) | (uint64(BpkgProtocol.CapStorageApp) << 32),
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            13UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        let _ = SipAbi.CapRevoke(exeVmo, 1UL)
        if packSt != SipServiceProtocol.RpcOk || r0 < BpkgProtocol.SignatureFileBytes {
            let _ = SipAbi.VmoUnmap(0UL, packVmo, PkgPackOutBase, 0UL, BpkgBufBytes)
            let _ = SipAbi.CapRevoke(packVmo, 1UL)
            return 0xDEAD9206UL
        }
        let packedLen = r0

        let origPathByte = SipAbi.ReadU8(PkgPackOutBase + 64UL + 0x40UL)
        let origPathByte1 = SipAbi.ReadU8(PkgPackOutBase + 64UL + 0x41UL)
        let origPathByte2 = SipAbi.ReadU8(PkgPackOutBase + 64UL + 0x42UL)
        SipAbi.WriteU8(PkgPackOutBase + 64UL + 0x40UL, 46U)
        SipAbi.WriteU8(PkgPackOutBase + 64UL + 0x41UL, 46U)
        SipAbi.WriteU8(PkgPackOutBase + 64UL + 0x42UL, 47U)
        SipAbi.MemoryFence()
        let travSt = CallPkgInstall(ctx, packVmo, packedLen, 0U, out r0, out r1, out r2, out r3)
        SipAbi.WriteU8(PkgPackOutBase + 64UL + 0x40UL, origPathByte)
        SipAbi.WriteU8(PkgPackOutBase + 64UL + 0x41UL, origPathByte1)
        SipAbi.WriteU8(PkgPackOutBase + 64UL + 0x42UL, origPathByte2)
        SipAbi.MemoryFence()
        if travSt != BpkgProtocol.RpcErrPkgBadArchive {
            let _ = SipAbi.VmoUnmap(0UL, packVmo, PkgPackOutBase, 0UL, BpkgBufBytes)
            let _ = SipAbi.CapRevoke(packVmo, 1UL)
            return 0xDEAD9207UL
        }

        let instSt = CallPkgInstall(ctx, packVmo, packedLen, 0U, out r0, out r1, out r2, out r3)
        let _ = SipAbi.VmoUnmap(0UL, packVmo, PkgPackOutBase, 0UL, BpkgBufBytes)
        let _ = SipAbi.CapRevoke(packVmo, 1UL)
        if instSt != SipServiceProtocol.RpcOk || r0 != uint64(BpkgProtocol.TierLocalDev) {
            return 0xDEAD9208UL
        }
        if CallPkgRemove(ctx, "local.devtool", BpkgProtocol.PkgFlagPurgeAppData) != SipServiceProtocol.RpcOk {
            return 0xDEAD9209UL
        }
        return 0UL
    }

    /// Verifies that tampering 1 bit in payload bytes, Ed25519 signature, or ML-DSA-65 signature (even with recomputed file SHA-256) is rejected.
    /// @param ctx Active shell IPC context.
    /// @param dlVmo Mapped RW `.bpkg` archive VMO at <see cref="PkgDlBufBase"/>.
    /// @param bpkgBytes Exact `.bpkg` archive byte length.
    /// @returns 0 when all 3 tamper tests are rejected and bytes restored, or a `0xDEAD921x` error code.
    private func VerifyHybridTamperRejections(ctx ShellContext, dlVmo uint64, bpkgBytes uint64) uint64 {
        let fileCount = SipAbi.ReadU32(PkgDlBufBase + 0x0CUL)
        var sigEntryOff uint64 = 0UL
        var sigDataOff uint64 = 0UL
        var payDataOff uint64 = 0UL
        var i uint32 = 0U
        while i < fileCount {
            let ent = PkgDlBufBase + BpkgProtocol.HeaderBytes + (uint64(i) * BpkgProtocol.DirEntryBytes)
            let flags = SipAbi.ReadU16(ent + 0x32UL)
            if (flags & BpkgProtocol.EntryFlagSignature) != 0U {
                sigEntryOff = ent
                sigDataOff = SipAbi.ReadU64(ent + 0x00UL)
            } else if payDataOff == 0UL {
                payDataOff = SipAbi.ReadU64(ent + 0x00UL)
            }
            i = i + 1U
        }
        if sigEntryOff == 0UL || sigDataOff == 0UL || payDataOff == 0UL {
            return 0xDEAD9213UL
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let origPay = SipAbi.ReadU8(PkgDlBufBase + payDataOff)
        SipAbi.WriteU8(PkgDlBufBase + payDataOff, origPay ^ 1U)
        SipAbi.MemoryFence()
        let paySt = CallPkgInstall(ctx, dlVmo, bpkgBytes, 0U, out r0, out r1, out r2, out r3)
        SipAbi.WriteU8(PkgDlBufBase + payDataOff, origPay)
        SipAbi.MemoryFence()
        if paySt != BpkgProtocol.RpcErrPkgBadArchive {
            return 0xDEAD9214UL
        }

        let origSigSha = [32]uint8{}
        let tmpSha = [32]uint8{}
        var b int32 = 0
        while b < 32 {
            origSigSha[b] = SipAbi.ReadU8(sigEntryOff + 0x10UL + uint64(b))
            b = b + 1
        }

        let edPos = PkgDlBufBase + sigDataOff + BpkgProtocol.SigOffPkgEdSig
        let origEd = SipAbi.ReadU8(edPos)
        SipAbi.WriteU8(edPos, origEd ^ 1U)
        BpkgShaAndEd25519.Sha256Mem(PkgDlBufBase + sigDataOff, BpkgProtocol.SignatureFileBytes, tmpSha, 0)
        b = 0
        while b < 32 {
            SipAbi.WriteU8(sigEntryOff + 0x10UL + uint64(b), tmpSha[b])
            b = b + 1
        }
        SipAbi.MemoryFence()
        let edSt = CallPkgInstall(ctx, dlVmo, bpkgBytes, 0U, out r0, out r1, out r2, out r3)
        SipAbi.WriteU8(edPos, origEd)
        if edSt != BpkgProtocol.RpcErrPkgBadSignature {
            RestoreSha(sigEntryOff, origSigSha)
            return 0xDEAD9215UL
        }

        let mlPos = PkgDlBufBase + sigDataOff + BpkgProtocol.SigOffPkgMlDsaSig
        let origMl = SipAbi.ReadU8(mlPos)
        SipAbi.WriteU8(mlPos, origMl ^ 1U)
        BpkgShaAndEd25519.Sha256Mem(PkgDlBufBase + sigDataOff, BpkgProtocol.SignatureFileBytes, tmpSha, 0)
        b = 0
        while b < 32 {
            SipAbi.WriteU8(sigEntryOff + 0x10UL + uint64(b), tmpSha[b])
            b = b + 1
        }
        SipAbi.MemoryFence()
        let mlSt = CallPkgInstall(ctx, dlVmo, bpkgBytes, 0U, out r0, out r1, out r2, out r3)
        SipAbi.WriteU8(mlPos, origMl)
        RestoreSha(sigEntryOff, origSigSha)
        if mlSt != BpkgProtocol.RpcErrPkgBadSignature {
            return 0xDEAD9216UL
        }
        return 0UL
    }

    /// Exercises `SVC.KV` v1 scoped storage persistence, `NET.IP` denial, controlled hardware fault injection, live respawn from BasaltFS v2, and persisted record survival.
    /// @param ctx Active shell IPC context.
    /// @returns 0 on pass, or a `0xDEAD922x` diagnostic error code.
    private func VerifyKvServiceV1AndCrashRespawn(ctx ShellContext) uint64 {
        var kvEp uint64 = 0UL
        var kvRingVmo uint64 = 0UL
        if !ShellServiceConnector.ConnectService(
            ctx.DirEp,
            ctx.DirRingVaddr,
            BpkgProtocol.ServiceTagSvcKv,
            PkgKvRingBase,
            ctx.AllocReqId(),
            out kvEp,
            out kvRingVmo
        ) {
            return 0xDEAD9220UL
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        if SipServiceProtocol.CallSessionBlocking(
            kvEp,
            PkgKvRingBase,
            BpkgProtocol.KvOpQueryInfo,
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
        ) != SipServiceProtocol.RpcOk ||
            r0 != 0x00010000UL ||
            r1 != 1UL {
            CloseKv(kvEp, kvRingVmo)
            return 0xDEAD9221UL
        }

        if SipServiceProtocol.CallSessionBlocking(
            kvEp,
            PkgKvRingBase,
            BpkgProtocol.KvOpPutRecord,
            0U,
            ctx.AllocReqId(),
            0xBA5A1701UL,
            0xCAFEBEEFUL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        ) != SipServiceProtocol.RpcOk {
            CloseKv(kvEp, kvRingVmo)
            return 0xDEAD9222UL
        }

        let netDenySt = SipServiceProtocol.CallSessionBlocking(
            kvEp,
            PkgKvRingBase,
            BpkgProtocol.KvOpCheckNetConnect,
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
        if netDenySt != SipServiceProtocol.RpcErrDenied || r0 != 0UL {
            CloseKv(kvEp, kvRingVmo)
            return 0xDEAD9223UL
        }

        let pkgRoSt = SipServiceProtocol.CallSessionBlocking(
            kvEp,
            PkgKvRingBase,
            BpkgProtocol.KvOpCheckPkgRootRead,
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
        if pkgRoSt != SipServiceProtocol.RpcOk || r0 != 1UL {
            CloseKv(kvEp, kvRingVmo)
            return 0xDEAD9227UL
        }

        let pciCommsDenySt = SipServiceProtocol.CallSessionBlocking(
            kvEp,
            PkgKvRingBase,
            BpkgProtocol.KvOpCheckPciLease,
            0U,
            ctx.AllocReqId(),
            0UL,
            0x078000UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if pciCommsDenySt != SipServiceProtocol.RpcErrDenied {
            CloseKv(kvEp, kvRingVmo)
            return 0xDEAD922EUL
        }

        let pciNvmeDenySt = SipServiceProtocol.CallSessionBlocking(
            kvEp,
            PkgKvRingBase,
            BpkgProtocol.KvOpCheckPciLease,
            0U,
            ctx.AllocReqId(),
            0UL,
            0x010802UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if pciNvmeDenySt != SipServiceProtocol.RpcErrDenied {
            CloseKv(kvEp, kvRingVmo)
            return 0xDEAD922FUL
        }

        let netBridgeDenySt = SipServiceProtocol.CallSessionBlocking(
            kvEp,
            PkgKvRingBase,
            BpkgProtocol.KvOpCheckNetLinkAttach,
            0U,
            ctx.AllocReqId(),
            0x175ABA005452UL,
            0x10431AF4UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if netBridgeDenySt != SipServiceProtocol.RpcErrDenied {
            CloseKv(kvEp, kvRingVmo)
            return 0xDEAD9240UL
        }

        let _ = SipServiceProtocol.CallSessionBlocking(
            kvEp,
            PkgKvRingBase,
            BpkgProtocol.KvOpInjectFault,
            0U,
            ctx.AllocReqId(),
            BpkgProtocol.KvFaultGuardMagic,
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
        CloseKv(kvEp, kvRingVmo)

        var respawned = false
        var polls int32 = 0
        while polls < 120 {
            var healthy uint32 = 0U
            var restarts uint32 = 0U
            if FindServiceStatus(ctx, BpkgProtocol.ServiceTagSvcKv, out healthy, out restarts) &&
                healthy != 0U &&
                restarts >= 1U {
                respawned = true
                break
            }
            var wIdx uint64 = 0UL
            let _ = SipAbi.WaitSetWait(0UL, 0UL, 0UL, SipAbi.WaitAny, 5000000UL, out wIdx)
            polls = polls + 1
        }
        if !respawned {
            return 0xDEAD9224UL
        }

        if !ShellServiceConnector.ConnectService(
            ctx.DirEp,
            ctx.DirRingVaddr,
            BpkgProtocol.ServiceTagSvcKv,
            PkgKvRingBase,
            ctx.AllocReqId(),
            out kvEp,
            out kvRingVmo
        ) {
            return 0xDEAD9225UL
        }
        let getSt = SipServiceProtocol.CallSessionBlocking(
            kvEp,
            PkgKvRingBase,
            BpkgProtocol.KvOpGetRecord,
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
        CloseKv(kvEp, kvRingVmo)
        if getSt != SipServiceProtocol.RpcOk || r0 != 0xBA5A1701UL || r1 != 0xCAFEBEEFUL {
            return 0xDEAD9226UL
        }
        return 0UL
    }

    /// Verifies that after approved upgrade to v2.0.0 (`+net.client`), `SVC.KV` is now permitted to connect to `NET.IP` and still holds its `/apps/acme.kvstore/data/` state.
    /// @param ctx Active shell IPC context.
    /// @returns 0 on pass, or a `0xDEAD922x` error code.
    private func VerifyKvServiceV2PostUpgrade(ctx ShellContext) uint64 {
        var kvEp uint64 = 0UL
        var kvRingVmo uint64 = 0UL
        if !ShellServiceConnector.ConnectService(
            ctx.DirEp,
            ctx.DirRingVaddr,
            BpkgProtocol.ServiceTagSvcKv,
            PkgKvRingBase,
            ctx.AllocReqId(),
            out kvEp,
            out kvRingVmo
        ) {
            return 0xDEAD922BUL
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let netAllowSt = SipServiceProtocol.CallSessionBlocking(
            kvEp,
            PkgKvRingBase,
            BpkgProtocol.KvOpCheckNetConnect,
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
        var k0 uint64 = 0UL
        var v0 uint64 = 0UL
        var d2 uint64 = 0UL
        var d3 uint64 = 0UL
        let getSt = SipServiceProtocol.CallSessionBlocking(
            kvEp,
            PkgKvRingBase,
            BpkgProtocol.KvOpGetRecord,
            0U,
            ctx.AllocReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out k0,
            out v0,
            out d2,
            out d3
        )
        CloseKv(kvEp, kvRingVmo)
        if netAllowSt != SipServiceProtocol.RpcOk || r0 != 1UL {
            return 0xDEAD922CUL
        }
        if getSt != SipServiceProtocol.RpcOk || k0 != 0xBA5A1701UL || v0 != 0xCAFEBEEFUL {
            return 0xDEAD922DUL
        }
        return 0UL
    }

    /// Writes a valid 22-byte QOI header to `/users/default/work/card.qoi` and verifies `file open` resolves `basalt.qoi-inspector` with single-file RO VMO inspection.
    /// @param ctx Active shell IPC context.
    /// @returns 0 on pass, or a `0xDEAD923x` error code.
    private func VerifyDeclarativeQoiFileOpen(ctx ShellContext) uint64 {
        let mediaPath = "/users/default/work"
        let mediaBuf = [32]uint8{}
        var i int32 = 0
        while i < mediaPath.Length {
            mediaBuf[i] = uint8(mediaPath[i])
            i = i + 1
        }
        if !SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, mediaBuf, 0, mediaPath.Length) {
            return 0xDEAD9238UL
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let luSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpLookupPath,
            SipServiceProtocol.FsFlagRingPath,
            ctx.AllocReqId(),
            1UL,
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(mediaPath.Length),
            out r0,
            out r1,
            out r2,
            out r3
        )
        if luSt != SipServiceProtocol.RpcOk || r0 == 0UL {
            return 0xDEAD9239UL
        }
        let mediaDirIno = uint32(r0)

        var qoiVmo uint64 = 0UL
        var qoiRoGrant uint64 = 0UL
        var mapped uint64 = 0UL
        let roRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(4096UL, out qoiVmo) != 0L || SipAbi.VmoMap(
            0UL,
            qoiVmo,
            PkgScratchBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if qoiVmo != 0UL {
                let _ = SipAbi.CapRevoke(qoiVmo, 1UL)
            }
            return 0xDEAD923AUL
        }
        SipAbi.MemZero(PkgScratchBase, 4096UL)
        SipAbi.WriteU32(PkgScratchBase + 0UL, 0x66696F71U)
        SipAbi.WriteU8(PkgScratchBase + 6UL, 0x01U)
        SipAbi.WriteU8(PkgScratchBase + 7UL, 0x40U)
        SipAbi.WriteU8(PkgScratchBase + 10UL, 0x00U)
        SipAbi.WriteU8(PkgScratchBase + 11UL, 0xF0U)
        SipAbi.WriteU8(PkgScratchBase + 12UL, 0x04U)
        SipAbi.WriteU8(PkgScratchBase + 21UL, 0x01U)
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, qoiVmo, PkgScratchBase, 0UL, 4096UL)

        let fileName = "card.qoi"
        i = 0
        while i < fileName.Length {
            mediaBuf[i] = uint8(fileName[i])
            i = i + 1
        }
        if SipAbi.VmoGrant(qoiVmo, roRights, out qoiRoGrant) != 0L || !SipServiceProtocol.WriteRingPathSlice(
            ctx.FsRingVaddr,
            mediaBuf,
            0,
            fileName.Length
        ) ||
            !SipServiceProtocol.SendHandleBlocking(ctx.FsEp, qoiRoGrant) {
            let _ = SipAbi.CapRevoke(qoiVmo, 1UL)
            return 0xDEAD923BUL
        }
        let wrSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpWriteFile,
            SipServiceProtocol.FsFlagRingPath,
            ctx.AllocReqId(),
            uint64(mediaDirIno),
            22UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(fileName.Length),
            out r0,
            out r1,
            out r2,
            out r3
        )
        let _ = SipAbi.CapRevoke(qoiVmo, 1UL)
        if wrSt != SipServiceProtocol.RpcOk {
            return 0xDEAD923CUL
        }

        let exec = CommandExecutor(ctx, 0UL, 0UL, 0UL, 2000000000UL, 0UL, 0UL)
        let parsedCmd = ParsedCommandLine()
        let tbl = ConsoleTable()
        let cmdStr = "file open /users/default/work/card.qoi"
        let cmdBuf = [64]uint8{}
        i = 0
        while i < cmdStr.Length {
            cmdBuf[i] = uint8(cmdStr[i])
            i = i + 1
        }
        exec.ExecuteLine(cmdBuf, cmdStr.Length, parsedCmd, tbl)
        let openOk = tbl.Kind == ConsoleTable.KindKeyValue && tbl.RowCount >= 6
        SipHeap.Release(tbl)
        SipHeap.Release(parsedCmd)
        SipHeap.Release(exec)

        if SipServiceProtocol.WriteRingPathSlice(ctx.FsRingVaddr, mediaBuf, 0, fileName.Length) {
            let _ = SipServiceProtocol.CallSessionBlocking(
                ctx.FsEp,
                ctx.FsRingVaddr,
                SipServiceProtocol.FsOpUnlink,
                SipServiceProtocol.FsFlagRingPath,
                ctx.AllocReqId(),
                uint64(mediaDirIno),
                0UL,
                0UL,
                0UL,
                SipServiceProtocol.RingPathOffset,
                uint64(fileName.Length),
                out r0,
                out r1,
                out r2,
                out r3
            )
        }
        return if openOk {
            0UL
        } else {
            0xDEAD923DUL
        }
    }

    /// Fetches one `.bpkg` bundle over TLS 1.3 HTTPS from `pkg.basalt.os:443` into <paramref name="dlVmo"/>.
    /// @param ctx Active shell IPC context.
    /// @param netEp Connected NET.IP client endpoint.
    /// @param dlVmo Destination 2 MB VMO handle.
    /// @param pathLit HTTP request path literal (e.g. `"/pkgs/acme.kvstore-1.0.0.bpkg"`).
    /// @param outBytes Receives exact downloaded `.bpkg` byte length.
    /// @returns True on HTTP 200 verified TLS 1.3 transfer.
    private func HttpsFetchBundle(
        ctx ShellContext,
        netEp uint64,
        dlVmo uint64,
        pathLit string,
        out outBytes uint64
    ) bool {
        outBytes = 0UL
        let host = "pkg.basalt.os"
        var i int32 = 0
        while i < host.Length {
            SipAbi.WriteU8(PkgNetRingBase + SipServiceProtocol.RingPathOffset + uint64(i), uint8(host[i]))
            i = i + 1
        }
        i = 0
        while i < pathLit.Length {
            SipAbi.WriteU8(PkgNetRingBase + InputNetworkProtocol.UrlPathRingOffset + uint64(i), uint8(pathLit[i]))
            i = i + 1
        }
        SipAbi.MemoryFence()

        var rwGrant uint64 = 0UL
        let rights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoGrant(dlVmo, rights, out rwGrant) != 0L || !SipServiceProtocol.SendHandleBlocking(netEp, rwGrant) {
            if rwGrant != 0UL {
                let _ = SipAbi.CapRevoke(rwGrant, 1UL)
            }
            return false
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            netEp,
            PkgNetRingBase,
            InputNetworkProtocol.NetOpHttpsGet,
            0U,
            ctx.AllocReqId(),
            0UL,
            443UL | (uint64(host.Length) << 32),
            uint64(pathLit.Length),
            BpkgBufBytes,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if st != SipServiceProtocol.RpcOk || (r2 & 0xFFFFFFFFUL) != 200UL || r0 < BpkgProtocol.HeaderBytes {
            return false
        }
        outBytes = r0
        return true
    }

    /// Invokes `DirOpPkgInstall` on Supervisor with a read-only grant of <paramref name="bpkgVmo"/>.
    /// @param ctx Active shell IPC context.
    /// @param bpkgVmo Root VMO containing the `.bpkg` archive.
    /// @param bpkgBytes Exact `.bpkg` byte length.
    /// @param flags Install flags (`0` or `PkgFlagApproveCapDiff`).
    /// @param outR0 Receives response R0.
    /// @param outR1 Receives response R1.
    /// @param outR2 Receives response R2.
    /// @param outR3 Receives response R3.
    /// @returns RPC status code from Supervisor.
    private func CallPkgInstall(
        ctx ShellContext,
        bpkgVmo uint64,
        bpkgBytes uint64,
        flags uint32,
        out outR0 uint64,
        out outR1 uint64,
        out outR2 uint64,
        out outR3 uint64
    ) int32 {
        outR0 = 0UL
        outR1 = 0UL
        outR2 = 0UL
        outR3 = 0UL
        var roGrant uint64 = 0UL
        let roRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoGrant(bpkgVmo, roRights, out roGrant) != 0L || !SipServiceProtocol.SendHandleBlocking(
            ctx.DirEp,
            roGrant
        ) {
            if roGrant != 0UL {
                let _ = SipAbi.CapRevoke(roGrant, 1UL)
            }
            return SipServiceProtocol.RpcErrIo
        }
        return SipServiceProtocol.CallSessionBlocking(
            ctx.DirEp,
            ctx.DirRingVaddr,
            BpkgProtocol.DirOpPkgInstall,
            flags,
            ctx.AllocReqId(),
            bpkgBytes,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out outR0,
            out outR1,
            out outR2,
            out outR3
        )
    }

    /// Invokes `DirOpPkgRemove` on Supervisor for package <paramref name="pkgId"/>.
    /// @param ctx Active shell IPC context.
    /// @param pkgId Package identifier literal.
    /// @param flags Removal flags (`0` or `PkgFlagPurgeAppData`).
    /// @returns RPC status code from Supervisor.
    private func CallPkgRemove(ctx ShellContext, pkgId string, flags uint32) int32 {
        if !WriteDirRingLiteral(ctx.DirRingVaddr, pkgId) {
            return SipServiceProtocol.RpcErrInvalid
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        return SipServiceProtocol.CallSessionBlocking(
            ctx.DirEp,
            ctx.DirRingVaddr,
            BpkgProtocol.DirOpPkgRemove,
            flags,
            ctx.AllocReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(pkgId.Length),
            out r0,
            out r1,
            out r2,
            out r3
        )
    }

    /// Queries `DirOpListServices` for <paramref name="targetTag"/> and returns its health flag and restart counter.
    /// @param ctx Active shell IPC context.
    /// @param targetTag 8-byte ASCII service tag.
    /// @param outHealthy Receives service healthy flag (0 or 1).
    /// @param outRestarts Receives cumulative service restart count.
    /// @returns True when <paramref name="targetTag"/> is present in the Supervisor service table.
    private func FindServiceStatus(
        ctx ShellContext,
        targetTag uint64,
        out outHealthy uint32,
        out outRestarts uint32
    ) bool {
        outHealthy = 0U
        outRestarts = 0U
        var outVmo uint64 = 0UL
        var outGrant uint64 = 0UL
        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(4096UL, out outVmo) != 0L || SipAbi.VmoGrant(outVmo, rwGrant, out outGrant) != 0L ||
            !SipServiceProtocol
            .SendHandleBlocking(ctx.DirEp, outGrant) {
            if outGrant != 0UL {
                let _ = SipAbi.CapRevoke(outGrant, 1UL)
            }
            if outVmo != 0UL {
                let _ = SipAbi.CapRevoke(outVmo, 1UL)
            }
            return false
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            ctx.DirEp,
            ctx.DirRingVaddr,
            SipServiceProtocol.DirOpListServices,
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
        var found = false
        var mapped uint64 = 0UL
        if st == SipServiceProtocol.RpcOk && SipAbi.VmoMap(
            0UL,
            outVmo,
            PkgScratchBase,
            0UL,
            4096UL,
            SipAbi.ProtRead,
            out mapped
        ) == 0L {
            var i uint64 = 0UL
            while i < r0 && i < 32UL {
                let rec = PkgScratchBase + (i * 32UL)
                if SipAbi.ReadU64(rec + 0x00UL) == targetTag {
                    outRestarts = SipAbi.ReadU32(rec + 0x10UL)
                    outHealthy = SipAbi.ReadU32(rec + 0x18UL)
                    found = true
                    break
                }
                i = i + 1UL
            }
            let _ = SipAbi.VmoUnmap(0UL, outVmo, PkgScratchBase, 0UL, 4096UL)
        }
        let _ = SipAbi.CapRevoke(outVmo, 1UL)
        return found
    }

    /// Restores the saved 32-byte SHA-256 digest of `signature.sig` into directory entry <paramref name="sigEntryOff"/>.
    /// @param sigEntryOff Mapped virtual address of the `signature.sig` directory entry.
    /// @param origSha32 Saved 32-byte original SHA-256 digest.
    private func RestoreSha(sigEntryOff uint64, origSha32[]uint8) void {
        var b int32 = 0
        while b < 32 {
            SipAbi.WriteU8(sigEntryOff + 0x10UL + uint64(b), origSha32[b])
            b = b + 1
        }
        SipAbi.MemoryFence()
    }

    /// Writes an ASCII literal into a SUP.DIR session ring's upper path slot (`+0x840`).
    /// @param ringVaddr Mapped 4 KB directory session ring base address.
    /// @param lit ASCII literal string.
    /// @returns True when written cleanly.
    private func WriteDirRingLiteral(ringVaddr uint64, lit string) bool {
        var i int32 = 0
        while i < lit.Length {
            SipAbi.WriteU8(ringVaddr + SipServiceProtocol.RingPathOffset + uint64(i), uint8(lit[i]))
            i = i + 1
        }
        SipAbi.MemoryFence()
        return true
    }

    /// Closes an ephemeral NET.IP session endpoint and unmaps its 4 KB ring VMO.
    /// @param netEp NET.IP client endpoint handle.
    /// @param netRingVmo NET.IP client ring VMO handle.
    private func CloseNet(netEp uint64, netRingVmo uint64) void {
        let _ = SipAbi.CapRevoke(netEp, 0UL)
        let _ = SipAbi.VmoUnmap(0UL, netRingVmo, PkgNetRingBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(netRingVmo, 1UL)
    }

    /// Closes an ephemeral SVC.KV session endpoint and unmaps its 4 KB ring VMO.
    /// @param kvEp SVC.KV client endpoint handle.
    /// @param kvRingVmo SVC.KV client ring VMO handle.
    private func CloseKv(kvEp uint64, kvRingVmo uint64) void {
        let _ = SipAbi.CapRevoke(kvEp, 0UL)
        let _ = SipAbi.VmoUnmap(0UL, kvRingVmo, PkgKvRingBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(kvRingVmo, 1UL)
    }
}
