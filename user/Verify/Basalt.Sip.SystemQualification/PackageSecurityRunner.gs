package Basalt.Sip.SystemQualification

import Basalt.Sip.Common
import Basalt.Sip.Heap
import Basalt.Sip.Shell

/// End-to-end Ring-3 qualification runner verifying FIPS 204 ML-DSA-87 and RFC 8032 Ed448 KAT, hybrid `.bpkg` v2 (`BSLTSIG2`) tamper/legacy/hijack/rollback/traversal rejections, Tier-3 local-dev packing, live `SVC.KV` activation and crash respawn from BasaltFS v2, capability-diff upgrade gating, publisher key rotation, declarative `file open` QOI resolution, and clean revocation.
public shared class PackageSecurityRunner {
    /// Disjoint 4 KB NET.IP client session ring base.
    private const PkgNetRingBase uint64 = 0x0000008020830000UL

    /// Disjoint 4 KB SVC.KV client session ring base.
    private const PkgKvRingBase uint64 = 0x0000008020840000UL

    /// Disjoint 4 KB scratch window for directory/service listing and QOI file staging.
    private const PkgScratchBase uint64 = 0x0000008020850000UL

    /// Disjoint 4 KB HID.IN client session ring base for Surface SAM input verification.
    private const PkgSamHidRingBase uint64 = 0x0000008020860000UL

    /// Disjoint 8 KB scratch window for foreground `KindApp` shared stdio VMO verification.
    private const PkgAppStdioBase uint64 = 0x0000008020870000UL

    /// Disjoint 2 MB extracted PE32+ executable staging VMO base for `KindApp` CLI packing.
    private const PkgAppExeBase uint64 = 0x0000008022800000UL

    /// 8-byte little-endian ASCII service tag for the optional Surface SAM driver package ("SVC.SAM").
    private const ServiceTagSvcSam uint64 = 0x004D41532E435653UL

    /// `SVC.SAM` RPC opcode injecting simulated SSH v2 RX wire bytes and returning captured TX bytes.
    private const SamOpInjectSimRx uint32 = 2U

    /// `SVC.SAM` RPC opcode loading a raw HID Report Descriptor for a specific Surface HID instance ID.
    private const SamOpLoadSimReportDesc uint32 = 3U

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
        if !BpkgShaAndEd25519.RunSelfTest() || !Ed448.RunSelfTest() {
            return 0xDEAD9201UL
        }
        if !MlDsa87.RunSelfTest() {
            return 0xDEAD9202UL
        }
        let devErr = VerifyLocalDevPackAndTamperRejections(ctx)
        if devErr != 0UL {
            return devErr
        }
        return VerifyDynamicPackageTableScaling(ctx)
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
        let kindAppErr = VerifyKindAppCliExecution(ctx, netEp, dlVmo)
        if kindAppErr != 0UL {
            return kindAppErr
        }
        let samErr = VerifySurfaceSamDriverPackage(ctx, netEp, dlVmo)
        if samErr != 0UL {
            return samErr
        }
        return WifiPackageRunner.VerifyIwlwifiDriverPackage(ctx, netEp, dlVmo)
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
        SipAbi.WriteU32(PkgScratchBase + 0x3CUL, 0x80U)
        SipAbi.WriteU32(PkgScratchBase + 0x80UL, 0x00004550U)
        SipAbi.WriteU16(PkgScratchBase + 0x84UL, 0x8664U)
        SipAbi.WriteU16(PkgScratchBase + 0x86UL, 2U)
        SipAbi.WriteU16(PkgScratchBase + 0x94UL, 240U)
        SipAbi.WriteU16(PkgScratchBase + 0x98UL, 0x020BU)
        SipAbi.WriteU32(PkgScratchBase + 0xA8UL, 0x1000U)
        SipAbi.WriteU64(PkgScratchBase + 0xB0UL, 0x0000000140000000UL)
        SipAbi.WriteU32(PkgScratchBase + 0xD0UL, 0x2000U)
        SipAbi.WriteU32(PkgScratchBase + 0xD4UL, 0x200U)
        SipAbi.WriteU32(PkgScratchBase + 0x190UL, 0x100U)
        SipAbi.WriteU32(PkgScratchBase + 0x194UL, 0x1000U)
        SipAbi.WriteU32(PkgScratchBase + 0x198UL, 0x200U)
        SipAbi.WriteU32(PkgScratchBase + 0x19CUL, 0x200U)
        SipAbi.WriteU32(PkgScratchBase + 0x1ACUL, 0x60000020U)
        SipAbi.WriteU32(PkgScratchBase + 0x1B8UL, 0x10000000U)
        SipAbi.WriteU32(PkgScratchBase + 0x1BCUL, 0x2000U)
        SipAbi.WriteU32(PkgScratchBase + 0x1D4UL, 0xC0000080U)
        SipAbi.WriteU8(PkgScratchBase + 0x200UL, 0xC3U)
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
            1024UL,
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

        let origPathByte = SipAbi.ReadU8(PkgPackOutBase + BpkgProtocol.HeaderBytes + 0x40UL)
        let origPathByte1 = SipAbi.ReadU8(PkgPackOutBase + BpkgProtocol.HeaderBytes + 0x41UL)
        let origPathByte2 = SipAbi.ReadU8(PkgPackOutBase + BpkgProtocol.HeaderBytes + 0x42UL)
        SipAbi.WriteU8(PkgPackOutBase + BpkgProtocol.HeaderBytes + 0x40UL, 46U)
        SipAbi.WriteU8(PkgPackOutBase + BpkgProtocol.HeaderBytes + 0x41UL, 46U)
        SipAbi.WriteU8(PkgPackOutBase + BpkgProtocol.HeaderBytes + 0x42UL, 47U)
        SipAbi.MemoryFence()
        let travSt = CallPkgInstall(ctx, packVmo, packedLen, 0U, out r0, out r1, out r2, out r3)
        SipAbi.WriteU8(PkgPackOutBase + BpkgProtocol.HeaderBytes + 0x40UL, origPathByte)
        SipAbi.WriteU8(PkgPackOutBase + BpkgProtocol.HeaderBytes + 0x41UL, origPathByte1)
        SipAbi.WriteU8(PkgPackOutBase + BpkgProtocol.HeaderBytes + 0x42UL, origPathByte2)
        SipAbi.MemoryFence()
        if travSt != BpkgProtocol.RpcErrPkgBadArchive {
            let _ = SipAbi.VmoUnmap(0UL, packVmo, PkgPackOutBase, 0UL, BpkgBufBytes)
            let _ = SipAbi.CapRevoke(packVmo, 1UL)
            return 0xDEAD9207UL
        }

        let instSt = CallPkgInstall(ctx, packVmo, packedLen, 0U, out r0, out r1, out r2, out r3)
        if instSt != SipServiceProtocol.RpcOk || r0 != uint64(BpkgProtocol.TierLocalDev) {
            let _ = SipAbi.VmoUnmap(0UL, packVmo, PkgPackOutBase, 0UL, BpkgBufBytes)
            let _ = SipAbi.CapRevoke(packVmo, 1UL)
            return 0xDEAD9208UL
        }

        let badOutBuf = [32]uint8{}
        var badExit uint64 = 0UL
        var badLen uint64 = 0UL
        var badFk uint64 = 0UL
        var badFa uint64 = 0UL
        let badPeSt = RunKindAppCheck(
            ctx,
            "local.devtool",
            "",
            "",
            "",
            badOutBuf,
            32,
            out badExit,
            out badLen,
            out badFk,
            out badFa
        )
        SipHeap.Release(badOutBuf)
        if badPeSt == SipServiceProtocol.RpcOk {
            let _ = CallPkgRemove(ctx, "local.devtool", BpkgProtocol.PkgFlagPurgeAppData)
            let _ = SipAbi.VmoUnmap(0UL, packVmo, PkgPackOutBase, 0UL, BpkgBufBytes)
            let _ = SipAbi.CapRevoke(packVmo, 1UL)
            return 0xDEAD920FUL
        }

        if CallPkgRemove(ctx, "local.devtool", BpkgProtocol.PkgFlagPurgeAppData) != SipServiceProtocol.RpcOk {
            let _ = SipAbi.VmoUnmap(0UL, packVmo, PkgPackOutBase, 0UL, BpkgBufBytes)
            let _ = SipAbi.CapRevoke(packVmo, 1UL)
            return 0xDEAD9209UL
        }

        var toctouGrant uint64 = 0UL
        if SipAbi.VmoGrant(packVmo, roGrant, out toctouGrant) != 0L || !SipServiceProtocol.SendHandleBlocking(
            ctx.DirEp,
            toctouGrant
        ) {
            if toctouGrant != 0UL {
                let _ = SipAbi.CapRevoke(toctouGrant, 1UL)
            }
            let _ = SipAbi.VmoUnmap(0UL, packVmo, PkgPackOutBase, 0UL, BpkgBufBytes)
            let _ = SipAbi.CapRevoke(packVmo, 1UL)
            return 0xDEAD920AUL
        }
        let toctouReqId = ctx.AllocReqId()
        let sendSt = SipServiceProtocol.SendRequestAndSignal(
            ctx.DirEp,
            ctx.DirRingVaddr,
            BpkgProtocol.DirOpPkgInstall,
            0U,
            toctouReqId,
            packedLen,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL
        )
        if sendSt != SipServiceProtocol.RpcOk {
            let _ = SipAbi.VmoUnmap(0UL, packVmo, PkgPackOutBase, 0UL, BpkgBufBytes)
            let _ = SipAbi.CapRevoke(packVmo, 1UL)
            return 0xDEAD920BUL
        }
        SipAbi.MemSet(PkgPackOutBase, 0xAAU, packedLen)
        SipAbi.MemoryFence()
        let respStatus = SipServiceProtocol.AwaitResponseBlocking(
            ctx.DirEp,
            ctx.DirRingVaddr,
            toctouReqId,
            out r0,
            out r1,
            out r2,
            out r3
        )
        let _ = SipAbi.VmoUnmap(0UL, packVmo, PkgPackOutBase, 0UL, BpkgBufBytes)
        let _ = SipAbi.CapRevoke(packVmo, 1UL)
        if respStatus == SipServiceProtocol.RpcOk {
            let rmOkSt = CallPkgRemove(ctx, "local.devtool", BpkgProtocol.PkgFlagPurgeAppData)
            if r0 != uint64(BpkgProtocol.TierLocalDev) || rmOkSt != SipServiceProtocol.RpcOk {
                return 0xDEAD920DUL
            }
        } else {
            let rmMissSt = CallPkgRemove(ctx, "local.devtool", BpkgProtocol.PkgFlagPurgeAppData)
            let badArchive = respStatus == BpkgProtocol.RpcErrPkgBadArchive ||
                respStatus == BpkgProtocol.RpcErrPkgBadSignature
            if !badArchive || rmMissSt != SipServiceProtocol.RpcErrNotFound {
                return 0xDEAD920EUL
            }
        }
        return 0UL
    }

    /// Packs, installs, lists (via 16 KB `DirOpPkgList`), and cleanly removes 18 distinct local-dev packages (`local.scale00`..`local.scale17`) to prove SipHeap dynamic package table growth past the legacy 16-package ceiling.
    /// @param ctx Active shell IPC context.
    /// @returns 0 on full pass, or a `0xDEAD929x` diagnostic code.
    private func VerifyDynamicPackageTableScaling(ctx ShellContext) uint64 {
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
            return 0xDEAD9290UL
        }
        SipAbi.MemZero(PkgScratchBase, 4096UL)
        SipAbi.WriteU16(PkgScratchBase + 0x00UL, 0x5A4DU)
        SipAbi.WriteU32(PkgScratchBase + 0x3CUL, 0x80U)
        SipAbi.WriteU32(PkgScratchBase + 0x80UL, 0x00004550U)
        SipAbi.WriteU16(PkgScratchBase + 0x84UL, 0x8664U)
        SipAbi.WriteU16(PkgScratchBase + 0x86UL, 2U)
        SipAbi.WriteU16(PkgScratchBase + 0x94UL, 240U)
        SipAbi.WriteU16(PkgScratchBase + 0x98UL, 0x020BU)
        SipAbi.WriteU32(PkgScratchBase + 0xA8UL, 0x1000U)
        SipAbi.WriteU64(PkgScratchBase + 0xB0UL, 0x0000000140000000UL)
        SipAbi.WriteU32(PkgScratchBase + 0xD0UL, 0x2000U)
        SipAbi.WriteU32(PkgScratchBase + 0xD4UL, 0x200U)
        SipAbi.WriteU32(PkgScratchBase + 0x190UL, 0x100U)
        SipAbi.WriteU32(PkgScratchBase + 0x194UL, 0x1000U)
        SipAbi.WriteU32(PkgScratchBase + 0x198UL, 0x200U)
        SipAbi.WriteU32(PkgScratchBase + 0x19CUL, 0x200U)
        SipAbi.WriteU32(PkgScratchBase + 0x1ACUL, 0x60000020U)
        SipAbi.WriteU32(PkgScratchBase + 0x1B8UL, 0x10000000U)
        SipAbi.WriteU32(PkgScratchBase + 0x1BCUL, 0x2000U)
        SipAbi.WriteU32(PkgScratchBase + 0x1D4UL, 0xC0000080U)
        SipAbi.WriteU8(PkgScratchBase + 0x200UL, 0xC3U)
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, exeVmo, PkgScratchBase, 0UL, 4096UL)

        if SipAbi.VmoCreate(BpkgBufBytes, out packVmo) != 0L {
            let _ = SipAbi.CapRevoke(exeVmo, 1UL)
            return 0xDEAD9291UL
        }

        let roGrant = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        let idBuf = [16]uint8{}
        var installedCount int32 = 0
        var failCode uint64 = 0UL

        var idx int32 = 0
        while idx < 18 {
            FormatScalePkgId(idBuf, idx)
            var exeG uint64 = 0UL
            var outG uint64 = 0UL
            if SipAbi.VmoGrant(exeVmo, roGrant, out exeG) != 0L || SipAbi.VmoGrant(packVmo, rwGrant, out outG) != 0L ||
                !SipServiceProtocol.WriteRingPathSlice(ctx.DirRingVaddr, idBuf, 0, 13) ||
                !SipServiceProtocol.SendHandleBlocking(ctx.DirEp, exeG) || !SipServiceProtocol.SendHandleBlocking(
                ctx.DirEp,
                outG
            ) {
                if exeG != 0UL {
                    let _ = SipAbi.CapRevoke(exeG, 1UL)
                }
                if outG != 0UL {
                    let _ = SipAbi.CapRevoke(outG, 1UL)
                }
                failCode = 0xDEAD9292UL
                break
            }
            var r0 uint64 = 0UL
            var r1 uint64 = 0UL
            var r2 uint64 = 0UL
            var r3 uint64 = 0UL
            let pSt = SipServiceProtocol.CallSessionBlocking(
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
            if pSt != SipServiceProtocol.RpcOk || r0 < BpkgProtocol.SignatureFileBytes {
                failCode = 0xDEAD9293UL
                break
            }
            let instSt = CallPkgInstall(ctx, packVmo, r0, 0U, out r0, out r1, out r2, out r3)
            if instSt != SipServiceProtocol.RpcOk {
                failCode = 0xDEAD9294UL | (uint64(idx) << 32)
                break
            }
            installedCount = idx + 1
            idx = idx + 1
        }

        if failCode == 0UL {
            var listVmo uint64 = 0UL
            var listG uint64 = 0UL
            if SipAbi.VmoCreate(16384UL, out listVmo) != 0L || SipAbi.VmoGrant(listVmo, rwGrant, out listG) != 0L ||
                !SipServiceProtocol
                .SendHandleBlocking(ctx.DirEp, listG) {
                if listG != 0UL {
                    let _ = SipAbi.CapRevoke(listG, 1UL)
                }
                if listVmo != 0UL {
                    let _ = SipAbi.CapRevoke(listVmo, 1UL)
                }
                failCode = 0xDEAD9295UL
            } else {
                var r0 uint64 = 0UL
                var r1 uint64 = 0UL
                var r2 uint64 = 0UL
                var r3 uint64 = 0UL
                let lSt = SipServiceProtocol.CallSessionBlocking(
                    ctx.DirEp,
                    ctx.DirRingVaddr,
                    BpkgProtocol.DirOpPkgList,
                    0U,
                    ctx.AllocReqId(),
                    16384UL,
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
                let _ = SipAbi.CapRevoke(listVmo, 1UL)
                if lSt != SipServiceProtocol.RpcOk || r0 < 18UL {
                    failCode = 0xDEAD9296UL | ((r0 & 0xFFUL) << 32)
                }
            }
        }

        var rm int32 = 0
        while rm < installedCount {
            FormatScalePkgId(idBuf, rm)
            if SipServiceProtocol.WriteRingPathSlice(ctx.DirRingVaddr, idBuf, 0, 13) {
                var r0 uint64 = 0UL
                var r1 uint64 = 0UL
                var r2 uint64 = 0UL
                var r3 uint64 = 0UL
                let _ = SipServiceProtocol.CallSessionBlocking(
                    ctx.DirEp,
                    ctx.DirRingVaddr,
                    BpkgProtocol.DirOpPkgRemove,
                    BpkgProtocol.PkgFlagPurgeAppData,
                    ctx.AllocReqId(),
                    0UL,
                    0UL,
                    0UL,
                    0UL,
                    SipServiceProtocol.RingPathOffset,
                    13UL,
                    out r0,
                    out r1,
                    out r2,
                    out r3
                )
            }
            rm = rm + 1
        }

        SipHeap.Release(idBuf)
        let _ = SipAbi.CapRevoke(packVmo, 1UL)
        let _ = SipAbi.CapRevoke(exeVmo, 1UL)
        return failCode
    }

    /// Formats the 13-byte ASCII package ID `local.scaleNN` into <paramref name="dst"/> for scaling index <paramref name="idx"/>.
    /// @param dst Destination byte array (length >= 13).
    /// @param idx Scaling test index (0..99).
    private func FormatScalePkgId(dst[]uint8, idx int32) void {
        let prefix = "local.scale"
        var i int32 = 0
        while i < prefix.Length {
            dst[i] = uint8(prefix[i])
            i = i + 1
        }
        dst[11] = uint8(48 + (idx / 10))
        dst[12] = uint8(48 + (idx % 10))
    }

    /// Verifies that tampering 1 bit in payload bytes, legacy BSLTSIG1 downgrade, Ed448 signature, or ML-DSA-87 signature (even with recomputed file SHAKE256) is rejected.
    /// @param ctx Active shell IPC context.
    /// @param dlVmo Mapped RW `.bpkg` archive VMO at <see cref="PkgDlBufBase"/>.
    /// @param bpkgBytes Exact `.bpkg` archive byte length.
    /// @returns 0 when all tamper and downgrade tests are rejected and bytes restored, or a `0xDEAD921x` error code.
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

        let origSigHash = [32]uint8{}
        let tmpHash = [32]uint8{}
        var b int32 = 0
        while b < 32 {
            origSigHash[b] = SipAbi.ReadU8(sigEntryOff + 0x10UL + uint64(b))
            b = b + 1
        }

        SipAbi.WriteU64(PkgDlBufBase + sigDataOff, 0x31474953544C5342UL)
        Shake256AndCrypto.Shake256MappedOnce(PkgDlBufBase + sigDataOff, BpkgProtocol.SignatureFileBytes, tmpHash, 0, 32)
        b = 0
        while b < 32 {
            SipAbi.WriteU8(sigEntryOff + 0x10UL + uint64(b), tmpHash[b])
            b = b + 1
        }
        SipAbi.MemoryFence()
        let legacySt = CallPkgInstall(ctx, dlVmo, bpkgBytes, 0U, out r0, out r1, out r2, out r3)
        SipAbi.WriteU64(PkgDlBufBase + sigDataOff, BpkgProtocol.SignatureMagic)
        if legacySt != BpkgProtocol.RpcErrPkgBadSignature {
            RestoreSha(sigEntryOff, origSigHash)
            SipHeap.Release(tmpHash)
            SipHeap.Release(origSigHash)
            return 0xDEAD9217UL
        }

        let edPos = PkgDlBufBase + sigDataOff + BpkgProtocol.SigOffPkgEdSig
        let origEd = SipAbi.ReadU8(edPos)
        SipAbi.WriteU8(edPos, origEd ^ 1U)
        Shake256AndCrypto.Shake256MappedOnce(PkgDlBufBase + sigDataOff, BpkgProtocol.SignatureFileBytes, tmpHash, 0, 32)
        b = 0
        while b < 32 {
            SipAbi.WriteU8(sigEntryOff + 0x10UL + uint64(b), tmpHash[b])
            b = b + 1
        }
        SipAbi.MemoryFence()
        let edSt = CallPkgInstall(ctx, dlVmo, bpkgBytes, 0U, out r0, out r1, out r2, out r3)
        SipAbi.WriteU8(edPos, origEd)
        if edSt != BpkgProtocol.RpcErrPkgBadSignature {
            RestoreSha(sigEntryOff, origSigHash)
            SipHeap.Release(tmpHash)
            SipHeap.Release(origSigHash)
            return 0xDEAD9215UL
        }

        let mlPos = PkgDlBufBase + sigDataOff + BpkgProtocol.SigOffPkgMlDsaSig
        let origMl = SipAbi.ReadU8(mlPos)
        SipAbi.WriteU8(mlPos, origMl ^ 1U)
        Shake256AndCrypto.Shake256MappedOnce(PkgDlBufBase + sigDataOff, BpkgProtocol.SignatureFileBytes, tmpHash, 0, 32)
        b = 0
        while b < 32 {
            SipAbi.WriteU8(sigEntryOff + 0x10UL + uint64(b), tmpHash[b])
            b = b + 1
        }
        SipAbi.MemoryFence()
        let mlSt = CallPkgInstall(ctx, dlVmo, bpkgBytes, 0U, out r0, out r1, out r2, out r3)
        SipAbi.WriteU8(mlPos, origMl)
        RestoreSha(sigEntryOff, origSigHash)
        SipHeap.Release(tmpHash)
        SipHeap.Release(origSigHash)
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

    /// Fetches, installs, and exercises the Tier-1 `basalt.surface-sam` (`SVC.SAM`) package over SSH v2 simulation (CRC NAK, ACK, keyboard and mouse HID reports delivered to `HID.IN`) and verifies clean removal.
    /// @param ctx Active shell IPC context.
    /// @param netEp Connected NET.IP client endpoint.
    /// @param dlVmo Reusable 2 MB download VMO mapped RW at <see cref="PkgDlBufBase"/>.
    /// @returns 0 on full pass, or a `0xDEAD925x` diagnostic error code.
    private func VerifySurfaceSamDriverPackage(ctx ShellContext, netEp uint64, dlVmo uint64) uint64 {
        var bpkgBytes uint64 = 0UL
        if !HttpsFetchBundle(ctx, netEp, dlVmo, "/pkgs/basalt.surface-sam-1.0.0.bpkg", out bpkgBytes) {
            return 0xDEAD9250UL
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let expectedCaps = uint64(BpkgProtocol.CapPciComms | BpkgProtocol.CapUsbHid | BpkgProtocol.CapStorageApp)
        let instSt = CallPkgInstall(ctx, dlVmo, bpkgBytes, 0U, out r0, out r1, out r2, out r3)
        if instSt != SipServiceProtocol.RpcOk ||
            r0 != uint64(BpkgProtocol.TierOfficialRelease) ||
            r1 != uint64(BpkgProtocol.KindService) ||
            r2 != ServiceTagSvcSam ||
            r3 != expectedCaps {
            let _ = CallPkgRemove(ctx, "basalt.surface-sam", BpkgProtocol.PkgFlagPurgeAppData)
            return 0xDEAD9251UL
        }

        var samEp uint64 = 0UL
        var samRingVmo uint64 = 0UL
        if !ShellServiceConnector.ConnectService(
            ctx.DirEp,
            ctx.DirRingVaddr,
            ServiceTagSvcSam,
            PkgKvRingBase,
            ctx.AllocReqId(),
            out samEp,
            out samRingVmo
        ) {
            let _ = CallPkgRemove(ctx, "basalt.surface-sam", BpkgProtocol.PkgFlagPurgeAppData)
            return 0xDEAD9252UL
        }

        var hidEp uint64 = 0UL
        var hidRingVmo uint64 = 0UL
        if !ShellServiceConnector.ConnectService(
            ctx.DirEp,
            ctx.DirRingVaddr,
            InputNetworkProtocol.ServiceTagHidIn,
            PkgSamHidRingBase,
            ctx.AllocReqId(),
            out hidEp,
            out hidRingVmo
        ) {
            CloseKv(samEp, samRingVmo)
            let _ = CallPkgRemove(ctx, "basalt.surface-sam", BpkgProtocol.PkgFlagPurgeAppData)
            return 0xDEAD9253UL
        }

        var drain int32 = 0
        while drain < 16 {
            let drSt = SipServiceProtocol.CallSessionBlocking(
                hidEp,
                PkgSamHidRingBase,
                InputNetworkProtocol.HidOpAwaitEvents,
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
            if drSt != SipServiceProtocol.RpcOk || (r0 & 0xFFFFFFFFUL) == 0UL {
                break
            }
            drain = drain + 1
        }

        if SipServiceProtocol.CallSessionBlocking(
            hidEp,
            PkgSamHidRingBase,
            InputNetworkProtocol.HidOpQueryStatus,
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
        ) != SipServiceProtocol
            .RpcOk {
            CloseSamAndHid(samEp, samRingVmo, hidEp, hidRingVmo)
            let _ = CallPkgRemove(ctx, "basalt.surface-sam", BpkgProtocol.PkgFlagPurgeAppData)
            return 0xDEAD9254UL
        }
        let baseX = r1 & 0xFFFFFFFFUL
        let baseY = r1 >> 32
        let baseKeys = r2 & 0xFFFFFFFFUL
        let baseMoves = r2 >> 32
        let baseBtns = r3 & 0xFFFFFFFFUL

        let kbdDesc = [40]uint8{}
        kbdDesc[0] = 0x05U
        kbdDesc[1] = 0x01U
        kbdDesc[2] = 0x09U
        kbdDesc[3] = 0x06U
        kbdDesc[4] = 0xA1U
        kbdDesc[5] = 0x01U
        kbdDesc[6] = 0x85U
        kbdDesc[7] = 0x01U
        kbdDesc[8] = 0x05U
        kbdDesc[9] = 0x07U
        kbdDesc[10] = 0x19U
        kbdDesc[11] = 0xE0U
        kbdDesc[12] = 0x29U
        kbdDesc[13] = 0xE7U
        kbdDesc[14] = 0x75U
        kbdDesc[15] = 0x01U
        kbdDesc[16] = 0x95U
        kbdDesc[17] = 0x08U
        kbdDesc[18] = 0x81U
        kbdDesc[19] = 0x02U
        kbdDesc[20] = 0x75U
        kbdDesc[21] = 0x08U
        kbdDesc[22] = 0x95U
        kbdDesc[23] = 0x01U
        kbdDesc[24] = 0x81U
        kbdDesc[25] = 0x01U
        kbdDesc[26] = 0x19U
        kbdDesc[27] = 0x00U
        kbdDesc[28] = 0x29U
        kbdDesc[29] = 0x65U
        kbdDesc[30] = 0x75U
        kbdDesc[31] = 0x08U
        kbdDesc[32] = 0x95U
        kbdDesc[33] = 0x06U
        kbdDesc[34] = 0x81U
        kbdDesc[35] = 0x00U
        kbdDesc[36] = 0xC0U

        if !LoadSamSimReportDesc(ctx, samEp, 1UL, kbdDesc, 37) {
            CloseSamAndHid(samEp, samRingVmo, hidEp, hidRingVmo)
            let _ = CallPkgRemove(ctx, "basalt.surface-sam", BpkgProtocol.PkgFlagPurgeAppData)
            return 0xDEAD9255UL
        }

        let mouseDesc = [56]uint8{}
        mouseDesc[0] = 0x05U
        mouseDesc[1] = 0x01U
        mouseDesc[2] = 0x09U
        mouseDesc[3] = 0x02U
        mouseDesc[4] = 0xA1U
        mouseDesc[5] = 0x01U
        mouseDesc[6] = 0x85U
        mouseDesc[7] = 0x02U
        mouseDesc[8] = 0x09U
        mouseDesc[9] = 0x01U
        mouseDesc[10] = 0xA1U
        mouseDesc[11] = 0x00U
        mouseDesc[12] = 0x05U
        mouseDesc[13] = 0x09U
        mouseDesc[14] = 0x19U
        mouseDesc[15] = 0x01U
        mouseDesc[16] = 0x29U
        mouseDesc[17] = 0x03U
        mouseDesc[18] = 0x15U
        mouseDesc[19] = 0x00U
        mouseDesc[20] = 0x25U
        mouseDesc[21] = 0x01U
        mouseDesc[22] = 0x95U
        mouseDesc[23] = 0x03U
        mouseDesc[24] = 0x75U
        mouseDesc[25] = 0x01U
        mouseDesc[26] = 0x81U
        mouseDesc[27] = 0x02U
        mouseDesc[28] = 0x95U
        mouseDesc[29] = 0x01U
        mouseDesc[30] = 0x75U
        mouseDesc[31] = 0x05U
        mouseDesc[32] = 0x81U
        mouseDesc[33] = 0x01U
        mouseDesc[34] = 0x05U
        mouseDesc[35] = 0x01U
        mouseDesc[36] = 0x09U
        mouseDesc[37] = 0x30U
        mouseDesc[38] = 0x09U
        mouseDesc[39] = 0x31U
        mouseDesc[40] = 0x15U
        mouseDesc[41] = 0x81U
        mouseDesc[42] = 0x25U
        mouseDesc[43] = 0x7FU
        mouseDesc[44] = 0x75U
        mouseDesc[45] = 0x08U
        mouseDesc[46] = 0x95U
        mouseDesc[47] = 0x02U
        mouseDesc[48] = 0x81U
        mouseDesc[49] = 0x06U
        mouseDesc[50] = 0xC0U
        mouseDesc[51] = 0xC0U

        if !LoadSamSimReportDesc(ctx, samEp, 3UL, mouseDesc, 52) {
            CloseSamAndHid(samEp, samRingVmo, hidEp, hidRingVmo)
            let _ = CallPkgRemove(ctx, "basalt.surface-sam", BpkgProtocol.PkgFlagPurgeAppData)
            return 0xDEAD9256UL
        }

        let report = [16]uint8{}
        let wire = [64]uint8{}
        report[0] = 0x01U
        report[1] = 0x02U
        report[2] = 0x00U
        report[3] = 0x16U
        var k int32 = 4
        while k < 9 {
            report[k] = 0U
            k = k + 1
        }
        let kbdFrameLen = BuildSshHidEventFrame(0x2AU, 1U, report, 9, wire)

        wire[18] = wire[18] ^ 0x01U
        var txType uint8 = 0U
        var txSeq uint8 = 0U
        if !InjectSamSimFrame(ctx, samEp, wire, kbdFrameLen, out txType, out txSeq) ||
            txType != 0x04U ||
            txSeq != 0x00U {
            CloseSamAndHid(samEp, samRingVmo, hidEp, hidRingVmo)
            let _ = CallPkgRemove(ctx, "basalt.surface-sam", BpkgProtocol.PkgFlagPurgeAppData)
            return 0xDEAD9257UL
        }

        wire[18] = wire[18] ^ 0x01U
        if !InjectSamSimFrame(ctx, samEp, wire, kbdFrameLen, out txType, out txSeq) ||
            txType != 0x40U ||
            txSeq != 0x2AU {
            CloseSamAndHid(samEp, samRingVmo, hidEp, hidRingVmo)
            let _ = CallPkgRemove(ctx, "basalt.surface-sam", BpkgProtocol.PkgFlagPurgeAppData)
            return 0xDEAD9258UL
        }

        report[1] = 0x00U
        report[3] = 0x00U
        let kbdUpLen = BuildSshHidEventFrame(0x2BU, 1U, report, 9, wire)
        if !InjectSamSimFrame(ctx, samEp, wire, kbdUpLen, out txType, out txSeq) || txType != 0x40U || txSeq != 0x2BU {
            CloseSamAndHid(samEp, samRingVmo, hidEp, hidRingVmo)
            let _ = CallPkgRemove(ctx, "basalt.surface-sam", BpkgProtocol.PkgFlagPurgeAppData)
            return 0xDEAD9259UL
        }

        report[0] = 0x02U
        report[1] = 0x01U
        report[2] = 0x14U
        report[3] = 0xF6U
        let mouseDownLen = BuildSshHidEventFrame(0x2CU, 3U, report, 4, wire)
        if !InjectSamSimFrame(ctx, samEp, wire, mouseDownLen, out txType, out txSeq) ||
            txType != 0x40U ||
            txSeq != 0x2CU {
            CloseSamAndHid(samEp, samRingVmo, hidEp, hidRingVmo)
            let _ = CallPkgRemove(ctx, "basalt.surface-sam", BpkgProtocol.PkgFlagPurgeAppData)
            return 0xDEAD925AUL
        }

        report[1] = 0x00U
        report[2] = 0x00U
        report[3] = 0x00U
        let mouseUpLen = BuildSshHidEventFrame(0x2DU, 3U, report, 4, wire)
        if !InjectSamSimFrame(ctx, samEp, wire, mouseUpLen, out txType, out txSeq) ||
            txType != 0x40U ||
            txSeq != 0x2DU {
            CloseSamAndHid(samEp, samRingVmo, hidEp, hidRingVmo)
            let _ = CallPkgRemove(ctx, "basalt.surface-sam", BpkgProtocol.PkgFlagPurgeAppData)
            return 0xDEAD925BUL
        }

        let evSt = SipServiceProtocol.CallSessionBlocking(
            hidEp,
            PkgSamHidRingBase,
            InputNetworkProtocol.HidOpAwaitEvents,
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
        let expectedKey = (uint64(InputNetworkProtocol.ModShift) << 16) | 0x53UL
        if evSt != SipServiceProtocol.RpcOk || (r0 & 0xFFFFFFFFUL) != expectedKey {
            CloseSamAndHid(samEp, samRingVmo, hidEp, hidRingVmo)
            let _ = CallPkgRemove(ctx, "basalt.surface-sam", BpkgProtocol.PkgFlagPurgeAppData)
            return 0xDEAD925CUL
        }

        let qsSt = SipServiceProtocol.CallSessionBlocking(
            hidEp,
            PkgSamHidRingBase,
            InputNetworkProtocol.HidOpQueryStatus,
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
        let newX = r1 & 0xFFFFFFFFUL
        let newY = r1 >> 32
        let newKeys = r2 & 0xFFFFFFFFUL
        let newMoves = r2 >> 32
        let newBtns = r3 & 0xFFFFFFFFUL
        CloseSamAndHid(samEp, samRingVmo, hidEp, hidRingVmo)

        let rmSam = CallPkgRemove(ctx, "basalt.surface-sam", BpkgProtocol.PkgFlagPurgeAppData)
        if qsSt != SipServiceProtocol.RpcOk ||
            newKeys != (baseKeys + 1UL) ||
            newMoves != (baseMoves + 1UL) ||
            newBtns != (baseBtns + 1UL) ||
            (newX == baseX && newY == baseY) {
            return 0xDEAD925DUL
        }
        if rmSam != SipServiceProtocol.RpcOk {
            return 0xDEAD925EUL
        }
        var dummyHealthy uint32 = 0U
        var dummyRestarts uint32 = 0U
        if FindServiceStatus(ctx, ServiceTagSvcSam, out dummyHealthy, out dummyRestarts) {
            return 0xDEAD925FUL
        }
        return 0UL
    }

    /// Loads one raw HID Report Descriptor into `SVC.SAM` via `SamOpLoadSimReportDesc`.
    /// @param ctx Active shell IPC context.
    /// @param samEp Connected `SVC.SAM` client endpoint handle.
    /// @param iid Target Surface HID instance identifier.
    /// @param desc Raw USB HID Report Descriptor bytes.
    /// @param descLen Byte length of <paramref name="desc"/>.
    /// @returns True when `SVC.SAM` parsed and stored the descriptor cleanly.
    private func LoadSamSimReportDesc(ctx ShellContext, samEp uint64, iid uint64, desc[]uint8, descLen int32) bool {
        var i int32 = 0
        while i < descLen {
            SipAbi.WriteU8(PkgKvRingBase + SipServiceProtocol.RingPathOffset + uint64(i), desc[i])
            i = i + 1
        }
        SipAbi.MemoryFence()
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        return SipServiceProtocol.CallSessionBlocking(
            samEp,
            PkgKvRingBase,
            SamOpLoadSimReportDesc,
            0U,
            ctx.AllocReqId(),
            uint64(descLen),
            iid,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        ) == SipServiceProtocol.RpcOk
    }

    /// Sends one simulated SSH v2 RX wire frame to `SVC.SAM` and validates the 10-byte ACK/NAK response framing.
    /// @param ctx Active shell IPC context.
    /// @param samEp Connected `SVC.SAM` client endpoint handle.
    /// @param frame Wire-encoded SSH v2 frame bytes.
    /// @param frameLen Byte length of <paramref name="frame"/>.
    /// @param outTxType Receives the captured SSH control frame type (`0x40` ACK or `0x04` NAK).
    /// @param outTxSeq Receives the captured SSH control frame sequence number.
    /// @returns True when a valid 10-byte `AA 55 ... FF FF` control frame was returned.
    private func InjectSamSimFrame(
        ctx ShellContext,
        samEp uint64,
        frame[]uint8,
        frameLen int32,
        out outTxType uint8,
        out outTxSeq uint8
    ) bool {
        outTxType = 0U
        outTxSeq = 0U
        var i int32 = 0
        while i < frameLen {
            SipAbi.WriteU8(PkgKvRingBase + SipServiceProtocol.RingPathOffset + uint64(i), frame[i])
            i = i + 1
        }
        SipAbi.MemoryFence()
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        if SipServiceProtocol.CallSessionBlocking(
            samEp,
            PkgKvRingBase,
            SamOpInjectSimRx,
            0U,
            ctx.AllocReqId(),
            uint64(frameLen),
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
            r0 != 10UL {
            return false
        }
        let b0 = SipAbi.ReadU8(PkgKvRingBase + SipServiceProtocol.RingPathOffset + 0UL)
        let b1 = SipAbi.ReadU8(PkgKvRingBase + SipServiceProtocol.RingPathOffset + 1UL)
        let b8 = SipAbi.ReadU8(PkgKvRingBase + SipServiceProtocol.RingPathOffset + 8UL)
        let b9 = SipAbi.ReadU8(PkgKvRingBase + SipServiceProtocol.RingPathOffset + 9UL)
        if b0 != 0xAAU || b1 != 0x55U || b8 != 0xFFU || b9 != 0xFFU {
            return false
        }
        outTxType = SipAbi.ReadU8(PkgKvRingBase + SipServiceProtocol.RingPathOffset + 2UL)
        outTxSeq = SipAbi.ReadU8(PkgKvRingBase + SipServiceProtocol.RingPathOffset + 5UL)
        return true
    }

    /// Encodes one sequenced SSH v2 `DATA_SEQ` Surface HID input-report event frame (`TC=0x15, TID=0x02, CID=0x00, RQID=0x0015`).
    /// @param seq SSH sequence number (`0..255`).
    /// @param iid Surface HID instance identifier.
    /// @param report Raw HID input report bytes.
    /// @param reportLen Byte length of <paramref name="report"/>.
    /// @param dst Output wire frame buffer.
    /// @returns Exact encoded wire byte length.
    private func BuildSshHidEventFrame(seq uint8, iid uint8, report[]uint8, reportLen int32, dst[]uint8) int32 {
        let payLen = 8 + reportLen
        dst[0] = 0xAAU
        dst[1] = 0x55U
        dst[2] = 0x80U
        dst[3] = uint8(payLen & 0xFF)
        dst[4] = uint8((payLen >> 8) & 0xFF)
        dst[5] = seq
        let hdrCrc = ComputeSshCrc16(dst, 2, 4)
        dst[6] = uint8(hdrCrc & 0xFFU)
        dst[7] = uint8((hdrCrc >> 8) & 0xFFU)

        dst[8] = 0x80U
        dst[9] = 0x15U
        dst[10] = 0x00U
        dst[11] = 0x02U
        dst[12] = iid
        dst[13] = 0x15U
        dst[14] = 0x00U
        dst[15] = 0x00U
        var i int32 = 0
        while i < reportLen {
            dst[16 + i] = report[i]
            i = i + 1
        }
        let payCrc = ComputeSshCrc16(dst, 8, payLen)
        dst[8 + payLen] = uint8(payCrc & 0xFFU)
        dst[9 + payLen] = uint8((payCrc >> 8) & 0xFFU)
        return 10 + payLen
    }

    /// Computes CRC-16/CCITT-FALSE (`0xFFFF` initial value, `0x1021` polynomial) over a byte slice.
    /// @param buf Source byte array.
    /// @param off Starting byte offset.
    /// @param len Byte length.
    /// @returns Computed 16-bit CRC value.
    private func ComputeSshCrc16(buf[]uint8, off int32, len int32) uint16 {
        var crc uint32 = 0xFFFFU
        var i int32 = 0
        while i < len {
            crc = crc ^ (uint32(buf[off + i]) << 8)
            var b int32 = 0
            while b < 8 {
                if (crc & 0x8000U) != 0U {
                    crc = ((crc << 1) ^ 0x1021U) & 0xFFFFU
                } else {
                    crc = (crc << 1) & 0xFFFFU
                }
                b = b + 1
            }
            i = i + 1
        }
        return uint16(crc)
    }

    /// Closes both the `SVC.SAM` and `HID.IN` test sessions and unmaps their 4 KB ring VMOs.
    /// @param samEp `SVC.SAM` client endpoint handle.
    /// @param samRingVmo `SVC.SAM` client ring VMO handle.
    /// @param hidEp `HID.IN` client endpoint handle.
    /// @param hidRingVmo `HID.IN` client ring VMO handle.
    private func CloseSamAndHid(samEp uint64, samRingVmo uint64, hidEp uint64, hidRingVmo uint64) void {
        CloseKv(samEp, samRingVmo)
        let _ = SipAbi.CapRevoke(hidEp, 0UL)
        let _ = SipAbi.VmoUnmap(0UL, hidRingVmo, PkgSamHidRingBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(hidRingVmo, 1UL)
    }

    /// Fetches one `.bpkg` bundle over TLS 1.3 HTTPS from `pkg.basalt.os:443` into <paramref name="dlVmo"/>.
    /// @param ctx Active shell IPC context.
    /// @param netEp Connected NET.IP client endpoint.
    /// @param dlVmo Destination 2 MB VMO handle.
    /// @param pathLit HTTP request path literal (e.g. `"/pkgs/acme.kvstore-1.0.0.bpkg"`).
    /// @param outBytes Receives exact downloaded `.bpkg` byte length.
    /// @returns True on HTTP 200 verified TLS 1.3 transfer.
    public func HttpsFetchBundle(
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
        WriteDefaultTestCaPin(PkgNetRingBase + InputNetworkProtocol.PinnedKeyRingOffset)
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
            InputNetworkProtocol.NetFlagPinnedRootKey,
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
    public func CallPkgInstall(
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
    public func CallPkgRemove(ctx ShellContext, pkgId string, flags uint32) int32 {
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
    public func FindServiceStatus(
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

    /// Packs the dual-architecture `KVSTORE.EXE` binary as a `KindApp` (`local.kvcli`) and verifies foreground `pkg run` argv/stdout piping, scoped `/apps/<id>/data` persistence, capability filtering, hardware fault containment, console execution, and clean revocation.
    /// @param ctx Active shell IPC context.
    /// @param netEp Connected NET.IP client endpoint.
    /// @param dlVmo Reusable 2 MB download VMO mapped RW at <see cref="PkgDlBufBase"/>.
    /// @returns 0 on full pass, or a `0xDEAD927x` diagnostic error code.
    private func VerifyKindAppCliExecution(ctx ShellContext, netEp uint64, dlVmo uint64) uint64 {
        var bpkgBytes uint64 = 0UL
        if !HttpsFetchBundle(ctx, netEp, dlVmo, "/pkgs/acme.kvstore-1.0.0.bpkg", out bpkgBytes) {
            return 0xDEAD9270UL
        }

        let parsed = BpkgParsedManifest()
        let valSt = BpkgArchiveAndManifest.ValidateArchiveAndManifest(PkgDlBufBase, bpkgBytes, parsed)
        if valSt != SipServiceProtocol.RpcOk {
            SipHeap.Release(parsed)
            return 0xDEAD9271UL
        }

        var installed = false
        let x64Idx = if parsed.EntryX64Len > 0 {
            BpkgArchiveAndManifest.FindEntryByPath(PkgDlBufBase, parsed.FileCount, parsed.EntryX64, parsed.EntryX64Len)
        } else {
            -1
        }
        let armIdx = if parsed.EntryArm64Len > 0 {
            BpkgArchiveAndManifest.FindEntryByPath(
                PkgDlBufBase,
                parsed.FileCount,
                parsed.EntryArm64,
                parsed.EntryArm64Len
            )
        } else {
            -1
        }
        SipHeap.Release(parsed)

        if x64Idx >= 0 {
            installed = PackAndInstallKindAppEntry(ctx, x64Idx)
        }
        if !installed && armIdx >= 0 {
            installed = PackAndInstallKindAppEntry(ctx, armIdx)
        }
        if !installed {
            return 0xDEAD9272UL
        }

        var exitCode uint64 = 0UL
        var outLen uint64 = 0UL
        var faultKind uint64 = 0UL
        var faultAddr uint64 = 0UL
        let outBuf = [64]uint8{}

        let echoSt = RunKindAppCheck(
            ctx,
            "local.kvcli",
            "echo",
            "hello",
            "basalt",
            outBuf,
            64,
            out exitCode,
            out outLen,
            out faultKind,
            out faultAddr
        )
        let echoMatch = TextBuf.EqualsIgnoreCase(outBuf, 0, 12, "hello basalt")
        if echoSt != SipServiceProtocol.RpcOk || exitCode != 0UL || faultKind != 0UL || outLen != 13UL || !echoMatch {
            SipHeap.Release(outBuf)
            let _ = CallPkgRemove(ctx, "local.kvcli", BpkgProtocol.PkgFlagPurgeAppData)
            return 0xDEAD9273UL
        }

        let storeSt = RunKindAppCheck(
            ctx,
            "local.kvcli",
            "store",
            "greeting",
            "persisted-ok",
            outBuf,
            64,
            out exitCode,
            out outLen,
            out faultKind,
            out faultAddr
        )
        let storeMatch = TextBuf.EqualsIgnoreCase(outBuf, 0, 6, "stored")
        if storeSt != SipServiceProtocol.RpcOk || exitCode != 0UL || faultKind != 0UL || outLen != 7UL || !storeMatch {
            SipHeap.Release(outBuf)
            let _ = CallPkgRemove(ctx, "local.kvcli", BpkgProtocol.PkgFlagPurgeAppData)
            return 0xDEAD9274UL
        }

        let loadSt = RunKindAppCheck(
            ctx,
            "local.kvcli",
            "load",
            "greeting",
            "",
            outBuf,
            64,
            out exitCode,
            out outLen,
            out faultKind,
            out faultAddr
        )
        let loadMatch = TextBuf.EqualsIgnoreCase(outBuf, 0, 12, "persisted-ok")
        if loadSt != SipServiceProtocol.RpcOk || exitCode != 0UL || faultKind != 0UL || outLen != 13UL || !loadMatch {
            SipHeap.Release(outBuf)
            let _ = CallPkgRemove(ctx, "local.kvcli", BpkgProtocol.PkgFlagPurgeAppData)
            return 0xDEAD9275UL
        }

        let netSt = RunKindAppCheck(
            ctx,
            "local.kvcli",
            "check-net",
            "",
            "",
            outBuf,
            64,
            out exitCode,
            out outLen,
            out faultKind,
            out faultAddr
        )
        let netMatch = TextBuf.EqualsIgnoreCase(outBuf, 0, 6, "denied")
        if netSt != SipServiceProtocol.RpcOk || exitCode != 3UL || faultKind != 0UL || outLen != 7UL || !netMatch {
            SipHeap.Release(outBuf)
            let _ = CallPkgRemove(ctx, "local.kvcli", BpkgProtocol.PkgFlagPurgeAppData)
            return 0xDEAD9276UL
        }

        let faultSt = RunKindAppCheck(
            ctx,
            "local.kvcli",
            "fault",
            "",
            "",
            outBuf,
            64,
            out exitCode,
            out outLen,
            out faultKind,
            out faultAddr
        )
        if faultSt != SipServiceProtocol.RpcOk || faultKind == 0UL {
            SipHeap.Release(outBuf)
            let _ = CallPkgRemove(ctx, "local.kvcli", BpkgProtocol.PkgFlagPurgeAppData)
            return 0xDEAD9277UL
        }

        let loadAfterSt = RunKindAppCheck(
            ctx,
            "local.kvcli",
            "load",
            "greeting",
            "",
            outBuf,
            64,
            out exitCode,
            out outLen,
            out faultKind,
            out faultAddr
        )
        let afterMatch = TextBuf.EqualsIgnoreCase(outBuf, 0, 12, "persisted-ok")
        if loadAfterSt != SipServiceProtocol.RpcOk ||
            exitCode != 0UL ||
            faultKind != 0UL ||
            outLen != 13UL ||
            !afterMatch {
            SipHeap.Release(outBuf)
            let _ = CallPkgRemove(ctx, "local.kvcli", BpkgProtocol.PkgFlagPurgeAppData)
            return 0xDEAD9278UL
        }

        let advSupSt = RunKindAppCheck(
            ctx,
            "local.kvcli",
            "adv-sup",
            "",
            "",
            outBuf,
            64,
            out exitCode,
            out outLen,
            out faultKind,
            out faultAddr
        )
        let advSupMatch = TextBuf.EqualsIgnoreCase(outBuf, 0, 10, "adv-sup-ok")
        if advSupSt != SipServiceProtocol.RpcOk ||
            exitCode != 0UL ||
            faultKind != 0UL ||
            outLen != 11UL ||
            !advSupMatch {
            SipHeap.Release(outBuf)
            let _ = CallPkgRemove(ctx, "local.kvcli", BpkgProtocol.PkgFlagPurgeAppData)
            return 0xDEAD927BUL
        }

        let advStdioSt = RunKindAppCheck(
            ctx,
            "local.kvcli",
            "adv-stdio",
            "",
            "",
            outBuf,
            64,
            out exitCode,
            out outLen,
            out faultKind,
            out faultAddr
        )
        if advStdioSt != SipServiceProtocol.RpcOk ||
            exitCode != 0UL ||
            faultKind != 0UL ||
            outLen != uint64(KindAppStdio.StdoutMaxBytes) {
            SipHeap.Release(outBuf)
            let _ = CallPkgRemove(ctx, "local.kvcli", BpkgProtocol.PkgFlagPurgeAppData)
            return 0xDEAD927CUL
        }

        let exec = CommandExecutor(ctx, 0UL, 0UL, 0UL, 2000000000UL, 0UL, 0UL)
        let parsedCmd = ParsedCommandLine()
        let tbl = ConsoleTable()
        let cmdStr = "pkg run local.kvcli echo console-ok"
        let cmdBuf = [64]uint8{}
        var ci int32 = 0
        while ci < cmdStr.Length {
            cmdBuf[ci] = uint8(cmdStr[ci])
            ci = ci + 1
        }
        exec.ExecuteLine(cmdBuf, cmdStr.Length, parsedCmd, tbl)
        let cliMatch = TextBuf.EqualsIgnoreCase(tbl.TextPool, 0, 10, "console-ok")
        let cliOk = tbl.Kind == ConsoleTable.KindText && tbl.TextLen == 10 && cliMatch
        SipHeap.Release(cmdBuf)
        SipHeap.Release(tbl)
        SipHeap.Release(parsedCmd)
        SipHeap.Release(exec)
        SipHeap.Release(outBuf)

        let rmSt = CallPkgRemove(ctx, "local.kvcli", BpkgProtocol.PkgFlagPurgeAppData)
        if !cliOk {
            return 0xDEAD9279UL
        }
        if rmSt != SipServiceProtocol.RpcOk {
            return 0xDEAD927AUL
        }
        return 0UL
    }

    /// Extracts archive directory entry <paramref name="entryIdx"/> from <see cref="PkgDlBufBase"/>, signs it via `DirOpPkgPackLocal` as `local.kvcli` (`KindApp` + `CapStorageApp`), and installs it.
    /// @param ctx Active shell IPC context.
    /// @param entryIdx Archive directory entry index of the PE32+ executable.
    /// @returns True when Supervisor packed and installed `local.kvcli` for the active host architecture.
    private func PackAndInstallKindAppEntry(ctx ShellContext, entryIdx int32) bool {
        let ent = PkgDlBufBase + BpkgProtocol.HeaderBytes + (uint64(entryIdx) * BpkgProtocol.DirEntryBytes)
        let dOff = SipAbi.ReadU64(ent + 0x00UL)
        let dLen = SipAbi.ReadU64(ent + 0x08UL)
        if dLen < 128UL || dLen > BpkgBufBytes {
            return false
        }
        let exeMapBytes = (dLen + 4095UL) & 0xFFFFFFFFFFFFF000UL
        var exeVmo uint64 = 0UL
        var packVmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(exeMapBytes, out exeVmo) != 0L {
            return false
        }
        let mapExe = SipAbi.VmoMap(0UL, exeVmo, PkgAppExeBase, 0UL, exeMapBytes, SipAbi.ProtReadWrite, out mapped)
        if mapExe != 0L {
            let _ = SipAbi.CapRevoke(exeVmo, 1UL)
            return false
        }
        SipAbi.MemCopy(PkgAppExeBase, PkgDlBufBase + dOff, dLen)
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, exeVmo, PkgAppExeBase, 0UL, exeMapBytes)

        if SipAbi.VmoCreate(BpkgBufBytes, out packVmo) != 0L {
            let _ = SipAbi.CapRevoke(exeVmo, 1UL)
            return false
        }
        let mapPack = SipAbi.VmoMap(0UL, packVmo, PkgPackOutBase, 0UL, BpkgBufBytes, SipAbi.ProtReadWrite, out mapped)
        if mapPack != 0L {
            let _ = SipAbi.CapRevoke(packVmo, 1UL)
            let _ = SipAbi.CapRevoke(exeVmo, 1UL)
            return false
        }

        var exeGrant uint64 = 0UL
        var outGrant uint64 = 0UL
        let roGrant = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        let g1 = SipAbi.VmoGrant(exeVmo, roGrant, out exeGrant)
        let g2 = SipAbi.VmoGrant(packVmo, rwGrant, out outGrant)
        var sent = g1 == 0L && g2 == 0L && WriteDirRingLiteral(ctx.DirRingVaddr, "local.kvcli")
        if sent {
            sent = SipServiceProtocol.SendHandleBlocking(ctx.DirEp, exeGrant)
        }
        if sent {
            sent = SipServiceProtocol.SendHandleBlocking(ctx.DirEp, outGrant)
        }
        if !sent {
            if exeGrant != 0UL {
                let _ = SipAbi.CapRevoke(exeGrant, 1UL)
            }
            if outGrant != 0UL {
                let _ = SipAbi.CapRevoke(outGrant, 1UL)
            }
            let _ = SipAbi.VmoUnmap(0UL, packVmo, PkgPackOutBase, 0UL, BpkgBufBytes)
            let _ = SipAbi.CapRevoke(packVmo, 1UL)
            let _ = SipAbi.CapRevoke(exeVmo, 1UL)
            return false
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let kindCaps = uint64(BpkgProtocol.KindApp) | (uint64(BpkgProtocol.CapStorageApp) << 32)
        let packSt = SipServiceProtocol.CallSessionBlocking(
            ctx.DirEp,
            ctx.DirRingVaddr,
            BpkgProtocol.DirOpPkgPackLocal,
            0U,
            ctx.AllocReqId(),
            dLen,
            kindCaps,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            11UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        let _ = SipAbi.CapRevoke(exeVmo, 1UL)
        if packSt != SipServiceProtocol.RpcOk || r0 < BpkgProtocol.SignatureFileBytes {
            let _ = SipAbi.VmoUnmap(0UL, packVmo, PkgPackOutBase, 0UL, BpkgBufBytes)
            let _ = SipAbi.CapRevoke(packVmo, 1UL)
            return false
        }

        let instSt = CallPkgInstall(ctx, packVmo, r0, 0U, out r0, out r1, out r2, out r3)
        let _ = SipAbi.VmoUnmap(0UL, packVmo, PkgPackOutBase, 0UL, BpkgBufBytes)
        let _ = SipAbi.CapRevoke(packVmo, 1UL)
        return instSt == SipServiceProtocol.RpcOk && r1 == uint64(BpkgProtocol.KindApp)
    }

    /// Invokes `DirOpPkgRunApp` for <paramref name="pkgId"/> with up to 3 CLI arguments and captures stdout and exit/fault status.
    /// @param ctx Active shell IPC context.
    /// @param pkgId Installed `KindApp` package ID.
    /// @param a0 First CLI argument (or empty string to omit).
    /// @param a1 Second CLI argument (or empty string to omit).
    /// @param a2 Third CLI argument (or empty string to omit).
    /// @param outBuf Destination stdout preview buffer.
    /// @param outCap Capacity of <paramref name="outBuf"/>.
    /// @param outExitCode Receives child exit code.
    /// @param outStdoutLen Receives child stdout byte length.
    /// @param outFaultKind Receives fault kind, or 0 on clean exit.
    /// @param outFaultAddr Receives faulting virtual address, or 0.
    /// @returns Supervisor RPC status code.
    private func RunKindAppCheck(
        ctx ShellContext,
        pkgId string,
        a0 string,
        a1 string,
        a2 string,
        outBuf[]uint8,
        outCap int32,
        out outExitCode uint64,
        out outStdoutLen uint64,
        out outFaultKind uint64,
        out outFaultAddr uint64
    ) int32 {
        outExitCode = 0UL
        outStdoutLen = 0UL
        outFaultKind = 0UL
        outFaultAddr = 0UL

        var stdioVmo uint64 = 0UL
        var stdioGrant uint64 = 0UL
        var mapped uint64 = 0UL
        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(KindAppStdio.StdioVmoBytes, out stdioVmo) != 0L {
            return SipServiceProtocol.RpcErrNoSpace
        }
        let mapRw = SipAbi.VmoMap(
            0UL,
            stdioVmo,
            PkgAppStdioBase,
            0UL,
            KindAppStdio.StdioVmoBytes,
            SipAbi.ProtReadWrite,
            out mapped
        )
        if mapRw != 0L {
            let _ = SipAbi.CapRevoke(stdioVmo, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }
        KindAppStdio.InitBuffer(PkgAppStdioBase)
        if a0.Length > 0 {
            let _ = KindAppStdio.AppendArgLiteral(PkgAppStdioBase, a0)
        }
        if a1.Length > 0 {
            let _ = KindAppStdio.AppendArgLiteral(PkgAppStdioBase, a1)
        }
        if a2.Length > 0 {
            let _ = KindAppStdio.AppendArgLiteral(PkgAppStdioBase, a2)
        }
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, stdioVmo, PkgAppStdioBase, 0UL, KindAppStdio.StdioVmoBytes)

        let gSt = SipAbi.VmoGrant(stdioVmo, rwGrant, out stdioGrant)
        if gSt != 0L || !WriteDirRingLiteral(ctx.DirRingVaddr, pkgId) || !SipServiceProtocol.SendHandleBlocking(
            ctx.DirEp,
            stdioGrant
        ) {
            if stdioGrant != 0UL {
                let _ = SipAbi.CapRevoke(stdioGrant, 1UL)
            }
            let _ = SipAbi.CapRevoke(stdioVmo, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }

        let rpcSt = SipServiceProtocol.CallSessionBlocking(
            ctx.DirEp,
            ctx.DirRingVaddr,
            BpkgProtocol.DirOpPkgRunApp,
            0U,
            ctx.AllocReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(pkgId.Length),
            out outExitCode,
            out outStdoutLen,
            out outFaultKind,
            out outFaultAddr
        )
        if rpcSt == SipServiceProtocol.RpcOk {
            let mapRo = SipAbi.VmoMap(
                0UL,
                stdioVmo,
                PkgAppStdioBase,
                0UL,
                KindAppStdio.StdioVmoBytes,
                SipAbi.ProtRead,
                out mapped
            )
            if mapRo == 0L {
                let n = if outStdoutLen > uint64(outCap) {
                    outCap
                } else {
                    int32(outStdoutLen)
                }
                var i int32 = 0
                while i < n {
                    outBuf[i] = SipAbi.ReadU8(PkgAppStdioBase + KindAppStdio.StdoutOffset + uint64(i))
                    i = i + 1
                }
                let _ = SipAbi.VmoUnmap(0UL, stdioVmo, PkgAppStdioBase, 0UL, KindAppStdio.StdioVmoBytes)
            }
        }
        let _ = SipAbi.CapRevoke(stdioVmo, 1UL)
        return rpcSt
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

    /// Writes the deterministic Ed25519 test fixture Root CA public key into a session ring pin slot.
    /// @param pinAddr Mapped virtual address of `PinnedKeyRingOffset`.
    private func WriteDefaultTestCaPin(pinAddr uint64) void {
        SipAbi.WriteU64(pinAddr + 0UL, InputNetworkProtocol.DefaultRootCaPub0)
        SipAbi.WriteU64(pinAddr + 8UL, InputNetworkProtocol.DefaultRootCaPub1)
        SipAbi.WriteU64(pinAddr + 16UL, InputNetworkProtocol.DefaultRootCaPub2)
        SipAbi.WriteU64(pinAddr + 24UL, InputNetworkProtocol.DefaultRootCaPub3)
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
