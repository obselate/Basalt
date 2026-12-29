package Basalt.Sip.SystemQualification

import Basalt.ConsoleCore
import Basalt.Sdk.Abi
import Basalt.Sip.Common
import Basalt.Sip.Heap

/// End-to-end Ring-3 qualification runner verifying FIPS 204 ML-DSA-87 and RFC 8032 Ed448 KAT, hybrid `.bpkg` (`BSLTSIG1`) tamper/magic/hijack/rollback/traversal rejections, Tier-3 local-dev packing, live `SVC.KV` activation and crash respawn from BasaltFS, capability-diff upgrade gating, publisher key rotation, neutral package bundles, dependencies, detached launches, HID injection, GOP leasing, declarative `file open` QOI resolution, and clean revocation.
public shared class PackageSecurityRunner {
    /// Disjoint 4 KB NET.IP client session ring base.
    private const PkgNetRingBase uint64 = 0x0000008020830000UL

    /// Disjoint 4 KB SVC.KV client session ring base.
    private const PkgKvRingBase uint64 = 0x0000008020840000UL

    /// Disjoint 4 KB scratch window for directory/service listing and QOI file staging.
    private const PkgScratchBase uint64 = 0x0000008020850000UL

    /// Disjoint 4 KB HID.IN client session ring base for HID injection verification.
    private const PkgHidRingBase uint64 = 0x0000008020860000UL

    /// Disjoint 8 KB scratch window for foreground `KindApp` shared stdio VMO verification.
    private const PkgAppStdioBase uint64 = 0x0000008020870000UL

    /// Disjoint 4 KB secondary fixture service session ring base.
    private const PkgAuxSvcRingBase uint64 = 0x0000008020880000UL

    /// Disjoint 2 MB extracted PE32+ executable staging VMO base for `KindApp` CLI packing.
    private const PkgAppExeBase uint64 = 0x0000008022800000UL

    /// 8-byte little-endian ASCII service tag for the sample packaged key-value service ("SVC.KV").
    private const ServiceTagSvcKv uint64 = 0x0000564B2E435653UL

    /// Fixture `SVC.KV` RPC opcode returning service version, scoped storage readiness, and write count.
    private const KvOpQueryInfo uint32 = 1U

    /// Fixture `SVC.KV` RPC opcode persisting an 8-byte key and 8-byte value into scoped `/apps/<id>/data/kv.bin`.
    private const KvOpPutRecord uint32 = 2U

    /// Fixture `SVC.KV` RPC opcode reading back the persisted 8-byte key and 8-byte value from scoped `/apps/<id>/data/kv.bin`.
    private const KvOpGetRecord uint32 = 3U

    /// Fixture `SVC.KV` RPC opcode attempting a brokered `NET.IP` connection through Supervisor.
    private const KvOpCheckNetConnect uint32 = 4U

    /// Fixture `SVC.KV` RPC opcode triggering a controlled page fault when `arg0 == 0xFA017UL`.
    private const KvOpInjectFault uint32 = 5U

    /// Fixture `SVC.KV` RPC opcode verifying read-only `DirOpOpenPkgRoot` access to `assets/kv-asset.txt`.
    private const KvOpCheckPkgRootRead uint32 = 6U

    /// Fixture `SVC.KV` RPC opcode exercising filtered `DirOpAcquirePciDevice` capability gating.
    private const KvOpCheckPciLease uint32 = 7U

    /// Fixture `SVC.KV` RPC opcode exercising filtered `DirOpAttachNetLink` capability gating.
    private const KvOpCheckNetLinkAttach uint32 = 8U

    /// Fixture `SVC.KV` RPC opcode connecting to `HID.IN` and injecting a synthetic HID event.
    private const KvOpCheckHidInject uint32 = 9U

    /// Fixture `SVC.KV` RPC opcode requesting an attenuated UEFI GOP framebuffer handle.
    private const KvOpCheckGopLease uint32 = 10U

    /// Fixture `SVC.KV` RPC opcode launching a detached installed `KindApp`.
    private const KvOpCheckDetachedLaunch uint32 = 11U

    /// Fixture `SVC.KV` RPC opcode attempting a filtered `DirOpConnect` to caller-specified service tag `arg0`.
    private const KvOpCheckServiceConnect uint32 = 12U

    /// Controlled guard magic for `KvOpInjectFault`.
    private const KvFaultGuardMagic uint64 = 0xFA017UL

    /// Deterministic Ed25519 test Root CA public key word 0 derived from SHA-512("Basalt-Root-CA-Ed25519-v1").
    private const TestRootCaPub0 uint64 = 0xA33E30DE9827724AUL

    /// Deterministic Ed25519 test Root CA public key word 1 derived from SHA-512("Basalt-Root-CA-Ed25519-v1").
    private const TestRootCaPub1 uint64 = 0xF5BFD718F5771E13UL

    /// Deterministic Ed25519 test Root CA public key word 2 derived from SHA-512("Basalt-Root-CA-Ed25519-v1").
    private const TestRootCaPub2 uint64 = 0xE5426F8CDD6E2325UL

    /// Deterministic Ed25519 test Root CA public key word 3 derived from SHA-512("Basalt-Root-CA-Ed25519-v1").
    private const TestRootCaPub3 uint64 = 0x6E2868096A352246UL

    /// 8-byte little-endian ASCII service tag for neutral bundle component 1 ("SVC.B1").
    private const ServiceTagSvcB1 uint64 = 0x000031422E435653UL

    /// 8-byte little-endian ASCII service tag for neutral bundle component 2 ("SVC.B2").
    private const ServiceTagSvcB2 uint64 = 0x000032422E435653UL

    /// 8-byte little-endian ASCII service tag for dependent fixture service ("SVC.DEP").
    private const ServiceTagSvcDep uint64 = 0x005045442E435653UL

    /// 8-byte little-endian ASCII service tag for Tier-1 official fixture service ("SVC.OFF").
    private const ServiceTagSvcOff uint64 = 0x0046464F2E435653UL

    /// 8-byte little-endian ASCII service tag for driver-bridge fixture service ("SVC.DRV").
    private const ServiceTagSvcDrv uint64 = 0x005652442E435653UL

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

    /// Runs the complete offline + HTTPS TLS 1.3 + dynamic service + respawn + capability-diff + rotation + Tier-1 + declarative handler + revocation suite.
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
        let neutralErr = VerifyNeutralBaseCapabilities(ctx, netEp, dlVmo)
        if neutralErr != 0UL {
            return neutralErr
        }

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
            r2 != ServiceTagSvcKv ||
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
        if FindServiceStatus(ctx, ServiceTagSvcKv, out dummyHealthy, out dummyRestarts) {
            return 0xDEAD923FUL
        }
        let kindAppErr = VerifyKindAppCliExecution(ctx, netEp, dlVmo)
        if kindAppErr != 0UL {
            return kindAppErr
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

    /// Verifies that tampering 1 bit in payload bytes, invalid signature magic, Ed448 signature, or ML-DSA-87 signature (even with recomputed file SHAKE256) is rejected.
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

        SipAbi.WriteU64(PkgDlBufBase + sigDataOff, 0x30474953544C5342UL)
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

    /// Exercises `SVC.KV` v1 scoped storage persistence, `NET.IP` denial, controlled hardware fault injection, live respawn from BasaltFS, and persisted record survival.
    /// @param ctx Active shell IPC context.
    /// @returns 0 on pass, or a `0xDEAD922x` diagnostic error code.
    private func VerifyKvServiceV1AndCrashRespawn(ctx ShellContext) uint64 {
        var kvEp uint64 = 0UL
        var kvRingVmo uint64 = 0UL
        if !ShellServiceConnector.ConnectService(
            ctx.DirEp,
            ctx.DirRingVaddr,
            ServiceTagSvcKv,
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
            KvOpQueryInfo,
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
            KvOpPutRecord,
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
            KvOpCheckNetConnect,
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
            KvOpCheckPkgRootRead,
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
            KvOpCheckPciLease,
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
            KvOpCheckPciLease,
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
            KvOpCheckNetLinkAttach,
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
            KvOpInjectFault,
            0U,
            ctx.AllocReqId(),
            KvFaultGuardMagic,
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
            if FindServiceStatus(ctx, ServiceTagSvcKv, out healthy, out restarts) && healthy != 0U && restarts >= 1U {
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
            ServiceTagSvcKv,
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
            KvOpGetRecord,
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
            ServiceTagSvcKv,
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
            KvOpCheckNetConnect,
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
            KvOpGetRecord,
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

        let exec = CommandExecutor(ctx, 0UL, 2000000000UL)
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
        exec.Release()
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

    /// Verifies multi-component bundles, `requires[]` gating, denied/allowed capability boundaries, GOP leasing, detached `KindApp` launches, HID injection, and Tier-1 official services using neutral fixtures.
    /// @param ctx Active shell IPC context.
    /// @param netEp Connected NET.IP client endpoint.
    /// @param dlVmo Reusable 2 MB download VMO mapped RW at <see cref="PkgDlBufBase"/>.
    /// @returns 0 on full pass, or a `0xDEAD925x`/`0xDEAD926x` diagnostic error code.
    private func VerifyNeutralBaseCapabilities(ctx ShellContext, netEp uint64, dlVmo uint64) uint64 {
        var bpkgBytes uint64 = 0UL
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL

        if !HttpsFetchBundle(ctx, netEp, dlVmo, "/pkgs/acme.dep-1.0.0.bpkg", out bpkgBytes) {
            return 0xDEAD9250UL
        }
        let depMissingSt = CallPkgInstall(ctx, dlVmo, bpkgBytes, 0U, out r0, out r1, out r2, out r3)
        if depMissingSt != BpkgProtocol.RpcErrPkgMissingDep {
            let _ = CallPkgRemove(ctx, "acme.dep", BpkgProtocol.PkgFlagPurgeAppData)
            return 0xDEAD9251UL
        }

        if !HttpsFetchBundle(ctx, netEp, dlVmo, "/pkgs/acme.bundle-1.0.0.bpkg", out bpkgBytes) {
            return 0xDEAD9252UL
        }
        let bunSt = CallPkgInstall(ctx, dlVmo, bpkgBytes, 0U, out r0, out r1, out r2, out r3)
        if bunSt != SipServiceProtocol.RpcOk ||
            r0 != uint64(BpkgProtocol.TierPublisher) ||
            r1 != uint64(BpkgProtocol.KindBundle) {
            CleanupNeutralPackages(ctx)
            return 0xDEAD9253UL
        }
        var h1 uint32 = 0U
        var rs1 uint32 = 0U
        var h2 uint32 = 0U
        var rs2 uint32 = 0U
        if !FindServiceStatus(ctx, ServiceTagSvcB1, out h1, out rs1) ||
            h1 == 0U ||
            !FindServiceStatus(ctx, ServiceTagSvcB2, out h2, out rs2) ||
            h2 == 0U {
            CleanupNeutralPackages(ctx)
            return 0xDEAD9254UL
        }

        if !HttpsFetchBundle(ctx, netEp, dlVmo, "/pkgs/acme.dep-1.0.0.bpkg", out bpkgBytes) {
            CleanupNeutralPackages(ctx)
            return 0xDEAD9255UL
        }
        let depSt = CallPkgInstall(ctx, dlVmo, bpkgBytes, 0U, out r0, out r1, out r2, out r3)
        if depSt != SipServiceProtocol.RpcOk || r1 != uint64(BpkgProtocol.KindService) || r2 != ServiceTagSvcDep {
            CleanupNeutralPackages(ctx)
            return 0xDEAD9256UL
        }

        var b1Ep uint64 = 0UL
        var b1Ring uint64 = 0UL
        if !ShellServiceConnector.ConnectService(
            ctx.DirEp,
            ctx.DirRingVaddr,
            ServiceTagSvcB1,
            PkgKvRingBase,
            ctx.AllocReqId(),
            out b1Ep,
            out b1Ring
        ) {
            CleanupNeutralPackages(ctx)
            return 0xDEAD9257UL
        }

        let b1HidDeny = SipServiceProtocol.CallSessionBlocking(
            b1Ep,
            PkgKvRingBase,
            KvOpCheckHidInject,
            InputNetworkProtocol.HidInjectFlagMotion,
            ctx.AllocReqId(),
            0UL,
            1UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        let b1GopDeny = SipServiceProtocol.CallSessionBlocking(
            b1Ep,
            PkgKvRingBase,
            KvOpCheckGopLease,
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
        let b1GpuDeny = SipServiceProtocol.CallSessionBlocking(
            b1Ep,
            PkgKvRingBase,
            KvOpCheckServiceConnect,
            0U,
            ctx.AllocReqId(),
            ServiceTags.GpuVulkan,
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
        let b1CompDeny = SipServiceProtocol.CallSessionBlocking(
            b1Ep,
            PkgKvRingBase,
            KvOpCheckServiceConnect,
            0U,
            ctx.AllocReqId(),
            ServiceTags.UiComp,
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
        let b1PciDeny = SipServiceProtocol.CallSessionBlocking(
            b1Ep,
            PkgKvRingBase,
            KvOpCheckPciLease,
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
        let qoiId = "basalt.qoi-inspector"
        let _ = WriteDirRingLiteral(PkgKvRingBase, qoiId)
        let b1DetDeny = SipServiceProtocol.CallSessionBlocking(
            b1Ep,
            PkgKvRingBase,
            KvOpCheckDetachedLaunch,
            0U,
            ctx.AllocReqId(),
            uint64(qoiId.Length),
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
        let b1B2Allow = SipServiceProtocol.CallSessionBlocking(
            b1Ep,
            PkgKvRingBase,
            KvOpCheckServiceConnect,
            0U,
            ctx.AllocReqId(),
            ServiceTagSvcB2,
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
        let b1B2AllowedFlag = r0
        let b1DepDeny = SipServiceProtocol.CallSessionBlocking(
            b1Ep,
            PkgKvRingBase,
            KvOpCheckServiceConnect,
            0U,
            ctx.AllocReqId(),
            ServiceTagSvcDep,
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
        CloseKv(b1Ep, b1Ring)
        if b1HidDeny != SipServiceProtocol.RpcErrDenied ||
            b1GopDeny != SipServiceProtocol.RpcErrDenied ||
            b1GpuDeny != SipServiceProtocol.RpcErrDenied ||
            b1CompDeny != SipServiceProtocol.RpcErrDenied ||
            b1PciDeny != SipServiceProtocol.RpcErrDenied ||
            b1DetDeny != SipServiceProtocol.RpcErrDenied {
            CleanupNeutralPackages(ctx)
            return 0xDEAD9258UL
        }
        if b1B2Allow != SipServiceProtocol.RpcOk ||
            b1B2AllowedFlag != 1UL ||
            b1DepDeny != SipServiceProtocol.RpcErrDenied {
            CleanupNeutralPackages(ctx)
            return 0xDEAD926BUL
        }

        if !HttpsFetchBundle(ctx, netEp, dlVmo, "/pkgs/basalt.qoi-inspector-1.0.0.bpkg", out bpkgBytes) {
            CleanupNeutralPackages(ctx)
            return 0xDEAD9259UL
        }
        let qoiInstSt = CallPkgInstall(ctx, dlVmo, bpkgBytes, 0U, out r0, out r1, out r2, out r3)
        if qoiInstSt != SipServiceProtocol.RpcOk {
            CleanupNeutralPackages(ctx)
            return 0xDEAD925AUL
        }

        var b2Ep uint64 = 0UL
        var b2Ring uint64 = 0UL
        if !ShellServiceConnector.ConnectService(
            ctx.DirEp,
            ctx.DirRingVaddr,
            ServiceTagSvcB2,
            PkgAuxSvcRingBase,
            ctx.AllocReqId(),
            out b2Ep,
            out b2Ring
        ) {
            CleanupNeutralPackages(ctx)
            return 0xDEAD925BUL
        }
        let b2GopOk = SipServiceProtocol.CallSessionBlocking(
            b2Ep,
            PkgAuxSvcRingBase,
            KvOpCheckGopLease,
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
        if b2GopOk != SipServiceProtocol.RpcOk || r0 == 0UL {
            CloseAuxSvc(b2Ep, b2Ring)
            CleanupNeutralPackages(ctx)
            return 0xDEAD925CUL
        }

        let _ = WriteDirRingLiteral(PkgAuxSvcRingBase, qoiId)
        var tag1 uint64 = 0UL
        let det1St = SipServiceProtocol.CallSessionBlocking(
            b2Ep,
            PkgAuxSvcRingBase,
            KvOpCheckDetachedLaunch,
            0U,
            ctx.AllocReqId(),
            uint64(qoiId.Length),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out tag1,
            out r1,
            out r2,
            out r3
        )
        let _ = WriteDirRingLiteral(PkgAuxSvcRingBase, qoiId)
        var tag2 uint64 = 0UL
        let det2St = SipServiceProtocol.CallSessionBlocking(
            b2Ep,
            PkgAuxSvcRingBase,
            KvOpCheckDetachedLaunch,
            0U,
            ctx.AllocReqId(),
            uint64(qoiId.Length),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out tag2,
            out r1,
            out r2,
            out r3
        )
        CloseAuxSvc(b2Ep, b2Ring)
        if det1St != SipServiceProtocol.RpcOk ||
            det2St != SipServiceProtocol.RpcOk ||
            tag1 == 0UL ||
            tag2 == 0UL ||
            tag1 == tag2 {
            CleanupNeutralPackages(ctx)
            return 0xDEAD925DUL
        }

        var reapPolls int32 = 0
        while reapPolls < 20 {
            var wIdx uint64 = 0UL
            let _ = SipAbi.WaitSetWait(0UL, 0UL, 0UL, SipAbi.WaitAny, 5000000UL, out wIdx)
            let _ = FindServiceStatus(ctx, ServiceTagSvcB2, out h2, out rs2)
            reapPolls = reapPolls + 1
        }

        if !HttpsFetchBundle(ctx, netEp, dlVmo, "/pkgs/acme.drvbridge-1.0.0.bpkg", out bpkgBytes) {
            CleanupNeutralPackages(ctx)
            return 0xDEAD925EUL
        }
        let drvSt = CallPkgInstall(ctx, dlVmo, bpkgBytes, 0U, out r0, out r1, out r2, out r3)
        if drvSt != SipServiceProtocol.RpcOk || r2 != ServiceTagSvcDrv {
            CleanupNeutralPackages(ctx)
            return 0xDEAD925FUL
        }

        var drvEp uint64 = 0UL
        var drvRing uint64 = 0UL
        var hidEp uint64 = 0UL
        var hidRing uint64 = 0UL
        if !ShellServiceConnector.ConnectService(
            ctx.DirEp,
            ctx.DirRingVaddr,
            ServiceTagSvcDrv,
            PkgKvRingBase,
            ctx.AllocReqId(),
            out drvEp,
            out drvRing
        ) ||
            !ShellServiceConnector
            .ConnectService(
            ctx.DirEp,
            ctx.DirRingVaddr,
            InputNetworkProtocol.ServiceTagHidIn,
            PkgHidRingBase,
            ctx.AllocReqId(),
            out hidEp,
            out hidRing
        ) {
            if drvEp != 0UL {
                CloseKv(drvEp, drvRing)
            }
            CleanupNeutralPackages(ctx)
            return 0xDEAD9260UL
        }

        var drain int32 = 0
        while drain < 16 {
            let drSt = SipServiceProtocol.CallSessionBlocking(
                hidEp,
                PkgHidRingBase,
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
            PkgHidRingBase,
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
        ) != SipServiceProtocol.RpcOk {
            CloseSvcAndHid(drvEp, drvRing, hidEp, hidRing)
            CleanupNeutralPackages(ctx)
            return 0xDEAD9261UL
        }
        let baseKeys = r2 & 0xFFFFFFFFUL
        let baseMoves = r2 >> 32

        let expectedKey = (uint64(InputNetworkProtocol.ModShift) << 16) | 0x53UL
        let injSt = SipServiceProtocol.CallSessionBlocking(
            drvEp,
            PkgKvRingBase,
            KvOpCheckHidInject,
            InputNetworkProtocol.HidInjectFlagKey | InputNetworkProtocol.HidInjectFlagMotion,
            ctx.AllocReqId(),
            expectedKey,
            (10UL << 32) | 20UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if injSt != SipServiceProtocol.RpcOk {
            CloseSvcAndHid(drvEp, drvRing, hidEp, hidRing)
            CleanupNeutralPackages(ctx)
            return 0xDEAD9262UL
        }

        let evSt = SipServiceProtocol.CallSessionBlocking(
            hidEp,
            PkgHidRingBase,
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
        if evSt != SipServiceProtocol.RpcOk || (r0 & 0xFFFFFFFFUL) != expectedKey {
            CloseSvcAndHid(drvEp, drvRing, hidEp, hidRing)
            CleanupNeutralPackages(ctx)
            return 0xDEAD9263UL
        }

        let qsSt = SipServiceProtocol.CallSessionBlocking(
            hidEp,
            PkgHidRingBase,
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
        let newKeys = r2 & 0xFFFFFFFFUL
        let newMoves = r2 >> 32
        CloseSvcAndHid(drvEp, drvRing, hidEp, hidRing)
        if qsSt != SipServiceProtocol.RpcOk || newKeys != (baseKeys + 1UL) || newMoves != (baseMoves + 1UL) {
            CleanupNeutralPackages(ctx)
            return 0xDEAD9264UL
        }

        if !HttpsFetchBundle(ctx, netEp, dlVmo, "/pkgs/basalt.official-svc-1.0.0.bpkg", out bpkgBytes) {
            CleanupNeutralPackages(ctx)
            return 0xDEAD9265UL
        }
        let offSt = CallPkgInstall(ctx, dlVmo, bpkgBytes, 0U, out r0, out r1, out r2, out r3)
        if offSt != SipServiceProtocol.RpcOk ||
            r0 != uint64(BpkgProtocol.TierOfficialRelease) ||
            r1 != uint64(BpkgProtocol.KindService) ||
            r2 != ServiceTagSvcOff {
            CleanupNeutralPackages(ctx)
            return 0xDEAD9266UL
        }

        var offEp uint64 = 0UL
        var offRing uint64 = 0UL
        if !ShellServiceConnector.ConnectService(
            ctx.DirEp,
            ctx.DirRingVaddr,
            ServiceTagSvcOff,
            PkgKvRingBase,
            ctx.AllocReqId(),
            out offEp,
            out offRing
        ) {
            CleanupNeutralPackages(ctx)
            return 0xDEAD9267UL
        }
        let offInfoSt = SipServiceProtocol.CallSessionBlocking(
            offEp,
            PkgKvRingBase,
            KvOpQueryInfo,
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
        CloseKv(offEp, offRing)
        if offInfoSt != SipServiceProtocol.RpcOk || r0 != 0x00010000UL || r1 != 1UL {
            CleanupNeutralPackages(ctx)
            return 0xDEAD9268UL
        }

        var depEp uint64 = 0UL
        var depRing uint64 = 0UL
        if !ShellServiceConnector.ConnectService(
            ctx.DirEp,
            ctx.DirRingVaddr,
            ServiceTagSvcDep,
            PkgKvRingBase,
            ctx.AllocReqId(),
            out depEp,
            out depRing
        ) {
            CleanupNeutralPackages(ctx)
            return 0xDEAD926CUL
        }
        let depB1Allow = SipServiceProtocol.CallSessionBlocking(
            depEp,
            PkgKvRingBase,
            KvOpCheckServiceConnect,
            0U,
            ctx.AllocReqId(),
            ServiceTagSvcB1,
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
        let depB1AllowedFlag = r0
        let depOffDeny = SipServiceProtocol.CallSessionBlocking(
            depEp,
            PkgKvRingBase,
            KvOpCheckServiceConnect,
            0U,
            ctx.AllocReqId(),
            ServiceTagSvcOff,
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
        let depGpuDeny = SipServiceProtocol.CallSessionBlocking(
            depEp,
            PkgKvRingBase,
            KvOpCheckServiceConnect,
            0U,
            ctx.AllocReqId(),
            ServiceTags.GpuVulkan,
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
        let depCompDeny = SipServiceProtocol.CallSessionBlocking(
            depEp,
            PkgKvRingBase,
            KvOpCheckServiceConnect,
            0U,
            ctx.AllocReqId(),
            ServiceTags.UiComp,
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
        CloseKv(depEp, depRing)
        if depB1Allow != SipServiceProtocol.RpcOk ||
            depB1AllowedFlag != 1UL ||
            depOffDeny != SipServiceProtocol.RpcErrDenied ||
            depGpuDeny != SipServiceProtocol.RpcErrDenied ||
            depCompDeny != SipServiceProtocol.RpcErrDenied {
            CleanupNeutralPackages(ctx)
            return 0xDEAD926DUL
        }

        let rmOff = CallPkgRemove(ctx, "basalt.official-svc", BpkgProtocol.PkgFlagPurgeAppData)
        let rmDrv = CallPkgRemove(ctx, "acme.drvbridge", BpkgProtocol.PkgFlagPurgeAppData)
        let rmDep = CallPkgRemove(ctx, "acme.dep", BpkgProtocol.PkgFlagPurgeAppData)
        let rmBun = CallPkgRemove(ctx, "acme.bundle", BpkgProtocol.PkgFlagPurgeAppData)
        let rmQoi = CallPkgRemove(ctx, "basalt.qoi-inspector", BpkgProtocol.PkgFlagPurgeAppData)
        if rmOff != SipServiceProtocol.RpcOk ||
            rmDrv != SipServiceProtocol.RpcOk ||
            rmDep != SipServiceProtocol.RpcOk ||
            rmBun != SipServiceProtocol.RpcOk ||
            rmQoi != SipServiceProtocol.RpcOk {
            return 0xDEAD9269UL
        }

        var dummyH uint32 = 0U
        var dummyR uint32 = 0U
        if FindServiceStatus(ctx, ServiceTagSvcB1, out dummyH, out dummyR) ||
            FindServiceStatus(ctx, ServiceTagSvcB2, out dummyH, out dummyR) ||
            FindServiceStatus(ctx, ServiceTagSvcDep, out dummyH, out dummyR) ||
            FindServiceStatus(ctx, ServiceTagSvcDrv, out dummyH, out dummyR) ||
            FindServiceStatus(ctx, ServiceTagSvcOff, out dummyH, out dummyR) {
            return 0xDEAD926AUL
        }
        return 0UL
    }

    /// Best-effort cleanup removing all five temporary neutral fixture packages if an intermediate check fails.
    /// @param ctx Active shell IPC context.
    private func CleanupNeutralPackages(ctx ShellContext) void {
        let _ = CallPkgRemove(ctx, "basalt.official-svc", BpkgProtocol.PkgFlagPurgeAppData)
        let _ = CallPkgRemove(ctx, "acme.drvbridge", BpkgProtocol.PkgFlagPurgeAppData)
        let _ = CallPkgRemove(ctx, "acme.dep", BpkgProtocol.PkgFlagPurgeAppData)
        let _ = CallPkgRemove(ctx, "acme.bundle", BpkgProtocol.PkgFlagPurgeAppData)
        let _ = CallPkgRemove(ctx, "basalt.qoi-inspector", BpkgProtocol.PkgFlagPurgeAppData)
    }

    /// Closes an ephemeral secondary fixture service session mapped at <see cref="PkgAuxSvcRingBase"/>.
    /// @param ep Client endpoint handle.
    /// @param ringVmo Client 4 KB ring VMO handle.
    private func CloseAuxSvc(ep uint64, ringVmo uint64) void {
        let _ = SipAbi.CapRevoke(ep, 0UL)
        let _ = SipAbi.VmoUnmap(0UL, ringVmo, PkgAuxSvcRingBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(ringVmo, 1UL)
    }

    /// Closes both a fixture service session mapped at <see cref="PkgKvRingBase"/> and a `HID.IN` session mapped at <see cref="PkgHidRingBase"/>.
    /// @param svcEp Service client endpoint handle.
    /// @param svcRingVmo Service client ring VMO handle.
    /// @param hidEp `HID.IN` client endpoint handle.
    /// @param hidRingVmo `HID.IN` client ring VMO handle.
    private func CloseSvcAndHid(svcEp uint64, svcRingVmo uint64, hidEp uint64, hidRingVmo uint64) void {
        CloseKv(svcEp, svcRingVmo)
        let _ = SipAbi.CapRevoke(hidEp, 0UL)
        let _ = SipAbi.VmoUnmap(0UL, hidRingVmo, PkgHidRingBase, 0UL, 4096UL)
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

        let exec = CommandExecutor(ctx, 0UL, 2000000000UL)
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
        exec.Release()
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
        SipAbi.WriteU64(pinAddr + 0UL, TestRootCaPub0)
        SipAbi.WriteU64(pinAddr + 8UL, TestRootCaPub1)
        SipAbi.WriteU64(pinAddr + 16UL, TestRootCaPub2)
        SipAbi.WriteU64(pinAddr + 24UL, TestRootCaPub3)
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
