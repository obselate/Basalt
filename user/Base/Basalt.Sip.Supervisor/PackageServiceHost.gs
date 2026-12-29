package Basalt.Sip.Supervisor

import Basalt.Sdk.Abi
import Basalt.Sip.Common
import Basalt.Sip.Heap

/// Dynamic `.bpkg` package installer, hybrid cofactored Ed448 + ML-DSA-87 (`BSLTSIG1`) trust-store manager, and Ring-3 service host for Supervisor.
public shared class PackageServiceHost {
    /// Virtual base address for Supervisor's dedicated 4 KB FS.ROOT client session ring.
    private const SupFsClientRingBase uint64 = 0x00000080200F0000UL

    /// Virtual base address for dynamic service 4 KB control session rings (up to 64 slots, 256 KB).
    private const DynCtrlRingBase uint64 = 0x0000008024000000UL

    /// Virtual base address for dynamic service 4 KB filtered SUP.DIR rings (up to 64 slots, 256 KB).
    private const DynDirRingBase uint64 = 0x0000008024100000UL

    /// Virtual base address for the 32 KB tracked PE section-VMO handle table across up to 64 dynamic services (512 B/slot).
    private const DynTrackedHandlesBase uint64 = 0x0000008024200000UL

    /// Byte size of the tracked PE section-VMO handle table VMO (32 KB for 64 dynamic services).
    private const DynTrackedVmoBytes uint64 = 32768UL

    /// Virtual base address for 256 KB streamed BasaltFS extraction chunk VMO mappings.
    private const PkgStreamChunkBase uint64 = 0x0000008024300000UL

    /// Chunk byte size for streaming large extracted `.bpkg` files (> 256 KB) directly into BasaltFS write streams.
    private const StreamExtractChunkBytes uint64 = 262144UL

    /// Virtual base address for temporary small file and directory-list scratch mappings (up to 64 KB).
    private const PkgScratchSmallBase uint64 = 0x0000008020150000UL

    /// Virtual base address for foreground `KindApp` filtered 4 KB SUP.DIR session ring.
    private const AppDirRingBase uint64 = 0x0000008020160000UL

    /// Virtual base address for mapping the caller's 8 KB `KindApp` stdio VMO.
    private const AppStdioMapBase uint64 = 0x0000008020162000UL

    /// Virtual base address for mapping Supervisor's 8 KB child `KindApp` stdio VMO.
    private const AppStdioChildMapBase uint64 = 0x0000008020164000UL

    /// Virtual base address for foreground `KindApp` 4 KB WaitSetWait handle-array VMO.
    private const AppWaitSetBase uint64 = 0x0000008020166000UL

    /// Virtual base address for foreground `KindApp` 4 KB tracked PE section-VMO handle table.
    private const AppTrackedHandlesBase uint64 = 0x0000008020168000UL

    /// Default hierarchical 4 KB physical frame quota enforced on foreground `KindApp` tasks (32 MB).
    private const AppMaxFrames uint64 = 8192UL

    /// Default hierarchical live capability handle quota enforced on foreground `KindApp` tasks.
    private const AppMaxHandles uint64 = 256UL

    /// Default hierarchical live thread quota enforced on foreground `KindApp` tasks.
    private const AppMaxThreads uint64 = 16UL

    /// Virtual base address for mapping private Supervisor-owned `.bpkg` archive snapshots and dynamic PE32+ executables up to 32 MB.
    public const PkgArchiveMapBase uint64 = 0x0000008030000000UL

    /// Virtual base address for temporary one-shot read-only mapping of untrusted caller VMOs during private snapshot copying (up to 32 MB).
    private const PkgArchiveSrcMapBase uint64 = 0x0000008034000000UL

    /// Maximum scaled installed package table capacity grown dynamically on SipHeap.
    public const MaxScaledPackages int32 = 256

    /// Maximum scaled concurrent dynamic Ring-3 service table capacity grown dynamically on SipHeap.
    public const MaxScaledDynServices int32 = 64

    /// Maximum PCIe DeviceCap leases concurrently held by one dynamic packaged service.
    private const MaxLeasedDevsPerSvc int32 = 8

    /// High-order Event Port correlation key prefix identifying dynamic service SUP.DIR endpoints.
    private const DynDirPortKeyBase uint64 = 0x0002_0000_0000_0000UL

    /// Supervisor Event Port endpoint handle used to watch dynamic service SUP.DIR channels in O(1).
    private var _eventPortEp uint64 = 0UL

    /// Maximum consecutive startup faults before halting auto-respawn on a broken dynamic service.
    private const MaxConsecFaults uint32 = 8U

    /// Active host PE32+ machine identifier detected from FS.EXE (`0x8664` x64 or `0xAA64` ARM64).
    private var _hostMachine uint16 = 0x8664U

    /// Supervisor fault channel endpoint shared with ServiceBus.
    private var _faultEp uint64 = 0UL

    /// Boot seed retained for deterministic first-boot local-dev key derivation.
    private var _seed uint64 = 0UL

    /// Supervisor-owned root FS.ROOT client channel endpoint handle.
    private var _fsClientEp uint64 = 0UL

    /// Supervisor-owned 4 KB FS.ROOT client session ring VMO handle.
    private var _fsClientRingVmo uint64 = 0UL

    /// Supervisor-owned 4 KB VMO backing <see cref="DynTrackedHandlesBase"/>.
    private var _dynTrackedVmo uint64 = 0UL

    /// Monotonic RPC request correlation counter for Supervisor's FS.ROOT client session.
    private var _fsReqId uint64 = 1UL

    /// Monotonic launch sequence counter ensuring globally unique FaultRecord correlation tags across dynamic service slots.
    private var _nextDynLaunchSeq uint64 = 1UL

    /// True while a foreground `KindApp` launch holds the shared `HandlePkgRunApp` scratch mappings.
    private var _appRunInProgress bool = false

    /// Reusable parsed manifest container avoiding per-install allocations.
    private var _parsed BpkgParsedManifest = BpkgParsedManifest()

    /// Reusable secondary manifest container for loading installed `KindBundle` component tables from `/pkgs/<id>/manifest.json`.
    private var _bundleParsed BpkgParsedManifest = BpkgParsedManifest()

    /// Reusable 4,096-byte buffer for reading installed `/pkgs/<id>/manifest.json` files.
    private var _bundleManBuf[]uint8 = [4096]uint8{}

    /// Reusable 48-byte dependency ID scratch buffer for checking `requires[]` entries.
    private var _depIdTmp[]uint8 = [48]uint8{}

    /// Reusable 2,649-byte pinned publisher hybrid public key staging buffer.
    private var _pinnedPub[]uint8 = [2649]uint8{}

    /// Reusable 2,649-byte local machine developer hybrid public key staging buffer.
    private var _localDevPub[]uint8 = [2649]uint8{}

    /// Reusable 89-byte local machine developer private seed staging buffer (`edSeed57 || mldsaSeed32`).
    private var _localDevSeed[]uint8 = [89]uint8{}

    /// Reusable 57-byte local-dev Ed448 seed slice.
    private var _edSeedTmp[]uint8 = [57]uint8{}

    /// Reusable 32-byte local-dev ML-DSA-87 seed slice.
    private var _mlSeedTmp[]uint8 = [32]uint8{}

    /// Reusable 2,649-byte freshly verified signer hybrid public key staging buffer.
    private var _newSignerPub[]uint8 = [2649]uint8{}

    /// Reusable 256-byte grant record serialization buffer.
    private var _grantBuf[]uint8 = [256]uint8{}

    /// Reusable 128-byte UTF-8 path assembly buffer.
    private var _pathBuf[]uint8 = [128]uint8{}

    /// Reusable 128-byte secondary UTF-8 path assembly buffer.
    private var _pathBuf2[]uint8 = [128]uint8{}

    /// Reusable 64-byte package ID staging buffer.
    private var _idTmp[]uint8 = [64]uint8{}

    /// Reusable 64-byte SHAKE256 digest staging buffer.
    private var _hashTmp[]uint8 = [64]uint8{}

    /// Reusable 64-byte Tier-1 Offline Root SHAKE256-512 anchor buffer.
    private var _rootAnchor[]uint8 = [64]uint8{}

    /// True when <see cref="_localDevPub"/> and <see cref="_localDevSeed"/> are loaded from `/system/keys/`.
    private var _localDevReady bool = false

    /// Explicit RPC error code recorded by the most recent local developer key initialization attempt.
    private var _localDevError int32 = 0

    /// Current SipHeap-backed installed package table capacity (starts at 16, grows dynamically up to 256).
    private var _pkgCap int32 = 16

    /// Current SipHeap-backed dynamic service table capacity (starts at 8, grows dynamically up to 64).
    private var _svcCap int32 = 8

    /// Per-package active flag (0 or 1).
    private var _pkgActive[]uint32 = [16]uint32{}

    /// Per-package ID byte pool (16 * 48 bytes).
    private var _pkgIds[]uint8 = [768]uint8{}

    /// Per-package ID byte lengths.
    private var _pkgIdLens[]int32 = [16]int32{}

    /// Per-package publisher byte pool (16 * 24 bytes).
    private var _pkgPubs[]uint8 = [384]uint8{}

    /// Per-package publisher byte lengths.
    private var _pkgPubLens[]int32 = [16]int32{}

    /// Per-package version byte pool (16 * 24 bytes).
    private var _pkgVers[]uint8 = [384]uint8{}

    /// Per-package version byte lengths.
    private var _pkgVerLens[]int32 = [16]int32{}

    /// Per-package kind (`KindService`, `KindApp`, `KindFsDriver`).
    private var _pkgKinds[]uint32 = [16]uint32{}

    /// Per-package signing tier (`1`, `2`, `3`).
    private var _pkgTiers[]uint32 = [16]uint32{}

    /// Per-package 8-byte ASCII service tag (0 for non-services).
    private var _pkgSvcTags[]uint64 = [16]uint64{}

    /// Per-package auto-start flag (0 or 1).
    private var _pkgAutoStart[]uint32 = [16]uint32{}

    /// Per-package granted capability bitmask.
    private var _pkgCaps[]uint32 = [16]uint32{}

    /// Per-package x64 relative entry path pool (16 * 48 bytes).
    private var _pkgEntryX64[]uint8 = [768]uint8{}

    /// Per-package x64 entry path byte lengths.
    private var _pkgEntryX64Lens[]int32 = [16]int32{}

    /// Per-package ARM64 relative entry path pool (16 * 48 bytes).
    private var _pkgEntryArm64[]uint8 = [768]uint8{}

    /// Per-package ARM64 entry path byte lengths.
    private var _pkgEntryArm64Lens[]int32 = [16]int32{}

    /// Per-package declarative media format codes (16 * 4 slots).
    private var _pkgMediaFmts[]uint32 = [64]uint32{}

    /// Per-package declarative media format counts.
    private var _pkgMediaCounts[]int32 = [16]int32{}

    /// Per-package declared `requires[]` dependency ID byte pool (16 * 4 * 48 bytes).
    private var _pkgReqIds[]uint8 = [3072]uint8{}

    /// Per-package declared `requires[]` dependency ID byte lengths (16 * 4 slots).
    private var _pkgReqLens[]int32 = [64]int32{}

    /// Per-package declared `requires[]` dependency counts (0..4).
    private var _pkgReqCounts[]int32 = [16]int32{}

    /// Per-package 64-bit signer key fingerprint.
    private var _pkgSignerFps[]uint64 = [16]uint64{}

    /// Per-dynamic-service active slot flag (0 or 1).
    private var _svcActive[]uint32 = [8]uint32{}

    /// Per-dynamic-service index into the installed package table.
    private var _svcPkgIdx[]int32 = [8]int32{}

    /// Per-dynamic-service bundle component index (-1 for single-component packages, 0..3 for `KindBundle` components).
    private var _svcCompIdx[]int32 = [8]int32{}

    /// Per-dynamic-service 8-byte ASCII service tag.
    private var _svcTag[]uint64 = [8]uint64{}

    /// Per-dynamic-service launch correlation tag delivered in FaultRecord.FaultingTask.
    private var _svcLaunchTag[]uint64 = [8]uint64{}

    /// Per-dynamic-service granted capability bitmask enforced on its SUP.DIR endpoint.
    private var _svcCaps[]uint32 = [8]uint32{}

    /// Per-dynamic-service healthy status flag (0 or 1).
    private var _svcHealthy[]uint32 = [8]uint32{}

    /// Per-dynamic-service cumulative restart counter.
    private var _svcRestarts[]uint32 = [8]uint32{}

    /// Per-dynamic-service cumulative brokered client session count.
    private var _svcSessions[]uint32 = [8]uint32{}

    /// Per-dynamic-service consecutive fault count before healthy ready.
    private var _svcConsecFaults[]uint32 = [8]uint32{}

    /// Non-zero when a dynamic service has leased the UEFI GOP framebuffer via `DirOpAcquireGopFramebuffer`.
    private var _svcAcquiredGop[]uint8 = [8]uint8{}

    /// Non-zero when a dynamic service has connected to a GOP-holding display service via `DirOpConnectService`.
    private var _svcConnectedGop[]uint8 = [8]uint8{}

    /// Per-dynamic-service task capability handle.
    private var _svcTask[]uint64 = [8]uint64{}

    /// Per-dynamic-service primary thread capability handle.
    private var _svcThread[]uint64 = [8]uint64{}

    /// Per-dynamic-service control channel endpoint handle.
    private var _svcCtrlEp[]uint64 = [8]uint64{}

    /// Per-dynamic-service bootstrap channel backing ring VMO handle.
    private var _svcBootRingVmo[]uint64 = [8]uint64{}

    /// Per-dynamic-service 4 KB control session ring VMO handle.
    private var _svcCtrlRingVmo[]uint64 = [8]uint64{}

    /// Per-dynamic-service supervisor-side filtered SUP.DIR endpoint handle.
    private var _svcDirSupEp[]uint64 = [8]uint64{}

    /// Per-dynamic-service 4 KB filtered SUP.DIR ring VMO handle.
    private var _svcDirRingVmo[]uint64 = [8]uint64{}

    /// Per-dynamic-service 4 KB scoped `/apps/<id>` FS.ROOT ring VMO root handle (0 when `storage.app` not granted).
    private var _svcAppFsRingVmo[]uint64 = [8]uint64{}

    /// Per-dynamic-service count of tracked PE32+ section VMO handles.
    private var _svcTrackedCount[]uint64 = [8]uint64{}

    /// Root PCIe DeviceCap handles currently leased to dynamic services (`_svcCap * MaxLeasedDevsPerSvc`).
    private var _svcLeasedRootCaps[]uint64 = [64]uint64{}

    /// True once static buffers and cryptographic tables have been prewarmed.
    private var _prewarmed bool = false

    /// Touches all static buffers and cryptographic tables before qualification baseline audit capture.
    public func Prewarm() void {
        if _prewarmed {
            return
        }
        BpkgArchiveAndManifest.Prewarm()
        BpkgProtocol.WriteTier1RootAnchor(_rootAnchor)
        _parsed.Reset()
        _prewarmed = true
    }

    /// Detects the active host PE machine architecture, connects Supervisor's FS.ROOT session, seeds `/system/keys/`, verifies installed grants, and optionally auto-starts verified services.
    /// @param fsImgVmo Staged read-only VMO handle for FS.EXE used to read host PE machine architecture.
    /// @param fsCtrlEp Supervisor control endpoint connected to FS.EXE.
    /// @param fsCtrlRingBase Mapped virtual base address of FS.EXE's control ring.
    /// @param faultEp Supervisor fault channel endpoint handle.
    /// @param seed Deterministic boot seed.
    /// @param startAutoStart True to launch verified auto-start services immediately, or false to defer until CONSOLE.EXE finishes initial boot setup.
    public func OnFsServiceReady(
        fsImgVmo uint64,
        fsCtrlEp uint64,
        fsCtrlRingBase uint64,
        faultEp uint64,
        seed uint64,
        startAutoStart bool
    ) void {
        Prewarm()
        _faultEp = faultEp
        _seed = seed
        DetectHostMachine(fsImgVmo)
        Ring3PeChildLauncher.SetExpectedMachine(_hostMachine)
        CloseFsClientSession()
        _localDevReady = false
        _localDevError = 0

        if !EnsureTrackedVmo() {
            return
        }
        if !OpenSupervisorFsClientSession(fsCtrlEp, fsCtrlRingBase) {
            return
        }
        EnsureSystemKeysOnFs()
        DiscoverInstalledPackagesOnFs(startAutoStart)
    }

    /// Launches all verified installed auto-start service and bundle packages in topological `requires[]` dependency order after Base OS boot initialization completes.
    public func StartAutoStartServices() void {
        if _pkgCap <= 0 {
            return
        }
        let attempted = [_pkgCap]uint8{}
        var pass int32 = 0
        while pass < _pkgCap {
            var progressed = false
            var p int32 = 0
            while p < _pkgCap {
                if attempted[p] == 0U &&
                    _pkgActive[p] != 0U &&
                    (_pkgKinds[p] == BpkgProtocol.KindService || _pkgKinds[p] == BpkgProtocol.KindBundle) &&
                    _pkgAutoStart[p] != 0U {
                    if IsPackageReferencedByActiveService(p) {
                        attempted[p] = 1U
                    } else if AreAutoStartDependenciesReady(p) {
                        attempted[p] = 1U
                        let _ = StartDynamicServicesForPkg(p)
                        progressed = true
                    }
                }
                p = p + 1
            }
            if !progressed {
                break
            }
            pass = pass + 1
        }

        var rem int32 = 0
        while rem < _pkgCap {
            if attempted[rem] == 0U &&
                _pkgActive[rem] != 0U &&
                (_pkgKinds[rem] == BpkgProtocol.KindService || _pkgKinds[rem] == BpkgProtocol.KindBundle) &&
                _pkgAutoStart[rem] != 0U &&
                !IsPackageReferencedByActiveService(rem) {
                attempted[rem] = 1U
                let _ = StartDynamicServicesForPkg(rem)
            }
            rem = rem + 1
        }
        SipHeap.Release(attempted)
    }

    /// Reports whether every auto-start service or bundle dependency declared in <paramref name="pkgSlot"/>'s `requires[]` is already running.
    /// @param pkgSlot Installed package table index.
    /// @returns True when all required auto-start service dependencies are active.
    private func AreAutoStartDependenciesReady(pkgSlot int32) bool {
        let reqCount = _pkgReqCounts[pkgSlot]
        var r int32 = 0
        while r < reqCount {
            let depLen = _pkgReqLens[(pkgSlot * 4) + r]
            if depLen > 0 && depLen <= 48 {
                let baseOff = (pkgSlot * 192) + (r * 48)
                var k int32 = 0
                while k < depLen {
                    _depIdTmp[k] = _pkgReqIds[baseOff + k]
                    k = k + 1
                }
                let depSlot = FindInstalledPackageSlot(_depIdTmp, depLen)
                if depSlot >= 0 &&
                    depSlot != pkgSlot &&
                    (_pkgKinds[depSlot] == BpkgProtocol.KindService || _pkgKinds[depSlot] == BpkgProtocol.KindBundle) &&
                    _pkgAutoStart[depSlot] != 0U &&
                    !IsPackageReferencedByActiveService(depSlot) {
                    return false
                }
            }
            r = r + 1
        }
        return true
    }

    /// Recomputes whether an active graphical display stack owns UEFI GOP and updates Supervisor's console yield flag.
    private func UpdateConsoleGopYielded() void {
        var hasGopHolder = false
        var directInteractiveGop = false
        var hasGopClient = false
        var s int32 = 0
        while s < _svcCap {
            if _svcActive[s] != 0U {
                if _svcAcquiredGop[s] != 0U {
                    hasGopHolder = true
                    if (_svcCaps[s] & BpkgProtocol.CapUsbHid) != 0U {
                        directInteractiveGop = true
                    }
                }
                if _svcConnectedGop[s] != 0U {
                    hasGopClient = true
                }
            }
            s = s + 1
        }
        ServiceBus.SetConsoleGopYielded(directInteractiveGop || (hasGopHolder && hasGopClient))
    }

    /// Shuts down all running dynamic packaged services, detached apps, releases tracked VMOs, and closes Supervisor's FS.ROOT client session before FS.EXE stops.
    public func ShutdownAll() void {
        DetachedAppHost.ShutdownAll()
        var s int32 = 0
        while s < _svcCap {
            if _svcActive[s] != 0U {
                StopDynamicServiceSlot(s, true)
            }
            s = s + 1
        }
        var p int32 = 0
        while p < _pkgCap {
            _pkgActive[p] = 0U
            p = p + 1
        }
        CloseFsClientSession()
        if _dynTrackedVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _dynTrackedVmo, DynTrackedHandlesBase, 0UL, DynTrackedVmoBytes)
            let _ = SipAbi.CapRevoke(_dynTrackedVmo, 1UL)
            _dynTrackedVmo = 0UL
        }
        _localDevReady = false
        _localDevError = 0
        ServiceBus.SetConsoleGopYielded(false)
    }

    /// Copies <paramref name="byteLen"/> bytes from untrusted caller VMO <paramref name="callerVmo"/> into a private Supervisor-owned read-only VMO mapped at <paramref name="dstMapBase"/>, closing <paramref name="callerVmo"/> immediately to eliminate TOCTOU double-fetch races.
    /// @param callerVmo Caller-transferred VMO capability handle (always closed by this helper).
    /// @param byteLen Exact payload byte length to snapshot.
    /// @param dstMapBase Target Ring-3 virtual base address where the private read-only snapshot remains mapped on success.
    /// @param outPrivateVmo Receives the private Supervisor-owned VMO handle on success, or 0 on error.
    /// @returns RpcOk on success, or an explicit negative RPC error code.
    private func SnapshotCallerVmoToPrivate(
        callerVmo uint64,
        byteLen uint64,
        dstMapBase uint64,
        out outPrivateVmo uint64
    ) int32 {
        outPrivateVmo = 0UL
        let mapBytes = (byteLen + 4095UL) & 0xFFFFFFFFFFFFF000UL
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, callerVmo, PkgArchiveSrcMapBase, 0UL, mapBytes, SipAbi.ProtRead, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(callerVmo, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }
        var privVmo uint64 = 0UL
        if SipAbi.VmoCreate(mapBytes, out privVmo) != 0L {
            let _ = SipAbi.VmoUnmap(0UL, callerVmo, PkgArchiveSrcMapBase, 0UL, mapBytes)
            let _ = SipAbi.CapRevoke(callerVmo, 1UL)
            return SipServiceProtocol.RpcErrNoSpace
        }
        if SipAbi.VmoMap(0UL, privVmo, dstMapBase, 0UL, mapBytes, SipAbi.ProtReadWrite, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(privVmo, 1UL)
            let _ = SipAbi.VmoUnmap(0UL, callerVmo, PkgArchiveSrcMapBase, 0UL, mapBytes)
            let _ = SipAbi.CapRevoke(callerVmo, 1UL)
            return SipServiceProtocol.RpcErrNoSpace
        }
        SipAbi.MemCopy(dstMapBase, PkgArchiveSrcMapBase, byteLen)
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, callerVmo, PkgArchiveSrcMapBase, 0UL, mapBytes)
        let _ = SipAbi.CapRevoke(callerVmo, 1UL)
        if SipAbi.VmoMap(
            0UL,
            privVmo,
            dstMapBase,
            0UL,
            mapBytes,
            SipAbi.ProtRead | SipAbi.ProtReplace,
            out mapped
        ) != 0L {
            let _ = SipAbi.VmoUnmap(0UL, privVmo, dstMapBase, 0UL, mapBytes)
            let _ = SipAbi.CapRevoke(privVmo, 1UL)
            return SipServiceProtocol.RpcErrIo
        }
        outPrivateVmo = privVmo
        return SipServiceProtocol.RpcOk
    }

    /// Handles `DirOpPkgInstall`, copying the caller `.bpkg` VMO into a private read-only snapshot before verifying integrity, hybrid Ed448 + ML-DSA-87 trust chain, capability-diff gate, single-folder extraction, and service activation.
    /// @param callerDirEp Calling privileged client's SUP.DIR channel endpoint handle.
    /// @param flags Request flags (`PkgFlagApproveCapDiff` bit 0).
    /// @param archiveBytes Exact `.bpkg` archive byte length passed in `arg0`.
    /// @param outR0 Receives signing tier on success, or newly added unapproved capability bits on `RpcErrPkgCapEscalation`.
    /// @param outR1 Receives package kind on success.
    /// @param outR2 Receives 8-byte service tag on success (0 for non-services).
    /// @param outR3 Receives granted capability bitmask on success.
    /// @returns RpcOk on verified install/upgrade, or an explicit negative `RpcErrPkg*` error code.
    public func HandlePkgInstall(
        callerDirEp uint64,
        flags uint32,
        archiveBytes uint64,
        out outR0 uint64,
        out outR1 uint64,
        out outR2 uint64,
        out outR3 uint64
    ) int32 {
        outR0 = 0UL
        outR1 = 0UL
        outR2 = 0UL
        outR3 = 0UL
        var bpkgVmo uint64 = 0UL
        if !SipServiceProtocol.TryRecvHandleNonBlocking(callerDirEp, out bpkgVmo) {
            return SipServiceProtocol.RpcErrInvalid
        }
        if _fsClientEp == 0UL {
            let _ = SipAbi.CapRevoke(bpkgVmo, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }
        if archiveBytes < BpkgProtocol.HeaderBytes || archiveBytes > BpkgProtocol.MaxArchiveBytes {
            let _ = SipAbi.CapRevoke(bpkgVmo, 1UL)
            return BpkgProtocol.RpcErrPkgBadArchive
        }

        let mapBytes = (archiveBytes + 4095UL) & 0xFFFFFFFFFFFFF000UL
        var privVmo uint64 = 0UL
        let snapSt = SnapshotCallerVmoToPrivate(bpkgVmo, archiveBytes, PkgArchiveMapBase, out privVmo)
        if snapSt != SipServiceProtocol.RpcOk {
            return snapSt
        }

        EnsureSystemKeysOnFs()
        let st = VerifyAndInstallMappedArchive(
            PkgArchiveMapBase,
            archiveBytes,
            flags,
            out outR0,
            out outR1,
            out outR2,
            out outR3
        )
        let _ = SipAbi.VmoUnmap(0UL, privVmo, PkgArchiveMapBase, 0UL, mapBytes)
        let _ = SipAbi.CapRevoke(privVmo, 1UL)
        return st
    }

    /// Handles `DirOpPkgRemove`, stopping any active dynamic service, revoking capabilities, removing `/pkgs/<id>/` and grant, and optionally purging `/apps/<id>/`.
    /// @param dirRingVaddr Calling privileged client's SUP.DIR session ring virtual base address.
    /// @param name0 Byte offset of package ID inside <paramref name="dirRingVaddr"/>.
    /// @param name1 Byte length of package ID.
    /// @param flags Request flags (`PkgFlagPurgeAppData` bit 1).
    /// @returns RpcOk on clean removal, or an explicit negative RPC error code.
    public func HandlePkgRemove(dirRingVaddr uint64, name0 uint64, name1 uint64, flags uint32) int32 {
        if _fsClientEp == 0UL {
            return SipServiceProtocol.RpcErrPeerClosed
        }
        let idLen = ReadRingSlice(dirRingVaddr, name0, name1, _idTmp, 48)
        if idLen <= 0 {
            return SipServiceProtocol.RpcErrInvalid
        }
        let pkgSlot = FindInstalledPackageSlot(_idTmp, idLen)
        if pkgSlot < 0 {
            return SipServiceProtocol.RpcErrNotFound
        }

        StopAllDynamicServicesForPkg(pkgSlot, true)

        RemovePackageFilesOnFs(_idTmp, idLen, (flags & BpkgProtocol.PkgFlagPurgeAppData) != 0U)
        _pkgActive[pkgSlot] = 0U
        _pkgReqCounts[pkgSlot] = 0
        let _ = SyncFsVolume()
        return SipServiceProtocol.RpcOk
    }

    /// Handles `DirOpPkgList`, writing 128-byte installed package summaries into a caller-transferred output VMO grant (4 KB..32 KB).
    /// @param callerDirEp Calling client's SUP.DIR endpoint handle.
    /// @param reqOutBytes Optional output VMO byte capacity (0 defaults to 4096, up to 32768 for 256 packages).
    /// @param outCount Receives the number of installed package records written.
    /// @returns RpcOk on success, or an explicit negative RPC error code.
    public func HandlePkgList(callerDirEp uint64, reqOutBytes uint64, out outCount uint64) int32 {
        outCount = 0UL
        var outVmo uint64 = 0UL
        if !SipServiceProtocol.TryRecvHandleNonBlocking(callerDirEp, out outVmo) {
            return SipServiceProtocol.RpcErrInvalid
        }
        let mapBytes = if reqOutBytes >= 4096UL && reqOutBytes <= 32768UL {
            (reqOutBytes + 4095UL) & 0xFFFFFFFFFFFFF000UL
        } else {
            4096UL
        }
        let maxRecs = mapBytes / BpkgProtocol.PkgListRecordBytes
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, outVmo, PkgScratchSmallBase, 0UL, mapBytes, SipAbi.ProtReadWrite, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(outVmo, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }
        SipAbi.MemZero(PkgScratchSmallBase, mapBytes)

        var count uint64 = 0UL
        var p int32 = 0
        while p < _pkgCap && count < maxRecs {
            if _pkgActive[p] != 0U {
                let rec = PkgScratchSmallBase + (count * BpkgProtocol.PkgListRecordBytes)
                SipAbi.WriteU32(rec + 0x00UL, _pkgTiers[p])
                SipAbi.WriteU32(rec + 0x04UL, _pkgKinds[p])
                SipAbi.WriteU64(rec + 0x08UL, _pkgSvcTags[p])
                SipAbi.WriteU32(rec + 0x10UL, _pkgCaps[p])
                SipAbi.WriteU32(rec + 0x14UL, _pkgAutoStart[p])
                SipAbi.WriteU64(rec + 0x18UL, _pkgSignerFps[p])
                SipAbi.WriteU16(rec + 0x20UL, uint16(_pkgIdLens[p]))
                SipAbi.WriteU16(rec + 0x22UL, uint16(_pkgVerLens[p]))
                let svcSlot = FindDynamicServiceByPkgIdx(p)
                let svcOnline = if svcSlot >= 0 {
                    _svcHealthy[svcSlot]
                } else {
                    0U
                }
                SipAbi.WriteU32(rec + 0x24UL, svcOnline)
                WriteMemFromPool(rec + 0x28UL, _pkgIds, p * 48, _pkgIdLens[p])
                WriteMemFromPool(rec + 0x58UL, _pkgVers, p * 24, _pkgVerLens[p])
                count = count + 1UL
            }
            p = p + 1
        }
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, outVmo, PkgScratchSmallBase, 0UL, mapBytes)
        let _ = SipAbi.CapRevoke(outVmo, 1UL)
        outCount = count
        return SipServiceProtocol.RpcOk
    }

    /// Handles `DirOpPkgInfo`, writing the full 256-byte grant metadata and active service telemetry for one package into a caller output VMO grant.
    /// @param callerDirEp Calling client's SUP.DIR endpoint handle.
    /// @param dirRingVaddr Calling client's SUP.DIR session ring virtual base address.
    /// @param name0 Byte offset of package ID inside <paramref name="dirRingVaddr"/>.
    /// @param name1 Byte length of package ID.
    /// @param outR0 Receives packed active service state (low 32) and restart count (high 32).
    /// @param outR1 Receives active service session count.
    /// @returns RpcOk on success, or `RpcErrNotFound` if the package is not installed.
    public func HandlePkgInfo(
        callerDirEp uint64,
        dirRingVaddr uint64,
        name0 uint64,
        name1 uint64,
        out outR0 uint64,
        out outR1 uint64
    ) int32 {
        outR0 = 0UL
        outR1 = 0UL
        var outVmo uint64 = 0UL
        if !SipServiceProtocol.TryRecvHandleNonBlocking(callerDirEp, out outVmo) {
            return SipServiceProtocol.RpcErrInvalid
        }
        let idLen = ReadRingSlice(dirRingVaddr, name0, name1, _idTmp, 48)
        let pkgSlot = if idLen > 0 {
            FindInstalledPackageSlot(_idTmp, idLen)
        } else {
            -1
        }
        if pkgSlot < 0 {
            let _ = SipAbi.CapRevoke(outVmo, 1UL)
            return SipServiceProtocol.RpcErrNotFound
        }
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, outVmo, PkgScratchSmallBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(outVmo, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }
        SipAbi.MemZero(PkgScratchSmallBase, 4096UL)
        SerializeGrantFromSlot(pkgSlot, _grantBuf)
        var i int32 = 0
        while i < 256 {
            SipAbi.WriteU8(PkgScratchSmallBase + uint64(i), _grantBuf[i])
            i = i + 1
        }
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, outVmo, PkgScratchSmallBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(outVmo, 1UL)

        let svcSlot = FindDynamicServiceByPkgIdx(pkgSlot)
        if svcSlot >= 0 {
            outR0 = uint64(_svcHealthy[svcSlot]) | (uint64(_svcRestarts[svcSlot]) << 32)
            outR1 = uint64(_svcSessions[svcSlot])
        }
        return SipServiceProtocol.RpcOk
    }

    /// Handles `DirOpPkgPackLocal`, signing a caller-transferred PE32+ executable into a Tier-3 `.bpkg` archive using `/system/keys/local-dev.seed`.
    /// @param callerDirEp Calling privileged client's SUP.DIR endpoint handle.
    /// @param dirRingVaddr Calling privileged client's SUP.DIR session ring virtual base address.
    /// @param exeBytes Exact byte length of the source PE32+ executable (`arg0`).
    /// @param kindAndCaps Packed package kind (low 32) and capability bitmask (high 32) (`arg1`).
    /// @param serviceTag Optional 8-byte ASCII service tag (`arg2`).
    /// @param name0 Byte offset of `local.<name>` package ID inside <paramref name="dirRingVaddr"/>.
    /// @param name1 Byte length of `local.<name>` package ID.
    /// @param outArchiveLen Receives the exact generated `.bpkg` archive byte length.
    /// @returns RpcOk on success, or an explicit negative `RpcErrPkg*` error code.
    public func HandlePkgPackLocal(
        callerDirEp uint64,
        dirRingVaddr uint64,
        exeBytes uint64,
        kindAndCaps uint64,
        serviceTag uint64,
        name0 uint64,
        name1 uint64,
        out outArchiveLen uint64
    ) int32 {
        outArchiveLen = 0UL
        var exeVmo uint64 = 0UL
        var outVmo uint64 = 0UL
        let gotExe = SipServiceProtocol.TryRecvHandleNonBlocking(callerDirEp, out exeVmo)
        let gotOut = gotExe && SipServiceProtocol.TryRecvHandleNonBlocking(callerDirEp, out outVmo)
        if !gotOut {
            if exeVmo != 0UL {
                let _ = SipAbi.CapRevoke(exeVmo, 1UL)
            }
            if outVmo != 0UL {
                let _ = SipAbi.CapRevoke(outVmo, 1UL)
            }
            return SipServiceProtocol.RpcErrInvalid
        }
        if _fsClientEp == 0UL {
            let _ = SipAbi.CapRevoke(exeVmo, 1UL)
            let _ = SipAbi.CapRevoke(outVmo, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }
        EnsureSystemKeysOnFs()
        let idLen = ReadRingSlice(dirRingVaddr, name0, name1, _idTmp, 48)
        if !_localDevReady {
            let _ = SipAbi.CapRevoke(exeVmo, 1UL)
            let _ = SipAbi.CapRevoke(outVmo, 1UL)
            if _localDevError != 0 {
                return _localDevError
            }
            return SipServiceProtocol.RpcErrKeyPersistFailed
        }
        if idLen < 7 || exeBytes < 128UL || exeBytes > 2097152UL {
            let _ = SipAbi.CapRevoke(exeVmo, 1UL)
            let _ = SipAbi.CapRevoke(outVmo, 1UL)
            return BpkgProtocol.RpcErrPkgInvalidManifest
        }

        let exeMapBytes = (exeBytes + 4095UL) & 0xFFFFFFFFFFFFF000UL
        let outMapBytes uint64 = 2097152UL
        let exeBase = PkgArchiveMapBase
        let outBase = PkgArchiveMapBase + 0x200000UL
        var privExeVmo uint64 = 0UL
        let snapExeSt = SnapshotCallerVmoToPrivate(exeVmo, exeBytes, exeBase, out privExeVmo)
        if snapExeSt != SipServiceProtocol.RpcOk {
            let _ = SipAbi.CapRevoke(outVmo, 1UL)
            return snapExeSt
        }
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, outVmo, outBase, 0UL, outMapBytes, SipAbi.ProtReadWrite, out mapped) != 0L {
            let _ = SipAbi.VmoUnmap(0UL, privExeVmo, exeBase, 0UL, exeMapBytes)
            let _ = SipAbi.CapRevoke(privExeVmo, 1UL)
            let _ = SipAbi.CapRevoke(outVmo, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }

        var i int32 = 0
        while i < BpkgProtocol.Ed448KeyBytes {
            _edSeedTmp[i] = _localDevSeed[i]
            i = i + 1
        }
        i = 0
        while i < 32 {
            _mlSeedTmp[i] = _localDevSeed[BpkgProtocol.Ed448KeyBytes + i]
            i = i + 1
        }
        let kind = uint32(kindAndCaps & 0xFFFFFFFFUL)
        let caps = uint32(kindAndCaps >> 32)
        let st = BpkgArchiveAndManifest.BuildLocalDevArchive(
            exeBase,
            exeBytes,
            _hostMachine,
            _idTmp,
            idLen,
            kind,
            serviceTag,
            caps,
            _edSeedTmp,
            _mlSeedTmp,
            _localDevPub,
            1800000200UL,
            outBase,
            outMapBytes,
            out outArchiveLen
        )
        Shake256AndCrypto.ZeroBytes(_edSeedTmp, 0, BpkgProtocol.Ed448KeyBytes)
        Shake256AndCrypto.ZeroBytes(_mlSeedTmp, 0, 32)
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, outVmo, outBase, 0UL, outMapBytes)
        let _ = SipAbi.VmoUnmap(0UL, privExeVmo, exeBase, 0UL, exeMapBytes)
        let _ = SipAbi.CapRevoke(privExeVmo, 1UL)
        let _ = SipAbi.CapRevoke(outVmo, 1UL)
        return st
    }

    /// Handles `DirOpPkgResolveHandler`, finding an installed package that declares <paramref name="fmtCode"/> in `media_types`.
    /// @param dirRingVaddr Calling client's SUP.DIR session ring virtual base address (handler package ID is written to `+0x840`).
    /// @param fmtCode `FileFormatInspector` format code (e.g. `11` for `image/qoi`).
    /// @param outR0 Receives handler package kind.
    /// @param outR1 Receives handler service tag (or 0).
    /// @param outR2 Receives handler signer fingerprint.
    /// @param outR3 Receives byte length of the handler package ID written into `dirRingVaddr + 0x840`.
    /// @returns RpcOk when a declarative handler package is installed, or `RpcErrNotFound`.
    public func HandlePkgResolveHandler(
        dirRingVaddr uint64,
        fmtCode uint32,
        out outR0 uint64,
        out outR1 uint64,
        out outR2 uint64,
        out outR3 uint64
    ) int32 {
        outR0 = 0UL
        outR1 = 0UL
        outR2 = 0UL
        outR3 = 0UL
        if fmtCode == 0U {
            return SipServiceProtocol.RpcErrNotFound
        }
        var p int32 = 0
        while p < _pkgCap {
            if _pkgActive[p] != 0U {
                let mCount = _pkgMediaCounts[p]
                var m int32 = 0
                while m < mCount {
                    if _pkgMediaFmts[(p * 4) + m] == fmtCode {
                        let idLen = _pkgIdLens[p]
                        WriteMemFromPool(dirRingVaddr + SipServiceProtocol.RingPathOffset, _pkgIds, p * 48, idLen)
                        SipAbi.MemoryFence()
                        outR0 = uint64(_pkgKinds[p])
                        outR1 = _pkgSvcTags[p]
                        outR2 = _pkgSignerFps[p]
                        outR3 = uint64(idLen)
                        return SipServiceProtocol.RpcOk
                    }
                    m = m + 1
                }
            }
            p = p + 1
        }
        return SipServiceProtocol.RpcErrNotFound
    }

    /// Launches an installed foreground native `KindApp` executable in an isolated quota-bound Ring-3 task with an 8 KB shared stdio VMO, awaits exit or fault, copies output back, and revokes all resources cleanly.
    /// @param callerDirEp Caller's SUP.DIR channel endpoint handle transferring the caller's 8 KB stdio VMO grant.
    /// @param callerDirRingVaddr Mapped 4 KB caller SUP.DIR session ring base address holding the package ID in its upper path slot.
    /// @param name0 Byte offset of package ID inside <paramref name="callerDirRingVaddr"/>.
    /// @param name1 Byte length of package ID.
    /// @param outExitCode Receives signed 32-bit exit code written by the `KindApp` (zero-extended to 64 bits).
    /// @param outStdoutLen Receives exact stdout byte length written by the `KindApp`.
    /// @param outFaultKind Receives kernel FaultKind code (or `0xDEAD071E` on 5-second timeout) when the app terminated abnormally, or 0 on normal exit.
    /// @param outFaultAddr Receives faulting virtual address on abnormal fault, or 0.
    /// @returns RpcOk when execution completed (check <paramref name="outFaultKind"/> and <paramref name="outExitCode"/>), or an explicit negative RPC error code.
    public func HandlePkgRunApp(
        callerDirEp uint64,
        callerDirRingVaddr uint64,
        name0 uint64,
        name1 uint64,
        out outExitCode uint64,
        out outStdoutLen uint64,
        out outFaultKind uint64,
        out outFaultAddr uint64
    ) int32 {
        if _appRunInProgress {
            outExitCode = 0UL
            outStdoutLen = 0UL
            outFaultKind = 0UL
            outFaultAddr = 0UL
            var busyGrant uint64 = 0UL
            if SipServiceProtocol.TryRecvHandleNonBlocking(callerDirEp, out busyGrant) && busyGrant != 0UL {
                let _ = SipAbi.CapRevoke(busyGrant, 1UL)
            }
            return SipServiceProtocol.RpcErrBusy
        }
        _appRunInProgress = true
        let st = HandlePkgRunAppCore(
            callerDirEp,
            callerDirRingVaddr,
            name0,
            name1,
            out outExitCode,
            out outStdoutLen,
            out outFaultKind,
            out outFaultAddr
        )
        _appRunInProgress = false
        return st
    }

    /// Executes one non-reentrant foreground `KindApp` launch using Supervisor's shared app stdio and directory scratch mappings.
    /// @param callerDirEp Calling client's SUP.DIR endpoint handle.
    /// @param callerDirRingVaddr Calling client's SUP.DIR session ring virtual base address.
    /// @param name0 Byte offset of package ID inside <paramref name="callerDirRingVaddr"/>.
    /// @param name1 Byte length of package ID.
    /// @param outExitCode Receives signed 32-bit exit code written by the `KindApp`.
    /// @param outStdoutLen Receives exact stdout byte length written by the `KindApp`.
    /// @param outFaultKind Receives kernel FaultKind code on abnormal exit, or 0.
    /// @param outFaultAddr Receives faulting virtual address on abnormal exit, or 0.
    /// @returns RpcOk when execution completed, or a negative RPC error code.
    private func HandlePkgRunAppCore(
        callerDirEp uint64,
        callerDirRingVaddr uint64,
        name0 uint64,
        name1 uint64,
        out outExitCode uint64,
        out outStdoutLen uint64,
        out outFaultKind uint64,
        out outFaultAddr uint64
    ) int32 {
        outExitCode = 0UL
        outStdoutLen = 0UL
        outFaultKind = 0UL
        outFaultAddr = 0UL

        var callerStdioGrant uint64 = 0UL
        if !SipServiceProtocol.TryRecvHandleNonBlocking(callerDirEp, out callerStdioGrant) || callerStdioGrant == 0UL {
            if callerStdioGrant != 0UL {
                let _ = SipAbi.CapRevoke(callerStdioGrant, 1UL)
            }
            return SipServiceProtocol.RpcErrInvalid
        }

        let idLen = ReadRingSlice(callerDirRingVaddr, name0, name1, _idTmp, 48)
        if idLen < 3 {
            let _ = SipAbi.CapRevoke(callerStdioGrant, 1UL)
            return SipServiceProtocol.RpcErrInvalid
        }

        let pkgSlot = FindInstalledPackageSlot(_idTmp, idLen)
        if pkgSlot < 0 {
            let _ = SipAbi.CapRevoke(callerStdioGrant, 1UL)
            return SipServiceProtocol.RpcErrNotFound
        }
        if _pkgKinds[pkgSlot] != BpkgProtocol.KindApp {
            let _ = SipAbi.CapRevoke(callerStdioGrant, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }

        var mapped uint64 = 0UL
        let mapCallerSt = SipAbi.VmoMap(
            0UL,
            callerStdioGrant,
            AppStdioMapBase,
            0UL,
            KindAppStdio.StdioVmoBytes,
            SipAbi.ProtReadWrite,
            out mapped
        )
        if mapCallerSt != 0L {
            let _ = SipAbi.CapRevoke(callerStdioGrant, 1UL)
            return SipServiceProtocol.RpcErrInvalid
        }
        if SipAbi.ReadU64(AppStdioMapBase + 0x00UL) != KindAppStdio.AppStdioMagic {
            let _ = SipAbi.VmoUnmap(0UL, callerStdioGrant, AppStdioMapBase, 0UL, KindAppStdio.StdioVmoBytes)
            let _ = SipAbi.CapRevoke(callerStdioGrant, 1UL)
            return SipServiceProtocol.RpcErrInvalid
        }

        var exeInode uint32 = 0U
        var exeBytes uint64 = 0UL
        if !LookupInstalledEntryInode(pkgSlot, out exeInode, out exeBytes) || exeInode == 0U || exeBytes < 128UL {
            let _ = SipAbi.VmoUnmap(0UL, callerStdioGrant, AppStdioMapBase, 0UL, KindAppStdio.StdioVmoBytes)
            let _ = SipAbi.CapRevoke(callerStdioGrant, 1UL)
            return SipServiceProtocol.RpcErrNotFound
        }

        var exeRoVmo uint64 = 0UL
        var readBytes uint64 = 0UL
        if !FsReadFileRoVmoByInode(exeInode, out exeRoVmo, out readBytes) || exeRoVmo == 0UL || readBytes < 128UL {
            if exeRoVmo != 0UL {
                let _ = SipAbi.CapRevoke(exeRoVmo, 1UL)
            }
            let _ = SipAbi.VmoUnmap(0UL, callerStdioGrant, AppStdioMapBase, 0UL, KindAppStdio.StdioVmoBytes)
            let _ = SipAbi.CapRevoke(callerStdioGrant, 1UL)
            return SipServiceProtocol.RpcErrIo
        }

        var appStdioVmo uint64 = 0UL
        var childStdioGrant uint64 = 0UL
        var dirRingVmo uint64 = 0UL
        var supDirEp uint64 = 0UL
        var childDirEp uint64 = 0UL
        var dirRingGrant uint64 = 0UL
        var waitVmo uint64 = 0UL
        var trackedVmo uint64 = 0UL
        let ringRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer

        var setupOk = SipAbi.VmoCreate(KindAppStdio.StdioVmoBytes, out appStdioVmo) == 0L
        if setupOk {
            let stMap = SipAbi.VmoMap(
                0UL,
                appStdioVmo,
                AppStdioChildMapBase,
                0UL,
                KindAppStdio.StdioVmoBytes,
                SipAbi.ProtReadWrite,
                out mapped
            )
            setupOk = stMap == 0L
        }
        if setupOk {
            setupOk = SipAbi.VmoGrant(appStdioVmo, ringRights, out childStdioGrant) == 0L
        }
        if setupOk {
            setupOk = SipAbi.VmoCreate(4096UL, out dirRingVmo) == 0L
        }
        if setupOk {
            let stDir = SipAbi.VmoMap(0UL, dirRingVmo, AppDirRingBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped)
            setupOk = stDir == 0L
        }
        if setupOk {
            setupOk = SipAbi.ChannelCreate(dirRingVmo, 16UL, out supDirEp, out childDirEp) == 0L
        }
        if setupOk {
            setupOk = SipAbi.VmoGrant(dirRingVmo, ringRights, out dirRingGrant) == 0L
        }
        if setupOk {
            setupOk = SipAbi.VmoCreate(4096UL, out waitVmo) == 0L
        }
        if setupOk {
            let stW = SipAbi.VmoMap(0UL, waitVmo, AppWaitSetBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped)
            setupOk = stW == 0L
        }
        if setupOk {
            setupOk = SipAbi.VmoCreate(4096UL, out trackedVmo) == 0L
        }
        if setupOk {
            let stT = SipAbi.VmoMap(
                0UL,
                trackedVmo,
                AppTrackedHandlesBase,
                0UL,
                4096UL,
                SipAbi.ProtReadWrite,
                out mapped
            )
            setupOk = stT == 0L
        }

        if !setupOk {
            let _ = SipAbi.CapRevoke(exeRoVmo, 1UL)
            CleanupAppRunResources(
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                trackedVmo,
                waitVmo,
                dirRingVmo,
                supDirEp,
                childDirEp,
                dirRingGrant,
                appStdioVmo,
                childStdioGrant,
                0UL,
                0UL,
                0UL
            )
            let _ = SipAbi.VmoUnmap(0UL, callerStdioGrant, AppStdioMapBase, 0UL, KindAppStdio.StdioVmoBytes)
            let _ = SipAbi.CapRevoke(callerStdioGrant, 1UL)
            return SipServiceProtocol.RpcErrNoSpace
        }

        let pkgCaps = _pkgCaps[pkgSlot]
        let bootInfoAddr = ServiceBus.GetBootInfoVaddr()
        let rawTsc = if bootInfoAddr != 0UL {
            SipAbi.ReadU64(bootInfoAddr + 0x10UL)
        } else {
            0UL
        }
        let tscHz = if rawTsc >= 1000000UL {
            rawTsc
        } else {
            2000000000UL
        }

        SipAbi.MemCopy(AppStdioChildMapBase, AppStdioMapBase, KindAppStdio.StdioVmoBytes)
        SipAbi.WriteU64(AppStdioChildMapBase + KindAppStdio.OffGrantedCaps, uint64(pkgCaps))
        SipAbi.WriteU64(AppStdioChildMapBase + KindAppStdio.OffTscHz, tscHz)
        SipAbi.WriteU64(AppStdioChildMapBase + KindAppStdio.OffBootUtcSec, UtcWallClock.NowUnixSeconds())
        SipAbi.WriteU64(AppStdioChildMapBase + KindAppStdio.OffBootUtcTsc, SipAbi.ReadTsc())
        SipAbi.WriteU64(AppStdioChildMapBase + KindAppStdio.OffUtcFlags, uint64(UtcWallClock.SourceFlags))
        HardwareCsprng.CopyPlatformExt(
            ServiceBus.GetPlatformExtVaddr(),
            AppStdioChildMapBase + KindAppStdio.OffPlatformExt
        )
        SipAbi.MemoryFence()
        SipServiceProtocol.InitSessionRing(AppDirRingBase, 1U)
        SipAbi.MemZero(AppTrackedHandlesBase, 4096UL)

        var scopedAppEp uint64 = 0UL
        var scopedAppRingVmo uint64 = 0UL
        var scopedAppRingGrant uint64 = 0UL
        let grantStorage = (pkgCaps & BpkgProtocol.CapStorageApp) != 0U
        if grantStorage {
            if !MintScopedAppFsSession(pkgSlot, out scopedAppEp, out scopedAppRingVmo, out scopedAppRingGrant) {
                let _ = SipAbi.CapRevoke(exeRoVmo, 1UL)
                CleanupAppRunResources(
                    0UL,
                    0UL,
                    0UL,
                    0UL,
                    0UL,
                    trackedVmo,
                    waitVmo,
                    dirRingVmo,
                    supDirEp,
                    childDirEp,
                    dirRingGrant,
                    appStdioVmo,
                    childStdioGrant,
                    0UL,
                    0UL,
                    0UL
                )
                let _ = SipAbi.VmoUnmap(0UL, callerStdioGrant, AppStdioMapBase, 0UL, KindAppStdio.StdioVmoBytes)
                let _ = SipAbi.CapRevoke(callerStdioGrant, 1UL)
                return SipServiceProtocol.RpcErrIo
            }
        }

        let launchTag = 0x3B600000UL + _nextDynLaunchSeq
        _nextDynLaunchSeq = _nextDynLaunchSeq + 1UL
        var trackedCount uint64 = 0UL
        var taskCap uint64 = 0UL
        var threadCap uint64 = 0UL
        var supBootEp uint64 = 0UL
        var bootRingVmo uint64 = 0UL
        let launched = Ring3PeChildLauncher.LaunchPeChildWithQuota(
            exeRoVmo,
            readBytes,
            0UL,
            _faultEp,
            launchTag,
            0UL,
            AppMaxFrames,
            AppMaxHandles,
            AppMaxThreads,
            AppTrackedHandlesBase,
            out trackedCount,
            out taskCap,
            out threadCap,
            out supBootEp,
            out bootRingVmo
        )
        let _ = SipAbi.CapRevoke(exeRoVmo, 1UL)
        if !launched {
            CleanupAppRunResources(
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                trackedVmo,
                waitVmo,
                dirRingVmo,
                supDirEp,
                childDirEp,
                dirRingGrant,
                appStdioVmo,
                childStdioGrant,
                scopedAppEp,
                scopedAppRingVmo,
                scopedAppRingGrant
            )
            let _ = SipAbi.VmoUnmap(0UL, callerStdioGrant, AppStdioMapBase, 0UL, KindAppStdio.StdioVmoBytes)
            let _ = SipAbi.CapRevoke(callerStdioGrant, 1UL)
            return SipServiceProtocol.RpcErrIo
        }

        var sentOk = SipServiceProtocol.SendHandleBlocking(supBootEp, childStdioGrant)
        if sentOk {
            childStdioGrant = 0UL
            sentOk = SipServiceProtocol.SendHandleBlocking(supBootEp, childDirEp)
        }
        if sentOk {
            childDirEp = 0UL
            sentOk = SipServiceProtocol.SendHandleBlocking(supBootEp, dirRingGrant)
        }
        if sentOk {
            dirRingGrant = 0UL
        }
        if sentOk && grantStorage {
            sentOk = SipServiceProtocol.SendHandleBlocking(supBootEp, scopedAppEp)
            if sentOk {
                scopedAppEp = 0UL
                sentOk = SipServiceProtocol.SendHandleBlocking(supBootEp, scopedAppRingGrant)
                if sentOk {
                    scopedAppRingGrant = 0UL
                }
            }
        }

        if !sentOk {
            CleanupAppRunResources(
                taskCap,
                threadCap,
                supBootEp,
                bootRingVmo,
                trackedCount,
                trackedVmo,
                waitVmo,
                dirRingVmo,
                supDirEp,
                childDirEp,
                dirRingGrant,
                appStdioVmo,
                childStdioGrant,
                scopedAppEp,
                scopedAppRingVmo,
                scopedAppRingGrant
            )
            let _ = SipAbi.VmoUnmap(0UL, callerStdioGrant, AppStdioMapBase, 0UL, KindAppStdio.StdioVmoBytes)
            let _ = SipAbi.CapRevoke(callerStdioGrant, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }

        SipAbi.WriteU64(AppWaitSetBase + 0x00UL, threadCap)
        SipAbi.WriteU64(AppWaitSetBase + 0x08UL, supDirEp)
        SipAbi.WriteU64(AppWaitSetBase + 0x10UL, _faultEp)
        SipAbi.MemoryFence()

        let startTsc = SipAbi.ReadTsc()
        let maxWaitTicks = tscHz * 5UL
        let sliceTicks = tscHz / 50UL
        var done = false
        while !done {
            let didApp = DrainAppDirectoryEndpoint(pkgSlot, supDirEp, AppDirRingBase, pkgCaps)
            let didDyn = DrainDynamicServiceDirectoryEndpoints()
            if ServiceBus.TryConsumeFaultForTag(launchTag, out outFaultKind, out outFaultAddr) {
                done = true
                break
            }
            var thIdx uint64 = 0UL
            let pollSt = SipAbi.WaitSetWait(0UL, threadCap, 1UL, SipAbi.WaitAny, 0UL, out thIdx)
            if pollSt == 0L {
                let _ = ServiceBus.TryConsumeFaultForTag(launchTag, out outFaultKind, out outFaultAddr)
                done = true
                break
            }
            let elapsed = SipAbi.ReadTsc() - startTsc
            if elapsed >= maxWaitTicks {
                outFaultKind = 0xDEAD071EUL
                done = true
                break
            }
            if !didApp && !didDyn {
                var wIdx uint64 = 0UL
                let _ = SipAbi.WaitSetWait(waitVmo, 0UL, 3UL, SipAbi.WaitAny, sliceTicks, out wIdx)
            }
        }

        SipAbi.MemoryFence()
        outExitCode = uint64(SipAbi.ReadU32(AppStdioChildMapBase + KindAppStdio.OffExitCode))
        outStdoutLen = uint64(SipAbi.ReadU32(AppStdioChildMapBase + KindAppStdio.OffStdoutLen))
        if outStdoutLen > uint64(KindAppStdio.StdoutMaxBytes) {
            outStdoutLen = uint64(KindAppStdio.StdoutMaxBytes)
        }
        SipAbi.MemCopy(AppStdioMapBase, AppStdioChildMapBase, KindAppStdio.StdioVmoBytes)
        SipAbi.MemoryFence()

        CleanupAppRunResources(
            taskCap,
            threadCap,
            supBootEp,
            bootRingVmo,
            trackedCount,
            trackedVmo,
            waitVmo,
            dirRingVmo,
            supDirEp,
            childDirEp,
            dirRingGrant,
            appStdioVmo,
            childStdioGrant,
            scopedAppEp,
            scopedAppRingVmo,
            scopedAppRingGrant
        )
        let _ = SipAbi.VmoUnmap(0UL, callerStdioGrant, AppStdioMapBase, 0UL, KindAppStdio.StdioVmoBytes)
        let _ = SipAbi.CapRevoke(callerStdioGrant, 1UL)
        return SipServiceProtocol.RpcOk
    }

    /// Returns Supervisor's fault channel endpoint handle for child task launches.
    /// @returns Fault channel endpoint handle.
    public func GetFaultEp() uint64 -> _faultEp

    /// Allocates the next globally unique dynamic launch sequence identifier.
    /// @returns Monotonic sequence identifier.
    public func NextLaunchSeq() uint64 {
        let seq = _nextDynLaunchSeq
        _nextDynLaunchSeq = _nextDynLaunchSeq + 1UL
        return seq
    }

    /// Resolves an installed `KindApp` package identifier into its table slot and granted capability bitmask.
    /// @param id UTF-8 package ID buffer.
    /// @param idLen Exact byte length of <paramref name="id"/>.
    /// @param outPkgSlot Receives the resolved installed package slot index.
    /// @param outPkgCaps Receives the package's granted capability bitmask.
    /// @returns RpcOk when found and of kind `KindApp`, or a negative RPC error code.
    public func ResolveInstalledKindApp(id[]uint8, idLen int32, out outPkgSlot int32, out outPkgCaps uint32) int32 {
        outPkgSlot = -1
        outPkgCaps = 0U
        let slot = FindInstalledPackageSlot(id, idLen)
        if slot < 0 {
            return SipServiceProtocol.RpcErrNotFound
        }
        if _pkgKinds[slot] != BpkgProtocol.KindApp {
            return SipServiceProtocol.RpcErrDenied
        }
        outPkgSlot = slot
        outPkgCaps = _pkgCaps[slot]
        return SipServiceProtocol.RpcOk
    }

    /// Opens a read-only executable VMO handle for an installed package's host entry binary.
    /// @param pkgSlot Installed package slot index.
    /// @param outExeRoVmo Receives the read-only VMO handle on success.
    /// @param outBytes Receives the executable byte length on success.
    /// @returns RpcOk on success, or a negative RPC error code.
    public func LoadInstalledAppExecutable(pkgSlot int32, out outExeRoVmo uint64, out outBytes uint64) int32 {
        outExeRoVmo = 0UL
        outBytes = 0UL
        var exeInode uint32 = 0U
        var exeBytes uint64 = 0UL
        if !LookupInstalledEntryInode(pkgSlot, out exeInode, out exeBytes) || exeInode == 0U || exeBytes < 128UL {
            return SipServiceProtocol.RpcErrNotFound
        }
        var exeRoVmo uint64 = 0UL
        var readBytes uint64 = 0UL
        if !FsReadFileRoVmoByInode(exeInode, out exeRoVmo, out readBytes) || exeRoVmo == 0UL || readBytes < 128UL {
            if exeRoVmo != 0UL {
                let _ = SipAbi.CapRevoke(exeRoVmo, 1UL)
            }
            return SipServiceProtocol.RpcErrIo
        }
        outExeRoVmo = exeRoVmo
        outBytes = readBytes
        return SipServiceProtocol.RpcOk
    }

    /// Drains all requests on a foreground or detached `KindApp`'s filtered SUP.DIR endpoint, enforcing its static capability mask.
    /// @param pkgSlot Installed package table slot index.
    /// @param dirEp Supervisor-side filtered SUP.DIR channel endpoint.
    /// @param ringAddr Mapped 4 KB filtered SUP.DIR session ring base address.
    /// @param caps Static capability bitmask granted to the `KindApp`.
    /// @returns True when at least one request was processed.
    public func DrainAppDirectoryEndpoint(pkgSlot int32, dirEp uint64, ringAddr uint64, caps uint32) bool {
        var processed = false
        var opCode uint32 = 0U
        var flags uint32 = 0U
        var reqId uint64 = 0UL
        var arg0 uint64 = 0UL
        var arg1 uint64 = 0UL
        var arg2 uint64 = 0UL
        var arg3 uint64 = 0UL
        var name0 uint64 = 0UL
        var name1 uint64 = 0UL

        var drained int32 = 0
        while drained < 64 && SipServiceProtocol.TryPopRequest(
            ringAddr,
            out opCode,
            out flags,
            out reqId,
            out arg0,
            out arg1,
            out arg2,
            out arg3,
            out name0,
            out name1
        ) {
            drained = drained + 1
            processed = true
            if opCode == SipServiceProtocol.DirOpConnect {
                var srvEp uint64 = 0UL
                var srvRing uint64 = 0UL
                let gotEp = SipServiceProtocol.TryRecvHandleNonBlocking(dirEp, out srvEp)
                let gotRing = gotEp && SipServiceProtocol.TryRecvHandleNonBlocking(dirEp, out srvRing)
                if !gotRing {
                    if srvEp != 0UL {
                        let _ = SipAbi.CapRevoke(srvEp, 0UL)
                    }
                    if srvRing != 0UL {
                        let _ = SipAbi.CapRevoke(srvRing, 1UL)
                    }
                    let _ = SipServiceProtocol.PushResponseAndSignal(
                        dirEp,
                        ringAddr,
                        SipServiceProtocol.RpcErrInvalid,
                        reqId,
                        0UL,
                        0UL,
                        0UL,
                        0UL
                    )
                } else if !IsServiceConnectAllowed(pkgSlot, arg0, caps) {
                    let _ = SipAbi.CapRevoke(srvEp, 0UL)
                    let _ = SipAbi.CapRevoke(srvRing, 1UL)
                    let _ = SipServiceProtocol.PushResponseAndSignal(
                        dirEp,
                        ringAddr,
                        SipServiceProtocol.RpcErrDenied,
                        reqId,
                        0UL,
                        0UL,
                        0UL,
                        0UL
                    )
                } else {
                    let st = ServiceBus.ForwardBrokeredClient(arg0, srvEp, srvRing, uint64(caps))
                    let _ = SipServiceProtocol.PushResponseAndSignal(dirEp, ringAddr, st, reqId, 0UL, 0UL, 0UL, 0UL)
                }
            } else if opCode == BpkgProtocol.DirOpOpenPkgRoot {
                var r0 uint64 = 0UL
                let st = HandleOpenPkgRootForPkgSlot(pkgSlot, dirEp, out r0)
                let _ = SipServiceProtocol.PushResponseAndSignal(dirEp, ringAddr, st, reqId, r0, 0UL, 0UL, 0UL)
            } else if opCode == BpkgProtocol.DirOpAcquireGopFramebuffer {
                var r0 uint64 = 0UL
                var r1 uint64 = 0UL
                var r2 uint64 = 0UL
                var r3 uint64 = 0UL
                let st = HandleAcquireGopFramebuffer(dirEp, caps, out r0, out r1, out r2, out r3)
                let _ = SipServiceProtocol.PushResponseAndSignal(dirEp, ringAddr, st, reqId, r0, r1, r2, r3)
            } else if opCode == SipServiceProtocol.DirOpSystemControl && arg0 == 8UL {
                var r0 uint64 = 0UL
                var r1 uint64 = 0UL
                var r2 uint64 = 0UL
                var r3 uint64 = 0UL
                let st = ServiceBus.HandleSystemControl(
                    dirEp,
                    ringAddr,
                    reqId,
                    arg0,
                    arg1,
                    out r0,
                    out r1,
                    out r2,
                    out r3
                )
                let _ = SipServiceProtocol.PushResponseAndSignal(dirEp, ringAddr, st, reqId, r0, r1, r2, r3)
            } else if opCode == BpkgProtocol.DirOpPkgList {
                if (caps & BpkgProtocol.CapSysShell) == 0U {
                    var deniedVmo uint64 = 0UL
                    if SipServiceProtocol.TryRecvHandleNonBlocking(dirEp, out deniedVmo) && deniedVmo != 0UL {
                        let _ = SipAbi.CapRevoke(deniedVmo, 1UL)
                    }
                    let _ = SipServiceProtocol.PushResponseAndSignal(
                        dirEp,
                        ringAddr,
                        SipServiceProtocol.RpcErrDenied,
                        reqId,
                        0UL,
                        0UL,
                        0UL,
                        0UL
                    )
                } else {
                    var count uint64 = 0UL
                    let st = HandlePkgList(dirEp, arg0, out count)
                    let _ = SipServiceProtocol.PushResponseAndSignal(dirEp, ringAddr, st, reqId, count, 0UL, 0UL, 0UL)
                }
            } else if opCode == SipServiceProtocol.DirOpListServices {
                if (caps & BpkgProtocol.CapSysShell) == 0U {
                    var deniedVmo uint64 = 0UL
                    if SipServiceProtocol.TryRecvHandleNonBlocking(dirEp, out deniedVmo) && deniedVmo != 0UL {
                        let _ = SipAbi.CapRevoke(deniedVmo, 1UL)
                    }
                    let _ = SipServiceProtocol.PushResponseAndSignal(
                        dirEp,
                        ringAddr,
                        SipServiceProtocol.RpcErrDenied,
                        reqId,
                        0UL,
                        0UL,
                        0UL,
                        0UL
                    )
                } else {
                    var count uint64 = 0UL
                    let st = ServiceBus.HandleListServices(dirEp, out count)
                    let _ = SipServiceProtocol.PushResponseAndSignal(dirEp, ringAddr, st, reqId, count, 0UL, 0UL, 0UL)
                }
            } else if opCode == BpkgProtocol.DirOpPkgRunApp {
                var deniedVmo uint64 = 0UL
                if SipServiceProtocol.TryRecvHandleNonBlocking(dirEp, out deniedVmo) && deniedVmo != 0UL {
                    let _ = SipAbi.CapRevoke(deniedVmo, 1UL)
                }
                let _ = SipServiceProtocol.PushResponseAndSignal(
                    dirEp,
                    ringAddr,
                    SipServiceProtocol.RpcErrDenied,
                    reqId,
                    0UL,
                    0UL,
                    0UL,
                    0UL
                )
            } else {
                let _ = SipServiceProtocol.PushResponseAndSignal(
                    dirEp,
                    ringAddr,
                    SipServiceProtocol.RpcErrDenied,
                    reqId,
                    0UL,
                    0UL,
                    0UL,
                    0UL
                )
            }
        }
        return processed
    }

    /// Revokes and unmaps every task, thread, channel, and VMO resource allocated for one foreground `KindApp` run.
    /// @param taskCap Child task capability handle, or 0.
    /// @param threadCap Child thread capability handle, or 0.
    /// @param supBootEp Supervisor bootstrap channel endpoint handle, or 0.
    /// @param bootRingVmo Bootstrap channel ring VMO handle, or 0.
    /// @param trackedCount Number of tracked PE section VMOs recorded at <see cref="AppTrackedHandlesBase"/>.
    /// @param trackedVmo 4 KB tracked-handles VMO handle, or 0.
    /// @param waitVmo 4 KB WaitSetWait VMO handle, or 0.
    /// @param dirRingVmo Filtered SUP.DIR ring VMO handle, or 0.
    /// @param supDirEp Supervisor filtered SUP.DIR endpoint handle, or 0.
    /// @param childDirEp Unsent child SUP.DIR endpoint handle, or 0.
    /// @param dirRingGrant Unsent child SUP.DIR ring VMO grant, or 0.
    /// @param appStdioVmo Supervisor-owned 8 KB child stdio VMO handle, or 0.
    /// @param childStdioGrant Unsent child stdio VMO grant, or 0.
    /// @param scopedAppEp Unsent scoped app FS endpoint handle, or 0.
    /// @param scopedAppRingVmo Root scoped app FS ring VMO handle, or 0.
    /// @param scopedAppRingGrant Unsent child scoped app FS ring grant, or 0.
    private func CleanupAppRunResources(
        taskCap uint64,
        threadCap uint64,
        supBootEp uint64,
        bootRingVmo uint64,
        trackedCount uint64,
        trackedVmo uint64,
        waitVmo uint64,
        dirRingVmo uint64,
        supDirEp uint64,
        childDirEp uint64,
        dirRingGrant uint64,
        appStdioVmo uint64,
        childStdioGrant uint64,
        scopedAppEp uint64,
        scopedAppRingVmo uint64,
        scopedAppRingGrant uint64
    ) void {
        if threadCap != 0UL {
            let _ = SipAbi.CapRevoke(threadCap, 0UL)
        }
        if taskCap != 0UL {
            let _ = SipAbi.CapRevoke(taskCap, 0UL)
        }
        if supBootEp != 0UL {
            let _ = SipAbi.CapRevoke(supBootEp, 0UL)
        }
        if bootRingVmo != 0UL {
            let _ = SipAbi.CapRevoke(bootRingVmo, 1UL)
        }
        if trackedCount > 0UL && trackedVmo != 0UL {
            Ring3PeChildLauncher.CleanupTrackedVmos(AppTrackedHandlesBase, trackedCount)
        }
        if trackedVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, trackedVmo, AppTrackedHandlesBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(trackedVmo, 1UL)
        }
        if waitVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, waitVmo, AppWaitSetBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(waitVmo, 1UL)
        }
        if childStdioGrant != 0UL {
            let _ = SipAbi.CapRevoke(childStdioGrant, 1UL)
        }
        if appStdioVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, appStdioVmo, AppStdioChildMapBase, 0UL, KindAppStdio.StdioVmoBytes)
            let _ = SipAbi.CapRevoke(appStdioVmo, 1UL)
        }
        if scopedAppEp != 0UL {
            let _ = SipAbi.CapRevoke(scopedAppEp, 0UL)
        }
        if scopedAppRingGrant != 0UL {
            let _ = SipAbi.CapRevoke(scopedAppRingGrant, 1UL)
        }
        if scopedAppRingVmo != 0UL {
            let _ = SipAbi.CapRevoke(scopedAppRingVmo, 1UL)
        }
        if childDirEp != 0UL {
            let _ = SipAbi.CapRevoke(childDirEp, 0UL)
        }
        if dirRingGrant != 0UL {
            let _ = SipAbi.CapRevoke(dirRingGrant, 1UL)
        }
        if supDirEp != 0UL {
            let _ = SipAbi.CapRevoke(supDirEp, 0UL)
        }
        if dirRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, dirRingVmo, AppDirRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(dirRingVmo, 1UL)
        }
    }

    /// Linearly forwards a brokered client session to a running dynamic packaged service matching <paramref name="targetServiceTag"/>.
    /// @param targetServiceTag 8-byte ASCII service tag.
    /// @param serverEp Server-side client channel endpoint handle.
    /// @param serverRingGrant Server-side 4 KB client session ring VMO grant.
    /// @param callerCapMask Supervisor-stamped caller capability mask passed in `arg0`.
    /// @returns RpcOk when accepted, `RpcErrPeerClosed` when registered but offline, or `RpcErrNotFound`.
    public func TryAcceptDynamicClient(
        targetServiceTag uint64,
        serverEp uint64,
        serverRingGrant uint64,
        callerCapMask uint64
    ) int32 {
        let slot = FindDynamicServiceByTag(targetServiceTag)
        if slot < 0 {
            let _ = SipAbi.CapRevoke(serverEp, 0UL)
            let _ = SipAbi.CapRevoke(serverRingGrant, 1UL)
            return SipServiceProtocol.RpcErrNotFound
        }
        if _svcHealthy[slot] == 0U || _svcCtrlEp[slot] == 0UL {
            let _ = SipAbi.CapRevoke(serverEp, 0UL)
            let _ = SipAbi.CapRevoke(serverRingGrant, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }
        if !SipServiceProtocol.SendHandleBlocking(_svcCtrlEp[slot], serverEp) {
            let _ = SipAbi.CapRevoke(serverEp, 0UL)
            let _ = SipAbi.CapRevoke(serverRingGrant, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }
        if !SipServiceProtocol.SendHandleBlocking(_svcCtrlEp[slot], serverRingGrant) {
            let _ = SipAbi.CapRevoke(serverRingGrant, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _svcCtrlEp[slot],
            DynCtrlRingVaddr(slot),
            SipServiceProtocol.CtrlOpAcceptClient,
            0U,
            ServiceBus.AllocCtrlReqId(),
            callerCapMask,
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
        if st == SipServiceProtocol.RpcOk {
            _svcSessions[slot] = _svcSessions[slot] + 1U
        }
        return st
    }

    /// Appends 32-byte service descriptors for active dynamic services (including `KindBundle` components) and stopped `KindService` packages into the `DirOpListServices` scratch buffer.
    /// @param scratchBase Mapped virtual base address of the 4 KB `DirOpListServices` output VMO.
    /// @param startCount Current service descriptor count before dynamic services.
    /// @returns Updated total service descriptor count.
    public func AppendServiceDescriptors(scratchBase uint64, startCount uint64) uint64 {
        var count = startCount
        var s int32 = 0
        while s < _svcCap && count < 128UL {
            if _svcActive[s] != 0U && _svcTag[s] != 0UL {
                let off = count * 0x20UL
                SipAbi.WriteU64(scratchBase + off + 0x00UL, _svcTag[s])
                SipAbi.WriteU64(scratchBase + off + 0x08UL, _svcLaunchTag[s])
                SipAbi.WriteU32(scratchBase + off + 0x10UL, _svcRestarts[s])
                SipAbi.WriteU32(scratchBase + off + 0x14UL, _svcSessions[s])
                SipAbi.WriteU32(scratchBase + off + 0x18UL, _svcHealthy[s])
                SipAbi.WriteU32(scratchBase + off + 0x1CUL, 0U)
                count = count + 1UL
            }
            s = s + 1
        }
        var p int32 = 0
        while p < _pkgCap && count < 128UL {
            if _pkgActive[p] != 0U &&
                _pkgKinds[p] == BpkgProtocol.KindService &&
                _pkgSvcTags[p] != 0UL &&
                FindDynamicServiceByPkgIdx(p) < 0 {
                let off = count * 0x20UL
                SipAbi.WriteU64(scratchBase + off + 0x00UL, _pkgSvcTags[p])
                SipAbi.WriteU64(scratchBase + off + 0x08UL, 0UL)
                SipAbi.WriteU32(scratchBase + off + 0x10UL, 0U)
                SipAbi.WriteU32(scratchBase + off + 0x14UL, 0U)
                SipAbi.WriteU32(scratchBase + off + 0x18UL, 0U)
                SipAbi.WriteU32(scratchBase + off + 0x1CUL, 0U)
                count = count + 1UL
            }
            p = p + 1
        }
        return count
    }

    /// Handles `service start|stop|restart <tag>` lifecycle commands for installed dynamic service packages.
    /// @param serviceTag 8-byte ASCII service tag.
    /// @param action Lifecycle verb (`1`=start, `2`=stop, `3`=restart).
    /// @returns RpcOk on success, or an explicit negative RPC error code.
    public func ControlDynamicService(serviceTag uint64, action uint64) int32 {
        let pkgSlot = FindPackageByServiceTag(serviceTag)
        if pkgSlot < 0 {
            return SipServiceProtocol.RpcErrNotFound
        }
        let svcSlot = FindDynamicServiceByPkgIdx(pkgSlot)
        if action == 1UL {
            if svcSlot >= 0 && _svcHealthy[svcSlot] != 0U {
                return SipServiceProtocol.RpcOk
            }
            return if StartDynamicServiceForPkg(pkgSlot, 0U) {
                SipServiceProtocol.RpcOk
            } else {
                SipServiceProtocol.RpcErrIo
            }
        }
        if action == 2UL || action == 3UL {
            let prevRestarts = if svcSlot >= 0 {
                _svcRestarts[svcSlot]
            } else {
                0U
            }
            if svcSlot >= 0 {
                StopDynamicServiceSlot(svcSlot, true)
            }
            if action == 2UL {
                return SipServiceProtocol.RpcOk
            }
            return if StartDynamicServiceForPkg(pkgSlot, prevRestarts + 1U) {
                SipServiceProtocol.RpcOk
            } else {
                SipServiceProtocol.RpcErrIo
            }
        }
        return SipServiceProtocol.RpcErrInvalid
    }

    /// Handles a Ring-0 fault notification for a dynamic packaged service by tearing it down and respawning from `/pkgs/<id>/` on BasaltFS.
    /// @param faultingTag 64-bit launch correlation tag read from FaultRecord.FaultingTask.
    /// @returns True when <paramref name="faultingTag"/> matched an active dynamic service.
    public func TryHandleServiceFault(faultingTag uint64) bool {
        var s int32 = 0
        while s < _svcCap {
            if _svcActive[s] != 0U && _svcLaunchTag[s] == faultingTag {
                let pkgSlot = _svcPkgIdx[s]
                let compIdx = _svcCompIdx[s]
                let prevRestarts = _svcRestarts[s]
                let consec = _svcConsecFaults[s] + 1U
                StopDynamicServiceSlot(s, false)
                if pkgSlot >= 0 && _pkgActive[pkgSlot] != 0U && consec <= MaxConsecFaults {
                    let ok = if compIdx >= 0 {
                        StartBundleComponentForPkg(pkgSlot, compIdx, prevRestarts + 1U)
                    } else {
                        StartDynamicServiceForPkg(pkgSlot, prevRestarts + 1U)
                    }
                    let newSlot = FindDynamicServiceByPkgAndComp(pkgSlot, compIdx)
                    if newSlot >= 0 {
                        _svcConsecFaults[newSlot] = if ok {
                            0U
                        } else {
                            consec
                        }
                    }
                }
                return true
            }
            s = s + 1
        }
        return false
    }

    /// Drains all pending filtered SUP.DIR requests from active dynamic services and detached apps, enforcing each caller's static capability bitmask.
    /// @returns True when at least one request was processed or detached app reaped.
    public func DrainDynamicServiceDirectoryEndpoints() bool {
        var processed = false
        var s int32 = 0
        while s < _svcCap {
            if _svcActive[s] != 0U && _svcDirSupEp[s] != 0UL {
                if DrainFilteredDirectorySlot(s) {
                    processed = true
                }
            }
            s = s + 1
        }
        if DetachedAppHost.PollAndReap() {
            processed = true
        }
        return processed
    }

    /// Appends active dynamic service and detached app SUP.DIR endpoints into <paramref name="waitSetBase"/> for tickless WaitSetWait polling.
    /// @param waitSetBase Mapped virtual base address of ServiceBus's WaitSet handle array.
    /// @param startCount Current count of wait handles in <paramref name="waitSetBase"/>.
    /// @returns Updated handle count.
    public func AppendWaitHandles(waitSetBase uint64, startCount uint64) uint64 {
        var count = startCount
        var s int32 = 0
        while s < _svcCap {
            if _svcActive[s] != 0U && _svcDirSupEp[s] != 0UL && count < 120UL {
                SipAbi.WriteU64(waitSetBase + (count * 8UL), _svcDirSupEp[s])
                count = count + 1UL
            }
            s = s + 1
        }
        return DetachedAppHost.AppendWaitHandles(waitSetBase, count)
    }

    /// Registers Supervisor's Event Port endpoint and binds all currently active dynamic SUP.DIR and detached app handles.
    /// @param portEp Supervisor Event Port endpoint handle, or 0 during teardown.
    public func SetEventPort(portEp uint64) void {
        _eventPortEp = portEp
        DetachedAppHost.SetEventPort(portEp)
        if portEp == 0UL {
            return
        }
        var s int32 = 0
        while s < _svcCap {
            if _svcActive[s] != 0U && _svcDirSupEp[s] != 0UL {
                let _ = SipAbi.PortBind(portEp, _svcDirSupEp[s], 0UL, DynDirPortKeyBase | uint64(s))
            }
            s = s + 1
        }
    }

    /// Reaps any dynamic service or detached app SUP.DIR endpoint whose peer closed and unbinds it from Supervisor's Event Port.
    public func ReapClosedEndpoints() void {
        var s int32 = 0
        while s < _svcCap {
            if _svcActive[s] != 0U && _svcDirSupEp[s] != 0UL {
                if SipAbi.FastChannelPoll(_svcDirSupEp[s]) == -10L {
                    if _eventPortEp != 0UL {
                        let _ = SipAbi.PortUnbind(_eventPortEp, _svcDirSupEp[s])
                    }
                    let _ = SipAbi.CapRevoke(_svcDirSupEp[s], 0UL)
                    _svcDirSupEp[s] = 0UL
                }
            }
            s = s + 1
        }
        let _ = DetachedAppHost.PollAndReap()
    }

    /// Drains all requests on one dynamic service's filtered SUP.DIR endpoint, denying any service connection outside `_svcCaps[slot]`.
    /// @param slot Active dynamic service slot index (0..7).
    /// @returns True when at least one request was processed.
    private func DrainFilteredDirectorySlot(slot int32) bool {
        let dirEp = _svcDirSupEp[slot]
        let ringAddr = DynDirRingVaddr(slot)
        let caps = _svcCaps[slot]
        var processed = false
        var opCode uint32 = 0U
        var flags uint32 = 0U
        var reqId uint64 = 0UL
        var arg0 uint64 = 0UL
        var arg1 uint64 = 0UL
        var arg2 uint64 = 0UL
        var arg3 uint64 = 0UL
        var name0 uint64 = 0UL
        var name1 uint64 = 0UL

        var drained int32 = 0
        while drained < 64 && SipServiceProtocol.TryPopRequest(
            ringAddr,
            out opCode,
            out flags,
            out reqId,
            out arg0,
            out arg1,
            out arg2,
            out arg3,
            out name0,
            out name1
        ) {
            drained = drained + 1
            processed = true
            if opCode == SipServiceProtocol.DirOpConnect {
                var srvEp uint64 = 0UL
                var srvRing uint64 = 0UL
                let gotEp = SipServiceProtocol.TryRecvHandleNonBlocking(dirEp, out srvEp)
                let gotRing = gotEp && SipServiceProtocol.TryRecvHandleNonBlocking(dirEp, out srvRing)
                if !gotRing {
                    if srvEp != 0UL {
                        let _ = SipAbi.CapRevoke(srvEp, 0UL)
                    }
                    if srvRing != 0UL {
                        let _ = SipAbi.CapRevoke(srvRing, 1UL)
                    }
                    let _ = SipServiceProtocol.PushResponseAndSignal(
                        dirEp,
                        ringAddr,
                        SipServiceProtocol.RpcErrInvalid,
                        reqId,
                        0UL,
                        0UL,
                        0UL,
                        0UL
                    )
                } else if !IsServiceConnectAllowed(_svcPkgIdx[slot], arg0, caps) {
                    let _ = SipAbi.CapRevoke(srvEp, 0UL)
                    let _ = SipAbi.CapRevoke(srvRing, 1UL)
                    let _ = SipServiceProtocol.PushResponseAndSignal(
                        dirEp,
                        ringAddr,
                        SipServiceProtocol.RpcErrDenied,
                        reqId,
                        0UL,
                        0UL,
                        0UL,
                        0UL
                    )
                } else {
                    let st = ServiceBus.ForwardBrokeredClient(arg0, srvEp, srvRing, uint64(caps))
                    if st == SipServiceProtocol.RpcOk {
                        let targetSlot = FindDynamicServiceByTag(arg0)
                        if targetSlot >= 0 && _svcAcquiredGop[targetSlot] != 0U {
                            _svcConnectedGop[slot] = 1U
                            UpdateConsoleGopYielded()
                        }
                    }
                    let _ = SipServiceProtocol.PushResponseAndSignal(dirEp, ringAddr, st, reqId, 0UL, 0UL, 0UL, 0UL)
                }
            } else if opCode == BpkgProtocol.DirOpOpenPkgRoot {
                var r0 uint64 = 0UL
                let st = HandleDynamicOpenPkgRoot(slot, dirEp, out r0)
                let _ = SipServiceProtocol.PushResponseAndSignal(dirEp, ringAddr, st, reqId, r0, 0UL, 0UL, 0UL)
            } else if opCode == BpkgProtocol.DirOpAcquirePciDevice {
                var r0 uint64 = 0UL
                var r1 uint64 = 0UL
                var r2 uint64 = 0UL
                var r3 uint64 = 0UL
                let st = HandleDynamicAcquirePciDevice(
                    slot,
                    dirEp,
                    caps,
                    flags,
                    arg0,
                    arg1,
                    out r0,
                    out r1,
                    out r2,
                    out r3
                )
                let _ = SipServiceProtocol.PushResponseAndSignal(dirEp, ringAddr, st, reqId, r0, r1, r2, r3)
            } else if opCode == BpkgProtocol.DirOpQueryPciDeviceBars {
                var r0 uint64 = 0UL
                var r1 uint64 = 0UL
                var r2 uint64 = 0UL
                var r3 uint64 = 0UL
                let st = HandleDynamicQueryPciDeviceBars(slot, ringAddr, arg0, out r0, out r1, out r2, out r3)
                let _ = SipServiceProtocol.PushResponseAndSignal(dirEp, ringAddr, st, reqId, r0, r1, r2, r3)
            } else if opCode == BpkgProtocol.DirOpAcquireGopFramebuffer {
                var r0 uint64 = 0UL
                var r1 uint64 = 0UL
                var r2 uint64 = 0UL
                var r3 uint64 = 0UL
                let st = HandleAcquireGopFramebuffer(dirEp, caps, out r0, out r1, out r2, out r3)
                if st == SipServiceProtocol.RpcOk {
                    _svcAcquiredGop[slot] = 1U
                    UpdateConsoleGopYielded()
                }
                let _ = SipServiceProtocol.PushResponseAndSignal(dirEp, ringAddr, st, reqId, r0, r1, r2, r3)
            } else if opCode == BpkgProtocol.DirOpAttachNetLink {
                let st = HandleDynamicAttachNetLink(slot, dirEp, caps, arg0, arg1)
                let _ = SipServiceProtocol.PushResponseAndSignal(dirEp, ringAddr, st, reqId, 0UL, 0UL, 0UL, 0UL)
            } else if opCode == BpkgProtocol.DirOpPkgList {
                if (caps & BpkgProtocol.CapSysShell) == 0U {
                    var deniedVmo uint64 = 0UL
                    if SipServiceProtocol.TryRecvHandleNonBlocking(dirEp, out deniedVmo) && deniedVmo != 0UL {
                        let _ = SipAbi.CapRevoke(deniedVmo, 1UL)
                    }
                    let _ = SipServiceProtocol.PushResponseAndSignal(
                        dirEp,
                        ringAddr,
                        SipServiceProtocol.RpcErrDenied,
                        reqId,
                        0UL,
                        0UL,
                        0UL,
                        0UL
                    )
                } else {
                    var count uint64 = 0UL
                    let st = HandlePkgList(dirEp, arg0, out count)
                    let _ = SipServiceProtocol.PushResponseAndSignal(dirEp, ringAddr, st, reqId, count, 0UL, 0UL, 0UL)
                }
            } else if opCode == BpkgProtocol.DirOpPkgRunApp {
                if (caps & BpkgProtocol.CapSysShell) == 0U {
                    var deniedVmo uint64 = 0UL
                    if SipServiceProtocol.TryRecvHandleNonBlocking(dirEp, out deniedVmo) && deniedVmo != 0UL {
                        let _ = SipAbi.CapRevoke(deniedVmo, 1UL)
                    }
                    let _ = SipServiceProtocol.PushResponseAndSignal(
                        dirEp,
                        ringAddr,
                        SipServiceProtocol.RpcErrDenied,
                        reqId,
                        0UL,
                        0UL,
                        0UL,
                        0UL
                    )
                } else if (flags & SipServiceProtocol.DirFlagRunAppDetached) != 0U {
                    var launchTag uint64 = 0UL
                    let st = DetachedAppHost.LaunchDetachedApp(ringAddr, name0, name1, out launchTag)
                    let _ = SipServiceProtocol.PushResponseAndSignal(
                        dirEp,
                        ringAddr,
                        st,
                        reqId,
                        launchTag,
                        0UL,
                        0UL,
                        0UL
                    )
                } else {
                    var r0 uint64 = 0UL
                    var r1 uint64 = 0UL
                    var r2 uint64 = 0UL
                    var r3 uint64 = 0UL
                    let st = HandlePkgRunApp(dirEp, ringAddr, name0, name1, out r0, out r1, out r2, out r3)
                    let _ = SipServiceProtocol.PushResponseAndSignal(dirEp, ringAddr, st, reqId, r0, r1, r2, r3)
                }
            } else if opCode == SipServiceProtocol.DirOpListServices {
                if (caps & BpkgProtocol.CapSysShell) == 0U {
                    var deniedVmo uint64 = 0UL
                    if SipServiceProtocol.TryRecvHandleNonBlocking(dirEp, out deniedVmo) && deniedVmo != 0UL {
                        let _ = SipAbi.CapRevoke(deniedVmo, 1UL)
                    }
                    let _ = SipServiceProtocol.PushResponseAndSignal(
                        dirEp,
                        ringAddr,
                        SipServiceProtocol.RpcErrDenied,
                        reqId,
                        0UL,
                        0UL,
                        0UL,
                        0UL
                    )
                } else {
                    var count uint64 = 0UL
                    let st = ServiceBus.HandleListServices(dirEp, out count)
                    let _ = SipServiceProtocol.PushResponseAndSignal(dirEp, ringAddr, st, reqId, count, 0UL, 0UL, 0UL)
                }
            } else if opCode == SipServiceProtocol.DirOpSystemControl {
                let isClockQuery = arg0 == 8UL
                let isShellSysCtrl = (caps & BpkgProtocol.CapSysShell) != 0U &&
                    (arg0 == 1UL || arg0 == 2UL || arg0 == 3UL)
                if isClockQuery || isShellSysCtrl {
                    var r0 uint64 = 0UL
                    var r1 uint64 = 0UL
                    var r2 uint64 = 0UL
                    var r3 uint64 = 0UL
                    let st = ServiceBus.HandleSystemControl(
                        dirEp,
                        ringAddr,
                        reqId,
                        arg0,
                        arg1,
                        out r0,
                        out r1,
                        out r2,
                        out r3
                    )
                    if arg0 != 2UL && arg0 != 3UL {
                        let _ = SipServiceProtocol.PushResponseAndSignal(dirEp, ringAddr, st, reqId, r0, r1, r2, r3)
                    }
                } else {
                    if arg0 == 1UL && arg1 != 0UL {
                        var deniedVmo uint64 = 0UL
                        if SipServiceProtocol.TryRecvHandleNonBlocking(dirEp, out deniedVmo) && deniedVmo != 0UL {
                            let _ = SipAbi.CapRevoke(deniedVmo, 1UL)
                        }
                    }
                    let _ = SipServiceProtocol.PushResponseAndSignal(
                        dirEp,
                        ringAddr,
                        SipServiceProtocol.RpcErrDenied,
                        reqId,
                        0UL,
                        0UL,
                        0UL,
                        0UL
                    )
                }
            } else {
                let _ = SipServiceProtocol.PushResponseAndSignal(
                    dirEp,
                    ringAddr,
                    SipServiceProtocol.RpcErrDenied,
                    reqId,
                    0UL,
                    0UL,
                    0UL,
                    0UL
                )
            }
        }
        return processed
    }

    /// Returns true when <paramref name="targetTag"/> is a Base OS or official platform service that must always be authorized by static capability bits.
    /// @param targetTag Target 8-byte ASCII service tag.
    /// @returns True when capability-bit authorization is mandatory for <paramref name="targetTag"/>.
    private func IsCapabilityGatedServiceTag(targetTag uint64) bool -> BpkgProtocol.IsBaseReservedServiceTag(
        targetTag
    ) ||
        targetTag == ServiceTags.GpuVulkan ||
        targetTag == ServiceTags.UiComp ||
        targetTag == ServiceTags.UiShell ||
        targetTag == InputNetworkProtocol.ServiceTagSvcWifi

    /// Returns true when <paramref name="targetTag"/> is a running dynamic service owned by <paramref name="callerPkgSlot"/> or declared in its `requires[]` dependencies.
    /// @param callerPkgSlot Installed package table index of the calling packaged app or service.
    /// @param targetTag Target 8-byte ASCII service tag.
    /// @returns True when the caller is authorized by package ownership or `requires[]`.
    private func IsDeclaredDependencyService(callerPkgSlot int32, targetTag uint64) bool {
        if callerPkgSlot < 0 || callerPkgSlot >= _pkgCap || _pkgActive[callerPkgSlot] == 0U {
            return false
        }
        let targetSvcSlot = FindDynamicServiceByTag(targetTag)
        if targetSvcSlot < 0 {
            return false
        }
        let targetPkgSlot = _svcPkgIdx[targetSvcSlot]
        if targetPkgSlot < 0 || targetPkgSlot >= _pkgCap || _pkgActive[targetPkgSlot] == 0U {
            return false
        }
        if targetPkgSlot == callerPkgSlot {
            return true
        }
        let targetIdLen = _pkgIdLens[targetPkgSlot]
        let targetIdOff = targetPkgSlot * 48
        let reqCount = _pkgReqCounts[callerPkgSlot]
        var r int32 = 0
        while r < reqCount {
            let reqLen = _pkgReqLens[(callerPkgSlot * 4) + r]
            if reqLen == targetIdLen && targetIdLen > 0 {
                let reqOff = (callerPkgSlot * 192) + (r * 48)
                var eq = true
                var k int32 = 0
                while k < targetIdLen {
                    if _pkgReqIds[reqOff + k] != _pkgIds[targetIdOff + k] {
                        eq = false
                        break
                    }
                    k = k + 1
                }
                if eq {
                    return true
                }
            }
            r = r + 1
        }
        return false
    }

    /// Returns true when <paramref name="callerPkgSlot"/> and <paramref name="grantedCaps"/> authorize a `DirOpConnect` request to <paramref name="targetTag"/>.
    /// @param callerPkgSlot Installed package table index of the calling packaged app or service.
    /// @param targetTag Target 8-byte ASCII service tag.
    /// @param grantedCaps Static capability bitmask granted to the calling package.
    /// @returns True when the connection is authorized.
    private func IsServiceConnectAllowed(callerPkgSlot int32, targetTag uint64, grantedCaps uint32) bool {
        if IsCapabilityGatedServiceTag(targetTag) {
            return IsServiceConnectAllowedByCaps(targetTag, grantedCaps)
        }
        return IsDeclaredDependencyService(callerPkgSlot, targetTag)
    }

    /// Returns true when <paramref name="grantedCaps"/> authorizes a dynamic packaged service to connect to <paramref name="targetTag"/>.
    /// @param targetTag Target 8-byte ASCII service tag.
    /// @param grantedCaps Static capability bitmask granted to the calling packaged service.
    /// @returns True when the capability bit authorizes the connection.
    private func IsServiceConnectAllowedByCaps(targetTag uint64, grantedCaps uint32) bool {
        if targetTag == InputNetworkProtocol.ServiceTagNetIp {
            return (grantedCaps & BpkgProtocol.CapNetClient) != 0U
        }
        if targetTag == InputNetworkProtocol.ServiceTagSvcWifi {
            return (grantedCaps & BpkgProtocol.CapSysShell) != 0U
        }
        if targetTag == ServiceTags.UiComp || targetTag == ServiceTags.UiShell {
            return (grantedCaps & BpkgProtocol.CapUiWindow) != 0U
        }
        if targetTag == ServiceTags.GpuVulkan {
            return (grantedCaps & (BpkgProtocol.CapPciDisplay | BpkgProtocol.CapUiWindow)) != 0U
        }
        if targetTag == InputNetworkProtocol.ServiceTagHidIn {
            return (grantedCaps & BpkgProtocol.CapUsbHid) != 0U
        }
        if targetTag == SipServiceProtocol.ServiceTagBlockUsb {
            return (grantedCaps & BpkgProtocol.CapUsbBlock) != 0U
        }
        return false
    }

    /// Opens a strictly read-only subtree-locked FS.ROOT session rooted at the calling dynamic service's own `/pkgs/<id>/` directory.
    /// @param slot Active dynamic service slot index (0..7).
    /// @param dirEp Supervisor-side filtered SUP.DIR channel endpoint for <paramref name="slot"/>.
    /// @param outPkgInode Receives the resolved `/pkgs/<id>` directory inode on success.
    /// @returns RpcOk when FS.EXE accepted the read-only scoped session, or an explicit negative RPC error code.
    private func HandleDynamicOpenPkgRoot(slot int32, dirEp uint64, out outPkgInode uint64) int32 ->
    HandleOpenPkgRootForPkgSlot(_svcPkgIdx[slot], dirEp, out outPkgInode)

    /// Opens a strictly read-only subtree-locked FS.ROOT session rooted at `/pkgs/<id>/` for package slot <paramref name="pkgSlot"/>.
    /// @param pkgSlot Installed package table slot index (0..15).
    /// @param dirEp Supervisor-side filtered SUP.DIR channel endpoint transferring client endpoint and ring grant.
    /// @param outPkgInode Receives the resolved `/pkgs/<id>` directory inode on success.
    /// @returns RpcOk when FS.EXE accepted the read-only scoped session, or an explicit negative RPC error code.
    private func HandleOpenPkgRootForPkgSlot(pkgSlot int32, dirEp uint64, out outPkgInode uint64) int32 {
        outPkgInode = 0UL
        var srvEp uint64 = 0UL
        var srvRing uint64 = 0UL
        let gotEp = SipServiceProtocol.TryRecvHandleNonBlocking(dirEp, out srvEp)
        let gotRing = gotEp && SipServiceProtocol.TryRecvHandleNonBlocking(dirEp, out srvRing)
        if !gotRing {
            if srvEp != 0UL {
                let _ = SipAbi.CapRevoke(srvEp, 0UL)
            }
            if srvRing != 0UL {
                let _ = SipAbi.CapRevoke(srvRing, 1UL)
            }
            return SipServiceProtocol.RpcErrInvalid
        }
        if _fsClientEp == 0UL || pkgSlot < 0 || pkgSlot >= _pkgCap || _pkgActive[pkgSlot] == 0U {
            let _ = SipAbi.CapRevoke(srvEp, 0UL)
            let _ = SipAbi.CapRevoke(srvRing, 1UL)
            return SipServiceProtocol.RpcErrNotFound
        }

        var pLen int32 = 0
        AppendLiteral(_pathBuf, ref pLen, 128, "/pkgs/")
        AppendPool(_pathBuf, ref pLen, 128, _pkgIds, pkgSlot * 48, _pkgIdLens[pkgSlot])
        let pkgDirIno = LookupPathSlice(_pathBuf, 0, pLen)
        if pkgDirIno == 0U {
            let _ = SipAbi.CapRevoke(srvEp, 0UL)
            let _ = SipAbi.CapRevoke(srvRing, 1UL)
            return SipServiceProtocol.RpcErrNotFound
        }

        if !SipServiceProtocol.SendHandleBlocking(_fsClientEp, srvEp) {
            let _ = SipAbi.CapRevoke(srvEp, 0UL)
            let _ = SipAbi.CapRevoke(srvRing, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }
        if !SipServiceProtocol.SendHandleBlocking(_fsClientEp, srvRing) {
            let _ = SipAbi.CapRevoke(srvRing, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _fsClientEp,
            SupFsClientRingBase,
            SipServiceProtocol.FsOpOpenScopedSession,
            0U,
            NextFsReqId(),
            uint64(pkgDirIno),
            uint64(SipServiceProtocol.FsSessionRightRead),
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if st == SipServiceProtocol.RpcOk {
            outPkgInode = uint64(pkgDirIno)
        }
        return st
    }

    /// Leases an unclaimed PCIe DeviceCap from BasaltBootInfo to an authorized dynamic packaged service and tracks it for automatic fault or stop revocation.
    /// @param slot Active dynamic service slot index (0..7).
    /// @param dirEp Supervisor-side filtered SUP.DIR channel endpoint for <paramref name="slot"/>.
    /// @param grantedCaps Static capability bitmask granted to <paramref name="slot"/>.
    /// @param matchFlags Class matching granularity (`0`=exact 24-bit class, `1`=16-bit class/subclass, `2`=8-bit base class).
    /// @param vidDidFilter Optional packed `(deviceId << 16) | vendorId` filter, or 0 to match any vendor/device.
    /// @param classFilterArg Requested 24-bit PCI Class/SubClass/ProgIf filter value.
    /// @param outR0 Receives packed `(bdf << 32) | (deviceId << 16) | vendorId`.
    /// @param outR1 Receives packed `(msixCount << 32) | cls24`.
    /// @param outR2 Receives page-rounded BAR 0 byte length.
    /// @param outR3 Receives page-rounded BAR 2 byte length.
    /// @returns RpcOk when a derived DeviceCap lease was transferred over <paramref name="dirEp"/>, or an explicit negative RPC error code.
    private func HandleDynamicAcquirePciDevice(
        slot int32,
        dirEp uint64,
        grantedCaps uint32,
        matchFlags uint32,
        vidDidFilter uint64,
        classFilterArg uint64,
        out outR0 uint64,
        out outR1 uint64,
        out outR2 uint64,
        out outR3 uint64
    ) int32 {
        outR0 = 0UL
        outR1 = 0UL
        outR2 = 0UL
        outR3 = 0UL
        if matchFlags > 2U {
            return SipServiceProtocol.RpcErrInvalid
        }
        let clsFilter = uint32(classFilterArg & 0xFFFFFFUL)
        if !IsPciClassFilterAllowedByCaps(clsFilter, matchFlags, grantedCaps) {
            return SipServiceProtocol.RpcErrDenied
        }

        var leaseSlot int32 = -1
        var k int32 = 0
        while k < MaxLeasedDevsPerSvc {
            if _svcLeasedRootCaps[(slot * MaxLeasedDevsPerSvc) + k] == 0UL {
                leaseSlot = k
                break
            }
            k = k + 1
        }
        if leaseSlot < 0 {
            return SipServiceProtocol.RpcErrNoSpace
        }

        let bootInfoVaddr = ServiceBus.GetBootInfoVaddr()
        if bootInfoVaddr == 0UL {
            return SipServiceProtocol.RpcErrNotFound
        }
        let devCount = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x28UL))
        let devTableOff = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x2CUL))
        let wantVid = uint16(vidDidFilter & 0xFFFFUL)
        let wantDid = uint16((vidDidFilter >> 16) & 0xFFFFUL)
        let devRights = SipAbi.RightsRead |
        SipAbi.RightsWrite |
        SipAbi.RightsMap |
        SipAbi.RightsTransfer |
        SipAbi.RightsManage

        var i uint64 = 0UL
        while i < devCount {
            let entry = bootInfoVaddr + devTableOff + (i * 128UL)
            let rootCap = SipAbi.ReadU64(entry + 0x00UL)
            let bdf = SipAbi.ReadU16(entry + 0x0AUL)
            let vendorId = SipAbi.ReadU16(entry + 0x0CUL)
            let deviceId = SipAbi.ReadU16(entry + 0x0EUL)
            let classRev = SipAbi.ReadU32(entry + 0x10UL)
            let msixCount = uint64(SipAbi.ReadU16(entry + 0x14UL))
            let bar0Size = SipAbi.ReadU64(entry + 0x28UL)
            let bar2Size = SipAbi.ReadU64(entry + 0x38UL)
            let cls24 = classRev >> 8

            if !ServiceBus.IsRootDeviceClaimedByBase(rootCap, cls24) &&
                !IsRootDevCapLeasedToDynamic(rootCap) &&
                IsPciClassFilterAllowedByCaps(cls24, 0U, grantedCaps) {
                let vidDidOk = vidDidFilter == 0UL || (vendorId == wantVid && (wantDid == 0U || deviceId == wantDid))
                let clsOk = if matchFlags == 0U {
                    cls24 == clsFilter
                } else if matchFlags == 1U {
                    (cls24 & 0xFFFF00U) == (clsFilter & 0xFFFF00U)
                } else {
                    (cls24 >> 16) == (clsFilter >> 16)
                }
                if vidDidOk && clsOk {
                    var devLease uint64 = 0UL
                    if SipAbi.CapGrant(rootCap, devRights, out devLease) == 0L {
                        if !SipServiceProtocol.SendHandleBlocking(dirEp, devLease) {
                            let _ = SipAbi.CapRevoke(devLease, 0UL)
                            return SipServiceProtocol.RpcErrPeerClosed
                        }
                        _svcLeasedRootCaps[(slot * MaxLeasedDevsPerSvc) + leaseSlot] = rootCap
                        outR0 = (uint64(bdf) << 32) | (uint64(deviceId) << 16) | uint64(vendorId)
                        outR1 = (msixCount << 32) | uint64(cls24)
                        outR2 = bar0Size
                        outR3 = bar2Size
                        return SipServiceProtocol.RpcOk
                    }
                }
            }
            i = i + 1UL
        }
        return SipServiceProtocol.RpcErrNotFound
    }

    /// Attaches an external 128 KB L2 Ethernet packet-ring bridge onto NET.EXE for a dynamic package holding `pci.network`.
    /// @param slot Active dynamic service slot index (0..7).
    /// @param dirEp Supervisor-side filtered SUP.DIR channel endpoint for <paramref name="slot"/>.
    /// @param grantedCaps Static capability bitmask granted to <paramref name="slot"/>.
    /// @param mac48 48-bit Ethernet MAC address packed little-endian.
    /// @param vendorDeviceId Packed vendor and device identifier for status reporting.
    /// @returns RpcOk when NET.EXE attached the external bridge cleanly, or an explicit negative RPC error code.
    private func HandleDynamicAttachNetLink(
        slot int32,
        dirEp uint64,
        grantedCaps uint32,
        mac48 uint64,
        vendorDeviceId uint64
    ) int32 {
        var netSideEp uint64 = 0UL
        var netRingGrant uint64 = 0UL
        let gotEp = SipServiceProtocol.TryRecvHandleNonBlocking(dirEp, out netSideEp)
        let gotRing = gotEp && SipServiceProtocol.TryRecvHandleNonBlocking(dirEp, out netRingGrant)
        if !gotRing {
            if netSideEp != 0UL {
                let _ = SipAbi.CapRevoke(netSideEp, 0UL)
            }
            if netRingGrant != 0UL {
                let _ = SipAbi.CapRevoke(netRingGrant, 1UL)
            }
            return SipServiceProtocol.RpcErrInvalid
        }
        if (grantedCaps & BpkgProtocol.CapPciNetwork) == 0U {
            let _ = SipAbi.CapRevoke(netSideEp, 0UL)
            let _ = SipAbi.CapRevoke(netRingGrant, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }
        return IoServiceHost.AttachExternalNetBridge(slot, netSideEp, netRingGrant, mac48, vendorDeviceId)
    }

    /// Returns true when <paramref name="grantedCaps"/> authorizes requesting PCI class filter <paramref name="clsFilter"/>.
    /// @param clsFilter 24-bit PCI Class/SubClass/ProgIf value.
    /// @param matchFlags Matching granularity (`0`=24-bit, `1`=16-bit, `2`=8-bit base class).
    /// @param grantedCaps Static capability bitmask granted to the calling packaged service.
    /// @returns True when the capability bit authorizes the PCI class filter.
    private func IsPciClassFilterAllowedByCaps(clsFilter uint32, matchFlags uint32, grantedCaps uint32) bool {
        let baseClass = (clsFilter >> 16) & 0xFFU
        let subClass = (clsFilter >> 8) & 0xFFU
        if baseClass == 0x02U {
            return (grantedCaps & BpkgProtocol.CapPciNetwork) != 0U
        }
        if baseClass == 0x07U {
            return (grantedCaps & BpkgProtocol.CapPciComms) != 0U
        }
        if baseClass == 0x0CU {
            return matchFlags != 2U &&
                (subClass == 0x80U || subClass == 0x05U) &&
                (grantedCaps & BpkgProtocol.CapPciComms) != 0U
        }
        if baseClass == 0x03U {
            return (grantedCaps & BpkgProtocol.CapPciDisplay) != 0U
        }
        return false
    }

    /// Writes all six BAR sizes, physical bases, prefetchable mask, and MSI-X exclusions for a leased PCIe device matching <paramref name="bdfArg"/>.
    /// @param slot Active dynamic service slot index.
    /// @param dirRingAddr Mapped 4 KB filtered SUP.DIR session ring address.
    /// @param bdfArg Packed 16-bit PCI Bus/Device/Function identifier of the leased device.
    /// @param outR0 Receives BAR 1 byte size.
    /// @param outR1 Receives BAR 3 byte size.
    /// @param outR2 Receives BAR 4 byte size.
    /// @param outR3 Receives BAR 5 byte size.
    /// @returns RpcOk when metadata was written to RingPathOffset, or an explicit negative RPC error code.
    private func HandleDynamicQueryPciDeviceBars(
        slot int32,
        dirRingAddr uint64,
        bdfArg uint64,
        out outR0 uint64,
        out outR1 uint64,
        out outR2 uint64,
        out outR3 uint64
    ) int32 {
        outR0 = 0UL
        outR1 = 0UL
        outR2 = 0UL
        outR3 = 0UL
        let bootInfoVaddr = ServiceBus.GetBootInfoVaddr()
        if bootInfoVaddr == 0UL {
            return SipServiceProtocol.RpcErrNotFound
        }
        let targetBdf = uint16(bdfArg & 0xFFFFUL)
        let devCount = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x28UL))
        let devTableOff = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x2CUL))
        var i uint64 = 0UL
        while i < devCount {
            let entry = bootInfoVaddr + devTableOff + (i * 128UL)
            let rootCap = SipAbi.ReadU64(entry + 0x00UL)
            let bdf = SipAbi.ReadU16(entry + 0x0AUL)
            if bdf == targetBdf && IsRootDevCapLeasedToSlot(slot, rootCap) {
                let dst = dirRingAddr + SipServiceProtocol.RingPathOffset
                var b uint64 = 0UL
                while b < 6UL {
                    SipAbi.WriteU64(dst + (b * 8UL), SipAbi.ReadU64(entry + 0x28UL + (b * 8UL)))
                    b = b + 1UL
                }
                SipAbi.WriteU64(dst + 0x30UL, SipAbi.ReadU64(entry + 0x68UL))
                SipAbi.WriteU64(dst + 0x38UL, SipAbi.ReadU64(entry + 0x70UL))
                SipAbi.WriteU64(dst + 0x40UL, SipAbi.ReadU64(entry + 0x78UL))
                SipAbi.WriteU32(dst + 0x48UL, SipAbi.ReadU32(entry + 0x58UL))
                SipAbi.WriteU32(dst + 0x4CUL, SipAbi.ReadU32(entry + 0x5CUL))
                SipAbi.WriteU32(dst + 0x50UL, SipAbi.ReadU32(entry + 0x60UL))
                SipAbi.WriteU32(dst + 0x54UL, SipAbi.ReadU32(entry + 0x64UL))
                SipAbi.WriteU8(dst + 0x58UL, SipAbi.ReadU8(entry + 0x16UL))
                SipAbi.WriteU8(dst + 0x59UL, SipAbi.ReadU8(entry + 0x17UL))
                SipAbi.WriteU16(dst + 0x5AUL, SipAbi.ReadU16(entry + 0x14UL))
                SipAbi.WriteU32(dst + 0x5CUL, 0U)
                ServiceBus.QueryVirtioCapsForBdf(targetBdf, dst + 0x60UL)
                SipAbi.MemoryFence()
                outR0 = SipAbi.ReadU64(entry + 0x30UL)
                outR1 = SipAbi.ReadU64(entry + 0x40UL)
                outR2 = SipAbi.ReadU64(entry + 0x48UL)
                outR3 = SipAbi.ReadU64(entry + 0x50UL)
                return SipServiceProtocol.RpcOk
            }
            i = i + 1UL
        }
        return SipServiceProtocol.RpcErrDenied
    }

    /// Leases an attenuated RW+Map+Transfer handle to the UEFI GOP linear framebuffer for callers holding `pci.display` or privileged status.
    /// @param dirEp Destination SUP.DIR endpoint receiving the derived GOP VMO grant.
    /// @param grantedCaps Caller capability bitmask (including bit 31 privileged flag if trusted).
    /// @param outR0 Receives page-rounded framebuffer byte length.
    /// @param outR1 Receives framebuffer physical base address.
    /// @param outR2 Receives packed `(height << 32) | width`.
    /// @param outR3 Receives packed `(pixelFormat << 32) | pixelsPerScanLine`.
    /// @returns RpcOk when the attenuated handle was transferred, or an explicit negative RPC error code.
    public func HandleAcquireGopFramebuffer(
        dirEp uint64,
        grantedCaps uint32,
        out outR0 uint64,
        out outR1 uint64,
        out outR2 uint64,
        out outR3 uint64
    ) int32 {
        outR0 = 0UL
        outR1 = 0UL
        outR2 = 0UL
        outR3 = 0UL
        if (grantedCaps & (BpkgProtocol.CapPciDisplay | BpkgProtocol.CallerCapPrivileged)) == 0U {
            return SipServiceProtocol.RpcErrDenied
        }
        let bootInfoVaddr = ServiceBus.GetBootInfoVaddr()
        if bootInfoVaddr == 0UL {
            return SipServiceProtocol.RpcErrNotFound
        }
        let gopVmo = SipAbi.ReadU64(bootInfoVaddr + 0x50UL)
        let gopPhys = SipAbi.ReadU64(bootInfoVaddr + 0x58UL)
        let gopLen = SipAbi.ReadU64(bootInfoVaddr + 0x60UL)
        let gopW = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x68UL))
        let gopH = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x6CUL))
        let gopStride = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x70UL))
        let gopFmt = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x74UL))
        if gopVmo == 0UL || gopLen == 0UL {
            return SipServiceProtocol.RpcErrNotFound
        }
        let grantRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        var gopGrant uint64 = 0UL
        if SipAbi.VmoGrant(gopVmo, grantRights, out gopGrant) != 0L || gopGrant == 0UL {
            return SipServiceProtocol.RpcErrDenied
        }
        if !SipServiceProtocol.SendHandleBlocking(dirEp, gopGrant) {
            let _ = SipAbi.CapRevoke(gopGrant, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }
        outR0 = gopLen
        outR1 = gopPhys
        outR2 = (gopH << 32) | gopW
        outR3 = (gopFmt << 32) | gopStride
        return SipServiceProtocol.RpcOk
    }

    /// Returns true when bytes `buf[0..len]` exactly match ASCII literal <paramref name="lit"/>.
    /// @param buf Source ASCII byte array.
    /// @param len Valid byte length inside <paramref name="buf"/>.
    /// @param lit Expected ASCII string literal.
    /// @returns True on exact length and byte match.
    private func EqualsIdLiteral(buf[]uint8, len int32, lit string) bool {
        if len != lit.Length {
            return false
        }
        var i int32 = 0
        while i < len {
            if buf[i] != uint8(lit[i]) {
                return false
            }
            i = i + 1
        }
        return true
    }

    /// Returns true when <paramref name="rootCap"/> is currently leased to dynamic service <paramref name="slot"/>.
    /// @param slot Active dynamic service slot index.
    /// @param rootCap Root PCIe DeviceCap handle from BasaltBootInfo.
    /// @returns True when leased to <paramref name="slot"/>.
    private func IsRootDevCapLeasedToSlot(slot int32, rootCap uint64) bool {
        var k int32 = 0
        while k < MaxLeasedDevsPerSvc {
            if _svcLeasedRootCaps[(slot * MaxLeasedDevsPerSvc) + k] == rootCap {
                return true
            }
            k = k + 1
        }
        return false
    }

    /// Returns true when <paramref name="rootCap"/> is already leased to any active dynamic packaged service.
    /// @param rootCap Root PCIe DeviceCap handle from BasaltBootInfo.
    /// @returns True when already leased.
    private func IsRootDevCapLeasedToDynamic(rootCap uint64) bool {
        var i int32 = 0
        while i < (_svcCap * MaxLeasedDevsPerSvc) {
            if _svcLeasedRootCaps[i] == rootCap {
                return true
            }
            i = i + 1
        }
        return false
    }

    /// Runs full archive validation, hybrid signature verification, capability-diff check, single-folder extraction, grant persistence, and auto-start.
    /// @param baseAddr Mapped readable virtual base address of the `.bpkg` archive.
    /// @param archiveBytes Exact archive byte length.
    /// @param flags Install flags (`PkgFlagApproveCapDiff`).
    /// @param outR0 Receives signing tier on success, or newly requested capability bits on `RpcErrPkgCapEscalation`.
    /// @param outR1 Receives package kind on success.
    /// @param outR2 Receives service tag on success.
    /// @param outR3 Receives granted capability bitmask on success.
    /// @returns RpcOk on success, or an explicit negative `RpcErrPkg*` error code.
    private func VerifyAndInstallMappedArchive(
        baseAddr uint64,
        archiveBytes uint64,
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

        let archSt = BpkgArchiveAndManifest.ValidateArchiveAndManifest(baseAddr, archiveBytes, _parsed)
        if archSt != SipServiceProtocol.RpcOk {
            return archSt
        }
        if EqualsIdLiteral(_parsed.Id, _parsed.IdLen, "basalt.base-os") {
            return BpkgProtocol.RpcErrPkgInvalidManifest
        }

        if _parsed.Kind == BpkgProtocol.KindBundle {
            if !ValidateBundleComponentEntries(baseAddr, _parsed) {
                return BpkgProtocol.RpcErrPkgInvalidManifest
            }
        } else {
            let hostEntryIdx = ResolveHostEntryIndex(baseAddr, _parsed)
            if hostEntryIdx < 0 {
                return BpkgProtocol.RpcErrPkgInvalidManifest
            }
            if !ValidateEntryPeHeader(baseAddr, hostEntryIdx) {
                return BpkgProtocol.RpcErrPkgInvalidManifest
            }
        }

        if (flags & BpkgProtocol.PkgFlagAllowMissingDeps) == 0U && !VerifyRequiresInstalled(_parsed) {
            return BpkgProtocol.RpcErrPkgMissingDep
        }

        let minTier1Stamp = if _parsed.Tier == BpkgProtocol.TierOfficialRelease {
            ReadTier1StampOnFs(_parsed.Id, _parsed.IdLen)
        } else {
            0UL
        }
        var hasPinnedPub = false
        if _parsed.Tier == BpkgProtocol.TierPublisher {
            hasPinnedPub = ReadPublisherKeyOnFs(_parsed.Publisher, _parsed.PublisherLen, _pinnedPub)
        }

        var rotatedPub = false
        let sigSt = BpkgArchiveAndManifest.VerifyHybridSignature(
            baseAddr,
            _parsed,
            minTier1Stamp,
            hasPinnedPub,
            _pinnedPub,
            _localDevReady,
            _localDevPub,
            out rotatedPub
        )
        if sigSt != SipServiceProtocol.RpcOk {
            return sigSt
        }

        var existingSlot = FindInstalledPackageSlot(_parsed.Id, _parsed.IdLen)
        if existingSlot >= 0 {
            let oldCaps = _pkgCaps[existingSlot]
            let addedCaps = _parsed.Capabilities & (~oldCaps)
            if addedCaps != 0U && (flags & BpkgProtocol.PkgFlagApproveCapDiff) == 0U {
                outR0 = uint64(addedCaps)
                return BpkgProtocol.RpcErrPkgCapEscalation
            }
        } else {
            existingSlot = FindFreePackageSlot()
            if existingSlot < 0 {
                return SipServiceProtocol.RpcErrNoSpace
            }
        }

        if _parsed.Kind == BpkgProtocol.KindService {
            let conflict = FindPackageByServiceTag(_parsed.ServiceTag)
            if conflict >= 0 && conflict != existingSlot {
                return SipServiceProtocol.RpcErrExists
            }
        } else if _parsed.Kind == BpkgProtocol.KindBundle {
            var ci int32 = 0
            while ci < _parsed.ComponentCount {
                if _parsed.CompKinds[ci] == BpkgProtocol.KindService && _parsed.CompServiceTags[ci] != 0UL {
                    let conflict = FindPackageByServiceTag(_parsed.CompServiceTags[ci])
                    if conflict >= 0 && conflict != existingSlot {
                        return SipServiceProtocol.RpcErrExists
                    }
                }
                ci = ci + 1
            }
        }

        let pkgsRoot = LookupPathLiteral("/pkgs")
        let svcRoot = LookupPathLiteral("/system/services")
        let keysRoot = LookupPathLiteral("/system/keys")
        if pkgsRoot == 0U || svcRoot == 0U || keysRoot == 0U {
            return SipServiceProtocol.RpcErrIo
        }

        if !ExtractArchiveToStageDir(baseAddr, _parsed) {
            CleanupStageArtifacts(_parsed.Id, _parsed.IdLen, _parsed.Publisher, _parsed.PublisherLen, 0U)
            outR0 = 2UL
            return SipServiceProtocol.RpcErrIo
        }

        var txFlags uint32 = 0U
        if _parsed.Tier == BpkgProtocol.TierPublisher && (!hasPinnedPub || rotatedPub) {
            BpkgArchiveAndManifest.CopySignerHybridPub(baseAddr, _parsed.SigFileOffset, _newSignerPub)
            if !WritePublisherKeyOnFs(_parsed.Publisher, _parsed.PublisherLen, _newSignerPub, true) {
                CleanupStageArtifacts(_parsed.Id, _parsed.IdLen, _parsed.Publisher, _parsed.PublisherLen, txFlags | 1U)
                outR0 = 1UL
                return SipServiceProtocol.RpcErrIo
            }
            txFlags = txFlags | 1U
        }
        if _parsed.Tier == BpkgProtocol.TierOfficialRelease && _parsed.TimestampUnixSec > minTier1Stamp {
            if !WriteTier1StampOnFs(_parsed.Id, _parsed.IdLen, _parsed.TimestampUnixSec, true) {
                CleanupStageArtifacts(_parsed.Id, _parsed.IdLen, _parsed.Publisher, _parsed.PublisherLen, txFlags | 2U)
                outR0 = 4UL
                return SipServiceProtocol.RpcErrIo
            }
            txFlags = txFlags | 2U
        }

        SerializeGrantFromParsed(_parsed, _grantBuf)
        if !WriteGrantRecordOnFs(_parsed.Id, _parsed.IdLen, _grantBuf, true) {
            CleanupStageArtifacts(_parsed.Id, _parsed.IdLen, _parsed.Publisher, _parsed.PublisherLen, txFlags)
            outR0 = 3UL
            return SipServiceProtocol.RpcErrIo
        }

        if !SyncFsVolume() {
            CleanupStageArtifacts(_parsed.Id, _parsed.IdLen, _parsed.Publisher, _parsed.PublisherLen, txFlags)
            outR0 = 5UL
            return SipServiceProtocol.RpcErrIo
        }

        let txBuf = [144]uint8{}
        BuildPackageTxRecord(
            txBuf,
            txFlags,
            _parsed.TimestampUnixSec,
            _parsed.Id,
            _parsed.IdLen,
            _parsed.Publisher,
            _parsed.PublisherLen
        )
        let txWriteOk = WritePkgTxJournal(svcRoot, txBuf)
        SipHeap.Release(txBuf)
        if !txWriteOk {
            CleanupStageArtifacts(_parsed.Id, _parsed.IdLen, _parsed.Publisher, _parsed.PublisherLen, txFlags)
            outR0 = 6UL
            return SipServiceProtocol.RpcErrIo
        }

        StopAllDynamicServicesForPkg(existingSlot, true)

        if !ApplyPendingPackageTransaction(
            txFlags,
            _parsed.Id,
            _parsed.IdLen,
            _parsed.Publisher,
            _parsed.PublisherLen
        ) {
            outR0 = 7UL
            return SipServiceProtocol.RpcErrIo
        }
        StoreParsedManifestInSlot(existingSlot, _parsed)

        if (_parsed.Kind == BpkgProtocol.KindService || _parsed.Kind == BpkgProtocol.KindBundle) &&
            _parsed.AutoStart != 0U {
            if !StartDynamicServicesForPkg(existingSlot) {
                return SipServiceProtocol.RpcErrIo
            }
        }

        outR0 = uint64(_parsed.Tier)
        outR1 = uint64(_parsed.Kind)
        outR2 = _parsed.ServiceTag
        outR3 = uint64(_parsed.Capabilities)
        return SipServiceProtocol.RpcOk
    }

    /// Launches all auto-start services belonging to installed package <paramref name="pkgSlot"/> (single task for `KindService`, or one isolated Ring-3 task per auto-start component for `KindBundle`).
    /// @param pkgSlot Installed package table index.
    /// @returns True when all eligible services started cleanly.
    private func StartDynamicServicesForPkg(pkgSlot int32) bool {
        if pkgSlot < 0 || pkgSlot >= _pkgCap || _pkgActive[pkgSlot] == 0U {
            return false
        }
        if _pkgKinds[pkgSlot] == BpkgProtocol.KindBundle {
            if !LoadInstalledBundleManifest(pkgSlot) {
                return false
            }
            var startedAny = false
            var c int32 = 0
            while c < _bundleParsed.ComponentCount {
                if _bundleParsed.CompKinds[c] == BpkgProtocol.KindService && _bundleParsed.CompAutoStarts[c] != 0U {
                    if !StartBundleComponentFromParsed(pkgSlot, c, 0U) {
                        StopAllDynamicServicesForPkg(pkgSlot, false)
                        return false
                    }
                    startedAny = true
                }
                c = c + 1
            }
            return startedAny
        }
        return StartDynamicServiceForPkg(pkgSlot, 0U)
    }

    /// Stops every active dynamic service slot owned by installed package <paramref name="pkgSlot"/>.
    /// @param pkgSlot Installed package table index.
    /// @param graceful True to send `CtrlOpShutdown` before revoking handles.
    private func StopAllDynamicServicesForPkg(pkgSlot int32, graceful bool) void {
        var s int32 = 0
        while s < _svcCap {
            if _svcActive[s] != 0U && _svcPkgIdx[s] == pkgSlot {
                StopDynamicServiceSlot(s, graceful)
            }
            s = s + 1
        }
    }

    /// Launches a single isolated component <paramref name="compIdx"/> from an installed `KindBundle` package.
    /// @param pkgSlot Installed package table index.
    /// @param compIdx Zero-based bundle component index (0..3).
    /// @param initialRestarts Cumulative restart count for this component instance.
    /// @returns True when the component initialized and signaled ready.
    private func StartBundleComponentForPkg(pkgSlot int32, compIdx int32, initialRestarts uint32) bool {
        if !LoadInstalledBundleManifest(pkgSlot) {
            return false
        }
        return StartBundleComponentFromParsed(pkgSlot, compIdx, initialRestarts)
    }

    /// Launches component <paramref name="compIdx"/> using the already loaded <see cref="_bundleParsed"/> manifest.
    /// @param pkgSlot Installed package table index.
    /// @param compIdx Zero-based bundle component index (0..3).
    /// @param initialRestarts Cumulative restart count.
    /// @returns True when the component initialized cleanly.
    private func StartBundleComponentFromParsed(pkgSlot int32, compIdx int32, initialRestarts uint32) bool {
        if compIdx < 0 || compIdx >= _bundleParsed.ComponentCount {
            return false
        }
        var exeInode uint32 = 0U
        var exeBytes uint64 = 0UL
        if !LookupBundleComponentEntryInode(pkgSlot, compIdx, out exeInode, out exeBytes) ||
            exeInode == 0U ||
            exeBytes < 128UL {
            return false
        }
        return StartDynamicServiceWithParams(
            pkgSlot,
            compIdx,
            _bundleParsed.CompServiceTags[compIdx],
            _bundleParsed.CompCaps[compIdx],
            exeInode,
            exeBytes,
            initialRestarts
        )
    }

    /// Launches a dynamic Ring-3 PE32+ service directly from `/pkgs/<id>/<host_entry>` on BasaltFS with filtered SUP.DIR and optional scoped `/apps/<id>` storage session.
    /// @param pkgSlot Installed package table index.
    /// @param initialRestarts Cumulative restart count recorded for this service instance.
    /// @returns True when the dynamic service initialized and signaled ready on its control ring.
    private func StartDynamicServiceForPkg(pkgSlot int32, initialRestarts uint32) bool {
        if pkgSlot < 0 || pkgSlot >= _pkgCap || _pkgActive[pkgSlot] == 0U {
            return false
        }
        var exeInode uint32 = 0U
        var exeBytes uint64 = 0UL
        if !LookupInstalledEntryInode(pkgSlot, out exeInode, out exeBytes) || exeInode == 0U || exeBytes < 128UL {
            return false
        }
        return StartDynamicServiceWithParams(
            pkgSlot,
            -1,
            _pkgSvcTags[pkgSlot],
            _pkgCaps[pkgSlot],
            exeInode,
            exeBytes,
            initialRestarts
        )
    }

    /// Shared isolated dynamic Ring-3 PE32+ service launcher parameterized by service tag, capability mask, and binary inode.
    /// @param pkgSlot Installed package table index.
    /// @param compIdx Bundle component index (-1 for single-component packages, 0..3 for bundle components).
    /// @param serviceTag 8-byte ASCII service tag exposed by this task.
    /// @param svcCaps Static capability bitmask granted exclusively to this task.
    /// @param exeInode BasaltFS file inode of the PE32+ executable.
    /// @param exeBytes Exact byte length of the PE32+ executable.
    /// @param initialRestarts Cumulative restart count.
    /// @returns True when the service initialized and signaled ready.
    private func StartDynamicServiceWithParams(
        pkgSlot int32,
        compIdx int32,
        serviceTag uint64,
        svcCaps uint32,
        exeInode uint32,
        exeBytes uint64,
        initialRestarts uint32
    ) bool {
        let _ = exeBytes
        if serviceTag != 0UL && IsDynamicServiceTagActive(serviceTag) {
            return true
        }
        let slot = FindFreeDynamicServiceSlot()
        if slot < 0 {
            return false
        }

        var exeRoVmo uint64 = 0UL
        var readBytes uint64 = 0UL
        if !FsReadFileRoVmoByInode(exeInode, out exeRoVmo, out readBytes) || exeRoVmo == 0UL || readBytes < 128UL {
            if exeRoVmo != 0UL {
                let _ = SipAbi.CapRevoke(exeRoVmo, 1UL)
            }
            return false
        }

        var ctrlRingVmo uint64 = 0UL
        var dirRingVmo uint64 = 0UL
        var supDirEp uint64 = 0UL
        var childDirEp uint64 = 0UL
        var ctrlRingGrant uint64 = 0UL
        var dirRingGrant uint64 = 0UL
        var mapped uint64 = 0UL
        let ringRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        let ctrlRingVaddr = DynCtrlRingVaddr(slot)
        let dirRingVaddr = DynDirRingVaddr(slot)
        if SipAbi.VmoCreate(4096UL, out ctrlRingVmo) != 0L || SipAbi.VmoMap(
            0UL,
            ctrlRingVmo,
            ctrlRingVaddr,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.VmoGrant(ctrlRingVmo, ringRights, out ctrlRingGrant) != 0L || SipAbi.VmoCreate(
            4096UL,
            out dirRingVmo
        ) != 0L ||
            SipAbi.VmoMap(0UL, dirRingVmo, dirRingVaddr, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
            SipAbi.ChannelCreate(dirRingVmo, 16UL, out supDirEp, out childDirEp) != 0L || SipAbi.VmoGrant(
            dirRingVmo,
            ringRights,
            out dirRingGrant
        ) != 0L {
            let _ = SipAbi.CapRevoke(exeRoVmo, 1UL)
            CleanupPartialDynamicResources(
                ctrlRingVmo,
                ctrlRingVaddr,
                dirRingVmo,
                dirRingVaddr,
                supDirEp,
                childDirEp,
                ctrlRingGrant,
                dirRingGrant
            )
            return false
        }

        SipAbi.MemZero(ctrlRingVaddr, 4096UL)
        SipAbi.WriteU64(ctrlRingVaddr + 0x10UL, uint64(svcCaps))
        SipAbi.WriteU64(ctrlRingVaddr + 0x18UL, serviceTag)
        let bootInfoAddr = ServiceBus.GetBootInfoVaddr()
        let rawTsc = if bootInfoAddr != 0UL {
            SipAbi.ReadU64(bootInfoAddr + 0x10UL)
        } else {
            0UL
        }
        SipAbi.WriteU64(
            ctrlRingVaddr + 0x28UL,
            if rawTsc >= 1000000UL {
                rawTsc
            } else {
                2000000000UL
            }
        )
        SipAbi.WriteU64(ctrlRingVaddr + 0x30UL, UtcWallClock.NowUnixSeconds())
        SipAbi.WriteU64(ctrlRingVaddr + 0x38UL, SipAbi.ReadTsc())
        SipAbi.WriteU64(ctrlRingVaddr + 0x40UL, uint64(UtcWallClock.SourceFlags))
        HardwareCsprng.CopyPlatformExt(
            ServiceBus.GetPlatformExtVaddr(),
            ctrlRingVaddr + SipServiceProtocol.PlatformExtCtrlRingOffset
        )
        SipServiceProtocol.InitSessionRing(dirRingVaddr, 1U)

        var scopedAppEp uint64 = 0UL
        var scopedAppRingVmo uint64 = 0UL
        var scopedAppRingGrant uint64 = 0UL
        let grantStorage = (svcCaps & BpkgProtocol.CapStorageApp) != 0U
        if grantStorage {
            if !MintScopedAppFsSession(pkgSlot, out scopedAppEp, out scopedAppRingVmo, out scopedAppRingGrant) {
                let _ = SipAbi.CapRevoke(exeRoVmo, 1UL)
                CleanupPartialDynamicResources(
                    ctrlRingVmo,
                    ctrlRingVaddr,
                    dirRingVmo,
                    dirRingVaddr,
                    supDirEp,
                    childDirEp,
                    ctrlRingGrant,
                    dirRingGrant
                )
                return false
            }
        }

        let launchTag = 0x3B500000UL + _nextDynLaunchSeq
        _nextDynLaunchSeq = _nextDynLaunchSeq + 1UL
        let trackedBase = DynTrackedHandlesBase + (uint64(slot) * 512UL)
        var trackedCount uint64 = 0UL
        var taskCap uint64 = 0UL
        var threadCap uint64 = 0UL
        var ctrlEp uint64 = 0UL
        var bootRingVmo uint64 = 0UL
        let launched = Ring3PeChildLauncher.LaunchPeChild(
            exeRoVmo,
            readBytes,
            0UL,
            _faultEp,
            launchTag,
            trackedBase,
            out trackedCount,
            out taskCap,
            out threadCap,
            out ctrlEp,
            out bootRingVmo
        )
        let _ = SipAbi.CapRevoke(exeRoVmo, 1UL)
        if !launched {
            if scopedAppEp != 0UL {
                let _ = SipAbi.CapRevoke(scopedAppEp, 0UL)
            }
            if scopedAppRingGrant != 0UL {
                let _ = SipAbi.CapRevoke(scopedAppRingGrant, 1UL)
            }
            if scopedAppRingVmo != 0UL {
                let _ = SipAbi.CapRevoke(scopedAppRingVmo, 1UL)
            }
            CleanupPartialDynamicResources(
                ctrlRingVmo,
                ctrlRingVaddr,
                dirRingVmo,
                dirRingVaddr,
                supDirEp,
                childDirEp,
                ctrlRingGrant,
                dirRingGrant
            )
            return false
        }

        _svcActive[slot] = 1U
        _svcPkgIdx[slot] = pkgSlot
        _svcCompIdx[slot] = compIdx
        _svcTag[slot] = serviceTag
        _svcLaunchTag[slot] = launchTag
        _svcCaps[slot] = svcCaps
        _svcHealthy[slot] = 0U
        _svcRestarts[slot] = initialRestarts
        _svcSessions[slot] = 0U
        _svcAcquiredGop[slot] = 0U
        _svcConnectedGop[slot] = 0U
        _svcTask[slot] = taskCap
        _svcThread[slot] = threadCap
        _svcCtrlEp[slot] = ctrlEp
        _svcBootRingVmo[slot] = bootRingVmo
        _svcCtrlRingVmo[slot] = ctrlRingVmo
        _svcDirSupEp[slot] = supDirEp
        if _eventPortEp != 0UL && supDirEp != 0UL {
            let _ = SipAbi.PortBind(_eventPortEp, supDirEp, 0UL, DynDirPortKeyBase | uint64(slot))
        }
        _svcDirRingVmo[slot] = dirRingVmo
        _svcAppFsRingVmo[slot] = scopedAppRingVmo
        _svcTrackedCount[slot] = trackedCount

        var sentOk = SipServiceProtocol.SendHandleBlocking(ctrlEp, ctrlRingGrant)
        if sentOk {
            ctrlRingGrant = 0UL
            sentOk = SipServiceProtocol.SendHandleBlocking(ctrlEp, childDirEp)
        }
        if sentOk {
            childDirEp = 0UL
            sentOk = SipServiceProtocol.SendHandleBlocking(ctrlEp, dirRingGrant)
        }
        if sentOk {
            dirRingGrant = 0UL
        }
        if sentOk && grantStorage {
            sentOk = SipServiceProtocol.SendHandleBlocking(ctrlEp, scopedAppEp)
            if sentOk {
                scopedAppEp = 0UL
                sentOk = SipServiceProtocol.SendHandleBlocking(ctrlEp, scopedAppRingGrant)
                if sentOk {
                    scopedAppRingGrant = 0UL
                }
            }
        }
        if !sentOk {
            if ctrlRingGrant != 0UL {
                let _ = SipAbi.CapRevoke(ctrlRingGrant, 1UL)
            }
            if childDirEp != 0UL {
                let _ = SipAbi.CapRevoke(childDirEp, 0UL)
            }
            if dirRingGrant != 0UL {
                let _ = SipAbi.CapRevoke(dirRingGrant, 1UL)
            }
            if scopedAppEp != 0UL {
                let _ = SipAbi.CapRevoke(scopedAppEp, 0UL)
            }
            if scopedAppRingGrant != 0UL {
                let _ = SipAbi.CapRevoke(scopedAppRingGrant, 1UL)
            }
            StopDynamicServiceSlot(slot, false)
            return false
        }

        var polls int32 = 0
        while polls < 200 {
            let drained = DrainDynamicServiceDirectoryEndpoints()
            SipAbi.MemoryFence()
            if SipAbi.ReadU64(ctrlRingVaddr + 0x00UL) == SipServiceProtocol.SessionRingMagic && SipAbi.ReadU64(
                ctrlRingVaddr + 0x20UL
            ) == 1UL {
                _svcHealthy[slot] = 1U
                _svcConsecFaults[slot] = 0U
                return true
            }
            var thIdx uint64 = 0UL
            if ServiceBus.HasPendingFaultForTag(launchTag) || SipAbi.WaitSetWait(
                0UL,
                threadCap,
                1UL,
                SipAbi.WaitAny,
                0UL,
                out thIdx
            ) == 0L {
                StopDynamicServiceSlot(slot, false)
                return false
            }
            if !drained {
                var waitIdx uint64 = 0UL
                let wSt = SipAbi.WaitSetWait(0UL, ctrlEp, 1UL, SipAbi.WaitAny, 50000000UL, out waitIdx)
                if wSt != 0L && wSt != -9L {
                    StopDynamicServiceSlot(slot, false)
                    return false
                }
            }
            polls = polls + 1
        }
        StopDynamicServiceSlot(slot, false)
        return false
    }

    /// Cleanly shuts down (when <paramref name="graceful"/> is true) and revokes all resources of dynamic service <paramref name="slot"/>.
    /// @param slot Active dynamic service slot index (0..7).
    /// @param graceful True to send `CtrlOpShutdown` and await thread exit before revoking handles.
    private func StopDynamicServiceSlot(slot int32, graceful bool) void {
        if slot < 0 || slot >= _svcCap {
            return
        }
        let ctrlRingVaddr = DynCtrlRingVaddr(slot)
        let dirRingVaddr = DynDirRingVaddr(slot)
        IoServiceHost.DetachExternalNetBridge(slot)
        if graceful && _svcHealthy[slot] != 0U && _svcCtrlEp[slot] != 0UL {
            var r0 uint64 = 0UL
            var r1 uint64 = 0UL
            var r2 uint64 = 0UL
            var r3 uint64 = 0UL
            let _ = SipServiceProtocol.CallSessionBlocking(
                _svcCtrlEp[slot],
                ctrlRingVaddr,
                SipServiceProtocol.CtrlOpShutdown,
                0U,
                ServiceBus.AllocCtrlReqId(),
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
            if _svcThread[slot] != 0UL {
                var wIdx uint64 = 0UL
                let _ = SipAbi.WaitSetWait(0UL, _svcThread[slot], 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
            }
        }
        _svcHealthy[slot] = 0U
        _svcActive[slot] = 0U
        _svcAcquiredGop[slot] = 0U
        _svcConnectedGop[slot] = 0U
        UpdateConsoleGopYielded()
        if _svcThread[slot] != 0UL {
            let _ = SipAbi.CapRevoke(_svcThread[slot], 0UL)
            _svcThread[slot] = 0UL
        }
        if _svcTask[slot] != 0UL {
            let _ = SipAbi.CapRevoke(_svcTask[slot], 0UL)
            _svcTask[slot] = 0UL
        }
        var dIdx int32 = 0
        while dIdx < MaxLeasedDevsPerSvc {
            let lOff = (slot * MaxLeasedDevsPerSvc) + dIdx
            if _svcLeasedRootCaps[lOff] != 0UL {
                let _ = SipAbi.CapRevoke(_svcLeasedRootCaps[lOff], 0UL)
                _svcLeasedRootCaps[lOff] = 0UL
            }
            dIdx = dIdx + 1
        }
        if _svcCtrlEp[slot] != 0UL {
            let _ = SipAbi.CapRevoke(_svcCtrlEp[slot], 0UL)
            _svcCtrlEp[slot] = 0UL
        }
        if _svcBootRingVmo[slot] != 0UL {
            let _ = SipAbi.CapRevoke(_svcBootRingVmo[slot], 1UL)
            _svcBootRingVmo[slot] = 0UL
        }
        if _svcCtrlRingVmo[slot] != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _svcCtrlRingVmo[slot], ctrlRingVaddr, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_svcCtrlRingVmo[slot], 1UL)
            _svcCtrlRingVmo[slot] = 0UL
        }
        if _svcDirSupEp[slot] != 0UL {
            if _eventPortEp != 0UL {
                let _ = SipAbi.PortUnbind(_eventPortEp, _svcDirSupEp[slot])
            }
            let _ = SipAbi.CapRevoke(_svcDirSupEp[slot], 0UL)
            _svcDirSupEp[slot] = 0UL
        }
        if _svcDirRingVmo[slot] != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _svcDirRingVmo[slot], dirRingVaddr, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_svcDirRingVmo[slot], 1UL)
            _svcDirRingVmo[slot] = 0UL
        }
        if _svcAppFsRingVmo[slot] != 0UL {
            let _ = SipAbi.CapRevoke(_svcAppFsRingVmo[slot], 1UL)
            _svcAppFsRingVmo[slot] = 0UL
        }
        if _svcTrackedCount[slot] > 0UL {
            Ring3PeChildLauncher.CleanupTrackedVmos(
                DynTrackedHandlesBase + (uint64(slot) * 512UL),
                _svcTrackedCount[slot]
            )
            _svcTrackedCount[slot] = 0UL
        }
        _svcPkgIdx[slot] = -1
        _svcCompIdx[slot] = -1
        _svcTag[slot] = 0UL
        _svcLaunchTag[slot] = 0UL
        _svcCaps[slot] = 0U
    }

    /// Mints a subtree-locked ReadWrite FS.ROOT session rooted exclusively at `/apps/<id>` for a dynamic packaged service.
    /// @param pkgSlot Installed package slot index.
    /// @param outClientEp Receives the child-side scoped FS channel endpoint handle.
    /// @param outRootRingVmo Receives the temporary root ring VMO handle to close after sending <paramref name="outClientRingGrant"/>.
    /// @param outClientRingGrant Receives the 4 KB RW ring VMO grant to transfer to the child service.
    /// @returns True when FS.EXE accepted the scoped subtree session.
    public func MintScopedAppFsSession(
        pkgSlot int32,
        out outClientEp uint64,
        out outRootRingVmo uint64,
        out outClientRingGrant uint64
    ) bool {
        outClientEp = 0UL
        outRootRingVmo = 0UL
        outClientRingGrant = 0UL
        let appDirIno = EnsureAppDirTree(_pkgIds, pkgSlot * 48, _pkgIdLens[pkgSlot])
        if appDirIno == 0U {
            return false
        }
        var ringVmo uint64 = 0UL
        var serverEp uint64 = 0UL
        var clientEp uint64 = 0UL
        var serverGrant uint64 = 0UL
        var clientGrant uint64 = 0UL
        var mapped uint64 = 0UL
        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(4096UL, out ringVmo) != 0L || SipAbi.VmoMap(
            0UL,
            ringVmo,
            PkgScratchSmallBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if ringVmo != 0UL {
                let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            }
            return false
        }
        SipServiceProtocol.InitSessionRing(PkgScratchSmallBase, 1U)
        let _ = SipAbi.VmoUnmap(0UL, ringVmo, PkgScratchSmallBase, 0UL, 4096UL)

        if SipAbi.ChannelCreate(ringVmo, 16UL, out serverEp, out clientEp) != 0L || SipAbi.VmoGrant(
            ringVmo,
            rwGrant,
            out serverGrant
        ) != 0L ||
            SipAbi.VmoGrant(ringVmo, rwGrant, out clientGrant) != 0L {
            if serverEp != 0UL {
                let _ = SipAbi.CapRevoke(serverEp, 0UL)
            }
            if clientEp != 0UL {
                let _ = SipAbi.CapRevoke(clientEp, 0UL)
            }
            if serverGrant != 0UL {
                let _ = SipAbi.CapRevoke(serverGrant, 1UL)
            }
            if clientGrant != 0UL {
                let _ = SipAbi.CapRevoke(clientGrant, 1UL)
            }
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return false
        }
        var fsSentOk = SipServiceProtocol.SendHandleBlocking(_fsClientEp, serverEp)
        if fsSentOk {
            serverEp = 0UL
            fsSentOk = SipServiceProtocol.SendHandleBlocking(_fsClientEp, serverGrant)
            if fsSentOk {
                serverGrant = 0UL
            }
        }
        if !fsSentOk {
            if serverEp != 0UL {
                let _ = SipAbi.CapRevoke(serverEp, 0UL)
            }
            if serverGrant != 0UL {
                let _ = SipAbi.CapRevoke(serverGrant, 1UL)
            }
            let _ = SipAbi.CapRevoke(clientEp, 0UL)
            let _ = SipAbi.CapRevoke(clientGrant, 1UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return false
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _fsClientEp,
            SupFsClientRingBase,
            SipServiceProtocol.FsOpOpenScopedSession,
            0U,
            NextFsReqId(),
            uint64(appDirIno),
            uint64(SipServiceProtocol.FsSessionRightRead | SipServiceProtocol.FsSessionRightWrite),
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
            let _ = SipAbi.CapRevoke(clientEp, 0UL)
            let _ = SipAbi.CapRevoke(clientGrant, 1UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return false
        }
        outClientEp = clientEp
        outRootRingVmo = ringVmo
        outClientRingGrant = clientGrant
        return true
    }

    /// Scans `/system/services/*.grant` on cold boot, verifies `/pkgs/<id>/signature.sig` against `/system/keys/`, and optionally launches verified auto-start services in dependency order.
    /// @param startAutoStart True to launch auto-start services immediately after discovery.
    private func DiscoverInstalledPackagesOnFs(startAutoStart bool) void {
        RecoverPendingPackageTransactionOnFs()
        var p int32 = 0
        while p < _pkgCap {
            if !IsPackageReferencedByActiveService(p) {
                _pkgActive[p] = 0U
            }
            p = p + 1
        }
        let svcDirIno = LookupPathLiteral("/system/services")
        if svcDirIno == 0U {
            return
        }

        let listBytes uint64 = 32768UL
        var outVmo uint64 = 0UL
        var outGrant uint64 = 0UL
        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(listBytes, out outVmo) != 0L || SipAbi.VmoGrant(outVmo, rwGrant, out outGrant) != 0L {
            if outVmo != 0UL {
                let _ = SipAbi.CapRevoke(outVmo, 1UL)
            }
            return
        }
        if !SipServiceProtocol.SendHandleBlocking(_fsClientEp, outGrant) {
            let _ = SipAbi.CapRevoke(outVmo, 1UL)
            return
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _fsClientEp,
            SupFsClientRingBase,
            SipServiceProtocol.FsOpListDirUtf8,
            0U,
            NextFsReqId(),
            uint64(svcDirIno),
            0UL,
            listBytes,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if st != SipServiceProtocol.RpcOk || r0 == 0UL {
            let _ = SipAbi.CapRevoke(outVmo, 1UL)
            return
        }

        let grantInodes = [256]uint32{}
        var grantCount int32 = 0
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, outVmo, PkgScratchSmallBase, 0UL, listBytes, SipAbi.ProtRead, out mapped) == 0L {
            var off uint64 = 0UL
            var i uint64 = 0UL
            while i < r0 && off < listBytes && grantCount < MaxScaledPackages {
                let rec = PkgScratchSmallBase + off
                let recLen = uint64(SipAbi.ReadU16(rec + 0x18UL))
                if recLen < 32UL || (off + recLen) > listBytes {
                    break
                }
                let ino = SipAbi.ReadU32(rec + 0x00UL)
                let kind = SipAbi.ReadU32(rec + 0x04UL)
                let bLen = SipAbi.ReadU64(rec + 0x08UL)
                let nLen = int32(SipAbi.ReadU16(rec + 0x1AUL))
                if kind == 2U &&
                    bLen == BpkgProtocol.GrantRecordBytes &&
                    nLen > 6 &&
                    EndsWithGrantExt(rec + 0x20UL, nLen) {
                    grantInodes[grantCount] = ino
                    grantCount = grantCount + 1
                }
                off = off + recLen
                i = i + 1UL
            }
            let _ = SipAbi.VmoUnmap(0UL, outVmo, PkgScratchSmallBase, 0UL, listBytes)
        }
        let _ = SipAbi.CapRevoke(outVmo, 1UL)

        var g int32 = 0
        while g < grantCount {
            TryLoadVerifiedGrantAtBoot(grantInodes[g])
            g = g + 1
        }
        SipHeap.Release(grantInodes)
        if startAutoStart {
            StartAutoStartServices()
        }
    }

    /// Reads one persisted `/system/services/<id>.grant`, verifies `/pkgs/<id>/signature.sig` against `/system/keys/`, and registers the package in memory without launching services prematurely.
    /// @param grantInode BasaltFS file inode of the 256-byte `.grant` record.
    private func TryLoadVerifiedGrantAtBoot(grantInode uint32) void {
        var readLen int32 = 0
        if !FsReadSmallFileByInode(grantInode, _grantBuf, 256, out readLen) || readLen != 256 {
            return
        }
        let slot = FindFreePackageSlot()
        if slot < 0 || !DeserializeGrantIntoSlot(slot, _grantBuf) {
            return
        }
        if HasDuplicateActivePackageSlot(slot) {
            _pkgActive[slot] = 0U
            return
        }

        if !VerifyInstalledPackageSignatureOnFs(slot) {
            _pkgActive[slot] = 0U
            return
        }
        if LoadInstalledBundleManifest(slot) {
            StorePackageRequiresInSlot(slot, _bundleParsed)
        }
    }

    /// Returns true when any active dynamic service currently exposes <paramref name="serviceTag"/>.
    /// @param serviceTag 8-byte ASCII service tag to check.
    /// @returns True when a running dynamic service already holds <paramref name="serviceTag"/>.
    private func IsDynamicServiceTagActive(serviceTag uint64) bool {
        var s int32 = 0
        while s < _svcCap {
            if _svcActive[s] != 0U && _svcTag[s] == serviceTag {
                return true
            }
            s = s + 1
        }
        return false
    }

    /// Returns true when any active dynamic service slot references package slot <paramref name="pkgSlot"/>.
    /// @param pkgSlot Installed package table index.
    /// @returns True when at least one running service belongs to <paramref name="pkgSlot"/>.
    private func IsPackageReferencedByActiveService(pkgSlot int32) bool {
        var s int32 = 0
        while s < _svcCap {
            if _svcActive[s] != 0U && _svcPkgIdx[s] == pkgSlot {
                return true
            }
            s = s + 1
        }
        return false
    }

    /// Returns true when another active package slot already carries the same package identifier as <paramref name="candidateSlot"/>.
    /// @param candidateSlot Newly deserialized package slot index.
    /// @returns True when a duplicate package entry already exists.
    private func HasDuplicateActivePackageSlot(candidateSlot int32) bool {
        let len = _pkgIdLens[candidateSlot]
        let baseC = candidateSlot * 48
        var p int32 = 0
        while p < _pkgCap {
            if p != candidateSlot && _pkgActive[p] != 0U && _pkgIdLens[p] == len {
                let baseP = p * 48
                var match = true
                var i int32 = 0
                while i < len {
                    if _pkgIds[baseP + i] != _pkgIds[baseC + i] {
                        match = false
                        break
                    }
                    i = i + 1
                }
                if match {
                    return true
                }
            }
            p = p + 1
        }
        return false
    }

    /// Verifies `/pkgs/<id>/signature.sig` on disk matches the pinned key in `/system/keys/` and grant signer fingerprint at cold boot.
    /// @param slot Package table slot index.
    /// @returns True when `/pkgs/<id>/signature.sig` and host binary are intact and trusted.
    private func VerifyInstalledPackageSignatureOnFs(slot int32) bool {
        var pLen int32 = 0
        AppendLiteral(_pathBuf, ref pLen, 128, "/pkgs/")
        AppendPool(_pathBuf, ref pLen, 128, _pkgIds, slot * 48, _pkgIdLens[slot])
        AppendLiteral(_pathBuf, ref pLen, 128, "/signature.sig")
        let sigIno = LookupPathSlice(_pathBuf, 0, pLen)
        if sigIno == 0U {
            return false
        }

        var sigVmo uint64 = 0UL
        var sigLen uint64 = 0UL
        if !FsReadFileRoVmoByInode(sigIno, out sigVmo, out sigLen) ||
            sigVmo == 0UL ||
            sigLen != BpkgProtocol.SignatureFileBytes {
            if sigVmo != 0UL {
                let _ = SipAbi.CapRevoke(sigVmo, 1UL)
            }
            return false
        }

        let mapBytes uint64 = 16384UL
        var mapped uint64 = 0UL
        var headerValid = false
        let certPub = [2649]uint8{}
        if SipAbi.VmoMap(0UL, sigVmo, PkgScratchSmallBase, 0UL, mapBytes, SipAbi.ProtRead, out mapped) == 0L {
            if SipAbi.ReadU64(PkgScratchSmallBase + 0x00UL) == BpkgProtocol.SignatureMagic && SipAbi.ReadU32(
                PkgScratchSmallBase + 0x08UL
            ) == _pkgTiers[slot] {
                BpkgArchiveAndManifest.ReadHybridPubFromSig(
                    PkgScratchSmallBase,
                    BpkgProtocol.SigOffSignerEdPub,
                    BpkgProtocol.SigOffSignerMlDsaPub,
                    _newSignerPub
                )
                if _pkgTiers[slot] == BpkgProtocol.TierOfficialRelease {
                    BpkgArchiveAndManifest.ReadHybridPubFromSig(
                        PkgScratchSmallBase,
                        BpkgProtocol.SigOffCertEdPub,
                        BpkgProtocol.SigOffCertMlDsaPub,
                        certPub
                    )
                }
                headerValid = true
            }
            let _ = SipAbi.VmoUnmap(0UL, sigVmo, PkgScratchSmallBase, 0UL, mapBytes)
        }
        let _ = SipAbi.CapRevoke(sigVmo, 1UL)

        var ok = false
        if headerValid {
            Shake256AndCrypto.Shake256Once(_newSignerPub, 0, BpkgProtocol.HybridPubKeyBytes, _hashTmp, 0, 32)
            let fp = BpkgProtocol.ReadU64Le(_hashTmp, 0)
            if fp == _pkgSignerFps[slot] {
                if _pkgTiers[slot] == BpkgProtocol.TierPublisher {
                    var pubTmp = [32]uint8{}
                    var j int32 = 0
                    while j < _pkgPubLens[slot] {
                        pubTmp[j] = _pkgPubs[(slot * 24) + j]
                        j = j + 1
                    }
                    ok = ReadPublisherKeyOnFs(pubTmp, _pkgPubLens[slot], _pinnedPub) &&
                        Shake256AndCrypto.ConstantTimeEquals(
                        _newSignerPub,
                        0,
                        _pinnedPub,
                        0,
                        BpkgProtocol.HybridPubKeyBytes
                    )
                    SipHeap.Release(pubTmp)
                } else if _pkgTiers[slot] == BpkgProtocol.TierLocalDev {
                    ok = _localDevReady && Shake256AndCrypto.ConstantTimeEquals(
                        _newSignerPub,
                        0,
                        _localDevPub,
                        0,
                        BpkgProtocol.HybridPubKeyBytes
                    )
                } else if _pkgTiers[slot] == BpkgProtocol.TierOfficialRelease {
                    Shake256AndCrypto.Shake256Once(certPub, 0, BpkgProtocol.HybridPubKeyBytes, _hashTmp, 0, 64)
                    ok = Shake256AndCrypto.ConstantTimeEquals(_hashTmp, 0, _rootAnchor, 0, 64)
                }
            }
        }
        SipHeap.Release(certPub)
        return ok
    }

    /// Checks whether a local developer seed matches all-zero or a legacy deterministic boot-seed derivation.
    /// @param seed Seed buffer of at least `BpkgProtocol.LocalDevSeedBytes` bytes.
    /// @returns True when the seed must be replaced with a freshly generated hardware-entropy credential.
    private func IsLegacyDeterministicDevSeed(seed[]uint8) bool {
        var anyNonZero uint8 = 0U
        var i int32 = 0
        while i < BpkgProtocol.LocalDevSeedBytes {
            anyNonZero = anyNonZero | seed[i]
            i = i + 1
        }
        if anyNonZero == 0U {
            return true
        }
        let seedInput = [32]uint8{}
        let candidate = [89]uint8{}
        let legacySeeds = [3]uint64{0xBADA550000000001UL, 0x123456789ABCDEF0UL, _seed}
        var matched = false
        var k int32 = 0
        while k < 3 && !matched {
            let legacySeed = legacySeeds[k]
            BpkgProtocol.WriteU64Le(seedInput, 0, legacySeed ^ 0x424153414C544445UL)
            BpkgProtocol.WriteU64Le(seedInput, 8, 0x564B455930303032UL)
            BpkgProtocol.WriteU64Le(seedInput, 16, legacySeed + 0x9E3779B97F4A7C15UL)
            BpkgProtocol.WriteU64Le(seedInput, 24, 0x50514D4C44534138UL)
            Shake256AndCrypto.Shake256Once(seedInput, 0, 32, candidate, 0, BpkgProtocol.LocalDevSeedBytes)
            if Shake256AndCrypto.ConstantTimeEquals(seed, 0, candidate, 0, BpkgProtocol.LocalDevSeedBytes) {
                matched = true
            }
            k = k + 1
        }
        Shake256AndCrypto.ZeroBytes(seedInput, 0, 32)
        Shake256AndCrypto.ZeroBytes(candidate, 0, BpkgProtocol.LocalDevSeedBytes)
        SipHeap.Release(seedInput)
        SipHeap.Release(candidate)
        return matched
    }

    /// Derives the Ed448 + ML-DSA-87 hybrid public key from <paramref name="seed"/> into <paramref name="outPub"/>.
    /// @param seed 89-byte local developer seed.
    /// @param outPub Destination 2,649-byte hybrid public key buffer.
    private func DeriveLocalDevPublicKey(seed[]uint8, outPub[]uint8) void {
        var i int32 = 0
        while i < BpkgProtocol.Ed448KeyBytes {
            _edSeedTmp[i] = seed[i]
            i = i + 1
        }
        i = 0
        while i < 32 {
            _mlSeedTmp[i] = seed[BpkgProtocol.Ed448KeyBytes + i]
            i = i + 1
        }
        Ed448.PublicFromSeed(_edSeedTmp, 0, outPub, 0)
        MlDsa87.KeyGenFromSeed(_mlSeedTmp, 0, outPub, BpkgProtocol.Ed448KeyBytes)
        Shake256AndCrypto.ZeroBytes(_edSeedTmp, 0, BpkgProtocol.Ed448KeyBytes)
        Shake256AndCrypto.ZeroBytes(_mlSeedTmp, 0, 32)
    }

    /// Ensures `/system/keys/root.pub` and unique hardware-entropy `/system/keys/local-dev.{seed,pub}` exist on BasaltFS.
    private func EnsureSystemKeysOnFs() void {
        if _fsClientEp == 0UL {
            _localDevReady = false
            _localDevError = SipServiceProtocol.RpcErrPeerClosed
            return
        }
        let keysIno = LookupPathLiteral("/system/keys")
        if keysIno == 0U {
            _localDevReady = false
            _localDevError = SipServiceProtocol.RpcErrKeyPersistFailed
            return
        }

        if LookupChildLiteral(keysIno, "root.pub") == 0U {
            let _ = FsWriteBytesFile(keysIno, "root.pub", _rootAnchor, BpkgProtocol.RootAnchorBytes)
        }

        let seedIno = LookupChildLiteral(keysIno, "local-dev.seed")
        let pubIno = LookupChildLiteral(keysIno, "local-dev.pub")
        if seedIno != 0U && pubIno != 0U {
            var sLen int32 = 0
            var pLen int32 = 0
            if FsReadSmallFileByInode(seedIno, _localDevSeed, BpkgProtocol.LocalDevSeedBytes, out sLen) &&
                sLen == BpkgProtocol.LocalDevSeedBytes &&
                FsReadSmallFileByInode(pubIno, _localDevPub, BpkgProtocol.HybridPubKeyBytes, out pLen) &&
                pLen == BpkgProtocol.HybridPubKeyBytes &&
                !IsLegacyDeterministicDevSeed(_localDevSeed) {
                let verifyPub = [2649]uint8{}
                DeriveLocalDevPublicKey(_localDevSeed, verifyPub)
                let pubMatches = Shake256AndCrypto.ConstantTimeEquals(
                    verifyPub,
                    0,
                    _localDevPub,
                    0,
                    BpkgProtocol.HybridPubKeyBytes
                )
                Shake256AndCrypto.ZeroBytes(verifyPub, 0, BpkgProtocol.HybridPubKeyBytes)
                SipHeap.Release(verifyPub)
                if pubMatches {
                    _localDevReady = true
                    _localDevError = 0
                    return
                }
            }
        }

        if !HardwareCsprng.IsSeeded || HardwareCsprng.EntropyFlags == 0U {
            Shake256AndCrypto.ZeroBytes(_localDevSeed, 0, BpkgProtocol.LocalDevSeedBytes)
            Shake256AndCrypto.ZeroBytes(_localDevPub, 0, BpkgProtocol.HybridPubKeyBytes)
            _localDevReady = false
            _localDevError = SipServiceProtocol.RpcErrNoEntropy
            return
        }

        let rngChunk0 = [32]uint8{}
        let rngChunk1 = [32]uint8{}
        let rngChunk2 = [32]uint8{}
        let gotRng = HardwareCsprng.TryFillBytes32(0x4C4445564B455931UL, rngChunk0) && HardwareCsprng.TryFillBytes32(
            0x4C4445564B455932UL,
            rngChunk1
        ) &&
            HardwareCsprng.TryFillBytes32(0x4C4445564B455933UL, rngChunk2)
        if !gotRng {
            Shake256AndCrypto.ZeroBytes(rngChunk0, 0, 32)
            Shake256AndCrypto.ZeroBytes(rngChunk1, 0, 32)
            Shake256AndCrypto.ZeroBytes(rngChunk2, 0, 32)
            SipHeap.Release(rngChunk0)
            SipHeap.Release(rngChunk1)
            SipHeap.Release(rngChunk2)
            Shake256AndCrypto.ZeroBytes(_localDevSeed, 0, BpkgProtocol.LocalDevSeedBytes)
            Shake256AndCrypto.ZeroBytes(_localDevPub, 0, BpkgProtocol.HybridPubKeyBytes)
            _localDevReady = false
            _localDevError = SipServiceProtocol.RpcErrNoEntropy
            return
        }

        var idx int32 = 0
        while idx < 32 {
            _localDevSeed[idx] = rngChunk0[idx]
            _localDevSeed[32 + idx] = rngChunk1[idx]
            idx = idx + 1
        }
        idx = 0
        while idx < (BpkgProtocol.LocalDevSeedBytes - 64) {
            _localDevSeed[64 + idx] = rngChunk2[idx]
            idx = idx + 1
        }
        Shake256AndCrypto.ZeroBytes(rngChunk0, 0, 32)
        Shake256AndCrypto.ZeroBytes(rngChunk1, 0, 32)
        Shake256AndCrypto.ZeroBytes(rngChunk2, 0, 32)
        SipHeap.Release(rngChunk0)
        SipHeap.Release(rngChunk1)
        SipHeap.Release(rngChunk2)

        DeriveLocalDevPublicKey(_localDevSeed, _localDevPub)
        let okSeed = FsWriteBytesFile(keysIno, "local-dev.seed", _localDevSeed, BpkgProtocol.LocalDevSeedBytes)
        let okPub = okSeed && FsWriteBytesFile(keysIno, "local-dev.pub", _localDevPub, BpkgProtocol.HybridPubKeyBytes)
        if !okPub {
            Shake256AndCrypto.ZeroBytes(_localDevSeed, 0, BpkgProtocol.LocalDevSeedBytes)
            Shake256AndCrypto.ZeroBytes(_localDevPub, 0, BpkgProtocol.HybridPubKeyBytes)
            _localDevReady = false
            _localDevError = SipServiceProtocol.RpcErrKeyPersistFailed
            return
        }
        let _ = SyncFsVolume()

        let checkSeedIno = LookupChildLiteral(keysIno, "local-dev.seed")
        let checkPubIno = LookupChildLiteral(keysIno, "local-dev.pub")
        var checkSeedLen int32 = 0
        var checkPubLen int32 = 0
        let checkBuf = [2649]uint8{}
        let readOk = checkSeedIno != 0U &&
            checkPubIno != 0U &&
            FsReadSmallFileByInode(checkSeedIno, checkBuf, BpkgProtocol.LocalDevSeedBytes, out checkSeedLen) &&
            checkSeedLen == BpkgProtocol.LocalDevSeedBytes &&
            Shake256AndCrypto.ConstantTimeEquals(checkBuf, 0, _localDevSeed, 0, BpkgProtocol.LocalDevSeedBytes) &&
            FsReadSmallFileByInode(checkPubIno, checkBuf, BpkgProtocol.HybridPubKeyBytes, out checkPubLen) &&
            checkPubLen == BpkgProtocol.HybridPubKeyBytes &&
            Shake256AndCrypto.ConstantTimeEquals(checkBuf, 0, _localDevPub, 0, BpkgProtocol.HybridPubKeyBytes)
        Shake256AndCrypto.ZeroBytes(checkBuf, 0, BpkgProtocol.HybridPubKeyBytes)
        SipHeap.Release(checkBuf)
        if !readOk {
            Shake256AndCrypto.ZeroBytes(_localDevSeed, 0, BpkgProtocol.LocalDevSeedBytes)
            Shake256AndCrypto.ZeroBytes(_localDevPub, 0, BpkgProtocol.HybridPubKeyBytes)
            _localDevReady = false
            _localDevError = SipServiceProtocol.RpcErrKeyPersistFailed
            return
        }

        _localDevReady = true
        _localDevError = 0
    }

    /// Extracts <paramref name="parsed"/> into staging directory `/pkgs/.stage.<id>/`, verifies manifest and signature files, and leaves any active `/pkgs/<id>/` untouched.
    /// @param baseAddr Mapped `.bpkg` archive base address.
    /// @param parsed Validated archive manifest header.
    /// @returns True when all archive files and `/apps/<id>/` were staged cleanly.
    private func ExtractArchiveToStageDir(baseAddr uint64, parsed BpkgParsedManifest) bool {
        let pkgsRoot = LookupPathLiteral("/pkgs")
        if pkgsRoot == 0U {
            return false
        }
        let stageName = [64]uint8{}
        var sLen int32 = 0
        AppendLiteral(stageName, ref sLen, 64, ".stage.")
        AppendSlice(stageName, ref sLen, 64, parsed.Id, 0, parsed.IdLen)
        let oldStage = LookupChildSlice(pkgsRoot, stageName, 0, sLen)
        if oldStage != 0U {
            ClearDirectoryRecursive(oldStage, 4)
            let _ = FsRmdirSlice(pkgsRoot, stageName, 0, sLen)
        }
        let stageDir = EnsureChildDir(pkgsRoot, stageName, 0, sLen)
        SipHeap.Release(stageName)
        if stageDir == 0U {
            return false
        }

        var i uint32 = 0U
        while i < parsed.FileCount {
            let ent = baseAddr + BpkgProtocol.HeaderBytes + (uint64(i) * BpkgProtocol.DirEntryBytes)
            let dOff = SipAbi.ReadU64(ent + 0x00UL)
            let dLen = SipAbi.ReadU64(ent + 0x08UL)
            let pLen = int32(SipAbi.ReadU16(ent + 0x30UL))
            var j int32 = 0
            while j < pLen {
                _pathBuf[j] = SipAbi.ReadU8(ent + 0x40UL + uint64(j))
                j = j + 1
            }

            var curDir = stageDir
            var segStart int32 = 0
            var k int32 = 0
            while k < pLen {
                if _pathBuf[k] == 47U {
                    curDir = EnsureChildDir(curDir, _pathBuf, segStart, k - segStart)
                    if curDir == 0U {
                        return false
                    }
                    segStart = k + 1
                }
                k = k + 1
            }
            let leafLen = pLen - segStart
            if !FsWriteFromMappedMem(curDir, _pathBuf, segStart, leafLen, baseAddr + dOff, dLen) {
                return false
            }
            i = i + 1U
        }

        if LookupChildLiteral(stageDir, "manifest.json") == 0U || LookupChildLiteral(stageDir, "signature.sig") == 0U {
            return false
        }
        return EnsureAppDirTree(parsed.Id, 0, parsed.IdLen) != 0U
    }

    /// Computes IEEE 802.3 CRC-32 over <paramref name="byteLen"/> bytes in <paramref name="buf"/>.
    /// @param buf Source byte array.
    /// @param byteLen Exact byte length to checksum.
    /// @returns Computed 32-bit CRC-32 checksum.
    private func ComputeCrc32Arr(buf[]uint8, byteLen int32) uint32 {
        var crc uint32 = 0xFFFFFFFFU
        var i int32 = 0
        while i < byteLen {
            crc = crc ^ uint32(buf[i])
            var bit int32 = 0
            while bit < 8 {
                if (crc & 1U) != 0U {
                    crc = (crc >> 1) ^ 0xEDB88320U
                } else {
                    crc = crc >> 1
                }
                bit = bit + 1
            }
            i = i + 1
        }
        return ~crc
    }

    /// Encodes the 144-byte CRC-32-protected `/system/services/.pkgtx.bin` commit record.
    /// @param dst144 Destination 144-byte buffer.
    /// @param txFlags Bitmask (`1` = publisher key staged, `2` = tier1 stamp staged).
    /// @param tier1Stamp Staged Tier-1 UNIX timestamp.
    /// @param id Package ID bytes.
    /// @param idLen Package ID byte length.
    /// @param pub Publisher prefix bytes.
    /// @param pubLen Publisher prefix byte length.
    private func BuildPackageTxRecord(
        dst144[]uint8,
        txFlags uint32,
        tier1Stamp uint64,
        id[]uint8,
        idLen int32,
        pub[]uint8,
        pubLen int32
    ) void {
        var i int32 = 0
        while i < 144 {
            dst144[i] = 0U
            i = i + 1
        }
        BpkgProtocol.WriteU64Le(dst144, 0, 0x3130305854474B50UL)
        WriteU32LeArr(dst144, 8, 1U)
        WriteU32LeArr(dst144, 12, txFlags)
        BpkgProtocol.WriteU64Le(dst144, 16, tier1Stamp)
        WriteU32LeArr(dst144, 24, uint32(idLen))
        WriteU32LeArr(dst144, 28, uint32(pubLen))
        i = 0
        while i < idLen && i < 48 {
            dst144[32 + i] = id[i]
            i = i + 1
        }
        i = 0
        while i < pubLen && i < 48 {
            dst144[80 + i] = pub[i]
            i = i + 1
        }
        let crc = ComputeCrc32Arr(dst144, 128)
        WriteU32LeArr(dst144, 128, crc)
    }

    /// Writes `.pkgtx.tmp`, syncs, atomically renames to `/system/services/.pkgtx.bin`, and syncs the journal commit point.
    /// @param svcRoot Inode ID of `/system/services`.
    /// @param tx144 144-byte encoded transaction record.
    /// @returns True when the journal record was durably committed.
    private func WritePkgTxJournal(svcRoot uint32, tx144[]uint8) bool {
        if !FsWriteBytesFile(svcRoot, ".pkgtx.tmp", tx144, 144) {
            return false
        }
        if !SyncFsVolume() {
            return false
        }
        let tmpIno = LookupChildLiteral(svcRoot, ".pkgtx.tmp")
        if tmpIno == 0U {
            return false
        }
        var nLen int32 = 0
        AppendLiteral(_pathBuf2, ref nLen, 128, ".pkgtx.bin")
        if !FsRenameSlice(tmpIno, svcRoot, _pathBuf2, 0, nLen, true) {
            return false
        }
        return SyncFsVolume()
    }

    /// Applies a committed package transaction by swapping `/pkgs/.stage.<id>` into `/pkgs/<id>` and atomically promoting staged trust files.
    /// @param txFlags Bitmask (`1` = publisher key staged, `2` = tier1 stamp staged).
    /// @param id Package ID bytes.
    /// @param idLen Package ID byte length.
    /// @param pub Publisher prefix bytes.
    /// @param pubLen Publisher prefix byte length.
    /// @returns True when the package directory, trust metadata, and journal cleanup completed cleanly.
    private func ApplyPendingPackageTransaction(txFlags uint32, id[]uint8, idLen int32, pub[]uint8, pubLen int32) bool {
        let pkgsRoot = LookupPathLiteral("/pkgs")
        let svcRoot = LookupPathLiteral("/system/services")
        let keysRoot = LookupPathLiteral("/system/keys")
        if pkgsRoot == 0U || svcRoot == 0U || keysRoot == 0U {
            return false
        }

        let stageName = [64]uint8{}
        var sLen int32 = 0
        AppendLiteral(stageName, ref sLen, 64, ".stage.")
        AppendSlice(stageName, ref sLen, 64, id, 0, idLen)

        let oldName = [64]uint8{}
        var oLen int32 = 0
        AppendLiteral(oldName, ref oLen, 64, ".old.")
        AppendSlice(oldName, ref oLen, 64, id, 0, idLen)

        let stageIno = LookupChildSlice(pkgsRoot, stageName, 0, sLen)
        if stageIno != 0U {
            let activeIno = LookupChildSlice(pkgsRoot, id, 0, idLen)
            if activeIno != 0U {
                let staleOld = LookupChildSlice(pkgsRoot, oldName, 0, oLen)
                if staleOld != 0U {
                    ClearDirectoryRecursive(staleOld, 4)
                    let _ = FsRmdirSlice(pkgsRoot, oldName, 0, oLen)
                }
                if !FsRenameSlice(activeIno, pkgsRoot, oldName, 0, oLen, false) {
                    SipHeap.Release(oldName)
                    SipHeap.Release(stageName)
                    return false
                }
            }
            if !FsRenameSlice(stageIno, pkgsRoot, id, 0, idLen, false) {
                SipHeap.Release(oldName)
                SipHeap.Release(stageName)
                return false
            }
        }

        if (txFlags & 1U) != 0U && pubLen > 0 {
            var tmpLen int32 = 0
            AppendLiteral(_pathBuf2, ref tmpLen, 128, "pub-")
            AppendSlice(_pathBuf2, ref tmpLen, 128, pub, 0, pubLen)
            AppendLiteral(_pathBuf2, ref tmpLen, 128, ".key.tmp")
            let pubTmpIno = LookupChildSlice(keysRoot, _pathBuf2, 0, tmpLen)
            if pubTmpIno != 0U {
                var dstLen int32 = 0
                AppendLiteral(_pathBuf, ref dstLen, 128, "pub-")
                AppendSlice(_pathBuf, ref dstLen, 128, pub, 0, pubLen)
                AppendLiteral(_pathBuf, ref dstLen, 128, ".key")
                if !FsRenameSlice(pubTmpIno, keysRoot, _pathBuf, 0, dstLen, true) {
                    SipHeap.Release(oldName)
                    SipHeap.Release(stageName)
                    return false
                }
            }
        }

        if (txFlags & 2U) != 0U && idLen > 0 {
            var stTmpLen int32 = 0
            AppendLiteral(_pathBuf2, ref stTmpLen, 128, "tier1-")
            AppendSlice(_pathBuf2, ref stTmpLen, 128, id, 0, idLen)
            AppendLiteral(_pathBuf2, ref stTmpLen, 128, ".stamp.tmp")
            let stampTmpIno = LookupChildSlice(keysRoot, _pathBuf2, 0, stTmpLen)
            if stampTmpIno != 0U {
                var dstLen int32 = 0
                AppendLiteral(_pathBuf, ref dstLen, 128, "tier1-")
                AppendSlice(_pathBuf, ref dstLen, 128, id, 0, idLen)
                AppendLiteral(_pathBuf, ref dstLen, 128, ".stamp")
                if !FsRenameSlice(stampTmpIno, keysRoot, _pathBuf, 0, dstLen, true) {
                    SipHeap.Release(oldName)
                    SipHeap.Release(stageName)
                    return false
                }
            }
        }

        var gTmpLen int32 = 0
        AppendSlice(_pathBuf2, ref gTmpLen, 128, id, 0, idLen)
        AppendLiteral(_pathBuf2, ref gTmpLen, 128, ".grant.tmp")
        let grantTmpIno = LookupChildSlice(svcRoot, _pathBuf2, 0, gTmpLen)
        if grantTmpIno != 0U {
            var gDstLen int32 = 0
            AppendSlice(_pathBuf, ref gDstLen, 128, id, 0, idLen)
            AppendLiteral(_pathBuf, ref gDstLen, 128, ".grant")
            if !FsRenameSlice(grantTmpIno, svcRoot, _pathBuf, 0, gDstLen, true) {
                SipHeap.Release(oldName)
                SipHeap.Release(stageName)
                return false
            }
        }

        if !SyncFsVolume() {
            SipHeap.Release(oldName)
            SipHeap.Release(stageName)
            return false
        }

        var txNameLen int32 = 0
        AppendLiteral(_pathBuf2, ref txNameLen, 128, ".pkgtx.bin")
        let _ = FsUnlinkSlice(svcRoot, _pathBuf2, 0, txNameLen)

        let leftoverOld = LookupChildSlice(pkgsRoot, oldName, 0, oLen)
        if leftoverOld != 0U {
            ClearDirectoryRecursive(leftoverOld, 4)
            let _ = FsRmdirSlice(pkgsRoot, oldName, 0, oLen)
        }
        SipHeap.Release(oldName)
        SipHeap.Release(stageName)
        return SyncFsVolume()
    }

    /// Removes temporary staging directory and trust `.tmp` files after an aborted pre-commit installation.
    /// @param id Package ID bytes.
    /// @param idLen Package ID byte length.
    /// @param pub Publisher prefix bytes.
    /// @param pubLen Publisher prefix byte length.
    /// @param txFlags Bitmask of staged optional trust files (`1` = publisher key, `2` = tier1 stamp).
    private func CleanupStageArtifacts(id[]uint8, idLen int32, pub[]uint8, pubLen int32, txFlags uint32) void {
        let pkgsRoot = LookupPathLiteral("/pkgs")
        if pkgsRoot != 0U {
            var sLen int32 = 0
            AppendLiteral(_pathBuf2, ref sLen, 128, ".stage.")
            AppendSlice(_pathBuf2, ref sLen, 128, id, 0, idLen)
            let stageIno = LookupChildSlice(pkgsRoot, _pathBuf2, 0, sLen)
            if stageIno != 0U {
                ClearDirectoryRecursive(stageIno, 4)
                let _ = FsRmdirSlice(pkgsRoot, _pathBuf2, 0, sLen)
            }
        }
        let svcRoot = LookupPathLiteral("/system/services")
        if svcRoot != 0U {
            var gLen int32 = 0
            AppendSlice(_pathBuf2, ref gLen, 128, id, 0, idLen)
            AppendLiteral(_pathBuf2, ref gLen, 128, ".grant.tmp")
            let _ = FsUnlinkSlice(svcRoot, _pathBuf2, 0, gLen)
            var txLen int32 = 0
            AppendLiteral(_pathBuf2, ref txLen, 128, ".pkgtx.tmp")
            let _ = FsUnlinkSlice(svcRoot, _pathBuf2, 0, txLen)
        }
        let keysRoot = LookupPathLiteral("/system/keys")
        if keysRoot != 0U {
            if (txFlags & 1U) != 0U && pubLen > 0 {
                var pLen int32 = 0
                AppendLiteral(_pathBuf2, ref pLen, 128, "pub-")
                AppendSlice(_pathBuf2, ref pLen, 128, pub, 0, pubLen)
                AppendLiteral(_pathBuf2, ref pLen, 128, ".key.tmp")
                let _ = FsUnlinkSlice(keysRoot, _pathBuf2, 0, pLen)
            }
            if (txFlags & 2U) != 0U && idLen > 0 {
                var stLen int32 = 0
                AppendLiteral(_pathBuf2, ref stLen, 128, "tier1-")
                AppendSlice(_pathBuf2, ref stLen, 128, id, 0, idLen)
                AppendLiteral(_pathBuf2, ref stLen, 128, ".stamp.tmp")
                let _ = FsUnlinkSlice(keysRoot, _pathBuf2, 0, stLen)
            }
        }
        let _ = SyncFsVolume()
    }

    /// Replays any valid committed `/system/services/.pkgtx.bin` at boot or cleans stray pre-commit `.stage.*`, `.old.*`, and `.tmp` artifacts.
    private func RecoverPendingPackageTransactionOnFs() void {
        let svcRoot = LookupPathLiteral("/system/services")
        let pkgsRoot = LookupPathLiteral("/pkgs")
        let keysRoot = LookupPathLiteral("/system/keys")
        if svcRoot == 0U || pkgsRoot == 0U || keysRoot == 0U {
            return
        }
        let txIno = LookupChildLiteral(svcRoot, ".pkgtx.bin")
        if txIno != 0U {
            let txBuf = [144]uint8{}
            var rLen int32 = 0
            if FsReadSmallFileByInode(txIno, txBuf, 144, out rLen) && rLen == 144 {
                let magic = BpkgProtocol.ReadU64Le(txBuf, 0)
                let state = ReadU32LeArr(txBuf, 8)
                let txFlags = ReadU32LeArr(txBuf, 12)
                let idLen = int32(ReadU32LeArr(txBuf, 24))
                let pubLen = int32(ReadU32LeArr(txBuf, 28))
                let storedCrc = ReadU32LeArr(txBuf, 128)
                let actualCrc = ComputeCrc32Arr(txBuf, 128)
                if magic == 0x3130305854474B50UL &&
                    state == 1U &&
                    storedCrc == actualCrc &&
                    idLen > 0 &&
                    idLen <= 48 &&
                    pubLen >= 0 &&
                    pubLen <= 48 {
                    let idBuf = [48]uint8{}
                    let pubBuf = [48]uint8{}
                    var k int32 = 0
                    while k < idLen {
                        idBuf[k] = txBuf[32 + k]
                        k = k + 1
                    }
                    k = 0
                    while k < pubLen {
                        pubBuf[k] = txBuf[80 + k]
                        k = k + 1
                    }
                    let _ = ApplyPendingPackageTransaction(txFlags, idBuf, idLen, pubBuf, pubLen)
                    SipHeap.Release(pubBuf)
                    SipHeap.Release(idBuf)
                    SipHeap.Release(txBuf)
                    return
                }
            }
            SipHeap.Release(txBuf)
            var txNameLen int32 = 0
            AppendLiteral(_pathBuf2, ref txNameLen, 128, ".pkgtx.bin")
            let _ = FsUnlinkSlice(svcRoot, _pathBuf2, 0, txNameLen)
        }
        CleanupStrayDirEntries(pkgsRoot, ".stage.", "", true)
        CleanupStrayDirEntries(pkgsRoot, ".old.", "", true)
        CleanupStrayDirEntries(svcRoot, "", ".tmp", false)
        CleanupStrayDirEntries(keysRoot, "", ".tmp", false)
        let _ = SyncFsVolume()
    }

    /// Removes stray entries inside <paramref name="parentInode"/> matching an optional prefix and suffix.
    /// @param parentInode Directory inode to scan.
    /// @param prefix Required filename prefix (empty matches all).
    /// @param suffix Required filename suffix (empty matches all).
    /// @param isDir True to remove subdirectories recursively, false to unlink regular files.
    private func CleanupStrayDirEntries(parentInode uint32, prefix string, suffix string, isDir bool) void {
        let listBytes uint64 = 16384UL
        var outVmo uint64 = 0UL
        var outGrant uint64 = 0UL
        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(listBytes, out outVmo) != 0L || SipAbi.VmoGrant(outVmo, rwGrant, out outGrant) != 0L {
            if outVmo != 0UL {
                let _ = SipAbi.CapRevoke(outVmo, 1UL)
            }
            return
        }
        if !SipServiceProtocol.SendHandleBlocking(_fsClientEp, outGrant) {
            let _ = SipAbi.CapRevoke(outVmo, 1UL)
            return
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _fsClientEp,
            SupFsClientRingBase,
            SipServiceProtocol.FsOpListDirUtf8,
            0U,
            NextFsReqId(),
            uint64(parentInode),
            0UL,
            listBytes,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if st != SipServiceProtocol.RpcOk || r0 == 0UL {
            let _ = SipAbi.CapRevoke(outVmo, 1UL)
            return
        }
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, outVmo, PkgScratchSmallBase, 0UL, listBytes, SipAbi.ProtRead, out mapped) == 0L {
            let delNames = [4096]uint8{}
            let delOffs = [32]int32{}
            let delLens = [32]int32{}
            let delInos = [32]uint32{}
            var delCount int32 = 0
            var poolPos int32 = 0
            var off uint64 = 0UL
            var i uint64 = 0UL
            while i < r0 && off < listBytes && delCount < 32 {
                let rec = PkgScratchSmallBase + off
                let recLen = uint64(SipAbi.ReadU16(rec + 0x18UL))
                if recLen < 32UL || (off + recLen) > listBytes {
                    break
                }
                let ino = SipAbi.ReadU32(rec + 0x00UL)
                let kind = SipAbi.ReadU32(rec + 0x04UL)
                let nLen = int32(SipAbi.ReadU16(rec + 0x1AUL))
                let wantKind = if isDir {
                    1U
                } else {
                    2U
                }
                if kind == wantKind && nLen > 0 && nLen <= 120 && (poolPos + nLen) <= 4096 {
                    var okMatch = nLen >= (prefix.Length + suffix.Length)
                    var c int32 = 0
                    while okMatch && c < prefix.Length {
                        if SipAbi.ReadU8(rec + 0x20UL + uint64(c)) != uint8(prefix[c]) {
                            okMatch = false
                        }
                        c = c + 1
                    }
                    c = 0
                    while okMatch && c < suffix.Length {
                        let idx = (nLen - suffix.Length) + c
                        if SipAbi.ReadU8(rec + 0x20UL + uint64(idx)) != uint8(suffix[c]) {
                            okMatch = false
                        }
                        c = c + 1
                    }
                    if okMatch {
                        delOffs[delCount] = poolPos
                        delLens[delCount] = nLen
                        delInos[delCount] = ino
                        c = 0
                        while c < nLen {
                            delNames[poolPos + c] = SipAbi.ReadU8(rec + 0x20UL + uint64(c))
                            c = c + 1
                        }
                        poolPos = poolPos + nLen
                        delCount = delCount + 1
                    }
                }
                off = off + recLen
                i = i + 1UL
            }
            let _ = SipAbi.VmoUnmap(0UL, outVmo, PkgScratchSmallBase, 0UL, listBytes)
            var d int32 = 0
            while d < delCount {
                if isDir {
                    ClearDirectoryRecursive(delInos[d], 4)
                    let _ = FsRmdirSlice(parentInode, delNames, delOffs[d], delLens[d])
                } else {
                    let _ = FsUnlinkSlice(parentInode, delNames, delOffs[d], delLens[d])
                }
                d = d + 1
            }
            SipHeap.Release(delInos)
            SipHeap.Release(delLens)
            SipHeap.Release(delOffs)
            SipHeap.Release(delNames)
        }
        let _ = SipAbi.CapRevoke(outVmo, 1UL)
    }

    /// Removes `/pkgs/<id>/`, `/system/services/<id>.grant`, and optionally `/apps/<id>/` from BasaltFS.
    /// @param id Package ID byte buffer.
    /// @param idLen Byte length of <paramref name="id"/>.
    /// @param purgeAppData True to also delete `/apps/<id>/` mutable state.
    private func RemovePackageFilesOnFs(id[]uint8, idLen int32, purgeAppData bool) void {
        let pkgsRoot = LookupPathLiteral("/pkgs")
        if pkgsRoot != 0U {
            let pkgDir = LookupChildSlice(pkgsRoot, id, 0, idLen)
            if pkgDir != 0U {
                ClearDirectoryRecursive(pkgDir, 4)
                let _ = FsRmdirSlice(pkgsRoot, id, 0, idLen)
            }
        }
        let svcRoot = LookupPathLiteral("/system/services")
        if svcRoot != 0U {
            var gLen int32 = 0
            AppendSlice(_pathBuf, ref gLen, 128, id, 0, idLen)
            AppendLiteral(_pathBuf, ref gLen, 128, ".grant")
            let _ = FsUnlinkSlice(svcRoot, _pathBuf, 0, gLen)
        }
        if purgeAppData {
            let appsRoot = LookupPathLiteral("/apps")
            if appsRoot != 0U {
                let appDir = LookupChildSlice(appsRoot, id, 0, idLen)
                if appDir != 0U {
                    ClearDirectoryRecursive(appDir, 4)
                    let _ = FsRmdirSlice(appsRoot, id, 0, idLen)
                }
            }
        }
    }

    /// Iteratively deletes all files and subdirectories inside <paramref name="dirInode"/> using a dynamically growing worklist, paginated UTF-8 directory listing, and full 255-byte filenames.
    /// @param dirInode Target BasaltFS directory inode.
    /// @param maxDepth Unused legacy depth parameter retained for caller compatibility.
    private func ClearDirectoryRecursive(dirInode uint32, maxDepth int32) void {
        let _ = maxDepth
        if dirInode <= 1U {
            return
        }
        let listBytes uint64 = 16384UL
        var outVmo uint64 = 0UL
        var outGrant uint64 = 0UL
        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(listBytes, out outVmo) != 0L {
            return
        }

        var stackCap int32 = 32
        var stackIno = [32]uint32{}
        var stackParent = [32]uint32{}
        var stackExpanded = [32]uint8{}
        var stackNameOff = [32]int32{}
        var stackNameLen = [32]int32{}
        var stackTop int32 = 1
        stackIno[0] = dirInode
        stackParent[0] = 0U
        stackExpanded[0] = 0U
        stackNameOff[0] = 0
        stackNameLen[0] = 0

        var dirPoolCap int32 = 2048
        var dirPool = [2048]uint8{}
        var dirPoolPos int32 = 0

        while stackTop > 0 {
            let fIdx = stackTop - 1
            let curDir = stackIno[fIdx]
            if stackExpanded[fIdx] != 0U {
                stackTop = stackTop - 1
                let par = stackParent[fIdx]
                if par != 0U {
                    let _ = FsRmdirSlice(par, dirPool, stackNameOff[fIdx], stackNameLen[fIdx])
                }
                continue
            }
            stackExpanded[fIdx] = 1U

            var fileCap int32 = 64
            var fileNameOff = [64]int32{}
            var fileNameLen = [64]int32{}
            var fileCount int32 = 0
            var filePoolCap int32 = 4096
            var filePool = [4096]uint8{}
            var filePoolPos int32 = 0

            var cursor uint64 = 0UL
            var done = false
            while !done {
                outGrant = 0UL
                if SipAbi.VmoGrant(outVmo, rwGrant, out outGrant) != 0L {
                    break
                }
                if !SipServiceProtocol.SendHandleBlocking(_fsClientEp, outGrant) {
                    let _ = SipAbi.CapRevoke(outGrant, 1UL)
                    break
                }
                var r0 uint64 = 0UL
                var r1 uint64 = 0UL
                var r2 uint64 = 0UL
                var r3 uint64 = 0UL
                let st = SipServiceProtocol.CallSessionBlocking(
                    _fsClientEp,
                    SupFsClientRingBase,
                    SipServiceProtocol.FsOpListDirUtf8,
                    0U,
                    NextFsReqId(),
                    uint64(curDir),
                    cursor,
                    listBytes,
                    0UL,
                    0UL,
                    0UL,
                    out r0,
                    out r1,
                    out r2,
                    out r3
                )
                if st != SipServiceProtocol.RpcOk || r0 == 0UL {
                    break
                }
                var mapped uint64 = 0UL
                if SipAbi.VmoMap(0UL, outVmo, PkgScratchSmallBase, 0UL, listBytes, SipAbi.ProtRead, out mapped) != 0L {
                    break
                }
                var off uint64 = 0UL
                var i uint64 = 0UL
                while i < r0 && off < listBytes {
                    let rec = PkgScratchSmallBase + off
                    let recLen = uint64(SipAbi.ReadU16(rec + 0x18UL))
                    if recLen < 32UL || (off + recLen) > listBytes {
                        break
                    }
                    let nLen = int32(SipAbi.ReadU16(rec + 0x1AUL))
                    if nLen >= 1 && nLen <= 255 && (off + 32UL + uint64(nLen)) <= listBytes {
                        let cIno = SipAbi.ReadU32(rec + 0x00UL)
                        let cKind = SipAbi.ReadU32(rec + 0x04UL)
                        if cKind == 1U {
                            if stackTop >= stackCap {
                                let nextCap = stackCap * 2
                                let nIno = [nextCap]uint32{}
                                let nPar = [nextCap]uint32{}
                                let nExp = [nextCap]uint8{}
                                let nOff = [nextCap]int32{}
                                let nLenArr = [nextCap]int32{}
                                var k int32 = 0
                                while k < stackTop {
                                    nIno[k] = stackIno[k]
                                    nPar[k] = stackParent[k]
                                    nExp[k] = stackExpanded[k]
                                    nOff[k] = stackNameOff[k]
                                    nLenArr[k] = stackNameLen[k]
                                    k = k + 1
                                }
                                let oIno = stackIno
                                let oPar = stackParent
                                let oExp = stackExpanded
                                let oOff = stackNameOff
                                let oLen = stackNameLen
                                stackIno = nIno
                                stackParent = nPar
                                stackExpanded = nExp
                                stackNameOff = nOff
                                stackNameLen = nLenArr
                                stackCap = nextCap
                                SipHeap.Release(oIno)
                                SipHeap.Release(oPar)
                                SipHeap.Release(oExp)
                                SipHeap.Release(oOff)
                                SipHeap.Release(oLen)
                            }
                            if (dirPoolPos + nLen) > dirPoolCap {
                                var nextPoolCap = dirPoolCap * 2
                                while (dirPoolPos + nLen) > nextPoolCap {
                                    nextPoolCap = nextPoolCap * 2
                                }
                                let nPool = [nextPoolCap]uint8{}
                                var k int32 = 0
                                while k < dirPoolPos {
                                    nPool[k] = dirPool[k]
                                    k = k + 1
                                }
                                let oPool = dirPool
                                dirPool = nPool
                                dirPoolCap = nextPoolCap
                                SipHeap.Release(oPool)
                            }
                            var b int32 = 0
                            while b < nLen {
                                dirPool[dirPoolPos + b] = SipAbi.ReadU8(rec + 0x20UL + uint64(b))
                                b = b + 1
                            }
                            stackIno[stackTop] = cIno
                            stackParent[stackTop] = curDir
                            stackExpanded[stackTop] = 0U
                            stackNameOff[stackTop] = dirPoolPos
                            stackNameLen[stackTop] = nLen
                            dirPoolPos = dirPoolPos + nLen
                            stackTop = stackTop + 1
                        } else {
                            if fileCount >= fileCap {
                                let nextCap = fileCap * 2
                                let nOff = [nextCap]int32{}
                                let nLenArr = [nextCap]int32{}
                                var k int32 = 0
                                while k < fileCount {
                                    nOff[k] = fileNameOff[k]
                                    nLenArr[k] = fileNameLen[k]
                                    k = k + 1
                                }
                                let oOff = fileNameOff
                                let oLen = fileNameLen
                                fileNameOff = nOff
                                fileNameLen = nLenArr
                                fileCap = nextCap
                                SipHeap.Release(oOff)
                                SipHeap.Release(oLen)
                            }
                            if (filePoolPos + nLen) > filePoolCap {
                                var nextPoolCap = filePoolCap * 2
                                while (filePoolPos + nLen) > nextPoolCap {
                                    nextPoolCap = nextPoolCap * 2
                                }
                                let nPool = [nextPoolCap]uint8{}
                                var k int32 = 0
                                while k < filePoolPos {
                                    nPool[k] = filePool[k]
                                    k = k + 1
                                }
                                let oPool = filePool
                                filePool = nPool
                                filePoolCap = nextPoolCap
                                SipHeap.Release(oPool)
                            }
                            var b int32 = 0
                            while b < nLen {
                                filePool[filePoolPos + b] = SipAbi.ReadU8(rec + 0x20UL + uint64(b))
                                b = b + 1
                            }
                            fileNameOff[fileCount] = filePoolPos
                            fileNameLen[fileCount] = nLen
                            filePoolPos = filePoolPos + nLen
                            fileCount = fileCount + 1
                        }
                    }
                    off = off + recLen
                    i = i + 1UL
                }
                let _ = SipAbi.VmoUnmap(0UL, outVmo, PkgScratchSmallBase, 0UL, listBytes)
                if r1 == 0UL || r1 <= cursor {
                    done = true
                } else {
                    cursor = r1
                }
            }

            var f int32 = 0
            while f < fileCount {
                let _ = FsUnlinkSlice(curDir, filePool, fileNameOff[f], fileNameLen[f])
                f = f + 1
            }
            SipHeap.Release(fileNameOff)
            SipHeap.Release(fileNameLen)
            SipHeap.Release(filePool)
        }

        let _ = SipAbi.CapRevoke(outVmo, 1UL)
        SipHeap.Release(stackIno)
        SipHeap.Release(stackParent)
        SipHeap.Release(stackExpanded)
        SipHeap.Release(stackNameOff)
        SipHeap.Release(stackNameLen)
        SipHeap.Release(dirPool)
    }

    /// Ensures `/apps/<id>`, `/apps/<id>/config`, `/apps/<id>/data`, and `/apps/<id>/cache` exist and returns `/apps/<id>`'s inode.
    /// @param idBuf Package ID byte buffer.
    /// @param idOff Starting offset in <paramref name="idBuf"/>.
    /// @param idLen Byte length of package ID.
    /// @returns Inode of `/apps/<id>`, or 0 on error.
    private func EnsureAppDirTree(idBuf[]uint8, idOff int32, idLen int32) uint32 {
        let appsRoot = LookupPathLiteral("/apps")
        if appsRoot == 0U {
            return 0U
        }
        let appDir = EnsureChildDir(appsRoot, idBuf, idOff, idLen)
        if appDir == 0U {
            return 0U
        }
        let _ = EnsureChildDirLiteral(appDir, "config")
        let _ = EnsureChildDirLiteral(appDir, "data")
        let _ = EnsureChildDirLiteral(appDir, "cache")
        return appDir
    }

    /// Opens Supervisor's own root FS.ROOT client session directly via FS.EXE's control ring.
    /// @param fsCtrlEp Supervisor control endpoint connected to FS.EXE.
    /// @param fsCtrlRingBase Mapped virtual base address of FS.EXE's control ring.
    /// @returns True when FS.EXE accepted Supervisor's root client session.
    private func OpenSupervisorFsClientSession(fsCtrlEp uint64, fsCtrlRingBase uint64) bool {
        var ringVmo uint64 = 0UL
        var serverEp uint64 = 0UL
        var clientEp uint64 = 0UL
        var serverGrant uint64 = 0UL
        var mapped uint64 = 0UL
        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(4096UL, out ringVmo) != 0L || SipAbi.VmoMap(
            0UL,
            ringVmo,
            SupFsClientRingBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.ChannelCreate(ringVmo, 16UL, out serverEp, out clientEp) != 0L || SipAbi.VmoGrant(
            ringVmo,
            rwGrant,
            out serverGrant
        ) != 0L {
            if serverEp != 0UL {
                let _ = SipAbi.CapRevoke(serverEp, 0UL)
            }
            if clientEp != 0UL {
                let _ = SipAbi.CapRevoke(clientEp, 0UL)
            }
            if serverGrant != 0UL {
                let _ = SipAbi.CapRevoke(serverGrant, 1UL)
            }
            if ringVmo != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, ringVmo, SupFsClientRingBase, 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            }
            return false
        }
        SipServiceProtocol.InitSessionRing(SupFsClientRingBase, 1U)
        var supFsSentOk = SipServiceProtocol.SendHandleBlocking(fsCtrlEp, serverEp)
        if supFsSentOk {
            serverEp = 0UL
            supFsSentOk = SipServiceProtocol.SendHandleBlocking(fsCtrlEp, serverGrant)
            if supFsSentOk {
                serverGrant = 0UL
            }
        }
        if !supFsSentOk {
            if serverEp != 0UL {
                let _ = SipAbi.CapRevoke(serverEp, 0UL)
            }
            if serverGrant != 0UL {
                let _ = SipAbi.CapRevoke(serverGrant, 1UL)
            }
            let _ = SipAbi.CapRevoke(clientEp, 0UL)
            let _ = SipAbi.VmoUnmap(0UL, ringVmo, SupFsClientRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return false
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            fsCtrlEp,
            fsCtrlRingBase,
            SipServiceProtocol.CtrlOpAcceptClient,
            0U,
            ServiceBus.AllocCtrlReqId(),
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
        if st != SipServiceProtocol.RpcOk {
            let _ = SipAbi.CapRevoke(clientEp, 0UL)
            let _ = SipAbi.VmoUnmap(0UL, ringVmo, SupFsClientRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return false
        }
        _fsClientEp = clientEp
        _fsClientRingVmo = ringVmo
        return true
    }

    /// Closes Supervisor's root FS.ROOT client session endpoint and unmaps its ring VMO.
    private func CloseFsClientSession() void {
        if _fsClientEp != 0UL {
            let _ = SipAbi.CapRevoke(_fsClientEp, 0UL)
            _fsClientEp = 0UL
        }
        if _fsClientRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _fsClientRingVmo, SupFsClientRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_fsClientRingVmo, 1UL)
            _fsClientRingVmo = 0UL
        }
    }

    /// Ensures the 32 KB VMO backing <see cref="DynTrackedHandlesBase"/> is allocated and mapped.
    /// @returns True when <see cref="_dynTrackedVmo"/> is ready.
    private func EnsureTrackedVmo() bool {
        if _dynTrackedVmo != 0UL {
            return true
        }
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(DynTrackedVmoBytes, out _dynTrackedVmo) != 0L || SipAbi.VmoMap(
            0UL,
            _dynTrackedVmo,
            DynTrackedHandlesBase,
            0UL,
            DynTrackedVmoBytes,
            SipAbi.ProtReadWrite,
            out mapped
        ) !=
        0L {
            if _dynTrackedVmo != 0UL {
                let _ = SipAbi.CapRevoke(_dynTrackedVmo, 1UL)
                _dynTrackedVmo = 0UL
            }
            return false
        }
        SipAbi.MemZero(DynTrackedHandlesBase, DynTrackedVmoBytes)
        return true
    }

    /// Detects the active host PE32+ machine field (`0x8664` or `0xAA64`) by inspecting the staged FS.EXE PE header.
    /// @param fsImgVmo Staged read-only VMO handle for FS.EXE.
    private func DetectHostMachine(fsImgVmo uint64) void {
        if fsImgVmo == 0UL {
            return
        }
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, fsImgVmo, PkgScratchSmallBase, 0UL, 4096UL, SipAbi.ProtRead, out mapped) == 0L {
            if SipAbi.ReadU16(PkgScratchSmallBase) == 0x5A4DU {
                let peOff = uint64(SipAbi.ReadU32(PkgScratchSmallBase + 0x3CUL))
                if peOff <= 3900UL && SipAbi.ReadU32(PkgScratchSmallBase + peOff) == 0x00004550U {
                    _hostMachine = SipAbi.ReadU16(PkgScratchSmallBase + peOff + 4UL)
                }
            }
            let _ = SipAbi.VmoUnmap(0UL, fsImgVmo, PkgScratchSmallBase, 0UL, 4096UL)
        }
    }

    /// Resolves the directory entry index matching the active host architecture executable (`entry_x64` or `entry_arm64`).
    /// @param baseAddr Mapped `.bpkg` archive virtual base address.
    /// @param parsed Validated manifest metadata.
    /// @returns Directory entry index, or -1 if the host architecture binary is absent.
    private func ResolveHostEntryIndex(baseAddr uint64, parsed BpkgParsedManifest) int32 {
        if _hostMachine == 0xAA64U {
            if parsed.EntryArm64Len <= 0 {
                return -1
            }
            return BpkgArchiveAndManifest.FindEntryByPath(
                baseAddr,
                parsed.FileCount,
                parsed.EntryArm64,
                parsed.EntryArm64Len
            )
        }
        if parsed.EntryX64Len <= 0 {
            return -1
        }
        return BpkgArchiveAndManifest.FindEntryByPath(baseAddr, parsed.FileCount, parsed.EntryX64, parsed.EntryX64Len)
    }

    /// Verifies that the host entry binary inside a `.bpkg` archive is a valid PE32+ image targeting <see cref="_hostMachine"/>.
    /// @param baseAddr Mapped `.bpkg` archive virtual base address.
    /// @param entryIdx Directory entry index of the host executable.
    /// @returns True when MZ/PE headers and COFF Machine match the active host architecture.
    private func ValidateEntryPeHeader(baseAddr uint64, entryIdx int32) bool {
        let ent = baseAddr + BpkgProtocol.HeaderBytes + (uint64(entryIdx) * BpkgProtocol.DirEntryBytes)
        let dOff = SipAbi.ReadU64(ent + 0x00UL)
        let dLen = SipAbi.ReadU64(ent + 0x08UL)
        if dLen < 128UL {
            return false
        }
        let img = baseAddr + dOff
        if SipAbi.ReadU16(img) != 0x5A4DU {
            return false
        }
        let peOff = uint64(SipAbi.ReadU32(img + 0x3CUL))
        if peOff + 24UL > dLen || SipAbi.ReadU32(img + peOff) != 0x00004550U {
            return false
        }
        return SipAbi.ReadU16(img + peOff + 4UL) == _hostMachine
    }

    /// Verifies that every package identifier listed in `requires[]` is currently installed.
    /// @param parsed Validated manifest metadata.
    /// @returns True when all required packages are installed.
    private func VerifyRequiresInstalled(parsed BpkgParsedManifest) bool {
        var r int32 = 0
        while r < parsed.RequiresCount {
            let depLen = parsed.RequiresLens[r]
            if depLen <= 0 || depLen > 48 {
                return false
            }
            let baseOff = r * 48
            var k int32 = 0
            while k < depLen {
                _depIdTmp[k] = parsed.RequiresIds[baseOff + k]
                k = k + 1
            }
            if FindInstalledPackageSlot(_depIdTmp, depLen) < 0 {
                return false
            }
            r = r + 1
        }
        return true
    }

    /// Validates that every component inside a `KindBundle` archive has a valid host PE32+ executable.
    /// @param baseAddr Mapped `.bpkg` archive virtual base address.
    /// @param parsed Validated bundle manifest.
    /// @returns True when every component binary is present and targets <see cref="_hostMachine"/>.
    private func ValidateBundleComponentEntries(baseAddr uint64, parsed BpkgParsedManifest) bool {
        if parsed.ComponentCount < 1 || parsed.ComponentCount > BpkgProtocol.MaxBundleComponents {
            return false
        }
        var c int32 = 0
        while c < parsed.ComponentCount {
            let entryLen = if _hostMachine == 0xAA64U {
                parsed.CompEntryArm64Lens[c]
            } else {
                parsed.CompEntryX64Lens[c]
            }
            if entryLen <= 0 || entryLen > 64 {
                return false
            }
            let baseOff = c * 64
            var k int32 = 0
            while k < entryLen {
                _pathBuf[k] = if _hostMachine == 0xAA64U {
                    parsed.CompEntryArm64[baseOff + k]
                } else {
                    parsed.CompEntryX64[baseOff + k]
                }
                k = k + 1
            }
            let entIdx = BpkgArchiveAndManifest.FindEntryByPath(baseAddr, parsed.FileCount, _pathBuf, entryLen)
            if entIdx < 0 || !ValidateEntryPeHeader(baseAddr, entIdx) {
                return false
            }
            c = c + 1
        }
        return true
    }

    /// Reads and parses `/pkgs/<id>/manifest.json` for installed bundle <paramref name="pkgSlot"/> into <see cref="_bundleParsed"/>.
    /// @param pkgSlot Installed package table slot index.
    /// @returns True when the bundle manifest was read and parsed cleanly.
    private func LoadInstalledBundleManifest(pkgSlot int32) bool {
        var pLen int32 = 0
        AppendLiteral(_pathBuf, ref pLen, 128, "/pkgs/")
        AppendPool(_pathBuf, ref pLen, 128, _pkgIds, pkgSlot * 48, _pkgIdLens[pkgSlot])
        AppendLiteral(_pathBuf, ref pLen, 128, "/manifest.json")
        let manIno = LookupPathSlice(_pathBuf, 0, pLen)
        if manIno == 0U {
            return false
        }
        var readLen int32 = 0
        if !FsReadSmallFileByInode(manIno, _bundleManBuf, 4096, out readLen) || readLen <= 0 {
            return false
        }
        let parseSt = BpkgArchiveAndManifest.ParseManifestBytes(_bundleManBuf, readLen, _bundleParsed)
        return parseSt == SipServiceProtocol.RpcOk
    }

    /// Looks up the installed host executable inode for component <paramref name="compIdx"/> of <see cref="_bundleParsed"/>.
    /// @param pkgSlot Installed package table slot index.
    /// @param compIdx Zero-based bundle component index.
    /// @param outInode Receives regular file inode on success.
    /// @param outBytes Receives exact file byte length on success.
    /// @returns True when the component executable file exists.
    private func LookupBundleComponentEntryInode(
        pkgSlot int32,
        compIdx int32,
        out outInode uint32,
        out outBytes uint64
    ) bool {
        outInode = 0U
        outBytes = 0UL
        var pLen int32 = 0
        AppendLiteral(_pathBuf, ref pLen, 128, "/pkgs/")
        AppendPool(_pathBuf, ref pLen, 128, _pkgIds, pkgSlot * 48, _pkgIdLens[pkgSlot])
        AppendLiteral(_pathBuf, ref pLen, 128, "/")
        if _hostMachine == 0xAA64U {
            let eLen = _bundleParsed.CompEntryArm64Lens[compIdx]
            if eLen <= 0 {
                return false
            }
            AppendPool(_pathBuf, ref pLen, 128, _bundleParsed.CompEntryArm64, compIdx * 64, eLen)
        } else {
            let eLen = _bundleParsed.CompEntryX64Lens[compIdx]
            if eLen <= 0 {
                return false
            }
            AppendPool(_pathBuf, ref pLen, 128, _bundleParsed.CompEntryX64, compIdx * 64, eLen)
        }
        var kind uint32 = 0U
        let ino = LookupPathSliceDetailed(_pathBuf, 0, pLen, out kind, out outBytes)
        if ino == 0U || kind != 2U {
            return false
        }
        outInode = ino
        return true
    }

    /// Locates the active dynamic service slot matching both <paramref name="pkgIdx"/> and <paramref name="compIdx"/>.
    /// @param pkgIdx Installed package table index.
    /// @param compIdx Bundle component index (-1 for single-component packages).
    /// @returns Dynamic service slot index, or -1 when not running.
    private func FindDynamicServiceByPkgAndComp(pkgIdx int32, compIdx int32) int32 {
        var s int32 = 0
        while s < _svcCap {
            if _svcActive[s] != 0U && _svcPkgIdx[s] == pkgIdx && _svcCompIdx[s] == compIdx {
                return s
            }
            s = s + 1
        }
        return -1
    }

    /// Looks up the installed host executable inode and byte length under `/pkgs/<id>/<host_entry>`.
    /// @param pkgSlot Package table slot index.
    /// @param outInode Receives regular file inode on success.
    /// @param outBytes Receives exact file byte length on success.
    /// @returns True when the installed executable file exists.
    private func LookupInstalledEntryInode(pkgSlot int32, out outInode uint32, out outBytes uint64) bool {
        outInode = 0U
        outBytes = 0UL
        var pLen int32 = 0
        AppendLiteral(_pathBuf, ref pLen, 128, "/pkgs/")
        AppendPool(_pathBuf, ref pLen, 128, _pkgIds, pkgSlot * 48, _pkgIdLens[pkgSlot])
        AppendLiteral(_pathBuf, ref pLen, 128, "/")
        if _hostMachine == 0xAA64U {
            if _pkgEntryArm64Lens[pkgSlot] <= 0 {
                return false
            }
            AppendPool(_pathBuf, ref pLen, 128, _pkgEntryArm64, pkgSlot * 48, _pkgEntryArm64Lens[pkgSlot])
        } else {
            if _pkgEntryX64Lens[pkgSlot] <= 0 {
                return false
            }
            AppendPool(_pathBuf, ref pLen, 128, _pkgEntryX64, pkgSlot * 48, _pkgEntryX64Lens[pkgSlot])
        }
        var kind uint32 = 0U
        let ino = LookupPathSliceDetailed(_pathBuf, 0, pLen, out kind, out outBytes)
        if ino == 0U || kind != 2U {
            return false
        }
        outInode = ino
        return true
    }

    /// Copies parsed manifest fields into installed package table <paramref name="slot"/>.
    /// @param slot Target package table slot index (0..15).
    /// @param parsed Validated manifest metadata.
    private func StoreParsedManifestInSlot(slot int32, parsed BpkgParsedManifest) void {
        _pkgActive[slot] = 1U
        _pkgIdLens[slot] = parsed.IdLen
        CopyToPool(_pkgIds, slot * 48, parsed.Id, parsed.IdLen, 48)
        let pubCopy = if parsed.PublisherLen > 24 {
            24
        } else {
            parsed.PublisherLen
        }
        _pkgPubLens[slot] = pubCopy
        CopyToPool(_pkgPubs, slot * 24, parsed.Publisher, pubCopy, 24)
        _pkgVerLens[slot] = parsed.VersionLen
        CopyToPool(_pkgVers, slot * 24, parsed.Version, parsed.VersionLen, 24)
        _pkgKinds[slot] = parsed.Kind
        _pkgTiers[slot] = parsed.Tier
        _pkgSvcTags[slot] = parsed.ServiceTag
        _pkgAutoStart[slot] = parsed.AutoStart
        _pkgCaps[slot] = parsed.Capabilities
        let x64Copy = if parsed.EntryX64Len > 48 {
            48
        } else {
            parsed.EntryX64Len
        }
        _pkgEntryX64Lens[slot] = x64Copy
        CopyToPool(_pkgEntryX64, slot * 48, parsed.EntryX64, x64Copy, 48)
        let armCopy = if parsed.EntryArm64Len > 48 {
            48
        } else {
            parsed.EntryArm64Len
        }
        _pkgEntryArm64Lens[slot] = armCopy
        CopyToPool(_pkgEntryArm64, slot * 48, parsed.EntryArm64, armCopy, 48)
        _pkgMediaCounts[slot] = parsed.MediaFormatCount
        var m int32 = 0
        while m < 4 {
            _pkgMediaFmts[(slot * 4) + m] = if m < parsed.MediaFormatCount {
                parsed.MediaFormats[m]
            } else {
                0U
            }
            m = m + 1
        }
        _pkgSignerFps[slot] = parsed.SignerFingerprint64
        StorePackageRequiresInSlot(slot, parsed)
    }

    /// Copies declared `requires[]` dependency identifiers from <paramref name="parsed"/> into installed package table <paramref name="slot"/>.
    /// @param slot Target installed package table slot index.
    /// @param parsed Validated manifest metadata.
    private func StorePackageRequiresInSlot(slot int32, parsed BpkgParsedManifest) void {
        let count = if parsed.RequiresCount < 0 {
            0
        } else if parsed.RequiresCount > 4 {
            4
        } else {
            parsed.RequiresCount
        }
        _pkgReqCounts[slot] = count
        var r int32 = 0
        while r < 4 {
            if r < count {
                let rawLen = parsed.RequiresLens[r]
                let depLen = if rawLen < 0 {
                    0
                } else if rawLen > 48 {
                    48
                } else {
                    rawLen
                }
                _pkgReqLens[(slot * 4) + r] = depLen
                let dstOff = (slot * 192) + (r * 48)
                let srcOff = r * 48
                var k int32 = 0
                while k < depLen {
                    _pkgReqIds[dstOff + k] = parsed.RequiresIds[srcOff + k]
                    k = k + 1
                }
            } else {
                _pkgReqLens[(slot * 4) + r] = 0
            }
            r = r + 1
        }
    }

    /// Serializes installed package table <paramref name="slot"/> into a 256-byte `PKGGRNT1` grant buffer.
    /// @param slot Source package table slot index.
    /// @param dst256 Destination 256-byte array.
    private func SerializeGrantFromSlot(slot int32, dst256[]uint8) void {
        var i int32 = 0
        while i < 256 {
            dst256[i] = 0U
            i = i + 1
        }
        BpkgProtocol.WriteU64Le(dst256, 0x00, BpkgProtocol.GrantRecordMagic)
        WriteU32LeArr(dst256, 0x08, _pkgTiers[slot])
        WriteU32LeArr(dst256, 0x0C, _pkgKinds[slot])
        BpkgProtocol.WriteU64Le(dst256, 0x10, _pkgSvcTags[slot])
        WriteU32LeArr(dst256, 0x18, _pkgAutoStart[slot])
        WriteU32LeArr(dst256, 0x1C, _pkgCaps[slot])
        BpkgProtocol.WriteU64Le(dst256, 0x20, _pkgSignerFps[slot])
        WriteU16LeArr(dst256, 0x28, uint16(_pkgIdLens[slot]))
        WriteU16LeArr(dst256, 0x2A, uint16(_pkgPubLens[slot]))
        WriteU16LeArr(dst256, 0x2C, uint16(_pkgVerLens[slot]))
        WriteU16LeArr(dst256, 0x2E, uint16(_pkgMediaCounts[slot]))
        WriteU16LeArr(dst256, 0x30, uint16(_pkgEntryX64Lens[slot]))
        WriteU16LeArr(dst256, 0x32, uint16(_pkgEntryArm64Lens[slot]))
        var m int32 = 0
        while m < 4 {
            WriteU16LeArr(dst256, 0x34 + (m * 2), uint16(_pkgMediaFmts[(slot * 4) + m]))
            m = m + 1
        }
        CopyFromPool(dst256, 0x40, _pkgIds, slot * 48, _pkgIdLens[slot])
        CopyFromPool(dst256, 0x70, _pkgPubs, slot * 24, _pkgPubLens[slot])
        CopyFromPool(dst256, 0x88, _pkgVers, slot * 24, _pkgVerLens[slot])
        CopyFromPool(dst256, 0xA0, _pkgEntryX64, slot * 48, _pkgEntryX64Lens[slot])
        CopyFromPool(dst256, 0xD0, _pkgEntryArm64, slot * 48, _pkgEntryArm64Lens[slot])
    }

    /// Serializes validated <paramref name="parsed"/> manifest metadata directly into a 256-byte `PKGGRNT1` grant buffer without mutating installed table slots.
    /// @param parsed Validated package manifest metadata.
    /// @param dst256 Destination 256-byte array.
    private func SerializeGrantFromParsed(parsed BpkgParsedManifest, dst256[]uint8) void {
        var i int32 = 0
        while i < 256 {
            dst256[i] = 0U
            i = i + 1
        }
        let pubCopy = if parsed.PublisherLen > 24 {
            24
        } else {
            parsed.PublisherLen
        }
        let x64Copy = if parsed.EntryX64Len > 48 {
            48
        } else {
            parsed.EntryX64Len
        }
        let armCopy = if parsed.EntryArm64Len > 48 {
            48
        } else {
            parsed.EntryArm64Len
        }
        BpkgProtocol.WriteU64Le(dst256, 0x00, BpkgProtocol.GrantRecordMagic)
        WriteU32LeArr(dst256, 0x08, parsed.Tier)
        WriteU32LeArr(dst256, 0x0C, parsed.Kind)
        BpkgProtocol.WriteU64Le(dst256, 0x10, parsed.ServiceTag)
        WriteU32LeArr(dst256, 0x18, parsed.AutoStart)
        WriteU32LeArr(dst256, 0x1C, parsed.Capabilities)
        BpkgProtocol.WriteU64Le(dst256, 0x20, parsed.SignerFingerprint64)
        WriteU16LeArr(dst256, 0x28, uint16(parsed.IdLen))
        WriteU16LeArr(dst256, 0x2A, uint16(pubCopy))
        WriteU16LeArr(dst256, 0x2C, uint16(parsed.VersionLen))
        WriteU16LeArr(dst256, 0x2E, uint16(parsed.MediaFormatCount))
        WriteU16LeArr(dst256, 0x30, uint16(x64Copy))
        WriteU16LeArr(dst256, 0x32, uint16(armCopy))
        var m int32 = 0
        while m < 4 {
            let fmt = if m < parsed.MediaFormatCount {
                parsed.MediaFormats[m]
            } else {
                0U
            }
            WriteU16LeArr(dst256, 0x34 + (m * 2), uint16(fmt))
            m = m + 1
        }
        i = 0
        while i < parsed.IdLen && i < 48 {
            dst256[0x40 + i] = parsed.Id[i]
            i = i + 1
        }
        i = 0
        while i < pubCopy {
            dst256[0x70 + i] = parsed.Publisher[i]
            i = i + 1
        }
        i = 0
        while i < parsed.VersionLen && i < 24 {
            dst256[0x88 + i] = parsed.Version[i]
            i = i + 1
        }
        i = 0
        while i < x64Copy {
            dst256[0xA0 + i] = parsed.EntryX64[i]
            i = i + 1
        }
        i = 0
        while i < armCopy {
            dst256[0xD0 + i] = parsed.EntryArm64[i]
            i = i + 1
        }
    }

    /// Deserializes a 256-byte `PKGGRNT1` grant buffer into package table <paramref name="slot"/>.
    /// @param slot Destination package table slot index.
    /// @param src256 Source 256-byte grant buffer.
    /// @returns True when the grant magic and field bounds are valid.
    private func DeserializeGrantIntoSlot(slot int32, src256[]uint8) bool {
        if BpkgProtocol.ReadU64Le(src256, 0x00) != BpkgProtocol.GrantRecordMagic {
            return false
        }
        let idLen = int32(ReadU16LeArr(src256, 0x28))
        let pubLen = int32(ReadU16LeArr(src256, 0x2A))
        let verLen = int32(ReadU16LeArr(src256, 0x2C))
        let medCnt = int32(ReadU16LeArr(src256, 0x2E))
        let x64Len = int32(ReadU16LeArr(src256, 0x30))
        let armLen = int32(ReadU16LeArr(src256, 0x32))
        if idLen < 3 ||
            idLen > 47 ||
            pubLen < 1 ||
            pubLen > 24 ||
            verLen < 1 ||
            verLen > 23 ||
            medCnt < 0 ||
            medCnt > 4 ||
            x64Len < 0 ||
            x64Len > 48 ||
            armLen < 0 ||
            armLen > 48 {
            return false
        }
        _pkgActive[slot] = 1U
        _pkgTiers[slot] = ReadU32LeArr(src256, 0x08)
        _pkgKinds[slot] = ReadU32LeArr(src256, 0x0C)
        _pkgSvcTags[slot] = BpkgProtocol.ReadU64Le(src256, 0x10)
        _pkgAutoStart[slot] = ReadU32LeArr(src256, 0x18)
        _pkgCaps[slot] = ReadU32LeArr(src256, 0x1C)
        _pkgSignerFps[slot] = BpkgProtocol.ReadU64Le(src256, 0x20)
        _pkgIdLens[slot] = idLen
        _pkgPubLens[slot] = pubLen
        _pkgVerLens[slot] = verLen
        _pkgMediaCounts[slot] = medCnt
        _pkgEntryX64Lens[slot] = x64Len
        _pkgEntryArm64Lens[slot] = armLen
        var m int32 = 0
        while m < 4 {
            _pkgMediaFmts[(slot * 4) + m] = uint32(ReadU16LeArr(src256, 0x34 + (m * 2)))
            m = m + 1
        }
        CopySliceToPool(_pkgIds, slot * 48, src256, 0x40, idLen)
        CopySliceToPool(_pkgPubs, slot * 24, src256, 0x70, pubLen)
        CopySliceToPool(_pkgVers, slot * 24, src256, 0x88, verLen)
        CopySliceToPool(_pkgEntryX64, slot * 48, src256, 0xA0, x64Len)
        CopySliceToPool(_pkgEntryArm64, slot * 48, src256, 0xD0, armLen)
        _pkgReqCounts[slot] = 0
        var r int32 = 0
        while r < 4 {
            _pkgReqLens[(slot * 4) + r] = 0
            r = r + 1
        }
        return true
    }

    /// Reads `/system/keys/tier1-<id>.stamp`, returning the `1800000000` epoch floor when absent.
    /// @param id Package ID bytes.
    /// @param idLen Package ID byte length.
    /// @returns Stored 64-bit minimum Tier-1 UNIX timestamp for this package.
    private func ReadTier1StampOnFs(id[]uint8, idLen int32) uint64 {
        var pLen int32 = 0
        AppendLiteral(_pathBuf2, ref pLen, 128, "/system/keys/tier1-")
        AppendSlice(_pathBuf2, ref pLen, 128, id, 0, idLen)
        AppendLiteral(_pathBuf2, ref pLen, 128, ".stamp")
        let ino = LookupPathSlice(_pathBuf2, 0, pLen)
        if ino == 0U {
            return 1800000000UL
        }
        let buf = [8]uint8{}
        var rLen int32 = 0
        var val uint64 = 1800000000UL
        if FsReadSmallFileByInode(ino, buf, 8, out rLen) && rLen >= 8 {
            val = BpkgProtocol.ReadU64Le(buf, 0)
        }
        SipHeap.Release(buf)
        return val
    }

    /// Persists the updated per-package Tier-1 anti-rollback timestamp into `/system/keys/tier1-<id>.stamp` (or `.tmp` when staged).
    /// @param id Package ID bytes.
    /// @param idLen Package ID byte length.
    /// @param stamp New monotonic UNIX timestamp.
    /// @param isTmp True to write `tier1-<id>.stamp.tmp` prior to transactional commit.
    /// @returns True when written to BasaltFS.
    private func WriteTier1StampOnFs(id[]uint8, idLen int32, stamp uint64, isTmp bool) bool {
        let keysIno = LookupPathLiteral("/system/keys")
        if keysIno == 0U {
            return false
        }
        let buf = [8]uint8{}
        BpkgProtocol.WriteU64Le(buf, 0, stamp)
        var nLen int32 = 0
        AppendLiteral(_pathBuf2, ref nLen, 128, "tier1-")
        AppendSlice(_pathBuf2, ref nLen, 128, id, 0, idLen)
        AppendLiteral(
            _pathBuf2,
            ref nLen,
            128,
            if isTmp {
                ".stamp.tmp"
            } else {
                ".stamp"
            }
        )
        let ok = FsWriteBytesFileSlice(keysIno, _pathBuf2, 0, nLen, buf, 8)
        SipHeap.Release(buf)
        return ok
    }

    /// Reads a pinned 2,649-byte publisher hybrid public key from `/system/keys/pub-<publisher>.key`.
    /// @param pub Publisher prefix bytes.
    /// @param pubLen Publisher byte length.
    /// @param dst2649 Destination 2,649-byte buffer.
    /// @returns True when the pinned key exists and was read cleanly.
    private func ReadPublisherKeyOnFs(pub[]uint8, pubLen int32, dst2649[]uint8) bool {
        var pLen int32 = 0
        AppendLiteral(_pathBuf2, ref pLen, 128, "/system/keys/pub-")
        AppendSlice(_pathBuf2, ref pLen, 128, pub, 0, pubLen)
        AppendLiteral(_pathBuf2, ref pLen, 128, ".key")
        let ino = LookupPathSlice(_pathBuf2, 0, pLen)
        if ino == 0U {
            return false
        }
        var rLen int32 = 0
        return FsReadSmallFileByInode(ino, dst2649, BpkgProtocol.HybridPubKeyBytes, out rLen) &&
            rLen == BpkgProtocol.HybridPubKeyBytes
    }

    /// Persists a pinned or rotated 2,649-byte publisher hybrid public key into `/system/keys/pub-<publisher>.key` (or `.tmp` when staged).
    /// @param pub Publisher prefix bytes.
    /// @param pubLen Publisher byte length.
    /// @param key2649 2,649-byte hybrid public key bytes.
    /// @param isTmp True to write `pub-<publisher>.key.tmp` prior to transactional commit.
    /// @returns True when written to BasaltFS.
    private func WritePublisherKeyOnFs(pub[]uint8, pubLen int32, key2649[]uint8, isTmp bool) bool {
        let keysIno = LookupPathLiteral("/system/keys")
        if keysIno == 0U {
            return false
        }
        var nLen int32 = 0
        AppendLiteral(_pathBuf2, ref nLen, 128, "pub-")
        AppendSlice(_pathBuf2, ref nLen, 128, pub, 0, pubLen)
        AppendLiteral(
            _pathBuf2,
            ref nLen,
            128,
            if isTmp {
                ".key.tmp"
            } else {
                ".key"
            }
        )
        return FsWriteBytesFileSlice(keysIno, _pathBuf2, 0, nLen, key2649, BpkgProtocol.HybridPubKeyBytes)
    }

    /// Persists a 256-byte grant record to `/system/services/<id>.grant` (or `.tmp` when staged).
    /// @param id Package ID bytes.
    /// @param idLen Package ID byte length.
    /// @param grant256 256-byte serialized grant record.
    /// @param isTmp True to write `<id>.grant.tmp` prior to transactional commit.
    /// @returns True when written to BasaltFS.
    private func WriteGrantRecordOnFs(id[]uint8, idLen int32, grant256[]uint8, isTmp bool) bool {
        let svcRoot = LookupPathLiteral("/system/services")
        if svcRoot == 0U {
            return false
        }
        var nLen int32 = 0
        AppendSlice(_pathBuf2, ref nLen, 128, id, 0, idLen)
        AppendLiteral(
            _pathBuf2,
            ref nLen,
            128,
            if isTmp {
                ".grant.tmp"
            } else {
                ".grant"
            }
        )
        return FsWriteBytesFileSlice(svcRoot, _pathBuf2, 0, nLen, grant256, 256)
    }

    /// Looks up a path literal from BasaltFS root inode 1.
    /// @param lit Absolute or relative UTF-8 path literal.
    /// @returns Resolved inode ID, or 0 if not found.
    private func LookupPathLiteral(lit string) uint32 {
        var len int32 = 0
        AppendLiteral(_pathBuf2, ref len, 128, lit)
        return LookupPathSlice(_pathBuf2, 0, len)
    }

    /// Looks up a UTF-8 path slice from BasaltFS root inode 1.
    /// @param buf Path byte buffer.
    /// @param off Starting offset.
    /// @param len Path byte length.
    /// @returns Resolved inode ID, or 0 if not found.
    private func LookupPathSlice(buf[]uint8, off int32, len int32) uint32 {
        var k uint32 = 0U
        var b uint64 = 0UL
        return LookupPathSliceDetailed(buf, off, len, out k, out b)
    }

    /// Looks up a UTF-8 path slice from BasaltFS root inode 1 and returns kind and byte length.
    /// @param buf Path byte buffer.
    /// @param off Starting offset.
    /// @param len Path byte length.
    /// @param outKind Receives inode kind (1=dir, 2=file).
    /// @param outBytes Receives regular file byte length.
    /// @returns Resolved inode ID, or 0 if not found.
    private func LookupPathSliceDetailed(
        buf[]uint8,
        off int32,
        len int32,
        out outKind uint32,
        out outBytes uint64
    ) uint32 {
        outKind = 0U
        outBytes = 0UL
        if !SipServiceProtocol.WriteRingPathSlice(SupFsClientRingBase, buf, off, len) {
            return 0U
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _fsClientEp,
            SupFsClientRingBase,
            SipServiceProtocol.FsOpLookupPath,
            SipServiceProtocol.FsFlagRingPath,
            NextFsReqId(),
            1UL,
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(len),
            out r0,
            out r1,
            out r2,
            out r3
        )
        if st != SipServiceProtocol.RpcOk || r0 == 0UL {
            return 0U
        }
        outKind = uint32(r2 & 0xFFFFUL)
        outBytes = r3
        return uint32(r0)
    }

    /// Looks up a child entry by literal name inside <paramref name="parentInode"/>.
    /// @param parentInode Parent directory inode.
    /// @param nameLit Child filename literal.
    /// @returns Child inode ID, or 0 if absent.
    private func LookupChildLiteral(parentInode uint32, nameLit string) uint32 {
        var len int32 = 0
        AppendLiteral(_pathBuf2, ref len, 128, nameLit)
        return LookupChildSlice(parentInode, _pathBuf2, 0, len)
    }

    /// Looks up a child entry by byte slice inside <paramref name="parentInode"/>.
    /// @param parentInode Parent directory inode.
    /// @param buf Child filename byte buffer.
    /// @param off Starting offset.
    /// @param len Filename byte length.
    /// @returns Child inode ID, or 0 if absent.
    private func LookupChildSlice(parentInode uint32, buf[]uint8, off int32, len int32) uint32 {
        if !SipServiceProtocol.WriteRingPathSlice(SupFsClientRingBase, buf, off, len) {
            return 0U
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _fsClientEp,
            SupFsClientRingBase,
            SipServiceProtocol.FsOpLookupPath,
            SipServiceProtocol.FsFlagRingPath,
            NextFsReqId(),
            uint64(parentInode),
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(len),
            out r0,
            out r1,
            out r2,
            out r3
        )
        if st != SipServiceProtocol.RpcOk {
            return 0U
        }
        return uint32(r0)
    }

    /// Ensures a child subdirectory by literal name exists under <paramref name="parentInode"/>.
    /// @param parentInode Parent directory inode.
    /// @param nameLit Subdirectory name literal.
    /// @returns Existing or newly created subdirectory inode, or 0 on error.
    private func EnsureChildDirLiteral(parentInode uint32, nameLit string) uint32 {
        var len int32 = 0
        AppendLiteral(_pathBuf2, ref len, 128, nameLit)
        return EnsureChildDir(parentInode, _pathBuf2, 0, len)
    }

    /// Ensures a child subdirectory by byte slice exists under <paramref name="parentInode"/>.
    /// @param parentInode Parent directory inode.
    /// @param buf Subdirectory name buffer.
    /// @param off Starting offset.
    /// @param len Name byte length.
    /// @returns Existing or newly created subdirectory inode, or 0 on error.
    private func EnsureChildDir(parentInode uint32, buf[]uint8, off int32, len int32) uint32 {
        let existing = LookupChildSlice(parentInode, buf, off, len)
        if existing != 0U {
            return existing
        }
        if !SipServiceProtocol.WriteRingPathSlice(SupFsClientRingBase, buf, off, len) {
            return 0U
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _fsClientEp,
            SupFsClientRingBase,
            SipServiceProtocol.FsOpMkdir,
            SipServiceProtocol.FsFlagRingPath,
            NextFsReqId(),
            uint64(parentInode),
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(len),
            out r0,
            out r1,
            out r2,
            out r3
        )
        if st != SipServiceProtocol.RpcOk {
            return 0U
        }
        return uint32(r0)
    }

    /// Writes a small byte array to a named child file under <paramref name="parentInode"/>.
    /// @param parentInode Parent directory inode.
    /// @param nameLit Filename literal.
    /// @param data Source data bytes.
    /// @param len Exact byte length to write.
    /// @returns True when written cleanly.
    private func FsWriteBytesFile(parentInode uint32, nameLit string, data[]uint8, len int32) bool {
        var nLen int32 = 0
        AppendLiteral(_pathBuf2, ref nLen, 128, nameLit)
        return FsWriteBytesFileSlice(parentInode, _pathBuf2, 0, nLen, data, len)
    }

    /// Writes a byte array (up to 64 KB) to a child filename slice under <paramref name="parentInode"/>.
    /// @param parentInode Parent directory inode.
    /// @param nameBuf Filename byte buffer.
    /// @param nameOff Starting offset of filename.
    /// @param nameLen Filename byte length.
    /// @param data Source data bytes.
    /// @param dataLen Exact byte length to write.
    /// @returns True when written cleanly.
    private func FsWriteBytesFileSlice(
        parentInode uint32,
        nameBuf[]uint8,
        nameOff int32,
        nameLen int32,
        data[]uint8,
        dataLen int32
    ) bool {
        if dataLen < 0 || dataLen > 65536 {
            return false
        }
        let vmoBytes = if dataLen == 0 {
            4096UL
        } else {
            (uint64(dataLen) + 4095UL) & 0xFFFFFFFFFFFFF000UL
        }
        var vmo uint64 = 0UL
        var roGrant uint64 = 0UL
        var mapped uint64 = 0UL
        let roRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(vmoBytes, out vmo) != 0L || SipAbi.VmoMap(
            0UL,
            vmo,
            PkgScratchSmallBase,
            0UL,
            vmoBytes,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if vmo != 0UL {
                let _ = SipAbi.CapRevoke(vmo, 1UL)
            }
            return false
        }
        var i int32 = 0
        while i < dataLen {
            SipAbi.WriteU8(PkgScratchSmallBase + uint64(i), data[i])
            i = i + 1
        }
        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, vmo, PkgScratchSmallBase, 0UL, vmoBytes)
        if SipAbi.VmoGrant(vmo, roRights, out roGrant) != 0L || !SipServiceProtocol.WriteRingPathSlice(
            SupFsClientRingBase,
            nameBuf,
            nameOff,
            nameLen
        ) ||
            !SipServiceProtocol.SendHandleBlocking(_fsClientEp, roGrant) {
            let _ = SipAbi.CapRevoke(vmo, 1UL)
            return false
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _fsClientEp,
            SupFsClientRingBase,
            SipServiceProtocol.FsOpWriteFile,
            SipServiceProtocol.FsFlagRingPath | SipServiceProtocol.FsFlagNoSync,
            NextFsReqId(),
            uint64(parentInode),
            uint64(dataLen),
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(nameLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        let _ = SipAbi.CapRevoke(vmo, 1UL)
        return st == SipServiceProtocol.RpcOk
    }

    /// Writes a file directly from mapped virtual memory (streaming via BasaltFS write streams for files > 256 KB, supporting up to 32 MB) into <paramref name="parentInode"/>.
    /// @param parentInode Parent directory inode.
    /// @param nameBuf Filename byte buffer.
    /// @param nameOff Starting offset of filename.
    /// @param nameLen Filename byte length.
    /// @param srcAddr Mapped readable source address inside `.bpkg` archive.
    /// @param dataLen Exact byte length to write.
    /// @returns True when written cleanly.
    private func FsWriteFromMappedMem(
        parentInode uint32,
        nameBuf[]uint8,
        nameOff int32,
        nameLen int32,
        srcAddr uint64,
        dataLen uint64
    ) bool {
        if dataLen > StreamExtractChunkBytes {
            return FsWriteStreamedFromMappedMem(parentInode, nameBuf, nameOff, nameLen, srcAddr, dataLen)
        }
        let vmoBytes = if dataLen == 0UL {
            4096UL
        } else {
            (dataLen + 4095UL) & 0xFFFFFFFFFFFFF000UL
        }
        var vmo uint64 = 0UL
        var roGrant uint64 = 0UL
        var mapped uint64 = 0UL
        let roRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(vmoBytes, out vmo) != 0L {
            return false
        }
        var copied uint64 = 0UL
        while copied < dataLen {
            let chunk = if (dataLen - copied) > 65536UL {
                65536UL
            } else {
                dataLen - copied
            }
            let chunkMap = (chunk + 4095UL) & 0xFFFFFFFFFFFFF000UL
            if SipAbi.VmoMap(0UL, vmo, PkgScratchSmallBase, copied, chunkMap, SipAbi.ProtReadWrite, out mapped) != 0L {
                let _ = SipAbi.CapRevoke(vmo, 1UL)
                return false
            }
            SipAbi.MemCopy(PkgScratchSmallBase, srcAddr + copied, chunk)
            SipAbi.MemoryFence()
            let _ = SipAbi.VmoUnmap(0UL, vmo, PkgScratchSmallBase, copied, chunkMap)
            copied = copied + chunk
        }
        if SipAbi.VmoGrant(vmo, roRights, out roGrant) != 0L || !SipServiceProtocol.WriteRingPathSlice(
            SupFsClientRingBase,
            nameBuf,
            nameOff,
            nameLen
        ) ||
            !SipServiceProtocol.SendHandleBlocking(_fsClientEp, roGrant) {
            let _ = SipAbi.CapRevoke(vmo, 1UL)
            return false
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _fsClientEp,
            SupFsClientRingBase,
            SipServiceProtocol.FsOpWriteFile,
            SipServiceProtocol.FsFlagRingPath | SipServiceProtocol.FsFlagNoSync,
            NextFsReqId(),
            uint64(parentInode),
            dataLen,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(nameLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        let _ = SipAbi.CapRevoke(vmo, 1UL)
        return st == SipServiceProtocol.RpcOk
    }

    /// Streams a large file (> 256 KB, up to 32 MB) from mapped archive memory into BasaltFS using bounded 256 KB `FsOpWriteStreamChunk` batches.
    /// @param parentInode Parent directory inode.
    /// @param nameBuf Filename byte buffer.
    /// @param nameOff Starting offset of filename.
    /// @param nameLen Filename byte length.
    /// @param srcAddr Mapped readable source virtual address.
    /// @param dataLen Exact byte length to stream.
    /// @returns True when opened, streamed, and committed cleanly.
    private func FsWriteStreamedFromMappedMem(
        parentInode uint32,
        nameBuf[]uint8,
        nameOff int32,
        nameLen int32,
        srcAddr uint64,
        dataLen uint64
    ) bool {
        if !SipServiceProtocol.WriteRingPathSlice(SupFsClientRingBase, nameBuf, nameOff, nameLen) {
            return false
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let openSt = SipServiceProtocol.CallSessionBlocking(
            _fsClientEp,
            SupFsClientRingBase,
            SipServiceProtocol.FsOpOpenWriteStream,
            SipServiceProtocol.FsFlagRingPath | SipServiceProtocol.FsFlagNoSync,
            NextFsReqId(),
            uint64(parentInode),
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(nameLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        if openSt != SipServiceProtocol.RpcOk || r0 == 0UL {
            return false
        }
        let streamId = r0

        var chunkVmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(StreamExtractChunkBytes, out chunkVmo) != 0L || SipAbi.VmoMap(
            0UL,
            chunkVmo,
            PkgStreamChunkBase,
            0UL,
            StreamExtractChunkBytes,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if chunkVmo != 0UL {
                let _ = SipAbi.CapRevoke(chunkVmo, 1UL)
            }
            return false
        }

        let roRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        var ok = true
        var off uint64 = 0UL
        while off < dataLen {
            let chunk = if (dataLen - off) > StreamExtractChunkBytes {
                StreamExtractChunkBytes
            } else {
                dataLen - off
            }
            SipAbi.MemCopy(PkgStreamChunkBase, srcAddr + off, chunk)
            SipAbi.MemoryFence()
            var roGrant uint64 = 0UL
            if SipAbi.VmoGrant(chunkVmo, roRights, out roGrant) != 0L || !SipServiceProtocol.SendHandleBlocking(
                _fsClientEp,
                roGrant
            ) {
                if roGrant != 0UL {
                    let _ = SipAbi.CapRevoke(roGrant, 1UL)
                }
                ok = false
                break
            }
            let wSt = SipServiceProtocol.CallSessionBlocking(
                _fsClientEp,
                SupFsClientRingBase,
                SipServiceProtocol.FsOpWriteStreamChunk,
                0U,
                NextFsReqId(),
                streamId,
                chunk,
                0UL,
                0UL,
                0UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            )
            if wSt != SipServiceProtocol.RpcOk {
                ok = false
                break
            }
            off = off + chunk
        }

        let _ = SipAbi.VmoUnmap(0UL, chunkVmo, PkgStreamChunkBase, 0UL, StreamExtractChunkBytes)
        let _ = SipAbi.CapRevoke(chunkVmo, 1UL)
        if !ok {
            return false
        }

        let commitSt = SipServiceProtocol.CallSessionBlocking(
            _fsClientEp,
            SupFsClientRingBase,
            SipServiceProtocol.FsOpCommitWriteStream,
            SipServiceProtocol.FsFlagNoSync,
            NextFsReqId(),
            streamId,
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
        return commitSt == SipServiceProtocol.RpcOk
    }

    /// Opens a file by inode from FS.ROOT and receives its read-only page-cache VMO grant.
    /// @param fileInode Regular file inode ID.
    /// @param outRoVmo Receives the read-only VMO handle (caller must revoke).
    /// @param outBytes Receives exact file byte length.
    /// @returns True on success.
    private func FsReadFileRoVmoByInode(fileInode uint32, out outRoVmo uint64, out outBytes uint64) bool {
        outRoVmo = 0UL
        outBytes = 0UL
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _fsClientEp,
            SupFsClientRingBase,
            SipServiceProtocol.FsOpReadFileRoVmo,
            0U,
            NextFsReqId(),
            uint64(fileInode),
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
        if !SipServiceProtocol.RecvHandleBlocking(_fsClientEp, out outRoVmo) || outRoVmo == 0UL {
            return false
        }
        outBytes = r1
        return true
    }

    /// Reads a small file (up to <paramref name="maxLen"/> <= 64 KB) by inode into <paramref name="dst"/>.
    /// @param fileInode Regular file inode ID.
    /// @param dst Destination byte array.
    /// @param maxLen Maximum bytes writable to <paramref name="dst"/>.
    /// @param outReadLen Receives exact byte count read.
    /// @returns True on success.
    private func FsReadSmallFileByInode(fileInode uint32, dst[]uint8, maxLen int32, out outReadLen int32) bool {
        outReadLen = 0
        var roVmo uint64 = 0UL
        var bLen uint64 = 0UL
        if !FsReadFileRoVmoByInode(fileInode, out roVmo, out bLen) || bLen > uint64(maxLen) {
            if roVmo != 0UL {
                let _ = SipAbi.CapRevoke(roVmo, 1UL)
            }
            return false
        }
        let mapBytes = if bLen == 0UL {
            4096UL
        } else {
            (bLen + 4095UL) & 0xFFFFFFFFFFFFF000UL
        }
        var mapped uint64 = 0UL
        var ok = false
        if SipAbi.VmoMap(0UL, roVmo, PkgScratchSmallBase, 0UL, mapBytes, SipAbi.ProtRead, out mapped) == 0L {
            var i int32 = 0
            while i < int32(bLen) {
                dst[i] = SipAbi.ReadU8(PkgScratchSmallBase + uint64(i))
                i = i + 1
            }
            let _ = SipAbi.VmoUnmap(0UL, roVmo, PkgScratchSmallBase, 0UL, mapBytes)
            outReadLen = int32(bLen)
            ok = true
        }
        let _ = SipAbi.CapRevoke(roVmo, 1UL)
        return ok
    }

    /// Unlinks a child file by slice name under <paramref name="parentInode"/>.
    /// @param parentInode Parent directory inode.
    /// @param buf Filename byte buffer.
    /// @param off Starting offset.
    /// @param len Filename byte length.
    /// @returns True on success.
    private func FsUnlinkSlice(parentInode uint32, buf[]uint8, off int32, len int32) bool {
        if !SipServiceProtocol.WriteRingPathSlice(SupFsClientRingBase, buf, off, len) {
            return false
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        return SipServiceProtocol.CallSessionBlocking(
            _fsClientEp,
            SupFsClientRingBase,
            SipServiceProtocol.FsOpUnlink,
            SipServiceProtocol.FsFlagRingPath | SipServiceProtocol.FsFlagNoSync,
            NextFsReqId(),
            uint64(parentInode),
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(len),
            out r0,
            out r1,
            out r2,
            out r3
        ) == SipServiceProtocol.RpcOk
    }

    /// Removes an empty child directory by slice name under <paramref name="parentInode"/>.
    /// @param parentInode Parent directory inode.
    /// @param buf Directory name byte buffer.
    /// @param off Starting offset.
    /// @param len Name byte length.
    /// @returns True on success.
    private func FsRmdirSlice(parentInode uint32, buf[]uint8, off int32, len int32) bool {
        if !SipServiceProtocol.WriteRingPathSlice(SupFsClientRingBase, buf, off, len) {
            return false
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        return SipServiceProtocol.CallSessionBlocking(
            _fsClientEp,
            SupFsClientRingBase,
            SipServiceProtocol.FsOpRmdir,
            SipServiceProtocol.FsFlagRingPath | SipServiceProtocol.FsFlagNoSync,
            NextFsReqId(),
            uint64(parentInode),
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(len),
            out r0,
            out r1,
            out r2,
            out r3
        ) == SipServiceProtocol.RpcOk
    }

    /// Atomically renames or moves <paramref name="srcInode"/> into <paramref name="dstParentInode"/> under the slice name in <paramref name="dstBuf"/>.
    /// @param srcInode Existing file or directory inode ID.
    /// @param dstParentInode Destination parent directory inode ID.
    /// @param dstBuf Destination leaf name buffer.
    /// @param dstOff Starting offset of leaf name.
    /// @param dstLen Byte length of leaf name.
    /// @param replaceExisting True to set `FsFlagReplaceExisting` when overwriting a regular file.
    /// @returns True on success.
    private func FsRenameSlice(
        srcInode uint32,
        dstParentInode uint32,
        dstBuf[]uint8,
        dstOff int32,
        dstLen int32,
        replaceExisting bool
    ) bool {
        if !SipServiceProtocol.WriteRingPathSlice(SupFsClientRingBase, dstBuf, dstOff, dstLen) {
            return false
        }
        var flags = SipServiceProtocol.FsFlagRingPath | SipServiceProtocol.FsFlagNoSync
        if replaceExisting {
            flags = flags | SipServiceProtocol.FsFlagReplaceExisting
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        return SipServiceProtocol.CallSessionBlocking(
            _fsClientEp,
            SupFsClientRingBase,
            SipServiceProtocol.FsOpRename,
            flags,
            NextFsReqId(),
            uint64(srcInode),
            uint64(dstParentInode),
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(dstLen),
            out r0,
            out r1,
            out r2,
            out r3
        ) == SipServiceProtocol.RpcOk
    }

    /// Flushes any pending BasaltFS Copy-on-Write package transaction cleanly to disk.
    /// @returns True when FsOpSyncVolume succeeded.
    private func SyncFsVolume() bool {
        if _fsClientEp == 0UL {
            return false
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        return SipServiceProtocol.CallSessionBlocking(
            _fsClientEp,
            SupFsClientRingBase,
            SipServiceProtocol.FsOpSyncVolume,
            0U,
            NextFsReqId(),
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
        ) == SipServiceProtocol.RpcOk
    }

    /// Releases partially created control/directory VMOs and endpoints if dynamic service launch aborts early.
    /// @param ctrlRingVmo Control ring VMO handle, or 0.
    /// @param ctrlRingVaddr Mapped control ring address.
    /// @param dirRingVmo Directory ring VMO handle, or 0.
    /// @param dirRingVaddr Mapped directory ring address.
    /// @param supDirEp Supervisor directory endpoint, or 0.
    /// @param childDirEp Child directory endpoint, or 0.
    /// @param ctrlGrant Control ring VMO grant, or 0.
    /// @param dirGrant Directory ring VMO grant, or 0.
    private func CleanupPartialDynamicResources(
        ctrlRingVmo uint64,
        ctrlRingVaddr uint64,
        dirRingVmo uint64,
        dirRingVaddr uint64,
        supDirEp uint64,
        childDirEp uint64,
        ctrlGrant uint64,
        dirGrant uint64
    ) void {
        if ctrlGrant != 0UL {
            let _ = SipAbi.CapRevoke(ctrlGrant, 1UL)
        }
        if dirGrant != 0UL {
            let _ = SipAbi.CapRevoke(dirGrant, 1UL)
        }
        if childDirEp != 0UL {
            let _ = SipAbi.CapRevoke(childDirEp, 0UL)
        }
        if supDirEp != 0UL {
            let _ = SipAbi.CapRevoke(supDirEp, 0UL)
        }
        if dirRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, dirRingVmo, dirRingVaddr, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(dirRingVmo, 1UL)
        }
        if ctrlRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, ctrlRingVmo, ctrlRingVaddr, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(ctrlRingVmo, 1UL)
        }
    }

    /// Returns the mapped control ring virtual base address for dynamic service <paramref name="slot"/>.
    /// @param slot Dynamic service slot index (0..7).
    /// @returns 4 KB-aligned virtual base address.
    private func DynCtrlRingVaddr(slot int32) uint64 -> DynCtrlRingBase + (uint64(slot) * 4096UL)

    /// Returns the mapped filtered SUP.DIR ring virtual base address for dynamic service <paramref name="slot"/>.
    /// @param slot Dynamic service slot index (0..7).
    /// @returns 4 KB-aligned virtual base address.
    private func DynDirRingVaddr(slot int32) uint64 -> DynDirRingBase + (uint64(slot) * 4096UL)

    /// Allocates the next monotonic FS.ROOT request correlation identifier.
    /// @returns Non-zero 64-bit request ID.
    private func NextFsReqId() uint64 {
        let id = _fsReqId
        _fsReqId = _fsReqId + 1UL
        return id
    }

    /// Finds an installed package slot matching <paramref name="id"/>, or returns -1.
    /// @param id Package ID byte buffer.
    /// @param idLen Package ID byte length.
    /// @returns Slot index (0..15), or -1 if not found.
    private func FindInstalledPackageSlot(id[]uint8, idLen int32) int32 {
        var p int32 = 0
        while p < _pkgCap {
            if _pkgActive[p] != 0U && _pkgIdLens[p] == idLen {
                var ok = true
                var i int32 = 0
                while i < idLen {
                    if _pkgIds[(p * 48) + i] != id[i] {
                        ok = false
                        break
                    }
                    i = i + 1
                }
                if ok {
                    return p
                }
            }
            p = p + 1
        }
        return -1
    }

    /// Finds an installed package declaring <paramref name="serviceTag"/>, or returns -1.
    /// @param serviceTag 8-byte ASCII service tag.
    /// @returns Slot index, or -1 if absent.
    private func FindPackageByServiceTag(serviceTag uint64) int32 {
        var p int32 = 0
        while p < _pkgCap {
            if _pkgActive[p] != 0U && _pkgKinds[p] == BpkgProtocol.KindService && _pkgSvcTags[p] == serviceTag {
                return p
            }
            p = p + 1
        }
        return -1
    }

    /// Returns the first unused installed package slot index, dynamically growing SipHeap-backed package tables up to <see cref="MaxScaledPackages"/> when full.
    /// @returns Free slot index, or -1 if <see cref="MaxScaledPackages"/> is reached.
    private func FindFreePackageSlot() int32 {
        var p int32 = 0
        while p < _pkgCap {
            if _pkgActive[p] == 0U {
                return p
            }
            p = p + 1
        }
        if !GrowPackageTable() {
            return -1
        }
        return p
    }

    /// Finds an active dynamic service slot matching <paramref name="pkgIdx"/>, or returns -1.
    /// @param pkgIdx Installed package table index.
    /// @returns Dynamic service slot index, or -1.
    private func FindDynamicServiceByPkgIdx(pkgIdx int32) int32 {
        var s int32 = 0
        while s < _svcCap {
            if _svcActive[s] != 0U && _svcPkgIdx[s] == pkgIdx {
                return s
            }
            s = s + 1
        }
        return -1
    }

    /// Finds an active dynamic service slot matching <paramref name="serviceTag"/>, or returns -1.
    /// @param serviceTag 8-byte ASCII service tag.
    /// @returns Dynamic service slot index, or -1.
    private func FindDynamicServiceByTag(serviceTag uint64) int32 {
        var s int32 = 0
        while s < _svcCap {
            if _svcActive[s] != 0U && _svcTag[s] == serviceTag {
                return s
            }
            s = s + 1
        }
        return -1
    }

    /// Returns the first unused dynamic service slot index, dynamically growing SipHeap-backed service tables up to <see cref="MaxScaledDynServices"/> when full.
    /// @returns Free slot index, or -1 if <see cref="MaxScaledDynServices"/> is reached.
    private func FindFreeDynamicServiceSlot() int32 {
        var s int32 = 0
        while s < _svcCap {
            if _svcActive[s] == 0U {
                return s
            }
            s = s + 1
        }
        if !GrowDynamicServiceTable() {
            return -1
        }
        return s
    }

    /// Doubles the SipHeap-backed installed package tables up to <see cref="MaxScaledPackages"/>, copying live records and releasing old arrays.
    /// @returns True when table capacity increased.
    private func GrowPackageTable() bool {
        if _pkgCap >= MaxScaledPackages {
            return false
        }
        let oldCap = _pkgCap
        let newCap = if (oldCap * 2) > MaxScaledPackages {
            MaxScaledPackages
        } else {
            oldCap * 2
        }
        _pkgActive = GrowU32Array(_pkgActive, oldCap, newCap)
        _pkgIds = GrowU8Array(_pkgIds, oldCap * 48, newCap * 48)
        _pkgIdLens = GrowI32Array(_pkgIdLens, oldCap, newCap)
        _pkgPubs = GrowU8Array(_pkgPubs, oldCap * 24, newCap * 24)
        _pkgPubLens = GrowI32Array(_pkgPubLens, oldCap, newCap)
        _pkgVers = GrowU8Array(_pkgVers, oldCap * 24, newCap * 24)
        _pkgVerLens = GrowI32Array(_pkgVerLens, oldCap, newCap)
        _pkgKinds = GrowU32Array(_pkgKinds, oldCap, newCap)
        _pkgTiers = GrowU32Array(_pkgTiers, oldCap, newCap)
        _pkgSvcTags = GrowU64Array(_pkgSvcTags, oldCap, newCap)
        _pkgAutoStart = GrowU32Array(_pkgAutoStart, oldCap, newCap)
        _pkgCaps = GrowU32Array(_pkgCaps, oldCap, newCap)
        _pkgEntryX64 = GrowU8Array(_pkgEntryX64, oldCap * 48, newCap * 48)
        _pkgEntryX64Lens = GrowI32Array(_pkgEntryX64Lens, oldCap, newCap)
        _pkgEntryArm64 = GrowU8Array(_pkgEntryArm64, oldCap * 48, newCap * 48)
        _pkgEntryArm64Lens = GrowI32Array(_pkgEntryArm64Lens, oldCap, newCap)
        _pkgMediaFmts = GrowU32Array(_pkgMediaFmts, oldCap * 4, newCap * 4)
        _pkgMediaCounts = GrowI32Array(_pkgMediaCounts, oldCap, newCap)
        _pkgReqIds = GrowU8Array(_pkgReqIds, oldCap * 192, newCap * 192)
        _pkgReqLens = GrowI32Array(_pkgReqLens, oldCap * 4, newCap * 4)
        _pkgReqCounts = GrowI32Array(_pkgReqCounts, oldCap, newCap)
        _pkgSignerFps = GrowU64Array(_pkgSignerFps, oldCap, newCap)
        _pkgCap = newCap
        return true
    }

    /// Doubles the SipHeap-backed dynamic service tables up to <see cref="MaxScaledDynServices"/>, copying live slots and releasing old arrays.
    /// @returns True when table capacity increased.
    private func GrowDynamicServiceTable() bool {
        if _svcCap >= MaxScaledDynServices {
            return false
        }
        let oldCap = _svcCap
        let newCap = if (oldCap * 2) > MaxScaledDynServices {
            MaxScaledDynServices
        } else {
            oldCap * 2
        }
        _svcActive = GrowU32Array(_svcActive, oldCap, newCap)
        _svcPkgIdx = GrowI32Array(_svcPkgIdx, oldCap, newCap)
        _svcCompIdx = GrowI32Array(_svcCompIdx, oldCap, newCap)
        _svcTag = GrowU64Array(_svcTag, oldCap, newCap)
        _svcLaunchTag = GrowU64Array(_svcLaunchTag, oldCap, newCap)
        _svcCaps = GrowU32Array(_svcCaps, oldCap, newCap)
        _svcHealthy = GrowU32Array(_svcHealthy, oldCap, newCap)
        _svcRestarts = GrowU32Array(_svcRestarts, oldCap, newCap)
        _svcSessions = GrowU32Array(_svcSessions, oldCap, newCap)
        _svcConsecFaults = GrowU32Array(_svcConsecFaults, oldCap, newCap)
        _svcAcquiredGop = GrowU8Array(_svcAcquiredGop, oldCap, newCap)
        _svcConnectedGop = GrowU8Array(_svcConnectedGop, oldCap, newCap)
        _svcTask = GrowU64Array(_svcTask, oldCap, newCap)
        _svcThread = GrowU64Array(_svcThread, oldCap, newCap)
        _svcCtrlEp = GrowU64Array(_svcCtrlEp, oldCap, newCap)
        _svcBootRingVmo = GrowU64Array(_svcBootRingVmo, oldCap, newCap)
        _svcCtrlRingVmo = GrowU64Array(_svcCtrlRingVmo, oldCap, newCap)
        _svcDirSupEp = GrowU64Array(_svcDirSupEp, oldCap, newCap)
        _svcDirRingVmo = GrowU64Array(_svcDirRingVmo, oldCap, newCap)
        _svcAppFsRingVmo = GrowU64Array(_svcAppFsRingVmo, oldCap, newCap)
        _svcTrackedCount = GrowU64Array(_svcTrackedCount, oldCap, newCap)
        _svcLeasedRootCaps = GrowU64Array(
            _svcLeasedRootCaps,
            oldCap * MaxLeasedDevsPerSvc,
            newCap * MaxLeasedDevsPerSvc
        )
        _svcCap = newCap
        return true
    }

    /// Reallocates a `uint8[]` buffer on SipHeap from <paramref name="oldLen"/> to <paramref name="newLen"/> and releases the old buffer.
    /// @param oldArr Existing source array.
    /// @param oldLen Number of elements to copy.
    /// @param newLen New element count.
    /// @returns Newly allocated SipHeap array.
    private func GrowU8Array(oldArr[]uint8, oldLen int32, newLen int32)[]uint8 {
        let next = [newLen]uint8{}
        var i int32 = 0
        while i < oldLen {
            next[i] = oldArr[i]
            i = i + 1
        }
        SipHeap.Release(oldArr)
        return next
    }

    /// Reallocates an `int32[]` buffer on SipHeap from <paramref name="oldLen"/> to <paramref name="newLen"/> and releases the old buffer.
    /// @param oldArr Existing source array.
    /// @param oldLen Number of elements to copy.
    /// @param newLen New element count.
    /// @returns Newly allocated SipHeap array.
    public func GrowI32Array(oldArr[]int32, oldLen int32, newLen int32)[]int32 {
        let next = [newLen]int32{}
        var i int32 = 0
        while i < oldLen {
            next[i] = oldArr[i]
            i = i + 1
        }
        SipHeap.Release(oldArr)
        return next
    }

    /// Reallocates a `uint32[]` buffer on SipHeap from <paramref name="oldLen"/> to <paramref name="newLen"/> and releases the old buffer.
    /// @param oldArr Existing source array.
    /// @param oldLen Number of elements to copy.
    /// @param newLen New element count.
    /// @returns Newly allocated SipHeap array.
    public func GrowU32Array(oldArr[]uint32, oldLen int32, newLen int32)[]uint32 {
        let next = [newLen]uint32{}
        var i int32 = 0
        while i < oldLen {
            next[i] = oldArr[i]
            i = i + 1
        }
        SipHeap.Release(oldArr)
        return next
    }

    /// Reallocates a `uint64[]` buffer on SipHeap from <paramref name="oldLen"/> to <paramref name="newLen"/> and releases the old buffer.
    /// @param oldArr Existing source array.
    /// @param oldLen Number of elements to copy.
    /// @param newLen New element count.
    /// @returns Newly allocated SipHeap array.
    public func GrowU64Array(oldArr[]uint64, oldLen int32, newLen int32)[]uint64 {
        let next = [newLen]uint64{}
        var i int32 = 0
        while i < oldLen {
            next[i] = oldArr[i]
            i = i + 1
        }
        SipHeap.Release(oldArr)
        return next
    }

    /// Reads a validated path/ID string from the caller's session ring upper path slot (`+0x840..+0xFFF`).
    /// @param ringVaddr Mapped 4 KB session ring virtual base address.
    /// @param name0 Byte offset inside <paramref name="ringVaddr"/>.
    /// @param name1 Byte length to read.
    /// @param dst Destination byte array.
    /// @param maxLen Maximum byte capacity of <paramref name="dst"/>.
    /// @returns Exact bytes copied, or 0 on invalid range.
    public func ReadRingSlice(ringVaddr uint64, name0 uint64, name1 uint64, dst[]uint8, maxLen int32) int32 {
        if name0 < SipServiceProtocol.RingPathOffset ||
            name1 == 0UL ||
            name1 > uint64(maxLen) ||
            (name0 + name1) > 4096UL {
            return 0
        }
        var i int32 = 0
        while i < int32(name1) {
            dst[i] = SipAbi.ReadU8(ringVaddr + name0 + uint64(i))
            i = i + 1
        }
        return int32(name1)
    }

    /// Returns true when a mapped UTF-8 filename ends with ASCII `.grant`.
    /// @param addr Mapped virtual address of filename bytes.
    /// @param len Byte length of filename.
    /// @returns True when the suffix equals `.grant`.
    private func EndsWithGrantExt(addr uint64, len int32) bool {
        let ext = ".grant"
        if len <= ext.Length {
            return false
        }
        var i int32 = 0
        while i < ext.Length {
            if SipAbi.ReadU8(addr + uint64(len - ext.Length + i)) != uint8(ext[i]) {
                return false
            }
            i = i + 1
        }
        return true
    }

    /// Copies bytes from a flat pool into mapped virtual memory.
    /// @param dstAddr Mapped writable virtual address.
    /// @param pool Source byte pool array.
    /// @param poolOff Starting offset in <paramref name="pool"/>.
    /// @param len Byte count to write.
    private func WriteMemFromPool(dstAddr uint64, pool[]uint8, poolOff int32, len int32) void {
        var i int32 = 0
        while i < len {
            SipAbi.WriteU8(dstAddr + uint64(i), pool[poolOff + i])
            i = i + 1
        }
    }

    /// Copies bytes from a slice into a fixed-stride pool slot, zero-padding remainder.
    /// @param pool Destination pool array.
    /// @param poolOff Starting slot offset in <paramref name="pool"/>.
    /// @param src Source byte array.
    /// @param len Valid byte length to copy.
    /// @param stride Total slot width in bytes.
    private func CopyToPool(pool[]uint8, poolOff int32, src[]uint8, len int32, stride int32) void {
        var i int32 = 0
        while i < stride {
            pool[poolOff + i] = if i < len {
                src[i]
            } else {
                0U
            }
            i = i + 1
        }
    }

    /// Copies bytes from a slice offset into a pool slot.
    /// @param pool Destination pool array.
    /// @param poolOff Starting slot offset.
    /// @param src Source byte array.
    /// @param srcOff Starting offset in <paramref name="src"/>.
    /// @param len Byte length to copy.
    private func CopySliceToPool(pool[]uint8, poolOff int32, src[]uint8, srcOff int32, len int32) void {
        var i int32 = 0
        while i < len {
            pool[poolOff + i] = src[srcOff + i]
            i = i + 1
        }
    }

    /// Copies bytes from a pool slot into a destination byte array at <paramref name="dstOff"/>.
    /// @param dst Destination byte array.
    /// @param dstOff Starting offset in <paramref name="dst"/>.
    /// @param pool Source byte pool array.
    /// @param poolOff Starting offset in <paramref name="pool"/>.
    /// @param len Byte length to copy.
    private func CopyFromPool(dst[]uint8, dstOff int32, pool[]uint8, poolOff int32, len int32) void {
        var i int32 = 0
        while i < len {
            dst[dstOff + i] = pool[poolOff + i]
            i = i + 1
        }
    }

    /// Appends an ASCII literal into a bounded path buffer.
    /// @param dst Destination byte buffer.
    /// @param len Current length updated in place.
    /// @param maxLen Maximum byte capacity.
    /// @param lit ASCII literal string.
    private func AppendLiteral(dst[]uint8, ref len int32, maxLen int32, lit string) void {
        var i int32 = 0
        while i < lit.Length && len < maxLen {
            dst[len] = uint8(lit[i])
            len = len + 1
            i = i + 1
        }
    }

    /// Appends a byte slice into a bounded path buffer.
    /// @param dst Destination byte buffer.
    /// @param len Current length updated in place.
    /// @param maxLen Maximum byte capacity.
    /// @param src Source byte buffer.
    /// @param off Starting offset in <paramref name="src"/>.
    /// @param count Byte count to append.
    private func AppendSlice(dst[]uint8, ref len int32, maxLen int32, src[]uint8, off int32, count int32) void {
        var i int32 = 0
        while i < count && len < maxLen {
            dst[len] = src[off + i]
            len = len + 1
            i = i + 1
        }
    }

    /// Appends bytes from a flat pool into a bounded path buffer.
    /// @param dst Destination byte buffer.
    /// @param len Current length updated in place.
    /// @param maxLen Maximum byte capacity.
    /// @param pool Source byte pool.
    /// @param poolOff Starting offset in <paramref name="pool"/>.
    /// @param count Byte count to append.
    private func AppendPool(dst[]uint8, ref len int32, maxLen int32, pool[]uint8, poolOff int32, count int32) void {
        var i int32 = 0
        while i < count && len < maxLen {
            dst[len] = pool[poolOff + i]
            len = len + 1
            i = i + 1
        }
    }

    /// Writes a 16-bit unsigned integer in little-endian byte order into an array.
    /// @param dst Destination byte array.
    /// @param off Starting byte offset.
    /// @param v 16-bit unsigned value.
    private func WriteU16LeArr(dst[]uint8, off int32, v uint16) void {
        dst[off + 0] = uint8(v & 0xFFU)
        dst[off + 1] = uint8((v >> 8) & 0xFFU)
    }

    /// Reads a 16-bit unsigned integer in little-endian byte order from an array.
    /// @param src Source byte array.
    /// @param off Starting byte offset.
    /// @returns Decoded 16-bit unsigned value.
    private func ReadU16LeArr(src[]uint8, off int32) uint16 -> uint16(src[off + 0]) | (uint16(src[off + 1]) << 8)

    /// Writes a 32-bit unsigned integer in little-endian byte order into an array.
    /// @param dst Destination byte array.
    /// @param off Starting byte offset.
    /// @param v 32-bit unsigned value.
    private func WriteU32LeArr(dst[]uint8, off int32, v uint32) void {
        dst[off + 0] = uint8(v & 0xFFU)
        dst[off + 1] = uint8((v >> 8) & 0xFFU)
        dst[off + 2] = uint8((v >> 16) & 0xFFU)
        dst[off + 3] = uint8((v >> 24) & 0xFFU)
    }

    /// Reads a 32-bit unsigned integer in little-endian byte order from an array.
    /// @param src Source byte array.
    /// @param off Starting byte offset.
    /// @returns Decoded 32-bit unsigned value.
    private func ReadU32LeArr(src[]uint8, off int32) uint32 -> uint32(src[off + 0]) | (uint32(src[off + 1]) << 8) |
    (uint32(src[off + 2]) << 16) | (uint32(src[off + 3]) << 24)
}
