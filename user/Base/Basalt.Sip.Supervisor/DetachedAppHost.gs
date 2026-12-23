package Basalt.Sip.Supervisor

import Basalt.Sip.Common

/// Supervises dynamically scaled concurrent detached Ring-3 `KindApp` launches for the graphical desktop shell without blocking Supervisor or sharing foreground scratch VMOs.
public shared class DetachedAppHost {
    /// Initial slot capacity for concurrent detached `KindApp` tables before dynamic SipHeap growth.
    public const InitialDetachedAppCap int32 = 16

    /// Maximum concurrently running detached `KindApp` slots after dynamic SipHeap growth.
    public const MaxScaledDetachedApps int32 = 256

    /// Virtual base address for per-slot 4 KB filtered `SUP.DIR` rings (`256 * 4096` = 1 MB).
    private const DetachedAppDirRingBase uint64 = 0x0000008024400000UL

    /// Virtual base address for per-slot 8 KB child stdio VMOs (`256 * 8192` = 2 MB).
    private const DetachedAppStdioBase uint64 = 0x0000008024500000UL

    /// Virtual base address for per-slot 4 KB tracked PE section-VMO handle tables (`256 * 4096` = 1 MB).
    private const DetachedAppTrackedBase uint64 = 0x0000008024700000UL

    /// High-order Event Port key prefix identifying detached app `SUP.DIR` endpoints.
    private const DetachedDirPortKeyBase uint64 = 0x0003_0000_0000_0000UL

    /// High-order Event Port key prefix identifying detached app primary thread handles.
    private const DetachedThreadPortKeyBase uint64 = 0x0004_0000_0000_0000UL

    /// Default hierarchical 4 KB physical frame quota per detached `KindApp` task (32 MB).
    private const AppMaxFrames uint64 = 8192UL

    /// Default hierarchical live capability handle quota per detached `KindApp` task.
    private const AppMaxHandles uint64 = 256UL

    /// Default hierarchical live thread quota per detached `KindApp` task.
    private const AppMaxThreads uint64 = 16UL

    /// Current allocated slot capacity across all detached `KindApp` tables (grows on SipHeap up to <see cref="MaxScaledDetachedApps"/>).
    private var _cap int32 = 16

    /// Supervisor Event Port endpoint handle used to watch detached app endpoints and thread exits in O(1).
    private var _eventPortEp uint64 = 0UL

    /// Reusable 64-byte package identifier staging buffer.
    private var _idTmp[]uint8 = [64]uint8{}

    /// Per-slot active flag (0 or 1).
    private var _active[]uint32 = [16]uint32{}

    /// Per-slot installed package index in <see cref="PackageServiceHost"/>.
    private var _pkgSlot[]int32 = [16]int32{}

    /// Per-slot granted capability bitmask enforced on `SUP.DIR`.
    private var _caps[]uint32 = [16]uint32{}

    /// Per-slot Supervisor launch correlation tag.
    private var _launchTag[]uint64 = [16]uint64{}

    /// Per-slot child task capability handle.
    private var _taskCap[]uint64 = [16]uint64{}

    /// Per-slot child primary thread capability handle.
    private var _threadCap[]uint64 = [16]uint64{}

    /// Per-slot bootstrap channel endpoint handle.
    private var _supBootEp[]uint64 = [16]uint64{}

    /// Per-slot bootstrap channel ring VMO handle.
    private var _bootRingVmo[]uint64 = [16]uint64{}

    /// Per-slot tracked PE section-VMO table handle.
    private var _trackedVmo[]uint64 = [16]uint64{}

    /// Per-slot count of tracked PE section-VMO handles.
    private var _trackedCount[]uint64 = [16]uint64{}

    /// Per-slot filtered `SUP.DIR` ring VMO handle.
    private var _dirRingVmo[]uint64 = [16]uint64{}

    /// Per-slot Supervisor-side filtered `SUP.DIR` endpoint handle.
    private var _supDirEp[]uint64 = [16]uint64{}

    /// Per-slot child 8 KB stdio VMO handle.
    private var _stdioVmo[]uint64 = [16]uint64{}

    /// Per-slot root scoped `/apps/<id>` FS ring VMO handle (0 when `storage.app` is not granted).
    private var _scopedAppRingVmo[]uint64 = [16]uint64{}

    /// Registers Supervisor's Event Port endpoint and binds all active detached app handles.
    /// @param portEp Supervisor Event Port endpoint handle, or 0 during teardown.
    public func SetEventPort(portEp uint64) void {
        _eventPortEp = portEp
        if portEp == 0UL {
            return
        }
        var s int32 = 0
        while s < _cap {
            if _active[s] != 0U {
                if _supDirEp[s] != 0UL {
                    let _ = SipAbi.PortBind(portEp, _supDirEp[s], 0UL, DetachedDirPortKeyBase | uint64(s))
                }
                if _threadCap[s] != 0UL {
                    let _ = SipAbi.PortBind(portEp, _threadCap[s], 0UL, DetachedThreadPortKeyBase | uint64(s))
                }
            }
            s = s + 1
        }
    }

    /// Launches an installed native `KindApp` package detached and returns its launch correlation tag immediately.
    /// @param callerDirRingVaddr Calling shell's `SUP.DIR` session ring virtual base address.
    /// @param name0 Byte offset of package ID inside <paramref name="callerDirRingVaddr"/>.
    /// @param name1 Byte length of package ID.
    /// @param outLaunchTag Receives the unique launch correlation tag on success.
    /// @returns RpcOk on success, or an explicit negative RPC error code.
    public func LaunchDetachedApp(
        callerDirRingVaddr uint64,
        name0 uint64,
        name1 uint64,
        out outLaunchTag uint64
    ) int32 {
        outLaunchTag = 0UL
        let idLen = PackageServiceHost.ReadRingSlice(callerDirRingVaddr, name0, name1, _idTmp, 48)
        if idLen < 3 {
            return SipServiceProtocol.RpcErrInvalid
        }
        var pkgSlot int32 = -1
        var pkgCaps uint32 = 0U
        let resolveSt = PackageServiceHost.ResolveInstalledKindApp(_idTmp, idLen, out pkgSlot, out pkgCaps)
        if resolveSt != SipServiceProtocol.RpcOk {
            return resolveSt
        }
        var slot int32 = -1
        var i int32 = 0
        while i < _cap {
            if _active[i] == 0U {
                slot = i
                break
            }
            i = i + 1
        }
        if slot < 0 {
            let oldCap = _cap
            if !GrowDetachedAppTable() {
                return SipServiceProtocol.RpcErrNoSpace
            }
            slot = oldCap
        }

        var exeRoVmo uint64 = 0UL
        var readBytes uint64 = 0UL
        let loadSt = PackageServiceHost.LoadInstalledAppExecutable(pkgSlot, out exeRoVmo, out readBytes)
        if loadSt != SipServiceProtocol.RpcOk {
            return loadSt
        }

        let dirRingAddr = DetachedAppDirRingBase + (uint64(slot) * 4096UL)
        let stdioAddr = DetachedAppStdioBase + (uint64(slot) * KindAppStdio.StdioVmoBytes)
        let trackedAddr = DetachedAppTrackedBase + (uint64(slot) * 4096UL)
        let ringRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer

        var mapped uint64 = 0UL
        var stdioVmo uint64 = 0UL
        var childStdioGrant uint64 = 0UL
        var dirRingVmo uint64 = 0UL
        var supDirEp uint64 = 0UL
        var childDirEp uint64 = 0UL
        var dirRingGrant uint64 = 0UL
        var trackedVmo uint64 = 0UL

        var ok = SipAbi.VmoCreate(KindAppStdio.StdioVmoBytes, out stdioVmo) == 0L
        if ok {
            ok = SipAbi.VmoMap(
                0UL,
                stdioVmo,
                stdioAddr,
                0UL,
                KindAppStdio.StdioVmoBytes,
                SipAbi.ProtReadWrite,
                out mapped
            ) == 0L
        }
        if ok {
            ok = SipAbi.VmoGrant(stdioVmo, ringRights, out childStdioGrant) == 0L
        }
        if ok {
            ok = SipAbi.VmoCreate(4096UL, out dirRingVmo) == 0L
        }
        if ok {
            ok = SipAbi.VmoMap(0UL, dirRingVmo, dirRingAddr, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) == 0L
        }
        if ok {
            ok = SipAbi.ChannelCreate(dirRingVmo, 16UL, out supDirEp, out childDirEp) == 0L
        }
        if ok {
            ok = SipAbi.VmoGrant(dirRingVmo, ringRights, out dirRingGrant) == 0L
        }
        if ok {
            ok = SipAbi.VmoCreate(4096UL, out trackedVmo) == 0L
        }
        if ok {
            ok = SipAbi.VmoMap(0UL, trackedVmo, trackedAddr, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) == 0L
        }
        if !ok {
            let _ = SipAbi.CapRevoke(exeRoVmo, 1UL)
            ReleaseResources(
                dirRingAddr,
                stdioAddr,
                trackedAddr,
                0UL,
                0UL,
                0UL,
                0UL,
                trackedVmo,
                0UL,
                dirRingVmo,
                supDirEp,
                childDirEp,
                dirRingGrant,
                stdioVmo,
                childStdioGrant,
                0UL,
                0UL,
                0UL
            )
            return SipServiceProtocol.RpcErrNoSpace
        }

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
        SipAbi.MemZero(stdioAddr, KindAppStdio.StdioVmoBytes)
        SipAbi.WriteU64(stdioAddr + 0x00UL, KindAppStdio.AppStdioMagic)
        SipAbi.WriteU64(stdioAddr + KindAppStdio.OffGrantedCaps, uint64(pkgCaps))
        SipAbi.WriteU64(stdioAddr + KindAppStdio.OffTscHz, tscHz)
        SipAbi.WriteU64(stdioAddr + KindAppStdio.OffBootUtcSec, UtcWallClock.NowUnixSeconds())
        SipAbi.WriteU64(stdioAddr + KindAppStdio.OffBootUtcTsc, SipAbi.ReadTsc())
        SipAbi.WriteU64(stdioAddr + KindAppStdio.OffUtcFlags, uint64(UtcWallClock.SourceFlags))
        HardwareCsprng.CopyPlatformExt(ServiceBus.GetPlatformExtVaddr(), stdioAddr + KindAppStdio.OffPlatformExt)
        SipAbi.MemoryFence()
        SipServiceProtocol.InitSessionRing(dirRingAddr, 1U)
        SipAbi.MemZero(trackedAddr, 4096UL)

        var scopedAppEp uint64 = 0UL
        var scopedAppRingVmo uint64 = 0UL
        var scopedAppRingGrant uint64 = 0UL
        let grantStorage = (pkgCaps & BpkgProtocol.CapStorageApp) != 0U
        if grantStorage {
            if !PackageServiceHost.MintScopedAppFsSession(
                pkgSlot,
                out scopedAppEp,
                out scopedAppRingVmo,
                out scopedAppRingGrant
            ) {
                let _ = SipAbi.CapRevoke(exeRoVmo, 1UL)
                ReleaseResources(
                    dirRingAddr,
                    stdioAddr,
                    trackedAddr,
                    0UL,
                    0UL,
                    0UL,
                    0UL,
                    trackedVmo,
                    0UL,
                    dirRingVmo,
                    supDirEp,
                    childDirEp,
                    dirRingGrant,
                    stdioVmo,
                    childStdioGrant,
                    0UL,
                    0UL,
                    0UL
                )
                return SipServiceProtocol.RpcErrIo
            }
        }

        let launchTag = 0x3B700000UL + PackageServiceHost.NextLaunchSeq()
        var trackedCount uint64 = 0UL
        var taskCap uint64 = 0UL
        var threadCap uint64 = 0UL
        var supBootEp uint64 = 0UL
        var bootRingVmo uint64 = 0UL
        let launched = Ring3PeChildLauncher.LaunchPeChildWithQuota(
            exeRoVmo,
            readBytes,
            0UL,
            PackageServiceHost.GetFaultEp(),
            launchTag,
            0UL,
            AppMaxFrames,
            AppMaxHandles,
            AppMaxThreads,
            trackedAddr,
            out trackedCount,
            out taskCap,
            out threadCap,
            out supBootEp,
            out bootRingVmo
        )
        let _ = SipAbi.CapRevoke(exeRoVmo, 1UL)
        if !launched {
            ReleaseResources(
                dirRingAddr,
                stdioAddr,
                trackedAddr,
                0UL,
                0UL,
                0UL,
                0UL,
                trackedVmo,
                0UL,
                dirRingVmo,
                supDirEp,
                childDirEp,
                dirRingGrant,
                stdioVmo,
                childStdioGrant,
                scopedAppEp,
                scopedAppRingVmo,
                scopedAppRingGrant
            )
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
            ReleaseResources(
                dirRingAddr,
                stdioAddr,
                trackedAddr,
                taskCap,
                threadCap,
                supBootEp,
                bootRingVmo,
                trackedVmo,
                trackedCount,
                dirRingVmo,
                supDirEp,
                childDirEp,
                dirRingGrant,
                stdioVmo,
                childStdioGrant,
                scopedAppEp,
                scopedAppRingVmo,
                scopedAppRingGrant
            )
            return SipServiceProtocol.RpcErrPeerClosed
        }

        _active[slot] = 1U
        _pkgSlot[slot] = pkgSlot
        _caps[slot] = pkgCaps
        _launchTag[slot] = launchTag
        _taskCap[slot] = taskCap
        _threadCap[slot] = threadCap
        _supBootEp[slot] = supBootEp
        _bootRingVmo[slot] = bootRingVmo
        _trackedVmo[slot] = trackedVmo
        _trackedCount[slot] = trackedCount
        _dirRingVmo[slot] = dirRingVmo
        _supDirEp[slot] = supDirEp
        _stdioVmo[slot] = stdioVmo
        _scopedAppRingVmo[slot] = scopedAppRingVmo

        if _eventPortEp != 0UL {
            let _ = SipAbi.PortBind(_eventPortEp, supDirEp, 0UL, DetachedDirPortKeyBase | uint64(slot))
            let _ = SipAbi.PortBind(_eventPortEp, threadCap, 0UL, DetachedThreadPortKeyBase | uint64(slot))
        }
        outLaunchTag = launchTag
        return SipServiceProtocol.RpcOk
    }

    /// Drains filtered `SUP.DIR` requests from all active detached apps and reaps any exited, faulted, or disconnected slots.
    /// @returns True when at least one request was drained or one app slot was reaped.
    public func PollAndReap() bool {
        var didWork = false
        var s int32 = 0
        while s < _cap {
            if _active[s] != 0U {
                let dirRingAddr = DetachedAppDirRingBase + (uint64(s) * 4096UL)
                if _supDirEp[s] != 0UL {
                    if PackageServiceHost.DrainAppDirectoryEndpoint(_pkgSlot[s], _supDirEp[s], dirRingAddr, _caps[s]) {
                        didWork = true
                    }
                }
                var shouldReap = false
                var faultKind uint64 = 0UL
                var faultAddr uint64 = 0UL
                if ServiceBus.TryConsumeFaultForTag(_launchTag[s], out faultKind, out faultAddr) {
                    shouldReap = true
                }
                if !shouldReap && _threadCap[s] != 0UL {
                    var thIdx uint64 = 0UL
                    if SipAbi.WaitSetWait(0UL, _threadCap[s], 1UL, SipAbi.WaitAny, 0UL, out thIdx) == 0L {
                        shouldReap = true
                    }
                }
                if !shouldReap && _supDirEp[s] != 0UL && SipAbi.FastChannelPoll(_supDirEp[s]) == -10L {
                    shouldReap = true
                }
                if shouldReap {
                    ReapSlot(s)
                    didWork = true
                }
            }
            s = s + 1
        }
        return didWork
    }

    /// Appends active detached app `SUP.DIR` and thread handles into <paramref name="waitSetBase"/>.
    /// @param waitSetBase Mapped virtual base address of ServiceBus's WaitSet handle array.
    /// @param startCount Current count of wait handles in <paramref name="waitSetBase"/>.
    /// @returns Updated handle count.
    public func AppendWaitHandles(waitSetBase uint64, startCount uint64) uint64 {
        var count = startCount
        var s int32 = 0
        while s < _cap {
            if _active[s] != 0U {
                if _supDirEp[s] != 0UL && count < 120UL {
                    SipAbi.WriteU64(waitSetBase + (count * 8UL), _supDirEp[s])
                    count = count + 1UL
                }
                if _threadCap[s] != 0UL && count < 120UL {
                    SipAbi.WriteU64(waitSetBase + (count * 8UL), _threadCap[s])
                    count = count + 1UL
                }
            }
            s = s + 1
        }
        return count
    }

    /// Reaps every running detached `KindApp` slot during Supervisor shutdown.
    public func ShutdownAll() void {
        var s int32 = 0
        while s < _cap {
            if _active[s] != 0U {
                ReapSlot(s)
            }
            s = s + 1
        }
    }

    /// Doubles the SipHeap-backed detached `KindApp` slot tables up to <see cref="MaxScaledDetachedApps"/>, copying live entries and releasing old arrays.
    /// @returns True when table capacity increased.
    private func GrowDetachedAppTable() bool {
        if _cap >= MaxScaledDetachedApps {
            return false
        }
        let oldCap = _cap
        let newCap = if (oldCap * 2) > MaxScaledDetachedApps {
            MaxScaledDetachedApps
        } else {
            oldCap * 2
        }
        _active = PackageServiceHost.GrowU32Array(_active, oldCap, newCap)
        _pkgSlot = PackageServiceHost.GrowI32Array(_pkgSlot, oldCap, newCap)
        _caps = PackageServiceHost.GrowU32Array(_caps, oldCap, newCap)
        _launchTag = PackageServiceHost.GrowU64Array(_launchTag, oldCap, newCap)
        _taskCap = PackageServiceHost.GrowU64Array(_taskCap, oldCap, newCap)
        _threadCap = PackageServiceHost.GrowU64Array(_threadCap, oldCap, newCap)
        _supBootEp = PackageServiceHost.GrowU64Array(_supBootEp, oldCap, newCap)
        _bootRingVmo = PackageServiceHost.GrowU64Array(_bootRingVmo, oldCap, newCap)
        _trackedVmo = PackageServiceHost.GrowU64Array(_trackedVmo, oldCap, newCap)
        _trackedCount = PackageServiceHost.GrowU64Array(_trackedCount, oldCap, newCap)
        _dirRingVmo = PackageServiceHost.GrowU64Array(_dirRingVmo, oldCap, newCap)
        _supDirEp = PackageServiceHost.GrowU64Array(_supDirEp, oldCap, newCap)
        _stdioVmo = PackageServiceHost.GrowU64Array(_stdioVmo, oldCap, newCap)
        _scopedAppRingVmo = PackageServiceHost.GrowU64Array(_scopedAppRingVmo, oldCap, newCap)
        var j = oldCap
        while j < newCap {
            _pkgSlot[j] = -1
            j = j + 1
        }
        _cap = newCap
        return true
    }

    /// Unbinds and releases every resource held by detached app slot <paramref name="slot"/>.
    /// @param slot Zero-based detached app slot index.
    private func ReapSlot(slot int32) void {
        if _eventPortEp != 0UL {
            if _supDirEp[slot] != 0UL {
                let _ = SipAbi.PortUnbind(_eventPortEp, _supDirEp[slot])
            }
            if _threadCap[slot] != 0UL {
                let _ = SipAbi.PortUnbind(_eventPortEp, _threadCap[slot])
            }
        }
        let dirRingAddr = DetachedAppDirRingBase + (uint64(slot) * 4096UL)
        let stdioAddr = DetachedAppStdioBase + (uint64(slot) * KindAppStdio.StdioVmoBytes)
        let trackedAddr = DetachedAppTrackedBase + (uint64(slot) * 4096UL)
        ReleaseResources(
            dirRingAddr,
            stdioAddr,
            trackedAddr,
            _taskCap[slot],
            _threadCap[slot],
            _supBootEp[slot],
            _bootRingVmo[slot],
            _trackedVmo[slot],
            _trackedCount[slot],
            _dirRingVmo[slot],
            _supDirEp[slot],
            0UL,
            0UL,
            _stdioVmo[slot],
            0UL,
            0UL,
            _scopedAppRingVmo[slot],
            0UL
        )
        _active[slot] = 0U
        _pkgSlot[slot] = -1
        _caps[slot] = 0U
        _launchTag[slot] = 0UL
        _taskCap[slot] = 0UL
        _threadCap[slot] = 0UL
        _supBootEp[slot] = 0UL
        _bootRingVmo[slot] = 0UL
        _trackedVmo[slot] = 0UL
        _trackedCount[slot] = 0UL
        _dirRingVmo[slot] = 0UL
        _supDirEp[slot] = 0UL
        _stdioVmo[slot] = 0UL
        _scopedAppRingVmo[slot] = 0UL
    }

    /// Unmaps and revokes every handle passed for one detached app launch or teardown.
    /// @param dirRingAddr Mapped virtual base of the slot's 4 KB `SUP.DIR` ring.
    /// @param stdioAddr Mapped virtual base of the slot's 8 KB stdio VMO.
    /// @param trackedAddr Mapped virtual base of the slot's 4 KB tracked PE section table.
    /// @param taskCap Child task capability handle, or 0.
    /// @param threadCap Child thread capability handle, or 0.
    /// @param supBootEp Bootstrap channel endpoint handle, or 0.
    /// @param bootRingVmo Bootstrap channel ring VMO handle, or 0.
    /// @param trackedVmo Tracked PE section-VMO table handle, or 0.
    /// @param trackedCount Number of tracked PE section-VMO handles.
    /// @param dirRingVmo Filtered `SUP.DIR` ring VMO handle, or 0.
    /// @param supDirEp Supervisor filtered `SUP.DIR` endpoint handle, or 0.
    /// @param childDirEp Unsent child `SUP.DIR` endpoint handle, or 0.
    /// @param dirRingGrant Unsent child `SUP.DIR` ring grant, or 0.
    /// @param stdioVmo Child 8 KB stdio VMO handle, or 0.
    /// @param childStdioGrant Unsent child stdio grant, or 0.
    /// @param scopedAppEp Unsent scoped app FS endpoint handle, or 0.
    /// @param scopedAppRingVmo Root scoped app FS ring VMO handle, or 0.
    /// @param scopedAppRingGrant Unsent scoped app FS ring grant, or 0.
    private func ReleaseResources(
        dirRingAddr uint64,
        stdioAddr uint64,
        trackedAddr uint64,
        taskCap uint64,
        threadCap uint64,
        supBootEp uint64,
        bootRingVmo uint64,
        trackedVmo uint64,
        trackedCount uint64,
        dirRingVmo uint64,
        supDirEp uint64,
        childDirEp uint64,
        dirRingGrant uint64,
        stdioVmo uint64,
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
            Ring3PeChildLauncher.CleanupTrackedVmos(trackedAddr, trackedCount)
        }
        if trackedVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, trackedVmo, trackedAddr, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(trackedVmo, 1UL)
        }
        if childStdioGrant != 0UL {
            let _ = SipAbi.CapRevoke(childStdioGrant, 1UL)
        }
        if stdioVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, stdioVmo, stdioAddr, 0UL, KindAppStdio.StdioVmoBytes)
            let _ = SipAbi.CapRevoke(stdioVmo, 1UL)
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
            let _ = SipAbi.VmoUnmap(0UL, dirRingVmo, dirRingAddr, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(dirRingVmo, 1UL)
        }
    }
}
