package Basalt.Sip.Supervisor

import Basalt.Sip.Common

/// Supervises the Ring-3 PCIe AHCI 1.3.1 SATA block driver (AHCI.EXE), handling controller discovery, client brokering, fault respawns, and shutdown.
public shared class AhciServiceHost {
    /// Relocated virtual base address for supervised AHCI.EXE.
    private const AhciRelocatedBase uint64 = 0x00000004C0000000UL

    /// Virtual base address for the 4 KB AHCI.EXE control session ring.
    private const AhciCtrlRingBase uint64 = 0x00000080200E0000UL

    /// Launch correlation tag for the active AHCI.EXE instance.
    public var AhciLaunchTag uint64 = 0UL

    /// Cumulative supervisor restart count for AHCI.EXE.
    public var AhciRestartCount uint32 = 0U

    /// Cumulative brokered block client session count accepted by AHCI.EXE.
    public var AhciSessions uint32 = 0U

    /// Non-zero when AHCI.EXE is online and healthy.
    public var AhciHealthy uint32 = 0U

    /// Non-zero when AHCI.EXE discovered an authorized BasaltFS SATA disk on an AHCI controller.
    public var AhciDiskReady uint32 = 0U

    /// Last startup diagnostic status word recorded by StartAhciStack.
    public var LastStartError uint64 = 0UL

    /// Non-zero when profile=hwcheck read-only lockout is active for AHCI.EXE.
    private var _readOnlyCompat uint32 = 0U

    /// Non-zero when AHCI.EXE discovered a read-only superfloppy FAT32 volume excluded from root auto-selection.
    private var _readOnlyFat32 uint32 = 0U

    /// Calibrated TSC frequency in Hz from BasaltBootInfo passed to AHCI.EXE for bounded hardware timeouts.
    private var _tscHz uint64 = 2000000000UL

    /// Supervisor fault channel endpoint shared with ServiceBus.
    private var _faultEp uint64 = 0UL

    /// Virtual base address of the ServiceBus tracked section-VMO table.
    private var _trackedHandlesBase uint64 = 0UL

    /// Staged read-only image VMO handle for AHCI.EXE.
    private var _ahciImgVmo uint64 = 0UL

    /// Exact byte length of AHCI.EXE.
    private var _ahciImgBytes uint64 = 0UL

    /// Root DeviceCap handle for the PCIe AHCI controller hosting the authorized SATA drive.
    private var _activeRootDevCap uint64 = 0UL

    /// Active PCI BAR index carrying the AHCI ABAR registers (5 standard, 0 fallback).
    private var _activeAbarIdx uint64 = 5UL

    /// Byte length of the active AHCI ABAR mapping.
    private var _activeAbarSize uint64 = 0UL

    /// Live task handle for AHCI.EXE.
    private var _ahciTask uint64 = 0UL

    /// Live thread handle for AHCI.EXE.
    private var _ahciThread uint64 = 0UL

    /// Supervisor control endpoint connected to AHCI.EXE slot 0.
    private var _ahciCtrlEp uint64 = 0UL

    /// Bootstrap channel backing ring VMO for AHCI.EXE.
    private var _ahciBootRingVmo uint64 = 0UL

    /// Supervisor-owned 4 KB control session ring VMO for AHCI.EXE.
    private var _ahciCtrlRingVmo uint64 = 0UL

    /// Tracked PE section VMO count for AHCI.EXE at +0x700.
    private var _ahciTrackedCount uint64 = 0UL

    /// Discovers PCIe AHCI 1.0+ controllers (class 0x010601) in BasaltBootInfo and starts AHCI.EXE on the first controller with an authorized SATA disk.
    /// @param bootInfoVaddr Mapped virtual base address of BasaltBootInfo v1.
    /// @param faultEp Supervisor fault channel endpoint handle.
    /// @param trackedHandlesBase Virtual base address of ServiceBus TrackedHandlesBase VMO.
    /// @returns True when an authorized SATA disk was discovered and AHCI.EXE is online serving BLK.AHCI.
    public func StartAhciStack(bootInfoVaddr uint64, faultEp uint64, trackedHandlesBase uint64) bool {
        _faultEp = faultEp
        _trackedHandlesBase = trackedHandlesBase
        AhciLaunchTag = 0UL
        AhciRestartCount = 0U
        AhciSessions = 0U
        AhciHealthy = 0U
        AhciDiskReady = 0U
        _readOnlyFat32 = 0U
        LastStartError = 0UL
        _activeRootDevCap = 0UL
        _activeAbarIdx = 5UL
        _activeAbarSize = 0UL
        _ahciImgVmo = 0UL
        _ahciImgBytes = 0UL

        let rawTsc = SipAbi.ReadU64(bootInfoVaddr + 0x10UL)
        _readOnlyCompat = uint32((SipAbi.ReadU8(bootInfoVaddr + 0x1FUL) >> 5) & 1U)
        _tscHz = if rawTsc >= 1000000UL {
            rawTsc
        } else {
            2000000000UL
        }

        if !SupervisorProgram.FindBootImage(
            bootInfoVaddr,
            SipServiceProtocol.ImageTagAhci,
            out _ahciImgVmo,
            out _ahciImgBytes
        ) {
            return false
        }

        let devCount = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x28UL))
        let devTableOff = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x2CUL))
        var i uint64 = 0UL
        while i < devCount {
            let entry = bootInfoVaddr + devTableOff + (i * 128UL)
            let devCap = SipAbi.ReadU64(entry + 0x00UL)
            let classRev = SipAbi.ReadU32(entry + 0x10UL)
            if devCap != 0UL && (classRev >> 8) == 0x010601U {
                let bar5Size = SipAbi.ReadU64(entry + 0x50UL)
                let bar0Size = SipAbi.ReadU64(entry + 0x28UL)
                var abarIdx uint64 = 0UL
                var abarSize uint64 = 0UL
                if bar5Size >= 0x1000UL {
                    abarIdx = 5UL
                    abarSize = bar5Size
                } else if bar0Size >= 0x1000UL {
                    abarIdx = 0UL
                    abarSize = bar0Size
                }
                if abarSize >= 0x1000UL {
                    _activeRootDevCap = devCap
                    _activeAbarIdx = abarIdx
                    _activeAbarSize = abarSize
                    if StartAhciService() {
                        return true
                    }
                    _activeRootDevCap = 0UL
                    _activeAbarIdx = 5UL
                    _activeAbarSize = 0UL
                }
            }
            i = i + 1UL
        }
        return false
    }

    /// Forwards a brokered block client session endpoint and ring VMO grant to AHCI.EXE ("BLK.AHCI").
    /// @param serverEp Server-side client channel endpoint handle.
    /// @param serverRingGrant Derived RW client session ring VMO grant.
    /// @param reqId Monotonic control-RPC correlation identifier.
    /// @param isAdmin True to authorize admin provisioning on the accepted session.
    /// @param callerCapMask Supervisor-stamped caller capability mask passed in `arg0`.
    /// @returns RpcOk when AHCI.EXE accepted the client session.
    public func AcceptAhciClient(
        serverEp uint64,
        serverRingGrant uint64,
        reqId uint64,
        isAdmin bool,
        callerCapMask uint64
    ) int32 {
        if AhciHealthy == 0U || (!isAdmin && AhciDiskReady == 0U && _readOnlyFat32 == 0U) || _ahciCtrlEp == 0UL {
            let _ = SipAbi.CapRevoke(serverEp, 0UL)
            let _ = SipAbi.CapRevoke(serverRingGrant, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }
        if !SipServiceProtocol.SendHandleBlocking(_ahciCtrlEp, serverEp) {
            let _ = SipAbi.CapRevoke(serverEp, 0UL)
            let _ = SipAbi.CapRevoke(serverRingGrant, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }
        if !SipServiceProtocol.SendHandleBlocking(_ahciCtrlEp, serverRingGrant) {
            let _ = SipAbi.CapRevoke(serverRingGrant, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let ctrlFlags = if isAdmin {
            SipServiceProtocol.CtrlFlagAdminProvision
        } else {
            0U
        }
        let st = SipServiceProtocol.CallSessionBlocking(
            _ahciCtrlEp,
            AhciCtrlRingBase,
            SipServiceProtocol.CtrlOpAcceptClient,
            ctrlFlags,
            reqId,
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
            AhciSessions = AhciSessions + 1U
        }
        return st
    }

    /// Respawns AHCI.EXE after a supervised fault notification on the active AHCI controller.
    /// @returns True when the replacement AHCI.EXE initialized cleanly.
    public func RespawnAhciDriver() bool {
        if _activeRootDevCap == 0UL || _ahciImgVmo == 0UL {
            return false
        }
        AhciHealthy = 0U
        TeardownAhciResources()
        AhciRestartCount = AhciRestartCount + 1U
        return StartAhciService()
    }

    /// Executes an interactive service lifecycle command (1=start, 2=stop, 3=restart) for AHCI.EXE.
    /// @param action Lifecycle verb selector (1=start, 2=stop, 3=restart).
    /// @returns RpcOk on success, or an explicit negative RPC error code.
    public func ControlAhciService(action uint64) int32 {
        if AhciDiskReady == 0U || _activeRootDevCap == 0UL || _ahciImgVmo == 0UL {
            return SipServiceProtocol.RpcErrNotFound
        }
        if action == 1UL {
            if AhciHealthy != 0U {
                return SipServiceProtocol.RpcOk
            }
            return if StartAhciService() {
                SipServiceProtocol.RpcOk
            } else {
                SipServiceProtocol.RpcErrIo
            }
        }
        if action == 2UL || action == 3UL {
            if _ahciTask != 0UL {
                if AhciHealthy != 0U && _ahciCtrlEp != 0UL {
                    var r0 uint64 = 0UL
                    var r1 uint64 = 0UL
                    var r2 uint64 = 0UL
                    var r3 uint64 = 0UL
                    let _ = SipServiceProtocol.CallSessionBlocking(
                        _ahciCtrlEp,
                        AhciCtrlRingBase,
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
                    if _ahciThread != 0UL {
                        var wIdx uint64 = 0UL
                        let _ = SipAbi.WaitSetWait(0UL, _ahciThread, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
                    }
                }
                TeardownAhciResources()
            }
            if action == 2UL {
                return SipServiceProtocol.RpcOk
            }
            AhciRestartCount = AhciRestartCount + 1U
            return if StartAhciService() {
                SipServiceProtocol.RpcOk
            } else {
                SipServiceProtocol.RpcErrIo
            }
        }
        return SipServiceProtocol.RpcErrInvalid
    }

    /// Cleanly shuts down resident AHCI.EXE and releases all handles, VMOs, and DeviceCap leases.
    public func ShutdownAhciStack() void {
        if _ahciTask != 0UL {
            if AhciHealthy != 0U && _ahciCtrlEp != 0UL {
                var r0 uint64 = 0UL
                var r1 uint64 = 0UL
                var r2 uint64 = 0UL
                var r3 uint64 = 0UL
                let _ = SipServiceProtocol.CallSessionBlocking(
                    _ahciCtrlEp,
                    AhciCtrlRingBase,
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
                if _ahciThread != 0UL {
                    var wIdx uint64 = 0UL
                    let _ = SipAbi.WaitSetWait(0UL, _ahciThread, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
                }
            }
            TeardownAhciResources()
        }
        AhciDiskReady = 0U
        _readOnlyFat32 = 0U
        _activeRootDevCap = 0UL
        _activeAbarIdx = 5UL
        _activeAbarSize = 0UL
    }

    /// Launches AHCI.EXE with a derived DeviceCap lease and control ring, then awaits ready or clean no-disk exit.
    /// @returns True when AHCI.EXE bound an authorized SATA disk and opened its control session ring.
    private func StartAhciService() bool {
        if _activeRootDevCap == 0UL || _ahciImgVmo == 0UL {
            LastStartError = 0xDEAD6310UL
            return false
        }
        var mapped uint64 = 0UL
        var ctrlGrant uint64 = 0UL
        var devLease uint64 = 0UL
        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        let devRights = rwGrant | SipAbi.RightsManage
        if SipAbi.VmoCreate(4096UL, out _ahciCtrlRingVmo) != 0L || SipAbi.VmoMap(
            0UL,
            _ahciCtrlRingVmo,
            AhciCtrlRingBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.VmoGrant(_ahciCtrlRingVmo, rwGrant, out ctrlGrant) != 0L || SipAbi.CapGrant(
            _activeRootDevCap,
            devRights,
            out devLease
        ) != 0L {
            if ctrlGrant != 0UL {
                let _ = SipAbi.CapRevoke(ctrlGrant, 1UL)
            }
            if devLease != 0UL {
                let _ = SipAbi.CapRevoke(devLease, 0UL)
            }
            LastStartError = 0xDEAD6311UL
            TeardownAhciResources()
            return false
        }

        SipAbi.MemZero(AhciCtrlRingBase, 4096UL)
        SipAbi.WriteU64(AhciCtrlRingBase + 0x08UL, _activeAbarIdx)
        SipAbi.WriteU64(AhciCtrlRingBase + 0x10UL, _activeAbarSize)
        SipAbi.WriteU64(AhciCtrlRingBase + 0x18UL, _tscHz)
        SipAbi.WriteU64(
            AhciCtrlRingBase + 0x20UL,
            if _readOnlyCompat != 0U {
                2UL
            } else {
                0UL
            }
        )
        SipAbi.MemoryFence()

        AhciLaunchTag = 0x3B070001UL + uint64(AhciRestartCount)
        if !Ring3PeChildLauncher.LaunchPeChildAtBase(
            _ahciImgVmo,
            _ahciImgBytes,
            0UL,
            _faultEp,
            AhciLaunchTag,
            AhciRelocatedBase,
            _trackedHandlesBase + 0x700UL,
            out _ahciTrackedCount,
            out _ahciTask,
            out _ahciThread,
            out _ahciCtrlEp,
            out _ahciBootRingVmo
        ) {
            let _ = SipAbi.CapRevoke(ctrlGrant, 1UL)
            let _ = SipAbi.CapRevoke(devLease, 0UL)
            LastStartError = 0xDEAD6312UL
            TeardownAhciResources()
            return false
        }

        if !SipServiceProtocol.SendHandleBlocking(_ahciCtrlEp, devLease) {
            let _ = SipAbi.CapRevoke(devLease, 0UL)
            let _ = SipAbi.CapRevoke(ctrlGrant, 1UL)
            LastStartError = 0xDEAD6313UL
            TeardownAhciResources()
            return false
        }
        if !SipServiceProtocol.SendHandleBlocking(_ahciCtrlEp, ctrlGrant) {
            let _ = SipAbi.CapRevoke(ctrlGrant, 1UL)
            LastStartError = 0xDEAD6313UL
            TeardownAhciResources()
            return false
        }

        var wIdx uint64 = 0UL
        let _ = SipAbi.WaitSetWait(0UL, _ahciCtrlEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
        SipAbi.MemoryFence()
        let magic = SipAbi.ReadU64(AhciCtrlRingBase + 0x00UL)
        let stWord = SipAbi.ReadU64(AhciCtrlRingBase + 0x20UL)
        if magic == SipServiceProtocol.SessionRingMagic && stWord == 1UL {
            let visBlocks = SipAbi.ReadU64(AhciCtrlRingBase + 0x28UL)
            let isRoFat = SipAbi.ReadU64(AhciCtrlRingBase + 0x40UL)
            _readOnlyFat32 = if visBlocks > 0UL && isRoFat != 0UL {
                1U
            } else {
                0U
            }
            AhciDiskReady = if visBlocks > 0UL && isRoFat == 0UL {
                1U
            } else {
                0U
            }
            AhciHealthy = 1U
            return true
        }

        if _ahciThread != 0UL {
            let _ = SipAbi.WaitSetWait(0UL, _ahciThread, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
        }
        LastStartError = if stWord != 0UL {
            stWord
        } else {
            0xDEAD6314UL
        }
        TeardownAhciResources()
        return false
    }

    /// Revokes the active AHCI DeviceCap derived lease and reclaims all AHCI.EXE task, thread, channel, and tracked section VMO handles.
    private func TeardownAhciResources() void {
        AhciHealthy = 0U
        if _activeRootDevCap != 0UL {
            let _ = SipAbi.CapRevoke(_activeRootDevCap, 0UL)
        }
        if _ahciThread != 0UL {
            let _ = SipAbi.CapRevoke(_ahciThread, 0UL)
            _ahciThread = 0UL
        }
        if _ahciTask != 0UL {
            let _ = SipAbi.CapRevoke(_ahciTask, 0UL)
            _ahciTask = 0UL
        }
        if _ahciCtrlEp != 0UL {
            let _ = SipAbi.CapRevoke(_ahciCtrlEp, 0UL)
            _ahciCtrlEp = 0UL
        }
        if _ahciBootRingVmo != 0UL {
            let _ = SipAbi.CapRevoke(_ahciBootRingVmo, 1UL)
            _ahciBootRingVmo = 0UL
        }
        if _ahciCtrlRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _ahciCtrlRingVmo, AhciCtrlRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_ahciCtrlRingVmo, 1UL)
            _ahciCtrlRingVmo = 0UL
        }
        if _ahciTrackedCount > 0UL {
            Ring3PeChildLauncher.CleanupTrackedVmos(_trackedHandlesBase + 0x700UL, _ahciTrackedCount)
            _ahciTrackedCount = 0UL
        }
    }
}
