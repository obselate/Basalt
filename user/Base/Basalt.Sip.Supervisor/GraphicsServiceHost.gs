package Basalt.Sip.Supervisor

import Basalt.Sip.Common

/// Supervises the Ring-3 GPU driver capsule (GPUDRV.EXE) and G# desktop compositor (COMP.EXE), handling brokering, fault respawns, and shutdown.
public shared class GraphicsServiceHost {
    /// Relocated virtual base address for supervised GPUDRV.EXE.
    private const GpuRelocatedBase uint64 = 0x00000003C0000000UL

    /// Relocated virtual base address for supervised COMP.EXE.
    private const CompRelocatedBase uint64 = 0x0000000400000000UL

    /// Virtual base address for the 4 KB GPUDRV.EXE control session ring.
    private const GpuCtrlRingBase uint64 = 0x0000008020090000UL

    /// Virtual base address for the 4 KB COMP.EXE control session ring.
    private const CompCtrlRingBase uint64 = 0x00000080200A0000UL

    /// Virtual base address for the 4 KB COMP.EXE SUP.DIR directory ring.
    public const CompDirRingBase uint64 = 0x00000080200B0000UL

    /// Virtual base address for the 4 KB GPUDRV.EXE SUP.DIR directory ring.
    public const GpuDirRingBase uint64 = 0x00000080200B8000UL

    /// Supervisor-side directory endpoint serving COMP.EXE.
    public var CompDirSupEp uint64 = 0UL

    /// Supervisor-side directory endpoint serving GPUDRV.EXE.
    public var GpuDirSupEp uint64 = 0UL

    /// Launch correlation tag for the active GPUDRV.EXE instance.
    public var GpuLaunchTag uint64 = 0UL

    /// Launch correlation tag for the active COMP.EXE instance.
    public var CompLaunchTag uint64 = 0UL

    /// Cumulative supervisor restart count for GPUDRV.EXE.
    public var GpuRestartCount uint32 = 0U

    /// Cumulative supervisor restart count for COMP.EXE.
    public var CompRestartCount uint32 = 0U

    /// Cumulative brokered session count accepted by GPUDRV.EXE.
    public var GpuSessions uint32 = 0U

    /// Cumulative brokered session count accepted by COMP.EXE.
    public var CompSessions uint32 = 0U

    /// Non-zero when GPUDRV.EXE is online and healthy.
    public var GpuHealthy uint32 = 0U

    /// Non-zero when COMP.EXE is online and healthy.
    public var CompHealthy uint32 = 0U

    /// Root GOP framebuffer VMO handle from BasaltBootInfo, or 0 if unavailable.
    public var GopVmoHandle uint64 = 0UL

    /// Page-rounded byte length of the UEFI GOP framebuffer VMO.
    public var GopByteLen uint64 = 0UL

    /// Visible GOP horizontal resolution in pixels.
    public var GopWidth uint32 = 0U

    /// Visible GOP vertical resolution in pixels.
    public var GopHeight uint32 = 0U

    /// GOP scanline stride in 32-bit pixels.
    public var GopStride uint32 = 0U

    /// UEFI GOP pixel format (0=RGBX, 1=BGRX).
    public var GopFormat uint32 = 0U

    /// First root PCIe Class 0x03 DeviceCap currently leased to GPUDRV.EXE, or 0.
    private var _gpuLeasedCap0 uint64 = 0UL

    /// Second root PCIe Class 0x03 DeviceCap currently leased to GPUDRV.EXE, or 0.
    private var _gpuLeasedCap1 uint64 = 0UL

    /// Staged read-only image VMO handle for GPUDRV.EXE.
    private var _gpuImgVmo uint64 = 0UL

    /// Exact byte length of GPUDRV.EXE.
    private var _gpuImgBytes uint64 = 0UL

    /// Staged read-only image VMO handle for COMP.EXE.
    private var _compImgVmo uint64 = 0UL

    /// Exact byte length of COMP.EXE.
    private var _compImgBytes uint64 = 0UL

    /// Non-zero when COMP.EXE is configured for full-resolution interactive desktop mode.
    private var _interactiveMode uint32 = 0U

    /// Supervisor fault channel endpoint shared with ServiceBus.
    private var _faultEp uint64 = 0UL

    /// Virtual base address of the ServiceBus tracked section-VMO table.
    private var _trackedHandlesBase uint64 = 0UL

    /// Live task handle for GPUDRV.EXE.
    private var _gpuTask uint64 = 0UL

    /// Live thread handle for GPUDRV.EXE.
    private var _gpuThread uint64 = 0UL

    /// Supervisor control endpoint connected to GPUDRV.EXE slot 0.
    private var _gpuCtrlEp uint64 = 0UL

    /// Bootstrap channel backing ring VMO for GPUDRV.EXE.
    private var _gpuBootRingVmo uint64 = 0UL

    /// Supervisor-owned 4 KB control session ring VMO for GPUDRV.EXE.
    private var _gpuCtrlRingVmo uint64 = 0UL

    /// Supervisor-owned 4 KB directory ring VMO serving GPUDRV.EXE.
    private var _gpuDirRingVmo uint64 = 0UL

    /// Count of tracked PE section VMOs for GPUDRV.EXE at +0x300.
    private var _gpuTrackedCount uint64 = 0UL

    /// Live task handle for COMP.EXE.
    private var _compTask uint64 = 0UL

    /// Live thread handle for COMP.EXE.
    private var _compThread uint64 = 0UL

    /// Supervisor control endpoint connected to COMP.EXE slot 0.
    private var _compCtrlEp uint64 = 0UL

    /// Bootstrap channel backing ring VMO for COMP.EXE.
    private var _compBootRingVmo uint64 = 0UL

    /// Supervisor-owned 4 KB control session ring VMO for COMP.EXE.
    private var _compCtrlRingVmo uint64 = 0UL

    /// Supervisor-owned 4 KB directory ring VMO serving COMP.EXE.
    private var _compDirRingVmo uint64 = 0UL

    /// Count of tracked PE section VMOs for COMP.EXE at +0x400.
    private var _compTrackedCount uint64 = 0UL

    /// Last startup failure diagnostic code recorded by StartGraphicsStack.
    public var LastStartError uint64 = 0UL

    /// Discovers virtio-gpu-pci and GOP handoff metadata, then boots GPUDRV.EXE and COMP.EXE.
    /// @param bootInfoVaddr Mapped virtual base address of BasaltBootInfo v1.
    /// @param faultEp Supervisor fault channel endpoint handle.
    /// @param trackedHandlesBase Virtual base address of ServiceBus TrackedHandlesBase VMO.
    /// @param interactiveMode True to start COMP.EXE in full native GOP interactive desktop mode.
    /// @returns True when both GPUDRV.EXE and COMP.EXE initialized and opened their control rings.
    public func StartGraphicsStack(
        bootInfoVaddr uint64,
        faultEp uint64,
        trackedHandlesBase uint64,
        interactiveMode bool
    ) bool {
        _faultEp = faultEp
        _trackedHandlesBase = trackedHandlesBase
        _interactiveMode = if interactiveMode {
            1U
        } else {
            0U
        }
        GpuRestartCount = 0U
        CompRestartCount = 0U
        GpuSessions = 0U
        CompSessions = 0U
        GpuHealthy = 0U
        CompHealthy = 0U
        _gpuLeasedCap0 = 0UL
        _gpuLeasedCap1 = 0UL
        LastStartError = 0UL

        GopVmoHandle = SipAbi.ReadU64(bootInfoVaddr + 0x50UL)
        GopByteLen = SipAbi.ReadU64(bootInfoVaddr + 0x60UL)
        GopWidth = SipAbi.ReadU32(bootInfoVaddr + 0x68UL)
        GopHeight = SipAbi.ReadU32(bootInfoVaddr + 0x6CUL)
        GopStride = SipAbi.ReadU32(bootInfoVaddr + 0x70UL)
        GopFormat = SipAbi.ReadU32(bootInfoVaddr + 0x74UL)

        var imgsOk bool = SupervisorProgram.FindBootImage(
            bootInfoVaddr,
            VulkanCapsuleProtocol.ImageTagGpuDrv,
            out _gpuImgVmo,
            out _gpuImgBytes
        )
        if imgsOk {
            imgsOk = SupervisorProgram.FindBootImage(
                bootInfoVaddr,
                VulkanCapsuleProtocol.ImageTagComp,
                out _compImgVmo,
                out _compImgBytes
            )
        }
        if !imgsOk {
            LastStartError = 0xDEAD3C50UL
            return false
        }

        if !StartGpuDriverService() {
            if LastStartError == 0UL {
                LastStartError = 0xDEAD3C51UL
            }
            ShutdownGraphicsStack()
            return false
        }
        if !StartCompositorService(_compImgVmo, _compImgBytes) {
            if LastStartError == 0UL {
                LastStartError = 0xDEAD3C52UL
            }
            ShutdownGraphicsStack()
            return false
        }
        return true
    }

    /// Respawns GPUDRV.EXE with a fresh Call 2 DeviceCap lease and GOP VMO grant after a supervised fault.
    /// @returns True when GPUDRV.EXE recovered and signaled readiness.
    public func RespawnGpuDriver() bool {
        GpuHealthy = 0U
        TeardownGpuResources()
        GpuRestartCount = GpuRestartCount + 1U
        return StartGpuDriverService()
    }

    /// Executes an interactive service lifecycle command (1=start, 2=stop, 3=restart) for GPUDRV.EXE.
    /// @param action Lifecycle verb selector (1=start, 2=stop, 3=restart).
    /// @returns RpcOk on success, or an explicit negative RPC error code.
    public func ControlGpuService(action uint64) int32 {
        if action == 1UL {
            if GpuHealthy != 0U {
                return SipServiceProtocol.RpcOk
            }
            return if StartGpuDriverService() {
                SipServiceProtocol.RpcOk
            } else {
                SipServiceProtocol.RpcErrIo
            }
        }
        if action == 2UL || action == 3UL {
            if _gpuTask != 0UL {
                if GpuHealthy != 0U && _gpuCtrlEp != 0UL {
                    var r0 uint64 = 0UL
                    var r1 uint64 = 0UL
                    var r2 uint64 = 0UL
                    var r3 uint64 = 0UL
                    let _ = SipServiceProtocol.CallSessionBlocking(
                        _gpuCtrlEp,
                        GpuCtrlRingBase,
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
                    if _gpuThread != 0UL {
                        var waitIdx uint64 = 0UL
                        let _ = SipAbi.WaitSetWait(0UL, _gpuThread, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx)
                    }
                }
                TeardownGpuResources()
            }
            if action == 2UL {
                return SipServiceProtocol.RpcOk
            }
            GpuRestartCount = GpuRestartCount + 1U
            return if StartGpuDriverService() {
                SipServiceProtocol.RpcOk
            } else {
                SipServiceProtocol.RpcErrIo
            }
        }
        return SipServiceProtocol.RpcErrInvalid
    }

    /// Executes an interactive service lifecycle command (1=start, 2=stop, 3=restart) for COMP.EXE.
    /// @param action Lifecycle verb selector (1=start, 2=stop, 3=restart).
    /// @returns RpcOk on success, or an explicit negative RPC error code.
    public func ControlCompService(action uint64) int32 {
        if action == 1UL {
            if CompHealthy != 0U {
                return SipServiceProtocol.RpcOk
            }
            return if StartCompositorService(_compImgVmo, _compImgBytes) {
                SipServiceProtocol.RpcOk
            } else {
                SipServiceProtocol.RpcErrIo
            }
        }
        if action == 2UL || action == 3UL {
            if _compTask != 0UL {
                if CompHealthy != 0U && _compCtrlEp != 0UL {
                    var r0 uint64 = 0UL
                    var r1 uint64 = 0UL
                    var r2 uint64 = 0UL
                    var r3 uint64 = 0UL
                    let _ = SipServiceProtocol.CallSessionBlocking(
                        _compCtrlEp,
                        CompCtrlRingBase,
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
                    if _compThread != 0UL {
                        var waitIdx uint64 = 0UL
                        let _ = SipAbi.WaitSetWait(
                            0UL,
                            _compThread,
                            1UL,
                            SipAbi.WaitAny,
                            SipAbi.NoDeadline,
                            out waitIdx
                        )
                    }
                }
                TeardownCompResources()
            }
            if action == 2UL {
                return SipServiceProtocol.RpcOk
            }
            CompRestartCount = CompRestartCount + 1U
            return if StartCompositorService(_compImgVmo, _compImgBytes) {
                SipServiceProtocol.RpcOk
            } else {
                SipServiceProtocol.RpcErrIo
            }
        }
        return SipServiceProtocol.RpcErrInvalid
    }

    /// Forwards a linearly transferred client endpoint and ring grant to GPUDRV.EXE (GPU.VK).
    /// @param serverEp Server-side client channel endpoint handle.
    /// @param serverRingGrant Derived 4 KB client session ring VMO grant.
    /// @param ctrlReqId Unique control RPC request identifier.
    /// @param callerCapMask Supervisor-stamped caller capability mask passed in `arg0`.
    /// @returns RpcOk on success, or a negative RPC error code.
    public func AcceptGpuClient(serverEp uint64, serverRingGrant uint64, ctrlReqId uint64, callerCapMask uint64) int32 {
        if GpuHealthy == 0U || _gpuCtrlEp == 0UL {
            let _ = SipAbi.CapRevoke(serverEp, 0UL)
            let _ = SipAbi.CapRevoke(serverRingGrant, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }
        if !SipServiceProtocol.SendHandleBlocking(_gpuCtrlEp, serverEp) {
            let _ = SipAbi.CapRevoke(serverEp, 0UL)
            let _ = SipAbi.CapRevoke(serverRingGrant, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }
        if !SipServiceProtocol.SendHandleBlocking(_gpuCtrlEp, serverRingGrant) {
            let _ = SipAbi.CapRevoke(serverRingGrant, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _gpuCtrlEp,
            GpuCtrlRingBase,
            SipServiceProtocol.CtrlOpAcceptClient,
            0U,
            ctrlReqId,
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
            GpuSessions = GpuSessions + 1U
        }
        return st
    }

    /// Forwards a linearly transferred client endpoint and ring grant to COMP.EXE (UI.COMP).
    /// @param serverEp Server-side client channel endpoint handle.
    /// @param serverRingGrant Derived 4 KB client session ring VMO grant.
    /// @param ctrlReqId Unique control RPC request identifier.
    /// @param callerCapMask Supervisor-stamped caller capability mask passed in `arg0`.
    /// @returns RpcOk on success, or a negative RPC error code.
    public func AcceptCompClient(
        serverEp uint64,
        serverRingGrant uint64,
        ctrlReqId uint64,
        callerCapMask uint64
    ) int32 {
        if CompHealthy == 0U || _compCtrlEp == 0UL {
            let _ = SipAbi.CapRevoke(serverEp, 0UL)
            let _ = SipAbi.CapRevoke(serverRingGrant, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }
        if !SipServiceProtocol.SendHandleBlocking(_compCtrlEp, serverEp) {
            let _ = SipAbi.CapRevoke(serverEp, 0UL)
            let _ = SipAbi.CapRevoke(serverRingGrant, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }
        if !SipServiceProtocol.SendHandleBlocking(_compCtrlEp, serverRingGrant) {
            let _ = SipAbi.CapRevoke(serverRingGrant, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _compCtrlEp,
            CompCtrlRingBase,
            SipServiceProtocol.CtrlOpAcceptClient,
            0U,
            ctrlReqId,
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
            CompSessions = CompSessions + 1U
        }
        return st
    }

    /// Shuts down COMP.EXE first and then GPUDRV.EXE in reverse dependency order, releasing all handles and DeviceCap leases.
    public func ShutdownGraphicsStack() void {
        if _compTask != 0UL {
            if CompHealthy != 0U && _compCtrlEp != 0UL {
                var r0 uint64 = 0UL
                var r1 uint64 = 0UL
                var r2 uint64 = 0UL
                var r3 uint64 = 0UL
                let _ = SipServiceProtocol.CallSessionBlocking(
                    _compCtrlEp,
                    CompCtrlRingBase,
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
                if _compThread != 0UL {
                    var waitIdx uint64 = 0UL
                    let _ = SipAbi.WaitSetWait(0UL, _compThread, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx)
                }
            }
            TeardownCompResources()
        }

        if _gpuTask != 0UL {
            if GpuHealthy != 0U && _gpuCtrlEp != 0UL {
                var r0 uint64 = 0UL
                var r1 uint64 = 0UL
                var r2 uint64 = 0UL
                var r3 uint64 = 0UL
                let _ = SipServiceProtocol.CallSessionBlocking(
                    _gpuCtrlEp,
                    GpuCtrlRingBase,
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
                if _gpuThread != 0UL {
                    var waitIdx uint64 = 0UL
                    let _ = SipAbi.WaitSetWait(0UL, _gpuThread, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx)
                }
            }
            TeardownGpuResources()
        }
    }

    /// Launches relocated GPUDRV.EXE with the standard BasaltServiceHost 3-handle bootstrap and pumps its startup SUP.DIR PCIe/GOP leases.
    /// @returns True when GPUDRV.EXE completed initialization and signaled readiness.
    private func StartGpuDriverService() bool {
        var mapped uint64 = 0UL
        var childGpuDirEp uint64 = 0UL
        var gpuCtrlGrant uint64 = 0UL
        var gpuDirGrant uint64 = 0UL
        let rwRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer

        var setupOk bool = SipAbi.VmoCreate(4096UL, out _gpuCtrlRingVmo) == 0L
        if setupOk {
            setupOk = SipAbi.VmoMap(
                0UL,
                _gpuCtrlRingVmo,
                GpuCtrlRingBase,
                0UL,
                4096UL,
                SipAbi.ProtReadWrite,
                out mapped
            ) == 0L
        }
        if setupOk {
            setupOk = SipAbi.VmoGrant(_gpuCtrlRingVmo, rwRights, out gpuCtrlGrant) == 0L
        }
        if setupOk {
            setupOk = SipAbi.VmoCreate(4096UL, out _gpuDirRingVmo) == 0L
        }
        if setupOk {
            setupOk = SipAbi.VmoMap(
                0UL,
                _gpuDirRingVmo,
                GpuDirRingBase,
                0UL,
                4096UL,
                SipAbi.ProtReadWrite,
                out mapped
            ) == 0L
        }
        if setupOk {
            setupOk = SipAbi.ChannelCreate(_gpuDirRingVmo, 16UL, out GpuDirSupEp, out childGpuDirEp) == 0L
        }
        if setupOk {
            setupOk = SipAbi.VmoGrant(_gpuDirRingVmo, rwRights, out gpuDirGrant) == 0L
        }
        if !setupOk {
            if childGpuDirEp != 0UL {
                let _ = SipAbi.CapRevoke(childGpuDirEp, 0UL)
            }
            TeardownGpuResources()
            return false
        }

        SipAbi.MemZero(GpuCtrlRingBase, 4096UL)
        let bootInfoAddr = ServiceBus.GetBootInfoVaddr()
        let rawTsc = if bootInfoAddr != 0UL {
            SipAbi.ReadU64(bootInfoAddr + 0x10UL)
        } else {
            0UL
        }
        SipAbi.WriteU64(GpuCtrlRingBase + 0x10UL, uint64(BpkgProtocol.CapPciDisplay))
        SipAbi.WriteU64(GpuCtrlRingBase + 0x18UL, VulkanCapsuleProtocol.ServiceTagGpuVk)
        SipAbi.WriteU64(
            GpuCtrlRingBase + 0x28UL,
            if rawTsc >= 1000000UL {
                rawTsc
            } else {
                2000000000UL
            }
        )
        SipServiceProtocol.InitSessionRing(GpuDirRingBase, 1U)
        SipAbi.MemoryFence()

        GpuLaunchTag = 0x3C010001UL + uint64(GpuRestartCount)
        if !Ring3PeChildLauncher.LaunchPeChildAtBase(
            _gpuImgVmo,
            _gpuImgBytes,
            0UL,
            _faultEp,
            GpuLaunchTag,
            GpuRelocatedBase,
            _trackedHandlesBase + 0x300UL,
            out _gpuTrackedCount,
            out _gpuTask,
            out _gpuThread,
            out _gpuCtrlEp,
            out _gpuBootRingVmo
        ) {
            let _ = SipAbi.CapRevoke(childGpuDirEp, 0UL)
            TeardownGpuResources()
            return false
        }

        var sentOk bool = SipServiceProtocol.SendHandleBlocking(_gpuCtrlEp, gpuCtrlGrant)
        if sentOk {
            sentOk = SipServiceProtocol.SendHandleBlocking(_gpuCtrlEp, childGpuDirEp)
        }
        if sentOk {
            sentOk = SipServiceProtocol.SendHandleBlocking(_gpuCtrlEp, gpuDirGrant)
        }
        if !sentOk {
            TeardownGpuResources()
            return false
        }

        var ready = false
        while !ready {
            let _ = ServiceBus.DrainDirectoryEndpoint(GpuDirSupEp, GpuDirRingBase)
            SipAbi.MemoryFence()
            if SipAbi.ReadU64(GpuCtrlRingBase + 0x00UL) == SipServiceProtocol.SessionRingMagic && SipAbi.ReadU64(
                GpuCtrlRingBase + 0x20UL
            ) == 1UL {
                ready = true
                break
            }
            var pollIdx uint64 = 0UL
            if SipAbi.WaitSetWait(0UL, _gpuThread, 1UL, SipAbi.WaitAny, 0UL, out pollIdx) == 0L {
                break
            }
            if SipAbi.ReadU64(GpuCtrlRingBase + 0x20UL) > 1UL {
                break
            }
            let _ = SipAbi.ThreadYield()
        }

        if !ready {
            LastStartError = SipAbi.ReadU64(GpuCtrlRingBase + 0x20UL)
            if LastStartError == 0UL {
                LastStartError = 0xDEAD3C53UL
            }
            TeardownGpuResources()
            return false
        }

        GpuHealthy = 1U
        return true
    }

    /// Launches relocated COMP.EXE, pumps its startup SUP.DIR connection to GPU.VK, and waits for control ring readiness.
    /// @param compImgVmo Staged read-only VMO handle for COMP.EXE.
    /// @param compImgBytes Exact byte length of COMP.EXE.
    /// @returns True when COMP.EXE initialized and registered its scanout swapchains.
    private func StartCompositorService(compImgVmo uint64, compImgBytes uint64) bool {
        var mapped uint64 = 0UL
        var childCompDirEp uint64 = 0UL
        var compCtrlGrant uint64 = 0UL
        var compDirGrant uint64 = 0UL
        let rwRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer

        var setupOk bool = SipAbi.VmoCreate(4096UL, out _compCtrlRingVmo) == 0L
        if setupOk {
            setupOk = SipAbi.VmoMap(
                0UL,
                _compCtrlRingVmo,
                CompCtrlRingBase,
                0UL,
                4096UL,
                SipAbi.ProtReadWrite,
                out mapped
            ) == 0L
        }
        if setupOk {
            setupOk = SipAbi.VmoGrant(_compCtrlRingVmo, rwRights, out compCtrlGrant) == 0L
        }
        if setupOk {
            setupOk = SipAbi.VmoCreate(4096UL, out _compDirRingVmo) == 0L
        }
        if setupOk {
            setupOk = SipAbi.VmoMap(
                0UL,
                _compDirRingVmo,
                CompDirRingBase,
                0UL,
                4096UL,
                SipAbi.ProtReadWrite,
                out mapped
            ) == 0L
        }
        if setupOk {
            setupOk = SipAbi.ChannelCreate(_compDirRingVmo, 16UL, out CompDirSupEp, out childCompDirEp) == 0L
        }
        if setupOk {
            setupOk = SipAbi.VmoGrant(_compDirRingVmo, rwRights, out compDirGrant) == 0L
        }
        if !setupOk {
            if childCompDirEp != 0UL {
                let _ = SipAbi.CapRevoke(childCompDirEp, 0UL)
            }
            TeardownCompResources()
            return false
        }

        SipAbi.MemZero(CompCtrlRingBase, 4096UL)
        let compCaps = if _interactiveMode != 0U {
            uint64(BpkgProtocol.CapPciDisplay | BpkgProtocol.CapUiWindow | BpkgProtocol.CapUsbHid)
        } else {
            uint64(BpkgProtocol.CapPciDisplay | BpkgProtocol.CapUiWindow)
        }
        let bootInfoAddr = ServiceBus.GetBootInfoVaddr()
        let rawTsc = if bootInfoAddr != 0UL {
            SipAbi.ReadU64(bootInfoAddr + 0x10UL)
        } else {
            0UL
        }
        SipAbi.WriteU64(CompCtrlRingBase + 0x10UL, compCaps)
        SipAbi.WriteU64(CompCtrlRingBase + 0x18UL, VulkanCapsuleProtocol.ServiceTagUiComp)
        SipAbi.WriteU64(
            CompCtrlRingBase + 0x28UL,
            if rawTsc >= 1000000UL {
                rawTsc
            } else {
                2000000000UL
            }
        )
        SipServiceProtocol.InitSessionRing(CompDirRingBase, 1U)
        SipAbi.MemoryFence()

        CompLaunchTag = 0x3C020001UL + uint64(CompRestartCount)
        if !Ring3PeChildLauncher.LaunchPeChildAtBase(
            compImgVmo,
            compImgBytes,
            0UL,
            _faultEp,
            CompLaunchTag,
            CompRelocatedBase,
            _trackedHandlesBase + 0x400UL,
            out _compTrackedCount,
            out _compTask,
            out _compThread,
            out _compCtrlEp,
            out _compBootRingVmo
        ) {
            let _ = SipAbi.CapRevoke(childCompDirEp, 0UL)
            TeardownCompResources()
            return false
        }

        var sentOk bool = SipServiceProtocol.SendHandleBlocking(_compCtrlEp, compCtrlGrant)
        if sentOk {
            sentOk = SipServiceProtocol.SendHandleBlocking(_compCtrlEp, childCompDirEp)
        }
        if sentOk {
            sentOk = SipServiceProtocol.SendHandleBlocking(_compCtrlEp, compDirGrant)
        }
        if !sentOk {
            TeardownCompResources()
            return false
        }

        var ready = false
        while !ready {
            let _ = ServiceBus.DrainDirectoryEndpoint(CompDirSupEp, CompDirRingBase)
            SipAbi.MemoryFence()
            if SipAbi.ReadU64(CompCtrlRingBase + 0x00UL) == SipServiceProtocol.SessionRingMagic && SipAbi.ReadU64(
                CompCtrlRingBase + 0x20UL
            ) == 1UL {
                ready = true
                break
            }
            var pollIdx uint64 = 0UL
            if SipAbi.WaitSetWait(0UL, _compThread, 1UL, SipAbi.WaitAny, 0UL, out pollIdx) == 0L {
                break
            }
            if SipAbi.ReadU64(CompCtrlRingBase + 0x20UL) > 1UL {
                break
            }
            let _ = SipAbi.ThreadYield()
        }

        if !ready {
            LastStartError = SipAbi.ReadU64(CompCtrlRingBase + 0x20UL)
            if LastStartError == 0UL {
                LastStartError = 0xDEAD3C54UL
            }
            TeardownCompResources()
            return false
        }
        CompHealthy = 1U
        return true
    }

    /// Leases an unclaimed PCIe Class 0x03 display DeviceCap to GPUDRV.EXE using the standard DirOpAcquirePciDevice wire contract.
    /// @param dirEp Supervisor-side SUP.DIR channel endpoint for GPUDRV.EXE.
    /// @param matchFlags PCI class match mode (0=24-bit, 1=16-bit, 2=8-bit base class).
    /// @param vidDidFilter Packed `(deviceId << 16) | vendorId`, or 0 for wildcard.
    /// @param classFilterArg 24-bit PCI class/subclass/prog-if filter.
    /// @param outR0 Receives packed `(bdf << 32) | (deviceId << 16) | vendorId`.
    /// @param outR1 Receives packed `(msixCount << 32) | class24`.
    /// @param outR2 Receives BAR 0 byte size.
    /// @param outR3 Receives BAR 2 byte size.
    /// @returns RpcOk on success, or an explicit negative RPC error code.
    public func HandleGpuAcquirePciDevice(
        dirEp uint64,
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
        if ((clsFilter >> 16) & 0xFFU) != 0x03U {
            return SipServiceProtocol.RpcErrDenied
        }
        if _gpuLeasedCap0 != 0UL && _gpuLeasedCap1 != 0UL {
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

            if rootCap != 0UL && ((cls24 >> 16) & 0xFFU) == 0x03U && !IsRootDevCapClaimed(rootCap) {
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
                        if _gpuLeasedCap0 == 0UL {
                            _gpuLeasedCap0 = rootCap
                        } else {
                            _gpuLeasedCap1 = rootCap
                        }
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

    /// Writes all six BAR sizes, physical bases, prefetchable mask, and MSI-X exclusions for a PCIe GPU leased by GPUDRV.EXE.
    /// @param dirRingAddr Mapped 4 KB SUP.DIR session ring address for GPUDRV.EXE.
    /// @param bdfArg Packed 16-bit PCI Bus/Device/Function identifier of the leased GPU.
    /// @param outR0 Receives BAR 1 byte size.
    /// @param outR1 Receives BAR 3 byte size.
    /// @param outR2 Receives BAR 4 byte size.
    /// @param outR3 Receives BAR 5 byte size.
    /// @returns RpcOk when metadata was written to RingPathOffset, or a negative RPC error code.
    public func HandleGpuQueryPciDeviceBars(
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
            if bdf == targetBdf && IsRootDevCapClaimed(rootCap) {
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

    /// Returns true when <paramref name="rootCap"/> is currently claimed by the graphics driver host.
    /// @param rootCap Root PCIe DeviceCap handle from BasaltBootInfo.
    /// @returns True when claimed by GPUDRV.EXE.
    public func IsRootDevCapClaimed(rootCap uint64) bool -> rootCap != 0UL &&
        (rootCap == _gpuLeasedCap0 || rootCap == _gpuLeasedCap1)

    /// Revokes the active GPU DeviceCap leases and releases all GPUDRV.EXE task, thread, channel, and tracked section VMOs.
    private func TeardownGpuResources() void {
        GpuHealthy = 0U
        if _gpuLeasedCap0 != 0UL {
            let _ = SipAbi.CapRevoke(_gpuLeasedCap0, 0UL)
            _gpuLeasedCap0 = 0UL
        }
        if _gpuLeasedCap1 != 0UL {
            let _ = SipAbi.CapRevoke(_gpuLeasedCap1, 0UL)
            _gpuLeasedCap1 = 0UL
        }
        if _gpuThread != 0UL {
            let _ = SipAbi.CapRevoke(_gpuThread, 0UL)
            _gpuThread = 0UL
        }
        if _gpuTask != 0UL {
            let _ = SipAbi.CapRevoke(_gpuTask, 0UL)
            _gpuTask = 0UL
        }
        if _gpuCtrlEp != 0UL {
            let _ = SipAbi.CapRevoke(_gpuCtrlEp, 0UL)
            _gpuCtrlEp = 0UL
        }
        if _gpuBootRingVmo != 0UL {
            let _ = SipAbi.CapRevoke(_gpuBootRingVmo, 1UL)
            _gpuBootRingVmo = 0UL
        }
        if _gpuCtrlRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _gpuCtrlRingVmo, GpuCtrlRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_gpuCtrlRingVmo, 1UL)
            _gpuCtrlRingVmo = 0UL
        }
        if GpuDirSupEp != 0UL {
            let _ = SipAbi.CapRevoke(GpuDirSupEp, 0UL)
            GpuDirSupEp = 0UL
        }
        if _gpuDirRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _gpuDirRingVmo, GpuDirRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_gpuDirRingVmo, 1UL)
            _gpuDirRingVmo = 0UL
        }
        if _gpuTrackedCount > 0UL {
            Ring3PeChildLauncher.CleanupTrackedVmos(_trackedHandlesBase + 0x300UL, _gpuTrackedCount)
            _gpuTrackedCount = 0UL
        }
    }

    /// Releases all COMP.EXE task, thread, control/directory channel, and tracked section VMOs.
    private func TeardownCompResources() void {
        CompHealthy = 0U
        if _compThread != 0UL {
            let _ = SipAbi.CapRevoke(_compThread, 0UL)
            _compThread = 0UL
        }
        if _compTask != 0UL {
            let _ = SipAbi.CapRevoke(_compTask, 0UL)
            _compTask = 0UL
        }
        if _compCtrlEp != 0UL {
            let _ = SipAbi.CapRevoke(_compCtrlEp, 0UL)
            _compCtrlEp = 0UL
        }
        if _compBootRingVmo != 0UL {
            let _ = SipAbi.CapRevoke(_compBootRingVmo, 1UL)
            _compBootRingVmo = 0UL
        }
        if _compCtrlRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _compCtrlRingVmo, CompCtrlRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_compCtrlRingVmo, 1UL)
            _compCtrlRingVmo = 0UL
        }
        if CompDirSupEp != 0UL {
            let _ = SipAbi.CapRevoke(CompDirSupEp, 0UL)
            CompDirSupEp = 0UL
        }
        if _compDirRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _compDirRingVmo, CompDirRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_compDirRingVmo, 1UL)
            _compDirRingVmo = 0UL
        }
        if _compTrackedCount > 0UL {
            Ring3PeChildLauncher.CleanupTrackedVmos(_trackedHandlesBase + 0x400UL, _compTrackedCount)
            _compTrackedCount = 0UL
        }
    }
}
