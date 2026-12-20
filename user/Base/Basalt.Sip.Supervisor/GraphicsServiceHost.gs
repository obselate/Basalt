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

    /// Supervisor-side directory endpoint serving COMP.EXE.
    public var CompDirSupEp uint64 = 0UL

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

    /// Root DeviceCap handle for PCIe virtio-gpu-pci, or 0 when running GOP-only fallback.
    private var _gpuRootDevCap uint64 = 0UL

    /// BAR 4 byte length of PCIe virtio-gpu-pci.
    private var _gpuBar4Size uint64 = 0UL

    /// MSI-X vector count of PCIe virtio-gpu-pci.
    private var _gpuMsixVectors uint64 = 0UL

    /// Root DeviceCap handle for a bare-metal vendor PCIe Class 0x03 GPU, or 0 if absent.
    private var _vendorGpuRootDevCap uint64 = 0UL

    /// Packed PCI Vendor ID (low 16) and Device ID (high 16) of the discovered vendor PCIe GPU.
    private var _vendorGpuIds uint64 = 0UL

    /// MSI-X vector count of the discovered vendor PCIe GPU.
    private var _vendorGpuMsixVectors uint64 = 0UL

    /// Packed MMIO register BAR index (bits 63..56) and byte size (bits 55..0) of the vendor PCIe GPU.
    private var _vendorGpuMmioBar uint64 = 0UL

    /// Packed linear VRAM BAR index (bits 63..56) and byte size (bits 55..0) of the vendor PCIe GPU.
    private var _vendorGpuVramBar uint64 = 0UL

    /// Physical base address of the linear VRAM BAR on the discovered vendor PCIe GPU.
    private var _vendorGpuVramPhys uint64 = 0UL

    /// Physical base address of the UEFI GOP framebuffer from BasaltBootInfo.
    private var _gopPhysBase uint64 = 0UL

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
        _gpuRootDevCap = 0UL
        _gpuBar4Size = 0UL
        _gpuMsixVectors = 0UL
        _vendorGpuRootDevCap = 0UL
        _vendorGpuIds = 0UL
        _vendorGpuMsixVectors = 0UL
        _vendorGpuMmioBar = 0UL
        _vendorGpuVramBar = 0UL
        _vendorGpuVramPhys = 0UL
        _gopPhysBase = 0UL
        LastStartError = 0UL

        GopVmoHandle = SipAbi.ReadU64(bootInfoVaddr + 0x50UL)
        _gopPhysBase = SipAbi.ReadU64(bootInfoVaddr + 0x58UL)
        GopByteLen = SipAbi.ReadU64(bootInfoVaddr + 0x60UL)
        GopWidth = SipAbi.ReadU32(bootInfoVaddr + 0x68UL)
        GopHeight = SipAbi.ReadU32(bootInfoVaddr + 0x6CUL)
        GopStride = SipAbi.ReadU32(bootInfoVaddr + 0x70UL)
        GopFormat = SipAbi.ReadU32(bootInfoVaddr + 0x74UL)

        let _ = FindVirtioGpuBootDevice(bootInfoVaddr, out _gpuRootDevCap, out _gpuBar4Size, out _gpuMsixVectors)
        let _ = FindVendorGpuBootDevice(bootInfoVaddr)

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
    public func AcceptCompClient(serverEp uint64, serverRingGrant uint64, ctrlReqId uint64, callerCapMask uint64) int32 {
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

    /// Launches relocated GPUDRV.EXE with a revocable virtio-gpu-pci DeviceCap lease and GOP WC VMO grant.
    /// @returns True when GPUDRV.EXE completed initialization and signaled readiness.
    private func StartGpuDriverService() bool {
        var mapped uint64 = 0UL
        var ringOk bool = SipAbi.VmoCreate(4096UL, out _gpuCtrlRingVmo) == 0L
        if ringOk {
            ringOk = SipAbi.VmoMap(
                0UL,
                _gpuCtrlRingVmo,
                GpuCtrlRingBase,
                0UL,
                4096UL,
                SipAbi.ProtReadWrite,
                out mapped
            ) == 0L
        }
        if !ringOk {
            TeardownGpuResources()
            return false
        }

        let hasDevCap = if _gpuRootDevCap != 0UL {
            1UL
        } else {
            0UL
        }
        let hasVendorDevCap = if _vendorGpuRootDevCap != 0UL {
            1UL
        } else {
            0UL
        }
        let gopLen = if GopVmoHandle != 0UL {
            GopByteLen
        } else {
            0UL
        }
        SipAbi.MemZero(GpuCtrlRingBase, 4096UL)
        SipAbi.WriteU64(GpuCtrlRingBase + 0x08UL, hasDevCap)
        SipAbi.WriteU64(GpuCtrlRingBase + 0x10UL, _gpuBar4Size)
        SipAbi.WriteU64(GpuCtrlRingBase + 0x18UL, _gpuMsixVectors)
        SipAbi.WriteU64(GpuCtrlRingBase + 0x20UL, gopLen)
        SipAbi.WriteU64(GpuCtrlRingBase + 0x28UL, (uint64(GopHeight) << 32) | uint64(GopWidth))
        SipAbi.WriteU64(GpuCtrlRingBase + 0x30UL, (uint64(GopFormat) << 32) | uint64(GopStride))
        SipAbi.WriteU64(GpuCtrlRingBase + 0x38UL, hasVendorDevCap)
        SipAbi.WriteU64(GpuCtrlRingBase + 0x40UL, _vendorGpuIds | (_vendorGpuMsixVectors << 32))
        SipAbi.WriteU64(GpuCtrlRingBase + 0x48UL, _vendorGpuMmioBar)
        SipAbi.WriteU64(GpuCtrlRingBase + 0x50UL, _vendorGpuVramBar)
        SipAbi.WriteU64(GpuCtrlRingBase + 0x58UL, _vendorGpuVramPhys)
        SipAbi.WriteU64(GpuCtrlRingBase + 0x60UL, _gopPhysBase)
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
            TeardownGpuResources()
            return false
        }

        let rwRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        let leaseRights = rwRights | SipAbi.RightsManage
        var ctrlRingGrant uint64 = 0UL
        var sentOk bool = SipAbi.VmoGrant(_gpuCtrlRingVmo, rwRights, out ctrlRingGrant) == 0L
        if sentOk {
            sentOk = SipServiceProtocol.SendHandleBlocking(_gpuCtrlEp, ctrlRingGrant)
        }
        if sentOk && hasDevCap != 0UL {
            var derivedDevCap uint64 = 0UL
            sentOk = SipAbi.CapGrant(_gpuRootDevCap, leaseRights, out derivedDevCap) == 0L
            if sentOk {
                sentOk = SipServiceProtocol.SendHandleBlocking(_gpuCtrlEp, derivedDevCap)
            }
        }
        if sentOk && hasVendorDevCap != 0UL {
            var derivedVendorCap uint64 = 0UL
            sentOk = SipAbi.CapGrant(_vendorGpuRootDevCap, leaseRights, out derivedVendorCap) == 0L
            if sentOk {
                sentOk = SipServiceProtocol.SendHandleBlocking(_gpuCtrlEp, derivedVendorCap)
            }
        }
        if sentOk && gopLen > 0UL {
            var gopGrant uint64 = 0UL
            sentOk = SipAbi.VmoGrant(GopVmoHandle, rwRights, out gopGrant) == 0L
            if sentOk {
                sentOk = SipServiceProtocol.SendHandleBlocking(_gpuCtrlEp, gopGrant)
            }
        }
        if !sentOk {
            TeardownGpuResources()
            return false
        }

        var waitIdx uint64 = 0UL
        if SipAbi.WaitSetWait(0UL, _gpuCtrlEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx) != 0L {
            TeardownGpuResources()
            return false
        }
        SipAbi.MemoryFence()
        if SipAbi.ReadU64(GpuCtrlRingBase + 0x00UL) != SipServiceProtocol.SessionRingMagic || SipAbi.ReadU64(
            GpuCtrlRingBase + 0x20UL
        ) != 1UL {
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
        if _interactiveMode != 0U {
            SipAbi.WriteU64(CompCtrlRingBase + 0x28UL, (uint64(GopHeight) << 32) | uint64(GopWidth))
            SipAbi.WriteU64(CompCtrlRingBase + 0x30UL, 1UL)
        }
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

    /// Searches BasaltBootInfo for the PCIe virtio-gpu-pci (0x1AF4:0x1050) Class 0x03 endpoint with BAR 4 and MSI-X.
    /// @param bootInfoVaddr Mapped BasaltBootInfo virtual base address.
    /// @param outRootDevCap Receives the root DeviceCap handle for Call 2 lease delegation.
    /// @param outBar4Size Receives the page-rounded byte length of BAR 4.
    /// @param outMsixVectors Receives the MSI-X vector count.
    /// @returns True when virtio-gpu-pci was discovered with valid BAR 4 and MSI-X metadata.
    private func FindVirtioGpuBootDevice(
        bootInfoVaddr uint64,
        out outRootDevCap uint64,
        out outBar4Size uint64,
        out outMsixVectors uint64
    ) bool {
        outRootDevCap = 0UL
        outBar4Size = 0UL
        outMsixVectors = 0UL

        let devCount = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x28UL))
        let devTableOff = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x2CUL))
        var i uint64 = 0UL
        while i < devCount {
            let entry = bootInfoVaddr + devTableOff + (i * 128UL)
            let vendorId = SipAbi.ReadU16(entry + 0x0CUL)
            let deviceId = SipAbi.ReadU16(entry + 0x0EUL)
            let classRev = SipAbi.ReadU32(entry + 0x10UL)
            if vendorId == 0x1AF4U && deviceId == 0x1050U && (classRev >> 24) == 0x03U {
                let rootCap = SipAbi.ReadU64(entry + 0x00UL)
                let msixCount = uint64(SipAbi.ReadU16(entry + 0x14UL))
                let bar4 = SipAbi.ReadU64(entry + 0x48UL)
                if rootCap != 0UL && bar4 >= 0x4000UL && msixCount >= 2UL {
                    outRootDevCap = rootCap
                    outBar4Size = bar4
                    outMsixVectors = msixCount
                    return true
                }
            }
            i = i + 1UL
        }
        return false
    }

    /// Searches BasaltBootInfo for a bare-metal vendor PCIe Class 0x03 GPU (AMD 0x1002, Intel 0x8086, or NVIDIA 0x10DE) and records its BAR geometry.
    /// @param bootInfoVaddr Mapped BasaltBootInfo virtual base address.
    /// @returns True when a supported vendor PCIe GPU endpoint was discovered.
    private func FindVendorGpuBootDevice(bootInfoVaddr uint64) bool {
        let devCount = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x28UL))
        let devTableOff = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x2CUL))
        var i uint64 = 0UL
        while i < devCount {
            let entry = bootInfoVaddr + devTableOff + (i * 128UL)
            let vendorId = SipAbi.ReadU16(entry + 0x0CUL)
            let deviceId = SipAbi.ReadU16(entry + 0x0EUL)
            let classRev = SipAbi.ReadU32(entry + 0x10UL)
            let isSupportedVendor = vendorId == VulkanCapsuleProtocol.PciVendorAmd ||
                vendorId == VulkanCapsuleProtocol.PciVendorIntel ||
                vendorId == VulkanCapsuleProtocol.PciVendorNvidia
            if isSupportedVendor && (classRev >> 24) == 0x03U {
                let rootCap = SipAbi.ReadU64(entry + 0x00UL)
                let msixCount = uint64(SipAbi.ReadU16(entry + 0x14UL))
                let bar0 = SipAbi.ReadU64(entry + 0x28UL)
                let bar1 = SipAbi.ReadU64(entry + 0x30UL)
                let bar2 = SipAbi.ReadU64(entry + 0x38UL)
                let bar5 = SipAbi.ReadU64(entry + 0x50UL)
                let bar0Phys = SipAbi.ReadU64(entry + 0x70UL)
                let secondaryBarPhys = SipAbi.ReadU64(entry + 0x78UL)

                var mmioIdx uint64 = 2UL
                var mmioSize uint64 = bar2
                var vramIdx uint64 = 0UL
                var vramSize uint64 = bar0
                var vramPhys uint64 = bar0Phys

                if vendorId == VulkanCapsuleProtocol.PciVendorAmd {
                    if bar5 >= 0x4000UL && bar2 < 0x4000UL {
                        mmioIdx = 5UL
                        mmioSize = bar5
                    }
                } else if vendorId == VulkanCapsuleProtocol.PciVendorIntel {
                    mmioIdx = 0UL
                    mmioSize = bar0
                    vramIdx = 2UL
                    vramSize = bar2
                    vramPhys = if secondaryBarPhys != 0UL {
                        secondaryBarPhys
                    } else {
                        bar0Phys
                    }
                } else if vendorId == VulkanCapsuleProtocol.PciVendorNvidia {
                    mmioIdx = 0UL
                    mmioSize = bar0
                    vramIdx = 1UL
                    vramSize = bar1
                    vramPhys = if secondaryBarPhys != 0UL {
                        secondaryBarPhys
                    } else {
                        bar0Phys
                    }
                }

                if rootCap != 0UL && mmioSize >= 0x4000UL && vramSize >= 0x400000UL {
                    _vendorGpuRootDevCap = rootCap
                    _vendorGpuIds = (uint64(deviceId) << 16) | uint64(vendorId)
                    _vendorGpuMsixVectors = msixCount
                    _vendorGpuMmioBar = (mmioIdx << 56) | (mmioSize & 0x00FFFFFFFFFFFFFFUL)
                    _vendorGpuVramBar = (vramIdx << 56) | (vramSize & 0x00FFFFFFFFFFFFFFUL)
                    _vendorGpuVramPhys = vramPhys
                    return true
                }
            }
            i = i + 1UL
        }
        return false
    }

    /// Returns true when <paramref name="rootCap"/> is currently claimed by the graphics driver host.
    /// @param rootCap Root PCIe DeviceCap handle from BasaltBootInfo.
    /// @returns True when claimed by GPUDRV.EXE.
    public func IsRootDevCapClaimed(rootCap uint64) bool -> rootCap != 0UL &&
        (rootCap == _gpuRootDevCap || rootCap == _vendorGpuRootDevCap)

    /// Revokes the active GPU DeviceCap lease and releases all GPUDRV.EXE task, thread, channel, and tracked section VMOs.
    private func TeardownGpuResources() void {
        GpuHealthy = 0U
        if _gpuRootDevCap != 0UL {
            let _ = SipAbi.CapRevoke(_gpuRootDevCap, 0UL)
        }
        if _vendorGpuRootDevCap != 0UL {
            let _ = SipAbi.CapRevoke(_vendorGpuRootDevCap, 0UL)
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
