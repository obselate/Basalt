package Basalt.Sip.Supervisor

import Basalt.Sip.Common

/// Supervises the Ring-3 USB xHCI HID input driver (XHCI.EXE) and VirtIO-Net IPv4/TCP service (NET.EXE), handling discovery, brokering, fault respawns, and shutdown.
public shared class IoServiceHost {
    /// Relocated virtual base address for supervised XHCI.EXE.
    private const UsbRelocatedBase uint64 = 0x0000000440000000UL

    /// Relocated virtual base address for supervised NET.EXE.
    private const NetRelocatedBase uint64 = 0x0000000480000000UL

    /// Virtual base address for the 4 KiB XHCI.EXE control session ring.
    private const UsbCtrlRingBase uint64 = 0x00000080200C0000UL

    /// Byte offset inside the XHCI.EXE control ring storing per-controller BAR 0 byte lengths (4 x 8 bytes).
    private const UsbCtrlBarSizesOffset uint64 = 0x900UL

    /// Maximum PCIe xHCI controllers concurrently leased to XHCI.EXE.
    private const MaxXhciControllers int32 = 4

    /// Virtual base address for the 4 KiB NET.EXE control session ring.
    private const NetCtrlRingBase uint64 = 0x00000080200D0000UL

    /// Launch correlation tag for the active XHCI.EXE instance.
    public var UsbLaunchTag uint64 = 0UL

    /// Launch correlation tag for the active NET.EXE instance.
    public var NetLaunchTag uint64 = 0UL

    /// Cumulative supervisor restart count for XHCI.EXE.
    public var UsbRestartCount uint32 = 0U

    /// Cumulative supervisor restart count for NET.EXE.
    public var NetRestartCount uint32 = 0U

    /// Cumulative brokered session count accepted by XHCI.EXE.
    public var UsbSessions uint32 = 0U

    /// Cumulative brokered session count accepted by NET.EXE.
    public var NetSessions uint32 = 0U

    /// Cumulative brokered USB block client session count accepted by XHCI.EXE.
    public var UsbBlockSessions uint32 = 0U

    /// Non-zero when XHCI.EXE is online and healthy.
    public var UsbHealthy uint32 = 0U

    /// Non-zero when XHCI.EXE detected a dedicated BasaltFS GPT partition on a USB mass-storage device.
    public var UsbMassStorageReady uint32 = 0U

    /// Non-zero when NET.EXE is online and healthy.
    public var NetHealthy uint32 = 0U

    /// Non-zero when a supported virtio-net-pci NIC was discovered in BasaltBootInfo.
    public var NetPresent uint32 = 0U

    /// Last startup diagnostic failure code recorded by StartIoStack.
    public var LastStartError uint64 = 0UL

    /// Calibrated TSC frequency in Hz from BasaltBootInfo passed to XHCI.EXE for bounded timeouts.
    private var _tscHz uint64 = 2000000000UL

    /// Supervisor fault channel endpoint shared with ServiceBus.
    private var _faultEp uint64 = 0UL

    /// Virtual base address of the ServiceBus tracked section-VMO table.
    private var _trackedHandlesBase uint64 = 0UL

    /// Root DeviceCap handles for up to four discovered PCIe xHCI USB 3.x controllers.
    private var _xhciRootDevCaps[]uint64 = [4]uint64{}

    /// Page-rounded BAR 0 byte lengths for each discovered PCIe xHCI controller.
    private var _xhciBar0Sizes[]uint64 = [4]uint64{}

    /// Number of discovered PCIe xHCI controllers stored in <see cref="_xhciRootDevCaps"/>.
    private var _xhciCount int32 = 0

    /// Root DeviceCap handle for PCIe virtio-net-pci.
    private var _netRootDevCap uint64 = 0UL

    /// Staged read-only image VMO handle for XHCI.EXE.
    private var _usbImgVmo uint64 = 0UL

    /// Exact byte length of XHCI.EXE.
    private var _usbImgBytes uint64 = 0UL

    /// Staged read-only image VMO handle for NET.EXE.
    private var _netImgVmo uint64 = 0UL

    /// Exact byte length of NET.EXE.
    private var _netImgBytes uint64 = 0UL

    /// Live task handle for XHCI.EXE.
    private var _usbTask uint64 = 0UL

    /// Live thread handle for XHCI.EXE.
    private var _usbThread uint64 = 0UL

    /// Supervisor control endpoint connected to XHCI.EXE slot 0.
    private var _usbCtrlEp uint64 = 0UL

    /// Bootstrap channel backing ring VMO for XHCI.EXE.
    private var _usbBootRingVmo uint64 = 0UL

    /// Supervisor-owned 4 KiB control session ring VMO for XHCI.EXE.
    private var _usbCtrlRingVmo uint64 = 0UL

    /// Tracked PE section VMO count for XHCI.EXE at +0x500.
    private var _usbTrackedCount uint64 = 0UL

    /// Live task handle for NET.EXE.
    private var _netTask uint64 = 0UL

    /// Live thread handle for NET.EXE.
    private var _netThread uint64 = 0UL

    /// Supervisor control endpoint connected to NET.EXE slot 0.
    private var _netCtrlEp uint64 = 0UL

    /// Bootstrap channel backing ring VMO for NET.EXE.
    private var _netBootRingVmo uint64 = 0UL

    /// Supervisor-owned 4 KiB control session ring VMO for NET.EXE.
    private var _netCtrlRingVmo uint64 = 0UL

    /// Tracked PE section VMO count for NET.EXE at +0x600.
    private var _netTrackedCount uint64 = 0UL

    /// Discovers PCIe xHCI and virtio-net-pci devices from BasaltBootInfo and boots XHCI.EXE and NET.EXE.
    /// @param bootInfoVaddr Mapped virtual base address of BasaltBootInfo v1.
    /// @param faultEp Supervisor fault channel endpoint handle.
    /// @param trackedHandlesBase Virtual base address of ServiceBus TrackedHandlesBase VMO.
    /// @returns True when both XHCI.EXE and NET.EXE initialized and signaled ready.
    public func StartIoStack(bootInfoVaddr uint64, faultEp uint64, trackedHandlesBase uint64) bool {
        _faultEp = faultEp
        _trackedHandlesBase = trackedHandlesBase
        UsbRestartCount = 0U
        NetRestartCount = 0U
        UsbSessions = 0U
        NetSessions = 0U
        UsbBlockSessions = 0U
        UsbHealthy = 0U
        UsbMassStorageReady = 0U
        NetHealthy = 0U
        NetPresent = 0U
        _xhciCount = 0
        var xIdx int32 = 0
        while xIdx < MaxXhciControllers {
            _xhciRootDevCaps[xIdx] = 0UL
            _xhciBar0Sizes[xIdx] = 0UL
            xIdx = xIdx + 1
        }
        _netRootDevCap = 0UL
        LastStartError = 0UL
        let rawTsc = SipAbi.ReadU64(bootInfoVaddr + 0x10UL)
        _tscHz = if rawTsc >= 1000000UL {
            rawTsc
        } else {
            2000000000UL
        }

        if FindBootDeviceByClass(bootInfoVaddr, 0x020000U, 0xFFFF00U, 0x1AF4U, out _netRootDevCap) {
            NetPresent = 1U
        }
        if !SupervisorProgram.FindBootImage(
            bootInfoVaddr,
            InputNetworkProtocol.ImageTagXhci,
            out _usbImgVmo,
            out _usbImgBytes
        ) {
            LastStartError = 0xDEAD6203UL
            return false
        }
        if NetPresent != 0U && !SupervisorProgram.FindBootImage(
            bootInfoVaddr,
            InputNetworkProtocol.ImageTagNet,
            out _netImgVmo,
            out _netImgBytes
        ) {
            LastStartError = 0xDEAD6203UL
            return false
        }

        if !TryStartAnyXhciController(bootInfoVaddr) {
            ShutdownIoStack()
            return false
        }
        if NetPresent != 0U && !StartNetService() {
            ShutdownIoStack()
            return false
        }
        return true
    }

    /// Forwards a brokered client session endpoint and ring VMO grant to XHCI.EXE ("HID.IN").
    /// @param serverEp Server-side client channel endpoint handle.
    /// @param serverRingGrant Derived RW client session ring VMO grant.
    /// @param reqId Monotonic control-RPC correlation identifier.
    /// @returns RpcOk when XHCI.EXE accepted the client session.
    public func AcceptUsbClient(serverEp uint64, serverRingGrant uint64, reqId uint64) int32 {
        if UsbHealthy == 0U || _usbCtrlEp == 0UL {
            let _ = SipAbi.CapRevoke(serverEp, 0UL)
            let _ = SipAbi.CapRevoke(serverRingGrant, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }
        if !SipServiceProtocol.SendHandleBlocking(_usbCtrlEp, serverEp) || !SipServiceProtocol.SendHandleBlocking(
            _usbCtrlEp,
            serverRingGrant
        ) {
            return SipServiceProtocol.RpcErrPeerClosed
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _usbCtrlEp,
            UsbCtrlRingBase,
            SipServiceProtocol.CtrlOpAcceptClient,
            0U,
            reqId,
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
        if st == SipServiceProtocol.RpcOk {
            UsbSessions = UsbSessions + 1U
        }
        return st
    }

    /// Forwards a brokered block client session endpoint and ring VMO grant to XHCI.EXE ("BLK.USB").
    /// @param serverEp Server-side client channel endpoint handle.
    /// @param serverRingGrant Derived RW client session ring VMO grant.
    /// @param reqId Monotonic control-RPC correlation identifier.
    /// @returns RpcOk when XHCI.EXE accepted the USB mass-storage client session.
    public func AcceptUsbBlockClient(serverEp uint64, serverRingGrant uint64, reqId uint64) int32 {
        if UsbHealthy == 0U || UsbMassStorageReady == 0U || _usbCtrlEp == 0UL {
            let _ = SipAbi.CapRevoke(serverEp, 0UL)
            let _ = SipAbi.CapRevoke(serverRingGrant, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }
        if !SipServiceProtocol.SendHandleBlocking(_usbCtrlEp, serverEp) || !SipServiceProtocol.SendHandleBlocking(
            _usbCtrlEp,
            serverRingGrant
        ) {
            return SipServiceProtocol.RpcErrPeerClosed
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _usbCtrlEp,
            UsbCtrlRingBase,
            SipServiceProtocol.CtrlOpAcceptBlockClient,
            0U,
            reqId,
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
        if st == SipServiceProtocol.RpcOk {
            UsbBlockSessions = UsbBlockSessions + 1U
        }
        return st
    }

    /// Forwards a brokered client session endpoint and ring VMO grant to NET.EXE ("NET.IP").
    /// @param serverEp Server-side client channel endpoint handle.
    /// @param serverRingGrant Derived RW client session ring VMO grant.
    /// @param reqId Monotonic control-RPC correlation identifier.
    /// @returns RpcOk when NET.EXE accepted the client session.
    public func AcceptNetClient(serverEp uint64, serverRingGrant uint64, reqId uint64) int32 {
        if NetHealthy == 0U || _netCtrlEp == 0UL {
            let _ = SipAbi.CapRevoke(serverEp, 0UL)
            let _ = SipAbi.CapRevoke(serverRingGrant, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }
        if !SipServiceProtocol.SendHandleBlocking(_netCtrlEp, serverEp) || !SipServiceProtocol.SendHandleBlocking(
            _netCtrlEp,
            serverRingGrant
        ) {
            return SipServiceProtocol.RpcErrPeerClosed
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _netCtrlEp,
            NetCtrlRingBase,
            SipServiceProtocol.CtrlOpAcceptClient,
            0U,
            reqId,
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
        if st == SipServiceProtocol.RpcOk {
            NetSessions = NetSessions + 1U
        }
        return st
    }

    /// Respawns XHCI.EXE after a supervised fault notification.
    /// @returns True when the replacement XHCI.EXE initialized cleanly.
    public func RespawnUsbDriver() bool {
        UsbHealthy = 0U
        TeardownUsbResources()
        UsbRestartCount = UsbRestartCount + 1U
        return StartUsbService()
    }

    /// Respawns NET.EXE after a supervised fault notification.
    /// @returns True when the replacement NET.EXE initialized cleanly.
    public func RespawnNetDriver() bool {
        NetHealthy = 0U
        TeardownNetResources()
        NetRestartCount = NetRestartCount + 1U
        return StartNetService()
    }

    /// Executes an interactive service lifecycle command (1=start, 2=stop, 3=restart) for XHCI.EXE.
    /// @param action Lifecycle verb selector (1=start, 2=stop, 3=restart).
    /// @returns RpcOk on success, or an explicit negative RPC error code.
    public func ControlUsbService(action uint64) int32 {
        if _xhciCount == 0 {
            return SipServiceProtocol.RpcErrNotFound
        }
        if action == 1UL {
            if UsbHealthy != 0U {
                return SipServiceProtocol.RpcOk
            }
            return if StartUsbService() {
                SipServiceProtocol.RpcOk
            } else {
                SipServiceProtocol.RpcErrIo
            }
        }
        if action == 2UL || action == 3UL {
            if _usbTask != 0UL {
                if UsbHealthy != 0U && _usbCtrlEp != 0UL {
                    var r0 uint64 = 0UL
                    var r1 uint64 = 0UL
                    var r2 uint64 = 0UL
                    var r3 uint64 = 0UL
                    let _ = SipServiceProtocol.CallSessionBlocking(
                        _usbCtrlEp,
                        UsbCtrlRingBase,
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
                    if _usbThread != 0UL {
                        var wIdx uint64 = 0UL
                        let _ = SipAbi.WaitSetWait(0UL, _usbThread, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
                    }
                }
                TeardownUsbResources()
            }
            if action == 2UL {
                return SipServiceProtocol.RpcOk
            }
            UsbRestartCount = UsbRestartCount + 1U
            return if StartUsbService() {
                SipServiceProtocol.RpcOk
            } else {
                SipServiceProtocol.RpcErrIo
            }
        }
        return SipServiceProtocol.RpcErrInvalid
    }

    /// Executes an interactive service lifecycle command (1=start, 2=stop, 3=restart) for NET.EXE.
    /// @param action Lifecycle verb selector (1=start, 2=stop, 3=restart).
    /// @returns RpcOk on success, or an explicit negative RPC error code.
    public func ControlNetService(action uint64) int32 {
        if NetPresent == 0U || _netRootDevCap == 0UL {
            return SipServiceProtocol.RpcErrNotFound
        }
        if action == 1UL {
            if NetHealthy != 0U {
                return SipServiceProtocol.RpcOk
            }
            return if StartNetService() {
                SipServiceProtocol.RpcOk
            } else {
                SipServiceProtocol.RpcErrIo
            }
        }
        if action == 2UL || action == 3UL {
            if _netTask != 0UL {
                if NetHealthy != 0U && _netCtrlEp != 0UL {
                    var r0 uint64 = 0UL
                    var r1 uint64 = 0UL
                    var r2 uint64 = 0UL
                    var r3 uint64 = 0UL
                    let _ = SipServiceProtocol.CallSessionBlocking(
                        _netCtrlEp,
                        NetCtrlRingBase,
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
                    if _netThread != 0UL {
                        var wIdx uint64 = 0UL
                        let _ = SipAbi.WaitSetWait(0UL, _netThread, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
                    }
                }
                TeardownNetResources()
            }
            if action == 2UL {
                return SipServiceProtocol.RpcOk
            }
            NetRestartCount = NetRestartCount + 1U
            return if StartNetService() {
                SipServiceProtocol.RpcOk
            } else {
                SipServiceProtocol.RpcErrIo
            }
        }
        return SipServiceProtocol.RpcErrInvalid
    }

    /// Cleanly shuts down resident NET.EXE and XHCI.EXE services and releases all handles, VMOs, and DeviceCap leases.
    public func ShutdownIoStack() void {
        if _netTask != 0UL {
            if NetHealthy != 0U && _netCtrlEp != 0UL {
                var r0 uint64 = 0UL
                var r1 uint64 = 0UL
                var r2 uint64 = 0UL
                var r3 uint64 = 0UL
                let _ = SipServiceProtocol.CallSessionBlocking(
                    _netCtrlEp,
                    NetCtrlRingBase,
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
                if _netThread != 0UL {
                    var wIdx uint64 = 0UL
                    let _ = SipAbi.WaitSetWait(0UL, _netThread, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
                }
            }
            TeardownNetResources()
        }

        if _usbTask != 0UL {
            if UsbHealthy != 0U && _usbCtrlEp != 0UL {
                var r0 uint64 = 0UL
                var r1 uint64 = 0UL
                var r2 uint64 = 0UL
                var r3 uint64 = 0UL
                let _ = SipServiceProtocol.CallSessionBlocking(
                    _usbCtrlEp,
                    UsbCtrlRingBase,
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
                if _usbThread != 0UL {
                    var wIdx uint64 = 0UL
                    let _ = SipAbi.WaitSetWait(0UL, _usbThread, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
                }
            }
            TeardownUsbResources()
        }
    }

    /// Launches XHCI.EXE, transfers its control ring and derived xHCI DeviceCap leases for all discovered controllers, and awaits its ready signal.
    /// @returns True when XHCI.EXE initialized at least one controller cleanly.
    private func StartUsbService() bool {
        if _xhciCount <= 0 {
            LastStartError = 0xDEAD6201UL
            return false
        }
        var mapped uint64 = 0UL
        var ctrlGrant uint64 = 0UL
        var devLeases[]uint64 = [4]uint64{}
        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        let devRights = rwGrant | SipAbi.RightsManage
        if SipAbi.VmoCreate(4096UL, out _usbCtrlRingVmo) != 0L || SipAbi.VmoMap(
            0UL,
            _usbCtrlRingVmo,
            UsbCtrlRingBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.VmoGrant(_usbCtrlRingVmo, rwGrant, out ctrlGrant) != 0L {
            if ctrlGrant != 0UL {
                let _ = SipAbi.CapRevoke(ctrlGrant, 1UL)
            }
            LastStartError = 0xDEAD6210UL
            TeardownUsbResources()
            return false
        }

        var gIdx int32 = 0
        while gIdx < _xhciCount {
            var lease uint64 = 0UL
            if SipAbi.CapGrant(_xhciRootDevCaps[gIdx], devRights, out lease) != 0L {
                let _ = SipAbi.CapRevoke(ctrlGrant, 1UL)
                var k int32 = 0
                while k < gIdx {
                    if devLeases[k] != 0UL {
                        let _ = SipAbi.CapRevoke(devLeases[k], 0UL)
                    }
                    k = k + 1
                }
                LastStartError = 0xDEAD6210UL
                TeardownUsbResources()
                return false
            }
            devLeases[gIdx] = lease
            gIdx = gIdx + 1
        }

        SipServiceProtocol.InitSessionRing(UsbCtrlRingBase, 1U)
        SipAbi.WriteU64(UsbCtrlRingBase + 0x20UL, 0UL)
        SipAbi.WriteU64(UsbCtrlRingBase + 0x28UL, _tscHz)
        SipAbi.WriteU64(UsbCtrlRingBase + 0x30UL, uint64(_xhciCount))
        SipAbi.WriteU64(UsbCtrlRingBase + 0x38UL, 0UL)
        gIdx = 0
        while gIdx < _xhciCount {
            SipAbi.WriteU64(UsbCtrlRingBase + UsbCtrlBarSizesOffset + (uint64(gIdx) * 8UL), _xhciBar0Sizes[gIdx])
            gIdx = gIdx + 1
        }
        SipAbi.MemoryFence()

        UsbLaunchTag = 0x3E010001UL + uint64(UsbRestartCount)
        if !Ring3PeChildLauncher.LaunchPeChildAtBase(
            _usbImgVmo,
            _usbImgBytes,
            0UL,
            _faultEp,
            UsbLaunchTag,
            UsbRelocatedBase,
            _trackedHandlesBase + 0x500UL,
            out _usbTrackedCount,
            out _usbTask,
            out _usbThread,
            out _usbCtrlEp,
            out _usbBootRingVmo
        ) {
            let _ = SipAbi.CapRevoke(ctrlGrant, 1UL)
            gIdx = 0
            while gIdx < _xhciCount {
                if devLeases[gIdx] != 0UL {
                    let _ = SipAbi.CapRevoke(devLeases[gIdx], 0UL)
                }
                gIdx = gIdx + 1
            }
            LastStartError = 0xDEAD6211UL
            TeardownUsbResources()
            return false
        }

        if !SipServiceProtocol.SendHandleBlocking(_usbCtrlEp, ctrlGrant) {
            LastStartError = 0xDEAD6212UL
            TeardownUsbResources()
            return false
        }
        gIdx = 0
        while gIdx < _xhciCount {
            if !SipServiceProtocol.SendHandleBlocking(_usbCtrlEp, devLeases[gIdx]) {
                LastStartError = 0xDEAD6212UL
                TeardownUsbResources()
                return false
            }
            gIdx = gIdx + 1
        }

        var wIdx uint64 = 0UL
        let _ = SipAbi.WaitSetWait(0UL, _usbCtrlEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
        SipAbi.MemoryFence()
        let stWord = SipAbi.ReadU64(UsbCtrlRingBase + 0x20UL)
        if stWord != 1UL {
            LastStartError = if stWord != 0UL {
                stWord
            } else {
                0xDEAD6213UL
            }
            TeardownUsbResources()
            return false
        }

        UsbMassStorageReady = if SipAbi.ReadU64(UsbCtrlRingBase + 0x38UL) != 0UL {
            1U
        } else {
            0U
        }
        UsbHealthy = 1U
        return true
    }

    /// Launches NET.EXE, transfers its control ring and derived virtio-net-pci DeviceCap lease, and awaits its ready signal.
    /// @returns True when NET.EXE initialized virtio-net-pci behind VT-d cleanly.
    private func StartNetService() bool {
        var mapped uint64 = 0UL
        var ctrlGrant uint64 = 0UL
        var devLease uint64 = 0UL
        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        let devRights = rwGrant | SipAbi.RightsManage
        if SipAbi.VmoCreate(4096UL, out _netCtrlRingVmo) != 0L || SipAbi.VmoMap(
            0UL,
            _netCtrlRingVmo,
            NetCtrlRingBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.VmoGrant(_netCtrlRingVmo, rwGrant, out ctrlGrant) != 0L || SipAbi.CapGrant(
            _netRootDevCap,
            devRights,
            out devLease
        ) != 0L {
            if ctrlGrant != 0UL {
                let _ = SipAbi.CapRevoke(ctrlGrant, 1UL)
            }
            LastStartError = 0xDEAD6220UL
            TeardownNetResources()
            return false
        }

        SipServiceProtocol.InitSessionRing(NetCtrlRingBase, 1U)
        SipAbi.WriteU64(NetCtrlRingBase + 0x20UL, 0UL)
        SipAbi.MemoryFence()

        NetLaunchTag = 0x3E020001UL + uint64(NetRestartCount)
        if !Ring3PeChildLauncher.LaunchPeChildAtBase(
            _netImgVmo,
            _netImgBytes,
            0UL,
            _faultEp,
            NetLaunchTag,
            NetRelocatedBase,
            _trackedHandlesBase + 0x600UL,
            out _netTrackedCount,
            out _netTask,
            out _netThread,
            out _netCtrlEp,
            out _netBootRingVmo
        ) {
            let _ = SipAbi.CapRevoke(ctrlGrant, 1UL)
            let _ = SipAbi.CapRevoke(devLease, 0UL)
            LastStartError = 0xDEAD6221UL
            TeardownNetResources()
            return false
        }

        if !SipServiceProtocol.SendHandleBlocking(_netCtrlEp, ctrlGrant) || !SipServiceProtocol.SendHandleBlocking(
            _netCtrlEp,
            devLease
        ) {
            LastStartError = 0xDEAD6222UL
            TeardownNetResources()
            return false
        }

        var wIdx uint64 = 0UL
        let _ = SipAbi.WaitSetWait(0UL, _netCtrlEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out wIdx)
        SipAbi.MemoryFence()
        let stWord = SipAbi.ReadU64(NetCtrlRingBase + 0x20UL)
        if stWord != 1UL {
            LastStartError = if stWord != 0UL {
                stWord
            } else {
                0xDEAD6223UL
            }
            TeardownNetResources()
            return false
        }

        NetHealthy = 1U
        return true
    }

    /// Discovers all PCIe xHCI controllers in BasaltBootInfo (MSI-X first, up to four) and launches XHCI.EXE to drive them concurrently.
    /// @param bootInfoVaddr Mapped BasaltBootInfo virtual base address.
    /// @returns True when XHCI.EXE initialized cleanly across the discovered controllers.
    private func TryStartAnyXhciController(bootInfoVaddr uint64) bool {
        let devCount = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x28UL))
        let devTableOff = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x2CUL))
        _xhciCount = 0
        var pass uint32 = 0U
        while pass < 2U && _xhciCount < MaxXhciControllers {
            let wantMsix = pass == 0U
            var i uint64 = 0UL
            while i < devCount && _xhciCount < MaxXhciControllers {
                let entry = bootInfoVaddr + devTableOff + (i * 128UL)
                let devCap = SipAbi.ReadU64(entry + 0x00UL)
                let classRev = SipAbi.ReadU32(entry + 0x10UL)
                let msixCount = uint64(SipAbi.ReadU16(entry + 0x14UL))
                let bar0Size = SipAbi.ReadU64(entry + 0x28UL)
                let hasMsix = msixCount > 0UL
                if devCap != 0UL && (classRev >> 8) == 0x0C0330U && bar0Size >= 0x2000UL && hasMsix == wantMsix {
                    _xhciRootDevCaps[_xhciCount] = devCap
                    _xhciBar0Sizes[_xhciCount] = bar0Size
                    _xhciCount = _xhciCount + 1
                }
                i = i + 1UL
            }
            pass = pass + 1U
        }
        if _xhciCount == 0 {
            if LastStartError == 0UL {
                LastStartError = 0xDEAD6201UL
            }
            return false
        }
        return StartUsbService()
    }

    /// Scans the BasaltBootInfo PCIe device directory for an endpoint matching class/subclass/prog-if and optional vendor ID.
    /// @param bootInfoVaddr Mapped BasaltBootInfo virtual base address.
    /// @param classCode24 Expected 24-bit (class << 16 | subclass << 8 | progIf) value.
    /// @param classMask24 Bitmask applied to the 24-bit class code before comparison.
    /// @param requiredVendor Required PCI Vendor ID, or 0 to accept any vendor.
    /// @param outRootDevCap Receives the root DeviceCap handle from BasaltBootInfo.
    /// @returns True when a matching PCIe device was found.
    private func FindBootDeviceByClass(
        bootInfoVaddr uint64,
        classCode24 uint32,
        classMask24 uint32,
        requiredVendor uint16,
        out outRootDevCap uint64
    ) bool {
        outRootDevCap = 0UL
        let devCount = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x28UL))
        let devTableOff = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x2CUL))
        var i uint64 = 0UL
        while i < devCount {
            let entry = bootInfoVaddr + devTableOff + (i * 128UL)
            let devCap = SipAbi.ReadU64(entry + 0x00UL)
            let vendorId = SipAbi.ReadU16(entry + 0x0CUL)
            let classRev = SipAbi.ReadU32(entry + 0x10UL)
            let cls24 = classRev >> 8
            if devCap != 0UL &&
                (cls24 & classMask24) == classCode24 &&
                (requiredVendor == 0U || vendorId == requiredVendor) {
                outRootDevCap = devCap
                return true
            }
            i = i + 1UL
        }
        return false
    }

    /// Revokes all active xHCI DeviceCap leases and reclaims all XHCI.EXE handles and tracked section VMOs.
    private func TeardownUsbResources() void {
        UsbHealthy = 0U
        UsbMassStorageReady = 0U
        var xIdx int32 = 0
        while xIdx < _xhciCount {
            if _xhciRootDevCaps[xIdx] != 0UL {
                let _ = SipAbi.CapRevoke(_xhciRootDevCaps[xIdx], 0UL)
            }
            xIdx = xIdx + 1
        }
        if _usbThread != 0UL {
            let _ = SipAbi.CapRevoke(_usbThread, 0UL)
            _usbThread = 0UL
        }
        if _usbTask != 0UL {
            let _ = SipAbi.CapRevoke(_usbTask, 0UL)
            _usbTask = 0UL
        }
        if _usbCtrlEp != 0UL {
            let _ = SipAbi.CapRevoke(_usbCtrlEp, 0UL)
            _usbCtrlEp = 0UL
        }
        if _usbBootRingVmo != 0UL {
            let _ = SipAbi.CapRevoke(_usbBootRingVmo, 1UL)
            _usbBootRingVmo = 0UL
        }
        if _usbCtrlRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _usbCtrlRingVmo, UsbCtrlRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_usbCtrlRingVmo, 1UL)
            _usbCtrlRingVmo = 0UL
        }
        if _usbTrackedCount > 0UL {
            Ring3PeChildLauncher.CleanupTrackedVmos(_trackedHandlesBase + 0x500UL, _usbTrackedCount)
            _usbTrackedCount = 0UL
        }
    }

    /// Revokes the active virtio-net-pci DeviceCap lease and reclaims all NET.EXE handles and tracked section VMOs.
    private func TeardownNetResources() void {
        NetHealthy = 0U
        if _netRootDevCap != 0UL {
            let _ = SipAbi.CapRevoke(_netRootDevCap, 0UL)
        }
        if _netThread != 0UL {
            let _ = SipAbi.CapRevoke(_netThread, 0UL)
            _netThread = 0UL
        }
        if _netTask != 0UL {
            let _ = SipAbi.CapRevoke(_netTask, 0UL)
            _netTask = 0UL
        }
        if _netCtrlEp != 0UL {
            let _ = SipAbi.CapRevoke(_netCtrlEp, 0UL)
            _netCtrlEp = 0UL
        }
        if _netBootRingVmo != 0UL {
            let _ = SipAbi.CapRevoke(_netBootRingVmo, 1UL)
            _netBootRingVmo = 0UL
        }
        if _netCtrlRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _netCtrlRingVmo, NetCtrlRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_netCtrlRingVmo, 1UL)
            _netCtrlRingVmo = 0UL
        }
        if _netTrackedCount > 0UL {
            Ring3PeChildLauncher.CleanupTrackedVmos(_trackedHandlesBase + 0x600UL, _netTrackedCount)
            _netTrackedCount = 0UL
        }
    }
}
