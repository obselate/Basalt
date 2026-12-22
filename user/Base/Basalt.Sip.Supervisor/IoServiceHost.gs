package Basalt.Sip.Supervisor

import Basalt.Sip.Common

/// Supervises the Ring-3 USB xHCI HID/block/Ethernet driver (XHCI.EXE) and multi-NIC IPv4/IPv6/TLS 1.3 network service (NET.EXE), handling discovery, brokering, fault respawns, and shutdown.
public shared class IoServiceHost {
    /// Relocated virtual base address for supervised XHCI.EXE.
    private const UsbRelocatedBase uint64 = 0x0000000440000000UL

    /// Relocated virtual base address for supervised NET.EXE.
    private const NetRelocatedBase uint64 = 0x0000000480000000UL

    /// Virtual base address for the 4 KB XHCI.EXE control session ring.
    private const UsbCtrlRingBase uint64 = 0x00000080200C0000UL

    /// Byte offset inside the XHCI.EXE control ring storing per-controller BAR 0 byte lengths (4 x 8 bytes).
    private const UsbCtrlBarSizesOffset uint64 = 0x900UL

    /// Maximum PCIe xHCI controllers concurrently leased to XHCI.EXE.
    private const MaxXhciControllers int32 = 4

    /// Virtual base address for the 4 KB NET.EXE control session ring.
    private const NetCtrlRingBase uint64 = 0x00000080200D0000UL

    /// Temporary virtual base address used to initialize the 128 KB NET.USB packet ring header before transfer.
    private const UsbNetRingInitBase uint64 = 0x0000008020100000UL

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

    /// USB Ethernet adapter kind reported by XHCI.EXE (NicKindUsbCdcEcm, NicKindUsbCdcNcm, or 0 if absent).
    public var UsbNetKind uint32 = 0U

    /// 48-bit MAC address reported by XHCI.EXE for the attached USB Ethernet adapter.
    public var UsbNetMac48 uint64 = 0UL

    /// Packed USB vendor and product identifier ((pid << 16) | vid) reported by XHCI.EXE.
    public var UsbNetVendorDeviceId uint64 = 0UL

    /// Non-zero when NET.EXE is online and healthy.
    public var NetHealthy uint32 = 0U

    /// Non-zero when a supported PCIe or USB Ethernet NIC was discovered.
    public var NetPresent uint32 = 0U

    /// Last startup diagnostic failure code recorded by StartIoStack.
    public var LastStartError uint64 = 0UL

    /// Calibrated TSC frequency in Hz from BasaltBootInfo passed to XHCI.EXE for bounded timeouts.
    private var _tscHz uint64 = 2000000000UL

    /// Mapped readable virtual address of BasaltBootPlatformExt forwarded to NET.EXE at startup, or 0 if absent.
    private var _platformExtVaddr uint64 = 0UL

    /// Non-zero when profile=hwcheck read-only lockout is active for XHCI.EXE.
    private var _readOnlyCompat uint32 = 0U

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

    /// Root DeviceCap handle for the discovered PCIe Ethernet NIC.
    private var _netRootDevCap uint64 = 0UL

    /// Driver kind constant for the discovered PCIe Ethernet NIC, or NicKindNone if absent.
    private var _netPciKind uint32 = 0U

    /// PCI Vendor ID of the discovered PCIe Ethernet NIC.
    private var _netVendorId uint16 = 0U

    /// PCI Device ID of the discovered PCIe Ethernet NIC.
    private var _netDeviceId uint16 = 0U

    /// Page-rounded BAR 0 byte length of the discovered PCIe Ethernet NIC.
    private var _netBar0Size uint64 = 0UL

    /// Page-rounded BAR 2 byte length of the discovered PCIe Ethernet NIC.
    private var _netBar2Size uint64 = 0UL

    /// Page-rounded BAR 4 byte length of the discovered PCIe Ethernet NIC.
    private var _netBar4Size uint64 = 0UL

    /// MSI-X vector count of the discovered PCIe Ethernet NIC.
    private var _netMsixVectors uint64 = 0UL

    /// Non-zero when NET.EXE is bridged to a USB Ethernet adapter hosted by XHCI.EXE.
    private var _netUseUsbBridge uint32 = 0U

    /// Non-zero when NET.EXE is bridged to an external L2 Ethernet packet ring owned by a dynamic packaged network driver.
    private var _netUseExtBridge uint32 = 0U

    /// Dynamic service slot index currently owning the external L2 Ethernet bridge, or -1 when inactive.
    private var _extBridgeOwnerSlot int32 = -1

    /// 48-bit MAC address reported by the active external L2 Ethernet bridge package.
    private var _extBridgeMac48 uint64 = 0UL

    /// Packed vendor and device identifier reported by the active external L2 Ethernet bridge package.
    private var _extBridgeVidDid uint64 = 0UL

    /// Pending NET.EXE-side channel endpoint handle staged for StartNetService when launching an external bridge.
    private var _extPendingEp uint64 = 0UL

    /// Pending NET.EXE-side 128 KB packet ring VMO grant staged for StartNetService when launching an external bridge.
    private var _extPendingRingGrant uint64 = 0UL

    /// Supervisor-owned 128 KB shared packet ring VMO connecting XHCI.EXE and NET.EXE when using USB Ethernet.
    private var _usbNetRingVmo uint64 = 0UL

    /// Supervisor-owned 4 KB channel ring VMO backing the NET.USB notification channel pair.
    private var _usbNetChanVmo uint64 = 0UL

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

    /// Supervisor-owned 4 KB control session ring VMO for XHCI.EXE.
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

    /// Supervisor-owned 4 KB control session ring VMO for NET.EXE.
    private var _netCtrlRingVmo uint64 = 0UL

    /// Tracked PE section VMO count for NET.EXE at +0x600.
    private var _netTrackedCount uint64 = 0UL

    /// Discovers PCIe xHCI and supported PCIe or USB Ethernet NICs from BasaltBootInfo and boots XHCI.EXE and NET.EXE.
    /// @param bootInfoVaddr Mapped virtual base address of BasaltBootInfo v1.
    /// @param faultEp Supervisor fault channel endpoint handle.
    /// @param trackedHandlesBase Virtual base address of ServiceBus TrackedHandlesBase VMO.
    /// @returns True when XHCI.EXE and any discovered network service initialized and signaled ready.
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
        UsbNetKind = 0U
        UsbNetMac48 = 0UL
        UsbNetVendorDeviceId = 0UL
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
        _netPciKind = InputNetworkProtocol.NicKindNone
        _netVendorId = 0U
        _netDeviceId = 0U
        _netBar0Size = 0UL
        _netBar2Size = 0UL
        _netBar4Size = 0UL
        _netMsixVectors = 0UL
        _netUseUsbBridge = 0U
        _netUseExtBridge = 0U
        _extBridgeOwnerSlot = -1
        _extBridgeMac48 = 0UL
        _extBridgeVidDid = 0UL
        _extPendingEp = 0UL
        _extPendingRingGrant = 0UL
        _netImgVmo = 0UL
        _netImgBytes = 0UL
        LastStartError = 0UL
        _readOnlyCompat = uint32((SipAbi.ReadU8(bootInfoVaddr + 0x1FUL) >> 5) & 1U)
        let rawTsc = SipAbi.ReadU64(bootInfoVaddr + 0x10UL)
        _tscHz = if rawTsc >= 1000000UL {
            rawTsc
        } else {
            2000000000UL
        }
        _platformExtVaddr = HardwareCsprng.FindPlatformExt(bootInfoVaddr)

        if FindSupportedPciNic(bootInfoVaddr) {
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
        let _ = SupervisorProgram.FindBootImage(
            bootInfoVaddr,
            InputNetworkProtocol.ImageTagNet,
            out _netImgVmo,
            out _netImgBytes
        )

        if !TryStartAnyXhciController(bootInfoVaddr) {
            ShutdownIoStack()
            return false
        }
        if NetPresent == 0U && UsbNetKind != InputNetworkProtocol.NicKindNone {
            NetPresent = 1U
            _netUseUsbBridge = 1U
        }
        if NetPresent != 0U {
            if _netImgVmo == 0UL || _netImgBytes == 0UL {
                LastStartError = 0xDEAD6203UL
                ShutdownIoStack()
                return false
            }
            if !StartNetService() {
                ShutdownIoStack()
                return false
            }
        }
        return true
    }

    /// Forwards a brokered client session endpoint and ring VMO grant to XHCI.EXE ("HID.IN").
    /// @param serverEp Server-side client channel endpoint handle.
    /// @param serverRingGrant Derived RW client session ring VMO grant.
    /// @param reqId Monotonic control-RPC correlation identifier.
    /// @param callerCapMask Supervisor-stamped caller capability mask passed in `arg0`.
    /// @returns RpcOk when XHCI.EXE accepted the client session.
    public func AcceptUsbClient(serverEp uint64, serverRingGrant uint64, reqId uint64, callerCapMask uint64) int32 {
        if UsbHealthy == 0U || _usbCtrlEp == 0UL {
            let _ = SipAbi.CapRevoke(serverEp, 0UL)
            let _ = SipAbi.CapRevoke(serverRingGrant, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }
        if !SipServiceProtocol.SendHandleBlocking(_usbCtrlEp, serverEp) {
            let _ = SipAbi.CapRevoke(serverEp, 0UL)
            let _ = SipAbi.CapRevoke(serverRingGrant, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }
        if !SipServiceProtocol.SendHandleBlocking(_usbCtrlEp, serverRingGrant) {
            let _ = SipAbi.CapRevoke(serverRingGrant, 1UL)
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
            UsbSessions = UsbSessions + 1U
        }
        return st
    }

    /// Forwards a brokered block client session endpoint and ring VMO grant to XHCI.EXE ("BLK.USB").
    /// @param serverEp Server-side client channel endpoint handle.
    /// @param serverRingGrant Derived RW client session ring VMO grant.
    /// @param reqId Monotonic control-RPC correlation identifier.
    /// @param isAdmin True to authorize read-only admin disk layout inspection on the accepted session.
    /// @param callerCapMask Supervisor-stamped caller capability mask passed in `arg0`.
    /// @returns RpcOk when XHCI.EXE accepted the USB mass-storage client session.
    public func AcceptUsbBlockClient(
        serverEp uint64,
        serverRingGrant uint64,
        reqId uint64,
        isAdmin bool,
        callerCapMask uint64
    ) int32 {
        if UsbHealthy == 0U || UsbMassStorageReady == 0U || _usbCtrlEp == 0UL {
            let _ = SipAbi.CapRevoke(serverEp, 0UL)
            let _ = SipAbi.CapRevoke(serverRingGrant, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }
        if !SipServiceProtocol.SendHandleBlocking(_usbCtrlEp, serverEp) {
            let _ = SipAbi.CapRevoke(serverEp, 0UL)
            let _ = SipAbi.CapRevoke(serverRingGrant, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }
        if !SipServiceProtocol.SendHandleBlocking(_usbCtrlEp, serverRingGrant) {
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
            _usbCtrlEp,
            UsbCtrlRingBase,
            SipServiceProtocol.CtrlOpAcceptBlockClient,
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
            UsbBlockSessions = UsbBlockSessions + 1U
        }
        return st
    }

    /// Forwards a brokered client session endpoint and ring VMO grant to NET.EXE ("NET.IP").
    /// @param serverEp Server-side client channel endpoint handle.
    /// @param serverRingGrant Derived RW client session ring VMO grant.
    /// @param reqId Monotonic control-RPC correlation identifier.
    /// @param callerCapMask Supervisor-stamped caller capability mask passed in `arg0`.
    /// @returns RpcOk when NET.EXE accepted the client session.
    public func AcceptNetClient(serverEp uint64, serverRingGrant uint64, reqId uint64, callerCapMask uint64) int32 {
        if NetHealthy == 0U || _netCtrlEp == 0UL {
            let _ = SipAbi.CapRevoke(serverEp, 0UL)
            let _ = SipAbi.CapRevoke(serverRingGrant, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }
        if !SipServiceProtocol.SendHandleBlocking(_netCtrlEp, serverEp) {
            let _ = SipAbi.CapRevoke(serverEp, 0UL)
            let _ = SipAbi.CapRevoke(serverRingGrant, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }
        if !SipServiceProtocol.SendHandleBlocking(_netCtrlEp, serverRingGrant) {
            let _ = SipAbi.CapRevoke(serverRingGrant, 1UL)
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
            NetSessions = NetSessions + 1U
        }
        return st
    }

    /// Respawns XHCI.EXE after a supervised fault notification and reattaches NET.EXE if bridged over USB Ethernet.
    /// @returns True when the replacement XHCI.EXE initialized cleanly.
    public func RespawnUsbDriver() bool {
        UsbHealthy = 0U
        TeardownUsbResources()
        UsbRestartCount = UsbRestartCount + 1U
        let ok = StartUsbService()
        if ok && _netUseUsbBridge != 0U && UsbNetKind != InputNetworkProtocol.NicKindNone && _netTask != 0UL {
            let _ = RespawnNetDriver()
        }
        return ok
    }

    /// Returns the root DeviceCap handle of the Base OS wired PCIe NIC claimed by IoServiceHost, or 0 if absent.
    /// @returns Claimed wired PCIe NIC root DeviceCap handle, or 0.
    public func ClaimedPciNicRootDevCap() uint64 -> _netRootDevCap

    /// Attaches an external 128 KB L2 Ethernet packet ring from a packaged network driver and starts NET.EXE on demand when no wired or USB NIC is active.
    /// @param ownerSlot Dynamic service slot index owning the bridge.
    /// @param netSideEp Channel endpoint handle to transfer to NET.EXE for packet notifications.
    /// @param netRingGrant Derived RW VMO grant to the caller's 128 KB UsbNetRingMagic packet ring.
    /// @param mac48 48-bit Ethernet MAC address packed little-endian.
    /// @param vendorDeviceId Packed vendor and device identifier for status reporting.
    /// @returns RpcOk on clean attachment, RpcErrExists when another link is already active, or an explicit error code.
    public func AttachExternalNetBridge(
        ownerSlot int32,
        netSideEp uint64,
        netRingGrant uint64,
        mac48 uint64,
        vendorDeviceId uint64
    ) int32 {
        if netSideEp == 0UL || netRingGrant == 0UL || mac48 == 0UL || _netImgVmo == 0UL || _netImgBytes == 0UL {
            if netSideEp != 0UL {
                let _ = SipAbi.CapRevoke(netSideEp, 0UL)
            }
            if netRingGrant != 0UL {
                let _ = SipAbi.CapRevoke(netRingGrant, 1UL)
            }
            return SipServiceProtocol.RpcErrInvalid
        }
        if _netRootDevCap != 0UL || _netUseUsbBridge != 0U {
            let _ = SipAbi.CapRevoke(netSideEp, 0UL)
            let _ = SipAbi.CapRevoke(netRingGrant, 1UL)
            return SipServiceProtocol.RpcErrExists
        }
        if _netUseExtBridge != 0U {
            if _extBridgeOwnerSlot != ownerSlot {
                let _ = SipAbi.CapRevoke(netSideEp, 0UL)
                let _ = SipAbi.CapRevoke(netRingGrant, 1UL)
                return SipServiceProtocol.RpcErrExists
            }
            DetachExternalNetBridge(ownerSlot)
        }

        _netUseExtBridge = 1U
        _extBridgeOwnerSlot = ownerSlot
        _extBridgeMac48 = mac48
        _extBridgeVidDid = vendorDeviceId
        _extPendingEp = netSideEp
        _extPendingRingGrant = netRingGrant
        NetPresent = 1U
        if !StartNetService() {
            NetPresent = 0U
            _netUseExtBridge = 0U
            _extBridgeOwnerSlot = -1
            _extBridgeMac48 = 0UL
            _extBridgeVidDid = 0UL
            return SipServiceProtocol.RpcErrIo
        }
        return SipServiceProtocol.RpcOk
    }

    /// Gracefully stops NET.EXE and clears external bridge state when the owning dynamic network package stops, crashes, or is removed.
    /// @param ownerSlot Owning dynamic service slot index, or -1 to force detach unconditionally.
    public func DetachExternalNetBridge(ownerSlot int32) void {
        if _netUseExtBridge == 0U {
            return
        }
        if ownerSlot >= 0 && _extBridgeOwnerSlot != ownerSlot {
            return
        }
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
        _netUseExtBridge = 0U
        _extBridgeOwnerSlot = -1
        _extBridgeMac48 = 0UL
        _extBridgeVidDid = 0UL
        NetPresent = 0U
    }

    /// Respawns NET.EXE after a supervised fault notification.
    /// @returns True when the replacement NET.EXE initialized cleanly.
    public func RespawnNetDriver() bool {
        NetHealthy = 0U
        TeardownNetResources()
        if _netUseExtBridge != 0U {
            _netUseExtBridge = 0U
            _extBridgeOwnerSlot = -1
            _extBridgeMac48 = 0UL
            _extBridgeVidDid = 0UL
            NetPresent = 0U
            return false
        }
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
        if NetPresent == 0U || (_netRootDevCap == 0UL && _netUseUsbBridge == 0U && _netUseExtBridge == 0U) {
            return SipServiceProtocol.RpcErrNotFound
        }
        if _netUseExtBridge != 0U {
            if action == 2UL {
                DetachExternalNetBridge(-1)
                return SipServiceProtocol.RpcOk
            }
            if action == 1UL && NetHealthy != 0U {
                return SipServiceProtocol.RpcOk
            }
            return SipServiceProtocol.RpcErrDenied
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
        _netUseExtBridge = 0U
        _extBridgeOwnerSlot = -1
        _extBridgeMac48 = 0UL
        _extBridgeVidDid = 0UL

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
        SipAbi.WriteU64(
            UsbCtrlRingBase + 0x20UL,
            if _readOnlyCompat != 0U {
                2UL
            } else {
                0UL
            }
        )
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
        UsbNetKind = uint32(SipAbi.ReadU64(UsbCtrlRingBase + 0x40UL))
        UsbNetMac48 = SipAbi.ReadU64(UsbCtrlRingBase + 0x48UL)
        UsbNetVendorDeviceId = SipAbi.ReadU64(UsbCtrlRingBase + 0x50UL)
        UsbHealthy = 1U
        return true
    }

    /// Forwards a NET.USB packet bridge channel endpoint and 128 KB ring VMO grant to XHCI.EXE.
    /// @param xhciEp Channel endpoint handle owned by XHCI.EXE for NET.USB notifications.
    /// @param xhciRingGrant Derived RW grant for the 128 KB NET.USB packet ring VMO.
    /// @param reqId Monotonic control-RPC correlation identifier.
    /// @returns RpcOk when XHCI.EXE accepted and mapped the NET.USB bridge.
    private func AcceptUsbNetBridge(xhciEp uint64, xhciRingGrant uint64, reqId uint64) int32 {
        if UsbHealthy == 0U || UsbNetKind == InputNetworkProtocol.NicKindNone || _usbCtrlEp == 0UL {
            let _ = SipAbi.CapRevoke(xhciEp, 0UL)
            let _ = SipAbi.CapRevoke(xhciRingGrant, 1UL)
            return SipServiceProtocol.RpcErrPeerClosed
        }
        if !SipServiceProtocol.SendHandleBlocking(_usbCtrlEp, xhciEp) || !SipServiceProtocol.SendHandleBlocking(
            _usbCtrlEp,
            xhciRingGrant
        ) {
            return SipServiceProtocol.RpcErrPeerClosed
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        return SipServiceProtocol.CallSessionBlocking(
            _usbCtrlEp,
            UsbCtrlRingBase,
            SipServiceProtocol.CtrlOpAcceptNetClient,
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
    }

    /// Launches NET.EXE, transfers its control ring and either a PCIe NIC DeviceCap lease or a NET.USB packet bridge, and awaits its ready signal.
    /// @returns True when NET.EXE initialized its active network backend cleanly.
    private func StartNetService() bool {
        var mapped uint64 = 0UL
        var ctrlGrant uint64 = 0UL
        var devLease uint64 = 0UL
        var usbNetXhciEp uint64 = 0UL
        var usbNetNetEp uint64 = 0UL
        var usbNetXhciGrant uint64 = 0UL
        var usbNetNetGrant uint64 = 0UL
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
            SipAbi.VmoGrant(_netCtrlRingVmo, rwGrant, out ctrlGrant) != 0L {
            if ctrlGrant != 0UL {
                let _ = SipAbi.CapRevoke(ctrlGrant, 1UL)
            }
            LastStartError = 0xDEAD6220UL
            TeardownNetResources()
            return false
        }

        if _netUseUsbBridge == 0U && _netUseExtBridge == 0U {
            if SipAbi.CapGrant(_netRootDevCap, devRights, out devLease) != 0L {
                let _ = SipAbi.CapRevoke(ctrlGrant, 1UL)
                LastStartError = 0xDEAD6220UL
                TeardownNetResources()
                return false
            }
        } else if _netUseExtBridge != 0U {
            usbNetNetEp = _extPendingEp
            usbNetNetGrant = _extPendingRingGrant
            _extPendingEp = 0UL
            _extPendingRingGrant = 0UL
            if usbNetNetEp == 0UL || usbNetNetGrant == 0UL {
                let _ = SipAbi.CapRevoke(ctrlGrant, 1UL)
                if usbNetNetEp != 0UL {
                    let _ = SipAbi.CapRevoke(usbNetNetEp, 0UL)
                }
                if usbNetNetGrant != 0UL {
                    let _ = SipAbi.CapRevoke(usbNetNetGrant, 1UL)
                }
                LastStartError = 0xDEAD6227UL
                TeardownNetResources()
                return false
            }
        } else {
            var initMapped uint64 = 0UL
            if UsbHealthy == 0U || UsbNetKind == InputNetworkProtocol.NicKindNone || SipAbi.VmoCreate(
                InputNetworkProtocol.UsbNetRingVmoBytes,
                out _usbNetRingVmo
            ) != 0L ||
                SipAbi.VmoMap(
                0UL,
                _usbNetRingVmo,
                UsbNetRingInitBase,
                0UL,
                4096UL,
                SipAbi.ProtReadWrite,
                out initMapped
            ) != 0L {
                let _ = SipAbi.CapRevoke(ctrlGrant, 1UL)
                LastStartError = 0xDEAD6224UL
                TeardownNetResources()
                return false
            }
            SipAbi.MemZero(UsbNetRingInitBase, 4096UL)
            SipAbi.WriteU64(UsbNetRingInitBase + 0x00UL, InputNetworkProtocol.UsbNetRingMagic)
            SipAbi.WriteU64(UsbNetRingInitBase + 0x20UL, UsbNetMac48)
            SipAbi.MemoryFence()
            let _ = SipAbi.VmoUnmap(0UL, _usbNetRingVmo, UsbNetRingInitBase, 0UL, 4096UL)

            if SipAbi.VmoCreate(4096UL, out _usbNetChanVmo) != 0L || SipAbi.ChannelCreate(
                _usbNetChanVmo,
                16UL,
                out usbNetXhciEp,
                out usbNetNetEp
            ) != 0L ||
                SipAbi.VmoGrant(_usbNetRingVmo, rwGrant, out usbNetXhciGrant) != 0L || SipAbi.VmoGrant(
                _usbNetRingVmo,
                rwGrant,
                out usbNetNetGrant
            ) != 0L {
                let _ = SipAbi.CapRevoke(ctrlGrant, 1UL)
                if usbNetXhciEp != 0UL {
                    let _ = SipAbi.CapRevoke(usbNetXhciEp, 0UL)
                }
                if usbNetNetEp != 0UL {
                    let _ = SipAbi.CapRevoke(usbNetNetEp, 0UL)
                }
                if usbNetXhciGrant != 0UL {
                    let _ = SipAbi.CapRevoke(usbNetXhciGrant, 1UL)
                }
                if usbNetNetGrant != 0UL {
                    let _ = SipAbi.CapRevoke(usbNetNetGrant, 1UL)
                }
                LastStartError = 0xDEAD6225UL
                TeardownNetResources()
                return false
            }

            let bridgeSt = AcceptUsbNetBridge(usbNetXhciEp, usbNetXhciGrant, ServiceBus.AllocCtrlReqId())
            if bridgeSt != SipServiceProtocol.RpcOk {
                let _ = SipAbi.CapRevoke(ctrlGrant, 1UL)
                let _ = SipAbi.CapRevoke(usbNetNetEp, 0UL)
                let _ = SipAbi.CapRevoke(usbNetNetGrant, 1UL)
                LastStartError = 0xDEAD6226UL
                TeardownNetResources()
                return false
            }
        }

        let activeKind = if _netUseExtBridge != 0U {
            uint64(InputNetworkProtocol.NicKindExternalBridge)
        } else if _netUseUsbBridge != 0U {
            uint64(UsbNetKind)
        } else {
            uint64(_netPciKind)
        }
        let activeVidDid = if _netUseExtBridge != 0U {
            _extBridgeVidDid
        } else if _netUseUsbBridge != 0U {
            UsbNetVendorDeviceId
        } else {
            (uint64(_netDeviceId) << 16) | uint64(_netVendorId)
        }
        SipServiceProtocol.InitSessionRing(NetCtrlRingBase, 1U)
        SipAbi.WriteU64(NetCtrlRingBase + 0x20UL, 0UL)
        SipAbi.WriteU64(NetCtrlRingBase + 0x28UL, _tscHz)
        SipAbi.WriteU64(NetCtrlRingBase + 0x30UL, activeKind)
        SipAbi.WriteU64(NetCtrlRingBase + 0x38UL, activeVidDid)
        if _netUseExtBridge != 0U {
            SipAbi.WriteU64(NetCtrlRingBase + 0x40UL, _extBridgeMac48)
            SipAbi.WriteU64(NetCtrlRingBase + 0x48UL, 0UL)
            SipAbi.WriteU64(NetCtrlRingBase + 0x50UL, 0UL)
            SipAbi.WriteU64(NetCtrlRingBase + 0x58UL, 0UL)
        } else if _netUseUsbBridge != 0U {
            SipAbi.WriteU64(NetCtrlRingBase + 0x40UL, UsbNetMac48)
            SipAbi.WriteU64(NetCtrlRingBase + 0x48UL, 0UL)
            SipAbi.WriteU64(NetCtrlRingBase + 0x50UL, 0UL)
            SipAbi.WriteU64(NetCtrlRingBase + 0x58UL, 0UL)
        } else {
            SipAbi.WriteU64(NetCtrlRingBase + 0x40UL, _netBar0Size)
            SipAbi.WriteU64(NetCtrlRingBase + 0x48UL, _netBar2Size)
            SipAbi.WriteU64(NetCtrlRingBase + 0x50UL, _netBar4Size)
            SipAbi.WriteU64(NetCtrlRingBase + 0x58UL, _netMsixVectors)
        }
        HardwareCsprng.CopyPlatformExt(
            _platformExtVaddr,
            NetCtrlRingBase + SipServiceProtocol.PlatformExtCtrlRingOffset
        )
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
            if devLease != 0UL {
                let _ = SipAbi.CapRevoke(devLease, 0UL)
            }
            if usbNetNetEp != 0UL {
                let _ = SipAbi.CapRevoke(usbNetNetEp, 0UL)
            }
            if usbNetNetGrant != 0UL {
                let _ = SipAbi.CapRevoke(usbNetNetGrant, 1UL)
            }
            LastStartError = 0xDEAD6221UL
            TeardownNetResources()
            return false
        }

        var sentOk = SipServiceProtocol.SendHandleBlocking(_netCtrlEp, ctrlGrant)
        if sentOk {
            if _netUseUsbBridge == 0U && _netUseExtBridge == 0U {
                sentOk = SipServiceProtocol.SendHandleBlocking(_netCtrlEp, devLease)
            } else {
                sentOk = SipServiceProtocol.SendHandleBlocking(_netCtrlEp, usbNetNetEp) &&
                    SipServiceProtocol.SendHandleBlocking(_netCtrlEp, usbNetNetGrant)
            }
        }
        if !sentOk {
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

    /// Scans the BasaltBootInfo PCIe device directory for a supported Ethernet NIC (Intel e1000e, Intel igb/igc, Realtek PCIe, or VirtIO-Net).
    /// @param bootInfoVaddr Mapped BasaltBootInfo virtual base address.
    /// @returns True when a supported PCIe Ethernet NIC was found and its metadata cached.
    private func FindSupportedPciNic(bootInfoVaddr uint64) bool {
        let devCount = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x28UL))
        let devTableOff = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x2CUL))
        var i uint64 = 0UL
        while i < devCount {
            let entry = bootInfoVaddr + devTableOff + (i * 128UL)
            let devCap = SipAbi.ReadU64(entry + 0x00UL)
            let vendorId = SipAbi.ReadU16(entry + 0x0CUL)
            let deviceId = SipAbi.ReadU16(entry + 0x0EUL)
            let classRev = SipAbi.ReadU32(entry + 0x10UL)
            let msixCount = uint64(SipAbi.ReadU16(entry + 0x14UL))
            let bar0Size = SipAbi.ReadU64(entry + 0x28UL)
            let bar2Size = SipAbi.ReadU64(entry + 0x38UL)
            let bar4Size = SipAbi.ReadU64(entry + 0x48UL)
            let cls24 = classRev >> 8
            if devCap != 0UL && (cls24 & 0xFFFF00U) == 0x020000U {
                let kind = ClassifyPciNic(vendorId, deviceId, bar0Size, bar2Size, bar4Size)
                if kind != InputNetworkProtocol.NicKindNone {
                    _netRootDevCap = devCap
                    _netPciKind = kind
                    _netVendorId = vendorId
                    _netDeviceId = deviceId
                    _netBar0Size = bar0Size
                    _netBar2Size = bar2Size
                    _netBar4Size = bar4Size
                    _netMsixVectors = msixCount
                    return true
                }
            }
            i = i + 1UL
        }
        return false
    }

    /// Classifies a PCIe Ethernet controller into its Basalt Ring-3 driver kind using PCI vendor, device, and BAR layout.
    /// @param vendorId PCI Vendor ID.
    /// @param deviceId PCI Device ID.
    /// @param bar0Size Page-rounded BAR 0 byte length.
    /// @param bar2Size Page-rounded BAR 2 byte length.
    /// @param bar4Size Page-rounded BAR 4 byte length.
    /// @returns Matching InputNetworkProtocol.NicKind* constant, or NicKindNone if unsupported.
    private func ClassifyPciNic(
        vendorId uint16,
        deviceId uint16,
        bar0Size uint64,
        bar2Size uint64,
        bar4Size uint64
    ) uint32 {
        if vendorId == 0x1AF4U {
            return if bar4Size >= 0x1000UL || bar0Size >= 0x1000UL {
                InputNetworkProtocol.NicKindVirtio
            } else {
                InputNetworkProtocol.NicKindNone
            }
        }
        if vendorId == 0x8086U {
            if bar0Size < 0x10000UL {
                return InputNetworkProtocol.NicKindNone
            }
            if deviceId == 0x10C9U ||
                deviceId == 0x1521U ||
                (deviceId >= 0x1533U && deviceId <= 0x1539U) ||
                deviceId == 0x15F2U ||
                deviceId == 0x15F3U ||
                (deviceId >= 0x125BU && deviceId <= 0x125DU) ||
                deviceId == 0x5502U ||
                deviceId == 0x5503U {
                return InputNetworkProtocol.NicKindIntelIgbIgc
            }
            return InputNetworkProtocol.NicKindIntelE1000e
        }
        if vendorId == 0x10ECU {
            if bar2Size < 0x1000UL && bar0Size < 0x1000UL {
                return InputNetworkProtocol.NicKindNone
            }
            if deviceId == 0x8168U ||
                deviceId == 0x8161U ||
                deviceId == 0x8169U ||
                deviceId == 0x8136U ||
                deviceId == 0x8125U ||
                deviceId == 0x8126U ||
                deviceId == 0x3000U ||
                deviceId == 0x2600U {
                return InputNetworkProtocol.NicKindRealtekPci
            }
        }
        return InputNetworkProtocol.NicKindNone
    }

    /// Revokes all active xHCI DeviceCap leases and reclaims all XHCI.EXE handles and tracked section VMOs.
    private func TeardownUsbResources() void {
        UsbHealthy = 0U
        UsbMassStorageReady = 0U
        UsbNetKind = 0U
        UsbNetMac48 = 0UL
        UsbNetVendorDeviceId = 0UL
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

    /// Revokes the active NIC DeviceCap lease or NET.USB bridge resources and reclaims all NET.EXE handles and tracked section VMOs.
    private func TeardownNetResources() void {
        NetHealthy = 0U
        if _extPendingEp != 0UL {
            let _ = SipAbi.CapRevoke(_extPendingEp, 0UL)
            _extPendingEp = 0UL
        }
        if _extPendingRingGrant != 0UL {
            let _ = SipAbi.CapRevoke(_extPendingRingGrant, 1UL)
            _extPendingRingGrant = 0UL
        }
        if _netRootDevCap != 0UL && _netUseUsbBridge == 0U && _netUseExtBridge == 0U {
            let _ = SipAbi.CapRevoke(_netRootDevCap, 0UL)
        }
        if _usbNetChanVmo != 0UL {
            let _ = SipAbi.CapRevoke(_usbNetChanVmo, 1UL)
            _usbNetChanVmo = 0UL
        }
        if _usbNetRingVmo != 0UL {
            let _ = SipAbi.CapRevoke(_usbNetRingVmo, 1UL)
            _usbNetRingVmo = 0UL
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
