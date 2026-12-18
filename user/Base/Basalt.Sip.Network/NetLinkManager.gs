package Basalt.Sip.Network

import Basalt.Sip.Common

/// Unified L2 Ethernet link manager abstracting VirtIO-Net, Intel e1000e, Intel igb/igc, Realtek PCIe, and USB CDC-ECM/NCM adapters behind one zero-copy frame interface.
public shared class NetLinkManager {
    /// Virtual base address of the dedicated 4 KB Ethernet TX assembly scratch buffer usable across all NIC backends.
    public const TxBuildScratchVirt uint64 = 0x0000008001020000UL

    /// Active NIC driver kind constant from InputNetworkProtocol.NicKind*.
    public var ActiveNicKind uint32 = 0U

    /// Hardware 48-bit Ethernet MAC address packed little-endian.
    public var Mac48 uint64 = 0UL

    /// Packed Vendor/Device identifier reported by the active NIC backend.
    public var VendorDeviceId uint64 = 0UL

    /// Kernel-mediated RX interrupt or NET.USB notification handle for tickless WaitSetWait blocking.
    public var RxIrqHandle uint64 = 0UL

    /// Calibrated CPU TSC frequency in Hertz used for bounded protocol timeouts and TCP RTOs.
    public var TscHz uint64 = 2000000000UL

    /// Diagnostic initialization error code (0 on success).
    public var LastInitError uint64 = 0UL

    /// Backing 4 KB VMO handle for <see cref="TxBuildScratchVirt"/>.
    private var _scratchVmo uint64 = 0UL

    /// Cumulative number of Ethernet frames received across the active backend.
    public prop RxPackets uint64 {
        get {
            if ActiveNicKind == InputNetworkProtocol.NicKindVirtio {
                return VirtioNetDevice.RxPackets
            }
            if ActiveNicKind == InputNetworkProtocol.NicKindIntelE1000e {
                return IntelE1000eDevice.RxPackets
            }
            if ActiveNicKind == InputNetworkProtocol.NicKindIntelIgbIgc {
                return IntelIgbIgcDevice.RxPackets
            }
            if ActiveNicKind == InputNetworkProtocol.NicKindRealtekPci {
                return RealtekPciNicDevice.RxPackets
            }
            if ActiveNicKind == InputNetworkProtocol.NicKindUsbCdcEcm ||
                ActiveNicKind == InputNetworkProtocol.NicKindUsbCdcNcm ||
                ActiveNicKind == InputNetworkProtocol.NicKindExternalBridge {
                return UsbNetBridgeDevice.RxPackets
            }
            return 0UL
        }
    }

    /// Cumulative number of Ethernet frames transmitted across the active backend.
    public prop TxPackets uint64 {
        get {
            if ActiveNicKind == InputNetworkProtocol.NicKindVirtio {
                return VirtioNetDevice.TxPackets
            }
            if ActiveNicKind == InputNetworkProtocol.NicKindIntelE1000e {
                return IntelE1000eDevice.TxPackets
            }
            if ActiveNicKind == InputNetworkProtocol.NicKindIntelIgbIgc {
                return IntelIgbIgcDevice.TxPackets
            }
            if ActiveNicKind == InputNetworkProtocol.NicKindRealtekPci {
                return RealtekPciNicDevice.TxPackets
            }
            if ActiveNicKind == InputNetworkProtocol.NicKindUsbCdcEcm ||
                ActiveNicKind == InputNetworkProtocol.NicKindUsbCdcNcm ||
                ActiveNicKind == InputNetworkProtocol.NicKindExternalBridge {
                return UsbNetBridgeDevice.TxPackets
            }
            return 0UL
        }
    }

    /// Initializes the selected PCIe or USB Ethernet NIC backend and allocates the shared 4 KB TX assembly scratch VMO.
    /// @param nicKind InputNetworkProtocol.NicKind* selector passed by Supervisor.
    /// @param primaryHandle PCIe DeviceCap lease (for PCIe NICs) or NET.USB bridge channel endpoint (for USB NICs).
    /// @param secondaryHandle NET.USB 128 KB ring VMO grant (for USB NICs), or 0 for PCIe NICs.
    /// @param vendorDeviceId Packed vendor/device ID.
    /// @param argBar0OrMac BAR 0 size for PCIe NICs or 48-bit MAC address for USB NICs.
    /// @param bar2Size BAR 2 size for PCIe NICs.
    /// @param msixVectors MSI-X vector count for PCIe NICs.
    /// @param tscHz Calibrated TSC frequency in Hz.
    /// @returns True when the NIC initialized and entered active link state.
    public func Initialize(
        nicKind uint32,
        primaryHandle uint64,
        secondaryHandle uint64,
        vendorDeviceId uint64,
        argBar0OrMac uint64,
        bar2Size uint64,
        msixVectors uint64,
        tscHz uint64
    ) bool {
        ActiveNicKind = InputNetworkProtocol.NicKindNone
        Mac48 = 0UL
        VendorDeviceId = vendorDeviceId
        RxIrqHandle = 0UL
        LastInitError = 0UL
        TscHz = if tscHz >= 1000000UL {
            tscHz
        } else {
            2000000000UL
        }

        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out _scratchVmo) != 0L || SipAbi.VmoMap(
            0UL,
            _scratchVmo,
            TxBuildScratchVirt,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            LastInitError = 0xDEAD7150UL
            return false
        }

        var ok = false
        if nicKind == InputNetworkProtocol.NicKindVirtio || nicKind == InputNetworkProtocol.NicKindNone {
            ok = VirtioNetDevice.Initialize(primaryHandle)
            if ok {
                ActiveNicKind = InputNetworkProtocol.NicKindVirtio
                Mac48 = VirtioNetDevice.Mac48
                VendorDeviceId = if vendorDeviceId != 0UL {
                    vendorDeviceId
                } else {
                    VirtioNetDevice.VendorDeviceId
                }
                RxIrqHandle = VirtioNetDevice.RxIrqHandle
            } else {
                LastInitError = VirtioNetDevice.LastInitError
            }
        } else if nicKind == InputNetworkProtocol.NicKindIntelE1000e {
            ok = IntelE1000eDevice.Initialize(primaryHandle, vendorDeviceId, msixVectors)
            if ok {
                ActiveNicKind = InputNetworkProtocol.NicKindIntelE1000e
                Mac48 = IntelE1000eDevice.Mac48
                VendorDeviceId = IntelE1000eDevice.VendorDeviceId
                RxIrqHandle = IntelE1000eDevice.RxIrqHandle
            } else {
                LastInitError = IntelE1000eDevice.LastInitError
            }
        } else if nicKind == InputNetworkProtocol.NicKindIntelIgbIgc {
            ok = IntelIgbIgcDevice.Initialize(primaryHandle, vendorDeviceId, msixVectors)
            if ok {
                ActiveNicKind = InputNetworkProtocol.NicKindIntelIgbIgc
                Mac48 = IntelIgbIgcDevice.Mac48
                VendorDeviceId = IntelIgbIgcDevice.VendorDeviceId
                RxIrqHandle = IntelIgbIgcDevice.RxIrqHandle
            } else {
                LastInitError = IntelIgbIgcDevice.LastInitError
            }
        } else if nicKind == InputNetworkProtocol.NicKindRealtekPci {
            ok = RealtekPciNicDevice.Initialize(primaryHandle, vendorDeviceId, bar2Size)
            if ok {
                ActiveNicKind = InputNetworkProtocol.NicKindRealtekPci
                Mac48 = RealtekPciNicDevice.Mac48
                VendorDeviceId = RealtekPciNicDevice.VendorDeviceId
                RxIrqHandle = RealtekPciNicDevice.RxIrqHandle
            } else {
                LastInitError = RealtekPciNicDevice.LastInitError
            }
        } else if nicKind == InputNetworkProtocol.NicKindUsbCdcEcm ||
            nicKind == InputNetworkProtocol.NicKindUsbCdcNcm ||
            nicKind == InputNetworkProtocol
            .NicKindExternalBridge {
            ok = UsbNetBridgeDevice.Initialize(primaryHandle, secondaryHandle, argBar0OrMac, vendorDeviceId)
            if ok {
                ActiveNicKind = nicKind
                Mac48 = UsbNetBridgeDevice.Mac48
                VendorDeviceId = UsbNetBridgeDevice.VendorDeviceId
                RxIrqHandle = UsbNetBridgeDevice.RxIrqHandle
            } else {
                LastInitError = UsbNetBridgeDevice.LastInitError
            }
        } else {
            LastInitError = 0xDEAD7151UL
        }

        if !ok {
            Shutdown()
        }
        return ok
    }

    /// Transmits one raw L2 Ethernet II frame through the active NIC backend.
    /// @param ethPtr Virtual address of the Ethernet frame bytes.
    /// @param ethLen Exact byte length of the Ethernet frame (14..1522).
    /// @returns True when the frame transmitted cleanly.
    public func TransmitFrame(ethPtr uint64, ethLen uint32) bool {
        if ActiveNicKind == InputNetworkProtocol.NicKindVirtio {
            return VirtioNetDevice.TransmitFrame(ethPtr, ethLen)
        }
        if ActiveNicKind == InputNetworkProtocol.NicKindIntelE1000e {
            return IntelE1000eDevice.TransmitFrame(ethPtr, ethLen)
        }
        if ActiveNicKind == InputNetworkProtocol.NicKindIntelIgbIgc {
            return IntelIgbIgcDevice.TransmitFrame(ethPtr, ethLen)
        }
        if ActiveNicKind == InputNetworkProtocol.NicKindRealtekPci {
            return RealtekPciNicDevice.TransmitFrame(ethPtr, ethLen)
        }
        if ActiveNicKind == InputNetworkProtocol.NicKindUsbCdcEcm ||
            ActiveNicKind == InputNetworkProtocol.NicKindUsbCdcNcm ||
            ActiveNicKind == InputNetworkProtocol.NicKindExternalBridge {
            return UsbNetBridgeDevice.TransmitFrame(ethPtr, ethLen)
        }
        return false
    }

    /// Pops one received L2 Ethernet II frame from the active NIC backend without blocking.
    /// @param outEthPtr Receives virtual address of the Ethernet frame payload.
    /// @param outEthLen Receives byte length of the Ethernet frame.
    /// @param outDescIdx Receives backend descriptor index to recycle via <see cref="RecycleRxBuffer"/>.
    /// @returns True when a frame was dequeued.
    public func TryPopRxFrame(out outEthPtr uint64, out outEthLen uint32, out outDescIdx uint16) bool {
        if ActiveNicKind == InputNetworkProtocol.NicKindVirtio {
            return VirtioNetDevice.TryPopRxFrame(out outEthPtr, out outEthLen, out outDescIdx)
        }
        if ActiveNicKind == InputNetworkProtocol.NicKindIntelE1000e {
            return IntelE1000eDevice.TryPopRxFrame(out outEthPtr, out outEthLen, out outDescIdx)
        }
        if ActiveNicKind == InputNetworkProtocol.NicKindIntelIgbIgc {
            return IntelIgbIgcDevice.TryPopRxFrame(out outEthPtr, out outEthLen, out outDescIdx)
        }
        if ActiveNicKind == InputNetworkProtocol.NicKindRealtekPci {
            return RealtekPciNicDevice.TryPopRxFrame(out outEthPtr, out outEthLen, out outDescIdx)
        }
        if ActiveNicKind == InputNetworkProtocol.NicKindUsbCdcEcm ||
            ActiveNicKind == InputNetworkProtocol.NicKindUsbCdcNcm ||
            ActiveNicKind == InputNetworkProtocol
            .NicKindExternalBridge {
            return UsbNetBridgeDevice.TryPopRxFrame(out outEthPtr, out outEthLen, out outDescIdx)
        }
        outEthPtr = 0UL
        outEthLen = 0U
        outDescIdx = 0U
        return false
    }

    /// Returns a consumed RX frame slot back to the active NIC backend.
    /// @param descIdx Backend descriptor slot index returned by <see cref="TryPopRxFrame"/>.
    public func RecycleRxBuffer(descIdx uint16) void {
        if ActiveNicKind == InputNetworkProtocol.NicKindVirtio {
            VirtioNetDevice.RecycleRxBuffer(descIdx)
        } else if ActiveNicKind == InputNetworkProtocol.NicKindIntelE1000e {
            IntelE1000eDevice.RecycleRxBuffer(descIdx)
        } else if ActiveNicKind == InputNetworkProtocol.NicKindIntelIgbIgc {
            IntelIgbIgcDevice.RecycleRxBuffer(descIdx)
        } else if ActiveNicKind == InputNetworkProtocol.NicKindRealtekPci {
            RealtekPciNicDevice.RecycleRxBuffer(descIdx)
        } else if ActiveNicKind == InputNetworkProtocol.NicKindUsbCdcEcm ||
            ActiveNicKind == InputNetworkProtocol.NicKindUsbCdcNcm ||
            ActiveNicKind == InputNetworkProtocol.NicKindExternalBridge {
            UsbNetBridgeDevice.RecycleRxBuffer(descIdx)
        }
    }

    /// Masks NIC RX interrupts during active masked-poll RX burst draining.
    public func MaskRxInterrupt() void {
        if ActiveNicKind == InputNetworkProtocol.NicKindVirtio {
            VirtioNetDevice.MaskInterrupt()
        } else if ActiveNicKind == InputNetworkProtocol.NicKindIntelE1000e {
            IntelE1000eDevice.MaskInterrupt()
        } else if ActiveNicKind == InputNetworkProtocol.NicKindIntelIgbIgc {
            IntelIgbIgcDevice.MaskInterrupt()
        } else if ActiveNicKind == InputNetworkProtocol.NicKindRealtekPci {
            RealtekPciNicDevice.MaskInterrupt()
        }
    }

    /// Acknowledges and rearms NIC RX interrupts before blocking on WaitSetWait.
    public func RearmRxInterrupt() void {
        if ActiveNicKind == InputNetworkProtocol.NicKindVirtio {
            VirtioNetDevice.RearmInterrupt()
        } else if ActiveNicKind == InputNetworkProtocol.NicKindIntelE1000e {
            IntelE1000eDevice.RearmInterrupt()
        } else if ActiveNicKind == InputNetworkProtocol.NicKindIntelIgbIgc {
            IntelIgbIgcDevice.RearmInterrupt()
        } else if ActiveNicKind == InputNetworkProtocol.NicKindRealtekPci {
            RealtekPciNicDevice.RearmInterrupt()
        }
    }

    /// Waits ticklessly on <see cref="RxIrqHandle"/> up to <paramref name="timeoutMs"/> milliseconds until one raw L2 Ethernet frame arrives.
    /// @param timeoutMs Maximum wait duration in milliseconds (0 uses 1000 ms).
    /// @param outEthPtr Receives virtual address of the Ethernet frame payload.
    /// @param outEthLen Receives byte length of the Ethernet frame.
    /// @param outDescIdx Receives backend descriptor slot index to recycle.
    /// @returns True when an Ethernet frame arrived before the deadline expired.
    public func WaitForRxFrameTimed(
        timeoutMs uint64,
        out outEthPtr uint64,
        out outEthLen uint32,
        out outDescIdx uint16
    ) bool {
        outEthPtr = 0UL
        outEthLen = 0U
        outDescIdx = 0U
        let effMs = if timeoutMs == 0UL {
            1000UL
        } else {
            timeoutMs
        }
        let tscPerMs = TscHz / 1000UL
        let endTsc = SipAbi.ReadTsc() + (effMs * tscPerMs)
        let stepTicks = tscPerMs * 10UL

        while true {
            if TryPopRxFrame(out outEthPtr, out outEthLen, out outDescIdx) {
                MaskRxInterrupt()
                return true
            }
            RearmRxInterrupt()
            if TryPopRxFrame(out outEthPtr, out outEthLen, out outDescIdx) {
                MaskRxInterrupt()
                return true
            }
            let now = SipAbi.ReadTsc()
            if now >= endTsc {
                return false
            }
            let rem = endTsc - now
            let slice = if rem < stepTicks {
                rem
            } else {
                stepTicks
            }
            var waitIdx uint64 = 0UL
            let wSt = SipAbi.WaitSetWait(0UL, RxIrqHandle, 1UL, SipAbi.WaitAny, slice, out waitIdx)
            if wSt != 0L && wSt != -9L {
                return false
            }
        }
    }

    /// Shuts down the active NIC backend and unmaps the TX scratch VMO.
    public func Shutdown() void {
        if ActiveNicKind == InputNetworkProtocol.NicKindVirtio {
            VirtioNetDevice.Shutdown()
        } else if ActiveNicKind == InputNetworkProtocol.NicKindIntelE1000e {
            IntelE1000eDevice.Shutdown()
        } else if ActiveNicKind == InputNetworkProtocol.NicKindIntelIgbIgc {
            IntelIgbIgcDevice.Shutdown()
        } else if ActiveNicKind == InputNetworkProtocol.NicKindRealtekPci {
            RealtekPciNicDevice.Shutdown()
        } else if ActiveNicKind == InputNetworkProtocol.NicKindUsbCdcEcm ||
            ActiveNicKind == InputNetworkProtocol.NicKindUsbCdcNcm ||
            ActiveNicKind == InputNetworkProtocol.NicKindExternalBridge {
            UsbNetBridgeDevice.Shutdown()
        }
        ActiveNicKind = InputNetworkProtocol.NicKindNone
        RxIrqHandle = 0UL
        if _scratchVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _scratchVmo, TxBuildScratchVirt, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_scratchVmo, 1UL)
            _scratchVmo = 0UL
        }
    }
}
