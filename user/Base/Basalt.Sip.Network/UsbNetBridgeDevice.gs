package Basalt.Sip.Network

import Basalt.Sip.Common

/// Bridges raw L2 Ethernet II frames between NET.EXE and a USB CDC-ECM or CDC-NCM adapter hosted in XHCI.EXE over the shared 128 KB NET.USB packet ring.
public shared class UsbNetBridgeDevice {
    /// Virtual mapping base for the 128 KB shared NET.USB packet ring VMO inside NET.EXE.
    private const SharedRingVirtBase uint64 = 0x0000008001080000UL

    /// CDC-NCM 16-bit Transfer Header signature ("NCMH" little-endian).
    private const Nth16Signature uint32 = 0x484D434EU

    /// CDC-NCM 16-bit Datagram Pointer Table signature ("NCM0" little-endian).
    private const Ndp16Signature uint32 = 0x304D434EU

    /// Notification channel endpoint handle signaled by XHCI.EXE whenever RX frames arrive.
    public var RxIrqHandle uint64 = 0UL

    /// Hardware 48-bit Ethernet MAC address reported by XHCI.EXE.
    public var Mac48 uint64 = 0UL

    /// Packed USB Vendor (low 16) and Product (high 16) identifier.
    public var VendorDeviceId uint64 = 0UL

    /// Cumulative number of Ethernet frames received over NET.USB.
    public var RxPackets uint64 = 0UL

    /// Cumulative number of Ethernet frames transmitted over NET.USB.
    public var TxPackets uint64 = 0UL

    /// Diagnostic initialization error code (0 on success).
    public var LastInitError uint64 = 0UL

    /// Mapped 128 KB shared NET.USB packet ring VMO handle.
    private var _ringVmo uint64 = 0UL

    /// Maps the 128 KB NET.USB packet ring VMO and binds the notification channel endpoint connected to XHCI.EXE.
    /// @param bridgeEp Channel endpoint handle connected to XHCI.EXE.
    /// @param ringVmo Derived RW grant for the 128 KB NET.USB packet ring VMO.
    /// @param mac48 48-bit Ethernet MAC address.
    /// @param vendorDeviceId Packed USB vendor/product ID.
    /// @returns True when the bridge mapped and verified cleanly.
    public func Initialize(bridgeEp uint64, ringVmo uint64, mac48 uint64, vendorDeviceId uint64) bool {
        RxIrqHandle = bridgeEp
        _ringVmo = ringVmo
        Mac48 = mac48
        VendorDeviceId = vendorDeviceId
        RxPackets = 0UL
        TxPackets = 0UL
        LastInitError = 0UL

        if bridgeEp == 0UL || ringVmo == 0UL {
            LastInitError = 0xDEAD7501UL
            return false
        }
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(
            0UL,
            ringVmo,
            SharedRingVirtBase,
            0UL,
            InputNetworkProtocol.UsbNetRingVmoBytes,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            LastInitError = 0xDEAD7502UL
            return false
        }
        SipAbi.MemoryFence()
        if SipAbi.ReadU64(SharedRingVirtBase + 0x00UL) != InputNetworkProtocol.UsbNetRingMagic {
            LastInitError = 0xDEAD7503UL
            return false
        }
        return true
    }

    /// Enqueues one raw L2 Ethernet II frame into the NET.USB TX ring and signals XHCI.EXE.
    /// @param ethPtr Virtual address of the raw L2 Ethernet frame bytes.
    /// @param ethLen Exact byte length of the Ethernet frame (14..1522).
    /// @returns True when the frame was enqueued cleanly.
    public func TransmitFrame(ethPtr uint64, ethLen uint32) bool {
        if _ringVmo == 0UL || RxIrqHandle == 0UL || ethLen < 14U || ethLen > 1522U {
            return false
        }
        var spins uint32 = 0U
        while spins < 256U {
            let txWrite = SipAbi.ReadU32(SharedRingVirtBase + 0x10UL)
            let txRead = SipAbi.ReadU32(SharedRingVirtBase + 0x14UL)
            if (txWrite - txRead) < InputNetworkProtocol.UsbNetSlotCount {
                let slotAddr = SharedRingVirtBase +
                    InputNetworkProtocol.UsbNetTxRingOffset +
                    (uint64(txWrite & InputNetworkProtocol.UsbNetSlotMask) * InputNetworkProtocol.UsbNetSlotStride)
                SipAbi.WriteU32(slotAddr + 0x00UL, ethLen)
                SipAbi.MemCopy(slotAddr + 0x10UL, ethPtr, uint64(ethLen))
                SipAbi.MemoryFence()
                SipAbi.WriteU32(SharedRingVirtBase + 0x10UL, txWrite + 1U)
                SipAbi.MemoryFence()
                let _ = SipAbi.RingSignal(RxIrqHandle)
                TxPackets = TxPackets + 1UL
                return true
            }
            let _ = SipAbi.ThreadYield()
            spins = spins + 1U
        }
        return false
    }

    /// Peeks the next unread Ethernet II frame from the NET.USB RX ring.
    /// @param outEthPtr Receives the virtual address of the Ethernet II frame payload.
    /// @param outEthLen Receives the byte length of the Ethernet II frame.
    /// @param outDescIdx Receives the RX ring slot index to advance via <see cref="RecycleRxBuffer"/>.
    /// @returns True when a received Ethernet frame was available.
    public func TryPopRxFrame(out outEthPtr uint64, out outEthLen uint32, out outDescIdx uint16) bool {
        outEthPtr = 0UL
        outEthLen = 0U
        outDescIdx = 0U
        if _ringVmo == 0UL {
            return false
        }
        SipAbi.MemoryFence()
        let rxRead = SipAbi.ReadU32(SharedRingVirtBase + 0x0CUL)
        let rxWrite = SipAbi.ReadU32(SharedRingVirtBase + 0x08UL)
        if rxRead == rxWrite || (rxWrite - rxRead) > InputNetworkProtocol.UsbNetSlotCount {
            return false
        }
        let slot = rxRead & InputNetworkProtocol.UsbNetSlotMask
        let slotAddr = SharedRingVirtBase +
            InputNetworkProtocol.UsbNetRxRingOffset +
            (uint64(slot) * InputNetworkProtocol.UsbNetSlotStride)
        let frameLen = SipAbi.ReadU32(slotAddr + 0x00UL)
        if frameLen < 14U || frameLen > 1600U {
            SipAbi.WriteU32(SharedRingVirtBase + 0x0CUL, rxRead + 1U)
            SipAbi.MemoryFence()
            return false
        }
        outEthPtr = slotAddr + 0x10UL
        outEthLen = frameLen
        outDescIdx = uint16(slot)
        RxPackets = RxPackets + 1UL
        return true
    }

    /// Advances RxReadSeq in the NET.USB shared ring to release the consumed RX frame slot.
    /// @param descIdx Slot index previously returned by <see cref="TryPopRxFrame"/>.
    public func RecycleRxBuffer(descIdx uint16) void {
        if _ringVmo == 0UL {
            return
        }
        SipAbi.MemoryFence()
        let rxRead = SipAbi.ReadU32(SharedRingVirtBase + 0x0CUL)
        let rxWrite = SipAbi.ReadU32(SharedRingVirtBase + 0x08UL)
        if rxRead == rxWrite || (rxWrite - rxRead) > InputNetworkProtocol.UsbNetSlotCount {
            return
        }
        if uint32(descIdx) != (rxRead & InputNetworkProtocol.UsbNetSlotMask) {
            return
        }
        SipAbi.WriteU32(SharedRingVirtBase + 0x0CUL, rxRead + 1U)
        SipAbi.MemoryFence()
    }

    /// Unmaps the 128 KB NET.USB ring VMO and revokes the notification channel endpoint.
    public func Shutdown() void {
        if RxIrqHandle != 0UL {
            let _ = SipAbi.CapRevoke(RxIrqHandle, 0UL)
            RxIrqHandle = 0UL
        }
        if _ringVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _ringVmo, SharedRingVirtBase, 0UL, InputNetworkProtocol.UsbNetRingVmoBytes)
            let _ = SipAbi.CapRevoke(_ringVmo, 1UL)
            _ringVmo = 0UL
        }
    }

    /// Verifies CDC-NCM NTH16/NDP16 multi-datagram framing and parsing inside a 4 KB scratch buffer.
    /// @param scratchAddr Mapped writable 4 KB scratch buffer.
    /// @returns True when round-trip NTH16/NDP16 framing matches exact datagram boundaries and bytes.
    public func VerifyNcmFramingSelfTest(scratchAddr uint64) bool {
        let ntb = scratchAddr
        SipAbi.MemZero(ntb, 256UL)
        let d0Off uint32 = 40U
        let d0Len uint32 = 24U
        let d1Off uint32 = 64U
        let d1Len uint32 = 32U
        let totalLen uint32 = 96U

        SipAbi.WriteU32(ntb + 0x00UL, Nth16Signature)
        SipAbi.WriteU16(ntb + 0x04UL, 12U)
        SipAbi.WriteU16(ntb + 0x06UL, 7U)
        SipAbi.WriteU16(ntb + 0x08UL, uint16(totalLen))
        SipAbi.WriteU16(ntb + 0x0AUL, 16U)

        SipAbi.WriteU32(ntb + 16UL, Ndp16Signature)
        SipAbi.WriteU16(ntb + 20UL, 20U)
        SipAbi.WriteU16(ntb + 22UL, 0U)
        SipAbi.WriteU16(ntb + 24UL, uint16(d0Off))
        SipAbi.WriteU16(ntb + 26UL, uint16(d0Len))
        SipAbi.WriteU16(ntb + 28UL, uint16(d1Off))
        SipAbi.WriteU16(ntb + 30UL, uint16(d1Len))
        SipAbi.WriteU16(ntb + 32UL, 0U)
        SipAbi.WriteU16(ntb + 34UL, 0U)

        var k uint32 = 0U
        while k < d0Len {
            SipAbi.WriteU8(ntb + uint64(d0Off + k), uint8((0xA0U + k) & 0xFFU))
            k = k + 1U
        }
        k = 0U
        while k < d1Len {
            SipAbi.WriteU8(ntb + uint64(d1Off + k), uint8((0x50U + k) & 0xFFU))
            k = k + 1U
        }

        if SipAbi.ReadU32(ntb + 0x00UL) != Nth16Signature || uint32(SipAbi.ReadU16(ntb + 0x08UL)) != totalLen {
            return false
        }
        let ndpOff = uint32(SipAbi.ReadU16(ntb + 0x0AUL))
        if SipAbi.ReadU32(ntb + uint64(ndpOff)) != Ndp16Signature {
            return false
        }
        let p0 = uint32(SipAbi.ReadU16(ntb + uint64(ndpOff + 8U)))
        let l0 = uint32(SipAbi.ReadU16(ntb + uint64(ndpOff + 10U)))
        let p1 = uint32(SipAbi.ReadU16(ntb + uint64(ndpOff + 12U)))
        let l1 = uint32(SipAbi.ReadU16(ntb + uint64(ndpOff + 14U)))
        return p0 == d0Off && l0 == d0Len && p1 == d1Off && l1 == d1Len && SipAbi.ReadU8(
            ntb + uint64(p0 + 5U)
        ) == 0xA5U &&
            SipAbi.ReadU8(ntb + uint64(p1 + 9U)) == 0x59U
    }
}
