package Basalt.Sip.Network

import Basalt.Sip.Common

/// Drives Intel igb and igc PCIe Ethernet controllers (82576, I350, I210, I211, I225, I226) behind hardware IOMMU DMA and MSI-X/MSI interrupts.
public shared class IntelIgbIgcDevice {
    /// Virtual mapping base for PCIe BAR 0 MMIO registers (128 KB).
    private const Bar0VirtBase uint64 = 0x0000008002000000UL

    /// Virtual mapping base for the 128 KB descriptor and packet DMA VMO.
    private const DmaVirtBase uint64 = 0x0000008003000000UL

    /// Non-identity IOMMU IOVA base for the 128 KB DMA VMO.
    private const DmaIovaBase uint64 = 0x0000000180000000UL

    /// Total byte length of the DMA VMO (128 KB).
    private const DmaVmoBytes uint64 = 131072UL

    /// Number of descriptors in both RX and TX queue 0 rings.
    private const RingSlots uint32 = 16U

    /// Ring index wrap bitmask.
    private const RingMask uint32 = 15U

    /// Byte stride of each RX and TX packet buffer (2 KB).
    private const PacketSlotStride uint64 = 2048UL

    /// Offset of the 16-entry RXQ0 descriptor ring inside the DMA VMO.
    private const OffRxDesc uint64 = 0x0000UL

    /// Offset of the 16-entry TXQ0 descriptor ring inside the DMA VMO.
    private const OffTxDesc uint64 = 0x1000UL

    /// Base offset of the 16 x 2 KB RX packet buffers inside the DMA VMO.
    private const OffRxBufBase uint64 = 0x8000UL

    /// Base offset of the 16 x 2 KB TX packet buffers inside the DMA VMO.
    private const OffTxBufBase uint64 = 0x10000UL

    /// Kernel-mediated MSI-X or MSI IRQ event handle bound to vector 0.
    public var RxIrqHandle uint64 = 0UL

    /// Hardware 48-bit Ethernet MAC address packed little-endian (byte 0 in low 8 bits).
    public var Mac48 uint64 = 0UL

    /// Packed PCI Vendor (low 16) and Device (high 16) identifier.
    public var VendorDeviceId uint64 = 0x10C98086UL

    /// Cumulative number of Ethernet frames received from hardware RX DMA.
    public var RxPackets uint64 = 0UL

    /// Cumulative number of Ethernet frames transmitted over hardware TX DMA.
    public var TxPackets uint64 = 0UL

    /// Diagnostic initialization error code (0 on success).
    public var LastInitError uint64 = 0UL

    /// Derived DeviceCap lease handle for the Intel igb/igc endpoint.
    private var _devCap uint64 = 0UL

    /// 128 KB DMA VMO handle bound into the NIC IOMMU domain.
    private var _dmaVmo uint64 = 0UL

    /// Next software RX descriptor index to inspect for DD=1.
    private var _rxCur uint32 = 0U

    /// Next software TX descriptor index to enqueue.
    private var _txTail uint32 = 0U

    /// True when hardware MSI-X extended interrupt registers (EICR/EIMS/EIAC/EIAM) are active.
    private var _msixActive bool = false

    /// Initializes the Intel igb/igc controller behind IOMMU DMA and vector 0 interrupts and enables RXQ0/TXQ0.
    /// @param devCap Derived DeviceCap lease handle.
    /// @param vendorDeviceId Packed PCI Vendor/Device ID from Supervisor.
    /// @param msixVectors MSI-X vector count reported by BasaltBootInfo.
    /// @returns True when the NIC initialized cleanly and RXQ0/TXQ0 are enabled.
    public func Initialize(devCap uint64, vendorDeviceId uint64, msixVectors uint64) bool {
        _devCap = devCap
        _dmaVmo = 0UL
        RxIrqHandle = 0UL
        Mac48 = 0UL
        VendorDeviceId = vendorDeviceId
        RxPackets = 0UL
        TxPackets = 0UL
        LastInitError = 0UL
        _rxCur = 0U
        _txTail = 0U
        _msixActive = msixVectors > 0UL

        if _devCap == 0UL {
            LastInitError = 0xDEAD7301UL
            return false
        }

        var barVirt uint64 = 0UL
        var dmaMapped = false
        var dmaBound = false
        var dmaVirt uint64 = 0UL
        if SipAbi.MmioMapBar(_devCap, 0UL, Bar0VirtBase, out barVirt) != 0L {
            LastInitError = 0xDEAD7302UL
            return false
        }
        if SipAbi.VmoCreate(DmaVmoBytes, out _dmaVmo) != 0L {
            LastInitError = 0xDEAD7303UL
            CleanupInitResources(dmaMapped, dmaBound)
            return false
        }
        if SipAbi.VmoMap(0UL, _dmaVmo, DmaVirtBase, 0UL, DmaVmoBytes, SipAbi.ProtReadWrite, out dmaVirt) != 0L {
            LastInitError = 0xDEAD7304UL
            CleanupInitResources(dmaMapped, dmaBound)
            return false
        }
        dmaMapped = true
        if SipAbi.IommuBindVmo(_devCap, _dmaVmo, DmaIovaBase, SipAbi.DmaReadWrite) != 0L {
            LastInitError = 0xDEAD7305UL
            CleanupInitResources(dmaMapped, dmaBound)
            return false
        }
        dmaBound = true
        if SipAbi.IrqBindEvent(_devCap, 0UL, out RxIrqHandle) != 0L {
            LastInitError = 0xDEAD7306UL
            CleanupInitResources(dmaMapped, dmaBound)
            return false
        }

        SipAbi.MemZero(DmaVirtBase, DmaVmoBytes)
        SipAbi.MemoryFence()

        SipAbi.WriteU32(Bar0VirtBase + 0x00D8UL, 0xFFFFFFFFU)
        SipAbi.WriteU32(Bar0VirtBase + 0x1528UL, 0x7FFFFFFFU)
        SipAbi.WriteU32(Bar0VirtBase + 0x0100UL, 0U)
        SipAbi.WriteU32(Bar0VirtBase + 0x0400UL, 0U)
        SipAbi.MemoryFence()

        let origCtrl = SipAbi.ReadU32(Bar0VirtBase + 0x0000UL)
        SipAbi.WriteU32(Bar0VirtBase + 0x0000UL, origCtrl | 0x04000000U)
        SipAbi.MemoryFence()
        var spins uint64 = 0UL
        while (SipAbi.ReadU32(Bar0VirtBase + 0x0000UL) & 0x04000000U) != 0U && spins < 200000UL {
            SipAbi.SpinPause()
            spins = spins + 1UL
        }

        SipAbi.WriteU32(Bar0VirtBase + 0x00D8UL, 0xFFFFFFFFU)
        SipAbi.WriteU32(Bar0VirtBase + 0x1528UL, 0x7FFFFFFFU)
        let _ = SipAbi.ReadU32(Bar0VirtBase + 0x00C0UL)
        SipAbi.WriteU32(Bar0VirtBase + 0x1580UL, 0x7FFFFFFFU)

        let postCtrl = SipAbi.ReadU32(Bar0VirtBase + 0x0000UL)
        SipAbi.WriteU32(Bar0VirtBase + 0x0000UL, (postCtrl | 0x00000040U) & 0x7FFFFF77U)
        let ctrlExt = SipAbi.ReadU32(Bar0VirtBase + 0x0018UL)
        SipAbi.WriteU32(Bar0VirtBase + 0x0018UL, ctrlExt | 0x10000000U)
        SipAbi.MemoryFence()

        if (SipAbi.ReadU32(Bar0VirtBase + 0x0008UL) & 2U) == 0U {
            SipAbi.WriteU32(Bar0VirtBase + 0x0020UL, 0x04201340U)
            SipAbi.MemoryFence()
            var mdicSpins uint64 = 0UL
            while (SipAbi.ReadU32(Bar0VirtBase + 0x0020UL) & 0x50000000U) == 0U && mdicSpins < 50000UL {
                SipAbi.SpinPause()
                mdicSpins = mdicSpins + 1UL
            }
        }

        let ral = SipAbi.ReadU32(Bar0VirtBase + 0x5400UL)
        let rah = SipAbi.ReadU32(Bar0VirtBase + 0x5404UL) & 0xFFFFU
        let rawMac = uint64(ral) | (uint64(rah) << 32)
        Mac48 = if rawMac != 0UL && rawMac != 0x0000FFFFFFFFFFFFUL {
            rawMac
        } else {
            0x025254008257UL
        }
        SipAbi.WriteU32(Bar0VirtBase + 0x5400UL, uint32(Mac48 & 0xFFFFFFFFUL))
        SipAbi.WriteU32(Bar0VirtBase + 0x5404UL, uint32((Mac48 >> 32) & 0xFFFFUL) | 0x80000000U)

        var mtaIdx uint64 = 0UL
        while mtaIdx < 128UL {
            SipAbi.WriteU32(Bar0VirtBase + 0x5200UL + (mtaIdx * 4UL), 0U)
            mtaIdx = mtaIdx + 1UL
        }

        var i uint32 = 0U
        while i < RingSlots {
            let desc = DmaVirtBase + OffRxDesc + (uint64(i) * 16UL)
            SipAbi.WriteU64(desc + 0x00UL, DmaIovaBase + OffRxBufBase + (uint64(i) * PacketSlotStride))
            SipAbi.WriteU64(desc + 0x08UL, 0UL)
            i = i + 1U
        }
        SipAbi.MemoryFence()

        let rxRingIova = DmaIovaBase + OffRxDesc
        SipAbi.WriteU32(Bar0VirtBase + 0xC028UL, 0U)
        SipAbi.WriteU32(Bar0VirtBase + 0xC000UL, uint32(rxRingIova & 0xFFFFFFFFUL))
        SipAbi.WriteU32(Bar0VirtBase + 0xC004UL, uint32(rxRingIova >> 32))
        SipAbi.WriteU32(Bar0VirtBase + 0xC008UL, RingSlots * 16U)
        SipAbi.WriteU32(Bar0VirtBase + 0xC00CUL, 0x02000002U)
        SipAbi.WriteU32(Bar0VirtBase + 0xC010UL, 0U)
        SipAbi.WriteU32(Bar0VirtBase + 0xC018UL, 0U)
        SipAbi.MemoryFence()

        SipAbi.WriteU32(Bar0VirtBase + 0xC028UL, (1U << 25))
        SipAbi.MemoryFence()
        spins = 0UL
        while (SipAbi.ReadU32(Bar0VirtBase + 0xC028UL) & (1U << 25)) == 0U && spins < 200000UL {
            SipAbi.SpinPause()
            spins = spins + 1UL
        }
        SipAbi.WriteU32(Bar0VirtBase + 0xC018UL, RingSlots - 1U)

        let txRingIova = DmaIovaBase + OffTxDesc
        SipAbi.WriteU32(Bar0VirtBase + 0xE028UL, 0U)
        SipAbi.WriteU32(Bar0VirtBase + 0xE000UL, uint32(txRingIova & 0xFFFFFFFFUL))
        SipAbi.WriteU32(Bar0VirtBase + 0xE004UL, uint32(txRingIova >> 32))
        SipAbi.WriteU32(Bar0VirtBase + 0xE008UL, RingSlots * 16U)
        SipAbi.WriteU32(Bar0VirtBase + 0xE010UL, 0U)
        SipAbi.WriteU32(Bar0VirtBase + 0xE018UL, 0U)
        SipAbi.MemoryFence()

        SipAbi.WriteU32(Bar0VirtBase + 0xE028UL, (1U << 25))
        SipAbi.MemoryFence()
        spins = 0UL
        while (SipAbi.ReadU32(Bar0VirtBase + 0xE028UL) & (1U << 25)) == 0U && spins < 200000UL {
            SipAbi.SpinPause()
            spins = spins + 1UL
        }

        SipAbi.WriteU32(Bar0VirtBase + 0x0400UL, 0x000400FAU)
        SipAbi.WriteU32(Bar0VirtBase + 0x0100UL, 0x04008012U)

        if _msixActive {
            SipAbi.WriteU32(Bar0VirtBase + 0x1514UL, 0xC0000011U)
            SipAbi.WriteU32(Bar0VirtBase + 0x1700UL, 0x00008080U)
            SipAbi.WriteU32(Bar0VirtBase + 0x1740UL, 0x00008080U)
            SipAbi.WriteU32(Bar0VirtBase + 0x1680UL, 0U)
            SipAbi.WriteU32(Bar0VirtBase + 0x152CUL, 1U)
            SipAbi.WriteU32(Bar0VirtBase + 0x1530UL, 1U)
            SipAbi.WriteU32(Bar0VirtBase + 0x1580UL, 0x7FFFFFFFU)
            SipAbi.WriteU32(Bar0VirtBase + 0x1524UL, 1U)
        } else {
            let _ = SipAbi.ReadU32(Bar0VirtBase + 0x00C0UL)
            SipAbi.WriteU32(Bar0VirtBase + 0x00D0UL, 0x00000085U)
            if (vendorDeviceId >> 16) >= 0x1533UL {
                SipAbi.WriteU32(Bar0VirtBase + 0x1508UL, 0x00000085U)
            }
        }
        SipAbi.MemoryFence()
        let tscPerMs = NetLinkManager.TscHz / 1000UL
        let stepTicks = 25UL * tscPerMs
        let linkDeadline = SipAbi.ReadTsc() + (800UL * tscPerMs)
        while (SipAbi.ReadU32(Bar0VirtBase + 0x0008UL) & 2U) == 0U {
            let now = SipAbi.ReadTsc()
            if now >= linkDeadline {
                break
            }
            let rem = linkDeadline - now
            let waitTicks = if rem < stepTicks {
                rem
            } else {
                stepTicks
            }
            var wIdx uint64 = 0UL
            let _ = SipAbi.WaitSetWait(0UL, RxIrqHandle, 1UL, SipAbi.WaitAny, waitTicks, out wIdx)
            RearmInterrupt()
        }
        RearmInterrupt()
        return true
    }

    /// Transmits one raw L2 Ethernet II frame over igb/igc TXQ0.
    /// @param ethPtr Virtual address of the raw L2 Ethernet frame bytes.
    /// @param ethLen Exact byte length of the Ethernet frame (14..1522).
    /// @returns True when the hardware TX descriptor completed with DD=1.
    public func TransmitFrame(ethPtr uint64, ethLen uint32) bool {
        if ethLen < 14U || ethLen > 1522U || _dmaVmo == 0UL {
            return false
        }
        let slot = _txTail
        let bufOff = OffTxBufBase + (uint64(slot) * PacketSlotStride)
        SipAbi.MemCopy(DmaVirtBase + bufOff, ethPtr, uint64(ethLen))

        let desc = DmaVirtBase + OffTxDesc + (uint64(slot) * 16UL)
        SipAbi.WriteU64(desc + 0x00UL, DmaIovaBase + bufOff)
        SipAbi.WriteU16(desc + 0x08UL, uint16(ethLen))
        SipAbi.WriteU8(desc + 0x0AUL, 0U)
        SipAbi.WriteU8(desc + 0x0BUL, 0x0BU)
        SipAbi.WriteU8(desc + 0x0CUL, 0U)
        SipAbi.WriteU8(desc + 0x0DUL, 0U)
        SipAbi.WriteU16(desc + 0x0EUL, 0U)
        SipAbi.MemoryFence()

        _txTail = (slot + 1U) & RingMask
        SipAbi.WriteU32(Bar0VirtBase + 0xE018UL, _txTail)
        SipAbi.MemoryFence()

        var spins uint64 = 0UL
        while (SipAbi.ReadU8(desc + 0x0CUL) & 1U) == 0U && spins < 500000UL {
            SipAbi.SpinPause()
            spins = spins + 1UL
        }
        if (SipAbi.ReadU8(desc + 0x0CUL) & 1U) == 0U {
            return false
        }
        TxPackets = TxPackets + 1UL
        return true
    }

    /// Pops one completed Ethernet II frame from igb/igc RXQ0 Advanced One-Buffer descriptor ring if DD=1.
    /// @param outEthPtr Receives the virtual address of the Ethernet II frame payload.
    /// @param outEthLen Receives the byte length of the Ethernet II frame.
    /// @param outDescIdx Receives the RX descriptor index to recycle via <see cref="RecycleRxBuffer"/>.
    /// @returns True when a completed RX Ethernet frame was dequeued.
    public func TryPopRxFrame(out outEthPtr uint64, out outEthLen uint32, out outDescIdx uint16) bool {
        outEthPtr = 0UL
        outEthLen = 0U
        outDescIdx = 0U
        SipAbi.MemoryFence()
        let slot = _rxCur
        let desc = DmaVirtBase + OffRxDesc + (uint64(slot) * 16UL)
        let status = SipAbi.ReadU32(desc + 0x08UL)
        if (status & 1U) == 0U {
            return false
        }
        let pktLen = uint32(SipAbi.ReadU16(desc + 0x0CUL))
        _rxCur = (slot + 1U) & RingMask
        if pktLen < 14U || pktLen > 1600U {
            RecycleRxBuffer(uint16(slot))
            return false
        }
        outEthPtr = DmaVirtBase + OffRxBufBase + (uint64(slot) * PacketSlotStride)
        outEthLen = pktLen
        outDescIdx = uint16(slot)
        RxPackets = RxPackets + 1UL
        return true
    }

    /// Restores the packet buffer IOVA in the Advanced RX descriptor and advances RDT0 to return <paramref name="descIdx"/> to hardware RX ownership.
    /// @param descIdx RX descriptor slot index (0..15).
    public func RecycleRxBuffer(descIdx uint16) void {
        let slot = uint32(descIdx) & RingMask
        let desc = DmaVirtBase + OffRxDesc + (uint64(slot) * 16UL)
        SipAbi.WriteU64(desc + 0x00UL, DmaIovaBase + OffRxBufBase + (uint64(slot) * PacketSlotStride))
        SipAbi.WriteU64(desc + 0x08UL, 0UL)
        SipAbi.MemoryFence()
        SipAbi.WriteU32(Bar0VirtBase + 0xC018UL, slot)
        SipAbi.MemoryFence()
    }

    /// Masks igb/igc interrupt delivery during active masked-poll RX burst draining.
    public func MaskInterrupt() void {
        if _dmaVmo != 0UL {
            if _msixActive {
                SipAbi.WriteU32(Bar0VirtBase + 0x1528UL, 1U)
            } else {
                SipAbi.WriteU32(Bar0VirtBase + 0x00D8UL, 0xFFFFFFFFU)
            }
            SipAbi.MemoryFence()
        }
    }

    /// Acknowledges EICR or legacy ICR and re-enables EIMS or IMS vector 0 before blocking on WaitSetWait.
    public func RearmInterrupt() void {
        if _dmaVmo != 0UL {
            if _msixActive {
                SipAbi.WriteU32(Bar0VirtBase + 0x1580UL, 1U)
                SipAbi.WriteU32(Bar0VirtBase + 0x1524UL, 1U)
                SipAbi.MemoryFence()
            } else {
                let _ = SipAbi.ReadU32(Bar0VirtBase + 0x00C0UL)
                SipAbi.WriteU32(Bar0VirtBase + 0x00D0UL, 0x00000085U)
                if (VendorDeviceId >> 16) >= 0x1533UL {
                    let _ = SipAbi.ReadU32(Bar0VirtBase + 0x1500UL)
                    SipAbi.WriteU32(Bar0VirtBase + 0x1508UL, 0x00000085U)
                }
                SipAbi.MemoryFence()
            }
        }
    }

    /// Releases DMA VMO, mapping, IOMMU binding, and IRQ event on a failed Initialize call without revoking the caller's DeviceCap.
    /// @param dmaMapped True when DmaVirtBase was mapped.
    /// @param dmaBound True when DmaIovaBase was bound in the IOMMU.
    private func CleanupInitResources(dmaMapped bool, dmaBound bool) void {
        if RxIrqHandle != 0UL {
            let _ = SipAbi.CapRevoke(RxIrqHandle, 0UL)
            RxIrqHandle = 0UL
        }
        if _dmaVmo != 0UL {
            if dmaBound && _devCap != 0UL {
                let _ = SipAbi.IommuUnbindVmo(_devCap, _dmaVmo, DmaIovaBase)
            }
            if dmaMapped {
                let _ = SipAbi.VmoUnmap(0UL, _dmaVmo, DmaVirtBase, 0UL, DmaVmoBytes)
            }
            let _ = SipAbi.CapRevoke(_dmaVmo, 1UL)
            _dmaVmo = 0UL
        }
        _msixActive = false
        _devCap = 0UL
    }

    /// Disables RXQ0/TXQ0 and releases the IRQ handle, IOMMU DMA binding, and DeviceCap lease.
    public func Shutdown() void {
        if _devCap != 0UL && _dmaVmo != 0UL {
            SipAbi.WriteU32(Bar0VirtBase + 0x1528UL, 0x7FFFFFFFU)
            SipAbi.WriteU32(Bar0VirtBase + 0x00D8UL, 0xFFFFFFFFU)
            SipAbi.WriteU32(Bar0VirtBase + 0x0100UL, 0U)
            SipAbi.WriteU32(Bar0VirtBase + 0x0400UL, 0U)
            SipAbi.MemoryFence()
        }
        _msixActive = false
        if RxIrqHandle != 0UL {
            let _ = SipAbi.CapRevoke(RxIrqHandle, 0UL)
            RxIrqHandle = 0UL
        }
        if _dmaVmo != 0UL {
            if _devCap != 0UL {
                let _ = SipAbi.IommuBindVmo(_devCap, _dmaVmo, DmaIovaBase, SipAbi.DmaNone)
            }
            let _ = SipAbi.VmoUnmap(0UL, _dmaVmo, DmaVirtBase, 0UL, DmaVmoBytes)
            let _ = SipAbi.CapRevoke(_dmaVmo, 1UL)
            _dmaVmo = 0UL
        }
        if _devCap != 0UL {
            let _ = SipAbi.CapRevoke(_devCap, 0UL)
            _devCap = 0UL
        }
    }
}
