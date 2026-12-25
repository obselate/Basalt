package Basalt.Sip.Network

import Basalt.Sip.Common

/// Drives Intel e1000e PCIe Gigabit Ethernet controllers (82574L, I217, I218, I219) behind hardware IOMMU DMA and MSI-X/MSI interrupts.
public shared class IntelE1000eDevice {
    /// Virtual mapping base for PCIe BAR 0 MMIO registers (128 KB).
    private const Bar0VirtBase uint64 = 0x0000008002000000UL

    /// Virtual mapping base for the 128 KB descriptor and packet DMA VMO.
    private const DmaVirtBase uint64 = 0x0000008003000000UL

    /// Non-identity IOMMU IOVA base for the 128 KB DMA VMO.
    private const DmaIovaBase uint64 = 0x0000000180000000UL

    /// Total byte length of the DMA VMO (128 KB).
    private const DmaVmoBytes uint64 = 131072UL

    /// Number of descriptors in both RX and TX legacy rings (power of two).
    private const RingSlots uint32 = 16U

    /// Ring index wrap bitmask.
    private const RingMask uint32 = 15U

    /// Byte stride of each RX and TX packet buffer (2 KB).
    private const PacketSlotStride uint64 = 2048UL

    /// Offset of the 16-entry RX descriptor ring inside the DMA VMO.
    private const OffRxDesc uint64 = 0x0000UL

    /// Offset of the 16-entry TX descriptor ring inside the DMA VMO.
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
    public var VendorDeviceId uint64 = 0x10D38086UL

    /// Cumulative number of Ethernet frames received from hardware RX DMA.
    public var RxPackets uint64 = 0UL

    /// Cumulative number of Ethernet frames transmitted over hardware TX DMA.
    public var TxPackets uint64 = 0UL

    /// Diagnostic initialization error code (0 on success).
    public var LastInitError uint64 = 0UL

    /// Derived DeviceCap lease handle for the Intel e1000e endpoint.
    private var _devCap uint64 = 0UL

    /// 128 KB DMA VMO handle bound into the NIC IOMMU domain.
    private var _dmaVmo uint64 = 0UL

    /// Next software RX descriptor index to inspect for DD=1.
    private var _rxCur uint32 = 0U

    /// Next software TX descriptor index to enqueue.
    private var _txTail uint32 = 0U

    /// Initializes the Intel e1000e controller behind IOMMU DMA and vector 0 interrupts and arms 16 RX descriptors.
    /// @param devCap Derived DeviceCap lease handle.
    /// @param vendorDeviceId Packed PCI Vendor/Device ID from Supervisor.
    /// @param msixVectors MSI-X vector count reported by BasaltBootInfo.
    /// @returns True when the NIC initialized cleanly and RX/TX rings are enabled.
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

        if _devCap == 0UL {
            LastInitError = 0xDEAD7201UL
            return false
        }

        var barVirt uint64 = 0UL
        var dmaMapped = false
        var dmaBound = false
        var dmaVirt uint64 = 0UL
        if SipAbi.MmioMapBar(_devCap, 0UL, Bar0VirtBase, out barVirt) != 0L {
            LastInitError = 0xDEAD7202UL
            return false
        }
        if SipAbi.VmoCreate(DmaVmoBytes, out _dmaVmo) != 0L {
            LastInitError = 0xDEAD7203UL
            CleanupInitResources(dmaMapped, dmaBound)
            return false
        }
        if SipAbi.VmoMap(0UL, _dmaVmo, DmaVirtBase, 0UL, DmaVmoBytes, SipAbi.ProtReadWrite, out dmaVirt) != 0L {
            LastInitError = 0xDEAD7204UL
            CleanupInitResources(dmaMapped, dmaBound)
            return false
        }
        dmaMapped = true
        if SipAbi.IommuBindVmo(_devCap, _dmaVmo, DmaIovaBase, SipAbi.DmaReadWrite) != 0L {
            LastInitError = 0xDEAD7205UL
            CleanupInitResources(dmaMapped, dmaBound)
            return false
        }
        dmaBound = true
        if SipAbi.IrqBindEvent(_devCap, 0UL, out RxIrqHandle) != 0L {
            LastInitError = 0xDEAD7206UL
            CleanupInitResources(dmaMapped, dmaBound)
            return false
        }

        SipAbi.MemZero(DmaVirtBase, DmaVmoBytes)
        SipAbi.MemoryFence()

        SipAbi.WriteU32(Bar0VirtBase + 0x00D8UL, 0xFFFFFFFFU)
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
        let _ = SipAbi.ReadU32(Bar0VirtBase + 0x00C0UL)

        let postCtrl = SipAbi.ReadU32(Bar0VirtBase + 0x0000UL)
        SipAbi.WriteU32(Bar0VirtBase + 0x0000UL, (postCtrl | 0x00000040U) & 0x7FFFFF77U)
        SipAbi.MemoryFence()

        Mac48 = ReadMacAddress()
        let ral = uint32(Mac48 & 0xFFFFFFFFUL)
        let rah = uint32((Mac48 >> 32) & 0xFFFFUL) | 0x80000000U
        SipAbi.WriteU32(Bar0VirtBase + 0x5400UL, ral)
        SipAbi.WriteU32(Bar0VirtBase + 0x5404UL, rah)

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
        SipAbi.WriteU32(Bar0VirtBase + 0x2800UL, uint32(rxRingIova & 0xFFFFFFFFUL))
        SipAbi.WriteU32(Bar0VirtBase + 0x2804UL, uint32(rxRingIova >> 32))
        SipAbi.WriteU32(Bar0VirtBase + 0x2808UL, RingSlots * 16U)
        SipAbi.WriteU32(Bar0VirtBase + 0x2810UL, 0U)
        SipAbi.WriteU32(Bar0VirtBase + 0x2818UL, RingSlots - 1U)
        SipAbi.WriteU32(Bar0VirtBase + 0x2820UL, 0U)
        SipAbi.WriteU32(Bar0VirtBase + 0x2828UL, 0x01010000U)
        SipAbi.WriteU32(Bar0VirtBase + 0x282CUL, 0U)

        let txRingIova = DmaIovaBase + OffTxDesc
        SipAbi.WriteU32(Bar0VirtBase + 0x3800UL, uint32(txRingIova & 0xFFFFFFFFUL))
        SipAbi.WriteU32(Bar0VirtBase + 0x3804UL, uint32(txRingIova >> 32))
        SipAbi.WriteU32(Bar0VirtBase + 0x3808UL, RingSlots * 16U)
        SipAbi.WriteU32(Bar0VirtBase + 0x3810UL, 0U)
        SipAbi.WriteU32(Bar0VirtBase + 0x3818UL, 0U)
        SipAbi.WriteU32(Bar0VirtBase + 0x3828UL, 0x01010000U)

        SipAbi.WriteU32(Bar0VirtBase + 0x0410UL, 0x0060200AU)
        SipAbi.WriteU32(Bar0VirtBase + 0x0400UL, 0x000400FAU)
        SipAbi.WriteU32(Bar0VirtBase + 0x0100UL, 0x04008012U)

        if msixVectors > 0UL {
            let ctrlExt = SipAbi.ReadU32(Bar0VirtBase + 0x0018UL)
            SipAbi.WriteU32(Bar0VirtBase + 0x0018UL, ctrlExt | 0x00100000U)
            SipAbi.WriteU32(Bar0VirtBase + 0x00E4UL, 0x80080808U)
            SipAbi.WriteU32(Bar0VirtBase + 0x00E8UL, 0U)
        }
        SipAbi.WriteU32(Bar0VirtBase + 0x00D0UL, 0x015000D5U)
        SipAbi.MemoryFence()
        let _ = SipAbi.ReadU32(Bar0VirtBase + 0x00C0UL)
        return true
    }

    /// Transmits one raw L2 Ethernet II frame over the Intel e1000e legacy TX descriptor ring.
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
        SipAbi.WriteU32(Bar0VirtBase + 0x3818UL, _txTail)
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

    /// Pops one completed Ethernet II frame from the e1000e RX ring if DD=1.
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
        let status = SipAbi.ReadU8(desc + 0x0CUL)
        if (status & 1U) == 0U {
            return false
        }
        let pktLen = uint32(SipAbi.ReadU16(desc + 0x08UL))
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

    /// Clears descriptor status and advances RDT to return <paramref name="descIdx"/> to hardware RX ownership.
    /// @param descIdx RX descriptor slot index (0..15).
    public func RecycleRxBuffer(descIdx uint16) void {
        let slot = uint32(descIdx) & RingMask
        let desc = DmaVirtBase + OffRxDesc + (uint64(slot) * 16UL)
        SipAbi.WriteU64(desc + 0x08UL, 0UL)
        SipAbi.MemoryFence()
        SipAbi.WriteU32(Bar0VirtBase + 0x2818UL, slot)
        SipAbi.MemoryFence()
    }

    /// Masks all e1000e interrupt causes during active masked-poll RX burst draining.
    public func MaskInterrupt() void {
        if _dmaVmo != 0UL {
            SipAbi.WriteU32(Bar0VirtBase + 0x00D8UL, 0xFFFFFFFFU)
            SipAbi.MemoryFence()
        }
    }

    /// Acknowledges pending e1000e interrupt causes by reading ICR and re-enables IMS before blocking on WaitSetWait.
    public func RearmInterrupt() void {
        if _dmaVmo != 0UL {
            let _ = SipAbi.ReadU32(Bar0VirtBase + 0x00C0UL)
            SipAbi.WriteU32(Bar0VirtBase + 0x00D0UL, 0x015000D5U)
            SipAbi.MemoryFence()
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
        _devCap = 0UL
    }

    /// Disables RX/TX engines and releases the IRQ handle, IOMMU DMA binding, and DeviceCap lease.
    public func Shutdown() void {
        if _devCap != 0UL && _dmaVmo != 0UL {
            SipAbi.WriteU32(Bar0VirtBase + 0x00D8UL, 0xFFFFFFFFU)
            SipAbi.WriteU32(Bar0VirtBase + 0x0100UL, 0U)
            SipAbi.WriteU32(Bar0VirtBase + 0x0400UL, 0U)
            SipAbi.MemoryFence()
        }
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

    /// Reads the 48-bit MAC address from RAL0/RAH0 or falls back to EERD EEPROM words 0..2.
    /// @returns Packed 48-bit Ethernet MAC address.
    private func ReadMacAddress() uint64 {
        let ral = SipAbi.ReadU32(Bar0VirtBase + 0x5400UL)
        let rah = SipAbi.ReadU32(Bar0VirtBase + 0x5404UL) & 0xFFFFU
        let regMac = uint64(ral) | (uint64(rah) << 32)
        if regMac != 0UL && regMac != 0x0000FFFFFFFFFFFFUL {
            return regMac
        }
        let w0 = ReadEepromWord(0U)
        let w1 = ReadEepromWord(1U)
        let w2 = ReadEepromWord(2U)
        let eeMac = uint64(w0) | (uint64(w1) << 16) | (uint64(w2) << 32)
        if eeMac != 0UL && eeMac != 0x0000FFFFFFFFFFFFUL {
            return eeMac
        }
        return 0x02525400E100UL
    }

    /// Reads one 16-bit word from the Intel NVM via the EERD register (0x0014).
    /// @param wordAddr EEPROM word index (0..2).
    /// @returns 16-bit EEPROM word, or 0 on timeout.
    private func ReadEepromWord(wordAddr uint32) uint16 {
        SipAbi.WriteU32(Bar0VirtBase + 0x0014UL, (wordAddr << 2) | 1U)
        SipAbi.MemoryFence()
        var spins uint64 = 0UL
        while spins < 100000UL {
            let val = SipAbi.ReadU32(Bar0VirtBase + 0x0014UL)
            if (val & 0x00000002U) != 0U {
                return uint16((val >> 16) & 0xFFFFU)
            }
            SipAbi.SpinPause()
            spins = spins + 1UL
        }
        return 0U
    }
}
