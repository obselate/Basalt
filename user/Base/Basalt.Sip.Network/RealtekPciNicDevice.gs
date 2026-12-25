package Basalt.Sip.Network

import Basalt.Sip.Common

/// Drives Realtek PCIe Ethernet controllers (RTL8111, RTL8168, RTL8125, RTL8126) behind hardware IOMMU DMA and MSI-X/MSI interrupts.
public shared class RealtekPciNicDevice {
    /// Virtual mapping base for the Realtek MMIO BAR (BAR 2 standard, BAR 0 fallback).
    private const MmioVirtBase uint64 = 0x0000008002000000UL

    /// Virtual mapping base for the 128 KB descriptor and packet DMA VMO.
    private const DmaVirtBase uint64 = 0x0000008003000000UL

    /// Non-identity IOMMU IOVA base for the 128 KB DMA VMO.
    private const DmaIovaBase uint64 = 0x0000000180000000UL

    /// Total byte length of the DMA VMO (128 KB).
    private const DmaVmoBytes uint64 = 131072UL

    /// Number of descriptors in both RX and TX rings.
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

    /// Descriptor ownership bit transferred to NIC DMA hardware (OWN).
    private const DescOwn uint32 = 0x80000000U

    /// Descriptor end-of-ring wrap marker set on the final slot (EOR).
    private const DescEor uint32 = 0x40000000U

    /// Descriptor first-segment marker for TX frames (FS).
    private const DescFs uint32 = 0x20000000U

    /// Descriptor last-segment marker for TX frames (LS).
    private const DescLs uint32 = 0x10000000U

    /// Kernel-mediated MSI-X or MSI IRQ event handle bound to vector 0.
    public var RxIrqHandle uint64 = 0UL

    /// Hardware 48-bit Ethernet MAC address packed little-endian.
    public var Mac48 uint64 = 0UL

    /// Packed PCI Vendor (low 16) and Device (high 16) identifier.
    public var VendorDeviceId uint64 = 0x816810ECUL

    /// Cumulative number of Ethernet frames received from hardware RX DMA.
    public var RxPackets uint64 = 0UL

    /// Cumulative number of Ethernet frames transmitted over hardware TX DMA.
    public var TxPackets uint64 = 0UL

    /// Diagnostic initialization error code (0 on success).
    public var LastInitError uint64 = 0UL

    /// Derived DeviceCap lease handle.
    private var _devCap uint64 = 0UL

    /// 128 KB DMA VMO handle bound into the NIC IOMMU domain.
    private var _dmaVmo uint64 = 0UL

    /// True when the active controller uses RTL8125/8126 2.5G/5G register offsets.
    private var _isRtl8125 bool = false

    /// Next software RX descriptor index to inspect.
    private var _rxCur uint32 = 0U

    /// Next software TX descriptor index to enqueue.
    private var _txTail uint32 = 0U

    /// Initializes the Realtek PCIe NIC behind IOMMU DMA and vector 0 interrupts and arms 16 RX descriptors.
    /// @param devCap Derived DeviceCap lease handle.
    /// @param vendorDeviceId Packed PCI Vendor/Device ID from Supervisor.
    /// @param bar2Size Page-rounded BAR 2 byte length from BasaltBootInfo.
    /// @returns True when the NIC initialized cleanly.
    public func Initialize(devCap uint64, vendorDeviceId uint64, bar2Size uint64) bool {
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

        let devId = uint16((vendorDeviceId >> 16) & 0xFFFFUL)
        _isRtl8125 = devId == 0x8125U || devId == 0x8126U || devId == 0x3000U

        if _devCap == 0UL {
            LastInitError = 0xDEAD7401UL
            return false
        }

        let mmioBarIdx uint64 = if bar2Size >= 0x1000UL {
            2UL
        } else {
            0UL
        }
        var barVirt uint64 = 0UL
        var dmaMapped = false
        var dmaBound = false
        var dmaVirt uint64 = 0UL
        if SipAbi.MmioMapBar(_devCap, mmioBarIdx, MmioVirtBase, out barVirt) != 0L {
            LastInitError = 0xDEAD7402UL
            return false
        }
        if SipAbi.VmoCreate(DmaVmoBytes, out _dmaVmo) != 0L {
            LastInitError = 0xDEAD7403UL
            CleanupInitResources(dmaMapped, dmaBound)
            return false
        }
        if SipAbi.VmoMap(0UL, _dmaVmo, DmaVirtBase, 0UL, DmaVmoBytes, SipAbi.ProtReadWrite, out dmaVirt) != 0L {
            LastInitError = 0xDEAD7404UL
            CleanupInitResources(dmaMapped, dmaBound)
            return false
        }
        dmaMapped = true
        if SipAbi.IommuBindVmo(_devCap, _dmaVmo, DmaIovaBase, SipAbi.DmaReadWrite) != 0L {
            LastInitError = 0xDEAD7405UL
            CleanupInitResources(dmaMapped, dmaBound)
            return false
        }
        dmaBound = true
        if SipAbi.IrqBindEvent(_devCap, 0UL, out RxIrqHandle) != 0L {
            LastInitError = 0xDEAD7406UL
            CleanupInitResources(dmaMapped, dmaBound)
            return false
        }

        SipAbi.MemZero(DmaVirtBase, DmaVmoBytes)
        SipAbi.MemoryFence()

        MaskInterrupts()
        SipAbi.WriteU8(MmioVirtBase + 0x37UL, 0x10U)
        SipAbi.MemoryFence()
        var spins uint64 = 0UL
        while (SipAbi.ReadU8(MmioVirtBase + 0x37UL) & 0x10U) != 0U && spins < 200000UL {
            SipAbi.SpinPause()
            spins = spins + 1UL
        }

        var mac uint64 = 0UL
        var bIdx uint64 = 0UL
        while bIdx < 6UL {
            mac = mac | (uint64(SipAbi.ReadU8(MmioVirtBase + bIdx)) << int32(bIdx * 8UL))
            bIdx = bIdx + 1UL
        }
        Mac48 = if mac != 0UL && mac != 0x0000FFFFFFFFFFFFUL {
            mac
        } else {
            0x025254008168UL
        }

        InitRxRingInMemory(DmaVirtBase + OffRxDesc, DmaIovaBase + OffRxBufBase)
        SipAbi.MemoryFence()

        SipAbi.WriteU8(MmioVirtBase + 0x50UL, 0xC0U)
        SipAbi.WriteU16(MmioVirtBase + 0xDAUL, uint16(PacketSlotStride))
        SipAbi.WriteU8(MmioVirtBase + 0xECUL, 0x3FU)
        SipAbi.WriteU32(MmioVirtBase + 0x08UL, 0xFFFFFFFFU)
        SipAbi.WriteU32(MmioVirtBase + 0x0CUL, 0xFFFFFFFFU)

        let rxRingIova = DmaIovaBase + OffRxDesc
        SipAbi.WriteU32(MmioVirtBase + 0xE4UL, uint32(rxRingIova & 0xFFFFFFFFUL))
        SipAbi.WriteU32(MmioVirtBase + 0xE8UL, uint32(rxRingIova >> 32))

        let txRingIova = DmaIovaBase + OffTxDesc
        SipAbi.WriteU32(MmioVirtBase + 0x20UL, uint32(txRingIova & 0xFFFFFFFFUL))
        SipAbi.WriteU32(MmioVirtBase + 0x24UL, uint32(txRingIova >> 32))

        SipAbi.WriteU32(MmioVirtBase + 0x44UL, 0x0000E70EU)
        SipAbi.WriteU32(MmioVirtBase + 0x40UL, 0x03000700U)
        SipAbi.WriteU8(MmioVirtBase + 0x37UL, 0x0CU)
        SipAbi.WriteU8(MmioVirtBase + 0x50UL, 0x00U)
        RearmInterrupt()
        return true
    }

    /// Transmits one raw L2 Ethernet II frame over the Realtek normal-priority TX descriptor ring.
    /// @param ethPtr Virtual address of the raw L2 Ethernet frame bytes.
    /// @param ethLen Exact byte length of the Ethernet frame (14..1522).
    /// @returns True when the NIC cleared OWN on the submitted TX descriptor.
    public func TransmitFrame(ethPtr uint64, ethLen uint32) bool {
        if ethLen < 14U || ethLen > 1522U || _dmaVmo == 0UL {
            return false
        }
        let slot = _txTail
        let bufOff = OffTxBufBase + (uint64(slot) * PacketSlotStride)
        SipAbi.MemCopy(DmaVirtBase + bufOff, ethPtr, uint64(ethLen))

        let desc = DmaVirtBase + OffTxDesc + (uint64(slot) * 16UL)
        WriteTxDescriptor(desc, DmaIovaBase + bufOff, ethLen, slot == (RingSlots - 1U))
        SipAbi.MemoryFence()

        _txTail = (slot + 1U) & RingMask
        if _isRtl8125 {
            SipAbi.WriteU16(MmioVirtBase + 0x90UL, 1U)
        } else {
            SipAbi.WriteU8(MmioVirtBase + 0x38UL, 0x40U)
        }
        SipAbi.MemoryFence()

        var spins uint64 = 0UL
        while (SipAbi.ReadU32(desc + 0x00UL) & DescOwn) != 0U && spins < 500000UL {
            SipAbi.SpinPause()
            spins = spins + 1UL
        }
        if (SipAbi.ReadU32(desc + 0x00UL) & DescOwn) != 0U {
            return false
        }
        TxPackets = TxPackets + 1UL
        return true
    }

    /// Pops one completed Ethernet II frame from the Realtek RX ring if OWN is clear.
    /// @param outEthPtr Receives the virtual address of the Ethernet II frame payload.
    /// @param outEthLen Receives the byte length of the Ethernet II frame (minus 4-byte FCS).
    /// @param outDescIdx Receives the RX descriptor index to recycle via <see cref="RecycleRxBuffer"/>.
    /// @returns True when a completed RX frame was dequeued.
    public func TryPopRxFrame(out outEthPtr uint64, out outEthLen uint32, out outDescIdx uint16) bool {
        outEthPtr = 0UL
        outEthLen = 0U
        outDescIdx = 0U
        SipAbi.MemoryFence()
        let slot = _rxCur
        let desc = DmaVirtBase + OffRxDesc + (uint64(slot) * 16UL)
        let opts1 = SipAbi.ReadU32(desc + 0x00UL)
        if (opts1 & DescOwn) != 0U {
            return false
        }
        let rawLen = opts1 & 0x3FFFU
        _rxCur = (slot + 1U) & RingMask
        if (opts1 & 0x00680000U) != 0U || (opts1 & 0x30000000U) != 0x30000000U || rawLen < 18U || rawLen > 1600U {
            RecycleRxBuffer(uint16(slot))
            return false
        }
        outEthPtr = DmaVirtBase + OffRxBufBase + (uint64(slot) * PacketSlotStride)
        outEthLen = rawLen - 4U
        outDescIdx = uint16(slot)
        RxPackets = RxPackets + 1UL
        return true
    }

    /// Re-arms RX descriptor <paramref name="descIdx"/> with OWN and EOR (for the final slot) for hardware DMA reuse.
    /// @param descIdx RX descriptor slot index (0..15).
    public func RecycleRxBuffer(descIdx uint16) void {
        let slot = uint32(descIdx) & RingMask
        let desc = DmaVirtBase + OffRxDesc + (uint64(slot) * 16UL)
        let eorBit = if slot == (RingSlots - 1U) {
            DescEor
        } else {
            0U
        }
        SipAbi.WriteU32(desc + 0x04UL, 0U)
        SipAbi.MemoryFence()
        SipAbi.WriteU32(desc + 0x00UL, DescOwn | eorBit | uint32(PacketSlotStride))
        SipAbi.MemoryFence()
    }

    /// Masks Realtek RX/TX interrupts during active masked-poll RX burst draining.
    public func MaskInterrupt() void {
        if _dmaVmo != 0UL {
            MaskInterrupts()
        }
    }

    /// Acknowledges pending ISR status bits and re-enables ROK/TOK interrupts.
    public func RearmInterrupt() void {
        if _dmaVmo == 0UL {
            return
        }
        if _isRtl8125 {
            let isr = SipAbi.ReadU32(MmioVirtBase + 0x003CUL)
            if isr != 0U {
                SipAbi.WriteU32(MmioVirtBase + 0x003CUL, isr)
            }
            SipAbi.WriteU32(MmioVirtBase + 0x0038UL, 0x00000005U)
        } else {
            let isr = SipAbi.ReadU16(MmioVirtBase + 0x3EUL)
            if isr != 0U {
                SipAbi.WriteU16(MmioVirtBase + 0x3EUL, isr)
            }
            SipAbi.WriteU16(MmioVirtBase + 0x3CUL, 0x0005U)
        }
        SipAbi.MemoryFence()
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
            MaskInterrupts()
            SipAbi.WriteU8(MmioVirtBase + 0x37UL, 0U)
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

    /// Verifies Realtek RX/TX descriptor ring OWN/EOR/FS/LS bit layouts and 64-bit IOVA encoding in an isolated scratch buffer.
    /// @param scratchAddr Mapped writable 4 KB scratch buffer.
    /// @returns True when all descriptor encoding invariants match hardware expectations.
    public func VerifyDescriptorRingSelfTest(scratchAddr uint64) bool {
        let rxRing = scratchAddr
        let txDesc = scratchAddr + 0x200UL
        let testIova uint64 = 0x0000000240000000UL
        InitRxRingInMemory(rxRing, testIova)
        let d0Opts = SipAbi.ReadU32(rxRing + 0x00UL)
        let d0Addr = SipAbi.ReadU64(rxRing + 0x08UL)
        let d15Opts = SipAbi.ReadU32(rxRing + (15UL * 16UL) + 0x00UL)
        let d15Addr = SipAbi.ReadU64(rxRing + (15UL * 16UL) + 0x08UL)
        if d0Opts != (DescOwn | uint32(PacketSlotStride)) || d0Addr != testIova {
            return false
        }
        if d15Opts != (DescOwn | DescEor | uint32(PacketSlotStride)) ||
            d15Addr != (testIova + (15UL * PacketSlotStride)) {
            return false
        }
        WriteTxDescriptor(txDesc, testIova + 0x8000UL, 128U, true)
        let txOpts = SipAbi.ReadU32(txDesc + 0x00UL)
        let txAddr = SipAbi.ReadU64(txDesc + 0x08UL)
        return txOpts == (DescOwn | DescEor | DescFs | DescLs | 128U) && txAddr == (testIova + 0x8000UL)
    }

    /// Masks all Realtek interrupt sources across RTL8168 and RTL8125 register layouts.
    private func MaskInterrupts() void {
        if _isRtl8125 {
            SipAbi.WriteU32(MmioVirtBase + 0x0038UL, 0U)
        } else {
            SipAbi.WriteU16(MmioVirtBase + 0x3CUL, 0U)
        }
        SipAbi.MemoryFence()
    }

    /// Populates a 16-entry Realtek RX descriptor ring at <paramref name="ringAddr"/> pointing to contiguous 2 KB buffers at <paramref name="bufIovaBase"/>.
    /// @param ringAddr Virtual address of the 256-byte RX descriptor array.
    /// @param bufIovaBase Starting 64-bit IOVA of the 16 x 2 KB RX buffers.
    private func InitRxRingInMemory(ringAddr uint64, bufIovaBase uint64) void {
        var i uint32 = 0U
        while i < RingSlots {
            let desc = ringAddr + (uint64(i) * 16UL)
            let eorBit = if i == (RingSlots - 1U) {
                DescEor
            } else {
                0U
            }
            SipAbi.WriteU32(desc + 0x00UL, DescOwn | eorBit | uint32(PacketSlotStride))
            SipAbi.WriteU32(desc + 0x04UL, 0U)
            SipAbi.WriteU64(desc + 0x08UL, bufIovaBase + (uint64(i) * PacketSlotStride))
            i = i + 1U
        }
    }

    /// Writes one 16-byte Realtek TX descriptor with OWN, FS, LS, optional EOR, byte length, and 64-bit IOVA.
    /// @param descAddr Virtual address of the 16-byte TX descriptor slot.
    /// @param bufIova 64-bit IOVA of the packet buffer.
    /// @param frameLen Ethernet frame byte length.
    /// @param isEndOfRing True when writing the final descriptor slot (sets EOR).
    private func WriteTxDescriptor(descAddr uint64, bufIova uint64, frameLen uint32, isEndOfRing bool) void {
        let eorBit = if isEndOfRing {
            DescEor
        } else {
            0U
        }
        SipAbi.WriteU32(descAddr + 0x04UL, 0U)
        SipAbi.WriteU64(descAddr + 0x08UL, bufIova)
        SipAbi.MemoryFence()
        SipAbi.WriteU32(descAddr + 0x00UL, DescOwn | eorBit | DescFs | DescLs | (frameLen & 0xFFFFU))
    }
}
