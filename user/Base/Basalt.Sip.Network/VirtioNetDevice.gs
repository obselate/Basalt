package Basalt.Sip.Network

import Basalt.Sip.Common

/// Drives modern VirtIO 1.0 PCIe virtio-net-pci behind Intel VT-d DMA and remapped MSI-X RX/TX split virtqueues.
public shared class VirtioNetDevice {
    /// Virtual mapping base for PCIe BAR 4 (16 KB VirtIO modern capability aperture).
    public const Bar4VirtBase uint64 = 0x0000008002000000UL

    /// Virtual mapping base for the 128 KB VirtIO-Net queue and packet DMA VMO.
    public const DmaVirtBase uint64 = 0x0000008003000000UL

    /// Non-identity VT-d IOVA base for the 128 KB VirtIO-Net DMA VMO.
    public const DmaIovaBase uint64 = 0x0000000180000000UL

    /// Byte length of the VirtIO-Net DMA VMO (128 KB).
    public const DmaVmoBytes uint64 = 131072UL

    /// Virtual scratch buffer inside the DMA VMO used by Ipv4Stack for Ethernet frame assembly (2 KB).
    public const TxBuildScratchVirt uint64 = DmaVirtBase + 0x18000UL

    /// Number of pre-posted RX and TX packet slots.
    private const PacketSlotCount uint16 = 16U

    /// Byte stride of each RX and TX packet buffer (2 KB).
    private const PacketSlotStride uint64 = 2048UL

    /// VirtIO 1.0 virtio_net_hdr_v1 byte length when VIRTIO_F_VERSION_1 is negotiated.
    private const VirtioNetHdrBytes uint32 = 12U

    /// Offset of the RX descriptor table inside the DMA VMO.
    private const OffRxDesc uint64 = 0x0000UL

    /// Offset of the RX available ring inside the DMA VMO.
    private const OffRxAvail uint64 = 0x1000UL

    /// Offset of the RX used ring inside the DMA VMO.
    private const OffRxUsed uint64 = 0x2000UL

    /// Offset of the TX descriptor table inside the DMA VMO.
    private const OffTxDesc uint64 = 0x3000UL

    /// Offset of the TX available ring inside the DMA VMO.
    private const OffTxAvail uint64 = 0x4000UL

    /// Offset of the TX used ring inside the DMA VMO.
    private const OffTxUsed uint64 = 0x5000UL

    /// Base offset of the 16 RX packet buffers inside the DMA VMO.
    private const OffRxBufBase uint64 = 0x8000UL

    /// Base offset of the 16 TX packet buffers inside the DMA VMO.
    private const OffTxBufBase uint64 = 0x10000UL

    /// Kernel-mediated MSI-X IRQ event handle for VirtIO RX queue 0.
    public var RxIrqHandle uint64 = 0UL

    /// Hardware 48-bit Ethernet MAC address packed little-endian (byte 0 in low 8 bits).
    public var Mac48 uint64 = 0UL

    /// Packed PCI Vendor (low 16) and Device (high 16) identifier for virtio-net-pci.
    public var VendorDeviceId uint64 = 0x10411AF4UL

    /// Cumulative number of Ethernet frames received from hardware RX DMA.
    public var RxPackets uint64 = 0UL

    /// Cumulative number of Ethernet frames transmitted over hardware TX DMA.
    public var TxPackets uint64 = 0UL

    /// Diagnostic initialization error code (0 on success).
    public var LastInitError uint64 = 0UL

    /// Derived DeviceCap lease handle for virtio-net-pci.
    private var _devCap uint64 = 0UL

    /// 128 KB DMA VMO handle bound into the NIC's IOMMU domain.
    private var _dmaVmo uint64 = 0UL

    /// Kernel-mediated MSI-X IRQ event handle for VirtIO config vector 0.
    private var _cfgIrq uint64 = 0UL

    /// Kernel-mediated MSI-X IRQ event handle for VirtIO TX queue 1.
    private var _txIrq uint64 = 0UL

    /// Hardware RX virtqueue size reported by COMMON_CFG.
    private var _rxQueueSize uint16 = 0U

    /// Hardware TX virtqueue size reported by COMMON_CFG.
    private var _txQueueSize uint16 = 0U

    /// Ring-3 MMIO virtual address for kicking RX queue 0.
    private var _rxNotifyVirt uint64 = 0UL

    /// Ring-3 MMIO virtual address for kicking TX queue 1.
    private var _txNotifyVirt uint64 = 0UL

    /// Next RX available ring index.
    private var _rxAvailIdx uint16 = 0U

    /// Last observed RX used ring index.
    private var _rxLastUsed uint16 = 0U

    /// Next TX available ring index.
    private var _txAvailIdx uint16 = 0U

    /// Last observed TX used ring index.
    private var _txLastUsed uint16 = 0U

    /// Next TX packet slot index (0..15).
    private var _nextTxSlot uint16 = 0U

    /// Initializes virtio-net-pci behind Intel VT-d DMA and MSI-X and pre-posts 16 RX DMA buffers.
    /// @param devCap Derived DeviceCap lease for virtio-net-pci.
    /// @returns True when hardware bring-up succeeded and RX/TX queues are active.
    public func Initialize(devCap uint64) bool {
        _devCap = devCap
        _dmaVmo = 0UL
        _cfgIrq = 0UL
        RxIrqHandle = 0UL
        _txIrq = 0UL
        Mac48 = 0UL
        RxPackets = 0UL
        TxPackets = 0UL
        LastInitError = 0UL
        _rxAvailIdx = 0U
        _rxLastUsed = 0U
        _txAvailIdx = 0U
        _txLastUsed = 0U
        _nextTxSlot = 0U

        if _devCap == 0UL {
            LastInitError = 0xDEAD7001UL
            return false
        }

        var barVirt uint64 = 0UL
        var dmaMapped = false
        var dmaBound = false
        var dmaVirt uint64 = 0UL
        if SipAbi.MmioMapBar(_devCap, 4UL, Bar4VirtBase, out barVirt) != 0L {
            LastInitError = 0xDEAD7002UL
            return false
        }
        if SipAbi.VmoCreate(DmaVmoBytes, out _dmaVmo) != 0L {
            LastInitError = 0xDEAD7003UL
            CleanupInitResources(dmaMapped, dmaBound)
            return false
        }
        if SipAbi.VmoMap(0UL, _dmaVmo, DmaVirtBase, 0UL, DmaVmoBytes, SipAbi.ProtReadWrite, out dmaVirt) != 0L {
            LastInitError = 0xDEAD7004UL
            CleanupInitResources(dmaMapped, dmaBound)
            return false
        }
        dmaMapped = true
        if SipAbi.IommuBindVmo(_devCap, _dmaVmo, DmaIovaBase, SipAbi.DmaReadWrite) != 0L {
            LastInitError = 0xDEAD7005UL
            CleanupInitResources(dmaMapped, dmaBound)
            return false
        }
        dmaBound = true
        if SipAbi.IrqBindEvent(_devCap, 0UL, out _cfgIrq) != 0L || SipAbi.IrqBindEvent(
            _devCap,
            1UL,
            out RxIrqHandle
        ) != 0L ||
            SipAbi.IrqBindEvent(_devCap, 2UL, out _txIrq) != 0L {
            LastInitError = 0xDEAD7006UL
            CleanupInitResources(dmaMapped, dmaBound)
            return false
        }

        SipAbi.MemZero(DmaVirtBase, DmaVmoBytes)
        SipAbi.MemoryFence()

        let common = Bar4VirtBase
        SipAbi.WriteU8(common + 0x14UL, 0U)
        SipAbi.MemoryFence()
        var spins uint64 = 0UL
        while SipAbi.ReadU8(common + 0x14UL) != 0U && spins < 100000UL {
            SipAbi.SpinPause()
            spins = spins + 1UL
        }
        if SipAbi.ReadU8(common + 0x14UL) != 0U {
            LastInitError = 0xDEAD7007UL
            CleanupInitResources(dmaMapped, dmaBound)
            return false
        }

        SipAbi.WriteU8(common + 0x14UL, 1U)
        SipAbi.MemoryFence()
        SipAbi.WriteU8(common + 0x14UL, 3U)
        SipAbi.MemoryFence()

        SipAbi.WriteU32(common + 0x00UL, 0U)
        SipAbi.MemoryFence()
        let feat0 = SipAbi.ReadU32(common + 0x04UL)

        SipAbi.WriteU32(common + 0x00UL, 1U)
        SipAbi.MemoryFence()
        let feat1 = SipAbi.ReadU32(common + 0x04UL)
        if (feat1 & 0x03U) != 0x03U {
            LastInitError = 0xDEAD7008UL | (uint64(feat1) << 32)
            CleanupInitResources(dmaMapped, dmaBound)
            return false
        }

        SipAbi.WriteU32(common + 0x08UL, 0U)
        SipAbi.MemoryFence()
        SipAbi.WriteU32(common + 0x0CUL, feat0 & 0x20U)
        SipAbi.MemoryFence()

        SipAbi.WriteU32(common + 0x08UL, 1U)
        SipAbi.MemoryFence()
        SipAbi.WriteU32(common + 0x0CUL, 0x03U)
        SipAbi.MemoryFence()

        SipAbi.WriteU8(common + 0x14UL, 11U)
        SipAbi.MemoryFence()
        if (SipAbi.ReadU8(common + 0x14UL) & 8U) == 0U {
            LastInitError = 0xDEAD7009UL
            CleanupInitResources(dmaMapped, dmaBound)
            return false
        }

        SipAbi.WriteU16(common + 0x10UL, 0U)
        SipAbi.MemoryFence()
        if SipAbi.ReadU16(common + 0x10UL) != 0U {
            LastInitError = 0xDEAD700AUL
            CleanupInitResources(dmaMapped, dmaBound)
            return false
        }

        if !ConfigureVirtqueue(0U, OffRxDesc, OffRxAvail, OffRxUsed, 1U, out _rxQueueSize, out _rxNotifyVirt) {
            LastInitError = 0xDEAD700BUL
            CleanupInitResources(dmaMapped, dmaBound)
            return false
        }
        if !ConfigureVirtqueue(1U, OffTxDesc, OffTxAvail, OffTxUsed, 2U, out _txQueueSize, out _txNotifyVirt) {
            LastInitError = 0xDEAD700CUL
            CleanupInitResources(dmaMapped, dmaBound)
            return false
        }

        let devCfg = Bar4VirtBase + 0x2000UL
        var m uint64 = 0UL
        var bIdx uint64 = 0UL
        while bIdx < 6UL {
            m = m | (uint64(SipAbi.ReadU8(devCfg + bIdx)) << int32(bIdx * 8UL))
            bIdx = bIdx + 1UL
        }
        Mac48 = m

        SipAbi.WriteU8(common + 0x14UL, 15U)
        SipAbi.MemoryFence()

        var i uint16 = 0U
        while i < PacketSlotCount {
            PostRxDescriptor(i)
            i = i + 1U
        }
        SipAbi.MemoryFence()
        SipAbi.WriteU16(_rxNotifyVirt, 0U)
        SipAbi.MemoryFence()
        return true
    }

    /// Transmits one raw L2 Ethernet II frame over TX virtqueue 1 with a 12-byte zeroed VirtIO 1.0 header.
    /// @param ethPtr Virtual address of the raw L2 Ethernet frame bytes.
    /// @param ethLen Exact byte length of the Ethernet frame (14..1514).
    /// @returns True when the hardware TX descriptor completed cleanly.
    public func TransmitFrame(ethPtr uint64, ethLen uint32) bool {
        if ethLen < 14U || ethLen > 1600U || _txQueueSize == 0U {
            return false
        }
        let slot = _nextTxSlot
        _nextTxSlot = uint16((uint32(_nextTxSlot) + 1U) % uint32(PacketSlotCount))

        let bufOff = OffTxBufBase + (uint64(slot) * PacketSlotStride)
        SipAbi.MemZero(DmaVirtBase + bufOff, uint64(VirtioNetHdrBytes))
        SipAbi.MemCopy(DmaVirtBase + bufOff + uint64(VirtioNetHdrBytes), ethPtr, uint64(ethLen))

        let descAddr = DmaVirtBase + OffTxDesc + (uint64(slot) * 16UL)
        SipAbi.WriteU64(descAddr + 0x00UL, DmaIovaBase + bufOff)
        SipAbi.WriteU32(descAddr + 0x08UL, VirtioNetHdrBytes + ethLen)
        SipAbi.WriteU16(descAddr + 0x0CUL, 0U)
        SipAbi.WriteU16(descAddr + 0x0EUL, 0U)

        let ringSlot = uint64(_txAvailIdx % _txQueueSize)
        SipAbi.WriteU16(DmaVirtBase + OffTxAvail + 4UL + (ringSlot * 2UL), slot)
        SipAbi.MemoryFence()
        _txAvailIdx = _txAvailIdx + 1U
        SipAbi.WriteU16(DmaVirtBase + OffTxAvail + 2UL, _txAvailIdx)
        SipAbi.MemoryFence()
        SipAbi.WriteU16(_txNotifyVirt, 1U)
        SipAbi.MemoryFence()

        var spins uint64 = 0UL
        while SipAbi.ReadU16(DmaVirtBase + OffTxUsed + 2UL) == _txLastUsed && spins < 500000UL {
            SipAbi.SpinPause()
            spins = spins + 1UL
        }
        if SipAbi.ReadU16(DmaVirtBase + OffTxUsed + 2UL) == _txLastUsed {
            return false
        }
        _txLastUsed = SipAbi.ReadU16(DmaVirtBase + OffTxUsed + 2UL)
        TxPackets = TxPackets + 1UL
        return true
    }

    /// Pops one completed Ethernet II frame from RX virtqueue 0 if available.
    /// @param outEthPtr Receives the virtual address of the Ethernet II frame payload (past the 12-byte VirtIO header).
    /// @param outEthLen Receives the byte length of the Ethernet II frame.
    /// @param outDescIdx Receives the RX descriptor slot index to recycle via <see cref="RecycleRxBuffer"/>.
    /// @returns True when a received Ethernet frame was dequeued.
    public func TryPopRxFrame(out outEthPtr uint64, out outEthLen uint32, out outDescIdx uint16) bool {
        outEthPtr = 0UL
        outEthLen = 0U
        outDescIdx = 0U
        SipAbi.MemoryFence()
        let usedIdx = SipAbi.ReadU16(DmaVirtBase + OffRxUsed + 2UL)
        if usedIdx == _rxLastUsed {
            return false
        }

        let elemOff = OffRxUsed + 4UL + (uint64(_rxLastUsed % _rxQueueSize) * 8UL)
        let descId = uint16(SipAbi.ReadU32(DmaVirtBase + elemOff) & 0xFFFFU)
        let totalLen = SipAbi.ReadU32(DmaVirtBase + elemOff + 4UL)
        _rxLastUsed = _rxLastUsed + 1U

        if descId >= PacketSlotCount || totalLen <= VirtioNetHdrBytes || totalLen > uint32(PacketSlotStride) {
            if descId < PacketSlotCount {
                RecycleRxBuffer(descId)
            }
            return false
        }

        let bufOff = OffRxBufBase + (uint64(descId) * PacketSlotStride)
        outEthPtr = DmaVirtBase + bufOff + uint64(VirtioNetHdrBytes)
        outEthLen = totalLen - VirtioNetHdrBytes
        outDescIdx = descId
        RxPackets = RxPackets + 1UL
        return true
    }

    /// Re-posts an RX descriptor slot to RX virtqueue 0 and notifies the device.
    /// @param descIdx RX buffer slot index (0..15) previously returned by <see cref="TryPopRxFrame"/>.
    public func RecycleRxBuffer(descIdx uint16) void {
        if descIdx >= PacketSlotCount {
            return
        }
        PostRxDescriptor(descIdx)
        SipAbi.MemoryFence()
        SipAbi.WriteU16(_rxNotifyVirt, 0U)
        SipAbi.MemoryFence()
    }

    /// Sets VRING_AVAIL_F_NO_INTERRUPT on RX virtqueue 0 to suppress per-packet interrupts during burst draining.
    public func MaskInterrupt() void {
        if _dmaVmo != 0UL && _rxQueueSize != 0U {
            SipAbi.WriteU16(DmaVirtBase + OffRxAvail, 1U)
            SipAbi.MemoryFence()
        }
    }

    /// Clears VRING_AVAIL_F_NO_INTERRUPT on RX virtqueue 0 so hardware delivers an MSI-X interrupt when the next frame arrives.
    public func RearmInterrupt() void {
        if _dmaVmo != 0UL && _rxQueueSize != 0U {
            SipAbi.WriteU16(DmaVirtBase + OffRxAvail, 0U)
            SipAbi.MemoryFence()
        }
    }

    /// Releases DMA VMO, mapping, IOMMU binding, and IRQ events on a failed Initialize call without revoking the caller's DeviceCap.
    /// @param dmaMapped True when DmaVirtBase was mapped.
    /// @param dmaBound True when DmaIovaBase was bound in the IOMMU.
    private func CleanupInitResources(dmaMapped bool, dmaBound bool) void {
        if _cfgIrq != 0UL {
            let _ = SipAbi.CapRevoke(_cfgIrq, 0UL)
            _cfgIrq = 0UL
        }
        if RxIrqHandle != 0UL {
            let _ = SipAbi.CapRevoke(RxIrqHandle, 0UL)
            RxIrqHandle = 0UL
        }
        if _txIrq != 0UL {
            let _ = SipAbi.CapRevoke(_txIrq, 0UL)
            _txIrq = 0UL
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
        _rxQueueSize = 0U
        _txQueueSize = 0U
        _rxNotifyVirt = 0UL
        _txNotifyVirt = 0UL
        _devCap = 0UL
    }

    /// Resets virtio-net-pci and releases all MSI-X IRQ handles, VT-d DMA bindings, and device capabilities.
    public func Shutdown() void {
        if _devCap != 0UL && _dmaVmo != 0UL {
            SipAbi.WriteU8(Bar4VirtBase + 0x14UL, 0U)
            SipAbi.MemoryFence()
        }
        if _cfgIrq != 0UL {
            let _ = SipAbi.CapRevoke(_cfgIrq, 0UL)
            _cfgIrq = 0UL
        }
        if RxIrqHandle != 0UL {
            let _ = SipAbi.CapRevoke(RxIrqHandle, 0UL)
            RxIrqHandle = 0UL
        }
        if _txIrq != 0UL {
            let _ = SipAbi.CapRevoke(_txIrq, 0UL)
            _txIrq = 0UL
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

    /// Programs one VirtIO 1.0 split virtqueue in BAR 4 COMMON_CFG and binds its MSI-X vector.
    /// @param qIdx Virtqueue index (0=RX, 1=TX).
    /// @param descOff Descriptor table byte offset inside DMA VMO.
    /// @param availOff Available ring byte offset inside DMA VMO.
    /// @param usedOff Used ring byte offset inside DMA VMO.
    /// @param msixVec MSI-X vector number assigned to this virtqueue.
    /// @param outQSize Receives the hardware queue size.
    /// @param outNotifyVirt Receives the mapped MMIO doorbell address in BAR 4 NOTIFY_CFG.
    /// @returns True when the virtqueue enabled cleanly.
    private func ConfigureVirtqueue(
        qIdx uint16,
        descOff uint64,
        availOff uint64,
        usedOff uint64,
        msixVec uint16,
        out outQSize uint16,
        out outNotifyVirt uint64
    ) bool {
        outQSize = 0U
        outNotifyVirt = 0UL
        let common = Bar4VirtBase
        SipAbi.WriteU16(common + 0x16UL, qIdx)
        SipAbi.MemoryFence()
        var qSize = SipAbi.ReadU16(common + 0x18UL)
        if qSize > 256U {
            SipAbi.WriteU16(common + 0x18UL, 256U)
            SipAbi.MemoryFence()
            qSize = SipAbi.ReadU16(common + 0x18UL)
        }
        if qSize < PacketSlotCount || qSize > 256U || (qSize & (qSize - 1U)) != 0U {
            return false
        }

        let dIova = DmaIovaBase + descOff
        let aIova = DmaIovaBase + availOff
        let uIova = DmaIovaBase + usedOff
        SipAbi.WriteU32(common + 0x20UL, uint32(dIova & 0xFFFFFFFFUL))
        SipAbi.WriteU32(common + 0x24UL, uint32(dIova >> 32))
        SipAbi.WriteU32(common + 0x28UL, uint32(aIova & 0xFFFFFFFFUL))
        SipAbi.WriteU32(common + 0x2CUL, uint32(aIova >> 32))
        SipAbi.WriteU32(common + 0x30UL, uint32(uIova & 0xFFFFFFFFUL))
        SipAbi.WriteU32(common + 0x34UL, uint32(uIova >> 32))
        SipAbi.WriteU16(common + 0x1AUL, msixVec)
        SipAbi.MemoryFence()
        if SipAbi.ReadU16(common + 0x1AUL) != msixVec {
            return false
        }

        let notifyOff = uint64(SipAbi.ReadU16(common + 0x1EUL))
        outNotifyVirt = Bar4VirtBase + 0x3000UL + (notifyOff * 4UL)
        SipAbi.WriteU16(common + 0x1CUL, 1U)
        SipAbi.MemoryFence()
        outQSize = qSize
        return true
    }

    /// Publishes one device-writable 2048-byte RX packet descriptor into RX virtqueue 0.
    /// @param slot RX descriptor slot index (0..15).
    private func PostRxDescriptor(slot uint16) void {
        let bufOff = OffRxBufBase + (uint64(slot) * PacketSlotStride)
        let descAddr = DmaVirtBase + OffRxDesc + (uint64(slot) * 16UL)
        SipAbi.WriteU64(descAddr + 0x00UL, DmaIovaBase + bufOff)
        SipAbi.WriteU32(descAddr + 0x08UL, uint32(PacketSlotStride))
        SipAbi.WriteU16(descAddr + 0x0CUL, 2U)
        SipAbi.WriteU16(descAddr + 0x0EUL, 0U)

        let ringSlot = uint64(_rxAvailIdx % _rxQueueSize)
        SipAbi.WriteU16(DmaVirtBase + OffRxAvail + 4UL + (ringSlot * 2UL), slot)
        SipAbi.MemoryFence()
        _rxAvailIdx = _rxAvailIdx + 1U
        SipAbi.WriteU16(DmaVirtBase + OffRxAvail + 2UL, _rxAvailIdx)
    }
}
