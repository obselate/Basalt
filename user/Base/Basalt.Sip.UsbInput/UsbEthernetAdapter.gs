package Basalt.Sip.UsbInput

import Basalt.Sip.Common

/// Ring-3 USB CDC-ECM and CDC-NCM (including RTL8153) Ethernet bridge hosted inside XHCI.EXE, exposing raw L2 Ethernet frames over the shared 128 KiB NET.USB packet ring.
public shared class UsbEthernetAdapter {
    /// Byte offset of the 64-TRB Bulk-OUT Transfer Ring inside the owning controller's 512 KiB DMA VMO.
    public const OffNetOutRing uint64 = 0x32000UL

    /// Byte offset of the 64-TRB Bulk-IN Transfer Ring inside the owning controller's 512 KiB DMA VMO.
    public const OffNetInRing uint64 = 0x32800UL

    /// Byte offset of the 4 KiB Bulk-OUT Ethernet TX staging buffer inside the owning controller's DMA VMO.
    public const OffNetTxBuf uint64 = 0x33000UL

    /// Byte offset of the 4 KiB Bulk-IN Ethernet RX staging buffer inside the owning controller's DMA VMO.
    public const OffNetRxBuf uint64 = 0x34000UL

    /// Maximum single Bulk-IN transfer size in bytes posted on the USB Ethernet RX ring.
    public const MaxRxTransferBytes uint32 = 2048U

    /// Virtual mapping base for the 128 KiB shared NET.USB packet ring VMO inside XHCI.EXE.
    private const BridgeRingVaddr uint64 = 0x00000080011C0000UL

    /// CDC-NCM 16-bit Transfer Header signature ("NCMH" little-endian).
    private const Nth16Signature uint32 = 0x484D434EU

    /// CDC-NCM 16-bit Datagram Pointer Table signature ("NCM0" little-endian).
    private const Ndp16Signature uint32 = 0x304D434EU

    /// True when a USB CDC-ECM or CDC-NCM Ethernet adapter has been enumerated and initialized.
    public var IsReady bool = false

    /// Active USB Ethernet driver kind (NicKindUsbCdcEcm, NicKindUsbCdcNcm, or NicKindNone).
    public var NicKind uint32 = 0U

    /// 48-bit Ethernet MAC address parsed from the adapter's USB iMACAddress string descriptor.
    public var Mac48 uint64 = 0UL

    /// Packed USB vendor and product identifier ((pid << 16) | vid).
    public var VendorDeviceId uint64 = 0UL

    /// Active NET.USB bridge notification channel endpoint handle, or 0 when unbound.
    public var BridgeEp uint64 = 0UL

    /// Owning xHCI controller index (-1 when detached).
    private var _ctrlIndex int32 = -1

    /// Mapped virtual base of the owning controller's 512 KiB DMA VMO.
    private var _dmaVirtBase uint64 = 0UL

    /// Non-identity IOMMU IOVA base of the owning controller's 512 KiB DMA VMO.
    private var _dmaIovaBase uint64 = 0UL

    /// Owning xHCI device Slot ID.
    private var _slotId uint32 = 0U

    /// Configured Bulk-OUT endpoint Device Context Index.
    private var _bulkOutDci uint32 = 0U

    /// Configured Bulk-IN endpoint Device Context Index.
    private var _bulkInDci uint32 = 0U

    /// Maximum USB packet size of the Bulk-OUT endpoint (used for ZLP termination).
    private var _bulkOutMaxPkt uint32 = 512U

    /// Mapped 128 KiB NET.USB shared packet ring VMO handle, or 0 when unbound.
    private var _bridgeRingVmo uint64 = 0UL

    /// Monotonic 16-bit sequence counter for outbound CDC-NCM NTH16 headers.
    private var _ncmTxSeq uint16 = 0U

    /// Resets all USB Ethernet adapter state prior to controller enumeration.
    public func ResetState() void {
        CloseBridge()
        IsReady = false
        NicKind = InputNetworkProtocol.NicKindNone
        Mac48 = 0UL
        VendorDeviceId = 0UL
        _ctrlIndex = -1
        _dmaVirtBase = 0UL
        _dmaIovaBase = 0UL
        _slotId = 0U
        _bulkOutDci = 0U
        _bulkInDci = 0U
        _bulkOutMaxPkt = 512U
        _ncmTxSeq = 0U
    }

    /// Registers an enumerated USB CDC-ECM or CDC-NCM adapter bound to <paramref name="ctrlIndex"/> and <paramref name="slotId"/>.
    /// @param ctrlIndex Zero-based owning xHCI controller index.
    /// @param dmaVirtBase Mapped virtual base of the owning controller's DMA VMO.
    /// @param dmaIovaBase Non-identity IOMMU IOVA base of the owning controller's DMA VMO.
    /// @param slotId xHCI device Slot ID.
    /// @param bulkOutDci Configured Bulk-OUT endpoint DCI.
    /// @param bulkInDci Configured Bulk-IN endpoint DCI.
    /// @param bulkOutMaxPkt Bulk-OUT endpoint maximum packet size in bytes.
    /// @param nicKind InputNetworkProtocol.NicKindUsbCdcEcm or NicKindUsbCdcNcm.
    /// @param mac48 48-bit Ethernet MAC address in low 48 bits.
    /// @param vendorDeviceId Packed ((pid << 16) | vid) device identity.
    /// @returns True when the adapter was registered cleanly.
    public func InitializeDevice(
        ctrlIndex int32,
        dmaVirtBase uint64,
        dmaIovaBase uint64,
        slotId uint32,
        bulkOutDci uint32,
        bulkInDci uint32,
        bulkOutMaxPkt uint32,
        nicKind uint32,
        mac48 uint64,
        vendorDeviceId uint64
    ) bool {
        if IsReady || slotId == 0U || bulkOutDci == 0U || bulkInDci == 0U {
            return false
        }
        _ctrlIndex = ctrlIndex
        _dmaVirtBase = dmaVirtBase
        _dmaIovaBase = dmaIovaBase
        _slotId = slotId
        _bulkOutDci = bulkOutDci
        _bulkInDci = bulkInDci
        _bulkOutMaxPkt = if bulkOutMaxPkt >= 64U {
            bulkOutMaxPkt
        } else {
            64U
        }
        NicKind = nicKind
        Mac48 = mac48
        VendorDeviceId = vendorDeviceId
        _ncmTxSeq = 0U
        IsReady = true
        return true
    }

    /// Returns true when an incoming xHCI Transfer Event matches the active USB Ethernet Bulk-IN endpoint.
    /// @param ctrlIndex Zero-based xHCI controller index.
    /// @param slotId Transfer Event Slot ID.
    /// @param epId Transfer Event Endpoint DCI.
    /// @returns True when the event belongs to the USB Ethernet RX pipe.
    public func MatchesRxEvent(ctrlIndex int32, slotId uint32, epId uint32) bool ->
    IsReady && ctrlIndex == _ctrlIndex && slotId == _slotId && epId == _bulkInDci

    /// Returns the active USB Ethernet Slot ID on <paramref name="ctrlIndex"/>, or 0 if not attached to that controller.
    /// @param ctrlIndex Zero-based xHCI controller index.
    /// @returns Active Slot ID or 0.
    public func ActiveSlotOnController(ctrlIndex int32) uint32 ->
    if IsReady && ctrlIndex == _ctrlIndex {
        _slotId
    } else {
        0U
    }

    /// Returns the active USB Ethernet Bulk-IN DCI on <paramref name="ctrlIndex"/>, or 0 if not attached to that controller.
    /// @param ctrlIndex Zero-based xHCI controller index.
    /// @returns Active Bulk-IN DCI or 0.
    public func ActiveInDciOnController(ctrlIndex int32) uint32 ->
    if IsReady && ctrlIndex == _ctrlIndex {
        _bulkInDci
    } else {
        0U
    }

    /// Detaches the USB Ethernet adapter when its owning xHCI slot is unplugged.
    /// @param ctrlIndex Zero-based xHCI controller index.
    /// @param slotId Unplugged xHCI Slot ID.
    public func DetachIfSlot(ctrlIndex int32, slotId uint32) void {
        if IsReady && _ctrlIndex == ctrlIndex && _slotId == slotId {
            IsReady = false
            _ctrlIndex = -1
            _slotId = 0U
            _bulkOutDci = 0U
            _bulkInDci = 0U
            if _bridgeRingVmo != 0UL {
                SipAbi.WriteU32(BridgeRingVaddr + 0x1CUL, 0U)
                SipAbi.MemoryFence()
            }
        }
    }

    /// Accepts a linearly transferred NET.USB bridge endpoint and 128 KiB shared packet ring VMO from Supervisor.
    /// @param ctrlEp Supervisor control channel endpoint.
    /// @returns RpcOk on success, or an explicit negative RPC error code.
    public func AcceptBridgeSession(ctrlEp uint64) int32 {
        var ep uint64 = 0UL
        var ringVmo uint64 = 0UL
        if !SipServiceProtocol.RecvHandleBlocking(ctrlEp, out ep) {
            return SipServiceProtocol.RpcErrInvalid
        }
        if !SipServiceProtocol.RecvHandleBlocking(ctrlEp, out ringVmo) {
            let _ = SipAbi.CapRevoke(ep, 0UL)
            return SipServiceProtocol.RpcErrInvalid
        }
        if !IsReady {
            let _ = SipAbi.CapRevoke(ep, 0UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return SipServiceProtocol.RpcErrNotFound
        }

        CloseBridge()
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(
            0UL,
            ringVmo,
            BridgeRingVaddr,
            0UL,
            InputNetworkProtocol.UsbNetRingVmoBytes,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            let _ = SipAbi.CapRevoke(ep, 0UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }

        BridgeEp = ep
        _bridgeRingVmo = ringVmo
        SipAbi.WriteU64(BridgeRingVaddr + 0x00UL, InputNetworkProtocol.UsbNetRingMagic)
        SipAbi.WriteU32(BridgeRingVaddr + 0x1CUL, 1U)
        SipAbi.WriteU64(BridgeRingVaddr + 0x20UL, Mac48)
        SipAbi.MemoryFence()
        return SipServiceProtocol.RpcOk
    }

    /// Processes a completed Bulk-IN USB Ethernet transfer of <paramref name="actualLen"/> bytes and pushes decoded L2 Ethernet frames into the NET.USB RX ring.
    /// @param actualLen Exact byte count received into OffNetRxBuf.
    public func OnRxCompleted(actualLen uint32) void {
        if !IsReady || _bridgeRingVmo == 0UL || actualLen < 14U || actualLen > MaxRxTransferBytes {
            return
        }
        let rxAddr = _dmaVirtBase + OffNetRxBuf
        if NicKind == InputNetworkProtocol.NicKindUsbCdcNcm {
            DecodeNcmRxBlock(rxAddr, actualLen)
        } else {
            PushRxFrameToBridge(rxAddr, actualLen)
        }
    }

    /// Drains all queued outbound Ethernet frames from the NET.USB TX ring and submits them over Bulk-OUT to the USB Ethernet adapter.
    /// @returns True when at least one outbound Ethernet frame was transmitted.
    public func FlushPendingTx() bool {
        if !IsReady || _bridgeRingVmo == 0UL {
            return false
        }
        var sentAny = false
        var iter int32 = 0
        while iter < 16 {
            let txRead = SipAbi.ReadU32(BridgeRingVaddr + 0x14UL)
            let txWrite = SipAbi.ReadU32(BridgeRingVaddr + 0x10UL)
            if txRead == txWrite {
                break
            }
            let slotAddr = BridgeRingVaddr +
                InputNetworkProtocol.UsbNetTxRingOffset +
                (uint64(txRead & InputNetworkProtocol.UsbNetSlotMask) * InputNetworkProtocol.UsbNetSlotStride)
            let frameLen = SipAbi.ReadU32(slotAddr + 0x00UL)
            if frameLen >= 14U && frameLen <= 1522U {
                let txAddr = _dmaVirtBase + OffNetTxBuf
                var usbLen uint32 = 0U
                if NicKind == InputNetworkProtocol.NicKindUsbCdcNcm {
                    usbLen = EncodeNcmTxBlock(slotAddr + 0x10UL, frameLen, txAddr)
                } else {
                    SipAbi.MemCopy(txAddr, slotAddr + 0x10UL, uint64(frameLen))
                    usbLen = frameLen
                }
                SipAbi.MemoryFence()
                if usbLen > 0U {
                    let _ = UsbInputProgram.SubmitNetTxOnController(
                        _ctrlIndex,
                        _slotId,
                        _bulkOutDci,
                        _dmaIovaBase + OffNetTxBuf,
                        usbLen,
                        _bulkOutMaxPkt
                    )
                    sentAny = true
                }
            }
            SipAbi.WriteU32(BridgeRingVaddr + 0x14UL, txRead + 1U)
            SipAbi.MemoryFence()
            iter = iter + 1
        }
        return sentAny
    }

    /// Closes the mapped NET.USB packet ring and channel endpoint cleanly when the peer disconnects or XHCI.EXE shuts down.
    public func CloseBridge() void {
        if BridgeEp != 0UL {
            let _ = SipAbi.CapRevoke(BridgeEp, 0UL)
            BridgeEp = 0UL
        }
        if _bridgeRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _bridgeRingVmo, BridgeRingVaddr, 0UL, InputNetworkProtocol.UsbNetRingVmoBytes)
            let _ = SipAbi.CapRevoke(_bridgeRingVmo, 1UL)
            _bridgeRingVmo = 0UL
        }
    }

    /// Releases all NET.USB bridge resources during XHCI.EXE shutdown.
    public func Shutdown() void {
        CloseBridge()
        IsReady = false
    }

    /// Encodes one raw Ethernet frame into a single-datagram CDC-NCM 16-bit NTB (NTH16 + NDP16 + payload).
    /// @param frameSrc Source mapped virtual address of the raw L2 Ethernet frame.
    /// @param frameLen Byte length of the Ethernet frame (14..1522).
    /// @param dstBuf Destination mapped virtual address in OffNetTxBuf (at least 4 KiB).
    /// @returns Total byte length of the encoded CDC-NCM NTB transfer block.
    private func EncodeNcmTxBlock(frameSrc uint64, frameLen uint32, dstBuf uint64) uint32 {
        let ndpOff uint32 = 16U
        let payloadOff uint32 = 32U
        let totalLen = payloadOff + frameLen
        SipAbi.MemZero(dstBuf, 32UL)
        SipAbi.WriteU32(dstBuf + 0x00UL, Nth16Signature)
        SipAbi.WriteU16(dstBuf + 0x04UL, 12U)
        SipAbi.WriteU16(dstBuf + 0x06UL, _ncmTxSeq)
        SipAbi.WriteU16(dstBuf + 0x08UL, uint16(totalLen))
        SipAbi.WriteU16(dstBuf + 0x0AUL, uint16(ndpOff))
        _ncmTxSeq = uint16(uint32(_ncmTxSeq) + 1U)

        SipAbi.WriteU32(dstBuf + uint64(ndpOff) + 0x00UL, Ndp16Signature)
        SipAbi.WriteU16(dstBuf + uint64(ndpOff) + 0x04UL, 16U)
        SipAbi.WriteU16(dstBuf + uint64(ndpOff) + 0x06UL, 0U)
        SipAbi.WriteU16(dstBuf + uint64(ndpOff) + 0x08UL, uint16(payloadOff))
        SipAbi.WriteU16(dstBuf + uint64(ndpOff) + 0x0AUL, uint16(frameLen))
        SipAbi.WriteU16(dstBuf + uint64(ndpOff) + 0x0CUL, 0U)
        SipAbi.WriteU16(dstBuf + uint64(ndpOff) + 0x0EUL, 0U)
        SipAbi.MemCopy(dstBuf + uint64(payloadOff), frameSrc, uint64(frameLen))
        return totalLen
    }

    /// Parses a CDC-NCM 16-bit NTB (NTH16 + chained NDP16 datagram tables) and pushes each valid Ethernet frame into the NET.USB RX ring.
    /// @param ntbAddr Mapped virtual address of the received NTB buffer.
    /// @param ntbLen Exact received byte length of the Bulk-IN transfer.
    private func DecodeNcmRxBlock(ntbAddr uint64, ntbLen uint32) void {
        if ntbLen < 28U || SipAbi.ReadU32(ntbAddr + 0x00UL) != Nth16Signature {
            return
        }
        let blockLen = uint32(SipAbi.ReadU16(ntbAddr + 0x08UL))
        let limit = if blockLen > 0U && blockLen < ntbLen {
            blockLen
        } else {
            ntbLen
        }
        var ndpOff = uint32(SipAbi.ReadU16(ntbAddr + 0x0AUL))
        var ndpHops int32 = 0
        while ndpOff >= 12U && (ndpOff + 16U) <= limit && ndpHops < 8 {
            let sig = SipAbi.ReadU32(ntbAddr + uint64(ndpOff))
            if (sig & 0x00FFFFFFU) != (Ndp16Signature & 0x00FFFFFFU) {
                break
            }
            let ndpLen = uint32(SipAbi.ReadU16(ntbAddr + uint64(ndpOff) + 4UL))
            let nextNdp = uint32(SipAbi.ReadU16(ntbAddr + uint64(ndpOff) + 6UL))
            if ndpLen < 16U || (ndpOff + ndpLen) > limit {
                break
            }
            var entryOff uint32 = 8U
            while (entryOff + 4U) <= ndpLen {
                let dgIdx = uint32(SipAbi.ReadU16(ntbAddr + uint64(ndpOff + entryOff)))
                let dgLen = uint32(SipAbi.ReadU16(ntbAddr + uint64(ndpOff + entryOff + 2U)))
                if dgIdx == 0U && dgLen == 0U {
                    break
                }
                if dgLen >= 14U && dgLen <= 1522U && (dgIdx + dgLen) <= limit {
                    PushRxFrameToBridge(ntbAddr + uint64(dgIdx), dgLen)
                }
                entryOff = entryOff + 4U
            }
            if nextNdp == 0U || nextNdp <= ndpOff {
                break
            }
            ndpOff = nextNdp
            ndpHops = ndpHops + 1
        }
    }

    /// Copies one raw L2 Ethernet frame into the next available NET.USB RX ring slot and signals NET.EXE.
    /// @param frameAddr Mapped virtual address of the received L2 Ethernet frame.
    /// @param frameLen Byte length of the Ethernet frame (14..1522).
    private func PushRxFrameToBridge(frameAddr uint64, frameLen uint32) void {
        if frameLen < 14U || frameLen > 1522U || _bridgeRingVmo == 0UL {
            return
        }
        let rxWrite = SipAbi.ReadU32(BridgeRingVaddr + 0x08UL)
        let rxRead = SipAbi.ReadU32(BridgeRingVaddr + 0x0CUL)
        if (rxWrite - rxRead) >= InputNetworkProtocol.UsbNetSlotCount {
            let drops = SipAbi.ReadU32(BridgeRingVaddr + 0x18UL)
            SipAbi.WriteU32(BridgeRingVaddr + 0x18UL, drops + 1U)
            return
        }
        let slotAddr = BridgeRingVaddr +
            InputNetworkProtocol.UsbNetRxRingOffset +
            (uint64(rxWrite & InputNetworkProtocol.UsbNetSlotMask) * InputNetworkProtocol.UsbNetSlotStride)
        SipAbi.WriteU32(slotAddr + 0x00UL, frameLen)
        SipAbi.MemCopy(slotAddr + 0x10UL, frameAddr, uint64(frameLen))
        SipAbi.MemoryFence()
        SipAbi.WriteU32(BridgeRingVaddr + 0x08UL, rxWrite + 1U)
        SipAbi.MemoryFence()
        if BridgeEp != 0UL {
            let _ = SipAbi.RingSignal(BridgeEp)
        }
    }
}
