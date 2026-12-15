package Basalt.Sip.UsbInput

import Basalt.Sip.Common

/// Hardware Ring-3 USB 3.0 xHCI host controller and HID Boot Keyboard/Mouse driver running behind Intel VT-d DMA and MSI-X.
public shared class XhciController {
    /// Virtual mapping base for PCIe BAR 0 (xHCI Capability, Operational, Runtime, and Doorbell registers, with MSI-X page excluded by Ring 0).
    public const Bar0VirtBase uint64 = 0x0000008002000000UL

    /// Virtual mapping base for the 256 KiB xHCI DMA VMO backing DCBAA, rings, device contexts, HID buffers, and USB BOT storage.
    public const DmaVirtBase uint64 = 0x0000008003000000UL

    /// Non-identity VT-d IOVA base for the 256 KiB xHCI DMA VMO.
    public const DmaIovaBase uint64 = 0x0000000140000000UL

    /// Byte length of the xHCI DMA VMO (256 KiB).
    public const DmaVmoBytes uint64 = 262144UL

    /// Offset of the Device Context Base Address Array inside the DMA VMO.
    private const OffDcbaa uint64 = 0x0000UL

    /// Offset of the optional Scratchpad Buffer Array inside the DMA VMO.
    private const OffScratchpadArr uint64 = 0x0800UL

    /// Offset of the 64-TRB Command Ring inside the DMA VMO.
    private const OffCmdRing uint64 = 0x1000UL

    /// Offset of the 64-TRB Event Ring inside the DMA VMO.
    private const OffEvtRing uint64 = 0x2000UL

    /// Offset of the 1-entry Event Ring Segment Table inside the DMA VMO.
    private const OffErst uint64 = 0x2800UL

    /// Offset of the shared 2 KiB Input Context staging buffer inside the DMA VMO.
    private const OffInputCtx uint64 = 0x3000UL

    /// Offset of the 512-byte EP0 control data buffer inside the DMA VMO.
    private const OffCtrlData uint64 = 0x3800UL

    /// Base offset of per-slot 2 KiB Output Device Contexts (slots 1..8) inside the DMA VMO.
    private const OffOutCtxBase uint64 = 0x4000UL

    /// Base offset of per-slot 1 KiB EP0 Transfer Rings (slots 1..8) inside the DMA VMO.
    private const OffEp0RingBase uint64 = 0x8000UL

    /// Offset of the 16-TRB Keyboard Interrupt IN Transfer Ring inside the DMA VMO.
    private const OffKbdRing uint64 = 0xA000UL

    /// Offset of the 64-byte Keyboard HID report buffer inside the DMA VMO.
    private const OffKbdBuf uint64 = 0xA400UL

    /// Offset of the 16-TRB Mouse Interrupt IN Transfer Ring inside the DMA VMO.
    private const OffMouseRing uint64 = 0xB000UL

    /// Offset of the 64-byte Mouse HID report buffer inside the DMA VMO.
    private const OffMouseBuf uint64 = 0xB400UL

    /// Base offset of optional 4 KiB Scratchpad pages inside the DMA VMO.
    private const OffScratchpadPages uint64 = 0x10000UL

    /// Number of TRB slots in the Command Ring including the trailing Link TRB.
    private const CmdRingCount uint32 = 64U

    /// Number of TRB slots in the Event Ring.
    private const EvtRingCount uint32 = 64U

    /// Number of TRB slots in each Interrupt IN Transfer Ring including the trailing Link TRB.
    private const IntrRingCount uint32 = 16U

    /// Kernel-mediated MSI-X IRQ event handle bound to Interrupter 0.
    public var IrqHandle uint64 = 0UL

    /// Bitmask of enumerated HID devices (bit 0 = keyboard, bit 1 = mouse).
    public var EnumeratedMask uint32 = 0U

    /// xHCI Slot ID assigned to the USB HID keyboard, or 0 if absent.
    public var KbdSlot uint32 = 0U

    /// xHCI Slot ID assigned to the USB HID mouse, or 0 if absent.
    public var MouseSlot uint32 = 0U

    /// Accumulated desktop cursor X coordinate clamped to [0..MaxCursorX].
    public var CursorX uint32 = 0U

    /// Accumulated desktop cursor Y coordinate clamped to [0..MaxCursorY].
    public var CursorY uint32 = 0U

    /// Inclusive maximum desktop cursor X coordinate (639 by default, updated by HidOpSetBounds).
    public var MaxCursorX uint32 = 639U

    /// Inclusive maximum desktop cursor Y coordinate (479 by default, updated by HidOpSetBounds).
    public var MaxCursorY uint32 = 479U

    /// Latest live USB mouse button bitmask (bit 0 = left, bit 1 = right, bit 2 = middle).
    public var CurrentButtons uint32 = 0U

    /// Non-zero when pointer coordinates or button state changed since the last HidOpAwaitEvents pop.
    public var PointerDirty uint32 = 0U

    /// Cumulative number of decoded USB HID key-press events.
    public var TotalKeys uint64 = 0UL

    /// Cumulative number of decoded USB HID pointer-motion events.
    public var TotalPointerMoves uint64 = 0UL

    /// Cumulative number of decoded USB HID left-button press transitions.
    public var TotalButtonDowns uint64 = 0UL

    /// Cumulative number of processed hardware MSI-X interrupts from Interrupter 0.
    public var IrqCount uint64 = 0UL

    /// First eight decoded ASCII keystrokes packed little-endian (byte 0 = first key).
    public var PackedAscii uint64 = 0UL

    /// Diagnostic initialization error code (0 on success).
    public var LastInitError uint64 = 0UL

    /// Derived DeviceCap lease handle for the xHCI PCIe function.
    private var _devCap uint64 = 0UL

    /// 128 KiB DMA VMO handle bound into the xHCI IOMMU domain.
    private var _dmaVmo uint64 = 0UL

    /// Virtual base address of xHCI Operational Registers.
    private var _opBase uint64 = 0UL

    /// Virtual base address of xHCI Runtime Registers.
    private var _rtBase uint64 = 0UL

    /// Virtual base address of xHCI Doorbell Array.
    private var _dbBase uint64 = 0UL

    /// xHCI context structure byte stride (32 or 64 based on HCCPARAMS1.CSZ).
    private var _ctxSize uint64 = 32UL

    /// Maximum root-hub ports reported by HCSPARAMS1.
    private var _maxPorts uint32 = 0U

    /// Next Command Ring TRB enqueue index (0..62).
    private var _cmdEnqueue uint32 = 0U

    /// Current Command Ring producer cycle state (0 or 1).
    private var _cmdCycle uint32 = 1U

    /// Next Event Ring TRB dequeue index (0..63).
    private var _evtDequeue uint32 = 0U

    /// Current Event Ring consumer cycle state (0 or 1).
    private var _evtCycle uint32 = 1U

    /// Per-slot EP0 Transfer Ring enqueue indices (indexed by slotId 0..8).
    private var _ep0Enq[]uint32 = [16]uint32{}

    /// Per-slot EP0 Transfer Ring cycle states (indexed by slotId 0..8).
    private var _ep0Cycle[]uint32 = [16]uint32{}

    /// Keyboard Interrupt IN Device Context Index (DCI = epNum * 2 + 1).
    private var _kbdDci uint32 = 0U

    /// Keyboard Interrupt IN maximum packet size in bytes.
    private var _kbdMaxPkt uint32 = 8U

    /// Keyboard Interrupt IN ring enqueue index (0..14).
    private var _kbdEnq uint32 = 0U

    /// Keyboard Interrupt IN ring producer cycle bit (0 or 1).
    private var _kbdCycle uint32 = 1U

    /// Mouse Interrupt IN Device Context Index (DCI = epNum * 2 + 1).
    private var _mouseDci uint32 = 0U

    /// Mouse Interrupt IN maximum packet size in bytes.
    private var _mouseMaxPkt uint32 = 4U

    /// Mouse Interrupt IN ring enqueue index (0..14).
    private var _mouseEnq uint32 = 0U

    /// Mouse Interrupt IN ring producer cycle bit (0 or 1).
    private var _mouseCycle uint32 = 1U

    /// Previous 6-key rollover HID usage array used for edge-triggered press detection.
    private var _prevKeys[]uint32 = [6]uint32{}

    /// Previous USB mouse button bitmask used for edge-triggered click detection.
    private var _prevButtons uint32 = 0U

    /// Bulk-OUT transfer ring enqueue index for USB Mass Storage (0..62).
    private var _bulkOutEnq uint32 = 0U

    /// Bulk-OUT transfer ring producer cycle state.
    private var _bulkOutCycle uint32 = 1U

    /// Bulk-IN transfer ring enqueue index for USB Mass Storage (0..62).
    private var _bulkInEnq uint32 = 0U

    /// Bulk-IN transfer ring producer cycle state.
    private var _bulkInCycle uint32 = 1U

    /// Circular 64-entry keyboard event ring storing packed ((mods << 16) | keyCode) words.
    private var _keyEvtRing[]uint32 = [64]uint32{}

    /// Read head index into <see cref="_keyEvtRing"/>.
    private var _keyEvtHead uint32 = 0U

    /// Write tail index into <see cref="_keyEvtRing"/>.
    private var _keyEvtTail uint32 = 0U

    /// Calibrated TSC ticks per millisecond used for bounded hardware reset and command timeouts.
    private var _tscPerMs uint64 = 2000000UL

    /// Maps BAR 0, releases BIOS USB legacy ownership, binds IOMMU DMA and IRQ vector 0, resets xHCI, and enumerates attached USB Boot Keyboard and Mouse devices.
    /// @param devCap Derived DeviceCap lease for the PCIe xHCI controller.
    /// @param tscHz Calibrated CPU TSC frequency in Hz from Supervisor, or 0 for 2 GHz default.
    /// @param bar0Bytes Page-rounded byte length of PCIe BAR 0 from BasaltBootInfo, or 0 for 64 KiB default.
    /// @returns True when the xHCI controller initialized and entered running state cleanly.
    public func Initialize(devCap uint64, tscHz uint64, bar0Bytes uint64) bool {
        let effBar0 = if bar0Bytes >= 0x2000UL {
            bar0Bytes
        } else {
            0x10000UL
        }
        _devCap = devCap
        _tscPerMs = if tscHz >= 1000000UL {
            tscHz / 1000UL
        } else {
            2000000UL
        }
        _dmaVmo = 0UL
        IrqHandle = 0UL
        EnumeratedMask = 0U
        KbdSlot = 0U
        MouseSlot = 0U
        CursorX = 0U
        CursorY = 0U
        MaxCursorX = 639U
        MaxCursorY = 479U
        CurrentButtons = 0U
        PointerDirty = 0U
        TotalKeys = 0UL
        TotalPointerMoves = 0UL
        TotalButtonDowns = 0UL
        IrqCount = 0UL
        PackedAscii = 0UL
        LastInitError = 0UL
        _cmdEnqueue = 0U
        _cmdCycle = 1U
        _evtDequeue = 0U
        _evtCycle = 1U
        _kbdDci = 0U
        _mouseDci = 0U
        _kbdEnq = 0U
        _kbdCycle = 1U
        _mouseEnq = 0U
        _mouseCycle = 1U
        _bulkOutEnq = 0U
        _bulkOutCycle = 1U
        _bulkInEnq = 0U
        _bulkInCycle = 1U
        _keyEvtHead = 0U
        _keyEvtTail = 0U
        _prevButtons = 0U
        UsbMassStorage.ResetState()

        var k int32 = 0
        while k < 6 {
            _prevKeys[k] = 0U
            k = k + 1
        }
        var s int32 = 0
        while s < 16 {
            _ep0Enq[s] = 0U
            _ep0Cycle[s] = 1U
            s = s + 1
        }

        if _devCap == 0UL {
            LastInitError = 0xDEAD6001UL
            return false
        }

        var barVirt uint64 = 0UL
        var dmaMapped uint64 = 0UL
        if SipAbi.MmioMapBar(_devCap, 0UL, Bar0VirtBase, out barVirt) != 0L {
            LastInitError = 0xDEAD6002UL
            return false
        }
        if SipAbi.VmoCreate(DmaVmoBytes, out _dmaVmo) != 0L {
            LastInitError = 0xDEAD6003UL
            return false
        }
        if SipAbi.VmoMap(0UL, _dmaVmo, DmaVirtBase, 0UL, DmaVmoBytes, SipAbi.ProtReadWrite, out dmaMapped) != 0L {
            LastInitError = 0xDEAD6004UL
            return false
        }
        if SipAbi.IommuBindVmo(_devCap, _dmaVmo, DmaIovaBase, SipAbi.DmaReadWrite) != 0L {
            LastInitError = 0xDEAD6005UL
            return false
        }
        if SipAbi.IrqBindEvent(_devCap, 0UL, out IrqHandle) != 0L {
            LastInitError = 0xDEAD6006UL
            return false
        }

        SipAbi.MemZero(DmaVirtBase, DmaVmoBytes)
        SipAbi.MemoryFence()

        let capWord0 = SipAbi.ReadU32(Bar0VirtBase + 0x00UL)
        let capLen = uint64(capWord0 & 0xFFU)
        let hcs1 = SipAbi.ReadU32(Bar0VirtBase + 0x04UL)
        let hcs2 = SipAbi.ReadU32(Bar0VirtBase + 0x08UL)
        let hcc1 = SipAbi.ReadU32(Bar0VirtBase + 0x10UL)
        let dbOff = uint64(SipAbi.ReadU32(Bar0VirtBase + 0x14UL) & 0xFFFFFFFCU)
        let rtsOff = uint64(SipAbi.ReadU32(Bar0VirtBase + 0x18UL) & 0xFFFFFFE0U)
        if capWord0 == 0xFFFFFFFFU ||
            capWord0 == 0U ||
            hcs1 == 0xFFFFFFFFU ||
            capLen < 0x20UL ||
            capLen > 0x100UL ||
            dbOff < capLen ||
            (dbOff + 0x400UL) > effBar0 ||
            rtsOff < capLen ||
            (rtsOff + 0x40UL) > effBar0 {
            LastInitError = 0xDEAD6007UL
            return false
        }

        _opBase = Bar0VirtBase + capLen
        _rtBase = Bar0VirtBase + rtsOff
        _dbBase = Bar0VirtBase + dbOff
        _ctxSize = if (hcc1 & 4U) != 0U {
            64UL
        } else {
            32UL
        }
        let maxSlots = hcs1 & 0xFFU
        _maxPorts = (hcs1 >> 24) & 0xFFU
        if maxSlots < 2U || _maxPorts == 0U {
            LastInitError = 0xDEAD6008UL
            return false
        }

        ReleaseBiosOwnership(hcc1, effBar0)

        let cmdNow = SipAbi.ReadU32(_opBase + 0x00UL)
        SipAbi.WriteU32(_opBase + 0x00UL, cmdNow & 0xFFFFFFFEU)
        SipAbi.MemoryFence()
        let haltDeadline = SipAbi.ReadTsc() + (_tscPerMs * 50UL)
        while (SipAbi.ReadU32(_opBase + 0x04UL) & 1U) == 0U && SipAbi.ReadTsc() < haltDeadline {
            SipAbi.SpinPause()
        }

        SipAbi.WriteU32(_opBase + 0x00UL, 2U)
        SipAbi.MemoryFence()
        let resetDeadline = SipAbi.ReadTsc() + (_tscPerMs * 250UL)
        while ((SipAbi.ReadU32(_opBase + 0x00UL) & 2U) != 0U || (SipAbi.ReadU32(_opBase + 0x04UL) & 0x800U) != 0U) &&
            SipAbi.ReadTsc() < resetDeadline {
            SipAbi.SpinPause()
        }
        if (SipAbi.ReadU32(_opBase + 0x00UL) & 2U) != 0U || (SipAbi.ReadU32(_opBase + 0x04UL) & 0x800U) != 0U {
            LastInitError = 0xDEAD6009UL
            return false
        }

        let enableSlots = if maxSlots > 8U {
            8U
        } else {
            maxSlots
        }
        SipAbi.WriteU32(_opBase + 0x38UL, enableSlots)

        let maxSp = (((hcs2 >> 21) & 0x1FU) << 5) | ((hcs2 >> 27) & 0x1FU)
        if maxSp > 0U {
            let spCount = if maxSp > 16U {
                16U
            } else {
                maxSp
            }
            var spIdx uint32 = 0U
            while spIdx < spCount {
                SipAbi.WriteU64(
                    DmaVirtBase + OffScratchpadArr + (uint64(spIdx) * 8UL),
                    DmaIovaBase + OffScratchpadPages + (uint64(spIdx) * 4096UL)
                )
                spIdx = spIdx + 1U
            }
            SipAbi.WriteU64(DmaVirtBase + OffDcbaa, DmaIovaBase + OffScratchpadArr)
        }

        WriteMmioU64(_opBase + 0x30UL, DmaIovaBase + OffDcbaa)

        let cmdLinkAddr = DmaVirtBase + OffCmdRing + (uint64(CmdRingCount - 1U) * 16UL)
        SipAbi.WriteU64(cmdLinkAddr + 0x00UL, DmaIovaBase + OffCmdRing)
        SipAbi.WriteU32(cmdLinkAddr + 0x08UL, 0U)
        SipAbi.WriteU32(cmdLinkAddr + 0x0CUL, (6U << 10) | 2U)
        SipAbi.MemoryFence()
        WriteMmioU64(_opBase + 0x18UL, (DmaIovaBase + OffCmdRing) | 1UL)

        SipAbi.WriteU64(DmaVirtBase + OffErst + 0x00UL, DmaIovaBase + OffEvtRing)
        SipAbi.WriteU32(DmaVirtBase + OffErst + 0x08UL, EvtRingCount)
        SipAbi.WriteU32(DmaVirtBase + OffErst + 0x0CUL, 0U)
        SipAbi.MemoryFence()

        let ir0 = _rtBase + 0x20UL
        SipAbi.WriteU32(ir0 + 0x04UL, 0U)
        SipAbi.WriteU32(ir0 + 0x08UL, 1U)
        WriteMmioU64(ir0 + 0x18UL, (DmaIovaBase + OffEvtRing) | 8UL)
        WriteMmioU64(ir0 + 0x10UL, DmaIovaBase + OffErst)
        SipAbi.WriteU32(ir0 + 0x00UL, 3U)
        SipAbi.MemoryFence()

        SipAbi.WriteU32(_opBase + 0x04UL, 0x18U)
        SipAbi.WriteU32(_opBase + 0x00UL, 5U)
        SipAbi.MemoryFence()

        let runDeadline = SipAbi.ReadTsc() + (_tscPerMs * 50UL)
        while (SipAbi.ReadU32(_opBase + 0x04UL) & 1U) != 0U && SipAbi.ReadTsc() < runDeadline {
            SipAbi.SpinPause()
        }
        if (SipAbi.ReadU32(_opBase + 0x04UL) & 1U) != 0U {
            LastInitError = 0xDEAD600AUL
            return false
        }

        EnumerateHidPorts()
        return true
    }

    /// Walks the xHCI Extended Capabilities list in BAR 0 and performs the USBLEGSUP (ID 1) OS ownership semaphore handoff and SMI disable.
    /// @param hcc1 Value of the xHCI HCCPARAMS1 capability register.
    /// @param bar0Bytes Mapped byte length of PCIe BAR 0 for bounds verification.
    private func ReleaseBiosOwnership(hcc1 uint32, bar0Bytes uint64) void {
        let xecpDwords = (hcc1 >> 16) & 0xFFFFU
        if xecpDwords == 0U {
            return
        }
        var capOff = uint64(xecpDwords) * 4UL
        var hops uint32 = 0U
        while hops < 64U && capOff >= 0x20UL && (capOff + 8UL) <= bar0Bytes {
            let capHdr = SipAbi.ReadU32(Bar0VirtBase + capOff)
            if capHdr == 0xFFFFFFFFU {
                return
            }
            let capId = capHdr & 0xFFU
            if capId == 1U {
                if (capHdr & (1U << 16)) != 0U {
                    SipAbi.WriteU32(Bar0VirtBase + capOff, capHdr | (1U << 24))
                    SipAbi.MemoryFence()
                    let handoffDeadline = SipAbi.ReadTsc() + (_tscPerMs * 200UL)
                    while (SipAbi.ReadU32(Bar0VirtBase + capOff) & (1U << 16)) != 0U &&
                        SipAbi.ReadTsc() < handoffDeadline {
                        SipAbi.SpinPause()
                    }
                }
                let legCtl = SipAbi.ReadU32(Bar0VirtBase + capOff + 4UL)
                SipAbi.WriteU32(Bar0VirtBase + capOff + 4UL, (legCtl & 0x1F1E0000U) | 0xE0000000U)
                SipAbi.MemoryFence()
                return
            }
            let nextDwords = (capHdr >> 8) & 0xFFU
            if nextDwords == 0U {
                return
            }
            capOff = capOff + (uint64(nextDwords) * 4UL)
            hops = hops + 1U
        }
    }

    /// Processes all pending xHCI Event Ring TRBs after a hardware MSI-X interrupt and re-arms HID Interrupt IN transfers.
    /// @returns True when at least one keyboard or pointer HID event was decoded.
    public func ProcessInterruptEvents() bool {
        IrqCount = IrqCount + 1UL
        SipAbi.WriteU32(_opBase + 0x04UL, 0x18U)
        let ir0 = _rtBase + 0x20UL
        SipAbi.WriteU32(ir0 + 0x00UL, 3U)
        SipAbi.MemoryFence()

        var decodedAny = false
        var processed uint32 = 0U
        while processed < EvtRingCount {
            let evtAddr = DmaVirtBase + OffEvtRing + (uint64(_evtDequeue) * 16UL)
            let ctrl = SipAbi.ReadU32(evtAddr + 0x0CUL)
            if (ctrl & 1U) != _evtCycle {
                break
            }
            let status = SipAbi.ReadU32(evtAddr + 0x08UL)
            let trbType = (ctrl >> 10) & 0x3FU
            let epId = (ctrl >> 16) & 0x1FU
            let slotId = (ctrl >> 24) & 0xFFU
            let compCode = (status >> 24) & 0xFFU

            AdvanceEventDequeue()
            processed = processed + 1U

            if trbType == 32U && (compCode == 1U || compCode == 13U) {
                if slotId == KbdSlot && epId == _kbdDci {
                    if DecodeKeyboardReport() {
                        decodedAny = true
                    }
                    PostKeyboardInterruptTrb()
                } else if slotId == MouseSlot && epId == _mouseDci {
                    if DecodeMouseReport() {
                        decodedAny = true
                    }
                    PostMouseInterruptTrb()
                }
            }
        }

        WriteMmioU64(ir0 + 0x18UL, (DmaIovaBase + OffEvtRing + (uint64(_evtDequeue) * 16UL)) | 8UL)
        SipAbi.WriteU32(ir0 + 0x00UL, 3U)
        SipAbi.MemoryFence()
        return decodedAny
    }

    /// Configures desktop cursor clamping bounds and centers the cursor for interactive HiDPI display sessions.
    /// @param width Active desktop width in pixels.
    /// @param height Active desktop height in pixels.
    public func SetCursorBounds(width uint32, height uint32) void {
        if width >= 64U && height >= 64U && width <= 4096U && height <= 4096U {
            MaxCursorX = width - 1U
            MaxCursorY = height - 1U
            CursorX = width / 2U
            CursorY = height / 2U
            PointerDirty = 1U
        }
    }

    /// Returns the number of unread keyboard events queued in the circular event ring.
    /// @returns Count of pending keyboard events (0..63).
    public func PendingKeyEventCount() uint32 -> (_keyEvtTail - _keyEvtHead) & 63U

    /// Pops the next queued packed keyboard event ((mods << 16) | keyCode), or returns 0 when empty.
    /// @returns Packed 32-bit keyboard event, or 0 when the ring is empty.
    public func PopKeyEvent() uint32 {
        if _keyEvtHead == _keyEvtTail {
            return 0U
        }
        let ev = _keyEvtRing[int32(_keyEvtHead & 63U)]
        _keyEvtHead = (_keyEvtHead + 1U) & 63U
        return ev
    }

    /// Submits one synchronous Normal Transfer TRB on a configured Bulk-OUT or Bulk-IN ring and awaits completion on MSI-X.
    /// @param slotId Target xHCI Slot ID.
    /// @param dci Target Bulk endpoint Device Context Index.
    /// @param isIn True for Bulk-IN, false for Bulk-OUT.
    /// @param bufIova Non-identity VT-d IOVA of the transfer buffer.
    /// @param byteLen Transfer length in bytes.
    /// @returns True when the Bulk transfer completed with Success (1) or Short Packet (13).
    public func SubmitBulkTransfer(slotId uint32, dci uint32, isIn bool, bufIova uint64, byteLen uint32) bool {
        let ringOff = if isIn {
            UsbMassStorage.OffBulkInRing
        } else {
            UsbMassStorage.OffBulkOutRing
        }
        let enq = if isIn {
            _bulkInEnq
        } else {
            _bulkOutEnq
        }
        let cyc = if isIn {
            _bulkInCycle
        } else {
            _bulkOutCycle
        }
        let addr = DmaVirtBase + ringOff + (uint64(enq) * 16UL)
        SipAbi.WriteU64(addr + 0x00UL, bufIova)
        SipAbi.WriteU32(addr + 0x08UL, byteLen)
        SipAbi.MemoryFence()
        let ispBit uint32 = if isIn {
            1U << 2
        } else {
            0U
        }
        SipAbi.WriteU32(addr + 0x0CUL, (1U << 10) | (1U << 5) | ispBit | cyc)
        var nextEnq = enq + 1U
        var nextCyc = cyc
        if nextEnq >= 63U {
            let linkAddr = DmaVirtBase + ringOff + (63UL * 16UL)
            SipAbi.WriteU64(linkAddr + 0x00UL, DmaIovaBase + ringOff)
            SipAbi.WriteU32(linkAddr + 0x08UL, 0U)
            SipAbi.WriteU32(linkAddr + 0x0CUL, (6U << 10) | 2U | cyc)
            nextEnq = 0U
            nextCyc = cyc ^ 1U
        }
        if isIn {
            _bulkInEnq = nextEnq
            _bulkInCycle = nextCyc
        } else {
            _bulkOutEnq = nextEnq
            _bulkOutCycle = nextCyc
        }
        SipAbi.MemoryFence()
        SipAbi.WriteU32(_dbBase + (uint64(slotId) * 4UL), dci)
        SipAbi.MemoryFence()

        var evtSlot uint32 = 0U
        var cc uint32 = 0U
        return WaitForEventType(32U, slotId, out evtSlot, out cc) && (cc == 1U || cc == 13U)
    }

    /// Halts the xHCI controller and cleanly unbinds and revokes all DMA VMOs, IRQ events, and BAR mappings.
    public func Shutdown() void {
        UsbMassStorage.Shutdown()
        if _opBase != 0UL {
            let cmd = SipAbi.ReadU32(_opBase + 0x00UL)
            SipAbi.WriteU32(_opBase + 0x00UL, cmd & 0xFFFFFFFAU)
            SipAbi.MemoryFence()
        }
        if IrqHandle != 0UL {
            let _ = SipAbi.CapRevoke(IrqHandle, 0UL)
            IrqHandle = 0UL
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
        _opBase = 0UL
        _rtBase = 0UL
        _dbBase = 0UL
    }

    /// Scans all xHCI root-hub ports, resets connected USB 2.0 ports, addresses devices, and configures HID keyboard/mouse and USB BOT Mass Storage pipes.
    private func EnumerateHidPorts() void {
        var port uint32 = 1U
        while port <= _maxPorts {
            let portAddr = _opBase + 0x400UL + (uint64(port - 1U) * 0x10UL)
            let sc0 = SipAbi.ReadU32(portAddr)
            if (sc0 & 1U) != 0U {
                if (sc0 & 2U) == 0U {
                    SipAbi.WriteU32(portAddr, (sc0 & 0x0E00U) | (1U << 4))
                    SipAbi.MemoryFence()
                    let portDeadline = SipAbi.ReadTsc() + (_tscPerMs * 100UL)
                    while SipAbi.ReadTsc() < portDeadline {
                        let cur = SipAbi.ReadU32(portAddr)
                        if (cur & (1U << 4)) == 0U && ((cur & (1U << 21)) != 0U || (cur & 2U) != 0U) {
                            break
                        }
                        SipAbi.SpinPause()
                    }
                }
                let sc1 = SipAbi.ReadU32(portAddr)
                SipAbi.WriteU32(portAddr, (sc1 & 0x0E00U) | 0x00FE0000U)
                SipAbi.MemoryFence()
                DrainNonBlockingEvents()

                let sc2 = SipAbi.ReadU32(portAddr)
                let speed = (sc2 >> 10) & 0xFU
                if (sc2 & 2U) != 0U && speed != 0U {
                    ConfigureHidDeviceOnPort(port, speed)
                }
            }
            port = port + 1U
        }
    }

    /// Enables an xHCI slot for the device on <paramref name="port"/>, reads up to 256 bytes of USB configuration descriptors, and activates HID Boot or USB BOT Mass Storage pipes.
    /// @param port One-based root-hub port number.
    /// @param speed xHCI port speed identifier (1=Full, 2=Low, 3=High, 4=Super, 5=SuperPlus).
    private func ConfigureHidDeviceOnPort(port uint32, speed uint32) void {
        var slotId uint32 = 0U
        var cc uint32 = 0U
        if !RunCommand(0UL, 0U, 9U << 10, out slotId, out cc) || cc != 1U || slotId == 0U || slotId > 8U {
            return
        }

        let outCtxOff = OffOutCtxBase + (uint64(slotId - 1U) * 0x800UL)
        let ep0RingOff = OffEp0RingBase + (uint64(slotId - 1U) * 0x400UL)
        SipAbi.MemZero(DmaVirtBase + outCtxOff, 0x800UL)
        SipAbi.MemZero(DmaVirtBase + ep0RingOff, 0x400UL)
        SipAbi.WriteU64(DmaVirtBase + OffDcbaa + (uint64(slotId) * 8UL), DmaIovaBase + outCtxOff)

        let ep0MaxPkt uint32 = if speed == 2U || speed == 1U {
            8U
        } else if speed == 3U {
            64U
        } else {
            512U
        }

        SipAbi.MemZero(DmaVirtBase + OffInputCtx, 0x800UL)
        SipAbi.WriteU32(DmaVirtBase + OffInputCtx + 0x04UL, 3U)
        let slotCtx = DmaVirtBase + OffInputCtx + _ctxSize
        SipAbi.WriteU32(slotCtx + 0x00UL, (1U << 27) | (speed << 20))
        SipAbi.WriteU32(slotCtx + 0x04UL, port << 16)
        let ep0Ctx = DmaVirtBase + OffInputCtx + (_ctxSize * 2UL)
        SipAbi.WriteU32(ep0Ctx + 0x04UL, (ep0MaxPkt << 16) | (4U << 3) | (3U << 1))
        SipAbi.WriteU64(ep0Ctx + 0x08UL, (DmaIovaBase + ep0RingOff) | 1UL)
        SipAbi.WriteU32(ep0Ctx + 0x10UL, 8U)
        SipAbi.MemoryFence()

        var outSlot uint32 = 0U
        if !RunCommand(DmaIovaBase + OffInputCtx, 0U, (slotId << 24) | (11U << 10), out outSlot, out cc) || cc != 1U {
            return
        }

        SipAbi.MemZero(DmaVirtBase + OffCtrlData, 256UL)
        let getCfgSetup uint64 = 0x0100000002000680UL
        if !RunEp0Control(slotId, getCfgSetup, 256U, true) {
            SipAbi.MemZero(DmaVirtBase + OffCtrlData, 64UL)
            if !RunEp0Control(slotId, 0x0040000002000680UL, 64U, true) {
                return
            }
        }

        let cfgVal = uint32(SipAbi.ReadU8(DmaVirtBase + OffCtrlData + 5UL))
        let totalLen = uint32(SipAbi.ReadU16(DmaVirtBase + OffCtrlData + 2UL))
        let parseLimit = if totalLen > 256U {
            256U
        } else {
            totalLen
        }
        if cfgVal == 0U || parseLimit < 9U {
            return
        }

        var kbdIface uint32 = 0U
        var kbdSub uint32 = 0U
        var kbdEpNum uint32 = 0U
        var kbdEpMaxPkt uint32 = 8U

        var mouseIface uint32 = 0U
        var mouseSub uint32 = 0U
        var mouseEpNum uint32 = 0U
        var mouseEpMaxPkt uint32 = 4U

        var mscOutEp uint32 = 0U
        var mscOutMaxPkt uint32 = 512U
        var mscInEp uint32 = 0U
        var mscInMaxPkt uint32 = 512U

        var curMode uint32 = 0U
        var curIface uint32 = 0U
        var curSub uint32 = 0U

        var off uint32 = 0U
        while off + 2U <= parseLimit {
            let dLen = uint32(SipAbi.ReadU8(DmaVirtBase + OffCtrlData + uint64(off)))
            let dType = uint32(SipAbi.ReadU8(DmaVirtBase + OffCtrlData + uint64(off) + 1UL))
            if dLen < 2U || off + dLen > parseLimit {
                break
            }
            if dType == 4U && dLen >= 9U {
                let altSet = uint32(SipAbi.ReadU8(DmaVirtBase + OffCtrlData + uint64(off) + 3UL))
                let cls = uint32(SipAbi.ReadU8(DmaVirtBase + OffCtrlData + uint64(off) + 5UL))
                let sub = uint32(SipAbi.ReadU8(DmaVirtBase + OffCtrlData + uint64(off) + 6UL))
                let proto = uint32(SipAbi.ReadU8(DmaVirtBase + OffCtrlData + uint64(off) + 7UL))
                curIface = uint32(SipAbi.ReadU8(DmaVirtBase + OffCtrlData + uint64(off) + 2UL))
                curSub = sub
                if altSet == 0U && cls == 3U && proto == 1U && KbdSlot == 0U && kbdEpNum == 0U {
                    curMode = 1U
                } else if altSet == 0U && cls == 3U && proto == 2U && MouseSlot == 0U && mouseEpNum == 0U {
                    curMode = 2U
                } else if altSet == 0U && cls == 8U && sub == 6U && proto == 0x50U && !UsbMassStorage.IsReady {
                    curMode = 3U
                } else {
                    curMode = 0U
                }
            } else if dType == 5U && dLen >= 7U {
                let epAddr = uint32(SipAbi.ReadU8(DmaVirtBase + OffCtrlData + uint64(off) + 2UL))
                let bmAttr = uint32(SipAbi.ReadU8(DmaVirtBase + OffCtrlData + uint64(off) + 3UL))
                let rawMaxPkt = uint32(SipAbi.ReadU16(DmaVirtBase + OffCtrlData + uint64(off) + 4UL)) & 0x7FFU
                let epNum = epAddr & 0x0FU
                let isIn = (epAddr & 0x80U) != 0U
                let xferType = bmAttr & 3U
                if curMode == 1U && isIn && xferType == 3U && kbdEpNum == 0U {
                    kbdIface = curIface
                    kbdSub = curSub
                    kbdEpNum = epNum
                    kbdEpMaxPkt = if rawMaxPkt == 0U || rawMaxPkt > 64U {
                        8U
                    } else {
                        rawMaxPkt
                    }
                } else if curMode == 2U && isIn && xferType == 3U && mouseEpNum == 0U {
                    mouseIface = curIface
                    mouseSub = curSub
                    mouseEpNum = epNum
                    mouseEpMaxPkt = if rawMaxPkt == 0U || rawMaxPkt > 64U {
                        4U
                    } else {
                        rawMaxPkt
                    }
                } else if curMode == 3U && xferType == 2U {
                    let bulkPkt = if rawMaxPkt >= 64U {
                        rawMaxPkt
                    } else if speed >= 4U {
                        1024U
                    } else {
                        512U
                    }
                    if isIn && mscInEp == 0U {
                        mscInEp = epNum
                        mscInMaxPkt = bulkPkt
                    } else if !isIn && mscOutEp == 0U {
                        mscOutEp = epNum
                        mscOutMaxPkt = bulkPkt
                    }
                }
            }
            off = off + dLen
        }

        let wantKbd = kbdEpNum != 0U
        let wantMouse = mouseEpNum != 0U
        let wantMsc = mscOutEp != 0U && mscInEp != 0U && !UsbMassStorage.IsReady
        if !wantKbd && !wantMouse && !wantMsc {
            return
        }

        let setCfgSetup uint64 = 0x0900UL | (uint64(cfgVal) << 16)
        if !RunEp0Control(slotId, setCfgSetup, 0U, false) {
            return
        }

        var addFlags uint32 = 1U
        var maxDci uint32 = 1U
        SipAbi.MemZero(DmaVirtBase + OffInputCtx, 0x800UL)
        SipAbi.MemCopy(DmaVirtBase + OffInputCtx + _ctxSize, DmaVirtBase + outCtxOff, _ctxSize)

        var kbdDci uint32 = 0U
        if wantKbd {
            if kbdSub == 1U {
                let _ = RunEp0Control(slotId, 0x0B21UL | (uint64(kbdIface) << 32), 0U, false)
            }
            let _ = RunEp0Control(slotId, 0x0A21UL | (uint64(kbdIface) << 32), 0U, false)
            kbdDci = (kbdEpNum * 2U) + 1U
            InitInterruptRing(OffKbdRing)
            WriteInterruptEpCtx(kbdDci, kbdEpMaxPkt, OffKbdRing)
            addFlags = addFlags | (1U << int32(kbdDci))
            if kbdDci > maxDci {
                maxDci = kbdDci
            }
        }

        var mouseDci uint32 = 0U
        if wantMouse {
            if mouseSub == 1U {
                let _ = RunEp0Control(slotId, 0x0B21UL | (uint64(mouseIface) << 32), 0U, false)
            }
            let _ = RunEp0Control(slotId, 0x0A21UL | (uint64(mouseIface) << 32), 0U, false)
            mouseDci = (mouseEpNum * 2U) + 1U
            InitInterruptRing(OffMouseRing)
            WriteInterruptEpCtx(mouseDci, mouseEpMaxPkt, OffMouseRing)
            addFlags = addFlags | (1U << int32(mouseDci))
            if mouseDci > maxDci {
                maxDci = mouseDci
            }
        }

        var bulkOutDci uint32 = 0U
        var bulkInDci uint32 = 0U
        if wantMsc {
            bulkOutDci = mscOutEp * 2U
            bulkInDci = (mscInEp * 2U) + 1U
            InitBulkRing(UsbMassStorage.OffBulkOutRing)
            InitBulkRing(UsbMassStorage.OffBulkInRing)
            WriteBulkEpCtx(bulkOutDci, false, mscOutMaxPkt, UsbMassStorage.OffBulkOutRing)
            WriteBulkEpCtx(bulkInDci, true, mscInMaxPkt, UsbMassStorage.OffBulkInRing)
            addFlags = addFlags | (1U << int32(bulkOutDci)) | (1U << int32(bulkInDci))
            if bulkOutDci > maxDci {
                maxDci = bulkOutDci
            }
            if bulkInDci > maxDci {
                maxDci = bulkInDci
            }
        }

        SipAbi.WriteU32(DmaVirtBase + OffInputCtx + 0x04UL, addFlags)
        let sDw0 = SipAbi.ReadU32(DmaVirtBase + OffInputCtx + _ctxSize)
        SipAbi.WriteU32(DmaVirtBase + OffInputCtx + _ctxSize, (maxDci << 27) | (sDw0 & 0x07FFFFFFU))
        SipAbi.MemoryFence()

        if !RunCommand(DmaIovaBase + OffInputCtx, 0U, (slotId << 24) | (12U << 10), out outSlot, out cc) || cc != 1U {
            return
        }

        if wantKbd {
            KbdSlot = slotId
            _kbdDci = kbdDci
            _kbdMaxPkt = kbdEpMaxPkt
            _kbdEnq = 0U
            _kbdCycle = 1U
            EnumeratedMask = EnumeratedMask | 1U
            PostKeyboardInterruptTrb()
        }
        if wantMouse {
            MouseSlot = slotId
            _mouseDci = mouseDci
            _mouseMaxPkt = mouseEpMaxPkt
            _mouseEnq = 0U
            _mouseCycle = 1U
            EnumeratedMask = EnumeratedMask | 2U
            PostMouseInterruptTrb()
        }
        if wantMsc {
            _bulkOutEnq = 0U
            _bulkOutCycle = 1U
            _bulkInEnq = 0U
            _bulkInCycle = 1U
            if UsbMassStorage.InitializeDevice(slotId, bulkOutDci, bulkInDci) {
                EnumeratedMask = EnumeratedMask | 4U
            }
        }
    }

    /// Zeroes a 16-TRB Interrupt IN ring and initializes its trailing Link TRB.
    /// @param ringOff Byte offset inside DmaVirtBase.
    private func InitInterruptRing(ringOff uint64) void {
        SipAbi.MemZero(DmaVirtBase + ringOff, 0x800UL)
        let linkAddr = DmaVirtBase + ringOff + (uint64(IntrRingCount - 1U) * 16UL)
        SipAbi.WriteU64(linkAddr + 0x00UL, DmaIovaBase + ringOff)
        SipAbi.WriteU32(linkAddr + 0x08UL, 0U)
        SipAbi.WriteU32(linkAddr + 0x0CUL, (6U << 10) | 2U)
    }

    /// Zeroes a 64-TRB Bulk transfer ring and initializes its trailing Link TRB.
    /// @param ringOff Byte offset inside DmaVirtBase.
    private func InitBulkRing(ringOff uint64) void {
        SipAbi.MemZero(DmaVirtBase + ringOff, 0x400UL)
        let linkAddr = DmaVirtBase + ringOff + (63UL * 16UL)
        SipAbi.WriteU64(linkAddr + 0x00UL, DmaIovaBase + ringOff)
        SipAbi.WriteU32(linkAddr + 0x08UL, 0U)
        SipAbi.WriteU32(linkAddr + 0x0CUL, (6U << 10) | 2U)
    }

    /// Writes an xHCI Interrupt IN Endpoint Context into OffInputCtx for <paramref name="dci"/>.
    /// @param dci Target endpoint Device Context Index.
    /// @param maxPkt Maximum packet size in bytes.
    /// @param ringOff Byte offset of the transfer ring inside DmaVirtBase.
    private func WriteInterruptEpCtx(dci uint32, maxPkt uint32, ringOff uint64) void {
        let epCtx = DmaVirtBase + OffInputCtx + (_ctxSize * uint64(dci + 1U))
        SipAbi.WriteU32(epCtx + 0x00UL, 6U << 16)
        SipAbi.WriteU32(epCtx + 0x04UL, (maxPkt << 16) | (7U << 3) | (3U << 1))
        SipAbi.WriteU64(epCtx + 0x08UL, (DmaIovaBase + ringOff) | 1UL)
        SipAbi.WriteU32(epCtx + 0x10UL, (maxPkt << 16) | maxPkt)
    }

    /// Writes an xHCI Bulk-OUT or Bulk-IN Endpoint Context into OffInputCtx for <paramref name="dci"/>.
    /// @param dci Target endpoint Device Context Index.
    /// @param isIn True for Bulk-IN (EPType 6), false for Bulk-OUT (EPType 2).
    /// @param maxPkt Maximum packet size in bytes.
    /// @param ringOff Byte offset of the transfer ring inside DmaVirtBase.
    private func WriteBulkEpCtx(dci uint32, isIn bool, maxPkt uint32, ringOff uint64) void {
        let epCtx = DmaVirtBase + OffInputCtx + (_ctxSize * uint64(dci + 1U))
        let epType uint32 = if isIn {
            6U
        } else {
            2U
        }
        SipAbi.WriteU32(epCtx + 0x00UL, 0U)
        SipAbi.WriteU32(epCtx + 0x04UL, (maxPkt << 16) | (epType << 3) | (3U << 1))
        SipAbi.WriteU64(epCtx + 0x08UL, (DmaIovaBase + ringOff) | 1UL)
        SipAbi.WriteU32(epCtx + 0x10UL, 4096U)
    }

    /// Submits one Command TRB on the xHCI Command Ring and blocks on MSI-X until Command Completion Event (Type 33) arrives.
    /// @param param 64-bit TRB parameter field.
    /// @param status 32-bit TRB status field.
    /// @param ctrlNoCycle 32-bit TRB control field with cycle bit 0 clear.
    /// @param outSlotId Receives the Slot ID reported by the completion event.
    /// @param outCompCode Receives the xHCI completion code (1 = Success).
    /// @returns True when a Command Completion Event was received.
    private func RunCommand(
        param uint64,
        status uint32,
        ctrlNoCycle uint32,
        out outSlotId uint32,
        out outCompCode uint32
    ) bool {
        outSlotId = 0U
        outCompCode = 0U

        let trbAddr = DmaVirtBase + OffCmdRing + (uint64(_cmdEnqueue) * 16UL)
        SipAbi.WriteU64(trbAddr + 0x00UL, param)
        SipAbi.WriteU32(trbAddr + 0x08UL, status)
        SipAbi.MemoryFence()
        SipAbi.WriteU32(trbAddr + 0x0CUL, (ctrlNoCycle & 0xFFFFFFFEU) | _cmdCycle)
        _cmdEnqueue = _cmdEnqueue + 1U
        if _cmdEnqueue >= (CmdRingCount - 1U) {
            let linkAddr = DmaVirtBase + OffCmdRing + (uint64(CmdRingCount - 1U) * 16UL)
            SipAbi.WriteU32(linkAddr + 0x0CUL, (6U << 10) | 2U | _cmdCycle)
            _cmdEnqueue = 0U
            _cmdCycle = _cmdCycle ^ 1U
        }
        SipAbi.MemoryFence()
        SipAbi.WriteU32(_dbBase, 0U)
        SipAbi.MemoryFence()

        return WaitForEventType(33U, 0U, out outSlotId, out outCompCode)
    }

    /// Executes one USB Control transfer on Endpoint 0 of <paramref name="slotId"/> using Setup, optional Data, and Status Stage TRBs.
    /// @param slotId Target xHCI device Slot ID (1..8).
    /// @param setupPacket8 Packed 8-byte USB Setup packet.
    /// @param dataLen Byte length of the optional IN Data Stage, or 0 for No-Data control requests.
    /// @param isDataIn True when the optional Data Stage transfers device-to-host.
    /// @returns True when the Status Stage completed with Success (1) or Short Packet (13).
    private func RunEp0Control(slotId uint32, setupPacket8 uint64, dataLen uint32, isDataIn bool) bool {
        let trt uint32 = if dataLen == 0U {
            0U
        } else if isDataIn {
            3U
        } else {
            2U
        }
        PushEp0Trb(slotId, setupPacket8, 8U, (trt << 16) | (2U << 10) | (1U << 6))
        if dataLen > 0U {
            let dirBit uint32 = if isDataIn {
                1U << 16
            } else {
                0U
            }
            PushEp0Trb(slotId, DmaIovaBase + OffCtrlData, dataLen, dirBit | (3U << 10) | (1U << 2))
        }
        let statusDir uint32 = if dataLen > 0U && isDataIn {
            0U
        } else {
            1U << 16
        }
        PushEp0Trb(slotId, 0UL, 0U, statusDir | (4U << 10) | (1U << 5))

        SipAbi.MemoryFence()
        SipAbi.WriteU32(_dbBase + (uint64(slotId) * 4UL), 1U)
        SipAbi.MemoryFence()

        var evtSlot uint32 = 0U
        var cc uint32 = 0U
        return WaitForEventType(32U, slotId, out evtSlot, out cc) && (cc == 1U || cc == 13U)
    }

    /// Appends one TRB to Endpoint 0's Transfer Ring for <paramref name="slotId"/>.
    /// @param slotId Target xHCI Slot ID.
    /// @param param 64-bit TRB parameter value.
    /// @param status 32-bit TRB status value.
    /// @param ctrlNoCycle 32-bit TRB control word without cycle bit.
    private func PushEp0Trb(slotId uint32, param uint64, status uint32, ctrlNoCycle uint32) void {
        let idx = int32(slotId)
        let ringOff = OffEp0RingBase + (uint64(slotId - 1U) * 0x400UL)
        let enq = _ep0Enq[idx]
        let cyc = _ep0Cycle[idx]
        let addr = DmaVirtBase + ringOff + (uint64(enq) * 16UL)
        SipAbi.WriteU64(addr + 0x00UL, param)
        SipAbi.WriteU32(addr + 0x08UL, status)
        SipAbi.MemoryFence()
        SipAbi.WriteU32(addr + 0x0CUL, (ctrlNoCycle & 0xFFFFFFFEU) | cyc)
        let nextEnq = enq + 1U
        if nextEnq >= 63U {
            let linkAddr = DmaVirtBase + ringOff + (63UL * 16UL)
            SipAbi.WriteU64(linkAddr + 0x00UL, DmaIovaBase + ringOff)
            SipAbi.WriteU32(linkAddr + 0x08UL, 0U)
            SipAbi.WriteU32(linkAddr + 0x0CUL, (6U << 10) | 2U | cyc)
            _ep0Enq[idx] = 0U
            _ep0Cycle[idx] = cyc ^ 1U
        } else {
            _ep0Enq[idx] = nextEnq
        }
    }

    /// Waits on the xHCI MSI-X IRQ event until an Event Ring TRB matching <paramref name="targetType"/> arrives.
    /// @param targetType Expected xHCI Event TRB type (33=Command Completion, 32=Transfer Event).
    /// @param filterSlot Required Slot ID when non-zero.
    /// @param outSlotId Receives the matching Event TRB Slot ID.
    /// @param outCompCode Receives the matching Event TRB Completion Code.
    /// @returns True when a matching event arrived within the bounded wait budget.
    private func WaitForEventType(
        targetType uint32,
        filterSlot uint32,
        out outSlotId uint32,
        out outCompCode uint32
    ) bool {
        outSlotId = 0U
        outCompCode = 0U
        let ir0 = _rtBase + 0x20UL
        let stepTimeout = _tscPerMs * 20UL
        var attempts uint32 = 0U
        while attempts < 16U {
            var drained uint32 = 0U
            while drained < EvtRingCount {
                let evtAddr = DmaVirtBase + OffEvtRing + (uint64(_evtDequeue) * 16UL)
                let ctrl = SipAbi.ReadU32(evtAddr + 0x0CUL)
                if (ctrl & 1U) != _evtCycle {
                    break
                }
                let status = SipAbi.ReadU32(evtAddr + 0x08UL)
                let trbType = (ctrl >> 10) & 0x3FU
                let slotId = (ctrl >> 24) & 0xFFU
                let compCode = (status >> 24) & 0xFFU
                AdvanceEventDequeue()
                drained = drained + 1U
                if trbType == targetType && (filterSlot == 0U || slotId == filterSlot) {
                    WriteMmioU64(ir0 + 0x18UL, (DmaIovaBase + OffEvtRing + (uint64(_evtDequeue) * 16UL)) | 8UL)
                    SipAbi.WriteU32(_opBase + 0x04UL, 0x18U)
                    SipAbi.WriteU32(ir0 + 0x00UL, 3U)
                    SipAbi.MemoryFence()
                    outSlotId = slotId
                    outCompCode = compCode
                    return true
                }
            }
            if drained > 0U {
                WriteMmioU64(ir0 + 0x18UL, (DmaIovaBase + OffEvtRing + (uint64(_evtDequeue) * 16UL)) | 8UL)
                SipAbi.WriteU32(_opBase + 0x04UL, 0x18U)
                SipAbi.WriteU32(ir0 + 0x00UL, 3U)
                SipAbi.MemoryFence()
            }
            var waitIdx uint64 = 0UL
            let wSt = SipAbi.WaitSetWait(0UL, IrqHandle, 1UL, SipAbi.WaitAny, stepTimeout, out waitIdx)
            if wSt == 0L {
                IrqCount = IrqCount + 1UL
            } else if wSt != -9L {
                return false
            }
            attempts = attempts + 1U
        }
        return false
    }

    /// Drains any queued port-change or spurious events currently present in the Event Ring without blocking.
    private func DrainNonBlockingEvents() void {
        let ir0 = _rtBase + 0x20UL
        var drained uint32 = 0U
        while drained < EvtRingCount {
            let evtAddr = DmaVirtBase + OffEvtRing + (uint64(_evtDequeue) * 16UL)
            let ctrl = SipAbi.ReadU32(evtAddr + 0x0CUL)
            if (ctrl & 1U) != _evtCycle {
                break
            }
            AdvanceEventDequeue()
            drained = drained + 1U
        }
        if drained > 0U {
            WriteMmioU64(ir0 + 0x18UL, (DmaIovaBase + OffEvtRing + (uint64(_evtDequeue) * 16UL)) | 8UL)
            SipAbi.WriteU32(_opBase + 0x04UL, 0x18U)
            SipAbi.WriteU32(ir0 + 0x00UL, 3U)
            SipAbi.MemoryFence()
        }
    }

    /// Advances the Event Ring dequeue pointer by one slot, wrapping at EvtRingCount and toggling the consumer cycle bit.
    private func AdvanceEventDequeue() void {
        _evtDequeue = _evtDequeue + 1U
        if _evtDequeue >= EvtRingCount {
            _evtDequeue = 0U
            _evtCycle = _evtCycle ^ 1U
        }
    }

    /// Queues one Normal TRB on the Keyboard Interrupt IN ring and rings the keyboard endpoint doorbell.
    private func PostKeyboardInterruptTrb() void {
        if KbdSlot == 0U || _kbdDci == 0U {
            return
        }
        let addr = DmaVirtBase + OffKbdRing + (uint64(_kbdEnq) * 16UL)
        SipAbi.WriteU64(addr + 0x00UL, DmaIovaBase + OffKbdBuf)
        SipAbi.WriteU32(addr + 0x08UL, _kbdMaxPkt)
        SipAbi.MemoryFence()
        SipAbi.WriteU32(addr + 0x0CUL, (1U << 10) | (1U << 5) | (1U << 2) | _kbdCycle)
        _kbdEnq = _kbdEnq + 1U
        if _kbdEnq >= (IntrRingCount - 1U) {
            let linkAddr = DmaVirtBase + OffKbdRing + (uint64(IntrRingCount - 1U) * 16UL)
            SipAbi.WriteU32(linkAddr + 0x0CUL, (6U << 10) | 2U | _kbdCycle)
            _kbdEnq = 0U
            _kbdCycle = _kbdCycle ^ 1U
        }
        SipAbi.MemoryFence()
        SipAbi.WriteU32(_dbBase + (uint64(KbdSlot) * 4UL), _kbdDci)
        SipAbi.MemoryFence()
    }

    /// Queues one Normal TRB on the Mouse Interrupt IN ring and rings the mouse endpoint doorbell.
    private func PostMouseInterruptTrb() void {
        if MouseSlot == 0U || _mouseDci == 0U {
            return
        }
        let addr = DmaVirtBase + OffMouseRing + (uint64(_mouseEnq) * 16UL)
        SipAbi.WriteU64(addr + 0x00UL, DmaIovaBase + OffMouseBuf)
        SipAbi.WriteU32(addr + 0x08UL, _mouseMaxPkt)
        SipAbi.MemoryFence()
        SipAbi.WriteU32(addr + 0x0CUL, (1U << 10) | (1U << 5) | (1U << 2) | _mouseCycle)
        _mouseEnq = _mouseEnq + 1U
        if _mouseEnq >= (IntrRingCount - 1U) {
            let linkAddr = DmaVirtBase + OffMouseRing + (uint64(IntrRingCount - 1U) * 16UL)
            SipAbi.WriteU32(linkAddr + 0x0CUL, (6U << 10) | 2U | _mouseCycle)
            _mouseEnq = 0U
            _mouseCycle = _mouseCycle ^ 1U
        }
        SipAbi.MemoryFence()
        SipAbi.WriteU32(_dbBase + (uint64(MouseSlot) * 4UL), _mouseDci)
        SipAbi.MemoryFence()
    }

    /// Decodes an 8-byte USB Boot Keyboard HID report into edge-triggered ASCII and special navigation key events with Shift, Ctrl, and Alt modifiers.
    /// @returns True when at least one new key press was decoded.
    private func DecodeKeyboardReport() bool {
        let rawMods = uint32(SipAbi.ReadU8(DmaVirtBase + OffKbdBuf + 0UL))
        var mods uint32 = 0U
        if (rawMods & 0x22U) != 0U {
            mods = mods | InputNetworkProtocol.ModShift
        }
        if (rawMods & 0x11U) != 0U {
            mods = mods | InputNetworkProtocol.ModCtrl
        }
        if (rawMods & 0x44U) != 0U {
            mods = mods | InputNetworkProtocol.ModAlt
        }
        let shifted = (mods & InputNetworkProtocol.ModShift) != 0U

        var added = false
        var i int32 = 0
        while i < 6 {
            let usage = uint32(SipAbi.ReadU8(DmaVirtBase + OffKbdBuf + 2UL + uint64(i)))
            if usage != 0U {
                var wasDown = false
                var j int32 = 0
                while j < 6 {
                    if _prevKeys[j] == usage {
                        wasDown = true
                        break
                    }
                    j = j + 1
                }
                if !wasDown {
                    let keyCode = TranslateHidUsage(usage, shifted)
                    if keyCode != 0U {
                        if keyCode < 0x80U && TotalKeys < 8UL {
                            PackedAscii = PackedAscii | (uint64(keyCode) << int32(TotalKeys * 8UL))
                        }
                        TotalKeys = TotalKeys + 1UL
                        let nextTail = (_keyEvtTail + 1U) & 63U
                        if nextTail != _keyEvtHead {
                            _keyEvtRing[int32(_keyEvtTail & 63U)] = (mods << 16) | keyCode
                            _keyEvtTail = nextTail
                        }
                        added = true
                    }
                }
            }
            i = i + 1
        }
        i = 0
        while i < 6 {
            _prevKeys[i] = uint32(SipAbi.ReadU8(DmaVirtBase + OffKbdBuf + 2UL + uint64(i)))
            i = i + 1
        }
        return added
    }

    /// Translates a standard USB HID Keyboard Usage ID (Page 0x07) into an ASCII byte or special navigation key code.
    /// @param usage USB HID usage code (Page 0x07).
    /// @param shifted True when Left or Right Shift is held.
    /// @returns Printable ASCII byte, control key, special key code (0x101..0x109), or 0 for unmapped usages.
    private func TranslateHidUsage(usage uint32, shifted bool) uint32 {
        if usage >= 0x04U && usage <= 0x1DU {
            let baseChar = if shifted {
                0x41U
            } else {
                0x61U
            }
            return baseChar + (usage - 0x04U)
        }
        if usage >= 0x1EU && usage <= 0x27U {
            if !shifted {
                if usage == 0x27U {
                    return 0x30U
                }
                return 0x31U + (usage - 0x1EU)
            }
            if usage == 0x1EU {
                return 0x21U
            }
            if usage == 0x1FU {
                return 0x40U
            }
            if usage == 0x20U {
                return 0x23U
            }
            if usage == 0x21U {
                return 0x24U
            }
            if usage == 0x22U {
                return 0x25U
            }
            if usage == 0x23U {
                return 0x5EU
            }
            if usage == 0x24U {
                return 0x26U
            }
            if usage == 0x25U {
                return 0x2AU
            }
            if usage == 0x26U {
                return 0x28U
            }
            return 0x29U
        }
        if usage == 0x28U {
            return 0x0AU
        }
        if usage == 0x29U {
            return 0x1BU
        }
        if usage == 0x2AU {
            return 0x08U
        }
        if usage == 0x2BU {
            return 0x09U
        }
        if usage == 0x2CU {
            return 0x20U
        }
        if usage == 0x2DU {
            return if shifted {
                0x5FU
            } else {
                0x2DU
            }
        }
        if usage == 0x2EU {
            return if shifted {
                0x2BU
            } else {
                0x3DU
            }
        }
        if usage == 0x2FU {
            return if shifted {
                0x7BU
            } else {
                0x5BU
            }
        }
        if usage == 0x30U {
            return if shifted {
                0x7DU
            } else {
                0x5DU
            }
        }
        if usage == 0x31U {
            return if shifted {
                0x7CU
            } else {
                0x5CU
            }
        }
        if usage == 0x33U {
            return if shifted {
                0x3AU
            } else {
                0x3BU
            }
        }
        if usage == 0x34U {
            return if shifted {
                0x22U
            } else {
                0x27U
            }
        }
        if usage == 0x35U {
            return if shifted {
                0x7EU
            } else {
                0x60U
            }
        }
        if usage == 0x36U {
            return if shifted {
                0x3CU
            } else {
                0x2CU
            }
        }
        if usage == 0x37U {
            return if shifted {
                0x3EU
            } else {
                0x2EU
            }
        }
        if usage == 0x38U {
            return if shifted {
                0x3FU
            } else {
                0x2FU
            }
        }
        if usage == 0x4AU {
            return InputNetworkProtocol.KeyHome
        }
        if usage == 0x4BU {
            return InputNetworkProtocol.KeyPageUp
        }
        if usage == 0x4CU {
            return InputNetworkProtocol.KeyDelete
        }
        if usage == 0x4DU {
            return InputNetworkProtocol.KeyEnd
        }
        if usage == 0x4EU {
            return InputNetworkProtocol.KeyPageDown
        }
        if usage == 0x4FU {
            return InputNetworkProtocol.KeyRight
        }
        if usage == 0x50U {
            return InputNetworkProtocol.KeyLeft
        }
        if usage == 0x51U {
            return InputNetworkProtocol.KeyDown
        }
        if usage == 0x52U {
            return InputNetworkProtocol.KeyUp
        }
        return 0U
    }

    /// Decodes a USB Boot Mouse HID report into clamped screen cursor coordinates and button state transitions.
    /// @returns True when motion or button state changed.
    private func DecodeMouseReport() bool {
        let buttons = uint32(SipAbi.ReadU8(DmaVirtBase + OffMouseBuf + 0UL))
        let rawDx = uint32(SipAbi.ReadU8(DmaVirtBase + OffMouseBuf + 1UL))
        let rawDy = uint32(SipAbi.ReadU8(DmaVirtBase + OffMouseBuf + 2UL))
        let dx int32 = if rawDx >= 128U {
            int32(rawDx) - 256
        } else {
            int32(rawDx)
        }
        let dy int32 = if rawDy >= 128U {
            int32(rawDy) - 256
        } else {
            int32(rawDy)
        }

        var changed = false
        if dx != 0 || dy != 0 {
            var nx = int32(CursorX) + dx
            if nx < 0 {
                nx = 0
            } else if nx > int32(MaxCursorX) {
                nx = int32(MaxCursorX)
            }
            var ny = int32(CursorY) + dy
            if ny < 0 {
                ny = 0
            } else if ny > int32(MaxCursorY) {
                ny = int32(MaxCursorY)
            }
            CursorX = uint32(nx)
            CursorY = uint32(ny)
            TotalPointerMoves = TotalPointerMoves + 1UL
            PointerDirty = 1U
            changed = true
        }
        if buttons != _prevButtons {
            PointerDirty = 1U
            changed = true
        }
        if (buttons & 1U) != 0U && (_prevButtons & 1U) == 0U {
            TotalButtonDowns = TotalButtonDowns + 1UL
        }
        CurrentButtons = buttons
        _prevButtons = buttons
        return changed
    }

    /// Writes a 64-bit xHCI MMIO register as ordered low and high 32-bit writes.
    /// @param addr Mapped MMIO virtual register address.
    /// @param value 64-bit register value to store.
    private func WriteMmioU64(addr uint64, value uint64) void {
        SipAbi.WriteU32(addr, uint32(value & 0xFFFFFFFFUL))
        SipAbi.WriteU32(addr + 4UL, uint32(value >> 32))
    }
}
