package Basalt.Sip.UsbInput

import Basalt.Sip.Common

/// Instance-based Ring-3 PCIe xHCI 1.2 host controller driver supporting multi-controller concurrent operation, USB 2.0/3.0 hubs, multi-device HID keyboards/mice, USB BOT mass storage, and interrupt-driven live hotplug/unplug.
public class XhciController {
    /// Base virtual address window for PCIe BAR 0 MMIO mappings (16 MB stride per controller).
    private const Bar0WindowBase uint64 = 0x0000008002000000UL

    /// Virtual stride separating controller BAR 0 MMIO mappings (16 MB).
    private const Bar0WindowStride uint64 = 0x01000000UL

    /// Base virtual address window for per-controller 512 KB DMA VMOs (1 MB stride per controller).
    private const DmaWindowBase uint64 = 0x0000008006000000UL

    /// Virtual stride separating per-controller DMA VMOs (1 MB).
    private const DmaWindowStride uint64 = 0x00100000UL

    /// Non-identity VT-d/AMD-Vi IOVA base for each controller's isolated DMA VMO.
    public const DmaIovaBase uint64 = 0x0000000006000000UL

    /// Total byte length of each controller's DMA VMO (512 KB = 128 pages).
    private const DmaVmoBytes uint64 = 524288UL

    /// Offset of the 64-entry Device Context Base Address Array inside DmaVirtBase.
    private const OffDcbaa uint64 = 0x00000UL

    /// Offset of the 64-TRB Command Ring inside DmaVirtBase.
    private const OffCmdRing uint64 = 0x01000UL

    /// Offset of the 256-TRB Event Ring inside DmaVirtBase.
    private const OffEvtRing uint64 = 0x02000UL

    /// Offset of the Event Ring Segment Table inside DmaVirtBase.
    private const OffErst uint64 = 0x03000UL

    /// Offset of the reusable 2 KB Input Context staging buffer inside DmaVirtBase.
    private const OffInputCtx uint64 = 0x03400UL

    /// Offset of the reusable 1 KB EP0 Control Data buffer inside DmaVirtBase.
    private const OffCtrlData uint64 = 0x03C00UL

    /// Offset of the 16 x 2 KB Device Output Contexts (Slots 1..16).
    private const OffOutCtxBase uint64 = 0x04000UL

    /// Offset of the 16 x 1 KB EP0 Transfer Rings (Slots 1..16).
    private const OffEp0RingBase uint64 = 0x0C000UL

    /// Offset of the 16 x 1 KB Interrupt IN Transfer Rings (Pipes 0..15).
    private const OffPipeRingBase uint64 = 0x10000UL

    /// Offset of the 16 x 64-byte Interrupt IN Data Buffers (Pipes 0..15).
    private const OffPipeBufBase uint64 = 0x14000UL

    /// Offset of the 64-entry Scratchpad Buffer Pointer Array inside DmaVirtBase.
    private const OffScratchpadArr uint64 = 0x15000UL

    /// Offset of 64 x 4 KB Scratchpad Pages (256 KB) inside DmaVirtBase.
    private const OffScratchpadPages uint64 = 0x40000UL

    /// Number of TRBs in the Command Ring.
    private const CmdRingCount uint32 = 64U

    /// Number of TRBs in the Event Ring.
    private const EvtRingCount uint32 = 256U

    /// Number of TRBs in each Interrupt IN pipe ring.
    private const PipeRingCount uint32 = 64U

    /// Maximum xHCI Device Slots managed per controller.
    private const MaxSlots int32 = 16

    /// Maximum concurrent Interrupt IN pipes (keyboards, mice, hubs) per controller.
    private const MaxPipes int32 = 16

    /// Maximum concurrent USB 2.0/3.0 hubs managed per controller.
    private const MaxHubs int32 = 4

    /// Maximum root-hub ports tracked per controller.
    private const MaxRootPorts int32 = 32

    /// Maximum downstream ports tracked per USB hub.
    private const MaxHubPorts int32 = 16

    /// Zero-based controller index (0..3).
    public var ControllerIndex int32 = 0

    /// Mapped virtual base address of this controller's BAR 0 MMIO registers.
    public var Bar0VirtBase uint64 = 0UL

    /// Mapped virtual base address of this controller's 512 KB DMA VMO.
    public var DmaVirtBase uint64 = 0UL

    /// True once this controller initialized cleanly and is running.
    public var IsActive bool = false

    /// Bound MSI-X / MSI IRQ event handle for this controller.
    public var IrqHandle uint64 = 0UL

    /// Last diagnostic failure code recorded during Initialize.
    public var LastInitError uint64 = 0UL

    /// Derived PCIe DeviceCap lease handle.
    private var _devCap uint64 = 0UL

    /// 512 KB DMA VMO handle bound into the controller's IOMMU domain.
    private var _dmaVmo uint64 = 0UL

    /// Virtual base address of xHCI Operational Registers.
    private var _opBase uint64 = 0UL

    /// Virtual base address of xHCI Runtime Registers.
    private var _rtBase uint64 = 0UL

    /// Virtual base address of xHCI Doorbell Array.
    private var _dbBase uint64 = 0UL

    /// True when the xHCI controller supports native 64-bit MMIO register writes (HCCPARAMS1.AC64).
    private var _ac64 bool = false

    /// xHCI context structure byte stride (32 or 64 bytes).
    private var _ctxSize uint64 = 32UL

    /// Maximum root-hub ports reported by HCSPARAMS1 (clamped to 32).
    private var _maxPorts uint32 = 0U

    /// Maximum device slots enabled in CONFIG (up to 16).
    private var _enabledSlots uint32 = 0U

    /// Next Command Ring TRB enqueue index.
    private var _cmdEnqueue uint32 = 0U

    /// Current Command Ring producer cycle state.
    private var _cmdCycle uint32 = 1U

    /// Next Event Ring TRB dequeue index.
    private var _evtDequeue uint32 = 0U

    /// Current Event Ring consumer cycle state.
    private var _evtCycle uint32 = 1U

    /// Calibrated TSC ticks per millisecond.
    private var _tscPerMs uint64 = 2000000UL

    /// Non-zero when a root-hub port status change event requested a hotplug/unplug scan.
    private var _pendingRootScan bool = false

    /// Non-zero when the USB Ethernet Bulk-IN pipe reported an error TRB awaiting deferred recovery.
    private var _pendingNetRxRecover bool = false

    /// Slot ID of the USB Ethernet Bulk-IN pipe awaiting deferred recovery.
    private var _pendingNetRxSlot uint32 = 0U

    /// Endpoint DCI of the USB Ethernet Bulk-IN pipe awaiting deferred recovery.
    private var _pendingNetRxEp uint32 = 0U

    /// Bitmask of Interrupt IN pipe indices (0..15) awaiting deferred halt recovery.
    private var _pendingPipeRecoverMask uint32 = 0U

    /// Bitmask of Interrupt IN pipe indices (0..15) requiring USB CLEAR_FEATURE(ENDPOINT_HALT) during recovery.
    private var _pendingPipeClearHaltMask uint32 = 0U

    /// Guards deferred halt recovery against re-entrant execution inside WaitForEventType.
    private var _recoveringErrors bool = false

    /// Per-slot active flags (indexed 0..16, slots 1..16).
    private var _slotActive[]uint32 = [17]uint32{}

    /// Per-slot EP0 Transfer Ring enqueue indices.
    private var _ep0Enq[]uint32 = [17]uint32{}

    /// Per-slot EP0 Transfer Ring cycle states.
    private var _ep0Cycle[]uint32 = [17]uint32{}

    /// Per-slot parent hub index (-1 for root-hub devices, 0..3 for hub children).
    private var _slotParentHub[]int32 = [17]int32{}

    /// Per-slot parent port number (1-based).
    private var _slotParentPort[]uint32 = [17]uint32{}

    /// Active xHCI Slot ID attached to each root-hub port (1..32), or 0 when empty.
    private var _rootPortSlot[]uint32 = [33]uint32{}

    /// Interrupt IN pipe kind per pipe slot (0=free, 1=keyboard, 2=mouse, 3=hub status change).
    private var _pipeKind[]uint32 = [16]uint32{}

    /// Owning xHCI Slot ID for each Interrupt IN pipe.
    private var _pipeSlot[]uint32 = [16]uint32{}

    /// Target Device Context Index (DCI) for each Interrupt IN pipe.
    private var _pipeDci[]uint32 = [16]uint32{}

    /// Maximum packet size for each Interrupt IN pipe.
    private var _pipeMaxPkt[]uint32 = [16]uint32{}

    /// Ring enqueue cursor per Interrupt IN pipe.
    private var _pipeEnq[]uint32 = [16]uint32{}

    /// Ring producer cycle bit per Interrupt IN pipe.
    private var _pipeCycle[]uint32 = [16]uint32{}

    /// Hub index (0..3) associated with a pipe when _pipeKind == 3.
    private var _pipeHubIdx[]int32 = [16]int32{}

    /// Per-pipe previous 256-bit keyboard usage bitmap array (16 * 8 = 128 words).
    private var _pipePrevKeyBits[]uint32 = [128]uint32{}

    /// Parsed or boot-configured HID report bit layout per Interrupt IN pipe (0..15).
    private var _pipeFormats[]HidPipeFormat = [16]HidPipeFormat{}

    /// Per-pipe previous mouse button bitmask.
    private var _pipePrevButtons[]uint32 = [16]uint32{}

    /// Active flag per USB Hub slot (0..3).
    private var _hubActive[]uint32 = [4]uint32{}

    /// xHCI Slot ID of each active USB Hub.
    private var _hubSlot[]uint32 = [4]uint32{}

    /// Root-hub port number anchoring each USB Hub.
    private var _hubRootPort[]uint32 = [4]uint32{}

    /// xHCI Route String leading to each USB Hub.
    private var _hubRoute[]uint32 = [4]uint32{}

    /// Hub nesting depth (0 for hub on root port, up to 2).
    private var _hubDepth[]uint32 = [4]uint32{}

    /// USB speed code of each active hub (1=FS, 3=HS, 4=SS, 5=SS+).
    private var _hubSpeed[]uint32 = [4]uint32{}

    /// Number of downstream ports on each active hub (1..16).
    private var _hubNumPorts[]uint32 = [4]uint32{}

    /// Inherited High-Speed Transaction Translator hub Slot ID (or 0).
    private var _hubTtSlot[]uint32 = [4]uint32{}

    /// Inherited High-Speed Transaction Translator port number (or 0).
    private var _hubTtPort[]uint32 = [4]uint32{}

    /// Non-zero when a Hub Status Change Interrupt IN completion requested a port scan.
    private var _hubPendingScan[]uint32 = [4]uint32{}

    /// Child xHCI Slot ID attached to each hub port (hubIdx * 16 + (port - 1)), or 0.
    private var _hubPortSlot[]uint32 = [64]uint32{}

    /// Bulk-OUT transfer ring enqueue index for USB Mass Storage.
    private var _bulkOutEnq uint32 = 0U

    /// Bulk-OUT transfer ring producer cycle bit.
    private var _bulkOutCycle uint32 = 1U

    /// Bulk-IN transfer ring enqueue index for USB Mass Storage.
    private var _bulkInEnq uint32 = 0U

    /// Bulk-IN transfer ring producer cycle bit.
    private var _bulkInCycle uint32 = 1U

    /// Bulk-OUT transfer ring enqueue index for USB Ethernet (NET.USB).
    private var _netOutEnq uint32 = 0U

    /// Bulk-OUT transfer ring producer cycle bit for USB Ethernet (NET.USB).
    private var _netOutCycle uint32 = 1U

    /// Bulk-IN transfer ring enqueue index for USB Ethernet (NET.USB).
    private var _netInEnq uint32 = 0U

    /// Bulk-IN transfer ring producer cycle bit for USB Ethernet (NET.USB).
    private var _netInCycle uint32 = 1U

    /// Initializes a new xHCI controller instance bound to slot index <paramref name="ctrlIndex"/>.
    /// @param ctrlIndex Zero-based controller index (0..3).
    public init(ctrlIndex int32) {
        ControllerIndex = ctrlIndex
        Bar0VirtBase = Bar0WindowBase + (uint64(ctrlIndex) * Bar0WindowStride)
        DmaVirtBase = DmaWindowBase + (uint64(ctrlIndex) * DmaWindowStride)
        var i int32 = 0
        while i < MaxPipes {
            _pipeFormats[i] = HidPipeFormat()
            i = i + 1
        }
    }

    /// Maps BAR 0, releases BIOS legacy ownership, binds IOMMU DMA and IRQ vector 0, resets xHCI, powers root ports, and enumerates attached HID, Hub, and Mass Storage devices.
    /// @param devCap Derived DeviceCap lease for this PCIe xHCI controller.
    /// @param tscHz Calibrated CPU TSC frequency in Hertz.
    /// @param bar0Bytes Page-rounded byte length of PCIe BAR 0.
    /// @returns True when the controller initialized cleanly and entered running state.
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
        IsActive = false
        _dmaVmo = 0UL
        IrqHandle = 0UL
        LastInitError = 0UL
        _cmdEnqueue = 0U
        _cmdCycle = 1U
        _evtDequeue = 0U
        _evtCycle = 1U
        _pendingRootScan = false
        _bulkOutEnq = 0U
        _bulkOutCycle = 1U
        _bulkInEnq = 0U
        _bulkInCycle = 1U
        ResetInternalTables()

        if _devCap == 0UL {
            LastInitError = 0xDEAD6001UL
            return false
        }

        var barVirt uint64 = 0UL
        var dmaMapped = false
        var dmaBound = false
        var dmaVirt uint64 = 0UL
        if SipAbi.MmioMapBar(_devCap, 0UL, Bar0VirtBase, out barVirt) != 0L {
            LastInitError = 0xDEAD6002UL
            return false
        }
        if SipAbi.VmoCreate(DmaVmoBytes, out _dmaVmo) != 0L {
            LastInitError = 0xDEAD6003UL
            CleanupInitResources(dmaMapped, dmaBound)
            return false
        }
        if SipAbi.VmoMap(0UL, _dmaVmo, DmaVirtBase, 0UL, DmaVmoBytes, SipAbi.ProtReadWrite, out dmaVirt) != 0L {
            LastInitError = 0xDEAD6004UL
            CleanupInitResources(dmaMapped, dmaBound)
            return false
        }
        dmaMapped = true
        if SipAbi.IommuBindVmo(_devCap, _dmaVmo, DmaIovaBase, SipAbi.DmaReadWrite) != 0L {
            LastInitError = 0xDEAD6005UL
            CleanupInitResources(dmaMapped, dmaBound)
            return false
        }
        dmaBound = true
        if SipAbi.IrqBindEvent(_devCap, 0UL, out IrqHandle) != 0L {
            LastInitError = 0xDEAD6006UL
            CleanupInitResources(dmaMapped, dmaBound)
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
            CleanupInitResources(dmaMapped, dmaBound)
            return false
        }

        _opBase = Bar0VirtBase + capLen
        _rtBase = Bar0VirtBase + rtsOff
        _dbBase = Bar0VirtBase + dbOff
        _ac64 = (hcc1 & 1U) != 0U
        _ctxSize = if (hcc1 & 4U) != 0U {
            64UL
        } else {
            32UL
        }
        let maxSlots = hcs1 & 0xFFU
        let rawPorts = (hcs1 >> 24) & 0xFFU
        _maxPorts = if rawPorts > uint32(MaxRootPorts) {
            uint32(MaxRootPorts)
        } else {
            rawPorts
        }
        if maxSlots < 2U || _maxPorts == 0U {
            LastInitError = 0xDEAD6008UL
            CleanupInitResources(dmaMapped, dmaBound)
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
            CleanupInitResources(dmaMapped, dmaBound)
            return false
        }

        _enabledSlots = if maxSlots > uint32(MaxSlots) {
            uint32(MaxSlots)
        } else {
            maxSlots
        }
        SipAbi.WriteU32(_opBase + 0x38UL, _enabledSlots)

        let maxSp = (((hcs2 >> 21) & 0x1FU) << 5) | ((hcs2 >> 27) & 0x1FU)
        if maxSp > 0U {
            let spCount = if maxSp > 64U {
                64U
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
            CleanupInitResources(dmaMapped, dmaBound)
            return false
        }

        EnsureRootPortsPoweredAndSettled()
        IsActive = true
        ScanRootPorts()
        DrainPendingHotplugWork()
        return true
    }

    /// Processes all pending xHCI Event Ring TRBs on MSI-X, dispatches HID reports, and runs any triggered root or hub hotplug scans.
    /// @returns True when at least one keyboard or pointer HID event was decoded.
    public func ProcessInterruptEvents() bool {
        if !IsActive {
            return false
        }
        HidInputState.IrqCount = HidInputState.IrqCount + 1UL
        let decodedAny = DrainEventRingAndRearm()
        DrainPendingPipeRecoveries()
        DrainPendingHotplugWork()
        return decodedAny
    }

    /// Polls the xHCI Event Ring and root-hub PORTSC registers without requiring a fresh MSI-X edge, ensuring resilient interactive input and hotplug recovery.
    /// @returns True when at least one keyboard or pointer HID event was decoded.
    public func PollController() bool {
        if !IsActive {
            return false
        }
        var decodedAny = false
        let nextEvtAddr = DmaVirtBase + OffEvtRing + (uint64(_evtDequeue) * 16UL)
        if (SipAbi.ReadU32(nextEvtAddr + 0x0CUL) & 1U) == _evtCycle {
            decodedAny = DrainEventRingAndRearm()
        }
        DrainPendingPipeRecoveries()
        var port uint32 = 1U
        while port <= _maxPorts {
            let portAddr = _opBase + 0x400UL + (uint64(port - 1U) * 0x10UL)
            let sc = SipAbi.ReadU32(portAddr)
            let connected = (sc & 1U) != 0U
            let hasSlot = _rootPortSlot[int32(port)] != 0U
            if (sc & 0x00FE0000U) != 0U || connected != hasSlot {
                _pendingRootScan = true
                break
            }
            port = port + 1U
        }
        DrainPendingHotplugWork()
        return decodedAny
    }

    /// Acknowledges USBSTS/IMAN before draining all pending Event Ring TRBs and updates ERDP (EHB=1) last per xHCI 1.2 Section 4.17.2.
    /// @returns True when at least one keyboard or pointer HID event was decoded.
    private func DrainEventRingAndRearm() bool {
        let ir0 = _rtBase + 0x20UL
        var decodedAny = false
        var pass int32 = 0
        while pass < 4 {
            SipAbi.WriteU32(_opBase + 0x04UL, 0x18U)
            SipAbi.WriteU32(ir0 + 0x00UL, 3U)
            SipAbi.MemoryFence()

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

                if trbType == 34U {
                    _pendingRootScan = true
                } else if trbType == 32U {
                    if HandleInterruptTransferEvent(slotId, epId, compCode, status) {
                        decodedAny = true
                    }
                }
            }

            WriteMmioU64(ir0 + 0x18UL, (DmaIovaBase + OffEvtRing + (uint64(_evtDequeue) * 16UL)) | 8UL)
            SipAbi.MemoryFence()

            let peekAddr = DmaVirtBase + OffEvtRing + (uint64(_evtDequeue) * 16UL)
            if (SipAbi.ReadU32(peekAddr + 0x0CUL) & 1U) != _evtCycle {
                break
            }
            pass = pass + 1
        }
        return decodedAny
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
        SipAbi.WriteU32(addr + 0x0CUL, (1U << 10) | (1U << 5) | (1U << 2) | cyc)

        var nextEnq = enq + 1U
        var nextCyc = cyc
        if nextEnq >= 63U {
            let linkAddr = DmaVirtBase + ringOff + (63UL * 16UL)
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
        let ok = WaitForEventType(32U, slotId, dci, out evtSlot, out cc)
        if ok && (cc == 1U || cc == 13U) {
            return true
        }
        if ok && cc == 6U {
            RecoverHaltedBulkIn(slotId, dci, ringOff, nextEnq, nextCyc)
            let dirBit uint32 = if isIn {
                0x80U
            } else {
                0U
            }
            let epAddr = (dci >> 1) | dirBit
            let _ = RunEp0Control(slotId, 0x0102UL | (uint64(epAddr) << 32), 0U, false)
        }
        return false
    }

    /// Waits <paramref name="ms"/> milliseconds using tickless WaitSetWait on this controller's IRQ handle.
    /// @param ms Duration in milliseconds.
    public func SleepMs(ms uint64) void {
        WaitTicklessMs(ms)
    }

    /// Reports whether any root-hub port is currently negotiating USB 3.x link training or awaiting slot enumeration.
    /// @returns True when at least one port is in Polling or Recovery, or connected without an assigned slot.
    public func HasPortInLinkTraining() bool {
        if !IsActive {
            return false
        }
        var port uint32 = 1U
        while port <= _maxPorts {
            let portAddr = _opBase + 0x400UL + (uint64(port - 1U) * 0x10UL)
            let sc = SipAbi.ReadU32(portAddr)
            let pls = (sc >> 5) & 0xFU
            if pls == 7U || pls == 8U {
                return true
            }
            if (sc & 1U) != 0U && _rootPortSlot[int32(port)] == 0U {
                return true
            }
            port = port + 1U
        }
        return false
    }

    /// Submits one synchronous Bulk-OUT Ethernet frame transfer on the USB Ethernet TX ring, appending a zero-length packet when <paramref name="byteLen"/> is an exact multiple of <paramref name="maxPkt"/>.
    /// @param slotId Target xHCI Slot ID.
    /// @param dci Target Bulk-OUT endpoint DCI.
    /// @param bufIova Non-identity IOMMU IOVA of the TX staging buffer.
    /// @param byteLen Transfer length in bytes.
    /// @param maxPkt Bulk-OUT endpoint maximum packet size in bytes.
    /// @returns True when the Bulk-OUT transfer completed cleanly.
    public func SubmitNetTxTransfer(slotId uint32, dci uint32, bufIova uint64, byteLen uint32, maxPkt uint32) bool {
        if !SubmitNetOutTrbAndWait(slotId, dci, bufIova, byteLen) {
            return false
        }
        if byteLen > 0U && maxPkt > 0U && (byteLen % maxPkt) == 0U {
            return SubmitNetOutTrbAndWait(slotId, dci, bufIova, 0U)
        }
        return true
    }

    /// Enqueues one Normal TRB onto the USB Ethernet Bulk-OUT ring, rings the doorbell, and awaits its Transfer Event.
    /// @param slotId Target xHCI Slot ID.
    /// @param dci Target Bulk-OUT endpoint DCI.
    /// @param bufIova Non-identity IOMMU IOVA of the buffer.
    /// @param byteLen Transfer byte length (0 for ZLP).
    /// @returns True when the TRB completed with Success or Short Packet.
    private func SubmitNetOutTrbAndWait(slotId uint32, dci uint32, bufIova uint64, byteLen uint32) bool {
        let ringOff = UsbEthernetAdapter.OffNetOutRing
        let enq = _netOutEnq
        let cyc = _netOutCycle
        let addr = DmaVirtBase + ringOff + (uint64(enq) * 16UL)
        SipAbi.WriteU64(addr + 0x00UL, bufIova)
        SipAbi.WriteU32(addr + 0x08UL, byteLen)
        SipAbi.MemoryFence()
        SipAbi.WriteU32(addr + 0x0CUL, (1U << 10) | (1U << 5) | cyc)

        var nextEnq = enq + 1U
        var nextCyc = cyc
        if nextEnq >= 63U {
            let linkAddr = DmaVirtBase + ringOff + (63UL * 16UL)
            SipAbi.WriteU32(linkAddr + 0x0CUL, (6U << 10) | 2U | cyc)
            nextEnq = 0U
            nextCyc = cyc ^ 1U
        }
        _netOutEnq = nextEnq
        _netOutCycle = nextCyc

        SipAbi.MemoryFence()
        SipAbi.WriteU32(_dbBase + (uint64(slotId) * 4UL), dci)
        SipAbi.MemoryFence()

        var evtSlot uint32 = 0U
        var cc uint32 = 0U
        return WaitForEventType(32U, slotId, dci, out evtSlot, out cc) && (cc == 1U || cc == 13U)
    }

    /// Posts one asynchronous Bulk-IN receive Normal TRB on the USB Ethernet RX ring and rings the endpoint doorbell.
    /// @param slotId Target xHCI Slot ID.
    /// @param dci Target Bulk-IN endpoint DCI.
    private func PostNetRxTrb(slotId uint32, dci uint32) void {
        if slotId == 0U || dci == 0U {
            return
        }
        let ringOff = UsbEthernetAdapter.OffNetInRing
        let enq = _netInEnq
        let cyc = _netInCycle
        let addr = DmaVirtBase + ringOff + (uint64(enq) * 16UL)
        SipAbi.WriteU64(addr + 0x00UL, DmaIovaBase + UsbEthernetAdapter.OffNetRxBuf)
        SipAbi.WriteU32(addr + 0x08UL, UsbEthernetAdapter.MaxRxTransferBytes)
        SipAbi.MemoryFence()
        SipAbi.WriteU32(addr + 0x0CUL, (1U << 10) | (1U << 5) | (1U << 2) | cyc)

        let nextEnq = enq + 1U
        if nextEnq >= 63U {
            let linkAddr = DmaVirtBase + ringOff + (63UL * 16UL)
            SipAbi.WriteU32(linkAddr + 0x0CUL, (6U << 10) | 2U | cyc)
            _netInEnq = 0U
            _netInCycle = cyc ^ 1U
        } else {
            _netInEnq = nextEnq
        }

        SipAbi.MemoryFence()
        SipAbi.WriteU32(_dbBase + (uint64(slotId) * 4UL), dci)
        SipAbi.MemoryFence()
    }

    /// Releases DMA VMO, virtual mapping, IOMMU binding, and IRQ event allocated during a failed Initialize call without revoking the caller's DeviceCap.
    /// @param dmaMapped True when DmaVirtBase was mapped.
    /// @param dmaBound True when DmaIovaBase was bound in the IOMMU.
    private func CleanupInitResources(dmaMapped bool, dmaBound bool) void {
        if IrqHandle != 0UL {
            let _ = SipAbi.CapRevoke(IrqHandle, 0UL)
            IrqHandle = 0UL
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
        _opBase = 0UL
        _rtBase = 0UL
        _dbBase = 0UL
    }

    /// Halts the xHCI controller and cleanly unbinds and revokes all DMA VMOs, IRQ events, and BAR mappings.
    public func Shutdown() void {
        IsActive = false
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

    /// Clears all per-slot, per-pipe, per-hub, and per-port tracking arrays prior to bring-up.
    private func ResetInternalTables() void {
        _pendingNetRxRecover = false
        _pendingNetRxSlot = 0U
        _pendingNetRxEp = 0U
        _pendingPipeRecoverMask = 0U
        _pendingPipeClearHaltMask = 0U
        _recoveringErrors = false
        var i int32 = 0
        while i <= MaxSlots {
            _slotActive[i] = 0U
            _ep0Enq[i] = 0U
            _ep0Cycle[i] = 1U
            _slotParentHub[i] = -1
            _slotParentPort[i] = 0U
            i = i + 1
        }
        i = 0
        while i <= MaxRootPorts {
            _rootPortSlot[i] = 0U
            i = i + 1
        }
        i = 0
        while i < MaxPipes {
            _pipeKind[i] = 0U
            _pipeSlot[i] = 0U
            _pipeDci[i] = 0U
            _pipeMaxPkt[i] = 0U
            _pipeEnq[i] = 0U
            _pipeCycle[i] = 1U
            _pipeHubIdx[i] = -1
            _pipePrevButtons[i] = 0U
            _pipeFormats[i].Reset()
            i = i + 1
        }
        i = 0
        while i < 128 {
            _pipePrevKeyBits[i] = 0U
            i = i + 1
        }
        i = 0
        while i < MaxHubs {
            _hubActive[i] = 0U
            _hubSlot[i] = 0U
            _hubRootPort[i] = 0U
            _hubRoute[i] = 0U
            _hubDepth[i] = 0U
            _hubSpeed[i] = 0U
            _hubNumPorts[i] = 0U
            _hubTtSlot[i] = 0U
            _hubTtPort[i] = 0U
            _hubPendingScan[i] = 0U
            i = i + 1
        }
        i = 0
        while i < 64 {
            _hubPortSlot[i] = 0U
            i = i + 1
        }
    }

    /// Ensures Port Power (PORTSC.PP) is enabled on every root-hub port and waits briefly via tickless WaitSetWait for physical links to finish initial connection debounce.
    private func EnsureRootPortsPoweredAndSettled() void {
        var poweredAny = false
        var p uint32 = 1U
        while p <= _maxPorts {
            let portAddr = _opBase + 0x400UL + (uint64(p - 1U) * 0x10UL)
            let sc = SipAbi.ReadU32(portAddr)
            if (sc & 0x0200U) == 0U {
                SipAbi.WriteU32(portAddr, 0x0200U)
                poweredAny = true
            }
            p = p + 1U
        }
        if poweredAny {
            SipAbi.MemoryFence()
        }
        WaitTicklessMs(
            if poweredAny {
                50UL
            } else {
                25UL
            }
        )
        DrainNonBlockingEvents()
    }

    /// Waits up to <paramref name="ms"/> milliseconds using tickless WaitSetWait on IrqHandle rather than busy-spinning CPU cycles.
    /// @param ms Duration in milliseconds.
    private func WaitTicklessMs(ms uint64) void {
        let deadline = SipAbi.ReadTsc() + (_tscPerMs * ms)
        while true {
            let now = SipAbi.ReadTsc()
            if now >= deadline {
                return
            }
            let rem = deadline - now
            var wIdx uint64 = 0UL
            let wSt = SipAbi.WaitSetWait(0UL, IrqHandle, 1UL, SipAbi.WaitAny, rem, out wIdx)
            if wSt == 0L {
                DrainNonBlockingEvents()
            } else {
                return
            }
        }
    }

    /// Executes any queued root-hub or downstream USB hub hotplug/unplug scans cleanly outside the event-ring drain loop.
    private func DrainPendingHotplugWork() void {
        var pass int32 = 0
        while pass < 4 {
            var didScan = false
            if _pendingRootScan {
                _pendingRootScan = false
                ScanRootPorts()
                didScan = true
            }
            var h int32 = 0
            while h < MaxHubs {
                if _hubActive[h] != 0U && _hubPendingScan[h] != 0U {
                    _hubPendingScan[h] = 0U
                    ScanHubPorts(h)
                    didScan = true
                }
                h = h + 1
            }
            if !didScan {
                break
            }
            pass = pass + 1
        }
    }

    /// Scans all root-hub ports for newly attached or detached USB devices and updates active slots and pipes.
    private func ScanRootPorts() void {
        var port uint32 = 1U
        while port <= _maxPorts {
            let portAddr = _opBase + 0x400UL + (uint64(port - 1U) * 0x10UL)
            let sc0 = SipAbi.ReadU32(portAddr)
            let connected = (sc0 & 1U) != 0U
            let changed = (sc0 & 0x00FE0000U) != 0U
            let curSlot = _rootPortSlot[int32(port)]

            if !connected {
                if curSlot != 0U {
                    _rootPortSlot[int32(port)] = 0U
                    TeardownSlotRecursive(curSlot)
                }
                if changed {
                    SipAbi.WriteU32(portAddr, 0x0200U | 0x00FE0000U)
                    SipAbi.MemoryFence()
                }
            } else if curSlot == 0U || (sc0 & (1U << 17)) != 0U {
                if curSlot != 0U {
                    _rootPortSlot[int32(port)] = 0U
                    TeardownSlotRecursive(curSlot)
                }
                if (sc0 & 2U) == 0U {
                    let pls0 = (sc0 >> 5) & 0xFU
                    if pls0 == 7U || pls0 == 8U {
                        let trainDeadline = SipAbi.ReadTsc() + (_tscPerMs * 250UL)
                        while SipAbi.ReadTsc() < trainDeadline {
                            let cur = SipAbi.ReadU32(portAddr)
                            if (cur & 1U) == 0U || (cur & 2U) != 0U || ((cur >> 5) & 0xFU) != pls0 {
                                break
                            }
                            WaitTicklessMs(10UL)
                        }
                    }
                    let scCheck = SipAbi.ReadU32(portAddr)
                    if (scCheck & 1U) != 0U && (scCheck & 2U) == 0U {
                        SipAbi.WriteU32(portAddr, 0x0200U | (1U << 4))
                        SipAbi.MemoryFence()
                        let portDeadline = SipAbi.ReadTsc() + (_tscPerMs * 250UL)
                        while SipAbi.ReadTsc() < portDeadline {
                            let cur = SipAbi.ReadU32(portAddr)
                            if (cur & (1U << 4)) == 0U && ((cur & (1U << 21)) != 0U || (cur & 2U) != 0U) {
                                break
                            }
                            WaitTicklessMs(5UL)
                        }
                    }
                }
                SipAbi.WriteU32(portAddr, 0x0200U | 0x00FE0000U)
                SipAbi.MemoryFence()
                DrainNonBlockingEvents()

                let sc2 = SipAbi.ReadU32(portAddr)
                let speed = (sc2 >> 10) & 0xFU
                if (sc2 & 1U) != 0U && (sc2 & 2U) != 0U && speed != 0U {
                    let newSlot = EnumerateDevice(port, 0U, 0U, speed, 0U, 0U, -1, port)
                    _rootPortSlot[int32(port)] = newSlot
                }
            } else if changed {
                SipAbi.WriteU32(portAddr, 0x0200U | 0x00FE0000U)
                SipAbi.MemoryFence()
            }
            port = port + 1U
        }
    }

    /// Enables an xHCI slot, addresses the USB device at (<paramref name="rootPort"/>, <paramref name="routeString"/>), inspects its descriptors, and configures HID, USB Hub, or Mass Storage pipes.
    /// @param rootPort One-based root-hub port number.
    /// @param routeString xHCI 20-bit Route String (0 for root-hub devices).
    /// @param depth Hub nesting depth (0 for root port, 1..3 behind hubs).
    /// @param speed xHCI USB speed code (1=FS, 2=LS, 3=HS, 4=SS, 5=SS+).
    /// @param ttHubSlot Parent High-Speed hub Slot ID for Split Transactions, or 0.
    /// @param ttPort Parent High-Speed hub port number for Split Transactions, or 0.
    /// @param parentHubIdx Owning hub array index (-1 for root port).
    /// @param parentPort Immediate parent port number (1-based).
    /// @returns Assigned xHCI Slot ID on success, or 0 when the device was unsupported or failed bring-up.
    private func EnumerateDevice(
        rootPort uint32,
        routeString uint32,
        depth uint32,
        speed uint32,
        ttHubSlot uint32,
        ttPort uint32,
        parentHubIdx int32,
        parentPort uint32
    ) uint32 {
        var slotId uint32 = 0U
        var cc uint32 = 0U
        if !RunCommand(0UL, 0U, 9U << 10, out slotId, out cc) || cc != 1U || slotId == 0U || slotId > _enabledSlots {
            return 0U
        }

        let sIdx = int32(slotId)
        _ep0Enq[sIdx] = 0U
        _ep0Cycle[sIdx] = 1U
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
        SipAbi.WriteU32(slotCtx + 0x00UL, (1U << 27) | (speed << 20) | (routeString & 0xFFFFFU))
        SipAbi.WriteU32(slotCtx + 0x04UL, rootPort << 16)
        if (speed == 1U || speed == 2U) && ttHubSlot != 0U && ttPort != 0U {
            SipAbi.WriteU32(slotCtx + 0x08UL, (ttPort << 8) | (ttHubSlot & 0xFFU))
        }
        let ep0Ctx = DmaVirtBase + OffInputCtx + (_ctxSize * 2UL)
        SipAbi.WriteU32(ep0Ctx + 0x04UL, (ep0MaxPkt << 16) | (4U << 3) | (3U << 1))
        SipAbi.WriteU64(ep0Ctx + 0x08UL, (DmaIovaBase + ep0RingOff) | 1UL)
        SipAbi.WriteU32(ep0Ctx + 0x10UL, 8U)
        SipAbi.MemoryFence()

        var outSlot uint32 = 0U
        if !RunCommand(DmaIovaBase + OffInputCtx, 0U, (slotId << 24) | (11U << 10), out outSlot, out cc) || cc != 1U {
            DisableSlot(slotId)
            return 0U
        }

        _slotActive[sIdx] = 1U
        _slotParentHub[sIdx] = parentHubIdx
        _slotParentPort[sIdx] = parentPort

        var devClass uint32 = 0U
        var devVid uint16 = 0U
        var devPid uint16 = 0U
        var numConfigs uint32 = 1U
        SipAbi.MemZero(DmaVirtBase + OffCtrlData, 64UL)
        if RunEp0Control(slotId, 0x0012000001000680UL, 18U, true) {
            devClass = uint32(SipAbi.ReadU8(DmaVirtBase + OffCtrlData + 4UL))
            let bMaxPkt0 = uint32(SipAbi.ReadU8(DmaVirtBase + OffCtrlData + 7UL))
            devVid = SipAbi.ReadU16(DmaVirtBase + OffCtrlData + 8UL)
            devPid = SipAbi.ReadU16(DmaVirtBase + OffCtrlData + 10UL)
            let rawNumCfg = uint32(SipAbi.ReadU8(DmaVirtBase + OffCtrlData + 17UL))
            numConfigs = if rawNumCfg == 0U {
                1U
            } else if rawNumCfg > 4U {
                4U
            } else {
                rawNumCfg
            }
            if speed == 1U && (bMaxPkt0 == 16U || bMaxPkt0 == 32U || bMaxPkt0 == 64U) {
                UpdateEp0MaxPacketSize(slotId, outCtxOff, bMaxPkt0)
            }
        }

        var cfgVal uint32 = 0U
        var hubIntEp uint32 = 0U
        var hubIntMaxPkt uint32 = 2U
        var isHub = devClass == 9U

        let candIfaces = [6]uint32{}
        let candSubs = [6]uint32{}
        let candProtos = [6]uint32{}
        let candEps = [6]uint32{}
        let candMaxPkts = [6]uint32{}
        let candIntervals = [6]uint32{}
        let candRepLens = [6]uint32{}
        var candCount int32 = 0

        var mscOutEp uint32 = 0U
        var mscOutMaxPkt uint32 = 512U
        var mscOutBurst uint32 = 0U
        var mscInEp uint32 = 0U
        var mscInMaxPkt uint32 = 512U
        var mscInBurst uint32 = 0U

        var netKind uint32 = InputNetworkProtocol.NicKindNone
        var netCommIface uint32 = 0U
        var netDataIface uint32 = 0U
        var netDataAlt uint32 = 0U
        var netMacIdx uint32 = 0U
        var netOutEp uint32 = 0U
        var netOutMaxPkt uint32 = 512U
        var netInEp uint32 = 0U
        var netInMaxPkt uint32 = 512U

        var cfgIdx uint32 = 0U
        while cfgIdx < numConfigs {
            SipAbi.MemZero(DmaVirtBase + OffCtrlData, 64UL)
            let getCfgHdr = 0x0009000002000680UL | (uint64(cfgIdx) << 16)
            if !RunEp0Control(slotId, getCfgHdr, 9U, true) {
                cfgIdx = cfgIdx + 1U
                continue
            }
            let candCfgVal = uint32(SipAbi.ReadU8(DmaVirtBase + OffCtrlData + 5UL))
            let totalLen = uint32(SipAbi.ReadU16(DmaVirtBase + OffCtrlData + 2UL))
            let fetchLen = if totalLen > 512U {
                512U
            } else if totalLen < 9U {
                9U
            } else {
                totalLen
            }
            if candCfgVal == 0U {
                cfgIdx = cfgIdx + 1U
                continue
            }

            SipAbi.MemZero(DmaVirtBase + OffCtrlData, 512UL)
            let getCfgFull = 0x0000000002000680UL | (uint64(cfgIdx) << 16) | (uint64(fetchLen) << 48)
            if !RunEp0Control(slotId, getCfgFull, fetchLen, true) {
                cfgIdx = cfgIdx + 1U
                continue
            }

            hubIntEp = 0U
            hubIntMaxPkt = 2U
            isHub = devClass == 9U
            candCount = 0
            mscOutEp = 0U
            mscOutBurst = 0U
            mscInEp = 0U
            mscInBurst = 0U
            netKind = InputNetworkProtocol.NicKindNone
            netCommIface = 0U
            netDataIface = 0U
            netDataAlt = 0U
            netMacIdx = 0U
            netOutEp = 0U
            netInEp = 0U

            var curMode uint32 = 0U
            var curIface uint32 = 0U
            var curAlt uint32 = 0U
            var curSub uint32 = 0U
            var curProto uint32 = 0U
            var curRepDescLen uint32 = 0U
            var curCandIdx int32 = -1
            var lastMscDir uint32 = 0U

            var off uint32 = 0U
            while off + 2U <= fetchLen {
                let dLen = uint32(SipAbi.ReadU8(DmaVirtBase + OffCtrlData + uint64(off)))
                let dType = uint32(SipAbi.ReadU8(DmaVirtBase + OffCtrlData + uint64(off) + 1UL))
                if dLen < 2U || off + dLen > fetchLen {
                    break
                }
                if dType == 4U && dLen >= 9U {
                    let altSet = uint32(SipAbi.ReadU8(DmaVirtBase + OffCtrlData + uint64(off) + 3UL))
                    let cls = uint32(SipAbi.ReadU8(DmaVirtBase + OffCtrlData + uint64(off) + 5UL))
                    let sub = uint32(SipAbi.ReadU8(DmaVirtBase + OffCtrlData + uint64(off) + 6UL))
                    let proto = uint32(SipAbi.ReadU8(DmaVirtBase + OffCtrlData + uint64(off) + 7UL))
                    curIface = uint32(SipAbi.ReadU8(DmaVirtBase + OffCtrlData + uint64(off) + 2UL))
                    curAlt = altSet
                    curSub = sub
                    curProto = proto
                    curRepDescLen = 0U
                    curCandIdx = -1
                    lastMscDir = 0U
                    if altSet == 0U && cls == 9U {
                        isHub = true
                        curMode = 4U
                    } else if altSet == 0U && cls == 3U {
                        curMode = 1U
                    } else if altSet == 0U && cls == 8U && sub == 6U && proto == 0x50U && !UsbMassStorage.IsReady {
                        curMode = 3U
                    } else if altSet == 0U && cls == 2U && (sub == 6U || sub == 0x0DU) && !UsbEthernetAdapter.IsReady {
                        curMode = 5U
                        netCommIface = curIface
                        netKind = if sub == 0x0DU {
                            InputNetworkProtocol.NicKindUsbCdcNcm
                        } else {
                            InputNetworkProtocol.NicKindUsbCdcEcm
                        }
                    } else if cls == 0x0AU && netKind != InputNetworkProtocol.NicKindNone {
                        curMode = 6U
                    } else {
                        curMode = 0U
                    }
                } else if dType == 0x24U && dLen >= 13U && curMode == 5U {
                    let csSub = uint32(SipAbi.ReadU8(DmaVirtBase + OffCtrlData + uint64(off) + 2UL))
                    if csSub == 0x0FU {
                        netMacIdx = uint32(SipAbi.ReadU8(DmaVirtBase + OffCtrlData + uint64(off) + 3UL))
                    }
                } else if dType == 0x21U && dLen >= 9U && curMode == 1U {
                    if uint32(SipAbi.ReadU8(DmaVirtBase + OffCtrlData + uint64(off) + 6UL)) == 0x22U {
                        curRepDescLen = uint32(SipAbi.ReadU16(DmaVirtBase + OffCtrlData + uint64(off) + 7UL))
                        if curCandIdx >= 0 {
                            candRepLens[curCandIdx] = curRepDescLen
                        }
                    }
                } else if dType == 5U && dLen >= 7U {
                    let epAddr = uint32(SipAbi.ReadU8(DmaVirtBase + OffCtrlData + uint64(off) + 2UL))
                    let bmAttr = uint32(SipAbi.ReadU8(DmaVirtBase + OffCtrlData + uint64(off) + 3UL))
                    let rawMaxPkt = uint32(SipAbi.ReadU16(DmaVirtBase + OffCtrlData + uint64(off) + 4UL)) & 0x7FFU
                    let rawIntv = uint32(SipAbi.ReadU8(DmaVirtBase + OffCtrlData + uint64(off) + 6UL))
                    let epNum = epAddr & 0x0FU
                    let isIn = (epAddr & 0x80U) != 0U
                    let xferType = bmAttr & 3U
                    if curMode == 4U && isIn && xferType == 3U && hubIntEp == 0U {
                        hubIntEp = epNum
                        hubIntMaxPkt = if rawMaxPkt == 0U || rawMaxPkt > 8U {
                            2U
                        } else {
                            rawMaxPkt
                        }
                    } else if curMode == 1U && isIn && xferType == 3U && curCandIdx < 0 && candCount < 6 {
                        curCandIdx = candCount
                        candIfaces[candCount] = curIface
                        candSubs[candCount] = curSub
                        candProtos[candCount] = curProto
                        candEps[candCount] = epNum
                        candMaxPkts[candCount] = if rawMaxPkt == 0U || rawMaxPkt > 64U {
                            64U
                        } else {
                            rawMaxPkt
                        }
                        candIntervals[candCount] = rawIntv
                        candRepLens[candCount] = curRepDescLen
                        candCount = candCount + 1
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
                            lastMscDir = 2U
                        } else if !isIn && mscOutEp == 0U {
                            mscOutEp = epNum
                            mscOutMaxPkt = bulkPkt
                            lastMscDir = 1U
                        } else {
                            lastMscDir = 0U
                        }
                    } else if curMode == 6U && xferType == 2U {
                        lastMscDir = 0U
                        let bulkPkt = if rawMaxPkt >= 64U {
                            rawMaxPkt
                        } else if speed >= 4U {
                            1024U
                        } else {
                            512U
                        }
                        if isIn && netInEp == 0U {
                            netInEp = epNum
                            netInMaxPkt = bulkPkt
                            netDataIface = curIface
                            netDataAlt = curAlt
                        } else if !isIn && netOutEp == 0U {
                            netOutEp = epNum
                            netOutMaxPkt = bulkPkt
                            netDataIface = curIface
                            netDataAlt = curAlt
                        }
                    } else {
                        lastMscDir = 0U
                    }
                } else if dType == 0x30U && dLen >= 3U && curMode == 3U {
                    let burst = uint32(SipAbi.ReadU8(DmaVirtBase + OffCtrlData + uint64(off) + 2UL)) & 0xFU
                    if lastMscDir == 1U {
                        mscOutBurst = burst
                    } else if lastMscDir == 2U {
                        mscInBurst = burst
                    }
                    lastMscDir = 0U
                }
                off = off + dLen
            }

            let matchedCfg = isHub ||
                candCount > 0 ||
                (mscOutEp != 0U && mscInEp != 0U && !UsbMassStorage.IsReady) ||
                (
                netKind != InputNetworkProtocol.NicKindNone &&
                    netOutEp != 0U &&
                    netInEp != 0U &&
                    !UsbEthernetAdapter.IsReady
            )
            if matchedCfg {
                cfgVal = candCfgVal
                break
            }
            cfgIdx = cfgIdx + 1U
        }

        let wantMsc = mscOutEp != 0U && mscInEp != 0U && !UsbMassStorage.IsReady
        let wantUsbNet = netKind != InputNetworkProtocol.NicKindNone &&
            netOutEp != 0U &&
            netInEp != 0U &&
            !UsbEthernetAdapter.IsReady
        if cfgVal == 0U || (!isHub && candCount == 0 && !wantMsc && !wantUsbNet) {
            TeardownSlotRecursive(slotId)
            return 0U
        }

        let setCfgSetup uint64 = 0x0900UL | (uint64(cfgVal) << 16)
        if !RunEp0Control(slotId, setCfgSetup, 0U, false) {
            TeardownSlotRecursive(slotId)
            return 0U
        }

        if isHub && hubIntEp != 0U && depth < 3U {
            if ConfigureAndScanHub(
                slotId,
                outCtxOff,
                rootPort,
                routeString,
                depth,
                speed,
                ttHubSlot,
                ttPort,
                hubIntEp,
                hubIntMaxPkt
            ) {
                return slotId
            }
            TeardownSlotRecursive(slotId)
            return 0U
        }

        var addFlags uint32 = 1U
        var maxDci uint32 = 1U
        SipAbi.MemZero(DmaVirtBase + OffInputCtx, 0x800UL)
        SipAbi.MemCopy(DmaVirtBase + OffInputCtx + _ctxSize, DmaVirtBase + outCtxOff, _ctxSize)
        SipAbi.WriteU32(DmaVirtBase + OffInputCtx + _ctxSize + 0x0CUL, 0U)

        let pipeSlots = [4]int32{}
        var pCount int32 = 0
        var haveKbdPipe = false
        var haveMousePipe = false
        let tempFmt = HidPipeFormat()

        var h int32 = 0
        while h < candCount && pCount < 4 {
            let iface = candIfaces[h]
            let sub = candSubs[h]
            let proto = candProtos[h]
            tempFmt.Reset()

            let _ = RunEp0Control(slotId, 0x0A21UL | (uint64(iface) << 32), 0U, false)
            var fmtResolved = false
            if sub == 1U && (proto == 1U || proto == 2U) {
                if RunEp0Control(slotId, 0x0B21UL | (uint64(iface) << 32), 0U, false) {
                    if proto == 1U {
                        tempFmt.ConfigureBootKeyboard()
                    } else {
                        tempFmt.ConfigureBootMouse()
                    }
                    fmtResolved = true
                }
            }
            if !fmtResolved {
                let rawRepLen = if candRepLens[h] > 0U {
                    candRepLens[h]
                } else {
                    256U
                }
                let repFetchLen = if rawRepLen > 512U {
                    512U
                } else if rawRepLen < 16U {
                    16U
                } else {
                    rawRepLen
                }
                SipAbi.MemZero(DmaVirtBase + OffCtrlData, 512UL)
                let getRepSetup = 0x0000000022000681UL | (uint64(iface) << 32) | (uint64(repFetchLen) << 48)
                if RunEp0Control(slotId, getRepSetup, repFetchLen, true) {
                    fmtResolved = HidReportDescriptorParser.TryParse(DmaVirtBase + OffCtrlData, repFetchLen, tempFmt)
                }
                if !fmtResolved && (proto == 1U || proto == 2U) {
                    if proto == 1U {
                        tempFmt.ConfigureBootKeyboard()
                    } else {
                        tempFmt.ConfigureBootMouse()
                    }
                    fmtResolved = true
                }
            }

            if fmtResolved && ((tempFmt.Kind == 1U && !haveKbdPipe) || (tempFmt.Kind == 2U && !haveMousePipe)) {
                let pIdx = AllocPipeSlot()
                if pIdx >= 0 {
                    let dci = (candEps[h] * 2U) + 1U
                    let ringOff = OffPipeRingBase + (uint64(pIdx) * 0x400UL)
                    let xhciIntv = ComputeXhciInterval(speed, candIntervals[h])
                    InitPipeRing(ringOff)
                    WriteInterruptEpCtx(dci, candMaxPkts[h], ringOff, xhciIntv)
                    addFlags = addFlags | (1U << int32(dci))
                    if dci > maxDci {
                        maxDci = dci
                    }
                    CopyPipeFormat(tempFmt, _pipeFormats[pIdx])
                    _pipeKind[pIdx] = tempFmt.Kind
                    _pipeSlot[pIdx] = slotId
                    _pipeDci[pIdx] = dci
                    _pipeMaxPkt[pIdx] = candMaxPkts[h]
                    _pipeEnq[pIdx] = 0U
                    _pipeCycle[pIdx] = 1U
                    _pipeHubIdx[pIdx] = -1
                    _pipePrevButtons[pIdx] = 0U
                    ClearPipePrevKeys(pIdx)
                    pipeSlots[pCount] = pIdx
                    pCount = pCount + 1
                    if tempFmt.Kind == 1U {
                        haveKbdPipe = true
                    } else if tempFmt.Kind == 2U {
                        haveMousePipe = true
                    }
                }
            }
            h = h + 1
        }

        var bulkOutDci uint32 = 0U
        var bulkInDci uint32 = 0U
        if wantMsc {
            bulkOutDci = mscOutEp * 2U
            bulkInDci = (mscInEp * 2U) + 1U
            InitPipeRing(UsbMassStorage.OffBulkOutRing)
            InitPipeRing(UsbMassStorage.OffBulkInRing)
            WriteBulkEpCtx(bulkOutDci, false, mscOutMaxPkt, mscOutBurst, UsbMassStorage.OffBulkOutRing)
            WriteBulkEpCtx(bulkInDci, true, mscInMaxPkt, mscInBurst, UsbMassStorage.OffBulkInRing)
            addFlags = addFlags | (1U << int32(bulkOutDci)) | (1U << int32(bulkInDci))
            if bulkOutDci > maxDci {
                maxDci = bulkOutDci
            }
            if bulkInDci > maxDci {
                maxDci = bulkInDci
            }
        }

        var netOutDci uint32 = 0U
        var netInDci uint32 = 0U
        var netMac48 uint64 = 0x025254001234UL
        if wantUsbNet {
            if netDataAlt != 0U {
                let setAltSetup uint64 = 0x0B01UL | (uint64(netDataAlt) << 16) | (uint64(netDataIface) << 32)
                let _ = RunEp0Control(slotId, setAltSetup, 0U, false)
            }
            let setFilterSetup uint64 = 0x4321UL | (0x000EUL << 16) | (uint64(netCommIface) << 32)
            let _ = RunEp0Control(slotId, setFilterSetup, 0U, false)
            netMac48 = ReadUsbMacAddress(slotId, netMacIdx)
            netOutDci = netOutEp * 2U
            netInDci = (netInEp * 2U) + 1U
            InitPipeRing(UsbEthernetAdapter.OffNetOutRing)
            InitPipeRing(UsbEthernetAdapter.OffNetInRing)
            WriteBulkEpCtx(netOutDci, false, netOutMaxPkt, 0U, UsbEthernetAdapter.OffNetOutRing)
            WriteBulkEpCtx(netInDci, true, netInMaxPkt, 0U, UsbEthernetAdapter.OffNetInRing)
            addFlags = addFlags | (1U << int32(netOutDci)) | (1U << int32(netInDci))
            if netOutDci > maxDci {
                maxDci = netOutDci
            }
            if netInDci > maxDci {
                maxDci = netInDci
            }
        }

        if pCount == 0 && !wantMsc && !wantUsbNet {
            TeardownSlotRecursive(slotId)
            return 0U
        }

        SipAbi.WriteU32(DmaVirtBase + OffInputCtx + 0x04UL, addFlags)
        let sDw0 = SipAbi.ReadU32(DmaVirtBase + OffInputCtx + _ctxSize)
        SipAbi.WriteU32(DmaVirtBase + OffInputCtx + _ctxSize, (maxDci << 27) | (sDw0 & 0x07FFFFFFU))
        SipAbi.MemoryFence()

        if !RunCommand(DmaIovaBase + OffInputCtx, 0U, (slotId << 24) | (12U << 10), out outSlot, out cc) || cc != 1U {
            TeardownSlotRecursive(slotId)
            return 0U
        }

        var k int32 = 0
        while k < pCount {
            let pIdx = pipeSlots[k]
            if _pipeKind[pIdx] == 1U {
                HidInputState.EnumeratedMask = HidInputState.EnumeratedMask | 1U
                if HidInputState.KbdSlot == 0U {
                    HidInputState.KbdSlot = slotId
                }
            } else if _pipeKind[pIdx] == 2U {
                HidInputState.EnumeratedMask = HidInputState.EnumeratedMask | 2U
                if HidInputState.MouseSlot == 0U {
                    HidInputState.MouseSlot = slotId
                }
            }
            PostPipeInterruptTrb(pIdx)
            k = k + 1
        }

        if wantMsc {
            _bulkOutEnq = 0U
            _bulkOutCycle = 1U
            _bulkInEnq = 0U
            _bulkInCycle = 1U
            if UsbMassStorage.InitializeDevice(
                ControllerIndex,
                DmaVirtBase,
                DmaIovaBase,
                slotId,
                bulkOutDci,
                bulkInDci
            ) {
                HidInputState.EnumeratedMask = HidInputState.EnumeratedMask | 4U
            }
        }

        if wantUsbNet {
            _netOutEnq = 0U
            _netOutCycle = 1U
            _netInEnq = 0U
            _netInCycle = 1U
            let vidDid = (uint64(devPid) << 16) | uint64(devVid)
            if UsbEthernetAdapter.InitializeDevice(
                ControllerIndex,
                DmaVirtBase,
                DmaIovaBase,
                slotId,
                netOutDci,
                netInDci,
                netOutMaxPkt,
                netKind,
                netMac48,
                vidDid
            ) {
                HidInputState.EnumeratedMask = HidInputState.EnumeratedMask | 8U
                PostNetRxTrb(slotId, netInDci)
            }
        }

        return slotId
    }

    /// Configures a USB 2.0 or 3.x Hub slot in xHCI (Hub=1, NumPorts, TTT, status-change Interrupt IN pipe), powers downstream ports, and enumerates connected children.
    /// @param slotId Hub xHCI Slot ID.
    /// @param outCtxOff Byte offset of the hub's Output Context inside DmaVirtBase.
    /// @param rootPort Root-hub port number.
    /// @param routeString Route String to this hub.
    /// @param depth Hub nesting depth.
    /// @param speed Hub USB speed code.
    /// @param ttHubSlot Inherited High-Speed TT hub slot, or 0.
    /// @param ttPort Inherited High-Speed TT port, or 0.
    /// @param intEp Hub Status Change Interrupt IN endpoint number.
    /// @param intMaxPkt Hub Status Change Interrupt IN max packet bytes.
    /// @returns True when the hub configured and entered live status-change monitoring.
    private func ConfigureAndScanHub(
        slotId uint32,
        outCtxOff uint64,
        rootPort uint32,
        routeString uint32,
        depth uint32,
        speed uint32,
        ttHubSlot uint32,
        ttPort uint32,
        intEp uint32,
        intMaxPkt uint32
    ) bool {
        var hubIdx int32 = -1
        var i int32 = 0
        while i < MaxHubs {
            if _hubActive[i] == 0U {
                hubIdx = i
                break
            }
            i = i + 1
        }
        let pipeIdx = AllocPipeSlot()
        if hubIdx < 0 || pipeIdx < 0 {
            return false
        }

        SipAbi.MemZero(DmaVirtBase + OffCtrlData, 32UL)
        var gotDesc = false
        if speed >= 4U {
            gotDesc = RunEp0Control(slotId, 0x001000002A0006A0UL, 16U, true)
        }
        if !gotDesc {
            gotDesc = RunEp0Control(slotId, 0x00100000290006A0UL, 16U, true)
        }
        if !gotDesc {
            return false
        }

        var numPorts = uint32(SipAbi.ReadU8(DmaVirtBase + OffCtrlData + 2UL))
        if numPorts == 0U {
            return false
        }
        if numPorts > uint32(MaxHubPorts) {
            numPorts = uint32(MaxHubPorts)
        }
        let hubChars = uint32(SipAbi.ReadU16(DmaVirtBase + OffCtrlData + 3UL))
        let ttt = (hubChars >> 5) & 3U
        let pwrGoodUnits = uint64(SipAbi.ReadU8(DmaVirtBase + OffCtrlData + 5UL))
        let pwrDelayMs = if (pwrGoodUnits * 2UL) > 60UL {
            pwrGoodUnits * 2UL
        } else {
            60UL
        }

        if speed >= 4U {
            let setDepthSetup = 0x0C20UL | (uint64(depth) << 16)
            let _ = RunEp0Control(slotId, setDepthSetup, 0U, false)
        }

        let dci = (intEp * 2U) + 1U
        let ringOff = OffPipeRingBase + (uint64(pipeIdx) * 0x400UL)
        InitPipeRing(ringOff)

        SipAbi.MemZero(DmaVirtBase + OffInputCtx, 0x800UL)
        SipAbi.MemCopy(DmaVirtBase + OffInputCtx + _ctxSize, DmaVirtBase + outCtxOff, _ctxSize)
        SipAbi.WriteU32(DmaVirtBase + OffInputCtx + _ctxSize + 0x0CUL, 0U)
        SipAbi.WriteU32(DmaVirtBase + OffInputCtx + 0x04UL, 1U | (1U << int32(dci)))

        let slotCtx = DmaVirtBase + OffInputCtx + _ctxSize
        let sDw0 = SipAbi.ReadU32(slotCtx + 0x00UL)
        let sDw1 = SipAbi.ReadU32(slotCtx + 0x04UL)
        let sDw2 = SipAbi.ReadU32(slotCtx + 0x08UL)
        SipAbi.WriteU32(slotCtx + 0x00UL, (dci << 27) | (1U << 26) | (sDw0 & 0x03FFFFFFU))
        SipAbi.WriteU32(slotCtx + 0x04UL, (sDw1 & 0x00FFFFFFU) | (numPorts << 24))
        if speed == 3U {
            SipAbi.WriteU32(slotCtx + 0x08UL, (sDw2 & 0xFFFCFFFFU) | (ttt << 16))
        }
        WriteInterruptEpCtx(dci, intMaxPkt, ringOff, 8U)
        SipAbi.MemoryFence()

        var outSlot uint32 = 0U
        var cc uint32 = 0U
        if !RunCommand(DmaIovaBase + OffInputCtx, 0U, (slotId << 24) | (12U << 10), out outSlot, out cc) || cc != 1U {
            return false
        }

        _hubActive[hubIdx] = 1U
        _hubSlot[hubIdx] = slotId
        _hubRootPort[hubIdx] = rootPort
        _hubRoute[hubIdx] = routeString
        _hubDepth[hubIdx] = depth
        _hubSpeed[hubIdx] = speed
        _hubNumPorts[hubIdx] = numPorts
        _hubTtSlot[hubIdx] = ttHubSlot
        _hubTtPort[hubIdx] = ttPort
        _hubPendingScan[hubIdx] = 0U

        var p uint32 = 1U
        while p <= numPorts {
            _hubPortSlot[(hubIdx * MaxHubPorts) + int32(p - 1U)] = 0U
            let pwrSetup = 0x00080323UL | (uint64(p) << 32)
            let _ = RunEp0Control(slotId, pwrSetup, 0U, false)
            p = p + 1U
        }

        _pipeKind[pipeIdx] = 3U
        _pipeSlot[pipeIdx] = slotId
        _pipeDci[pipeIdx] = dci
        _pipeMaxPkt[pipeIdx] = intMaxPkt
        _pipeEnq[pipeIdx] = 0U
        _pipeCycle[pipeIdx] = 1U
        _pipeHubIdx[pipeIdx] = hubIdx
        PostPipeInterruptTrb(pipeIdx)

        HidInputState.EnumeratedMask = HidInputState.EnumeratedMask | 8U
        WaitTicklessMs(pwrDelayMs)
        ScanHubPorts(hubIdx)
        return true
    }

    /// Scans all downstream ports of USB Hub <paramref name="hubIdx"/> for hotplugged or unplugged devices.
    /// @param hubIdx Zero-based hub array index (0..3).
    private func ScanHubPorts(hubIdx int32) void {
        if hubIdx < 0 || hubIdx >= MaxHubs || _hubActive[hubIdx] == 0U {
            return
        }
        let hubSlotId = _hubSlot[hubIdx]
        let numPorts = _hubNumPorts[hubIdx]
        let hubSpeed = _hubSpeed[hubIdx]
        let hubDepth = _hubDepth[hubIdx]
        let hubRoute = _hubRoute[hubIdx]
        let rootPort = _hubRootPort[hubIdx]

        var hp uint32 = 1U
        while hp <= numPorts {
            SipAbi.MemZero(DmaVirtBase + OffCtrlData, 8UL)
            let getStatusSetup = 0x00040000000000A3UL | (uint64(hp) << 32)
            if !RunEp0Control(hubSlotId, getStatusSetup, 4U, true) {
                hp = hp + 1U
                continue
            }
            let pStat = uint32(SipAbi.ReadU16(DmaVirtBase + OffCtrlData + 0UL))
            let pChg = uint32(SipAbi.ReadU16(DmaVirtBase + OffCtrlData + 2UL))
            let connected = (pStat & 1U) != 0U
            let cellIdx = (hubIdx * MaxHubPorts) + int32(hp - 1U)
            let curChild = _hubPortSlot[cellIdx]

            if (pChg & 1U) != 0U {
                let _ = RunEp0Control(hubSlotId, 0x00100123UL | (uint64(hp) << 32), 0U, false)
            }
            if (pChg & 2U) != 0U {
                let _ = RunEp0Control(hubSlotId, 0x00110123UL | (uint64(hp) << 32), 0U, false)
            }
            if (pChg & 0x10U) != 0U {
                let _ = RunEp0Control(hubSlotId, 0x00140123UL | (uint64(hp) << 32), 0U, false)
            }
            if hubSpeed >= 4U && (pChg & 0x20U) != 0U {
                let _ = RunEp0Control(hubSlotId, 0x001D0123UL | (uint64(hp) << 32), 0U, false)
            }

            if !connected {
                if curChild != 0U {
                    _hubPortSlot[cellIdx] = 0U
                    TeardownSlotRecursive(curChild)
                }
            } else if curChild == 0U || (pChg & 1U) != 0U {
                if curChild != 0U {
                    _hubPortSlot[cellIdx] = 0U
                    TeardownSlotRecursive(curChild)
                }
                let _ = RunEp0Control(hubSlotId, 0x00040323UL | (uint64(hp) << 32), 0U, false)
                let resetDeadline = SipAbi.ReadTsc() + (_tscPerMs * 120UL)
                var finalStat uint32 = 0U
                while SipAbi.ReadTsc() < resetDeadline {
                    WaitTicklessMs(10UL)
                    SipAbi.MemZero(DmaVirtBase + OffCtrlData, 8UL)
                    if RunEp0Control(hubSlotId, getStatusSetup, 4U, true) {
                        finalStat = uint32(SipAbi.ReadU16(DmaVirtBase + OffCtrlData + 0UL))
                        let ch = uint32(SipAbi.ReadU16(DmaVirtBase + OffCtrlData + 2UL))
                        if (ch & 0x10U) != 0U || ((finalStat & 0x10U) == 0U && (finalStat & 2U) != 0U) {
                            let _ = RunEp0Control(hubSlotId, 0x00140123UL | (uint64(hp) << 32), 0U, false)
                            break
                        }
                    }
                }
                if (finalStat & 1U) != 0U && (finalStat & 2U) != 0U {
                    let childSpeed uint32 = if hubSpeed >= 4U {
                        4U
                    } else if (finalStat & 0x0200U) != 0U {
                        2U
                    } else if (finalStat & 0x0400U) != 0U {
                        3U
                    } else {
                        1U
                    }
                    let hop = if hp > 15U {
                        15U
                    } else {
                        hp
                    }
                    let childRoute = hubRoute | (hop << int32(hubDepth * 4U))
                    let childTtSlot = if hubSpeed == 3U && childSpeed < 3U {
                        hubSlotId
                    } else {
                        _hubTtSlot[hubIdx]
                    }
                    let childTtPort = if hubSpeed == 3U && childSpeed < 3U {
                        hp
                    } else {
                        _hubTtPort[hubIdx]
                    }
                    let childSlot = EnumerateDevice(
                        rootPort,
                        childRoute,
                        hubDepth + 1U,
                        childSpeed,
                        childTtSlot,
                        childTtPort,
                        hubIdx,
                        hp
                    )
                    _hubPortSlot[cellIdx] = childSlot
                }
            }
            hp = hp + 1U
        }
    }

    /// Recursively tears down an unplugged xHCI Slot ID, any downstream hub children, its Interrupt IN pipes, and any owned Mass Storage binding.
    /// @param slotId xHCI Slot ID to disable and reclaim.
    private func TeardownSlotRecursive(slotId uint32) void {
        if slotId == 0U || slotId > uint32(MaxSlots) {
            return
        }
        let sIdx = int32(slotId)
        if _slotActive[sIdx] == 0U {
            return
        }
        _slotActive[sIdx] = 0U

        var h int32 = 0
        while h < MaxHubs {
            if _hubActive[h] != 0U && _hubSlot[h] == slotId {
                _hubActive[h] = 0U
                _hubPendingScan[h] = 0U
                var p int32 = 0
                while p < MaxHubPorts {
                    let child = _hubPortSlot[(h * MaxHubPorts) + p]
                    if child != 0U {
                        _hubPortSlot[(h * MaxHubPorts) + p] = 0U
                        TeardownSlotRecursive(child)
                    }
                    p = p + 1
                }
            }
            h = h + 1
        }

        var pi int32 = 0
        while pi < MaxPipes {
            if _pipeKind[pi] != 0U && _pipeSlot[pi] == slotId {
                _pipeKind[pi] = 0U
                _pipeSlot[pi] = 0U
                _pipeDci[pi] = 0U
                _pipeHubIdx[pi] = -1
                _pipePrevButtons[pi] = 0U
                _pipeFormats[pi].Reset()
                ClearPipePrevKeys(pi)
            }
            pi = pi + 1
        }

        UsbMassStorage.DetachIfSlot(ControllerIndex, slotId)
        UsbEthernetAdapter.DetachIfSlot(ControllerIndex, slotId)
        DisableSlot(slotId)
    }

    /// Issues xHCI Disable Slot (TRB Type 10) for <paramref name="slotId"/> and clears its DCBAA entry.
    /// @param slotId Target xHCI Slot ID.
    private func DisableSlot(slotId uint32) void {
        var outSlot uint32 = 0U
        var cc uint32 = 0U
        let _ = RunCommand(0UL, 0U, (slotId << 24) | (10U << 10), out outSlot, out cc)
        SipAbi.WriteU64(DmaVirtBase + OffDcbaa + (uint64(slotId) * 8UL), 0UL)
        SipAbi.MemoryFence()
    }

    /// Handles one Transfer Event TRB belonging to an active Keyboard, Mouse, or Hub Status Change Interrupt IN pipe.
    /// @param slotId Event Slot ID.
    /// @param epId Event Endpoint DCI.
    /// @param compCode xHCI TRB completion code.
    /// @param status Raw 32-bit Transfer Event status word carrying residual length in bits 23:0.
    /// @returns True when a keyboard or mouse report produced a new user event.
    private func HandleInterruptTransferEvent(slotId uint32, epId uint32, compCode uint32, status uint32) bool {
        if UsbEthernetAdapter.MatchesRxEvent(ControllerIndex, slotId, epId) {
            if compCode == 1U || compCode == 13U {
                let residual = status & 0x00FFFFFFU
                let actualLen = if UsbEthernetAdapter.MaxRxTransferBytes > residual {
                    UsbEthernetAdapter.MaxRxTransferBytes - residual
                } else {
                    0U
                }
                UsbEthernetAdapter.OnRxCompleted(actualLen)
                PostNetRxTrb(slotId, epId)
            } else if compCode != 5U &&
                compCode != 19U &&
                compCode != 26U &&
                compCode != 27U &&
                slotId > 0U &&
                slotId <= uint32(MaxSlots) &&
                _slotActive[int32(slotId)] != 0U {
                _pendingNetRxRecover = true
                _pendingNetRxSlot = slotId
                _pendingNetRxEp = epId
            }
            return true
        }

        var p int32 = 0
        while p < MaxPipes {
            let kind = _pipeKind[p]
            if kind != 0U && _pipeSlot[p] == slotId && _pipeDci[p] == epId {
                var decoded = false
                if compCode == 1U || compCode == 13U {
                    let residual = status & 0x00FFFFFFU
                    let maxPkt = _pipeMaxPkt[p]
                    let actualLen = if maxPkt > residual {
                        maxPkt - residual
                    } else {
                        0U
                    }
                    let bufAddr = DmaVirtBase + OffPipeBufBase + (uint64(p) * 64UL)
                    if kind == 1U {
                        decoded = HidInputState.DecodeKeyboardReport(
                            bufAddr,
                            actualLen,
                            _pipeFormats[p],
                            _pipePrevKeyBits,
                            p * 8
                        )
                    } else if kind == 2U {
                        var pb = _pipePrevButtons[p]
                        decoded = HidInputState.DecodeMouseReport(bufAddr, actualLen, _pipeFormats[p], ref pb)
                        _pipePrevButtons[p] = pb
                    } else if kind == 3U {
                        let hIdx = _pipeHubIdx[p]
                        if hIdx >= 0 && hIdx < MaxHubs && _hubActive[hIdx] != 0U {
                            _hubPendingScan[hIdx] = 1U
                        }
                    }
                    PostPipeInterruptTrb(p)
                } else if compCode != 5U &&
                    compCode != 19U &&
                    compCode != 26U &&
                    compCode != 27U &&
                    slotId > 0U &&
                    slotId <= uint32(MaxSlots) &&
                    _slotActive[int32(slotId)] != 0U {
                    let pipeBit = 1U << p
                    _pendingPipeRecoverMask = _pendingPipeRecoverMask | pipeBit
                    if compCode == 6U {
                        _pendingPipeClearHaltMask = _pendingPipeClearHaltMask | pipeBit
                    }
                }
                return decoded
            }
            p = p + 1
        }
        return false
    }

    /// Iteratively drains deferred Bulk-IN and Interrupt IN endpoint halt recoveries without re-entering WaitForEventType recursively.
    private func DrainPendingPipeRecoveries() void {
        if _recoveringErrors {
            return
        }
        _recoveringErrors = true
        let doNet = _pendingNetRxRecover
        let netSlot = _pendingNetRxSlot
        let netEp = _pendingNetRxEp
        _pendingNetRxRecover = false
        _pendingNetRxSlot = 0U
        _pendingNetRxEp = 0U
        let pipeMask = _pendingPipeRecoverMask
        let clearMask = _pendingPipeClearHaltMask
        _pendingPipeRecoverMask = 0U
        _pendingPipeClearHaltMask = 0U

        if doNet && netSlot > 0U && netSlot <= uint32(MaxSlots) && _slotActive[int32(netSlot)] != 0U {
            RecoverHaltedBulkIn(netSlot, netEp, UsbEthernetAdapter.OffNetInRing, _netInEnq, _netInCycle)
            PostNetRxTrb(netSlot, netEp)
        }
        var p int32 = 0
        while p < MaxPipes {
            let bit = 1U << p
            if (pipeMask & bit) != 0U {
                let slotId = _pipeSlot[p]
                let epId = _pipeDci[p]
                if _pipeKind[p] != 0U && slotId > 0U && slotId <= uint32(MaxSlots) && _slotActive[int32(slotId)] != 0U {
                    RecoverHaltedPipe(slotId, epId, p, (clearMask & bit) != 0U)
                    PostPipeInterruptTrb(p)
                }
            }
            p = p + 1
        }
        _recoveringErrors = false
    }

    /// Resets a halted Interrupt IN endpoint after a USB stall, babble, or transient transaction error and synchronizes its TR Dequeue Pointer.
    /// @param slotId Target xHCI Slot ID.
    /// @param epId Target Interrupt IN endpoint DCI.
    /// @param pipeIdx Pipe slot index (0..15).
    /// @param clearFeatureHalt True to also send USB CLEAR_FEATURE(ENDPOINT_HALT) on EP0.
    private func RecoverHaltedPipe(slotId uint32, epId uint32, pipeIdx int32, clearFeatureHalt bool) void {
        let outEpAddr = DmaVirtBase + OffOutCtxBase + (uint64(slotId - 1U) * 0x800UL) + (_ctxSize * uint64(epId))
        let epState = SipAbi.ReadU32(outEpAddr) & 7U
        if epState == 2U || clearFeatureHalt {
            var outSlot uint32 = 0U
            var cc uint32 = 0U
            let _ = RunCommand(0UL, 0U, (slotId << 24) | (epId << 16) | (14U << 10), out outSlot, out cc)
            let ringOff = OffPipeRingBase + (uint64(pipeIdx) * 0x400UL)
            let deqPtr = (DmaIovaBase + ringOff + (uint64(_pipeEnq[pipeIdx]) * 16UL)) | uint64(_pipeCycle[pipeIdx])
            let _ = RunCommand(deqPtr, 0U, (slotId << 24) | (epId << 16) | (16U << 10), out outSlot, out cc)
            if clearFeatureHalt {
                let epAddr = (uint64(epId >> 1) | 0x80UL) << 32
                let _ = RunEp0Control(slotId, 0x00000102UL | epAddr, 0U, false)
            }
        }
    }

    /// Resets a halted Bulk-IN endpoint and synchronizes its TR Dequeue Pointer.
    /// @param slotId Target xHCI Slot ID.
    /// @param epId Target Bulk-IN endpoint DCI.
    /// @param ringOff Byte offset of the Bulk-IN transfer ring inside DmaVirtBase.
    /// @param enq Current software enqueue cursor.
    /// @param cyc Current software producer cycle bit.
    private func RecoverHaltedBulkIn(slotId uint32, epId uint32, ringOff uint64, enq uint32, cyc uint32) void {
        var outSlot uint32 = 0U
        var cc uint32 = 0U
        let _ = RunCommand(0UL, 0U, (slotId << 24) | (epId << 16) | (14U << 10), out outSlot, out cc)
        let deqPtr = (DmaIovaBase + ringOff + (uint64(enq) * 16UL)) | uint64(cyc)
        let _ = RunCommand(deqPtr, 0U, (slotId << 24) | (epId << 16) | (16U << 10), out outSlot, out cc)
    }

    /// Reads and parses a 12-hex-digit UTF-16LE USB String Descriptor into a packed 48-bit Ethernet MAC address.
    /// @param slotId Target xHCI Slot ID.
    /// @param strIndex USB string descriptor index from CDC Ethernet Functional Descriptor.
    /// @returns 48-bit Ethernet MAC packed in low 48 bits, or a deterministic locally administered fallback MAC.
    private func ReadUsbMacAddress(slotId uint32, strIndex uint32) uint64 {
        let fallbackMac uint64 = 0x025254001234UL
        if strIndex == 0U {
            return fallbackMac
        }
        SipAbi.MemZero(DmaVirtBase + OffCtrlData, 64UL)
        let getStrSetup uint64 = 0x0040040903000680UL | (uint64(strIndex) << 16)
        if !RunEp0Control(slotId, getStrSetup, 64U, true) {
            return fallbackMac
        }
        let bLen = uint32(SipAbi.ReadU8(DmaVirtBase + OffCtrlData + 0UL))
        let bType = uint32(SipAbi.ReadU8(DmaVirtBase + OffCtrlData + 1UL))
        if bType != 3U || bLen < 26U {
            return fallbackMac
        }
        var mac uint64 = 0UL
        var byteIdx int32 = 0
        while byteIdx < 6 {
            let hiChar = SipAbi.ReadU8(DmaVirtBase + OffCtrlData + 2UL + uint64(byteIdx * 4))
            let loChar = SipAbi.ReadU8(DmaVirtBase + OffCtrlData + 4UL + uint64(byteIdx * 4))
            let hiNib = DecodeHexNibble(hiChar)
            let loNib = DecodeHexNibble(loChar)
            if hiNib > 15U || loNib > 15U {
                return fallbackMac
            }
            let b = uint64((hiNib << 4) | loNib)
            mac = mac | (b << (byteIdx * 8))
            byteIdx = byteIdx + 1
        }
        return if mac == 0UL {
            fallbackMac
        } else {
            mac
        }
    }

    /// Decodes one ASCII hexadecimal character into its 4-bit value (0..15), or 255 on invalid input.
    /// @param ch ASCII character byte.
    /// @returns Nibble value 0..15, or 255 if not hexadecimal.
    private func DecodeHexNibble(ch uint8) uint32 {
        if ch >= 0x30U && ch <= 0x39U {
            return uint32(ch - 0x30U)
        }
        if ch >= 0x41U && ch <= 0x46U {
            return uint32(ch - 0x41U) + 10U
        }
        if ch >= 0x61U && ch <= 0x66U {
            return uint32(ch - 0x61U) + 10U
        }
        return 255U
    }

    /// Updates EP0 Maximum Packet Size for Full-Speed devices that report 16, 32, or 64 bytes in their Device Descriptor using a clean xHCI 1.2 Input EP0 Context.
    /// @param slotId Target xHCI Slot ID.
    /// @param outCtxOff Byte offset of the slot's Output Context (unused for clean Evaluate Context).
    /// @param newMaxPkt Validated EP0 max packet size.
    private func UpdateEp0MaxPacketSize(slotId uint32, outCtxOff uint64, newMaxPkt uint32) void {
        let _ = outCtxOff
        SipAbi.MemZero(DmaVirtBase + OffInputCtx, 0x800UL)
        SipAbi.WriteU32(DmaVirtBase + OffInputCtx + 0x04UL, 2U)
        let ep0Ctx = DmaVirtBase + OffInputCtx + (_ctxSize * 2UL)
        SipAbi.WriteU32(ep0Ctx + 0x00UL, 0U)
        SipAbi.WriteU32(ep0Ctx + 0x04UL, (newMaxPkt << 16) | (4U << 3) | (3U << 1))
        SipAbi.WriteU64(ep0Ctx + 0x08UL, 0UL)
        SipAbi.WriteU32(ep0Ctx + 0x10UL, 8U)
        SipAbi.MemoryFence()
        var outSlot uint32 = 0U
        var cc uint32 = 0U
        let _ = RunCommand(DmaIovaBase + OffInputCtx, 0U, (slotId << 24) | (13U << 10), out outSlot, out cc)
    }

    /// Converts a USB Endpoint Descriptor bInterval field and device speed into a spec-compliant xHCI 1.2 Interval exponent (2..10).
    /// @param speed xHCI device speed code (1=FS, 2=LS, 3=HS, 4=SS, 5=SS+).
    /// @param rawInterval Raw bInterval byte from the USB Endpoint Descriptor.
    /// @returns Clamped xHCI Interval exponent.
    private func ComputeXhciInterval(speed uint32, rawInterval uint32) uint32 {
        if speed >= 3U {
            let exp = if rawInterval == 0U {
                6U
            } else {
                rawInterval - 1U
            }
            if exp < 2U {
                return 2U
            }
            if exp > 10U {
                return 10U
            }
            return exp
        }
        let frames = if rawInterval == 0U {
            8U
        } else if rawInterval > 128U {
            128U
        } else {
            rawInterval
        }
        let uframes = frames * 8U
        var exp uint32 = 3U
        while exp < 10U && (1U << int32(exp + 1U)) <= uframes {
            exp = exp + 1U
        }
        return exp
    }

    /// Copies all parsed HID bit-layout fields from <paramref name="src"/> into <paramref name="dst"/>.
    /// @param src Source format object.
    /// @param dst Destination per-pipe format object.
    private func CopyPipeFormat(src HidPipeFormat, dst HidPipeFormat) void {
        dst.Kind = src.Kind
        dst.ReportId = src.ReportId
        dst.HasModBits = src.HasModBits
        dst.ModBitOffset = src.ModBitOffset
        dst.ArrayBitOffset = src.ArrayBitOffset
        dst.ArrayCount = src.ArrayCount
        dst.BitmapBitOffset = src.BitmapBitOffset
        dst.BitmapBitCount = src.BitmapBitCount
        dst.BitmapUsageMin = src.BitmapUsageMin
        dst.ButtonBitOffset = src.ButtonBitOffset
        dst.ButtonBitCount = src.ButtonBitCount
        dst.XBitOffset = src.XBitOffset
        dst.XBitSize = src.XBitSize
        dst.YBitOffset = src.YBitOffset
        dst.YBitSize = src.YBitSize
    }

    /// Allocates a free Interrupt IN pipe index (0..15), or returns -1 when full.
    /// @returns Free pipe index or -1.
    private func AllocPipeSlot() int32 {
        var i int32 = 0
        while i < MaxPipes {
            if _pipeKind[i] == 0U {
                return i
            }
            i = i + 1
        }
        return -1
    }

    /// Zeroes the 256-bit keyboard usage history slice for pipe <paramref name="pipeIdx"/>.
    /// @param pipeIdx Pipe slot index (0..15).
    private func ClearPipePrevKeys(pipeIdx int32) void {
        let baseIdx = pipeIdx * 8
        var k int32 = 0
        while k < 8 {
            _pipePrevKeyBits[baseIdx + k] = 0U
            k = k + 1
        }
    }

    /// Zeroes a 64-TRB Transfer Ring and initializes its trailing Link TRB.
    /// @param ringOff Byte offset inside DmaVirtBase.
    private func InitPipeRing(ringOff uint64) void {
        SipAbi.MemZero(DmaVirtBase + ringOff, 0x400UL)
        let linkAddr = DmaVirtBase + ringOff + (uint64(PipeRingCount - 1U) * 16UL)
        SipAbi.WriteU64(linkAddr + 0x00UL, DmaIovaBase + ringOff)
        SipAbi.WriteU32(linkAddr + 0x08UL, 0U)
        SipAbi.WriteU32(linkAddr + 0x0CUL, (6U << 10) | 2U)
    }

    /// Writes an xHCI Interrupt IN Endpoint Context into OffInputCtx for <paramref name="dci"/>.
    /// @param dci Target endpoint Device Context Index.
    /// @param maxPkt Maximum packet size in bytes.
    /// @param ringOff Byte offset of the transfer ring inside DmaVirtBase.
    /// @param interval xHCI exponent interval (6 = 8 ms, 8 = 32 ms).
    private func WriteInterruptEpCtx(dci uint32, maxPkt uint32, ringOff uint64, interval uint32) void {
        let epCtx = DmaVirtBase + OffInputCtx + (_ctxSize * uint64(dci + 1U))
        SipAbi.WriteU32(epCtx + 0x00UL, interval << 16)
        SipAbi.WriteU32(epCtx + 0x04UL, (maxPkt << 16) | (7U << 3) | (3U << 1))
        SipAbi.WriteU64(epCtx + 0x08UL, (DmaIovaBase + ringOff) | 1UL)
        SipAbi.WriteU32(epCtx + 0x10UL, (maxPkt << 16) | maxPkt)
    }

    /// Writes an xHCI Bulk-OUT or Bulk-IN Endpoint Context into OffInputCtx for <paramref name="dci"/>.
    /// @param dci Target endpoint Device Context Index.
    /// @param isIn True for Bulk-IN (EPType 6), false for Bulk-OUT (EPType 2).
    /// @param maxPkt Maximum packet size in bytes.
    /// @param maxBurst SuperSpeed maximum burst size (0..15) from the Endpoint Companion Descriptor.
    /// @param ringOff Byte offset of the transfer ring inside DmaVirtBase.
    private func WriteBulkEpCtx(dci uint32, isIn bool, maxPkt uint32, maxBurst uint32, ringOff uint64) void {
        let epCtx = DmaVirtBase + OffInputCtx + (_ctxSize * uint64(dci + 1U))
        let epType uint32 = if isIn {
            6U
        } else {
            2U
        }
        SipAbi.WriteU32(epCtx + 0x00UL, 0U)
        SipAbi.WriteU32(epCtx + 0x04UL, (maxPkt << 16) | ((maxBurst & 0xFU) << 8) | (epType << 3) | (3U << 1))
        SipAbi.WriteU64(epCtx + 0x08UL, (DmaIovaBase + ringOff) | 1UL)
        SipAbi.WriteU32(epCtx + 0x10UL, 4096U)
    }

    /// Queues one Normal TRB on Interrupt IN pipe <paramref name="pipeIdx"/> and rings its endpoint doorbell.
    /// @param pipeIdx Pipe slot index (0..15).
    private func PostPipeInterruptTrb(pipeIdx int32) void {
        let slotId = _pipeSlot[pipeIdx]
        let dci = _pipeDci[pipeIdx]
        if _pipeKind[pipeIdx] == 0U || slotId == 0U || dci == 0U {
            return
        }
        let ringOff = OffPipeRingBase + (uint64(pipeIdx) * 0x400UL)
        let bufOff = OffPipeBufBase + (uint64(pipeIdx) * 64UL)
        SipAbi.MemZero(DmaVirtBase + bufOff, 64UL)
        let enq = _pipeEnq[pipeIdx]
        let cyc = _pipeCycle[pipeIdx]
        let addr = DmaVirtBase + ringOff + (uint64(enq) * 16UL)
        SipAbi.WriteU64(addr + 0x00UL, DmaIovaBase + bufOff)
        SipAbi.WriteU32(addr + 0x08UL, _pipeMaxPkt[pipeIdx])
        SipAbi.MemoryFence()
        SipAbi.WriteU32(addr + 0x0CUL, (1U << 10) | (1U << 5) | (1U << 2) | cyc)

        let nextEnq = enq + 1U
        if nextEnq >= (PipeRingCount - 1U) {
            let linkAddr = DmaVirtBase + ringOff + (uint64(PipeRingCount - 1U) * 16UL)
            SipAbi.WriteU32(linkAddr + 0x0CUL, (6U << 10) | 2U | cyc)
            _pipeEnq[pipeIdx] = 0U
            _pipeCycle[pipeIdx] = cyc ^ 1U
        } else {
            _pipeEnq[pipeIdx] = nextEnq
        }
        SipAbi.MemoryFence()
        SipAbi.WriteU32(_dbBase + (uint64(slotId) * 4UL), dci)
        SipAbi.MemoryFence()
    }

    /// Walks the xHCI Extended Capabilities list in BAR 0 and performs the USBLEGSUP OS ownership semaphore handoff and SMI disable.
    /// @param hcc1 Value of the xHCI HCCPARAMS1 capability register.
    /// @param bar0Bytes Mapped byte length of PCIe BAR 0.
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

    /// Submits one Command TRB on the xHCI Command Ring and awaits its Command Completion Event (Type 33).
    /// @param param 64-bit TRB parameter field.
    /// @param status 32-bit TRB status field.
    /// @param ctrlNoCycle 32-bit TRB control field with cycle bit 0 clear.
    /// @param outSlotId Receives the Slot ID reported by the completion event.
    /// @param outCompCode Receives the xHCI completion code.
    /// @returns True when a Command Completion Event arrived.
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

        return WaitForEventType(33U, 0U, 0U, out outSlotId, out outCompCode)
    }

    /// Executes one USB Control transfer on Endpoint 0 of <paramref name="slotId"/>, recovering EP0 automatically if a device returns Stall Error (6).
    /// @param slotId Target xHCI device Slot ID.
    /// @param setupPacket8 Packed 8-byte USB Setup packet.
    /// @param dataLen Byte length of optional Data Stage, or 0.
    /// @param isDataIn True when the Data Stage is device-to-host.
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
        let ok = WaitForEventType(32U, slotId, 1U, out evtSlot, out cc)
        if ok && (cc == 1U || cc == 13U) {
            return true
        }
        if ok && cc == 6U {
            RecoverHaltedEp0(slotId)
        }
        return false
    }

    /// Resets a halted EP0 endpoint after a USB STALL and advances its TR Dequeue Pointer to the current software enqueue position.
    /// @param slotId Target xHCI Slot ID.
    private func RecoverHaltedEp0(slotId uint32) void {
        var outSlot uint32 = 0U
        var cc uint32 = 0U
        let _ = RunCommand(0UL, 0U, (slotId << 24) | (1U << 16) | (14U << 10), out outSlot, out cc)
        let idx = int32(slotId)
        let ringOff = OffEp0RingBase + (uint64(slotId - 1U) * 0x400UL)
        let deqPtr = (DmaIovaBase + ringOff + (uint64(_ep0Enq[idx]) * 16UL)) | uint64(_ep0Cycle[idx])
        let _ = RunCommand(deqPtr, 0U, (slotId << 24) | (1U << 16) | (16U << 10), out outSlot, out cc)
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

    /// Waits on the controller's MSI-X IRQ event until a matching Event TRB arrives while preserving any asynchronous port-change or HID/hub events encountered along the way.
    /// @param targetType Expected Event TRB type (33=Command Completion, 32=Transfer Event).
    /// @param filterSlot Required Slot ID when non-zero.
    /// @param filterEpId Required Endpoint DCI when non-zero.
    /// @param outSlotId Receives the matching Event TRB Slot ID.
    /// @param outCompCode Receives the matching Event TRB Completion Code.
    /// @returns True when the matching event arrived within the bounded wait budget.
    private func WaitForEventType(
        targetType uint32,
        filterSlot uint32,
        filterEpId uint32,
        out outSlotId uint32,
        out outCompCode uint32
    ) bool {
        outSlotId = 0U
        outCompCode = 0U
        let ir0 = _rtBase + 0x20UL
        let stepTimeout = _tscPerMs * 20UL
        var attempts uint32 = 0U
        while attempts < 20U {
            SipAbi.WriteU32(_opBase + 0x04UL, 0x18U)
            SipAbi.WriteU32(ir0 + 0x00UL, 3U)
            SipAbi.MemoryFence()
            var drained uint32 = 0U
            while drained < EvtRingCount {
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
                drained = drained + 1U

                if trbType == targetType &&
                    (filterSlot == 0U || slotId == filterSlot) &&
                    (filterEpId == 0U || epId == filterEpId) {
                    WriteMmioU64(ir0 + 0x18UL, (DmaIovaBase + OffEvtRing + (uint64(_evtDequeue) * 16UL)) | 8UL)
                    SipAbi.MemoryFence()
                    outSlotId = slotId
                    outCompCode = compCode
                    return true
                }
                if trbType == 34U {
                    _pendingRootScan = true
                } else if trbType == 32U {
                    let _ = HandleInterruptTransferEvent(slotId, epId, compCode, status)
                }
            }
            if drained > 0U {
                WriteMmioU64(ir0 + 0x18UL, (DmaIovaBase + OffEvtRing + (uint64(_evtDequeue) * 16UL)) | 8UL)
                SipAbi.MemoryFence()
            }
            var waitIdx uint64 = 0UL
            let wSt = SipAbi.WaitSetWait(0UL, IrqHandle, 1UL, SipAbi.WaitAny, stepTimeout, out waitIdx)
            if wSt == 0L {
                HidInputState.IrqCount = HidInputState.IrqCount + 1UL
            } else if wSt != -9L {
                return false
            }
            attempts = attempts + 1U
        }
        return false
    }

    /// Drains any queued events currently present in the Event Ring without blocking, preserving port-change notifications.
    private func DrainNonBlockingEvents() void {
        let _ = DrainEventRingAndRearm()
        DrainPendingPipeRecoveries()
    }

    /// Advances the Event Ring dequeue pointer by one slot, wrapping at EvtRingCount and toggling the consumer cycle bit.
    private func AdvanceEventDequeue() void {
        _evtDequeue = _evtDequeue + 1U
        if _evtDequeue >= EvtRingCount {
            _evtDequeue = 0U
            _evtCycle = _evtCycle ^ 1U
        }
    }

    /// Writes a 64-bit xHCI MMIO register atomically when AC64 is supported, or as ordered low and high 32-bit writes otherwise.
    /// @param addr Mapped MMIO virtual register address.
    /// @param value 64-bit register value to store.
    private func WriteMmioU64(addr uint64, value uint64) void {
        if _ac64 {
            SipAbi.WriteU64(addr, value)
        } else {
            SipAbi.WriteU32(addr, uint32(value & 0xFFFFFFFFUL))
            SipAbi.WriteU32(addr + 4UL, uint32(value >> 32))
        }
    }
}
