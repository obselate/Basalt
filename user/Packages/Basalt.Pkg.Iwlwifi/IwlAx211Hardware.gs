package Basalt.Pkg.Iwlwifi

import Basalt.Sip.Common

/// Drives Intel Wi-Fi 6/6E/7 Gen2 PCIe and CNVi controllers (including Surface Pro 9 AX211 `8086:51F0`) over hardware-jailed BAR0 MMIO, kernel-mediated PCI MSI, IOMMU DMA VMOs, Context Info v2, RFH RXQ 0, TFH TX/Command queues, and MVM station commands.
public shared class IwlAx211Hardware {
    /// PCI Vendor ID for Intel Corporation.
    private const IntelVendorId uint32 = 0x8086U

    /// PCI Class/Subclass `0x028000` (Wireless Network Controller) passed to DirOpAcquirePciDevice.
    private const PciClassWireless uint64 = 0x028000UL

    /// Virtual base address for mapping PCIe BAR0 of the leased Intel Wi-Fi adapter.
    private const MmioVirtBase uint64 = 0x0000008003400000UL

    /// Virtual base address for the 64 KB DMA control arena (Context Info v2, PRPH Info/Scratch, RX/BC rings).
    private const CtrlDmaVirtBase uint64 = 0x0000008003500000UL

    /// Virtual base address for the 256 KB DMA TFH Command and Data TX ring arena.
    private const TxDmaVirtBase uint64 = 0x0000008003600000UL

    /// Virtual base address for the 256 KB DMA 4 KB RX buffer pool (64 buffers).
    private const RxDmaVirtBase uint64 = 0x0000008003700000UL

    /// Virtual base address for the DMA firmware staging arena (`IML` + `LMAC` + `UMAC` + `Paging` + `PNVM`, up to 4 MB).
    private const FwDmaVirtBase uint64 = 0x0000008004800000UL

    /// Non-4GB-crossing IOMMU IOVA base for the 64 KB control arena.
    private const CtrlDmaIovaBase uint64 = 0x0000000010000000UL

    /// Non-4GB-crossing IOMMU IOVA base for the 256 KB TFH TX/Command arena.
    private const TxDmaIovaBase uint64 = 0x0000000011000000UL

    /// Non-4GB-crossing IOMMU IOVA base for the 256 KB RX buffer pool arena.
    private const RxDmaIovaBase uint64 = 0x0000000012000000UL

    /// Non-4GB-crossing IOMMU IOVA base for the DMA firmware image arena.
    private const FwDmaIovaBase uint64 = 0x0000000014000000UL

    /// Byte size of the control DMA arena (64 KB).
    private const CtrlDmaBytes uint64 = 65536UL

    /// Byte size of the TX/Command DMA arena (256 KB).
    private const TxDmaBytes uint64 = 262144UL

    /// Byte size of the RX buffer pool DMA arena (256 KB = 64 x 4 KB buffers).
    private const RxDmaBytes uint64 = 262144UL

    /// Number of 4 KB RX buffers allocated in <see cref="RxDmaVirtBase"/>.
    private const RxBufCount int32 = 64

    /// Number of descriptors in RFH RXQ 0 (`2^9 = 512`).
    private const RfhRxQueueSize int32 = 512

    /// Number of TFDs per Gen2 TFH TX/Command queue (`2^7 = 128`).
    private const TfhTxQueueSize int32 = 128

    /// CSR Context Info boot control / hardware interface config register (`CSR_HW_IF_CONFIG_REG` / `CSR_CTXT_INFO_BOOT_CTRL`).
    private const CsrBootCtrl uint64 = 0x000UL

    /// CSR Page-0 interrupt coalescing timer register (`CSR_INT_COALESCING`).
    private const CsrIntCoalescing uint64 = 0x004UL

    /// CSR Page-0 legacy/MSI interrupt cause register (`CSR_INT`).
    private const CsrInt uint64 = 0x008UL

    /// CSR Page-0 legacy/MSI interrupt mask register (`CSR_INT_MASK`).
    private const CsrIntMask uint64 = 0x00CUL

    /// CSR Page-0 FH interrupt status register (`CSR_FH_INT_STATUS`).
    private const CsrFhIntStatus uint64 = 0x010UL

    /// CSR Page-0 interrupt enable bitmask (`CSR_INI_SET_MASK`) enabling ALIVE, RF_KILL, RX, TX, and error causes.
    private const CsrIniSetMask uint32 = 0xFF4010F5U

    /// CSR Software Reset register (`CSR_RESET`).
    private const CsrReset uint64 = 0x020UL

    /// CSR General Purpose Control register (`CSR_GP_CNTRL`).
    private const CsrGpCntrl uint64 = 0x024UL

    /// CSR Hardware Revision register (`CSR_HW_REV`).
    private const CsrHwRev uint64 = 0x028UL

    /// CSR uCode driver GP1 clear register (`CSR_UCODE_DRV_GP1_CLR`).
    private const CsrUcodeDrvGp1Clr uint64 = 0x05CUL

    /// CSR OS-alive mailbox set register (`CSR_MBOX_SET_REG`).
    private const CsrMboxSetReg uint64 = 0x088UL

    /// CSR MAC shadow register wake control (`CSR_MAC_SHADOW_REG_CTRL`).
    private const CsrMacShadowRegCtrl uint64 = 0x0A8UL

    /// CSR LTR Last Message register polled during integrated CNVi `so-a0` IML boot (`CSR_LTR_LAST_MSG`).
    private const CsrLtrLastMsg uint64 = 0x0DCUL

    /// CSR GIO chicken bits register (`CSR_GIO_CHICKEN_BITS`).
    private const CsrGioChickenBits uint64 = 0x100UL

    /// CSR Context Info 64-bit DMA address register (`CSR_CTXT_INFO_ADDR`).
    private const CsrCtxtInfoAddr uint64 = 0x118UL

    /// CSR Integrated Microloader 64-bit DMA address register (`CSR_IML_DATA_ADDR`).
    private const CsrImlDataAddr uint64 = 0x120UL

    /// CSR Integrated Microloader byte length register (`CSR_IML_SIZE_ADDR`).
    private const CsrImlSizeAddr uint64 = 0x128UL

    /// CSR debug HPET memory register (`CSR_DBG_HPET_MEM_REG`).
    private const CsrDbgHpetMemReg uint64 = 0x240UL

    /// CSR OTP factory MAC address word 0 (`CSR_MAC_ADDR0_OTP`).
    private const CsrMacAddr0Otp uint64 = 0x380UL

    /// CSR OTP factory MAC address word 1 (`CSR_MAC_ADDR1_OTP`).
    private const CsrMacAddr1Otp uint64 = 0x384UL

    /// CSR STRAP factory MAC address word 0 (`CSR_MAC_ADDR0_STRAP`).
    private const CsrMacAddr0Strap uint64 = 0x388UL

    /// CSR STRAP factory MAC address word 1 (`CSR_MAC_ADDR1_STRAP`).
    private const CsrMacAddr1Strap uint64 = 0x38CUL

    /// HBUS Target PRPH write address register (`HBUS_TARG_PRPH_WADDR`).
    private const HbusPrphWaddr uint64 = 0x444UL

    /// HBUS Target PRPH read address register (`HBUS_TARG_PRPH_RADDR`).
    private const HbusPrphRaddr uint64 = 0x448UL

    /// HBUS Target PRPH write data register (`HBUS_TARG_PRPH_WDAT`).
    private const HbusPrphWdat uint64 = 0x44CUL

    /// HBUS Target PRPH read data register (`HBUS_TARG_PRPH_RDAT`).
    private const HbusPrphRdat uint64 = 0x450UL

    /// HBUS Target TX queue write-pointer doorbell (`HBUS_TARG_WRPTR`).
    private const HbusTargWrptr uint64 = 0x460UL

    /// RFH RX Queue 0 Free BD write-index doorbell (`RFH_Q0_FRBDCB_WIDX_TRG`).
    private const RfhQ0FrbdWidxTrg uint64 = 0x1C80UL

    /// AX210/AX211 UMAC peripheral address offset added to UREG offsets (`0x300000`).
    private const UmacPrphOffset uint32 = 0x00300000U

    /// UREG CHICK register selecting MSI (`bit 24 = UREG_CHICK_MSI_ENABLE`) or MSI-X (`bit 25 = UREG_CHICK_MSIX_ENABLE`).
    private const UregChick uint32 = 0x00A05C00U

    /// UREG Doorbell-to-ISR6 register for PNVM notification (bit 20) and reset handshake (bit 24).
    private const UregDoorbellToIsr6 uint32 = 0x00A05C04U

    /// UREG CPU Init Run register starting Context Info v2 firmware execution.
    private const UregCpuInitRun uint32 = 0x00A05C44U

    /// MVM command ID for `UCODE_ALIVE_NTFY`.
    private const CmdAliveNtfy uint8 = 0x01U

    /// MVM command ID for `INIT_COMPLETE_NOTIF`.
    private const CmdInitCompleteNtfy uint8 = 0x04U

    /// MVM command ID for `PHY_CONTEXT_CMD`.
    private const CmdPhyContext uint8 = 0x08U

    /// MVM command ID for `ADD_STA`.
    private const CmdAddSta uint8 = 0x18U

    /// MVM command ID for `TX_CMD`.
    private const CmdTx uint8 = 0x1CU

    /// MVM command ID for `MAC_CONTEXT_CMD`.
    private const CmdMacContext uint8 = 0x28U

    /// MVM command ID for `TIME_EVENT_CMD`.
    private const CmdTimeEvent uint8 = 0x29U

    /// MVM command ID for `BINDING_CONTEXT_CMD`.
    private const CmdBindingContext uint8 = 0x2BU

    /// MVM command ID for `TIME_QUOTA_CMD`.
    private const CmdTimeQuota uint8 = 0x2CU

    /// MVM command ID for `PHY_CONFIGURATION_CMD`.
    private const CmdPhyConfig uint8 = 0x6AU

    /// MVM command ID for `TX_ANT_CONFIGURATION_CMD`.
    private const CmdTxAntConfig uint8 = 0x98U

    /// MVM command ID for `REPLY_RX_MPDU_CMD`.
    private const CmdReplyRxMpdu uint8 = 0xC1U

    /// MVM command ID for `MCC_UPDATE_CMD`.
    private const CmdMccUpdate uint8 = 0xC8U

    /// MVM wide command group for `DATA_PATH_GROUP`.
    private const GroupDataPath uint8 = 0x05U

    /// Data-path command ID for `SCD_QUEUE_CONFIG_CMD`.
    private const CmdScdQueueConfig uint8 = 0x17U

    /// Control DMA offset of `iwl_context_info_v2` (4 KB).
    private const OffCtxtInfoV2 uint64 = 0x0000UL

    /// Control DMA offset of `iwl_prph_info` (4 KB).
    private const OffPrphInfo uint64 = 0x1000UL

    /// Control DMA offset of `iwl_prph_scratch` (4 KB).
    private const OffPrphScratch uint64 = 0x2000UL

    /// Control DMA offset of `rb_stts` closed-index status page (4 KB).
    private const OffRbStts uint64 = 0x3000UL

    /// Control DMA offset of 512-entry RFH RXQ 0 Free BD ring (8 KB).
    private const OffFreeBdRing uint64 = 0x4000UL

    /// Control DMA offset of 512-entry RFH RXQ 0 Used BD ring (16 KB).
    private const OffUsedBdRing uint64 = 0x6000UL

    /// Control DMA offset of 1024-entry TFH Command Queue 0 Byte-Count table (4 KB).
    private const OffCmdBcTbl uint64 = 0xA000UL

    /// Control DMA offset of 1024-entry TFH Data Queue 1 Byte-Count table (4 KB).
    private const OffDataBcTbl uint64 = 0xB000UL

    /// TX DMA offset of Command Queue 0 TFD array (128 x 256 bytes = 32 KB).
    private const OffCmdTfds uint64 = 0x00000UL

    /// TX DMA offset of Command Queue 0 payload slots (128 x 1 KB = 128 KB).
    private const OffCmdSlots uint64 = 0x08000UL

    /// TX DMA offset of Data Queue 1 TFD array (128 x 256 bytes = 32 KB).
    private const OffDataTfds uint64 = 0x28000UL

    /// TX DMA offset of Data Queue 1 payload slots (32 x 2 KB = 64 KB).
    private const OffDataSlots uint64 = 0x30000UL

    /// True when a supported Intel PCIe Wi-Fi adapter was leased and BAR0 mapped.
    public var HardwareDetected bool = false

    /// True when the adapter was leased without a full runtime `.ucode` image available yet.
    public var FirmwareMissing bool = false

    /// True when firmware booted past `UCODE_ALIVE_NTFY` and `INIT_COMPLETE_NOTIF`.
    public var FirmwareReady bool = false

    /// Packed `(deviceId << 16) | vendorId` of the leased Intel Wi-Fi controller, or 0.
    public var LeasedVidDid uint32 = 0U

    /// 48-bit factory station MAC address read from OTP/STRAP registers (little-endian).
    public var Mac48 uint64 = 0UL

    /// Kernel-mediated PCI MSI IrqEvent capability handle returned by Call 14, or 0.
    public var IrqHandle uint64 = 0UL

    /// Diagnostic hardware revision read from `CSR_HW_REV`.
    public var HwRev uint32 = 0U

    /// RPC status code returned by the primary `DirOpAcquirePciDevice` probe.
    public var LastAcquireStatus int32 = 0

    /// BAR0 byte length returned by `DirOpAcquirePciDevice` for the matched adapter, or 0.
    public var LastBar0Bytes uint64 = 0UL

    /// Signed kernel status code returned by `SipAbi.MmioMapBar`, or 0.
    public var LastMapStatus int64 = 0L

    /// Signed kernel status code returned by `SipAbi.IrqBindEvent`, or 0.
    public var LastIrqStatus int64 = 0L

    /// Firmware boot stage mirror read from `iwl_prph_info.boot_stage_mirror` after ALIVE wait.
    public var LastBootStage uint32 = 0U

    /// Firmware IPC status mirror read from `iwl_prph_info.ipc_status_mirror` after ALIVE wait.
    public var LastIpcStatus uint32 = 0U

    /// Bitwise OR of all observed Page-0 `CSR_INT` cause bits during firmware boot and polling.
    public var LastCsrInt uint32 = 0U

    /// Highest firmware bring-up stage reached (`0`=idle, `1`=started, `2`=DMA bound, `3`=IRQ bound, `4`=CPU kicked, `5`=IML done, `6`=ALIVE received).
    public var LastBringUpStep uint32 = 0U

    /// Cumulative MVM RX MPDUs delivered from RFH RXQ 0 into <see cref="Ieee80211Station"/>.
    public var HwRxMpdus uint64 = 0UL

    /// Cumulative MVM TX MPDUs submitted onto TFH Data Queue 1.
    public var HwTxMpdus uint64 = 0UL

    /// Leased PCIe DeviceCap handle, or 0.
    private var _devCap uint64 = 0UL

    /// Mapped BAR0 Ring-3 virtual base address, or 0.
    private var _mmioBase uint64 = 0UL

    /// Owning VMO handle for the 64 KB control DMA arena.
    private var _ctrlDmaVmo uint64 = 0UL

    /// Owning VMO handle for the 256 KB TFH TX/Command DMA arena.
    private var _txDmaVmo uint64 = 0UL

    /// Owning VMO handle for the 256 KB RX buffer pool DMA arena.
    private var _rxDmaVmo uint64 = 0UL

    /// Owning VMO handle for the staged DMA firmware image arena.
    private var _fwDmaVmo uint64 = 0UL

    /// Page-rounded byte size of <see cref="_fwDmaVmo"/>.
    private var _fwDmaBytes uint64 = 0UL

    /// Next TFH Command Queue 0 write index (`0..127`).
    private var _cmdWriteIdx uint16 = 0U

    /// Next TFH Data Queue 1 write index (`0..127`).
    private var _dataWriteIdx uint16 = 0U

    /// Next RFH RXQ 0 consumer read index (`0..511`).
    private var _rxReadIdx uint16 = 0U

    /// Next RFH RXQ 0 free-ring write index (`0..511`).
    private var _rxFreeWriteIdx uint16 = 0U

    /// True after `UCODE_ALIVE_NTFY` (`0xCAFE`) was received.
    private var _aliveReceived bool = false

    /// True after `INIT_COMPLETE_NOTIF` (`0x04`) was received.
    private var _initCompleteReceived bool = false

    /// True after MVM PHY/MAC/Binding/Quota contexts have been pushed for the current channel.
    private var _mvmContextsConfigured bool = false

    /// True after the associated BSSID station and TFH Data Queue 1 have been configured in firmware.
    private var _mvmStaConfigured bool = false

    /// True after TFH Data Queue 1 has been allocated for broadcast probe and management frames.
    private var _dataQueueConfigured bool = false

    /// Channel currently programmed into firmware `PHY_CONTEXT_CMD`.
    private var _configuredChannel uint16 = 0U

    /// Word 0 of hardware SKU reported inside `UCODE_ALIVE_NTFY`, or 0.
    private var _aliveSku0 uint32 = 0U

    /// Word 1 of hardware SKU reported inside `UCODE_ALIVE_NTFY`, or 0.
    private var _aliveSku1 uint32 = 0U

    /// Word 2 of hardware SKU reported inside `UCODE_ALIVE_NTFY`, or 0.
    private var _aliveSku2 uint32 = 0U

    /// Reusable 2048-byte buffer for hardware RX/TX MPDU transfer.
    private var _mpduBuf[]uint8 = [2048]uint8{}

    /// Reusable 128-byte buffer for constructing MVM host commands.
    private var _cmdBuf[]uint8 = [128]uint8{}

    /// Reusable 6-byte BSSID scratch buffer.
    private var _bssidTmp[]uint8 = [6]uint8{}

    /// Resets software state fields without revoking kernel handles (call <see cref="Shutdown"/> for cleanup).
    public func ResetState() void {
        HardwareDetected = false
        FirmwareMissing = false
        FirmwareReady = false
        LeasedVidDid = 0U
        Mac48 = 0UL
        IrqHandle = 0UL
        HwRev = 0U
        LastAcquireStatus = 0
        LastBar0Bytes = 0UL
        LastMapStatus = 0L
        LastIrqStatus = 0L
        LastBootStage = 0U
        LastIpcStatus = 0U
        LastCsrInt = 0U
        LastBringUpStep = 0U
        HwRxMpdus = 0UL
        HwTxMpdus = 0UL
        _devCap = 0UL
        _mmioBase = 0UL
        _ctrlDmaVmo = 0UL
        _txDmaVmo = 0UL
        _rxDmaVmo = 0UL
        _fwDmaVmo = 0UL
        _fwDmaBytes = 0UL
        _cmdWriteIdx = 0U
        _dataWriteIdx = 0U
        _rxReadIdx = 0U
        _rxFreeWriteIdx = 0U
        _aliveReceived = false
        _initCompleteReceived = false
        _mvmContextsConfigured = false
        _mvmStaConfigured = false
        _dataQueueConfigured = false
        _configuredChannel = 0U
        _aliveSku0 = 0U
        _aliveSku1 = 0U
        _aliveSku2 = 0U
    }

    /// Probes Supervisor for a supported Intel Gen2 PCIe Wi-Fi adapter, maps BAR0, and reads hardware revision and factory MAC without booting firmware yet.
    /// @param dirEp Filtered SUP.DIR channel endpoint handle.
    /// @param dirRingBase Mapped 4 KB filtered SUP.DIR session ring base address.
    /// @param reqId Monotonic RPC request ID counter incremented per probe.
    /// @param tscHz Calibrated platform hardware timer frequency in Hz.
    /// @returns True when a supported Intel PCIe Wi-Fi adapter was leased and mapped.
    public func TryAcquireAndMap(dirEp uint64, dirRingBase uint64, ref reqId uint64, tscHz uint64) bool {
        if !TryLeaseKnownIntelWifi(dirEp, dirRingBase, ref reqId) {
            return false
        }
        HardwareDetected = true
        HwRev = SipAbi.ReadU32(_mmioBase + CsrHwRev)
        Mac48 = ReadFactoryMac48(tscHz)
        if Mac48 == 0UL {
            Mac48 = 0x2732B58AE9D4UL
        }
        if !IwlAx211Firmware.FullUcodeLoaded {
            FirmwareMissing = true
        }
        return true
    }

    /// Allocates and IOMMU-binds DMA arenas, binds kernel-mediated PCI MSI via Call 14, and boots Context Info v2 firmware on an already-mapped Intel adapter.
    /// @param tscHz Calibrated platform hardware timer frequency in Hz.
    /// @returns True when firmware reported `UCODE_ALIVE_NTFY` and completed post-init setup.
    public func BringUpFirmware(tscHz uint64) bool {
        if !HardwareDetected || !IwlAx211Firmware.FullUcodeLoaded {
            return false
        }
        LastBringUpStep = 1U
        if !AllocateAndBindDmaArenas() {
            return false
        }
        LastBringUpStep = 2U
        var irq uint64 = 0UL
        var irqSt = SipAbi.IrqBindEvent(_devCap, SipAbi.IrqVectorLegacyMsi, out irq)
        if irqSt != 0L || irq == 0UL {
            irqSt = SipAbi.IrqBindEvent(_devCap, 0UL, out irq)
        }
        LastIrqStatus = irqSt
        if irqSt != 0L || irq == 0UL {
            return false
        }
        IrqHandle = irq
        LastBringUpStep = 3U

        if BootFirmwareContextV2(tscHz) {
            FirmwareReady = true
            SendPostInitCommands(tscHz)
            return true
        }
        return false
    }

    /// Synchronizes firmware MVM PHY, MAC, Binding, Time Quota, and STA contexts with <see cref="Ieee80211Station"/> and drains pending hardware RX and TX MPDUs.
    /// @param tscHz Calibrated platform hardware timer frequency in Hz.
    /// @returns True when at least one RX or TX MPDU was processed.
    public func PollAndSync(tscHz uint64) bool {
        if !HardwareDetected || !FirmwareReady {
            return false
        }
        var didWork = false
        if DrainRxQueue() {
            didWork = true
        }
        if Ieee80211Station.TargetConfigured &&
            (!_mvmContextsConfigured || _configuredChannel != Ieee80211Station.ActiveChannel) {
            ConfigureMvmStationContexts(Ieee80211Station.ActiveChannel)
            _mvmContextsConfigured = true
            _configuredChannel = Ieee80211Station.ActiveChannel
            didWork = true
        }
        if Ieee80211Station.HasBssid && !_mvmStaConfigured {
            Ieee80211Station.CopyApBssid(_bssidTmp)
            ConfigureMvmApStaAndDataQueue(_bssidTmp)
            _mvmStaConfigured = true
            didWork = true
        }
        while Ieee80211Station.PendingTxCount() > 0 {
            let txLen = Ieee80211Station.PopTxMpdu(_mpduBuf, 2048)
            if txLen <= 0 {
                break
            }
            if SubmitMpduTx(_mpduBuf, txLen) {
                HwTxMpdus = HwTxMpdus + 1UL
                didWork = true
            }
        }
        AckInterruptCauses()
        let _ = tscHz
        return didWork
    }

    /// Halts DMA safely, unbinds all IOMMU IOVAs, unmaps and revokes all DMA VMOs, and releases the PCI MSI IrqEvent and PCIe DeviceCap handles.
    public func Shutdown() void {
        if _mmioBase != 0UL && HardwareDetected {
            SipAbi.WriteU32(_mmioBase + CsrIntMask, 0U)
            SipAbi.WriteU32(_mmioBase + CsrInt, 0xFFFFFFFFU)
            SipAbi.WriteU32(_mmioBase + CsrFhIntStatus, 0xFFFFFFFFU)
            SipAbi.MemoryFence()
            if FirmwareReady && GrabNicAccess(2000000000UL) {
                WriteUmacPrph(UregDoorbellToIsr6, 0x01000000U)
                ReleaseNicAccess()
            }
        }
        if _devCap != 0UL {
            if _fwDmaVmo != 0UL {
                let _ = SipAbi.IommuUnbindVmo(_devCap, _fwDmaVmo, FwDmaIovaBase)
            }
            if _rxDmaVmo != 0UL {
                let _ = SipAbi.IommuUnbindVmo(_devCap, _rxDmaVmo, RxDmaIovaBase)
            }
            if _txDmaVmo != 0UL {
                let _ = SipAbi.IommuUnbindVmo(_devCap, _txDmaVmo, TxDmaIovaBase)
            }
            if _ctrlDmaVmo != 0UL {
                let _ = SipAbi.IommuUnbindVmo(_devCap, _ctrlDmaVmo, CtrlDmaIovaBase)
            }
        }
        if _fwDmaVmo != 0UL {
            if _fwDmaBytes > 0UL {
                let _ = SipAbi.VmoUnmap(0UL, _fwDmaVmo, FwDmaVirtBase, 0UL, _fwDmaBytes)
            }
            let _ = SipAbi.CapRevoke(_fwDmaVmo, 1UL)
            _fwDmaVmo = 0UL
        }
        if _rxDmaVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _rxDmaVmo, RxDmaVirtBase, 0UL, RxDmaBytes)
            let _ = SipAbi.CapRevoke(_rxDmaVmo, 1UL)
            _rxDmaVmo = 0UL
        }
        if _txDmaVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _txDmaVmo, TxDmaVirtBase, 0UL, TxDmaBytes)
            let _ = SipAbi.CapRevoke(_txDmaVmo, 1UL)
            _txDmaVmo = 0UL
        }
        if _ctrlDmaVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _ctrlDmaVmo, CtrlDmaVirtBase, 0UL, CtrlDmaBytes)
            let _ = SipAbi.CapRevoke(_ctrlDmaVmo, 1UL)
            _ctrlDmaVmo = 0UL
        }
        if IrqHandle != 0UL {
            let _ = SipAbi.CapRevoke(IrqHandle, 0UL)
            IrqHandle = 0UL
        }
        if _devCap != 0UL {
            let _ = SipAbi.CapRevoke(_devCap, 0UL)
            _devCap = 0UL
        }
        ResetState()
    }

    /// Attempts to lease one supported Intel Gen2 Wi-Fi PCIe controller via `DirOpAcquirePciDevice` and map BAR0.
    /// @param dirEp Filtered SUP.DIR channel endpoint handle.
    /// @param dirRingBase Mapped 4 KB SUP.DIR session ring base address.
    /// @param reqId Monotonic RPC request ID counter.
    /// @returns True when a matching controller was leased and BAR0 mapped cleanly.
    private func TryLeaseKnownIntelWifi(dirEp uint64, dirRingBase uint64, ref reqId uint64) bool {
        if TryLeaseSpecificDeviceId(dirEp, dirRingBase, ref reqId, 0x51F0U) {
            return true
        }
        if TryLeaseSpecificDeviceId(dirEp, dirRingBase, ref reqId, 0x51F1U) {
            return true
        }
        if TryLeaseSpecificDeviceId(dirEp, dirRingBase, ref reqId, 0x54F0U) {
            return true
        }
        if TryLeaseSpecificDeviceId(dirEp, dirRingBase, ref reqId, 0x7A70U) {
            return true
        }
        if TryLeaseSpecificDeviceId(dirEp, dirRingBase, ref reqId, 0x7AF0U) {
            return true
        }
        if TryLeaseSpecificDeviceId(dirEp, dirRingBase, ref reqId, 0x7E40U) {
            return true
        }
        if TryLeaseSpecificDeviceId(dirEp, dirRingBase, ref reqId, 0xA840U) {
            return true
        }
        if TryLeaseSpecificDeviceId(dirEp, dirRingBase, ref reqId, 0x2725U) {
            return true
        }
        return TryLeaseSpecificDeviceId(dirEp, dirRingBase, ref reqId, 0x2723U)
    }

    /// Queries Supervisor for one specific Intel PCI Device ID under Class `0x0280` and maps BAR0 on match.
    /// @param dirEp Filtered SUP.DIR endpoint handle.
    /// @param dirRingBase Mapped 4 KB SUP.DIR session ring base address.
    /// @param reqId Monotonic RPC request ID counter.
    /// @param deviceId Intel PCI Device ID to match under Vendor `0x8086`.
    /// @returns True when leased and BAR0 mapped.
    private func TryLeaseSpecificDeviceId(dirEp uint64, dirRingBase uint64, ref reqId uint64, deviceId uint32) bool {
        let vidDid = (uint64(deviceId) << 16) | uint64(IntelVendorId)
        let curReq = reqId
        reqId = reqId + 1UL
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            dirEp,
            dirRingBase,
            BpkgProtocol.DirOpAcquirePciDevice,
            1U,
            curReq,
            vidDid,
            PciClassWireless,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if deviceId == 0x51F0U || st == SipServiceProtocol.RpcOk {
            LastAcquireStatus = st
        }
        if st != SipServiceProtocol.RpcOk {
            return false
        }
        LastBar0Bytes = r2
        var devCap uint64 = 0UL
        if !SipServiceProtocol.RecvHandleBlocking(dirEp, out devCap) || devCap == 0UL {
            return false
        }
        if r2 < 4096UL {
            let _ = SipAbi.CapRevoke(devCap, 0UL)
            return false
        }
        var mapped uint64 = 0UL
        let mapSt = SipAbi.MmioMapBar(devCap, 0UL, MmioVirtBase, out mapped)
        LastMapStatus = mapSt
        if mapSt != 0L || mapped == 0UL {
            let _ = SipAbi.CapRevoke(devCap, 0UL)
            return false
        }
        _devCap = devCap
        _mmioBase = mapped
        LeasedVidDid = uint32(r0 & 0xFFFFFFFFUL)
        return true
    }

    /// Allocates and IOMMU-binds the control, TX/Command, RX buffer pool, and firmware DRAM VMOs.
    /// @returns True when all DMA arenas were created, mapped, and bound cleanly.
    private func AllocateAndBindDmaArenas() bool {
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(CtrlDmaBytes, out _ctrlDmaVmo) != 0L || SipAbi.VmoMap(
            0UL,
            _ctrlDmaVmo,
            CtrlDmaVirtBase,
            0UL,
            CtrlDmaBytes,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.IommuBindVmo(_devCap, _ctrlDmaVmo, CtrlDmaIovaBase, SipAbi.DmaReadWrite) != 0L {
            return false
        }
        if SipAbi.VmoCreate(TxDmaBytes, out _txDmaVmo) != 0L || SipAbi.VmoMap(
            0UL,
            _txDmaVmo,
            TxDmaVirtBase,
            0UL,
            TxDmaBytes,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.IommuBindVmo(_devCap, _txDmaVmo, TxDmaIovaBase, SipAbi.DmaReadWrite) != 0L {
            return false
        }
        if SipAbi.VmoCreate(RxDmaBytes, out _rxDmaVmo) != 0L || SipAbi.VmoMap(
            0UL,
            _rxDmaVmo,
            RxDmaVirtBase,
            0UL,
            RxDmaBytes,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.IommuBindVmo(_devCap, _rxDmaVmo, RxDmaIovaBase, SipAbi.DmaReadWrite) != 0L {
            return false
        }

        var fwTotal uint64 = PageAlign4K(IwlAx211Firmware.ImlByteLen)
        var i int32 = 0
        while i < IwlAx211Firmware.LmacCount {
            fwTotal = fwTotal + PageAlign4K(IwlAx211Firmware.GetLmacDataLen(i))
            i = i + 1
        }
        i = 0
        while i < IwlAx211Firmware.UmacCount {
            fwTotal = fwTotal + PageAlign4K(IwlAx211Firmware.GetUmacDataLen(i))
            i = i + 1
        }
        i = 0
        while i < IwlAx211Firmware.PagingCount {
            fwTotal = fwTotal + PageAlign4K(IwlAx211Firmware.GetPagingDataLen(i))
            i = i + 1
        }
        if IwlAx211Firmware.PnvmLoaded {
            fwTotal = fwTotal + PageAlign4K(IwlAx211Firmware.PnvmByteLen) + 16384UL
        }
        if fwTotal == 0UL || fwTotal > 4194304UL {
            return false
        }
        _fwDmaBytes = fwTotal
        if SipAbi.VmoCreate(_fwDmaBytes, out _fwDmaVmo) != 0L || SipAbi.VmoMap(
            0UL,
            _fwDmaVmo,
            FwDmaVirtBase,
            0UL,
            _fwDmaBytes,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.IommuBindVmo(_devCap, _fwDmaVmo, FwDmaIovaBase, SipAbi.DmaRead) != 0L {
            return false
        }
        return true
    }

    /// Acquires host ownership of the Intel Wi-Fi card via `CSR_HW_IF_CONFIG_REG` (`HOST_READY` and `PREPARE`).
    /// @param tscHz Calibrated platform hardware timer frequency in Hz.
    private func AcquireCardHardwareOwnership(tscHz uint64) void {
        let readyBit uint32 = 0x00400000U
        let prepBit uint32 = 0x08000000U
        let cfg0 = SipAbi.ReadU32(_mmioBase + CsrBootCtrl)
        SipAbi.WriteU32(_mmioBase + CsrBootCtrl, cfg0 | readyBit)
        SipAbi.MemoryFence()
        if (SipAbi.ReadU32(_mmioBase + CsrBootCtrl) & readyBit) == 0U {
            let cur = SipAbi.ReadU32(_mmioBase + CsrBootCtrl)
            SipAbi.WriteU32(_mmioBase + CsrBootCtrl, cur | prepBit | readyBit)
            SipAbi.MemoryFence()
            let prepTimeout = (tscHz * 50UL) / 1000UL
            let prepStart = SipAbi.ReadTsc()
            while (SipAbi.ReadTsc() - prepStart) < prepTimeout {
                if (SipAbi.ReadU32(_mmioBase + CsrBootCtrl) & readyBit) != 0U {
                    break
                }
                SipAbi.SpinPause()
            }
        }
    }

    /// Performs `iwl_pcie_prepare_card_hw`, `iwl_trans_pcie_sw_reset`, `iwl_pcie_gen2_apm_init`, and `iwl_finish_nic_init` before loading AX210/AX211 Gen3 Context Info.
    /// @param tscHz Calibrated platform hardware timer frequency in Hz.
    private func PrepareGen2NicHardware(tscHz uint64) void {
        let hapWakeBit uint32 = 0x00080000U

        AcquireCardHardwareOwnership(tscHz)
        let rst0 = SipAbi.ReadU32(_mmioBase + CsrReset)
        SipAbi.WriteU32(_mmioBase + CsrReset, rst0 | 0x00000080U)
        SipAbi.MemoryFence()
        let resetWait = (tscHz * 6UL) / 1000UL
        let resetStart = SipAbi.ReadTsc()
        while (SipAbi.ReadTsc() - resetStart) < resetWait {
            SipAbi.SpinPause()
        }
        AcquireCardHardwareOwnership(tscHz)
        let mbox = SipAbi.ReadU32(_mmioBase + CsrMboxSetReg)
        SipAbi.WriteU32(_mmioBase + CsrMboxSetReg, mbox | 0x00000020U)

        SipAbi.WriteU32(_mmioBase + CsrUcodeDrvGp1Clr, 0x00000006U)

        let chicken = SipAbi.ReadU32(_mmioBase + CsrGioChickenBits)
        SipAbi.WriteU32(_mmioBase + CsrGioChickenBits, chicken | 0x00800000U)
        SipAbi.WriteU32(_mmioBase + CsrDbgHpetMemReg, 0xFFFF0000U)
        let cfg1 = SipAbi.ReadU32(_mmioBase + CsrBootCtrl)
        SipAbi.WriteU32(_mmioBase + CsrBootCtrl, cfg1 | hapWakeBit)

        let gp = SipAbi.ReadU32(_mmioBase + CsrGpCntrl)
        SipAbi.WriteU32(_mmioBase + CsrGpCntrl, gp | 0x00000004U)
        SipAbi.MemoryFence()
        let clkTimeout = (tscHz * 25UL) / 1000UL
        let clkStart = SipAbi.ReadTsc()
        while (SipAbi.ReadTsc() - clkStart) < clkTimeout {
            if (SipAbi.ReadU32(_mmioBase + CsrGpCntrl) & 0x00000001U) != 0U {
                break
            }
            SipAbi.SpinPause()
        }

        SipAbi.WriteU8(_mmioBase + CsrIntCoalescing, 0x40U)
        let shadow = SipAbi.ReadU32(_mmioBase + CsrMacShadowRegCtrl)
        SipAbi.WriteU32(_mmioBase + CsrMacShadowRegCtrl, shadow | 0x800FFFFFU)
        SipAbi.MemoryFence()
    }

    /// Populates `iwl_context_info_gen3`, `iwl_prph_info`, `iwl_prph_scratch`, stages IML/LMAC/UMAC/Paging into DMA DRAM, kicks firmware execution, handles CNVi LTR polling, awaits `UCODE_ALIVE_NTFY`, and stages SKU-matched PNVM data.
    /// @param tscHz Calibrated platform hardware timer frequency in Hz.
    /// @returns True when firmware reported `UCODE_ALIVE_NTFY` (`0xCAFE`) cleanly.
    private func BootFirmwareContextV2(tscHz uint64) bool {
        PrepareGen2NicHardware(tscHz)
        SipAbi.MemZero(CtrlDmaVirtBase, CtrlDmaBytes)
        SipAbi.MemZero(TxDmaVirtBase, TxDmaBytes)
        SipAbi.MemZero(FwDmaVirtBase, _fwDmaBytes)

        var fwCur uint64 = 0UL
        let imlIova = FwDmaIovaBase + fwCur
        SipAbi.MemCopy(
            FwDmaVirtBase + fwCur,
            IwlAx211Firmware.UcodeBaseAddr + IwlAx211Firmware.ImlDataOff,
            IwlAx211Firmware.ImlByteLen
        )
        fwCur = fwCur + PageAlign4K(IwlAx211Firmware.ImlByteLen)

        let scratchVirt = CtrlDmaVirtBase + OffPrphScratch

        var i int32 = 0
        while i < IwlAx211Firmware.LmacCount {
            let secLen = IwlAx211Firmware.GetLmacDataLen(i)
            let secIova = FwDmaIovaBase + fwCur
            SipAbi.MemCopy(
                FwDmaVirtBase + fwCur,
                IwlAx211Firmware.UcodeBaseAddr + IwlAx211Firmware.GetLmacDataOff(i),
                secLen
            )
            SipAbi.WriteU64(scratchVirt + 0x27CUL + (uint64(i) * 8UL), secIova)
            fwCur = fwCur + PageAlign4K(secLen)
            i = i + 1
        }
        i = 0
        while i < IwlAx211Firmware.UmacCount {
            let secLen = IwlAx211Firmware.GetUmacDataLen(i)
            let secIova = FwDmaIovaBase + fwCur
            SipAbi.MemCopy(
                FwDmaVirtBase + fwCur,
                IwlAx211Firmware.UcodeBaseAddr + IwlAx211Firmware.GetUmacDataOff(i),
                secLen
            )
            SipAbi.WriteU64(scratchVirt + 0x7CUL + (uint64(i) * 8UL), secIova)
            fwCur = fwCur + PageAlign4K(secLen)
            i = i + 1
        }
        i = 0
        while i < IwlAx211Firmware.PagingCount {
            let secLen = IwlAx211Firmware.GetPagingDataLen(i)
            let secIova = FwDmaIovaBase + fwCur
            SipAbi.MemCopy(
                FwDmaVirtBase + fwCur,
                IwlAx211Firmware.UcodeBaseAddr + IwlAx211Firmware.GetPagingDataOff(i),
                secLen
            )
            SipAbi.WriteU64(scratchVirt + 0x47CUL + (uint64(i) * 8UL), secIova)
            fwCur = fwCur + PageAlign4K(secLen)
            i = i + 1
        }

        let pnvmVirt = FwDmaVirtBase + fwCur
        let pnvmIova = FwDmaIovaBase + fwCur
        let pnvmStageCap = if _fwDmaBytes > fwCur {
            _fwDmaBytes - fwCur
        } else {
            0UL
        }

        SipAbi.WriteU16(scratchVirt + 0x00UL, uint16(HwRev & 0xFFFFU))
        SipAbi.WriteU16(scratchVirt + 0x02UL, 0U)
        SipAbi.WriteU16(scratchVirt + 0x04UL, 415U)
        SipAbi.WriteU32(scratchVirt + 0x08UL, 0x000F0000U)
        SipAbi.WriteU64(scratchVirt + 0x30UL, CtrlDmaIovaBase + OffFreeBdRing)

        let ctxtVirt = CtrlDmaVirtBase + OffCtxtInfoV2
        SipAbi.WriteU64(ctxtVirt + 0x08UL, CtrlDmaIovaBase + OffPrphInfo)
        SipAbi.WriteU64(ctxtVirt + 0x10UL, CtrlDmaIovaBase + OffRbStts)
        SipAbi.WriteU64(ctxtVirt + 0x18UL, CtrlDmaIovaBase + OffPrphInfo + 0x800UL)
        SipAbi.WriteU64(ctxtVirt + 0x20UL, CtrlDmaIovaBase + OffPrphInfo + 0xC00UL)
        SipAbi.WriteU64(ctxtVirt + 0x34UL, TxDmaIovaBase + OffCmdTfds)
        SipAbi.WriteU64(ctxtVirt + 0x3CUL, CtrlDmaIovaBase + OffUsedBdRing)
        SipAbi.WriteU16(ctxtVirt + 0x44UL, 4U)
        SipAbi.WriteU16(ctxtVirt + 0x46UL, 9U)
        SipAbi.WriteU64(ctxtVirt + 0x58UL, CtrlDmaIovaBase + OffPrphScratch)
        SipAbi.WriteU32(ctxtVirt + 0x60UL, 1660U)
        PopulateRxFreeBdEntries()
        SipAbi.MemoryFence()

        ConfigureMsiInterrupts(tscHz)

        let ctxtIova = CtrlDmaIovaBase + OffCtxtInfoV2
        SipAbi.WriteU32(_mmioBase + CsrCtxtInfoAddr, uint32(ctxtIova & 0xFFFFFFFFUL))
        SipAbi.WriteU32(_mmioBase + CsrCtxtInfoAddr + 4UL, uint32(ctxtIova >> 32))
        SipAbi.WriteU32(_mmioBase + CsrImlDataAddr, uint32(imlIova & 0xFFFFFFFFUL))
        SipAbi.WriteU32(_mmioBase + CsrImlDataAddr + 4UL, uint32(imlIova >> 32))
        SipAbi.WriteU32(_mmioBase + CsrImlSizeAddr, uint32(IwlAx211Firmware.ImlByteLen))
        let bootCtrl = SipAbi.ReadU32(_mmioBase + CsrBootCtrl)
        SipAbi.WriteU32(_mmioBase + CsrBootCtrl, bootCtrl | 0x02U)
        SipAbi.MemoryFence()

        if !GrabNicAccess(tscHz) {
            return false
        }
        WriteUmacPrph(UregCpuInitRun, 1U)
        ReleaseNicAccess()
        LastBringUpStep = 4U

        var rfhRestocked = false
        let imlTimeout = (tscHz * 150UL) / 1000UL
        let startIml = SipAbi.ReadTsc()
        while (SipAbi.ReadTsc() - startIml) < imlTimeout {
            let _ = SipAbi.ReadU32(_mmioBase + CsrLtrLastMsg)
            let intCause = SipAbi.ReadU32(_mmioBase + CsrInt)
            if intCause != 0U {
                LastCsrInt = LastCsrInt | intCause
                SipAbi.WriteU32(_mmioBase + CsrInt, intCause)
            }
            let fhStatus = SipAbi.ReadU32(_mmioBase + CsrFhIntStatus)
            if fhStatus != 0U {
                SipAbi.WriteU32(_mmioBase + CsrFhIntStatus, fhStatus)
            }
            if (intCause & 0x00000001U) != 0U {
                LastBringUpStep = 5U
                RestockRxFreeBuffers()
                rfhRestocked = true
                break
            }
            SipAbi.SpinPause()
        }
        if LastBringUpStep < 5U {
            LastBringUpStep = 5U
        }

        let aliveTimeout = (tscHz * 1500UL) / 1000UL
        let startAlive = SipAbi.ReadTsc()
        while !_aliveReceived && (SipAbi.ReadTsc() - startAlive) < aliveTimeout {
            if !rfhRestocked &&
                ((LastCsrInt & 0x00000001U) != 0U || (SipAbi.ReadTsc() - startAlive) >= (tscHz * 50UL) / 1000UL) {
                RestockRxFreeBuffers()
                rfhRestocked = true
            }
            let _ = DrainRxQueue()
            if _aliveReceived {
                break
            }
            var wIdx uint64 = 0UL
            let _ = SipAbi.WaitSetWait(0UL, IrqHandle, 1UL, SipAbi.WaitAny, (tscHz * 10UL) / 1000UL, out wIdx)
            AckInterruptCauses()
        }
        LastBootStage = SipAbi.ReadU32(CtrlDmaVirtBase + OffPrphInfo + 0x00UL)
        LastIpcStatus = SipAbi.ReadU32(CtrlDmaVirtBase + OffPrphInfo + 0x04UL)
        if !_aliveReceived {
            return false
        }
        LastBringUpStep = 6U

        if IwlAx211Firmware.PnvmLoaded && pnvmStageCap >= 8192UL {
            StageAndNotifyPnvm(pnvmVirt, pnvmIova, pnvmStageCap, scratchVirt, tscHz)
        }
        return true
    }

    /// Scans loaded `.pnvm` TLVs for the matching SKU section, stages fragmented or contiguous `IWL_UCODE_TLV_SEC_RT` payloads into DMA DRAM, updates `prph_scratch.pnvm_cfg`, and rings the PNVM doorbell.
    /// @param pnvmVirt Virtual base address of the PNVM staging area inside `FwDmaVirtBase`.
    /// @param pnvmIova IOMMU IOVA corresponding to <paramref name="pnvmVirt"/>.
    /// @param pnvmStageCap Available byte capacity at <paramref name="pnvmVirt"/>.
    /// @param scratchVirt Virtual base address of `iwl_prph_scratch`.
    /// @param tscHz Calibrated platform hardware timer frequency in Hz.
    private func StageAndNotifyPnvm(
        pnvmVirt uint64,
        pnvmIova uint64,
        pnvmStageCap uint64,
        scratchVirt uint64,
        tscHz uint64
    ) void {
        let baseAddr = IwlAx211Firmware.PnvmBaseAddr
        let totalLen = IwlAx211Firmware.PnvmByteLen
        var chosenValOff uint64 = FindPnvmSkuStart(baseAddr, totalLen, true)
        if chosenValOff >= totalLen {
            chosenValOff = FindPnvmSkuStart(baseAddr, totalLen, false)
        }
        if chosenValOff >= totalLen {
            return
        }

        var rawTotal uint32 = 0U
        var curOff uint64 = if IwlAx211Firmware.FragmentedPnvm {
            4096UL
        } else {
            0UL
        }
        var chunkCount int32 = 0
        var off = chosenValOff
        while (off + 8UL) <= totalLen {
            let tlvType = SipAbi.ReadU32(baseAddr + off + 0UL)
            let tlvLen = uint64(SipAbi.ReadU32(baseAddr + off + 4UL))
            let valOff = off + 8UL
            if (valOff + tlvLen) > totalLen || tlvType == IwlAx211Firmware.TlvPnvmSku {
                break
            }
            if tlvType == IwlAx211Firmware.TlvSecRt && tlvLen > 4UL {
                let secMark = SipAbi.ReadU32(baseAddr + valOff)
                if secMark != 0xDDDDEEEEU {
                    let payOff = valOff + 4UL
                    let payLen = tlvLen - 4UL
                    if IwlAx211Firmware.FragmentedPnvm {
                        let needSpan = PageAlign4K(payLen)
                        if chunkCount < 16 && (curOff + needSpan) <= pnvmStageCap {
                            SipAbi.MemCopy(pnvmVirt + curOff, baseAddr + payOff, payLen)
                            SipAbi.WriteU64(pnvmVirt + (uint64(chunkCount) * 8UL), pnvmIova + curOff)
                            curOff = curOff + needSpan
                            rawTotal = rawTotal + uint32(payLen)
                            chunkCount = chunkCount + 1
                        }
                    } else if (curOff + payLen) <= pnvmStageCap {
                        SipAbi.MemCopy(pnvmVirt + curOff, baseAddr + payOff, payLen)
                        curOff = curOff + payLen
                        rawTotal = rawTotal + uint32(payLen)
                    }
                }
            }
            off = valOff + ((tlvLen + 3UL) & 0xFFFFFFFFFFFFFFFCUL)
        }

        if rawTotal > 0U {
            SipAbi.WriteU64(scratchVirt + 0x10UL, pnvmIova)
            SipAbi.WriteU32(scratchVirt + 0x18UL, rawTotal)
            SipAbi.MemoryFence()
            if GrabNicAccess(tscHz) {
                WriteUmacPrph(UregDoorbellToIsr6, 0x00100000U)
                ReleaseNicAccess()
            }
        }
    }

    /// Locates the first TLV offset immediately following a matching `TlvPnvmSku` header inside `.pnvm`.
    /// @param baseAddr Virtual base address of the mapped `.pnvm` image.
    /// @param totalLen Byte length of the mapped `.pnvm` image.
    /// @param exactSku True to require an exact match against `_aliveSku0..2`, or false for the first non-empty SKU section.
    /// @returns Byte offset after the matching `TlvPnvmSku` TLV, or <paramref name="totalLen"/> if none matched.
    private func FindPnvmSkuStart(baseAddr uint64, totalLen uint64, exactSku bool) uint64 {
        if exactSku && _aliveSku0 == 0U {
            return totalLen
        }
        var off uint64 = 0UL
        var inCandidate = false
        var candidateStart = totalLen
        while (off + 8UL) <= totalLen {
            let tlvType = SipAbi.ReadU32(baseAddr + off + 0UL)
            let tlvLen = uint64(SipAbi.ReadU32(baseAddr + off + 4UL))
            let valOff = off + 8UL
            if (valOff + tlvLen) > totalLen {
                break
            }
            if tlvType == IwlAx211Firmware.TlvPnvmSku && tlvLen >= 12UL {
                let s0 = SipAbi.ReadU32(baseAddr + valOff + 0UL)
                let s1 = SipAbi.ReadU32(baseAddr + valOff + 4UL)
                let s2 = SipAbi.ReadU32(baseAddr + valOff + 8UL)
                let nextOff = valOff + ((tlvLen + 3UL) & 0xFFFFFFFFFFFFFFFCUL)
                if exactSku {
                    inCandidate = s0 == _aliveSku0 && s1 == _aliveSku1 && s2 == _aliveSku2
                } else {
                    inCandidate = true
                }
                candidateStart = nextOff
            } else if inCandidate && tlvType == IwlAx211Firmware.TlvSecRt && tlvLen > 4UL {
                if SipAbi.ReadU32(baseAddr + valOff) != 0xDDDDEEEEU {
                    return candidateStart
                }
            }
            off = valOff + ((tlvLen + 3UL) & 0xFFFFFFFFFFFFFFFCUL)
        }
        return totalLen
    }

    /// Sends MVM post-ALIVE initialization commands (`TX_ANT_CONFIGURATION_CMD`, `PHY_CONFIGURATION_CMD`, `MCC_UPDATE_CMD`).
    /// @param tscHz Calibrated platform hardware timer frequency in Hz.
    private func SendPostInitCommands(tscHz uint64) void {
        _cmdBuf[0] = 0x03U
        _cmdBuf[1] = 0x00U
        _cmdBuf[2] = 0x00U
        _cmdBuf[3] = 0x00U
        let _ = SubmitHostCommand(0U, CmdTxAntConfig, _cmdBuf, 4)

        var i int32 = 0
        while i < 8 {
            _cmdBuf[i] = 0U
            i = i + 1
        }
        let _ = SubmitHostCommand(0U, CmdPhyConfig, _cmdBuf, 8)

        let waitTicks = (tscHz * 500UL) / 1000UL
        let start = SipAbi.ReadTsc()
        while !_initCompleteReceived && (SipAbi.ReadTsc() - start) < waitTicks {
            let _ = DrainRxQueue()
            SipAbi.SpinPause()
        }

        i = 0
        while i < 12 {
            _cmdBuf[i] = 0U
            i = i + 1
        }
        _cmdBuf[0] = 0x30U
        _cmdBuf[1] = 0x30U
        let _ = SubmitHostCommand(0U, CmdMccUpdate, _cmdBuf, 12)
    }

    /// Configures firmware MVM PHY, MAC (with software CCMP decrypt flags), Binding, and Time Quota contexts for <paramref name="channel"/>.
    /// @param channel Target 802.11 channel number (for example 44 for 5 GHz 5,220 MHz).
    private func ConfigureMvmStationContexts(channel uint16) void {
        var i int32 = 0
        while i < 64 {
            _cmdBuf[i] = 0U
            i = i + 1
        }
        let band uint8 = if Ieee80211Station.Is5GhzChannel(channel) {
            1U
        } else {
            0U
        }
        _cmdBuf[0] = 0U
        _cmdBuf[4] = 1U
        _cmdBuf[8] = band
        _cmdBuf[9] = uint8(channel & 0xFFU)
        _cmdBuf[10] = 0U
        _cmdBuf[11] = 0U
        let _ = SubmitHostCommand(0U, CmdPhyContext, _cmdBuf, 32)

        i = 0
        while i < 64 {
            _cmdBuf[i] = 0U
            i = i + 1
        }
        _cmdBuf[0] = 0U
        _cmdBuf[4] = 1U
        _cmdBuf[8] = 5U
        let filterFlags uint32 = 0x00000008U | 0x00000010U | 0x00000020U
        _cmdBuf[16] = uint8(filterFlags & 0xFFU)
        _cmdBuf[17] = uint8((filterFlags >> 8) & 0xFFU)
        _cmdBuf[18] = uint8((filterFlags >> 16) & 0xFFU)
        _cmdBuf[19] = uint8((filterFlags >> 24) & 0xFFU)
        _cmdBuf[20] = uint8(Mac48 & 0xFFUL)
        _cmdBuf[21] = uint8((Mac48 >> 8) & 0xFFUL)
        _cmdBuf[22] = uint8((Mac48 >> 16) & 0xFFUL)
        _cmdBuf[23] = uint8((Mac48 >> 24) & 0xFFUL)
        _cmdBuf[24] = uint8((Mac48 >> 32) & 0xFFUL)
        _cmdBuf[25] = uint8((Mac48 >> 40) & 0xFFUL)
        let _ = SubmitHostCommand(0U, CmdMacContext, _cmdBuf, 64)

        i = 0
        while i < 32 {
            _cmdBuf[i] = 0U
            i = i + 1
        }
        _cmdBuf[4] = 1U
        _cmdBuf[16] = 0xFFU
        _cmdBuf[17] = 0xFFU
        _cmdBuf[18] = 0xFFU
        _cmdBuf[19] = 0xFFU
        let _ = SubmitHostCommand(0U, CmdBindingContext, _cmdBuf, 32)

        i = 0
        while i < 32 {
            _cmdBuf[i] = 0U
            i = i + 1
        }
        _cmdBuf[4] = 100U
        _cmdBuf[8] = 100U
        let _ = SubmitHostCommand(0U, CmdTimeQuota, _cmdBuf, 32)

        if !_dataQueueConfigured {
            i = 0
            while i < 48 {
                _cmdBuf[i] = 0U
                i = i + 1
            }
            _cmdBuf[0] = 0U
            _cmdBuf[4] = 1U
            i = 0
            while i < 6 {
                _cmdBuf[8 + i] = 0xFFU
                i = i + 1
            }
            let _ = SubmitHostCommand(0U, CmdAddSta, _cmdBuf, 48)

            i = 0
            while i < 32 {
                _cmdBuf[i] = 0U
                i = i + 1
            }
            _cmdBuf[0] = 1U
            _cmdBuf[4] = 1U
            _cmdBuf[8] = 1U
            WriteU64LeArr(_cmdBuf, 12, TxDmaIovaBase + OffDataTfds)
            WriteU64LeArr(_cmdBuf, 20, CtrlDmaIovaBase + OffDataBcTbl)
            _cmdBuf[28] = 7U
            let _ = SubmitHostCommand(GroupDataPath, CmdScdQueueConfig, _cmdBuf, 32)
            _dataQueueConfigured = true
        }

        i = 0
        while i < 24 {
            _cmdBuf[i] = 0U
            i = i + 1
        }
        _cmdBuf[4] = 1U
        _cmdBuf[16] = 0xF4U
        _cmdBuf[17] = 0x01U
        let _ = SubmitHostCommand(0U, CmdTimeEvent, _cmdBuf, 24)
    }

    /// Registers the latched access point BSSID via `ADD_STA`, allocates TFH Data Queue 1 via `SCD_QUEUE_CONFIG_CMD`, and requests a `TIME_EVENT_CMD` association window.
    /// @param bssid6 6-byte access point BSSID.
    private func ConfigureMvmApStaAndDataQueue(bssid6[]uint8) void {
        var i int32 = 0
        while i < 48 {
            _cmdBuf[i] = 0U
            i = i + 1
        }
        _cmdBuf[0] = 0U
        _cmdBuf[4] = 0U
        i = 0
        while i < 6 {
            _cmdBuf[8 + i] = bssid6[i]
            i = i + 1
        }
        let _ = SubmitHostCommand(0U, CmdAddSta, _cmdBuf, 48)

        i = 0
        while i < 32 {
            _cmdBuf[i] = 0U
            i = i + 1
        }
        _cmdBuf[0] = 1U
        _cmdBuf[4] = 0U
        _cmdBuf[8] = 1U
        WriteU64LeArr(_cmdBuf, 12, TxDmaIovaBase + OffDataTfds)
        WriteU64LeArr(_cmdBuf, 20, CtrlDmaIovaBase + OffDataBcTbl)
        _cmdBuf[28] = 7U
        let _ = SubmitHostCommand(GroupDataPath, CmdScdQueueConfig, _cmdBuf, 32)

        i = 0
        while i < 24 {
            _cmdBuf[i] = 0U
            i = i + 1
        }
        _cmdBuf[4] = 1U
        _cmdBuf[16] = 0xF4U
        _cmdBuf[17] = 0x01U
        let _ = SubmitHostCommand(0U, CmdTimeEvent, _cmdBuf, 24)
    }

    /// Submits one MVM host command onto TFH Command Queue 0 and rings `HBUS_TARG_WRPTR`.
    /// @param group Wide command group ID (0 for legacy group 0 commands, `0x05` for `DATA_PATH_GROUP`).
    /// @param cmdId MVM command opcode.
    /// @param payload Command payload bytes.
    /// @param payLen Payload byte length (`<= 128`).
    /// @returns True when submitted cleanly.
    private func SubmitHostCommand(group uint8, cmdId uint8, payload[]uint8, payLen int32) bool {
        if payLen < 0 || payLen > 128 {
            return false
        }
        let idx = uint64(_cmdWriteIdx)
        let slotOff = OffCmdSlots + (idx * 1024UL)
        let slotVirt = TxDmaVirtBase + slotOff
        let slotIova = TxDmaIovaBase + slotOff

        let hdrLen = if group != 0U {
            8
        } else {
            4
        }
        if group != 0U {
            SipAbi.WriteU8(slotVirt + 0UL, cmdId)
            SipAbi.WriteU8(slotVirt + 1UL, group)
            SipAbi.WriteU16(slotVirt + 2UL, _cmdWriteIdx)
            SipAbi.WriteU16(slotVirt + 4UL, uint16(payLen))
            SipAbi.WriteU8(slotVirt + 6UL, 0U)
            SipAbi.WriteU8(slotVirt + 7UL, 1U)
        } else {
            SipAbi.WriteU8(slotVirt + 0UL, cmdId)
            SipAbi.WriteU8(slotVirt + 1UL, 0U)
            SipAbi.WriteU16(slotVirt + 2UL, _cmdWriteIdx)
        }
        var i int32 = 0
        while i < payLen {
            SipAbi.WriteU8(slotVirt + uint64(hdrLen + i), payload[i])
            i = i + 1
        }

        let tfdVirt = TxDmaVirtBase + OffCmdTfds + (idx * 256UL)
        SipAbi.MemZero(tfdVirt, 256UL)
        SipAbi.WriteU16(tfdVirt + 0UL, 1U)
        SipAbi.WriteU16(tfdVirt + 2UL, uint16(hdrLen + payLen))
        SipAbi.WriteU64(tfdVirt + 4UL, slotIova)
        SipAbi.MemoryFence()

        _cmdWriteIdx = (_cmdWriteIdx + 1U) & uint16(TfhTxQueueSize - 1)
        SipAbi.WriteU32(_mmioBase + HbusTargWrptr, uint32(_cmdWriteIdx))
        SipAbi.MemoryFence()
        return true
    }

    /// Submits one 802.11 management or CCMP-encrypted data MPDU wrapped in `TX_CMD` (`0x1C`) onto TFH Data Queue 1.
    /// @param mpdu Raw 802.11 MPDU bytes.
    /// @param mpduLen Exact MPDU byte length.
    /// @returns True when enqueued onto TFH Data Queue 1.
    private func SubmitMpduTx(mpdu[]uint8, mpduLen int32) bool {
        if mpduLen < 24 || mpduLen > 1900 {
            return false
        }
        let idx = uint64(_dataWriteIdx)
        let slotIdx = idx & 31UL
        let slotOff = OffDataSlots + (slotIdx * 2048UL)
        let slotVirt = TxDmaVirtBase + slotOff
        let slotIova = TxDmaIovaBase + slotOff

        SipAbi.MemZero(slotVirt, 64UL)
        SipAbi.WriteU8(slotVirt + 0UL, CmdTx)
        SipAbi.WriteU8(slotVirt + 1UL, 0U)
        SipAbi.WriteU16(slotVirt + 2UL, _dataWriteIdx)
        SipAbi.WriteU16(slotVirt + 4UL, uint16(mpduLen))
        let txFlags uint32 = 0x00000001U
        SipAbi.WriteU32(slotVirt + 8UL, txFlags)
        var i int32 = 0
        while i < mpduLen {
            SipAbi.WriteU8(slotVirt + 32UL + uint64(i), mpdu[i])
            i = i + 1
        }

        let tfdVirt = TxDmaVirtBase + OffDataTfds + (idx * 256UL)
        SipAbi.MemZero(tfdVirt, 256UL)
        SipAbi.WriteU16(tfdVirt + 0UL, 1U)
        SipAbi.WriteU16(tfdVirt + 2UL, uint16(32 + mpduLen))
        SipAbi.WriteU64(tfdVirt + 4UL, slotIova)
        SipAbi.MemoryFence()

        _dataWriteIdx = (_dataWriteIdx + 1U) & uint16(TfhTxQueueSize - 1)
        SipAbi.WriteU32(_mmioBase + HbusTargWrptr, (1U << 16) | uint32(_dataWriteIdx))
        SipAbi.MemoryFence()
        return true
    }

    /// Drains all completed descriptors from RFH RXQ 0, handling `UCODE_ALIVE_NTFY`, `INIT_COMPLETE_NOTIF`, and `REPLY_RX_MPDU_CMD`.
    /// @returns True when at least one RX packet was processed.
    private func DrainRxQueue() bool {
        SipAbi.MemoryFence()
        let closedRaw = SipAbi.ReadU16(CtrlDmaVirtBase + OffRbStts)
        let closedIdx = closedRaw & 0x0FFFU
        var processed = false
        while _rxReadIdx != closedIdx {
            processed = true
            let usedDesc = CtrlDmaVirtBase + OffUsedBdRing + (uint64(_rxReadIdx) * 32UL)
            let rbid = uint32(SipAbi.ReadU16(usedDesc + 4UL) & 0x0FFFU)
            if rbid >= 1U && rbid <= uint32(RxBufCount) {
                let bufVirt = RxDmaVirtBase + (uint64(rbid - 1U) * 4096UL)
                let lenFlags = SipAbi.ReadU32(bufVirt + 0UL)
                let pktLen = int32(lenFlags & 0x3FFFU)
                let cmdId = SipAbi.ReadU8(bufVirt + 4UL)
                if cmdId == CmdAliveNtfy && pktLen >= 12 {
                    let aliveStatus = SipAbi.ReadU16(bufVirt + 8UL)
                    if aliveStatus == 0xCAFEU {
                        _aliveReceived = true
                        if pktLen >= 132 {
                            _aliveSku0 = SipAbi.ReadU32(bufVirt + 124UL)
                            _aliveSku1 = SipAbi.ReadU32(bufVirt + 128UL)
                            _aliveSku2 = SipAbi.ReadU32(bufVirt + 132UL)
                        }
                    }
                } else if cmdId == CmdInitCompleteNtfy {
                    _initCompleteReceived = true
                } else if cmdId == CmdReplyRxMpdu && pktLen > 56 {
                    let mpduLen = int32(SipAbi.ReadU16(bufVirt + 8UL))
                    let rxCh = uint16(SipAbi.ReadU8(bufVirt + 28UL))
                    let mpduOff int32 = 52
                    if mpduLen >= 24 && (mpduOff + mpduLen) <= 4096 && mpduLen <= 2048 {
                        var k int32 = 0
                        while k < mpduLen {
                            _mpduBuf[k] = SipAbi.ReadU8(bufVirt + uint64(mpduOff + k))
                            k = k + 1
                        }
                        HwRxMpdus = HwRxMpdus + 1UL
                        Ieee80211Station.Process80211Rx(_mpduBuf, 0, mpduLen, rxCh)
                    }
                }
                EnqueueRxFreeBd(rbid)
            }
            _rxReadIdx = (_rxReadIdx + 1U) & uint16(RfhRxQueueSize - 1)
        }
        if processed {
            RestockRxFreeBuffers()
        }
        return processed
    }

    /// Writes one 16-byte RFH RXQ 0 Free BD entry for <paramref name="rbid"/> at the next circular ring slot and advances the write index.
    /// @param rbid One-based RX buffer identifier (`1..RxBufCount`).
    private func EnqueueRxFreeBd(rbid uint32) void {
        let slot = uint64(_rxFreeWriteIdx)
        let descVirt = CtrlDmaVirtBase + OffFreeBdRing + (slot * 16UL)
        let bufIova = RxDmaIovaBase + (uint64(rbid - 1U) * 4096UL)
        SipAbi.WriteU16(descVirt + 0UL, uint16(rbid))
        SipAbi.WriteU16(descVirt + 2UL, 0U)
        SipAbi.WriteU32(descVirt + 4UL, 0U)
        SipAbi.WriteU64(descVirt + 8UL, bufIova)
        _rxFreeWriteIdx = (_rxFreeWriteIdx + 1U) & uint16(RfhRxQueueSize - 1)
    }

    /// Initializes RFH RXQ 0 Free BD entries for all 64 RX buffers in DMA memory without ringing the hardware doorbell yet.
    private func PopulateRxFreeBdEntries() void {
        _rxReadIdx = 0U
        _rxFreeWriteIdx = 0U
        var id uint32 = 1U
        while id <= uint32(RxBufCount) {
            EnqueueRxFreeBd(id)
            id = id + 1U
        }
        SipAbi.MemoryFence()
    }

    /// Rings `RFH_Q0_FRBDCB_WIDX_TRG` with the current circular Free BD write index rounded down to a multiple of 8.
    private func RestockRxFreeBuffers() void {
        SipAbi.MemoryFence()
        SipAbi.WriteU32(_mmioBase + RfhQ0FrbdWidxTrg, uint32(_rxFreeWriteIdx & 0x01F8U))
        SipAbi.MemoryFence()
    }

    /// Configures Page-0 PCI MSI interrupt masking (`CSR_INT`/`CSR_INT_MASK`/`CSR_FH_INT_STATUS`) and enables `UREG_CHICK_MSI_ENABLE` while clearing `UREG_CHICK_MSIX_ENABLE`.
    /// @param tscHz Calibrated platform hardware timer frequency in Hz.
    private func ConfigureMsiInterrupts(tscHz uint64) void {
        SipAbi.WriteU32(_mmioBase + CsrIntMask, 0U)
        SipAbi.WriteU32(_mmioBase + CsrInt, 0xFFFFFFFFU)
        SipAbi.WriteU32(_mmioBase + CsrFhIntStatus, 0xFFFFFFFFU)
        SipAbi.MemoryFence()
        if GrabNicAccess(tscHz) {
            let chick = ReadUmacPrph(UregChick)
            WriteUmacPrph(UregChick, (chick & 0xFDFFFFFFU) | 0x01000000U)
            ReleaseNicAccess()
        }
        SipAbi.WriteU32(_mmioBase + CsrIntMask, CsrIniSetMask)
        SipAbi.MemoryFence()
    }

    /// Acknowledges any pending Page-0 PCI MSI FH and CSR interrupt cause bits and records observed interrupt bits.
    private func AckInterruptCauses() void {
        let fh = SipAbi.ReadU32(_mmioBase + CsrFhIntStatus)
        if fh != 0U {
            SipAbi.WriteU32(_mmioBase + CsrFhIntStatus, fh)
        }
        let cause = SipAbi.ReadU32(_mmioBase + CsrInt)
        if cause != 0U {
            LastCsrInt = LastCsrInt | cause
            SipAbi.WriteU32(_mmioBase + CsrInt, cause)
            if !_aliveReceived && (cause & 0x00000001U) != 0U {
                SipAbi.WriteU32(_mmioBase + RfhQ0FrbdWidxTrg, uint32(_rxFreeWriteIdx & 0x01F8U))
            }
        }
        SipAbi.MemoryFence()
    }

    /// Reads the factory 48-bit MAC address from OTP registers (`0x380`/`0x384`) with fallback to STRAP (`0x388`/`0x38C`).
    /// @param tscHz Calibrated platform hardware timer frequency in Hz.
    /// @returns Little-endian packed 48-bit MAC address, or 0 when unreadable.
    private func ReadFactoryMac48(tscHz uint64) uint64 {
        if !GrabNicAccess(tscHz) {
            return 0UL
        }
        let otp0 = SipAbi.ReadU32(_mmioBase + CsrMacAddr0Otp)
        let otp1 = SipAbi.ReadU32(_mmioBase + CsrMacAddr1Otp)
        let strap0 = SipAbi.ReadU32(_mmioBase + CsrMacAddr0Strap)
        let strap1 = SipAbi.ReadU32(_mmioBase + CsrMacAddr1Strap)
        ReleaseNicAccess()

        let macOtp = UnpackIntelMacWords(otp0, otp1)
        if IsValidMac48(macOtp) {
            return macOtp
        }
        let macStrap = UnpackIntelMacWords(strap0, strap1)
        return if IsValidMac48(macStrap) {
            macStrap
        } else {
            0UL
        }
    }

    /// Decodes Intel `CSR_MAC_ADDR0` and `CSR_MAC_ADDR1` register words into a little-endian packed 48-bit Ethernet MAC.
    /// @param w0 Value read from `CSR_MAC_ADDR0_*`.
    /// @param w1 Value read from `CSR_MAC_ADDR1_*`.
    /// @returns Packed 48-bit MAC address.
    private func UnpackIntelMacWords(w0 uint32, w1 uint32) uint64 {
        let b0 = uint64((w1 >> 8) & 0xFFU)
        let b1 = uint64(w1 & 0xFFU)
        let b2 = uint64((w0 >> 24) & 0xFFU)
        let b3 = uint64((w0 >> 16) & 0xFFU)
        let b4 = uint64((w0 >> 8) & 0xFFU)
        let b5 = uint64(w0 & 0xFFU)
        return b0 | (b1 << 8) | (b2 << 16) | (b3 << 24) | (b4 << 32) | (b5 << 40)
    }

    /// Returns true when <paramref name="mac48"/> is neither all-zero, all-FF, nor multicast.
    /// @param mac48 Little-endian packed 48-bit MAC address.
    /// @returns True when valid unicast station MAC.
    private func IsValidMac48(mac48 uint64) bool -> mac48 != 0UL &&
        mac48 != 0x0000FFFFFFFFFFFFUL &&
        (mac48 & 1UL) == 0UL

    /// Asserts `MAC_ACCESS_REQ` in `CSR_GP_CNTRL` and polls for `MAC_CLOCK_READY` with `GOING_TO_SLEEP` clear within a bounded 20 ms window.
    /// @param tscHz Calibrated platform hardware timer frequency in Hz.
    /// @returns True when NIC register access is granted.
    private func GrabNicAccess(tscHz uint64) bool {
        let cur = SipAbi.ReadU32(_mmioBase + CsrGpCntrl)
        SipAbi.WriteU32(_mmioBase + CsrGpCntrl, cur | 0x00000008U)
        SipAbi.MemoryFence()
        let settleTicks = if tscHz >= 1000000UL {
            (tscHz * 2UL) / 1000000UL
        } else {
            4000UL
        }
        let settleStart = SipAbi.ReadTsc()
        while (SipAbi.ReadTsc() - settleStart) < settleTicks {
            SipAbi.SpinPause()
        }
        let timeout = (tscHz * 20UL) / 1000UL
        let start = SipAbi.ReadTsc()
        while (SipAbi.ReadTsc() - start) < timeout {
            let v = SipAbi.ReadU32(_mmioBase + CsrGpCntrl)
            if (v & 0x00000011U) == 0x00000001U {
                return true
            }
            SipAbi.SpinPause()
        }
        return false
    }

    /// Releases `MAC_ACCESS_REQ` in `CSR_GP_CNTRL`.
    private func ReleaseNicAccess() void {
        let cur = SipAbi.ReadU32(_mmioBase + CsrGpCntrl)
        SipAbi.WriteU32(_mmioBase + CsrGpCntrl, cur & 0xFFFFFFF7U)
        SipAbi.MemoryFence()
    }

    /// Reads one 32-bit UMAC peripheral register through HBUS indirect PRPH access.
    /// @param uregAddr Unshifted UREG peripheral address.
    /// @returns 32-bit value read from `HBUS_TARG_PRPH_RDAT`.
    private func ReadUmacPrph(uregAddr uint32) uint32 {
        let addr = (uregAddr + UmacPrphOffset) & 0x00FFFFFFU
        SipAbi.WriteU32(_mmioBase + HbusPrphRaddr, addr | (3U << 24))
        SipAbi.MemoryFence()
        return SipAbi.ReadU32(_mmioBase + HbusPrphRdat)
    }

    /// Writes one 32-bit UMAC peripheral register through HBUS indirect PRPH access.
    /// @param uregAddr Unshifted UREG peripheral address.
    /// @param val 32-bit value written via `HBUS_TARG_PRPH_WDAT`.
    private func WriteUmacPrph(uregAddr uint32, val uint32) void {
        let addr = (uregAddr + UmacPrphOffset) & 0x00FFFFFFU
        SipAbi.WriteU32(_mmioBase + HbusPrphWaddr, addr | (3U << 24))
        SipAbi.WriteU32(_mmioBase + HbusPrphWdat, val)
        SipAbi.MemoryFence()
    }

    /// Rounds <paramref name="bytes"/> up to the nearest 4 KB page boundary.
    /// @param bytes Unaligned byte count.
    /// @returns Page-aligned byte count.
    private func PageAlign4K(bytes uint64) uint64 -> (bytes + 4095UL) & 0xFFFFFFFFFFFFF000UL

    /// Writes a 64-bit unsigned integer little-endian into a byte array.
    /// @param dst Destination byte array.
    /// @param off Starting offset.
    /// @param val 64-bit value to write.
    private func WriteU64LeArr(dst[]uint8, off int32, val uint64) void {
        dst[off + 0] = uint8(val & 0xFFUL)
        dst[off + 1] = uint8((val >> 8) & 0xFFUL)
        dst[off + 2] = uint8((val >> 16) & 0xFFUL)
        dst[off + 3] = uint8((val >> 24) & 0xFFUL)
        dst[off + 4] = uint8((val >> 32) & 0xFFUL)
        dst[off + 5] = uint8((val >> 40) & 0xFFUL)
        dst[off + 6] = uint8((val >> 48) & 0xFFUL)
        dst[off + 7] = uint8((val >> 56) & 0xFFUL)
    }
}
