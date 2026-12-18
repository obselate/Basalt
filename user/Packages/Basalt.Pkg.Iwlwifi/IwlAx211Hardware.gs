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

    /// MVM command ID for `TX_CMD`.
    private const CmdTx uint8 = 0x1CU

    /// MVM command ID for `TX_ANT_CONFIGURATION_CMD`.
    private const CmdTxAntConfig uint8 = 0x98U

    /// MVM command ID for `REPLY_RX_MPDU_CMD`.
    private const CmdReplyRxMpdu uint8 = 0xC1U

    /// MVM wide command group for `SYSTEM_GROUP`.
    private const GroupSystem uint8 = 0x02U

    /// System group command ID for `INIT_EXTENDED_CFG_CMD`.
    private const CmdInitExtendedCfg uint8 = 0x03U

    /// MVM wide command group for `MAC_CONF_GROUP`.
    private const GroupMacConf uint8 = 0x03U

    /// MAC configuration group command ID for `SESSION_PROTECTION_CMD`.
    private const CmdSessionProt uint8 = 0x05U

    /// MAC configuration group command ID for MLD `MAC_CONFIG_CMD`.
    private const CmdMacConfig uint8 = 0x08U

    /// MAC configuration group command ID for MLD `LINK_CONFIG_CMD`.
    private const CmdLinkConfig uint8 = 0x09U

    /// MAC configuration group command ID for MLD `STA_CONFIG_CMD`.
    private const CmdStaConfig uint8 = 0x0AU

    /// MAC configuration group command ID for MLD `AUX_STA_CMD`.
    private const CmdAuxSta uint8 = 0x0BU

    /// MAC configuration group command ID for MLD `ROC_CMD`.
    private const CmdRoc uint8 = 0x0EU

    /// MVM wide command group for `DATA_PATH_GROUP`.
    private const GroupDataPath uint8 = 0x05U

    /// Data-path command ID for `SCD_QUEUE_CONFIG_CMD`.
    private const CmdScdQueueConfig uint8 = 0x17U

    /// MVM wide command group for `REGULATORY_AND_NVM_GROUP`.
    private const GroupRegNvm uint8 = 0x0CU

    /// Regulatory/NVM group command ID for `NVM_ACCESS_COMPLETE`.
    private const CmdNvmAccessComplete uint8 = 0x00U

    /// Management and non-QoS traffic identifier (`IWL_MGMT_TID = 15`) used for TVQM TX queues.
    private const MgmtTid uint8 = 15U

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

    /// Control DMA offset of 1024-entry Gen3 Byte-Count table for Command Queue 0 (2 KB).
    private const OffCmdBcTbl uint64 = 0xA000UL

    /// Control DMA offset of 1024-entry Gen3 Byte-Count table for AUX scan TX queue (2 KB).
    private const OffAuxBcTbl uint64 = 0xA800UL

    /// Control DMA offset of 1024-entry Gen3 Byte-Count table for AP management/EAPOL TX queue (2 KB).
    private const OffApMgmtBcTbl uint64 = 0xB000UL

    /// Control DMA offset of 1024-entry Gen3 Byte-Count table for AP QoS Data TX queue (2 KB).
    private const OffApDataBcTbl uint64 = 0xB800UL

    /// TX DMA offset of Command Queue 0 TFD array (128 x 256 bytes = 32 KB).
    private const OffCmdTfds uint64 = 0x00000UL

    /// TX DMA offset of Command Queue 0 payload slots (32 x 512 bytes = 16 KB).
    private const OffCmdSlots uint64 = 0x08000UL

    /// TX DMA offset of AUX station management TFD array (128 x 256 bytes = 32 KB).
    private const OffAuxTfds uint64 = 0x10000UL

    /// TX DMA offset of AP management and EAPOL TFD array (128 x 256 bytes = 32 KB).
    private const OffApMgmtTfds uint64 = 0x18000UL

    /// TX DMA offset of AP QoS Data TFD array (128 x 256 bytes = 32 KB).
    private const OffApDataTfds uint64 = 0x20000UL

    /// TX DMA offset of shared TX MPDU payload slots (48 x 2 KB = 96 KB: 0..15 AUX, 16..31 AP Mgmt, 32..47 AP Data).
    private const OffDataSlots uint64 = 0x28000UL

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

    /// Firmware-assigned TVQM hardware queue ID for AUX scan Probe Request TX.
    private var _auxQueueId uint16 = 0U

    /// Next TFD write index (`0..127`) for the AUX scan TX queue.
    private var _auxWriteIdx uint16 = 0U

    /// True after the AUX station and its TVQM management queue were allocated.
    private var _auxQueueAllocated bool = false

    /// Firmware-assigned TVQM hardware queue ID for AP management and EAPOL TX (`TID = 15`).
    private var _apMgmtQueueId uint16 = 0U

    /// Next TFD write index (`0..127`) for the AP management and EAPOL TX queue.
    private var _apMgmtWriteIdx uint16 = 0U

    /// True after the AP management and EAPOL TVQM queue was allocated.
    private var _apMgmtQueueAllocated bool = false

    /// Firmware-assigned TVQM hardware queue ID for AP QoS Data TX (`TID = 0`).
    private var _apDataQueueId uint16 = 0U

    /// Next TFD write index (`0..127`) for the AP QoS Data TX queue.
    private var _apDataWriteIdx uint16 = 0U

    /// True after the AP QoS Data TVQM queue was allocated.
    private var _apDataQueueAllocated bool = false

    /// Next RFH RXQ 0 consumer read index (`0..511`).
    private var _rxReadIdx uint16 = 0U

    /// Next RFH RXQ 0 free-ring write index (`0..511`).
    private var _rxFreeWriteIdx uint16 = 0U

    /// True after `UCODE_ALIVE_NTFY` (`0xCAFE`) was received.
    private var _aliveReceived bool = false

    /// True after `INIT_COMPLETE_NOTIF` (`0x04`) was received.
    private var _initCompleteReceived bool = false

    /// True after MLD PHY, MAC, LINK, and AUX contexts have been created in firmware.
    private var _mvmContextsConfigured bool = false

    /// True after the associated BSSID peer station and AP TX queues have been configured in firmware.
    private var _mvmStaConfigured bool = false

    /// True after `MAC_CONFIG_CMD` and `STA_CONFIG_CMD` were updated with the AP-assigned AID.
    private var _mvmAssocMarked bool = false

    /// Wide command group awaited by <see cref="SubmitHostCommandSync"/> (`0xFF` when idle).
    private var _awaitCmdGroup uint8 = 0xFFU

    /// Command opcode awaited by <see cref="SubmitHostCommandSync"/> (`0xFF` when idle).
    private var _awaitCmdId uint8 = 0xFFU

    /// True after <see cref="DrainRxQueue"/> captured the matching synchronous command response.
    private var _cmdRspReceived bool = false

    /// First 32-bit payload word captured from the synchronous command response.
    private var _cmdRspWord0 uint32 = 0U

    /// Second 32-bit payload word captured from the synchronous command response.
    private var _cmdRspWord1 uint32 = 0U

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

    /// Reusable 256-byte buffer for constructing MVM and MLD host commands.
    private var _cmdBuf[]uint8 = [256]uint8{}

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
        _auxQueueId = 0U
        _auxWriteIdx = 0U
        _auxQueueAllocated = false
        _apMgmtQueueId = 0U
        _apMgmtWriteIdx = 0U
        _apMgmtQueueAllocated = false
        _apDataQueueId = 0U
        _apDataWriteIdx = 0U
        _apDataQueueAllocated = false
        _rxReadIdx = 0U
        _rxFreeWriteIdx = 0U
        _aliveReceived = false
        _initCompleteReceived = false
        _mvmContextsConfigured = false
        _mvmStaConfigured = false
        _mvmAssocMarked = false
        _awaitCmdGroup = 0xFFU
        _awaitCmdId = 0xFFU
        _cmdRspReceived = false
        _cmdRspWord0 = 0U
        _cmdRspWord1 = 0U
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

    /// Synchronizes firmware MLD PHY, MAC, LINK, AUX/ROC, and peer STA contexts with <see cref="Ieee80211Station"/> and drains pending hardware RX and TX MPDUs.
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
            ConfigureMvmStationContexts(Ieee80211Station.ActiveChannel, tscHz)
            _mvmContextsConfigured = true
            _configuredChannel = Ieee80211Station.ActiveChannel
            didWork = true
        }
        if !Ieee80211Station.HasBssid && _mvmStaConfigured {
            _mvmStaConfigured = false
            _mvmAssocMarked = false
        }
        if Ieee80211Station.HasBssid && !_mvmStaConfigured {
            Ieee80211Station.CopyApBssid(_bssidTmp)
            ConfigureMvmApStaAndQueues(_bssidTmp, tscHz)
            _mvmStaConfigured = true
            didWork = true
        }
        if Ieee80211Station.AssocId != 0U && _mvmStaConfigured && !_mvmAssocMarked {
            MarkMvmAssociated(Ieee80211Station.AssocId)
            _mvmAssocMarked = true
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
        return didWork
    }

    /// Refreshes the MLD Remain-On-Channel window while actively scanning for the configured target SSID.
    /// @param tscHz Calibrated platform hardware timer frequency in Hz.
    public func RefreshActiveScanChannel(tscHz uint64) void {
        let _ = tscHz
        if HardwareDetected && FirmwareReady && _mvmContextsConfigured && !Ieee80211Station.HasBssid {
            RequestScanRoc(_configuredChannel)
        }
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
            SipAbi.IommuBindVmo(_devCap, _fwDmaVmo, FwDmaIovaBase, SipAbi.DmaReadWrite) != 0L {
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

    /// Sends unified MVM post-ALIVE initialization commands (`INIT_EXTENDED_CFG_CMD`, `NVM_ACCESS_COMPLETE`), awaits `INIT_COMPLETE_NOTIF`, and configures TX antennas.
    /// @param tscHz Calibrated platform hardware timer frequency in Hz.
    private func SendPostInitCommands(tscHz uint64) void {
        ZeroCmdBuf(16)
        WriteU32LeArr(_cmdBuf, 0, 0x00000002U)
        let _ = SubmitHostCommand(GroupSystem, CmdInitExtendedCfg, _cmdBuf, 4)

        ZeroCmdBuf(16)
        let _ = SubmitHostCommand(GroupRegNvm, CmdNvmAccessComplete, _cmdBuf, 4)

        let waitTicks = (tscHz * 500UL) / 1000UL
        let start = SipAbi.ReadTsc()
        while !_initCompleteReceived && (SipAbi.ReadTsc() - start) < waitTicks {
            let _ = DrainRxQueue()
            if _initCompleteReceived {
                break
            }
            var wIdx uint64 = 0UL
            let _ = SipAbi.WaitSetWait(0UL, IrqHandle, 1UL, SipAbi.WaitAny, (tscHz * 5UL) / 1000UL, out wIdx)
            AckInterruptCauses()
        }

        ZeroCmdBuf(16)
        WriteU32LeArr(_cmdBuf, 0, 0x00000003U)
        let _ = SubmitHostCommand(0U, CmdTxAntConfig, _cmdBuf, 4)
    }

    /// Configures firmware MLD PHY (v4), MAC (v2), LINK (v2), AUX station (v1), TVQM scan queue (v3), and Remain-On-Channel window (v3) for <paramref name="channel"/>.
    /// @param channel Target 802.11 channel number (for example 44 for 5 GHz 5,220 MHz).
    /// @param tscHz Calibrated platform hardware timer frequency in Hz.
    private func ConfigureMvmStationContexts(channel uint16, tscHz uint64) void {
        let is5Ghz = Ieee80211Station.Is5GhzChannel(channel)
        let band uint8 = if is5Ghz {
            0U
        } else {
            1U
        }

        ZeroCmdBuf(32)
        WriteU32LeArr(_cmdBuf, 0, 0U)
        WriteU32LeArr(
            _cmdBuf,
            4,
            if _mvmContextsConfigured {
                2U
            } else {
                1U
            }
        )
        WriteU32LeArr(_cmdBuf, 8, uint32(channel))
        _cmdBuf[12] = band
        _cmdBuf[13] = 0U
        _cmdBuf[14] = 0U
        _cmdBuf[15] = 0U
        WriteU32LeArr(_cmdBuf, 16, 0U)
        let _ = SubmitHostCommand(0U, CmdPhyContext, _cmdBuf, 32)

        if !_mvmContextsConfigured {
            SendMacConfigCmd(1U, 0x0000001CU, false, 0U)

            BuildLinkConfigCmd(1U, false, is5Ghz)
            let _ = SubmitHostCommand(GroupMacConf, CmdLinkConfig, _cmdBuf, 208)

            BuildLinkConfigCmd(2U, true, is5Ghz)
            let _ = SubmitHostCommand(GroupMacConf, CmdLinkConfig, _cmdBuf, 208)

            ZeroCmdBuf(16)
            WriteU32LeArr(_cmdBuf, 0, 1U)
            WriteU32LeArr(_cmdBuf, 4, 0U)
            var b int32 = 0
            while b < 6 {
                _cmdBuf[8 + b] = 0xFFU
                b = b + 1
            }
            let _ = SubmitHostCommand(GroupMacConf, CmdAuxSta, _cmdBuf, 16)

            if !_auxQueueAllocated {
                var qId uint16 = 0U
                var wrPtr uint16 = 0U
                if AllocateTvqmQueue(2U, MgmtTid, OffAuxBcTbl, OffAuxTfds, tscHz, out qId, out wrPtr) {
                    _auxQueueId = qId
                    _auxWriteIdx = wrPtr & uint16(TfhTxQueueSize - 1)
                    _auxQueueAllocated = true
                }
            }
        } else {
            BuildLinkConfigCmd(2U, true, is5Ghz)
            let _ = SubmitHostCommand(GroupMacConf, CmdLinkConfig, _cmdBuf, 208)
        }

        if !Ieee80211Station.HasBssid {
            RequestScanRoc(channel)
        }
    }

    /// Registers the latched access point BSSID via MLD `STA_CONFIG_CMD`, allocates AP management (`TID 15`) and QoS Data (`TID 0`) TVQM queues, and starts association session protection.
    /// @param bssid6 6-byte access point BSSID.
    /// @param tscHz Calibrated platform hardware timer frequency in Hz.
    private func ConfigureMvmApStaAndQueues(bssid6[]uint8, tscHz uint64) void {
        ZeroCmdBuf(36)
        WriteU32LeArr(_cmdBuf, 0, 3U)
        WriteU32LeArr(_cmdBuf, 4, 2U)
        let _ = SubmitHostCommand(GroupMacConf, CmdRoc, _cmdBuf, 36)

        SendPeerStaConfigCmd(bssid6, 0U)

        if !_apMgmtQueueAllocated {
            var qId uint16 = 0U
            var wrPtr uint16 = 0U
            if AllocateTvqmQueue(1U, MgmtTid, OffApMgmtBcTbl, OffApMgmtTfds, tscHz, out qId, out wrPtr) {
                _apMgmtQueueId = qId
                _apMgmtWriteIdx = wrPtr & uint16(TfhTxQueueSize - 1)
                _apMgmtQueueAllocated = true
            }
        }
        if !_apDataQueueAllocated {
            var qId uint16 = 0U
            var wrPtr uint16 = 0U
            if AllocateTvqmQueue(1U, 0U, OffApDataBcTbl, OffApDataTfds, tscHz, out qId, out wrPtr) {
                _apDataQueueId = qId
                _apDataWriteIdx = wrPtr & uint16(TfhTxQueueSize - 1)
                _apDataQueueAllocated = true
            }
        }

        ZeroCmdBuf(24)
        WriteU32LeArr(_cmdBuf, 0, 0U)
        WriteU32LeArr(_cmdBuf, 4, 1U)
        WriteU32LeArr(_cmdBuf, 8, 0U)
        WriteU32LeArr(_cmdBuf, 12, 500U)
        let _ = SubmitHostCommand(GroupMacConf, CmdSessionProt, _cmdBuf, 24)
    }

    /// Updates MLD `STA_CONFIG_CMD` and `MAC_CONFIG_CMD` with the AP-assigned association identifier so firmware maintains the BSS session.
    /// @param assocId 14-bit association identifier from Association Response.
    private func MarkMvmAssociated(assocId uint16) void {
        Ieee80211Station.CopyApBssid(_bssidTmp)
        SendPeerStaConfigCmd(_bssidTmp, assocId)
        SendMacConfigCmd(2U, 0x0000000CU, true, assocId)
    }

    /// Sends one MLD `ROC_CMD` (`ROC_ACTIVITY_P2P_TXRX`) keeping the radio tuned to <paramref name="channel"/> for active Probe Request scanning.
    /// @param channel Target 802.11 channel number.
    private func RequestScanRoc(channel uint16) void {
        let band uint8 = if Ieee80211Station.Is5GhzChannel(channel) {
            0U
        } else {
            1U
        }
        ZeroCmdBuf(36)
        WriteU32LeArr(_cmdBuf, 0, 1U)
        WriteU32LeArr(_cmdBuf, 4, 2U)
        WriteU32LeArr(_cmdBuf, 8, 1U)
        WriteU32LeArr(_cmdBuf, 12, uint32(channel))
        _cmdBuf[16] = band
        _cmdBuf[17] = 0U
        _cmdBuf[18] = 0U
        _cmdBuf[19] = 0U
        WriteMacArr(_cmdBuf, 20, Mac48)
        WriteU32LeArr(_cmdBuf, 28, 10U)
        WriteU32LeArr(_cmdBuf, 32, 500U)
        let _ = SubmitHostCommand(GroupMacConf, CmdRoc, _cmdBuf, 36)
    }

    /// Sends one MLD `MAC_CONFIG_CMD` (v2, 52 bytes) to add or update the BSS station MAC context.
    /// @param action Context action (`1`=ADD, `2`=MODIFY).
    /// @param filterFlags `MAC_CFG_FILTER_*` bitmask.
    /// @param isAssoc True once associated with an AP.
    /// @param assocId Assigned 14-bit association identifier, or 0.
    private func SendMacConfigCmd(action uint32, filterFlags uint32, isAssoc bool, assocId uint16) void {
        ZeroCmdBuf(52)
        WriteU32LeArr(_cmdBuf, 0, 0U)
        WriteU32LeArr(_cmdBuf, 4, action)
        WriteU32LeArr(_cmdBuf, 8, 5U)
        WriteMacArr(_cmdBuf, 12, Mac48)
        WriteU32LeArr(_cmdBuf, 20, filterFlags)
        _cmdBuf[36] = if isAssoc {
            1U
        } else {
            0U
        }
        WriteU16LeArr(_cmdBuf, 40, assocId)
        let _ = SubmitHostCommand(GroupMacConf, CmdMacConfig, _cmdBuf, 52)
    }

    /// Populates `_cmdBuf` with one 208-byte MLD `LINK_CONFIG_CMD` (v2) descriptor.
    /// @param action Context action (`1`=ADD inactive, `2`=MODIFY active).
    /// @param active True to activate the link on PHY context 0.
    /// @param is5Ghz True for 5 GHz OFDM-only basic rates, false for 2.4 GHz CCK+OFDM.
    private func BuildLinkConfigCmd(action uint32, active bool, is5Ghz bool) void {
        ZeroCmdBuf(208)
        WriteU32LeArr(_cmdBuf, 0, action)
        WriteU32LeArr(_cmdBuf, 4, 0U)
        WriteU32LeArr(_cmdBuf, 8, 0U)
        WriteU32LeArr(_cmdBuf, 12, 0U)
        WriteMacArr(_cmdBuf, 16, Mac48)
        WriteU32LeArr(
            _cmdBuf,
            24,
            if action == 2U {
                0x0000000FU
            } else {
                0U
            }
        )
        WriteU32LeArr(
            _cmdBuf,
            28,
            if active {
                1U
            } else {
                0U
            }
        )
        WriteU32LeArr(
            _cmdBuf,
            36,
            if is5Ghz {
                0U
            } else {
                0x0000000FU
            }
        )
        WriteU32LeArr(_cmdBuf, 40, 0x000000FFU)
        WriteU32LeArr(_cmdBuf, 48, 1U)
        WriteU32LeArr(_cmdBuf, 56, 1U)
        var ac int32 = 0
        while ac < 4 {
            let off = 60 + (ac * 8)
            WriteU16LeArr(_cmdBuf, off + 0, 15U)
            WriteU16LeArr(_cmdBuf, off + 2, 1023U)
            _cmdBuf[off + 4] = 2U
            _cmdBuf[off + 5] = uint8(1 << ac)
            WriteU16LeArr(_cmdBuf, off + 6, 0U)
            ac = ac + 1
        }
        WriteU32LeArr(_cmdBuf, 136, 100U)
        WriteU32LeArr(_cmdBuf, 140, 100U)
    }

    /// Sends one 96-byte MLD `STA_CONFIG_CMD` (v1) configuring peer AP station 0 on link 0.
    /// @param bssid6 6-byte access point BSSID.
    /// @param assocId Assigned 14-bit association identifier, or 0 prior to association.
    private func SendPeerStaConfigCmd(bssid6[]uint8, assocId uint16) void {
        ZeroCmdBuf(96)
        WriteU32LeArr(_cmdBuf, 0, 0U)
        WriteU32LeArr(_cmdBuf, 4, 0U)
        var i int32 = 0
        while i < 6 {
            _cmdBuf[8 + i] = bssid6[i]
            _cmdBuf[16 + i] = bssid6[i]
            i = i + 1
        }
        WriteU32LeArr(_cmdBuf, 24, 0U)
        WriteU32LeArr(_cmdBuf, 28, uint32(assocId))
        WriteU32LeArr(_cmdBuf, 48, 1U)
        WriteU32LeArr(_cmdBuf, 56, 6U)
        WriteU32LeArr(_cmdBuf, 60, 3U)
        i = 0
        while i < 20 {
            _cmdBuf[72 + i] = 0x07U
            i = i + 1
        }
        let _ = SubmitHostCommand(GroupMacConf, CmdStaConfig, _cmdBuf, 96)
    }

    /// Allocates one TVQM hardware TX queue via `SCD_QUEUE_CONFIG_CMD` (v3, 36 bytes) and returns the firmware-assigned queue ID and initial write pointer.
    /// @param staMask Bitmask of owning station IDs (`1 << sta_id`).
    /// @param tid Traffic identifier (`15` for management/non-QoS, `0` for QoS Data).
    /// @param bcOff Byte offset of the 2 KB Gen3 Byte-Count table inside `CtrlDmaIovaBase`.
    /// @param tfdOff Byte offset of the 32 KB 128-entry TFD ring inside `TxDmaIovaBase`.
    /// @param tscHz Calibrated platform hardware timer frequency in Hz.
    /// @param outQueueId Receives the firmware-assigned TVQM hardware queue number.
    /// @param outWritePtr Receives the initial hardware write pointer.
    /// @returns True when firmware allocated the queue without error flags.
    private func AllocateTvqmQueue(
        staMask uint32,
        tid uint8,
        bcOff uint64,
        tfdOff uint64,
        tscHz uint64,
        out outQueueId uint16,
        out outWritePtr uint16
    ) bool {
        outQueueId = 0U
        outWritePtr = 0U
        ZeroCmdBuf(36)
        WriteU32LeArr(_cmdBuf, 0, 0U)
        WriteU32LeArr(_cmdBuf, 4, staMask)
        _cmdBuf[8] = tid
        WriteU32LeArr(_cmdBuf, 12, 0U)
        WriteU32LeArr(_cmdBuf, 16, 4U)
        WriteU64LeArr(_cmdBuf, 20, CtrlDmaIovaBase + bcOff)
        WriteU64LeArr(_cmdBuf, 28, TxDmaIovaBase + tfdOff)
        var rsp0 uint32 = 0U
        var rsp1 uint32 = 0U
        if !SubmitHostCommandSync(GroupDataPath, CmdScdQueueConfig, _cmdBuf, 36, tscHz, out rsp0, out rsp1) {
            return false
        }
        let qNum = uint16(rsp0 & 0xFFFFU)
        let rspFlags = uint16((rsp0 >> 16) & 0xFFFFU)
        if rspFlags != 0U || qNum == 0U || qNum >= 512U {
            return false
        }
        outQueueId = qNum
        outWritePtr = uint16(rsp1 & 0xFFFFU)
        return true
    }

    /// Submits one MVM or MLD host command onto TFH Command Queue 0, updates its Gen3 Byte-Count entry, and rings `HBUS_TARG_WRPTR`.
    /// @param group Wide command group ID (`0` for legacy group 0, `0x02` System, `0x03` MacConf, `0x05` DataPath, `0x0C` RegNvm).
    /// @param cmdId Command opcode within <paramref name="group"/>.
    /// @param payload Command payload bytes.
    /// @param payLen Payload byte length (`0..256`).
    /// @returns True when submitted cleanly.
    private func SubmitHostCommand(group uint8, cmdId uint8, payload[]uint8, payLen int32) bool {
        if payLen < 0 || payLen > 256 {
            return false
        }
        let idx = uint64(_cmdWriteIdx)
        let slotOff = OffCmdSlots + ((idx & 31UL) * 512UL)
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

        let totalBytes = uint16((hdrLen + payLen) & 0x3FFF)
        SipAbi.WriteU16(CtrlDmaVirtBase + OffCmdBcTbl + (idx * 2UL), totalBytes)

        let tfdVirt = TxDmaVirtBase + OffCmdTfds + (idx * 256UL)
        SipAbi.MemZero(tfdVirt, 256UL)
        SipAbi.WriteU16(tfdVirt + 0UL, 1U)
        SipAbi.WriteU16(tfdVirt + 2UL, totalBytes)
        SipAbi.WriteU64(tfdVirt + 4UL, slotIova)
        SipAbi.MemoryFence()

        _cmdWriteIdx = (_cmdWriteIdx + 1U) & uint16(TfhTxQueueSize - 1)
        SipAbi.WriteU32(_mmioBase + HbusTargWrptr, uint32(_cmdWriteIdx))
        SipAbi.MemoryFence()
        return true
    }

    /// Submits one host command synchronously and awaits its matching RFH RXQ 0 response packet within 150 ms.
    /// @param group Wide command group ID.
    /// @param cmdId Command opcode within <paramref name="group"/>.
    /// @param payload Command payload bytes.
    /// @param payLen Payload byte length (`0..256`).
    /// @param tscHz Calibrated platform hardware timer frequency in Hz.
    /// @param outWord0 Receives response payload word 0 (`bufVirt + 8`).
    /// @param outWord1 Receives response payload word 1 (`bufVirt + 12`).
    /// @returns True when the matching response packet arrived within the timeout.
    private func SubmitHostCommandSync(
        group uint8,
        cmdId uint8,
        payload[]uint8,
        payLen int32,
        tscHz uint64,
        out outWord0 uint32,
        out outWord1 uint32
    ) bool {
        outWord0 = 0U
        outWord1 = 0U
        _awaitCmdGroup = group
        _awaitCmdId = cmdId
        _cmdRspReceived = false
        _cmdRspWord0 = 0U
        _cmdRspWord1 = 0U
        if !SubmitHostCommand(group, cmdId, payload, payLen) {
            _awaitCmdGroup = 0xFFU
            _awaitCmdId = 0xFFU
            return false
        }
        let timeout = (tscHz * 150UL) / 1000UL
        let start = SipAbi.ReadTsc()
        while !_cmdRspReceived && (SipAbi.ReadTsc() - start) < timeout {
            let _ = DrainRxQueue()
            if _cmdRspReceived {
                break
            }
            var wIdx uint64 = 0UL
            let _ = SipAbi.WaitSetWait(0UL, IrqHandle, 1UL, SipAbi.WaitAny, (tscHz * 5UL) / 1000UL, out wIdx)
            AckInterruptCauses()
        }
        _awaitCmdGroup = 0xFFU
        _awaitCmdId = 0xFFU
        if !_cmdRspReceived {
            return false
        }
        outWord0 = _cmdRspWord0
        outWord1 = _cmdRspWord1
        return true
    }

    /// Submits one 802.11 management, EAPOL, or CCMP-encrypted QoS Data MPDU wrapped in `iwl_tx_cmd_gen3` (`0x1C`) onto the matching TVQM queue.
    /// @param mpdu Raw 802.11 MPDU bytes.
    /// @param mpduLen Exact MPDU byte length.
    /// @returns True when enqueued onto a valid firmware-allocated TVQM queue.
    private func SubmitMpduTx(mpdu[]uint8, mpduLen int32) bool {
        if mpduLen < 24 || mpduLen > 1900 {
            return false
        }
        let isQosData = (mpdu[0] & 0x8CU) == 0x88U
        var qId uint16 = 0U
        var idx uint64 = 0UL
        var tfdBaseOff uint64 = 0UL
        var bcBaseOff uint64 = 0UL
        var slotGroupBase uint64 = 0UL
        var queueSel int32 = 0

        if !_mvmStaConfigured {
            if !_auxQueueAllocated {
                return false
            }
            qId = _auxQueueId
            idx = uint64(_auxWriteIdx)
            tfdBaseOff = OffAuxTfds
            bcBaseOff = OffAuxBcTbl
            slotGroupBase = 0UL
            queueSel = 0
        } else if isQosData {
            if !_apDataQueueAllocated {
                return false
            }
            qId = _apDataQueueId
            idx = uint64(_apDataWriteIdx)
            tfdBaseOff = OffApDataTfds
            bcBaseOff = OffApDataBcTbl
            slotGroupBase = 32UL
            queueSel = 2
        } else {
            if !_apMgmtQueueAllocated {
                return false
            }
            qId = _apMgmtQueueId
            idx = uint64(_apMgmtWriteIdx)
            tfdBaseOff = OffApMgmtTfds
            bcBaseOff = OffApMgmtBcTbl
            slotGroupBase = 16UL
            queueSel = 1
        }

        let slotIdx = slotGroupBase + (idx & 15UL)
        let slotOff = OffDataSlots + (slotIdx * 2048UL)
        let slotVirt = TxDmaVirtBase + slotOff
        let slotIova = TxDmaIovaBase + slotOff

        let cmdSeq = uint16(((uint32(qId) & 0xFFU) << 8) | uint32(idx & 0xFFUL))
        let txFlags uint16 = if isQosData {
            0x0003U
        } else {
            0x0007U
        }
        let rateFlags uint32 = if Ieee80211Station.Is5GhzChannel(_configuredChannel) {
            0x00004100U
        } else {
            0x00004000U
        }

        SipAbi.MemZero(slotVirt, 32UL)
        SipAbi.WriteU8(slotVirt + 0UL, CmdTx)
        SipAbi.WriteU8(slotVirt + 1UL, 0U)
        SipAbi.WriteU16(slotVirt + 2UL, cmdSeq)
        SipAbi.WriteU16(slotVirt + 4UL, uint16(mpduLen))
        SipAbi.WriteU16(slotVirt + 6UL, txFlags)
        SipAbi.WriteU32(slotVirt + 8UL, 0U)
        SipAbi.WriteU32(slotVirt + 20UL, rateFlags)
        var i int32 = 0
        while i < mpduLen {
            SipAbi.WriteU8(slotVirt + 32UL + uint64(i), mpdu[i])
            i = i + 1
        }

        let totalBytes = uint16((32 + mpduLen) & 0x3FFF)
        SipAbi.WriteU16(CtrlDmaVirtBase + bcBaseOff + (idx * 2UL), uint16(mpduLen & 0x3FFF))

        let tfdVirt = TxDmaVirtBase + tfdBaseOff + (idx * 256UL)
        SipAbi.MemZero(tfdVirt, 256UL)
        SipAbi.WriteU16(tfdVirt + 0UL, 1U)
        SipAbi.WriteU16(tfdVirt + 2UL, totalBytes)
        SipAbi.WriteU64(tfdVirt + 4UL, slotIova)
        SipAbi.MemoryFence()

        let nextIdx = uint16((idx + 1UL) & uint64(TfhTxQueueSize - 1))
        if queueSel == 0 {
            _auxWriteIdx = nextIdx
        } else if queueSel == 1 {
            _apMgmtWriteIdx = nextIdx
        } else {
            _apDataWriteIdx = nextIdx
        }
        SipAbi.WriteU32(_mmioBase + HbusTargWrptr, (uint32(qId) << 16) | uint32(nextIdx))
        SipAbi.MemoryFence()
        return true
    }

    /// Drains all completed descriptors from RFH RXQ 0, handling `UCODE_ALIVE_NTFY`, `INIT_COMPLETE_NOTIF`, synchronous command responses, and `REPLY_RX_MPDU_CMD` (v3/v5).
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
                let groupId = SipAbi.ReadU8(bufVirt + 5UL)
                if _awaitCmdId != 0xFFU && cmdId == _awaitCmdId && groupId == _awaitCmdGroup && pktLen >= 8 {
                    _cmdRspWord0 = SipAbi.ReadU32(bufVirt + 8UL)
                    _cmdRspWord1 = if pktLen >= 12 {
                        SipAbi.ReadU32(bufVirt + 12UL)
                    } else {
                        0U
                    }
                    _cmdRspReceived = true
                }
                if groupId == 0U && cmdId == CmdAliveNtfy && pktLen >= 12 {
                    let aliveStatus = SipAbi.ReadU16(bufVirt + 8UL)
                    if aliveStatus == 0xCAFEU {
                        _aliveReceived = true
                        if pktLen >= 132 {
                            _aliveSku0 = SipAbi.ReadU32(bufVirt + 124UL)
                            _aliveSku1 = SipAbi.ReadU32(bufVirt + 128UL)
                            _aliveSku2 = SipAbi.ReadU32(bufVirt + 132UL)
                        }
                    }
                } else if groupId == 0U && cmdId == CmdInitCompleteNtfy {
                    _initCompleteReceived = true
                } else if groupId == 0U && cmdId == CmdReplyRxMpdu && pktLen > 72 {
                    let rawMpduLen = int32(SipAbi.ReadU16(bufVirt + 8UL))
                    let macFlags1 = SipAbi.ReadU8(bufVirt + 10UL)
                    let macFlags2 = SipAbi.ReadU8(bufVirt + 11UL)
                    let rxCh = uint16(SipAbi.ReadU8(bufVirt + 50UL))
                    let rawOff int32 = 72
                    if rawMpduLen >= 24 && (rawOff + rawMpduLen) <= 4096 && rawMpduLen <= 2048 {
                        let fc0 = SipAbi.ReadU8(bufVirt + 72UL)
                        let fc1 = SipAbi.ReadU8(bufVirt + 73UL)
                        let isProtected = (fc1 & 0x40U) != 0U
                        let baseHdrLen = if (fc0 & 0x8CU) == 0x88U {
                            26
                        } else {
                            24
                        }
                        let ivLen = if isProtected {
                            8
                        } else {
                            0
                        }
                        let hdrPlusIv = baseHdrLen + ivLen
                        var cleanLen = rawMpduLen
                        if (macFlags2 & 0x20U) != 0U && rawMpduLen >= (hdrPlusIv + 2) {
                            var k int32 = 0
                            while k < hdrPlusIv {
                                _mpduBuf[k] = SipAbi.ReadU8(bufVirt + uint64(rawOff + k))
                                k = k + 1
                            }
                            let rem = rawMpduLen - hdrPlusIv - 2
                            var j int32 = 0
                            while j < rem {
                                _mpduBuf[hdrPlusIv + j] = SipAbi.ReadU8(bufVirt + uint64(rawOff + hdrPlusIv + 2 + j))
                                j = j + 1
                            }
                            cleanLen = rawMpduLen - 2
                        } else {
                            var k int32 = 0
                            while k < rawMpduLen {
                                _mpduBuf[k] = SipAbi.ReadU8(bufVirt + uint64(rawOff + k))
                                k = k + 1
                            }
                        }
                        let micCrcBytes = int32((macFlags1 & 0xF0U) >> 3)
                        if (micCrcBytes == 4 || (micCrcBytes >= 12 && isProtected)) && cleanLen > 28 {
                            cleanLen = cleanLen - 4
                        }
                        HwRxMpdus = HwRxMpdus + 1UL
                        Ieee80211Station.Process80211Rx(_mpduBuf, 0, cleanLen, rxCh)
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

    /// Decodes Intel `CSR_MAC_ADDR0` (bytes 0..3 big-endian) and `CSR_MAC_ADDR1` (bytes 4..5 big-endian) register words into a little-endian packed 48-bit Ethernet MAC.
    /// @param w0 Value read from `CSR_MAC_ADDR0_*`.
    /// @param w1 Value read from `CSR_MAC_ADDR1_*`.
    /// @returns Packed 48-bit MAC address.
    public func UnpackIntelMacWords(w0 uint32, w1 uint32) uint64 {
        let b0 = uint64((w0 >> 24) & 0xFFU)
        let b1 = uint64((w0 >> 16) & 0xFFU)
        let b2 = uint64((w0 >> 8) & 0xFFU)
        let b3 = uint64(w0 & 0xFFU)
        let b4 = uint64((w1 >> 8) & 0xFFU)
        let b5 = uint64(w1 & 0xFFU)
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

    /// Zeroes the first <paramref name="count"/> bytes of <see cref="_cmdBuf"/>.
    /// @param count Number of leading bytes to clear (`<= 256`).
    private func ZeroCmdBuf(count int32) void {
        var i int32 = 0
        while i < count {
            _cmdBuf[i] = 0U
            i = i + 1
        }
    }

    /// Writes a 16-bit unsigned integer little-endian into a byte array.
    /// @param dst Destination byte array.
    /// @param off Starting offset.
    /// @param val 16-bit value to write.
    private func WriteU16LeArr(dst[]uint8, off int32, val uint16) void {
        dst[off + 0] = uint8(val & 0xFFU)
        dst[off + 1] = uint8((val >> 8) & 0xFFU)
    }

    /// Writes a 32-bit unsigned integer little-endian into a byte array.
    /// @param dst Destination byte array.
    /// @param off Starting offset.
    /// @param val 32-bit value to write.
    private func WriteU32LeArr(dst[]uint8, off int32, val uint32) void {
        dst[off + 0] = uint8(val & 0xFFU)
        dst[off + 1] = uint8((val >> 8) & 0xFFU)
        dst[off + 2] = uint8((val >> 16) & 0xFFU)
        dst[off + 3] = uint8((val >> 24) & 0xFFU)
    }

    /// Writes a little-endian packed 48-bit Ethernet MAC into 6 consecutive bytes of <paramref name="dst"/>.
    /// @param dst Destination byte array.
    /// @param off Starting offset.
    /// @param mac48 Little-endian packed 48-bit MAC address.
    private func WriteMacArr(dst[]uint8, off int32, mac48 uint64) void {
        dst[off + 0] = uint8(mac48 & 0xFFUL)
        dst[off + 1] = uint8((mac48 >> 8) & 0xFFUL)
        dst[off + 2] = uint8((mac48 >> 16) & 0xFFUL)
        dst[off + 3] = uint8((mac48 >> 24) & 0xFFUL)
        dst[off + 4] = uint8((mac48 >> 32) & 0xFFUL)
        dst[off + 5] = uint8((mac48 >> 40) & 0xFFUL)
    }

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
