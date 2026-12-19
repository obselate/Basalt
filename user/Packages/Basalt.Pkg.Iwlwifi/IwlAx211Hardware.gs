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

    /// CSR Hardware RF Identifier register (`CSR_HW_RF_ID`).
    private const CsrHwRfId uint64 = 0x09CUL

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

    /// HBUS Target SRAM read address register (`HBUS_TARG_MEM_RADDR`).
    private const HbusTargMemRaddr uint64 = 0x40CUL

    /// HBUS Target SRAM read data register (`HBUS_TARG_MEM_RDAT`).
    private const HbusTargMemRdat uint64 = 0x41CUL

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

    /// MVM command ID for `SCAN_CFG_CMD` under `IWL_ALWAYS_LONG_GROUP` (`1`).
    private const CmdScanCfg uint8 = 0x0CU

    /// MVM command ID for `TX_CMD`.
    private const CmdTx uint8 = 0x1CU

    /// MVM legacy command ID for `SCD_QUEUE_CFG` when `SCD_QUEUE_CONFIG_CMD` v3+ is unavailable.
    private const CmdScdQueueCfgLegacy uint8 = 0x1DU

    /// MVM command ID for `PHY_CONFIGURATION_CMD`.
    private const CmdPhyConfig uint8 = 0x6AU

    /// MVM command ID for `POWER_TABLE_CMD`.
    private const CmdPowerTable uint8 = 0x77U

    /// MVM command ID for `TX_ANT_CONFIGURATION_CMD`.
    private const CmdTxAntConfig uint8 = 0x98U

    /// MVM command ID for `REPLY_RX_MPDU_CMD`.
    private const CmdReplyRxMpdu uint8 = 0xC1U

    /// MVM command ID for `MCC_UPDATE_CMD`.
    private const CmdMccUpdate uint8 = 0xC8U

    /// MVM wide command group for `IWL_ALWAYS_LONG_GROUP`.
    private const GroupAlwaysLong uint8 = 0x01U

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

    /// MAC configuration group command ID for MLD `STA_REMOVE_CMD`.
    private const CmdStaRemove uint8 = 0x0CU

    /// MAC configuration group command ID for MLD `ROC_CMD`.
    private const CmdRoc uint8 = 0x0EU

    /// MAC configuration group notification ID for MLD `ROC_NOTIF`.
    private const CmdRocNotif uint8 = 0xF8U

    /// MVM wide command group for `DATA_PATH_GROUP`.
    private const GroupDataPath uint8 = 0x05U

    /// Data-path command ID for `RLC_CONFIG_CMD`.
    private const CmdRlcConfig uint8 = 0x08U

    /// Data-path command ID for `SCD_QUEUE_CONFIG_CMD`.
    private const CmdScdQueueConfig uint8 = 0x17U

    /// MVM wide command group for `REGULATORY_AND_NVM_GROUP`.
    private const GroupRegNvm uint8 = 0x0CU

    /// Regulatory/NVM group command ID for `NVM_ACCESS_COMPLETE`.
    private const CmdNvmAccessComplete uint8 = 0x00U

    /// Regulatory/NVM group notification ID for `PNVM_INIT_COMPLETE_NTFY`.
    private const CmdPnvmInitCompleteNtfy uint8 = 0xFEU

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

    /// Diagnostic RF identifier read from `CSR_HW_RF_ID` (`0x09C`).
    public var HwRfId uint32 = 0U

    /// True when the PNVM handshake completed (`PNVM_INIT_COMPLETE_NTFY` received or not required).
    public var PnvmInitOk bool = false

    /// True when firmware reported `INIT_COMPLETE_NOTIF` (`0x04`).
    public var InitCompleteOk bool = false

    /// Packed `(group << 24) | (cmd << 16) | (status & 0xFFFF)` of the most recent failed or timed-out host command, or 0.
    public var LastCmdErr uint32 = 0U

    /// Packed `(group << 24) | (cmd << 16) | (status & 0xFFFF)` of the first failed or timed-out host command, or 0.
    public var FirstCmdErr uint32 = 0U

    /// Packed `(group << 24) | (cmd << 16) | (payLen & 0xFFFF)` of the host command active when `CSR_INT_BIT_SW_ERR` first fired, or 0.
    public var FwSwErrCmd uint32 = 0U

    /// Firmware SYSASSERT `error_id` read from UMAC or LMAC1 SRAM error table when `CSR_INT_BIT_SW_ERR` fired, or 0.
    public var FwAssertId uint32 = 0U

    /// Firmware SYSASSERT `ilink2` PC read from UMAC or LMAC1 SRAM error table when `CSR_INT_BIT_SW_ERR` fired, or 0.
    public var FwAssertPc uint32 = 0U

    /// Firmware SYSASSERT `cmd_header` or `hcmd` read from UMAC or LMAC1 SRAM error table when `CSR_INT_BIT_SW_ERR` fired, or 0.
    public var FwAssertCmd uint32 = 0U

    /// True after `CSR_INT_BIT_SW_ERR` (bit 25) was observed, halting further command submission to preserve crash state.
    public var FwCrashed bool = false

    /// Firmware-assigned TVQM hardware queue ID for the AUX scan station, or 0.
    public var AuxQueueId uint16 = 0U

    /// Count of successful `ROC_NOTIF` start events received from firmware.
    public var RocStartCount uint32 = 0U

    /// Most recent `REPLY_TX` (`0x1C`) completion status word observed from firmware, or 0.
    public var LastTxStatus uint32 = 0U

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

    /// True after `PNVM_INIT_COMPLETE_NTFY` (`0x0C, 0xFE`) was received.
    private var _pnvmCompleteReceived bool = false

    /// True after `INIT_COMPLETE_NOTIF` (`0x04`) was received.
    private var _initCompleteReceived bool = false

    /// True after MLD PHY, MAC, LINK, and AUX contexts have been created in firmware.
    private var _mvmContextsConfigured bool = false

    /// True after the associated BSSID peer station and AP TX queues have been configured in firmware.
    private var _mvmStaConfigured bool = false

    /// True after `MAC_CONFIG_CMD` and `STA_CONFIG_CMD` were updated with the AP-assigned AID.
    private var _mvmAssocMarked bool = false

    /// True when the current programmed PHY context is on the 5 GHz band.
    private var _configuredIs5Ghz bool = false

    /// Current LMAC index programmed into `AUX_STA_CMD`.
    private var _auxLmacId uint32 = 0U

    /// True while an active Remain-On-Channel scan request has been submitted and not yet cancelled.
    private var _rocActive bool = false

    /// True once firmware signaled `ROC_NOTIF` with `success != 0` and `started != 0` for the current ROC window.
    private var _rocStarted bool = false

    /// True while PHY context 0 and active Link 0 are bound for AP authentication, association, or connected traffic.
    private var _phyLinkActive bool = false

    /// Packed `(group << 24) | (cmd << 16) | (payLen & 0xFFFF)` of the most recently submitted host command.
    private var _lastSubmittedCmdTag uint32 = 0U

    /// Firmware SRAM address of LMAC1 `iwl_error_event_table` reported in `UCODE_ALIVE_NTFY`, or 0.
    private var _lmac1ErrTableAddr uint32 = 0U

    /// Firmware SRAM address of UMAC `iwl_umac_error_event_table` reported in `UCODE_ALIVE_NTFY`, or 0.
    private var _umacErrTableAddr uint32 = 0U

    /// Wide command group awaited by <see cref="SubmitHostCommandSync"/> (`0xFF` when idle).
    private var _awaitCmdGroup uint8 = 0xFFU

    /// Command opcode awaited by <see cref="SubmitHostCommandSync"/> (`0xFF` when idle).
    private var _awaitCmdId uint8 = 0xFFU

    /// True after <see cref="DrainRxQueue"/> captured the matching synchronous command response.
    private var _cmdRspReceived bool = false

    /// Total RX packet byte length captured for the matching synchronous command response.
    private var _cmdRspLen int32 = 0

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
        HwRfId = 0U
        PnvmInitOk = false
        InitCompleteOk = false
        LastCmdErr = 0U
        FirstCmdErr = 0U
        FwSwErrCmd = 0U
        FwAssertId = 0U
        FwAssertPc = 0U
        FwAssertCmd = 0U
        FwCrashed = false
        AuxQueueId = 0U
        RocStartCount = 0U
        LastTxStatus = 0U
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
        _pnvmCompleteReceived = false
        _initCompleteReceived = false
        _mvmContextsConfigured = false
        _mvmStaConfigured = false
        _mvmAssocMarked = false
        _configuredIs5Ghz = false
        _auxLmacId = 0U
        _rocActive = false
        _rocStarted = false
        _phyLinkActive = false
        _lastSubmittedCmdTag = 0U
        _lmac1ErrTableAddr = 0U
        _umacErrTableAddr = 0U
        _awaitCmdGroup = 0xFFU
        _awaitCmdId = 0xFFU
        _cmdRspReceived = false
        _cmdRspLen = 0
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
        HwRfId = SipAbi.ReadU32(_mmioBase + CsrHwRfId)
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
            SendPostInitCommands(tscHz)
            FirmwareReady = _aliveReceived && _initCompleteReceived
            return FirmwareReady
        }
        return false
    }

    /// Synchronizes firmware MLD PHY, MAC, LINK, AUX/ROC, and peer STA contexts with <see cref="Ieee80211Station"/> and drains pending hardware RX and TX MPDUs.
    /// @param tscHz Calibrated platform hardware timer frequency in Hz.
    /// @returns True when at least one RX or TX MPDU was processed.
    public func PollAndSync(tscHz uint64) bool {
        if !HardwareDetected || !FirmwareReady || FwCrashed {
            return false
        }
        var didWork = false
        if DrainRxQueue() {
            didWork = true
        }
        AckInterruptCauses()
        CaptureSwErrorIfPresent(tscHz)
        if FwCrashed {
            return didWork
        }
        let scanHopNeeded = !Ieee80211Station.HasBssid && _configuredChannel != Ieee80211Station.ActiveChannel
        if Ieee80211Station.TargetConfigured && (!_mvmContextsConfigured || scanHopNeeded) {
            ConfigureMvmStationContexts(Ieee80211Station.ActiveChannel, tscHz)
            didWork = true
        }
        if !Ieee80211Station.HasBssid && _mvmStaConfigured {
            ResetApAssociation(tscHz)
            didWork = true
        }
        if Ieee80211Station.HasBssid && !_mvmStaConfigured {
            Ieee80211Station.CopyApBssid(_bssidTmp)
            ConfigureMvmApStaAndQueues(_bssidTmp, tscHz)
            _mvmStaConfigured = true
            didWork = true
        }
        if Ieee80211Station.AssocId != 0U && _mvmStaConfigured && !_mvmAssocMarked {
            MarkMvmAssociated(Ieee80211Station.AssocId, tscHz)
            _mvmAssocMarked = true
            didWork = true
        }
        while !FwCrashed && Ieee80211Station.PendingTxCount() > 0 {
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
        CaptureSwErrorIfPresent(tscHz)
        return didWork
    }

    /// Refreshes the MLD Remain-On-Channel window while actively scanning for the configured target SSID.
    /// @param tscHz Calibrated platform hardware timer frequency in Hz.
    public func RefreshActiveScanChannel(tscHz uint64) void {
        if HardwareDetected && FirmwareReady && _mvmContextsConfigured && !Ieee80211Station.HasBssid {
            RequestScanRoc(_configuredChannel, tscHz)
        }
    }

    /// Clears firmware peer-station association state, removes AP TVQM queues and active PHY/LINK bindings, and restores unassociated scan RX filters so the station can re-scan cleanly.
    /// @param tscHz Calibrated platform hardware timer frequency in Hz.
    public func ResetApAssociation(tscHz uint64) void {
        if !HardwareDetected || !FirmwareReady || !_mvmContextsConfigured || FwCrashed {
            _mvmStaConfigured = false
            _mvmAssocMarked = false
            return
        }
        if _apDataQueueAllocated {
            RemoveTvqmQueue(1U, 0U, tscHz)
            _apDataQueueAllocated = false
            _apDataQueueId = 0U
        }
        if _apMgmtQueueAllocated {
            RemoveTvqmQueue(1U, MgmtTid, tscHz)
            _apMgmtQueueAllocated = false
            _apMgmtQueueId = 0U
        }
        if _mvmStaConfigured {
            ZeroCmdBuf(4)
            WriteU32LeArr(_cmdBuf, 0, 0U)
            let _ = ExecHostCmdSync(GroupMacConf, CmdStaRemove, 0U, _cmdBuf, 4, tscHz)
        }
        if _phyLinkActive {
            BuildLinkConfigCmd(2U, 0U, 0x00000001U, false, _configuredIs5Ghz, false)
            let _ = ExecHostCmdSync(GroupMacConf, CmdLinkConfig, 0U, _cmdBuf, 208, tscHz)
            BuildLinkConfigRemoveCmd()
            let _ = ExecHostCmdSync(GroupMacConf, CmdLinkConfig, 0U, _cmdBuf, 208, tscHz)
            BuildLinkConfigAddCmd()
            let _ = ExecHostCmdSync(GroupMacConf, CmdLinkConfig, 0U, _cmdBuf, 208, tscHz)
            ApplyPhyContext(_configuredChannel, 3U, tscHz)
            _phyLinkActive = false
        }
        _mvmStaConfigured = false
        _mvmAssocMarked = false
        SendMacConfigCmd(2U, 0x0000000CU, false, 0U, tscHz)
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
            SipServiceProtocol.DirOpAcquirePciDevice,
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

        if _aliveSku0 != 0U || _aliveSku1 != 0U || _aliveSku2 != 0U {
            StageAndNotifyPnvm(pnvmVirt, pnvmIova, pnvmStageCap, scratchVirt, tscHz)
        } else {
            PnvmInitOk = true
        }
        return true
    }

    /// Scans loaded `.pnvm` TLVs for the matching SKU and hardware type section, stages payloads into DMA DRAM when available, unconditionally rings the PNVM doorbell for non-zero SKU IDs, and awaits `PNVM_INIT_COMPLETE_NTFY`.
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
        var rawTotal uint32 = 0U
        if IwlAx211Firmware.PnvmLoaded && pnvmStageCap >= 8192UL {
            let baseAddr = IwlAx211Firmware.PnvmBaseAddr
            let totalLen = IwlAx211Firmware.PnvmByteLen
            var chosenValOff uint64 = FindPnvmSkuStart(baseAddr, totalLen, true, true)
            if chosenValOff >= totalLen {
                chosenValOff = FindPnvmSkuStart(baseAddr, totalLen, true, false)
            }
            if chosenValOff >= totalLen {
                chosenValOff = FindPnvmSkuStart(baseAddr, totalLen, false, true)
            }
            if chosenValOff >= totalLen {
                chosenValOff = FindPnvmSkuStart(baseAddr, totalLen, false, false)
            }
            if chosenValOff < totalLen {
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
            }
        }

        if rawTotal > 0U {
            SipAbi.WriteU64(scratchVirt + 0x10UL, pnvmIova)
            SipAbi.WriteU32(scratchVirt + 0x18UL, rawTotal)
        } else {
            SipAbi.WriteU64(scratchVirt + 0x10UL, 0UL)
            SipAbi.WriteU32(scratchVirt + 0x18UL, 0U)
        }
        SipAbi.MemoryFence()
        _pnvmCompleteReceived = false
        if GrabNicAccess(tscHz) {
            WriteUmacPrph(UregDoorbellToIsr6, 0x00100000U)
            ReleaseNicAccess()
        }

        let waitTicks = (tscHz * 500UL) / 1000UL
        let start = SipAbi.ReadTsc()
        while !_pnvmCompleteReceived && (SipAbi.ReadTsc() - start) < waitTicks {
            let _ = DrainRxQueue()
            if _pnvmCompleteReceived {
                break
            }
            var wIdx uint64 = 0UL
            let _ = SipAbi.WaitSetWait(0UL, IrqHandle, 1UL, SipAbi.WaitAny, (tscHz * 5UL) / 1000UL, out wIdx)
            AckInterruptCauses()
        }
        PnvmInitOk = _pnvmCompleteReceived
    }

    /// Locates the first TLV offset immediately following a matching `TlvPnvmSku` header inside `.pnvm`.
    /// @param baseAddr Virtual base address of the mapped `.pnvm` image.
    /// @param totalLen Byte length of the mapped `.pnvm` image.
    /// @param exactSku True to require an exact match against `_aliveSku0..2`, or false to match any SKU header.
    /// @param requireHwMatch True to require a matching `IWL_UCODE_TLV_HW_TYPE` (`mac_type`, `rf_id`) inside the section.
    /// @returns Byte offset after the matching `TlvPnvmSku` TLV, or <paramref name="totalLen"/> if none matched.
    private func FindPnvmSkuStart(baseAddr uint64, totalLen uint64, exactSku bool, requireHwMatch bool) uint64 {
        if exactSku && _aliveSku0 == 0U && _aliveSku1 == 0U && _aliveSku2 == 0U {
            return totalLen
        }
        let targetMacType = uint16((HwRev >> 4) & 0x0FFFU)
        let targetRfType = uint16((HwRfId >> 12) & 0x0FFFU)
        var off uint64 = 0UL
        var inCandidate = false
        var hwMatched = !requireHwMatch
        var hasData = false
        var candidateStart = totalLen
        while (off + 8UL) <= totalLen {
            let tlvType = SipAbi.ReadU32(baseAddr + off + 0UL)
            let tlvLen = uint64(SipAbi.ReadU32(baseAddr + off + 4UL))
            let valOff = off + 8UL
            if (valOff + tlvLen) > totalLen {
                break
            }
            if tlvType == IwlAx211Firmware.TlvPnvmSku && tlvLen >= 12UL {
                if inCandidate && hwMatched && hasData {
                    return candidateStart
                }
                let s0 = SipAbi.ReadU32(baseAddr + valOff + 0UL)
                let s1 = SipAbi.ReadU32(baseAddr + valOff + 4UL)
                let s2 = SipAbi.ReadU32(baseAddr + valOff + 8UL)
                let nextOff = valOff + ((tlvLen + 3UL) & 0xFFFFFFFFFFFFFFFCUL)
                if exactSku {
                    inCandidate = s0 == _aliveSku0 && s1 == _aliveSku1 && s2 == _aliveSku2
                } else {
                    inCandidate = true
                }
                hwMatched = !requireHwMatch
                hasData = false
                candidateStart = nextOff
            } else if inCandidate && tlvType == IwlAx211Firmware.TlvHwType && tlvLen >= 4UL {
                let macType = SipAbi.ReadU16(baseAddr + valOff + 0UL)
                let rfType = SipAbi.ReadU16(baseAddr + valOff + 2UL)
                if macType == targetMacType && rfType == targetRfType {
                    hwMatched = true
                }
            } else if inCandidate && tlvType == IwlAx211Firmware.TlvSecRt && tlvLen > 4UL {
                if SipAbi.ReadU32(baseAddr + valOff) != 0xDDDDEEEEU {
                    hasData = true
                    if hwMatched {
                        return candidateStart
                    }
                }
            }
            off = valOff + ((tlvLen + 3UL) & 0xFFFFFFFFFFFFFFFCUL)
        }
        if inCandidate && hwMatched && hasData {
            return candidateStart
        }
        return totalLen
    }

    /// Sends unified MVM post-ALIVE initialization commands synchronously, awaits `INIT_COMPLETE_NOTIF`, and configures TX antennas, CAM power, LAR regulatory domain, and UMAC scan config.
    /// @param tscHz Calibrated platform hardware timer frequency in Hz.
    private func SendPostInitCommands(tscHz uint64) void {
        _initCompleteReceived = false
        ZeroCmdBuf(16)
        WriteU32LeArr(_cmdBuf, 0, 0x00000002U)
        let _ = ExecHostCmdSync(GroupSystem, CmdInitExtendedCfg, 0U, _cmdBuf, 4, tscHz)

        ZeroCmdBuf(16)
        let _ = ExecHostCmdSync(GroupRegNvm, CmdNvmAccessComplete, 0U, _cmdBuf, 4, tscHz)

        let totalWait = (tscHz * 1500UL) / 1000UL
        let phyFallbackWait = (tscHz * 300UL) / 1000UL
        var sentPhyFallback = false
        let start = SipAbi.ReadTsc()
        while !_initCompleteReceived && (SipAbi.ReadTsc() - start) < totalWait {
            let _ = DrainRxQueue()
            if _initCompleteReceived {
                break
            }
            if !sentPhyFallback && (SipAbi.ReadTsc() - start) >= phyFallbackWait {
                sentPhyFallback = true
                let phyCfgVer = IwlAx211Firmware.LookupCmdVer(0U, CmdPhyConfig, 3U)
                let phyCfgLen = if phyCfgVer >= 3U {
                    28
                } else {
                    12
                }
                ZeroCmdBuf(phyCfgLen)
                WriteU32LeArr(_cmdBuf, 0, IwlAx211Firmware.PhySku)
                WriteU32LeArr(_cmdBuf, 4, IwlAx211Firmware.CalibFlowTrigger)
                WriteU32LeArr(_cmdBuf, 8, IwlAx211Firmware.CalibEventTrigger)
                let _ = ExecHostCmdSync(0U, CmdPhyConfig, 0U, _cmdBuf, phyCfgLen, tscHz)
            }
            var wIdx uint64 = 0UL
            let _ = SipAbi.WaitSetWait(0UL, IrqHandle, 1UL, SipAbi.WaitAny, (tscHz * 5UL) / 1000UL, out wIdx)
            AckInterruptCauses()
        }
        InitCompleteOk = _initCompleteReceived
        if !InitCompleteOk {
            return
        }

        ZeroCmdBuf(16)
        WriteU32LeArr(_cmdBuf, 0, IwlAx211Firmware.ValidTxAnt)
        let _ = ExecHostCmdSync(0U, CmdTxAntConfig, 0U, _cmdBuf, 4, tscHz)

        ZeroCmdBuf(4)
        let _ = ExecHostCmdSync(0U, CmdPowerTable, 0U, _cmdBuf, 4, tscHz)

        ZeroCmdBuf(28)
        WriteU16LeArr(_cmdBuf, 0, 0x5A5AU)
        _cmdBuf[2] = 0x10U
        var mccW0 uint32 = 0U
        var mccW1 uint32 = 0U
        if SubmitHostCommandSync(0U, CmdMccUpdate, 0U, _cmdBuf, 28, tscHz, out mccW0, out mccW1) {
            if _cmdRspLen >= 8 && mccW0 >= 2U {
                RecordCmdError((uint32(CmdMccUpdate) << 16) | (mccW0 & 0xFFFFU))
            }
        }

        let scanVer = IwlAx211Firmware.LookupCmdVer(0U, CmdScanCfg, 5U)
        ZeroCmdBuf(12)
        if scanVer < 5U {
            _cmdBuf[2] = 0xFFU
        }
        WriteU32LeArr(_cmdBuf, 4, IwlAx211Firmware.ValidTxAnt)
        WriteU32LeArr(_cmdBuf, 8, IwlAx211Firmware.ValidRxAnt)
        let _ = ExecHostCmdSync(GroupAlwaysLong, CmdScanCfg, 0U, _cmdBuf, 12, tscHz)
    }

    /// Computes the firmware LMAC index for the requested band under CDB (`0` for 2.4 GHz or non-CDB, `1` for 5 GHz on CDB).
    /// @param is5Ghz True for 5 GHz channels, false for 2.4 GHz.
    /// @returns LMAC index (`0` or `1`).
    private func GetLmacId(is5Ghz bool) uint32 -> if IwlAx211Firmware.HasCdbSupport && is5Ghz {
        1U
    } else {
        0U
    }

    /// Computes the firmware RX chain bitmask (`rxchain_info`) enabling all valid RX antennas with 2-chain diversity.
    /// @returns Encoded `PHY_RX_CHAIN_*` bitmask.
    private func BuildRxChainInfo() uint32 -> ((IwlAx211Firmware.ValidRxAnt & 0x07U) << 1) | (2U << 10) | (2U << 12)

    /// Applies one `PHY_CONTEXT_CMD` action (`1`=ADD, `2`=MODIFY, `3`=REMOVE) and companion `RLC_CONFIG_CMD` v2 when required by firmware.
    /// @param channel Target 802.11 channel number.
    /// @param action Context action (`1`=ADD, `2`=MODIFY, `3`=REMOVE).
    /// @param tscHz Calibrated platform hardware timer frequency in Hz.
    private func ApplyPhyContext(channel uint16, action uint32, tscHz uint64) void {
        let is5Ghz = Ieee80211Station.Is5GhzChannel(channel)
        let band uint8 = if is5Ghz {
            0U
        } else {
            1U
        }
        let phyVer = IwlAx211Firmware.LookupCmdVer(0U, CmdPhyContext, 4U)
        let rlcVer = IwlAx211Firmware.LookupCmdVer(GroupDataPath, CmdRlcConfig, 2U)
        let rxChain = BuildRxChainInfo()

        ZeroCmdBuf(32)
        WriteU32LeArr(_cmdBuf, 0, 0U)
        WriteU32LeArr(_cmdBuf, 4, action)
        WriteU32LeArr(_cmdBuf, 8, uint32(channel))
        _cmdBuf[12] = band
        _cmdBuf[13] = 0U
        _cmdBuf[14] = 0U
        _cmdBuf[15] = 0U
        WriteU32LeArr(
            _cmdBuf,
            16,
            if phyVer <= 4U {
                GetLmacId(is5Ghz)
            } else {
                0U
            }
        )
        if phyVer <= 3U && rlcVer < 2U {
            WriteU32LeArr(_cmdBuf, 20, rxChain)
        }
        if phyVer >= 5U {
            _cmdBuf[28] = 4U
        }
        let _ = ExecHostCmdSync(0U, CmdPhyContext, 0U, _cmdBuf, 32, tscHz)

        if action != 3U && rlcVer == 2U {
            ZeroCmdBuf(32)
            WriteU32LeArr(_cmdBuf, 0, 0U)
            WriteU32LeArr(_cmdBuf, 4, rxChain)
            let _ = ExecHostCmdSync(GroupDataPath, CmdRlcConfig, 2U, _cmdBuf, 32, tscHz)
        }
    }

    /// Configures firmware MLD MAC, inactive LINK, AUX station, TVQM scan queue, and Remain-On-Channel scanning window for <paramref name="channel"/> without activating a conflicting unassociated link.
    /// @param channel Target 802.11 channel number (for example 1, 6, 11, or 44).
    /// @param tscHz Calibrated platform hardware timer frequency in Hz.
    private func ConfigureMvmStationContexts(channel uint16, tscHz uint64) void {
        let is5Ghz = Ieee80211Station.Is5GhzChannel(channel)
        let lmacId = GetLmacId(is5Ghz)

        if !_mvmContextsConfigured {
            SendMacConfigCmd(1U, 0x0000000CU, false, 0U, tscHz)
            BuildLinkConfigAddCmd()
            let _ = ExecHostCmdSync(GroupMacConf, CmdLinkConfig, 0U, _cmdBuf, 208, tscHz)

            SendAuxStaCmd(lmacId, tscHz)
            _auxLmacId = lmacId

            if !_auxQueueAllocated {
                var qId uint16 = 0U
                var wrPtr uint16 = 0U
                if AllocateTvqmQueue(2U, MgmtTid, OffAuxBcTbl, OffAuxTfds, tscHz, out qId, out wrPtr) {
                    _auxQueueId = qId
                    AuxQueueId = qId
                    _auxWriteIdx = wrPtr & uint16(TfhTxQueueSize - 1)
                    _auxQueueAllocated = true
                }
            }
            _mvmContextsConfigured = true
        } else if lmacId != _auxLmacId {
            CancelScanRoc(tscHz)
            if _auxQueueAllocated {
                RemoveTvqmQueue(2U, MgmtTid, tscHz)
                _auxQueueAllocated = false
                _auxQueueId = 0U
                AuxQueueId = 0U
            }
            ZeroCmdBuf(4)
            WriteU32LeArr(_cmdBuf, 0, 1U)
            let _ = ExecHostCmdSync(GroupMacConf, CmdStaRemove, 0U, _cmdBuf, 4, tscHz)
            SendAuxStaCmd(lmacId, tscHz)
            _auxLmacId = lmacId
            var qId uint16 = 0U
            var wrPtr uint16 = 0U
            if AllocateTvqmQueue(2U, MgmtTid, OffAuxBcTbl, OffAuxTfds, tscHz, out qId, out wrPtr) {
                _auxQueueId = qId
                AuxQueueId = qId
                _auxWriteIdx = wrPtr & uint16(TfhTxQueueSize - 1)
                _auxQueueAllocated = true
            }
        }

        _configuredChannel = channel
        _configuredIs5Ghz = is5Ghz

        if !Ieee80211Station.HasBssid {
            RequestScanRoc(channel, tscHz)
        }
    }

    /// Sends one 16-byte MLD `AUX_STA_CMD` configuring auxiliary station 1 on <paramref name="lmacId"/> with zeroed `mac_addr` matching `iwlmvm`.
    /// @param lmacId Target LMAC index (`0` or `1`).
    /// @param tscHz Calibrated platform hardware timer frequency in Hz.
    private func SendAuxStaCmd(lmacId uint32, tscHz uint64) void {
        ZeroCmdBuf(16)
        WriteU32LeArr(_cmdBuf, 0, 1U)
        WriteU32LeArr(_cmdBuf, 4, lmacId)
        let _ = ExecHostCmdSync(GroupMacConf, CmdAuxSta, 0U, _cmdBuf, 16, tscHz)
    }

    /// Activates PHY context 0 and Link 0 on the AP channel, registers the latched access point BSSID via MLD `STA_CONFIG_CMD`, allocates AP management (`TID 15`) and QoS Data (`TID 0`) TVQM queues, and starts association session protection.
    /// @param bssid6 6-byte access point BSSID.
    /// @param tscHz Calibrated platform hardware timer frequency in Hz.
    private func ConfigureMvmApStaAndQueues(bssid6[]uint8, tscHz uint64) void {
        CancelScanRoc(tscHz)
        let targetCh = Ieee80211Station.ActiveChannel
        let is5Ghz = Ieee80211Station.Is5GhzChannel(targetCh)
        _configuredChannel = targetCh
        _configuredIs5Ghz = is5Ghz

        if !_phyLinkActive {
            ApplyPhyContext(targetCh, 1U, tscHz)
            BuildLinkConfigCmd(2U, 0U, 0U, false, is5Ghz, false)
            let _ = ExecHostCmdSync(GroupMacConf, CmdLinkConfig, 0U, _cmdBuf, 208, tscHz)
            BuildLinkConfigCmd(2U, 0U, 0x00000003U, true, is5Ghz, false)
            let _ = ExecHostCmdSync(GroupMacConf, CmdLinkConfig, 0U, _cmdBuf, 208, tscHz)
            _phyLinkActive = true
        }

        SendPeerStaConfigCmd(bssid6, 0U, tscHz)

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
        let _ = ExecHostCmdSync(GroupMacConf, CmdSessionProt, 0U, _cmdBuf, 24, tscHz)
    }

    /// Updates MLD `STA_CONFIG_CMD`, `MAC_CONFIG_CMD`, and EDCA QoS parameters in `LINK_CONFIG_CMD` with the AP-assigned association identifier so firmware maintains the BSS session.
    /// @param assocId 14-bit association identifier from Association Response.
    /// @param tscHz Calibrated platform hardware timer frequency in Hz.
    private func MarkMvmAssociated(assocId uint16, tscHz uint64) void {
        Ieee80211Station.CopyApBssid(_bssidTmp)
        SendPeerStaConfigCmd(_bssidTmp, assocId, tscHz)
        SendMacConfigCmd(2U, 0x0000000CU, true, assocId, tscHz)
        BuildLinkConfigCmd(2U, 0U, 0x00000008U, true, _configuredIs5Ghz, true)
        let _ = ExecHostCmdSync(GroupMacConf, CmdLinkConfig, 0U, _cmdBuf, 208, tscHz)
    }

    /// Cancels any active Remain-On-Channel (`ROC_ACTIVITY_HOTSPOT`) request before channel hops or AP association.
    /// @param tscHz Calibrated platform hardware timer frequency in Hz.
    private func CancelScanRoc(tscHz uint64) void {
        if !_rocActive {
            return
        }
        let rocVer = IwlAx211Firmware.LookupCmdVer(GroupMacConf, CmdRoc, 5U)
        let rocLen = if rocVer >= 6U {
            44
        } else {
            36
        }
        ZeroCmdBuf(rocLen)
        WriteU32LeArr(_cmdBuf, 0, 3U)
        WriteU32LeArr(_cmdBuf, 4, 0U)
        let _ = ExecHostCmdSync(GroupMacConf, CmdRoc, 0U, _cmdBuf, rocLen, tscHz)
        _rocActive = false
        _rocStarted = false
    }

    /// Sends one MLD `ROC_CMD` (`ROC_ACTIVITY_HOTSPOT = 0`) keeping the radio tuned to <paramref name="channel"/> for active Probe Request scanning and awaits `ROC_NOTIF` start up to 30 ms.
    /// @param channel Target 802.11 channel number.
    /// @param tscHz Calibrated platform hardware timer frequency in Hz.
    private func RequestScanRoc(channel uint16, tscHz uint64) void {
        CancelScanRoc(tscHz)
        let band uint8 = if Ieee80211Station.Is5GhzChannel(channel) {
            0U
        } else {
            1U
        }
        let rocVer = IwlAx211Firmware.LookupCmdVer(GroupMacConf, CmdRoc, 5U)
        let rocLen = if rocVer >= 6U {
            44
        } else {
            36
        }
        ZeroCmdBuf(rocLen)
        WriteU32LeArr(_cmdBuf, 0, 1U)
        WriteU32LeArr(_cmdBuf, 4, 0U)
        WriteU32LeArr(_cmdBuf, 8, 1U)
        WriteU32LeArr(_cmdBuf, 12, uint32(channel))
        _cmdBuf[16] = band
        _cmdBuf[17] = 0U
        _cmdBuf[18] = 0U
        _cmdBuf[19] = 0U
        WriteMacArr(_cmdBuf, 20, Mac48)
        WriteU32LeArr(_cmdBuf, 28, 195U)
        WriteU32LeArr(_cmdBuf, 32, 220U)
        _rocStarted = false
        if ExecHostCmdSync(GroupMacConf, CmdRoc, 0U, _cmdBuf, rocLen, tscHz) {
            _rocActive = true
            let waitTicks = (tscHz * 30UL) / 1000UL
            let start = SipAbi.ReadTsc()
            while !_rocStarted && !FwCrashed && (SipAbi.ReadTsc() - start) < waitTicks {
                let _ = DrainRxQueue()
                if _rocStarted {
                    break
                }
                var wIdx uint64 = 0UL
                let _ = SipAbi.WaitSetWait(0UL, IrqHandle, 1UL, SipAbi.WaitAny, (tscHz * 3UL) / 1000UL, out wIdx)
                AckInterruptCauses()
                CaptureSwErrorIfPresent(tscHz)
            }
        }
    }

    /// Sends one version-matched MLD `MAC_CONFIG_CMD` (52 bytes v2/v3 or 72 bytes v4+) to add or update the BSS station MAC context.
    /// @param action Context action (`1`=ADD, `2`=MODIFY).
    /// @param filterFlags `MAC_CFG_FILTER_*` bitmask.
    /// @param isAssoc True once associated with an AP.
    /// @param assocId Assigned 14-bit association identifier, or 0.
    /// @param tscHz Calibrated platform hardware timer frequency in Hz.
    private func SendMacConfigCmd(action uint32, filterFlags uint32, isAssoc bool, assocId uint16, tscHz uint64) void {
        let macVer = IwlAx211Firmware.LookupCmdVer(GroupMacConf, CmdMacConfig, 2U)
        let cmdLen = if macVer >= 4U {
            72
        } else {
            52
        }
        ZeroCmdBuf(cmdLen)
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
        let _ = ExecHostCmdSync(GroupMacConf, CmdMacConfig, 0U, _cmdBuf, cmdLen, tscHz)
    }

    /// Populates `_cmdBuf` with one clean 208-byte MLD `LINK_CONFIG_CMD` ADD descriptor matching `iwl_mvm_add_link`.
    private func BuildLinkConfigAddCmd() void {
        ZeroCmdBuf(208)
        WriteU32LeArr(_cmdBuf, 0, 1U)
        WriteU32LeArr(_cmdBuf, 4, 0U)
        WriteU32LeArr(_cmdBuf, 8, 0U)
        WriteU32LeArr(_cmdBuf, 12, 0xFFFFFFFFU)
        WriteMacArr(_cmdBuf, 16, Mac48)
    }

    /// Populates `_cmdBuf` with one clean 208-byte MLD `LINK_CONFIG_CMD` REMOVE descriptor matching `iwl_mvm_remove_link`.
    private func BuildLinkConfigRemoveCmd() void {
        ZeroCmdBuf(208)
        WriteU32LeArr(_cmdBuf, 0, 3U)
        WriteU32LeArr(_cmdBuf, 4, 0U)
        WriteU32LeArr(_cmdBuf, 12, 0xFFFFFFFFU)
    }

    /// Populates `_cmdBuf` with one 208-byte MLD `LINK_CONFIG_CMD` MODIFY descriptor using Gen2 EDCA FIFO masks (`1..4`).
    /// @param action Context action (`2`=MODIFY).
    /// @param phyId Target PHY context ID (`0` when bound).
    /// @param modifyMask `LINK_CONTEXT_MODIFY_*` bitmask.
    /// @param active True to mark the link active on PHY context 0.
    /// @param is5Ghz True for 5 GHz OFDM-only basic rates, false for 2.4 GHz CCK+OFDM.
    /// @param includeQos True to populate EDCA QoS parameters and beacon timing after association.
    private func BuildLinkConfigCmd(
        action uint32,
        phyId uint32,
        modifyMask uint32,
        active bool,
        is5Ghz bool,
        includeQos bool
    ) void {
        ZeroCmdBuf(208)
        WriteU32LeArr(_cmdBuf, 0, action)
        WriteU32LeArr(_cmdBuf, 4, 0U)
        WriteU32LeArr(_cmdBuf, 8, 0U)
        WriteU32LeArr(_cmdBuf, 12, phyId)
        WriteMacArr(_cmdBuf, 16, Mac48)
        WriteU32LeArr(_cmdBuf, 24, modifyMask)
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
        if includeQos {
            WriteU32LeArr(_cmdBuf, 56, 1U)
            var ac int32 = 0
            while ac < 4 {
                let off = 60 + (ac * 8)
                WriteU16LeArr(_cmdBuf, off + 0, 15U)
                WriteU16LeArr(_cmdBuf, off + 2, 1023U)
                _cmdBuf[off + 4] = 2U
                _cmdBuf[off + 5] = uint8(1 << (ac + 1))
                WriteU16LeArr(_cmdBuf, off + 6, 0U)
                ac = ac + 1
            }
            WriteU32LeArr(_cmdBuf, 136, 100U)
            WriteU32LeArr(_cmdBuf, 140, 100U)
        }
    }

    /// Sends one version-matched MLD `STA_CONFIG_CMD` (96 bytes v1, 104 bytes v2, or 112 bytes v3+) configuring peer AP station 0 on link 0.
    /// @param bssid6 6-byte access point BSSID.
    /// @param assocId Assigned 14-bit association identifier, or 0 prior to association.
    /// @param tscHz Calibrated platform hardware timer frequency in Hz.
    private func SendPeerStaConfigCmd(bssid6[]uint8, assocId uint16, tscHz uint64) void {
        let staVer = IwlAx211Firmware.LookupCmdVer(GroupMacConf, CmdStaConfig, 1U)
        let staLen = if staVer >= 3U {
            112
        } else if staVer == 2U {
            104
        } else {
            96
        }
        ZeroCmdBuf(staLen)
        WriteU32LeArr(_cmdBuf, 0, 0U)
        WriteU32LeArr(
            _cmdBuf,
            4,
            if staVer >= 3U {
                1U
            } else {
                0U
            }
        )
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
        let _ = ExecHostCmdSync(GroupMacConf, CmdStaConfig, 0U, _cmdBuf, staLen, tscHz)
    }

    /// Allocates one TVQM hardware TX queue via `SCD_QUEUE_CONFIG_CMD` (v3+, 36 bytes) or legacy `SCD_QUEUE_CFG` (24 bytes) and returns the firmware-assigned queue ID and initial write pointer.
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
        let qCfgVer = IwlAx211Firmware.LookupCmdVer(GroupDataPath, CmdScdQueueConfig, 3U)
        var rsp0 uint32 = 0U
        var rsp1 uint32 = 0U
        var ok = false
        if qCfgVer >= 3U {
            ZeroCmdBuf(36)
            WriteU32LeArr(_cmdBuf, 0, 0U)
            WriteU32LeArr(_cmdBuf, 4, staMask)
            _cmdBuf[8] = tid
            WriteU32LeArr(_cmdBuf, 12, 0U)
            WriteU32LeArr(_cmdBuf, 16, 4U)
            WriteU64LeArr(_cmdBuf, 20, CtrlDmaIovaBase + bcOff)
            WriteU64LeArr(_cmdBuf, 28, TxDmaIovaBase + tfdOff)
            ok = SubmitHostCommandSync(GroupDataPath, CmdScdQueueConfig, 0U, _cmdBuf, 36, tscHz, out rsp0, out rsp1)
        } else {
            ZeroCmdBuf(24)
            _cmdBuf[0] = if (staMask & 2U) != 0U {
                1U
            } else {
                0U
            }
            _cmdBuf[1] = tid
            WriteU16LeArr(_cmdBuf, 2, 1U)
            WriteU32LeArr(_cmdBuf, 4, 4U)
            WriteU64LeArr(_cmdBuf, 8, CtrlDmaIovaBase + bcOff)
            WriteU64LeArr(_cmdBuf, 16, TxDmaIovaBase + tfdOff)
            ok = SubmitHostCommandSync(0U, CmdScdQueueCfgLegacy, 0U, _cmdBuf, 24, tscHz, out rsp0, out rsp1)
        }
        if !ok {
            return false
        }
        let qNum = uint16(rsp0 & 0xFFFFU)
        let rspFlags = uint16((rsp0 >> 16) & 0xFFFFU)
        if rspFlags != 0U || qNum == 0U || qNum >= 512U {
            RecordCmdError((uint32(GroupDataPath) << 24) | (uint32(CmdScdQueueConfig) << 16) | uint32(rspFlags))
            return false
        }
        outQueueId = qNum
        outWritePtr = uint16(rsp1 & 0xFFFFU)
        return true
    }

    /// Removes a previously allocated TVQM hardware TX queue via `SCD_QUEUE_CONFIG_CMD` (`IWL_SCD_QUEUE_REMOVE = 1`).
    /// @param staMask Bitmask of owning station IDs (`1 << sta_id`).
    /// @param tid Traffic identifier (`15` for management/non-QoS, `0` for QoS Data).
    /// @param tscHz Calibrated platform hardware timer frequency in Hz.
    private func RemoveTvqmQueue(staMask uint32, tid uint8, tscHz uint64) void {
        let qCfgVer = IwlAx211Firmware.LookupCmdVer(GroupDataPath, CmdScdQueueConfig, 3U)
        if qCfgVer < 3U {
            return
        }
        ZeroCmdBuf(36)
        WriteU32LeArr(_cmdBuf, 0, 1U)
        WriteU32LeArr(_cmdBuf, 4, staMask)
        WriteU32LeArr(_cmdBuf, 8, uint32(tid))
        let _ = ExecHostCmdSync(GroupDataPath, CmdScdQueueConfig, 0U, _cmdBuf, 36, tscHz)
    }

    /// Writes one packed 10-byte Gen2/Gen3 `iwl_tfh_tb` entry at slot <paramref name="tbIdx"/> using 2-byte aligned writes.
    /// @param tfdVirt Virtual base address of the target 256-byte TFD.
    /// @param tbIdx Zero-based transmit buffer index (`0..24`).
    /// @param iova 64-bit DMA IOVA of the transmit buffer.
    /// @param tbLen Byte length of the transmit buffer.
    private func WriteTfdTb(tfdVirt uint64, tbIdx int32, iova uint64, tbLen uint16) void {
        let off = tfdVirt + 2UL + (uint64(tbIdx) * 10UL)
        SipAbi.WriteU16(off + 0UL, tbLen)
        SipAbi.WriteU16(off + 2UL, uint16(iova & 0xFFFFUL))
        SipAbi.WriteU16(off + 4UL, uint16((iova >> 16) & 0xFFFFUL))
        SipAbi.WriteU16(off + 6UL, uint16((iova >> 32) & 0xFFFFUL))
        SipAbi.WriteU16(off + 8UL, uint16((iova >> 48) & 0xFFFFUL))
    }

    /// Submits one MVM or MLD host command onto Gen2/Gen3 TFH Command Queue 0 using an 8-byte `iwl_cmd_header_wide` and 20-byte `IWL_FIRST_TB_SIZE` TFD split.
    /// @param group Wide command group ID (`0` for legacy group 0, `0x02` System, `0x03` MacConf, `0x05` DataPath, `0x0C` RegNvm).
    /// @param cmdId Command opcode within <paramref name="group"/>.
    /// @param cmdVer Explicit `hdr_wide.version` byte (`0` for default negotiated version, `2` for `RLC_CONFIG_CMD` v2).
    /// @param payload Command payload bytes.
    /// @param payLen Payload byte length (`0..256`).
    /// @returns True when submitted cleanly.
    private func SubmitHostCommand(group uint8, cmdId uint8, cmdVer uint8, payload[]uint8, payLen int32) bool {
        if payLen < 0 || payLen > 256 {
            return false
        }
        let wireGroup = if group == 0U {
            GroupAlwaysLong
        } else {
            group
        }
        let idx = uint64(_cmdWriteIdx)
        let slotOff = OffCmdSlots + ((idx & 31UL) * 512UL)
        let slotVirt = TxDmaVirtBase + slotOff
        let slotIova = TxDmaIovaBase + slotOff

        SipAbi.WriteU8(slotVirt + 0UL, cmdId)
        SipAbi.WriteU8(slotVirt + 1UL, wireGroup)
        SipAbi.WriteU16(slotVirt + 2UL, _cmdWriteIdx & 0x00FFU)
        SipAbi.WriteU16(slotVirt + 4UL, uint16(payLen))
        SipAbi.WriteU8(slotVirt + 6UL, 0U)
        SipAbi.WriteU8(slotVirt + 7UL, cmdVer)
        var i int32 = 0
        while i < payLen {
            SipAbi.WriteU8(slotVirt + 8UL + uint64(i), payload[i])
            i = i + 1
        }

        let totalBytes = 8 + payLen
        SipAbi.WriteU16(CtrlDmaVirtBase + OffCmdBcTbl + (idx * 2UL), uint16(totalBytes & 0x3FFF))

        let tfdVirt = TxDmaVirtBase + OffCmdTfds + (idx * 256UL)
        SipAbi.MemZero(tfdVirt, 256UL)
        if totalBytes <= 20 {
            SipAbi.WriteU16(tfdVirt + 0UL, 1U)
            WriteTfdTb(tfdVirt, 0, slotIova, uint16(totalBytes))
        } else {
            SipAbi.WriteU16(tfdVirt + 0UL, 2U)
            WriteTfdTb(tfdVirt, 0, slotIova, 20U)
            WriteTfdTb(tfdVirt, 1, slotIova + 20UL, uint16(totalBytes - 20))
        }
        SipAbi.MemoryFence()

        _cmdWriteIdx = (_cmdWriteIdx + 1U) & uint16(TfhTxQueueSize - 1)
        SipAbi.WriteU32(_mmioBase + HbusTargWrptr, uint32(_cmdWriteIdx))
        SipAbi.MemoryFence()
        return true
    }

    /// Submits one host command synchronously and awaits its matching RFH RXQ 0 response packet within 400 ms.
    /// @param group Wide command group ID.
    /// @param cmdId Command opcode within <paramref name="group"/>.
    /// @param cmdVer Explicit `hdr_wide.version` byte (`0` default).
    /// @param payload Command payload bytes.
    /// @param payLen Payload byte length (`0..256`).
    /// @param tscHz Calibrated platform hardware timer frequency in Hz.
    /// @param outWord0 Receives response payload word 0 (`bufVirt + 8`), or 0 for empty-payload ACKs.
    /// @param outWord1 Receives response payload word 1 (`bufVirt + 12`), or 0.
    /// @returns True when the matching response packet arrived within the timeout.
    private func SubmitHostCommandSync(
        group uint8,
        cmdId uint8,
        cmdVer uint8,
        payload[]uint8,
        payLen int32,
        tscHz uint64,
        out outWord0 uint32,
        out outWord1 uint32
    ) bool {
        outWord0 = 0U
        outWord1 = 0U
        if FwCrashed {
            return false
        }
        let wireGroup = if group == 0U {
            GroupAlwaysLong
        } else {
            group
        }
        _lastSubmittedCmdTag = (uint32(wireGroup) << 24) | (uint32(cmdId) << 16) | uint32(payLen & 0xFFFF)
        _awaitCmdGroup = wireGroup
        _awaitCmdId = cmdId
        _cmdRspReceived = false
        _cmdRspLen = 0
        _cmdRspWord0 = 0U
        _cmdRspWord1 = 0U
        if !SubmitHostCommand(group, cmdId, cmdVer, payload, payLen) {
            _awaitCmdGroup = 0xFFU
            _awaitCmdId = 0xFFU
            return false
        }
        let timeout = (tscHz * 400UL) / 1000UL
        let start = SipAbi.ReadTsc()
        while !_cmdRspReceived && !FwCrashed && (SipAbi.ReadTsc() - start) < timeout {
            let _ = DrainRxQueue()
            if _cmdRspReceived {
                break
            }
            var wIdx uint64 = 0UL
            let _ = SipAbi.WaitSetWait(0UL, IrqHandle, 1UL, SipAbi.WaitAny, (tscHz * 5UL) / 1000UL, out wIdx)
            AckInterruptCauses()
            CaptureSwErrorIfPresent(tscHz)
        }
        _awaitCmdGroup = 0xFFU
        _awaitCmdId = 0xFFU
        if !_cmdRspReceived {
            RecordCmdError((uint32(group) << 24) | (uint32(cmdId) << 16) | 0xFFFFU)
            return false
        }
        outWord0 = _cmdRspWord0
        outWord1 = _cmdRspWord1
        return true
    }

    /// Executes one host command synchronously and records any timeout or non-zero status code in <see cref="LastCmdErr"/> and <see cref="FirstCmdErr"/>.
    /// @param group Wide command group ID.
    /// @param cmdId Command opcode within <paramref name="group"/>.
    /// @param cmdVer Explicit `hdr_wide.version` byte (`0` default).
    /// @param payload Command payload bytes.
    /// @param payLen Payload byte length (`0..256`).
    /// @param tscHz Calibrated platform hardware timer frequency in Hz.
    /// @returns True when the command completed with status 0 or an empty-payload ACK.
    private func ExecHostCmdSync(
        group uint8,
        cmdId uint8,
        cmdVer uint8,
        payload[]uint8,
        payLen int32,
        tscHz uint64
    ) bool {
        var w0 uint32 = 0U
        var w1 uint32 = 0U
        if !SubmitHostCommandSync(group, cmdId, cmdVer, payload, payLen, tscHz, out w0, out w1) {
            return false
        }
        if _cmdRspLen >= 8 && w0 != 0U {
            RecordCmdError((uint32(group) << 24) | (uint32(cmdId) << 16) | (w0 & 0xFFFFU))
            return false
        }
        return true
    }

    /// Records a host command error code in <see cref="LastCmdErr"/> and latches <see cref="FirstCmdErr"/> on the first failure.
    /// @param errCode Packed `(group << 24) | (cmd << 16) | (status & 0xFFFF)` error code.
    private func RecordCmdError(errCode uint32) void {
        LastCmdErr = errCode
        if FirstCmdErr == 0U {
            FirstCmdErr = errCode
        }
    }

    /// Detects the first occurrence of `CSR_INT_BIT_SW_ERR` (bit 25), latches the active command tag, and reads the firmware SYSASSERT `error_id`, `ilink2`, and `cmd_header` from NIC SRAM.
    /// @param tscHz Calibrated platform hardware timer frequency in Hz.
    private func CaptureSwErrorIfPresent(tscHz uint64) void {
        if FwCrashed || (LastCsrInt & 0x02000000U) == 0U {
            return
        }
        FwCrashed = true
        FwSwErrCmd = _lastSubmittedCmdTag
        if !GrabNicAccess(tscHz) {
            return
        }
        if _umacErrTableAddr != 0U {
            let uValid = ReadNicSramU32NoGrab(_umacErrTableAddr)
            if uValid != 0U {
                FwAssertId = ReadNicSramU32NoGrab(_umacErrTableAddr + 4U)
                FwAssertPc = ReadNicSramU32NoGrab(_umacErrTableAddr + 20U)
                FwAssertCmd = ReadNicSramU32NoGrab(_umacErrTableAddr + 52U)
            }
        }
        if FwAssertId == 0U && _lmac1ErrTableAddr != 0U {
            let lValid = ReadNicSramU32NoGrab(_lmac1ErrTableAddr)
            if lValid != 0U {
                FwAssertId = ReadNicSramU32NoGrab(_lmac1ErrTableAddr + 4U)
                FwAssertPc = ReadNicSramU32NoGrab(_lmac1ErrTableAddr + 24U)
                FwAssertCmd = ReadNicSramU32NoGrab(_lmac1ErrTableAddr + 92U)
            }
        }
        ReleaseNicAccess()
    }

    /// Reads one 32-bit word from firmware internal SRAM via `HBUS_TARG_MEM_RADDR` and `HBUS_TARG_MEM_RDAT` while NIC access is already held.
    /// @param sramAddr Target 32-bit firmware SRAM address.
    /// @returns 32-bit word read from NIC SRAM.
    private func ReadNicSramU32NoGrab(sramAddr uint32) uint32 {
        SipAbi.WriteU32(_mmioBase + HbusTargMemRaddr, sramAddr)
        SipAbi.MemoryFence()
        return SipAbi.ReadU32(_mmioBase + HbusTargMemRdat)
    }

    /// Submits one 802.11 management, EAPOL, or CCMP-encrypted QoS Data MPDU wrapped in `iwl_tx_cmd` (`0x1C`) onto the matching TVQM queue using the Gen2/Gen3 3-TB TFD split and `offload_assist`.
    /// @param mpdu Raw 802.11 MPDU bytes.
    /// @param mpduLen Exact MPDU byte length.
    /// @returns True when enqueued onto a valid firmware-allocated TVQM queue.
    private func SubmitMpduTx(mpdu[]uint8, mpduLen int32) bool {
        if mpduLen < 24 || mpduLen > 1900 {
            return false
        }
        let isQosData = (mpdu[0] & 0x8CU) == 0x88U
        let hdrLen = if isQosData {
            26
        } else {
            24
        }
        let alignedHdrLen = (hdrLen + 3) & 0x7FFFFFFC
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
        let antBit uint32 = if (IwlAx211Firmware.ValidTxAnt & 1U) != 0U {
            1U << 14
        } else if (IwlAx211Firmware.ValidTxAnt & 2U) != 0U {
            2U << 14
        } else {
            1U << 14
        }
        let rateFlags uint32 = antBit | (
            if Ieee80211Station.Is5GhzChannel(_configuredChannel) {
                0x00000100U
            } else {
                0x00000000U
            }
        )
        let padFlag uint32 = if (hdrLen & 3) != 0 {
            1U << 13
        } else {
            0U
        }
        let offloadAssist uint32 = ((uint32(hdrLen) / 2U) << 8) | padFlag
        let txCmdVer = IwlAx211Firmware.LookupCmdVer(0U, CmdTx, 10U)
        let hdrBaseOff uint64 = if txCmdVer >= 10U {
            32UL
        } else {
            24UL
        }
        let remCmdBytes = if txCmdVer >= 10U {
            12
        } else {
            4
        }

        SipAbi.MemZero(slotVirt, 96UL)
        SipAbi.WriteU8(slotVirt + 0UL, CmdTx)
        SipAbi.WriteU8(slotVirt + 1UL, 0U)
        SipAbi.WriteU16(slotVirt + 2UL, cmdSeq)
        SipAbi.WriteU16(slotVirt + 4UL, uint16(mpduLen))
        SipAbi.WriteU16(slotVirt + 6UL, txFlags)
        if txCmdVer >= 10U {
            SipAbi.WriteU32(slotVirt + 8UL, offloadAssist)
            SipAbi.WriteU32(slotVirt + 20UL, rateFlags)
        } else {
            SipAbi.WriteU16(slotVirt + 8UL, uint16(offloadAssist & 0xFFFFU))
            SipAbi.WriteU32(slotVirt + 16UL, rateFlags)
        }
        var i int32 = 0
        while i < hdrLen {
            SipAbi.WriteU8(slotVirt + hdrBaseOff + uint64(i), mpdu[i])
            i = i + 1
        }
        let bodyLen = mpduLen - hdrLen
        i = 0
        while i < bodyLen {
            SipAbi.WriteU8(slotVirt + 96UL + uint64(i), mpdu[hdrLen + i])
            i = i + 1
        }

        let bcVal uint16 = if txCmdVer >= 10U {
            uint16(mpduLen & 0x3FFF)
        } else {
            uint16(((mpduLen + 3) / 4) & 0x0FFF)
        }
        SipAbi.WriteU16(CtrlDmaVirtBase + bcBaseOff + (idx * 2UL), bcVal)

        let tfdVirt = TxDmaVirtBase + tfdBaseOff + (idx * 256UL)
        SipAbi.MemZero(tfdVirt, 256UL)
        let numTbs uint16 = if bodyLen > 0 {
            3U
        } else {
            2U
        }
        SipAbi.WriteU16(tfdVirt + 0UL, numTbs)
        WriteTfdTb(tfdVirt, 0, slotIova, 20U)
        WriteTfdTb(tfdVirt, 1, slotIova + 20UL, uint16(remCmdBytes + alignedHdrLen))
        if bodyLen > 0 {
            WriteTfdTb(tfdVirt, 2, slotIova + 96UL, uint16(bodyLen))
        }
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

    /// Drains all completed descriptors from RFH RXQ 0, handling `UCODE_ALIVE_NTFY`, `PNVM_INIT_COMPLETE_NTFY`, `INIT_COMPLETE_NOTIF`, `REPLY_TX`, synchronous command responses, and `REPLY_RX_MPDU_CMD`.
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
                let rbBaseVirt = RxDmaVirtBase + (uint64(rbid - 1U) * 4096UL)
                var rbOff int32 = 0
                while (rbOff + 8) < 4096 {
                    let bufVirt = rbBaseVirt + uint64(rbOff)
                    let lenFlags = SipAbi.ReadU32(bufVirt + 0UL)
                    if lenFlags == 0x55550000U {
                        break
                    }
                    let pktLen = int32(lenFlags & 0x3FFFU)
                    let remRbBytes = 4096 - rbOff
                    if pktLen < 4 || (4 + pktLen) > remRbBytes {
                        break
                    }
                    let cmdId = SipAbi.ReadU8(bufVirt + 4UL)
                    let groupId = SipAbi.ReadU8(bufVirt + 5UL)
                    let seqWord = SipAbi.ReadU16(bufVirt + 6UL)
                    let grpMatch = groupId == _awaitCmdGroup || (_awaitCmdGroup <= 1U && groupId <= 1U)
                    if _awaitCmdId != 0xFFU && (seqWord & 0x8000U) == 0U && cmdId == _awaitCmdId && grpMatch {
                        _cmdRspLen = pktLen
                        _cmdRspWord0 = if pktLen >= 8 {
                            SipAbi.ReadU32(bufVirt + 8UL)
                        } else {
                            0U
                        }
                        _cmdRspWord1 = if pktLen >= 12 {
                            SipAbi.ReadU32(bufVirt + 12UL)
                        } else {
                            0U
                        }
                        _cmdRspReceived = true
                    }
                    if groupId <= 1U && cmdId == CmdAliveNtfy && pktLen >= 12 {
                        let aliveStatus = SipAbi.ReadU16(bufVirt + 8UL)
                        if aliveStatus == 0xCAFEU {
                            _aliveReceived = true
                            if pktLen >= 32 {
                                _lmac1ErrTableAddr = SipAbi.ReadU32(bufVirt + 28UL)
                            }
                            if pktLen >= 120 {
                                _umacErrTableAddr = SipAbi.ReadU32(bufVirt + 116UL) & 0x7FFFFFFFU
                            }
                            if pktLen >= 132 {
                                _aliveSku0 = SipAbi.ReadU32(bufVirt + 124UL)
                                _aliveSku1 = SipAbi.ReadU32(bufVirt + 128UL)
                                _aliveSku2 = SipAbi.ReadU32(bufVirt + 132UL)
                            }
                        }
                    } else if groupId == GroupRegNvm && cmdId == CmdPnvmInitCompleteNtfy {
                        _pnvmCompleteReceived = true
                    } else if groupId <= 1U && cmdId == CmdInitCompleteNtfy {
                        _initCompleteReceived = true
                    } else if groupId == GroupMacConf && cmdId == CmdRocNotif && pktLen >= 16 {
                        let rocSucc = SipAbi.ReadU32(bufVirt + 8UL)
                        let rocStart = SipAbi.ReadU32(bufVirt + 12UL)
                        if rocSucc != 0U && rocStart != 0U {
                            _rocStarted = true
                            RocStartCount = RocStartCount + 1U
                        } else if rocStart == 0U {
                            _rocStarted = false
                        }
                    } else if groupId <= 1U && cmdId == CmdTx && pktLen >= 38 {
                        LastTxStatus = uint32(SipAbi.ReadU16(bufVirt + 36UL))
                    } else if groupId <= 1U && cmdId == CmdReplyRxMpdu {
                        let rxVer = IwlAx211Firmware.LookupNotifVer(0U, CmdReplyRxMpdu, 3U)
                        let rawOff int32 = if rxVer <= 1U {
                            64
                        } else {
                            72
                        }
                        let rxChOff uint64 = if rxVer <= 1U {
                            42UL
                        } else {
                            50UL
                        }
                        let rxStatus = SipAbi.ReadU32(bufVirt + 20UL)
                        if pktLen > rawOff && (rxStatus & 0x03U) == 0x03U {
                            let rawMpduLen = int32(SipAbi.ReadU16(bufVirt + 8UL))
                            let macFlags1 = SipAbi.ReadU8(bufVirt + 10UL)
                            let macFlags2 = SipAbi.ReadU8(bufVirt + 11UL)
                            var rxCh = uint16(SipAbi.ReadU8(bufVirt + rxChOff))
                            if rxCh == 0U {
                                rxCh = _configuredChannel
                            }
                            if rawMpduLen >= 24 && (rawOff + rawMpduLen) <= remRbBytes && rawMpduLen <= 2048 {
                                let fc0 = SipAbi.ReadU8(bufVirt + uint64(rawOff))
                                let fc1 = SipAbi.ReadU8(bufVirt + uint64(rawOff + 1))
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
                                        _mpduBuf[hdrPlusIv + j] = SipAbi.ReadU8(
                                            bufVirt + uint64(rawOff + hdrPlusIv + 2 + j)
                                        )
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
                    }
                    let step = ((pktLen + 4) + 63) & 0x7FFFFFC0
                    if step <= 0 {
                        break
                    }
                    rbOff = rbOff + step
                }
                SipAbi.WriteU32(rbBaseVirt, 0x55550000U)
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
