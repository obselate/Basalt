package Basalt.Pkg.Iwlwifi

import Basalt.Sip.Common

/// Parses Intel `iwlwifi` TLV `.ucode` and `.pnvm` firmware images loaded from scoped `/apps/basalt.iwlwifi/data/` or read-only `/pkgs/basalt.iwlwifi/assets/`.
public shared class IwlAx211Firmware {
    /// Expected 32-bit little-endian magic at offset +4 of an Intel TLV `.ucode` header ("IWL\n").
    public const UcodeTlvMagic uint32 = 0x0A4C5749U

    /// Byte size of the fixed Intel `iwl_tlv_ucode_header` preceding the TLV stream.
    public const UcodeHeaderBytes uint64 = 88UL

    /// Maximum supported `.ucode` firmware image byte size mapped into Ring 3 (4 MB).
    public const MaxUcodeBytes uint64 = 4194304UL

    /// Maximum supported `.pnvm` image byte size mapped into Ring 3 (256 KB).
    public const MaxPnvmBytes uint64 = 262144UL

    /// TLV type identifier for firmware capability flags.
    public const TlvFlags uint32 = 18U

    /// TLV type identifier for runtime (`SEC_RT`) firmware sections split by CPU/paging separators.
    public const TlvSecRt uint32 = 19U

    /// TLV type identifier for default calibration triggers (`IWL_UCODE_TLV_DEF_CALIB`).
    public const TlvDefCalib uint32 = 22U

    /// TLV type identifier for PHY SKU metadata in real Intel `.ucode` images (`IWL_UCODE_TLV_PHY_SKU`).
    public const TlvPhySkuReal uint32 = 23U

    /// TLV type identifier for bitmask-indexed enabled firmware capabilities (`IWL_UCODE_TLV_ENABLED_CAPABILITIES`).
    public const TlvEnabledCaps uint32 = 30U

    /// Legacy synthetic TLV type identifier accepted alongside <see cref="TlvPhySkuReal"/> for PHY SKU metadata.
    public const TlvPhySku uint32 = 38U

    /// TLV type identifier for firmware command and notification version table (`IWL_UCODE_TLV_CMD_VERSIONS`).
    public const TlvCmdVersions uint32 = 48U

    /// TLV type identifier for the Integrated Microloader (IML) image.
    public const TlvIml uint32 = 52U

    /// TLV type identifier for `.pnvm` hardware MAC type and RF ID match entry (`IWL_UCODE_TLV_HW_TYPE`).
    public const TlvHwType uint32 = 58U

    /// TLV type identifier selecting a SKU section inside a `.pnvm` calibration file (`IWL_UCODE_TLV_PNVM_SKU`).
    public const TlvPnvmSku uint32 = 64U

    /// TLV type identifier for PNVM section payloads inside `.pnvm` files.
    public const TlvPnvmData uint32 = 66U

    /// Section address sentinel separating LMAC runtime sections from UMAC runtime sections.
    public const Cpu1Cpu2Separator uint32 = 0xFFFFCCCCU

    /// Section address sentinel separating UMAC runtime sections from virtual paging sections.
    public const PagingSeparator uint32 = 0xAAAABBBBU

    /// Maximum tracked sections per firmware image region (LMAC, UMAC, or Paging).
    public const MaxSectionsPerRegion int32 = 64

    /// Maximum stored command-version descriptors from `IWL_UCODE_TLV_CMD_VERSIONS`.
    private const MaxCmdVersions int32 = 384

    /// Virtual mapping base for the loaded `.ucode` firmware VMO (4 MB window).
    private const UcodeMapBase uint64 = 0x0000008004000000UL

    /// Virtual mapping base for the loaded `.pnvm` firmware VMO (256 KB window).
    private const PnvmMapBase uint64 = 0x0000008004500000UL

    /// True when at least a valid Intel TLV manifest or `.ucode` image was loaded and parsed.
    public var ManifestLoaded bool = false

    /// True when a complete runtime `.ucode` containing both IML and LMAC/UMAC sections was loaded.
    public var FullUcodeLoaded bool = false

    /// True when a `.pnvm` calibration image was loaded.
    public var PnvmLoaded bool = false

    /// True when the loaded `.ucode` advertises `IWL_UCODE_TLV_CAPA_FRAGMENTED_PNVM_IMG` (capability bit 32).
    public var FragmentedPnvm bool = false

    /// True when the loaded `.ucode` advertises `IWL_UCODE_TLV_CAPA_BINDING_CDB_SUPPORT` (capability bit 39).
    public var HasBindingCdbSupport bool = false

    /// True when the loaded `.ucode` advertises `IWL_UCODE_TLV_CAPA_CDB_SUPPORT` (capability bit 40).
    public var HasCdbSupport bool = false

    /// Valid TX antenna bitmask extracted from `IWL_UCODE_TLV_PHY_SKU` bits 19..16, defaulting to chains A and B (`3`).
    public var ValidTxAnt uint32 = 3U

    /// Valid RX antenna bitmask extracted from `IWL_UCODE_TLV_PHY_SKU` bits 23..20, defaulting to chains A and B (`3`).
    public var ValidRxAnt uint32 = 3U

    /// Default calibration flow trigger bitmap for regular runtime firmware from `IWL_UCODE_TLV_DEF_CALIB`.
    public var CalibFlowTrigger uint32 = 0U

    /// Default calibration event trigger bitmap for regular runtime firmware from `IWL_UCODE_TLV_DEF_CALIB`.
    public var CalibEventTrigger uint32 = 0U

    /// Parsed firmware API version number from `iwl_tlv_ucode_header.ver`.
    public var ApiVersion uint32 = 0U

    /// Parsed firmware build identifier from `iwl_tlv_ucode_header.build`.
    public var BuildNumber uint32 = 0U

    /// Parsed PHY SKU word from `IWL_UCODE_TLV_PHY_SKU`, or 0.
    public var PhySku uint32 = 0U

    /// Byte offset of the IML image inside the mapped `.ucode` VMO.
    public var ImlDataOff uint64 = 0UL

    /// Exact byte length of the IML image inside the mapped `.ucode` VMO.
    public var ImlByteLen uint64 = 0UL

    /// Number of parsed LMAC runtime sections (`0..64`).
    public var LmacCount int32 = 0

    /// Number of parsed UMAC runtime sections (`0..64`).
    public var UmacCount int32 = 0

    /// Number of parsed virtual paging sections (`0..64`).
    public var PagingCount int32 = 0

    /// Mapped virtual base address of the loaded `.ucode` VMO, or 0.
    public var UcodeBaseAddr uint64 = 0UL

    /// Exact byte length of the loaded `.ucode` image.
    public var UcodeByteLen uint64 = 0UL

    /// Mapped virtual base address of the loaded `.pnvm` VMO, or 0.
    public var PnvmBaseAddr uint64 = 0UL

    /// Exact byte length of the loaded `.pnvm` image.
    public var PnvmByteLen uint64 = 0UL

    /// Owning VMO handle backing the loaded `.ucode` image, or 0.
    private var _ucodeVmo uint64 = 0UL

    /// Page-rounded mapped byte length of <see cref="_ucodeVmo"/>.
    private var _ucodeMapBytes uint64 = 0UL

    /// Owning VMO handle backing the loaded `.pnvm` image, or 0.
    private var _pnvmVmo uint64 = 0UL

    /// Page-rounded mapped byte length of <see cref="_pnvmVmo"/>.
    private var _pnvmMapBytes uint64 = 0UL

    /// Target device load addresses of parsed LMAC sections.
    private var _lmacTargetAddr[]uint32 = [64]uint32{}

    /// Source byte offsets of parsed LMAC sections within <see cref="UcodeBaseAddr"/>.
    private var _lmacDataOff[]uint64 = [64]uint64{}

    /// Exact byte lengths of parsed LMAC sections.
    private var _lmacDataLen[]uint64 = [64]uint64{}

    /// Target device load addresses of parsed UMAC sections.
    private var _umacTargetAddr[]uint32 = [64]uint32{}

    /// Source byte offsets of parsed UMAC sections within <see cref="UcodeBaseAddr"/>.
    private var _umacDataOff[]uint64 = [64]uint64{}

    /// Exact byte lengths of parsed UMAC sections.
    private var _umacDataLen[]uint64 = [64]uint64{}

    /// Source byte offsets of parsed virtual paging sections within <see cref="UcodeBaseAddr"/>.
    private var _pagingDataOff[]uint64 = [64]uint64{}

    /// Exact byte lengths of parsed virtual paging sections.
    private var _pagingDataLen[]uint64 = [64]uint64{}

    /// Number of stored 4-byte `iwl_fw_cmd_version` entries parsed from `IWL_UCODE_TLV_CMD_VERSIONS`.
    private var _cmdVerCount int32 = 0

    /// Packed 4-byte `iwl_fw_cmd_version` entries (`cmd | (group << 8) | (cmdVer << 16) | (notifVer << 24)`).
    private var _cmdVerPacked[]uint32 = [384]uint32{}

    /// Resets parsed firmware metadata without unmapping VMOs (call <see cref="Shutdown"/> to release VMOs).
    public func ResetMetadata() void {
        ManifestLoaded = false
        FullUcodeLoaded = false
        PnvmLoaded = false
        FragmentedPnvm = false
        HasBindingCdbSupport = false
        HasCdbSupport = false
        ValidTxAnt = 3U
        ValidRxAnt = 3U
        CalibFlowTrigger = 0U
        CalibEventTrigger = 0U
        ApiVersion = 0U
        BuildNumber = 0U
        PhySku = 0U
        ImlDataOff = 0UL
        ImlByteLen = 0UL
        LmacCount = 0
        UmacCount = 0
        PagingCount = 0
        _cmdVerCount = 0
    }

    /// Releases any mapped `.ucode` and `.pnvm` VMOs and resets all firmware state.
    public func Shutdown() void {
        if _ucodeVmo != 0UL {
            if UcodeBaseAddr != 0UL && _ucodeMapBytes > 0UL {
                let _ = SipAbi.VmoUnmap(0UL, _ucodeVmo, UcodeBaseAddr, 0UL, _ucodeMapBytes)
            }
            let _ = SipAbi.CapRevoke(_ucodeVmo, 1UL)
            _ucodeVmo = 0UL
        }
        if _pnvmVmo != 0UL {
            if PnvmBaseAddr != 0UL && _pnvmMapBytes > 0UL {
                let _ = SipAbi.VmoUnmap(0UL, _pnvmVmo, PnvmBaseAddr, 0UL, _pnvmMapBytes)
            }
            let _ = SipAbi.CapRevoke(_pnvmVmo, 1UL)
            _pnvmVmo = 0UL
        }
        UcodeBaseAddr = 0UL
        UcodeByteLen = 0UL
        _ucodeMapBytes = 0UL
        PnvmBaseAddr = 0UL
        PnvmByteLen = 0UL
        _pnvmMapBytes = 0UL
        ResetMetadata()
    }

    /// Loads `so-a0-gf-a0.ucode` (or fallback `fw-manifest.tlv`) and optional `so-a0-gf-a0.pnvm`, preferring `/apps/basalt.iwlwifi/data/` over read-only `/pkgs/basalt.iwlwifi/assets/`.
    /// @param appFsEp Scoped `/apps/basalt.iwlwifi` FS.ROOT endpoint handle, or 0.
    /// @param appFsRingBase Mapped 4 KB app FS session ring base address.
    /// @param pkgFsEp Scoped read-only `/pkgs/basalt.iwlwifi` FS.ROOT endpoint handle, or 0.
    /// @param pkgFsRingBase Mapped 4 KB package FS session ring base address.
    /// @param reqId Monotonic RPC request ID counter.
    /// @returns True when at least a valid Intel TLV manifest or `.ucode` image was loaded and parsed.
    public func LoadFirmwareImages(
        appFsEp uint64,
        appFsRingBase uint64,
        pkgFsEp uint64,
        pkgFsRingBase uint64,
        ref reqId uint64
    ) bool {
        Shutdown()

        var ucodeOk = false
        if appFsEp != 0UL {
            if TryLoadFileToVmo(
                appFsEp,
                appFsRingBase,
                "/data/so-a0-gf-a0.ucode",
                MaxUcodeBytes,
                UcodeMapBase,
                ref reqId,
                out _ucodeVmo,
                out _ucodeMapBytes,
                out UcodeByteLen
            ) {
                UcodeBaseAddr = UcodeMapBase
                ucodeOk = ParseUcodeMemory(UcodeBaseAddr, UcodeByteLen)
                if !ucodeOk {
                    ReleaseUcodeVmo()
                }
            }
        }
        if !ucodeOk && pkgFsEp != 0UL {
            if TryLoadFileToVmo(
                pkgFsEp,
                pkgFsRingBase,
                "/assets/so-a0-gf-a0.ucode",
                MaxUcodeBytes,
                UcodeMapBase,
                ref reqId,
                out _ucodeVmo,
                out _ucodeMapBytes,
                out UcodeByteLen
            ) {
                UcodeBaseAddr = UcodeMapBase
                ucodeOk = ParseUcodeMemory(UcodeBaseAddr, UcodeByteLen)
                if !ucodeOk {
                    ReleaseUcodeVmo()
                }
            }
        }
        if !ucodeOk && pkgFsEp != 0UL {
            if TryLoadFileToVmo(
                pkgFsEp,
                pkgFsRingBase,
                "/assets/fw-manifest.tlv",
                MaxUcodeBytes,
                UcodeMapBase,
                ref reqId,
                out _ucodeVmo,
                out _ucodeMapBytes,
                out UcodeByteLen
            ) {
                UcodeBaseAddr = UcodeMapBase
                ucodeOk = ParseUcodeMemory(UcodeBaseAddr, UcodeByteLen)
                if !ucodeOk {
                    ReleaseUcodeVmo()
                }
            }
        }

        var pnvmOk = false
        if appFsEp != 0UL {
            if TryLoadFileToVmo(
                appFsEp,
                appFsRingBase,
                "/data/so-a0-gf-a0.pnvm",
                MaxPnvmBytes,
                PnvmMapBase,
                ref reqId,
                out _pnvmVmo,
                out _pnvmMapBytes,
                out PnvmByteLen
            ) {
                PnvmBaseAddr = PnvmMapBase
                pnvmOk = PnvmByteLen >= 16UL
                if !pnvmOk {
                    ReleasePnvmVmo()
                }
            }
        }
        if !pnvmOk && pkgFsEp != 0UL {
            if TryLoadFileToVmo(
                pkgFsEp,
                pkgFsRingBase,
                "/assets/so-a0-gf-a0.pnvm",
                MaxPnvmBytes,
                PnvmMapBase,
                ref reqId,
                out _pnvmVmo,
                out _pnvmMapBytes,
                out PnvmByteLen
            ) {
                PnvmBaseAddr = PnvmMapBase
                pnvmOk = PnvmByteLen >= 16UL
                if !pnvmOk {
                    ReleasePnvmVmo()
                }
            }
        }
        PnvmLoaded = pnvmOk
        return ucodeOk
    }

    /// Parses an Intel TLV `.ucode` image mapped at <paramref name="baseAddr"/> with length <paramref name="byteLen"/>.
    /// @param baseAddr Mapped readable Ring-3 virtual base address of the `.ucode` bytes.
    /// @param byteLen Exact byte length of the `.ucode` image.
    /// @returns True when the header magic and all TLV boundaries are valid.
    public func ParseUcodeMemory(baseAddr uint64, byteLen uint64) bool {
        ResetMetadata()
        if baseAddr == 0UL || byteLen < UcodeHeaderBytes {
            return false
        }
        let zeroWord = SipAbi.ReadU32(baseAddr + 0x00UL)
        let magic = SipAbi.ReadU32(baseAddr + 0x04UL)
        if zeroWord != 0U || magic != UcodeTlvMagic {
            return false
        }
        ApiVersion = SipAbi.ReadU32(baseAddr + 0x48UL)
        BuildNumber = SipAbi.ReadU32(baseAddr + 0x4CUL)

        var region int32 = 0
        var off uint64 = UcodeHeaderBytes
        while off < byteLen {
            if (off + 8UL) > byteLen {
                ResetMetadata()
                return false
            }
            let tlvType = SipAbi.ReadU32(baseAddr + off + 0UL)
            let tlvLen = uint64(SipAbi.ReadU32(baseAddr + off + 4UL))
            let valOff = off + 8UL
            if (valOff + tlvLen) > byteLen {
                ResetMetadata()
                return false
            }
            if (tlvType == TlvPhySkuReal || tlvType == TlvPhySku) && tlvLen >= 4UL {
                PhySku = SipAbi.ReadU32(baseAddr + valOff)
                let txAnt = (PhySku >> 16) & 0x0FU
                if txAnt != 0U {
                    ValidTxAnt = txAnt
                }
                let rxAnt = (PhySku >> 20) & 0x0FU
                if rxAnt != 0U {
                    ValidRxAnt = rxAnt
                }
            } else if tlvType == TlvDefCalib && tlvLen >= 12UL {
                if SipAbi.ReadU32(baseAddr + valOff) == 0U {
                    CalibFlowTrigger = SipAbi.ReadU32(baseAddr + valOff + 4UL)
                    CalibEventTrigger = SipAbi.ReadU32(baseAddr + valOff + 8UL)
                }
            } else if tlvType == TlvEnabledCaps && tlvLen >= 8UL {
                let capIdx = SipAbi.ReadU32(baseAddr + valOff)
                let capBits = SipAbi.ReadU32(baseAddr + valOff + 4UL)
                if capIdx == 1U {
                    if (capBits & 1U) != 0U {
                        FragmentedPnvm = true
                    }
                    if (capBits & (1U << 7)) != 0U {
                        HasBindingCdbSupport = true
                    }
                    if (capBits & (1U << 8)) != 0U {
                        HasCdbSupport = true
                    }
                }
            } else if tlvType == TlvCmdVersions && tlvLen >= 4UL {
                var cvOff uint64 = 0UL
                while (cvOff + 4UL) <= tlvLen && _cmdVerCount < MaxCmdVersions {
                    _cmdVerPacked[_cmdVerCount] = SipAbi.ReadU32(baseAddr + valOff + cvOff)
                    _cmdVerCount = _cmdVerCount + 1
                    cvOff = cvOff + 4UL
                }
            } else if tlvType == TlvIml && tlvLen >= 16UL {
                ImlDataOff = valOff
                ImlByteLen = tlvLen
            } else if tlvType == TlvSecRt && tlvLen >= 4UL {
                let secAddr = SipAbi.ReadU32(baseAddr + valOff)
                if secAddr == Cpu1Cpu2Separator {
                    region = 1
                } else if secAddr == PagingSeparator {
                    region = 2
                } else if tlvLen > 4UL {
                    let payloadOff = valOff + 4UL
                    let payloadLen = tlvLen - 4UL
                    if region == 0 && LmacCount < MaxSectionsPerRegion {
                        _lmacTargetAddr[LmacCount] = secAddr
                        _lmacDataOff[LmacCount] = payloadOff
                        _lmacDataLen[LmacCount] = payloadLen
                        LmacCount = LmacCount + 1
                    } else if region == 1 && UmacCount < MaxSectionsPerRegion {
                        _umacTargetAddr[UmacCount] = secAddr
                        _umacDataOff[UmacCount] = payloadOff
                        _umacDataLen[UmacCount] = payloadLen
                        UmacCount = UmacCount + 1
                    } else if region == 2 && PagingCount < MaxSectionsPerRegion {
                        _pagingDataOff[PagingCount] = payloadOff
                        _pagingDataLen[PagingCount] = payloadLen
                        PagingCount = PagingCount + 1
                    }
                }
            }
            let alignedLen = (tlvLen + 3UL) & 0xFFFFFFFFFFFFFFFCUL
            off = valOff + alignedLen
        }

        ManifestLoaded = ApiVersion > 0U
        FullUcodeLoaded = ManifestLoaded && ImlByteLen > 0UL && LmacCount > 0 && UmacCount > 0
        return ManifestLoaded
    }

    /// Returns the source byte offset of LMAC section <paramref name="idx"/> inside <see cref="UcodeBaseAddr"/>.
    /// @param idx Section index (`0..LmacCount-1`).
    /// @returns Byte offset inside the `.ucode` VMO.
    public func GetLmacDataOff(idx int32) uint64 -> _lmacDataOff[idx]

    /// Returns the byte length of LMAC section <paramref name="idx"/>.
    /// @param idx Section index (`0..LmacCount-1`).
    /// @returns Section byte length.
    public func GetLmacDataLen(idx int32) uint64 -> _lmacDataLen[idx]

    /// Returns the source byte offset of UMAC section <paramref name="idx"/> inside <see cref="UcodeBaseAddr"/>.
    /// @param idx Section index (`0..UmacCount-1`).
    /// @returns Byte offset inside the `.ucode` VMO.
    public func GetUmacDataOff(idx int32) uint64 -> _umacDataOff[idx]

    /// Returns the byte length of UMAC section <paramref name="idx"/>.
    /// @param idx Section index (`0..UmacCount-1`).
    /// @returns Section byte length.
    public func GetUmacDataLen(idx int32) uint64 -> _umacDataLen[idx]

    /// Returns the source byte offset of paging section <paramref name="idx"/> inside <see cref="UcodeBaseAddr"/>.
    /// @param idx Section index (`0..PagingCount-1`).
    /// @returns Byte offset inside the `.ucode` VMO.
    public func GetPagingDataOff(idx int32) uint64 -> _pagingDataOff[idx]

    /// Returns the byte length of paging section <paramref name="idx"/>.
    /// @param idx Section index (`0..PagingCount-1`).
    /// @returns Section byte length.
    public func GetPagingDataLen(idx int32) uint64 -> _pagingDataLen[idx]

    /// Looks up the firmware-advertised host command version for (<paramref name="group"/>, <paramref name="cmd"/>) from `IWL_UCODE_TLV_CMD_VERSIONS`.
    /// @param group Wide command group ID (`0` for legacy group).
    /// @param cmd Command opcode within <paramref name="group"/>.
    /// @param defaultVer Fallback version returned when no valid entry is present.
    /// @returns Advertised command version byte, or <paramref name="defaultVer"/>.
    public func LookupCmdVer(group uint8, cmd uint8, defaultVer uint8) uint8 {
        var i int32 = 0
        while i < _cmdVerCount {
            let entry = _cmdVerPacked[i]
            let entryGrp = uint8((entry >> 8) & 0xFFU)
            let grpMatch = entryGrp == group || (group == 0U && entryGrp == 1U)
            if uint8(entry & 0xFFU) == cmd && grpMatch {
                let ver = uint8((entry >> 16) & 0xFFU)
                if ver != 0xFFU && ver != 0U {
                    return ver
                }
                return defaultVer
            }
            i = i + 1
        }
        return defaultVer
    }

    /// Looks up the firmware-advertised notification version for (<paramref name="group"/>, <paramref name="cmd"/>) from `IWL_UCODE_TLV_CMD_VERSIONS`.
    /// @param group Wide command group ID (`0` for legacy group).
    /// @param cmd Notification opcode within <paramref name="group"/>.
    /// @param defaultVer Fallback version returned when no valid entry is present.
    /// @returns Advertised notification version byte, or <paramref name="defaultVer"/>.
    public func LookupNotifVer(group uint8, cmd uint8, defaultVer uint8) uint8 {
        var i int32 = 0
        while i < _cmdVerCount {
            let entry = _cmdVerPacked[i]
            if uint8(entry & 0xFFU) == cmd && uint8((entry >> 8) & 0xFFU) == group {
                let ver = uint8((entry >> 24) & 0xFFU)
                if ver != 0xFFU && ver != 0U {
                    return ver
                }
                return defaultVer
            }
            i = i + 1
        }
        return defaultVer
    }

    /// Runs an isolated in-memory TLV `.ucode` parser self-test verifying header magic, IML, LMAC/UMAC/Paging separators, command-version lookup, and malformed-TLV rejection.
    /// @param scratchVaddr Mapped writable 4 KB scratch virtual address for temporary test image construction.
    /// @returns True when all TLV parsing and rejection checks pass.
    public func RunSelfTest(scratchVaddr uint64) bool {
        SipAbi.MemZero(scratchVaddr, 512UL)
        SipAbi.WriteU32(scratchVaddr + 0x00UL, 0U)
        SipAbi.WriteU32(scratchVaddr + 0x04UL, UcodeTlvMagic)
        SipAbi.WriteU32(scratchVaddr + 0x48UL, 89U)
        SipAbi.WriteU32(scratchVaddr + 0x4CUL, 1U)

        var p uint64 = UcodeHeaderBytes
        SipAbi.WriteU32(scratchVaddr + p + 0UL, TlvPhySku)
        SipAbi.WriteU32(scratchVaddr + p + 4UL, 4U)
        SipAbi.WriteU32(scratchVaddr + p + 8UL, 0x05U)
        p = p + 12UL

        SipAbi.WriteU32(scratchVaddr + p + 0UL, TlvCmdVersions)
        SipAbi.WriteU32(scratchVaddr + p + 4UL, 8U)
        SipAbi.WriteU32(scratchVaddr + p + 8UL, 0x0002030AU)
        SipAbi.WriteU32(scratchVaddr + p + 12UL, 0x030000C1U)
        p = p + 16UL

        SipAbi.WriteU32(scratchVaddr + p + 0UL, TlvIml)
        SipAbi.WriteU32(scratchVaddr + p + 4UL, 16U)
        p = p + 24UL

        SipAbi.WriteU32(scratchVaddr + p + 0UL, TlvSecRt)
        SipAbi.WriteU32(scratchVaddr + p + 4UL, 12U)
        SipAbi.WriteU32(scratchVaddr + p + 8UL, 0x00001000U)
        p = p + 20UL

        SipAbi.WriteU32(scratchVaddr + p + 0UL, TlvSecRt)
        SipAbi.WriteU32(scratchVaddr + p + 4UL, 4U)
        SipAbi.WriteU32(scratchVaddr + p + 8UL, Cpu1Cpu2Separator)
        p = p + 12UL

        SipAbi.WriteU32(scratchVaddr + p + 0UL, TlvSecRt)
        SipAbi.WriteU32(scratchVaddr + p + 4UL, 12U)
        SipAbi.WriteU32(scratchVaddr + p + 8UL, 0x00800000U)
        p = p + 20UL

        SipAbi.WriteU32(scratchVaddr + p + 0UL, TlvSecRt)
        SipAbi.WriteU32(scratchVaddr + p + 4UL, 4U)
        SipAbi.WriteU32(scratchVaddr + p + 8UL, PagingSeparator)
        p = p + 12UL

        SipAbi.WriteU32(scratchVaddr + p + 0UL, TlvSecRt)
        SipAbi.WriteU32(scratchVaddr + p + 4UL, 8U)
        SipAbi.WriteU32(scratchVaddr + p + 8UL, 0x00000000U)
        p = p + 16UL
        SipAbi.MemoryFence()

        let parsedOk = ParseUcodeMemory(scratchVaddr, p) &&
            FullUcodeLoaded &&
            ApiVersion == 89U &&
            PhySku == 0x05U &&
            ImlByteLen == 16UL &&
            LmacCount == 1 &&
            UmacCount == 1 &&
            PagingCount == 1 &&
            LookupCmdVer(0x03U, 0x0AU, 1U) == 2U &&
            LookupNotifVer(0x00U, 0xC1U, 1U) == 3U &&
            LookupCmdVer(0x03U, 0x99U, 7U) == 7U

        SipAbi.WriteU32(scratchVaddr + UcodeHeaderBytes + 4UL, 99999U)
        let badRejected = !ParseUcodeMemory(scratchVaddr, p)
        ResetMetadata()
        return parsedOk && badRejected
    }

    /// Reads a regular file from a scoped FS.ROOT session into a newly allocated and mapped Ring-3 VMO using `FsOpReadRange`.
    /// @param fsEp Scoped FS.ROOT endpoint handle.
    /// @param fsRingBase Mapped 4 KB FS session ring virtual base address.
    /// @param relPath Relative path inside the scoped FS root (starting with `/`).
    /// @param maxBytes Maximum permitted file size in bytes.
    /// @param mapVaddr Target 4 KB-aligned virtual address for mapping the loaded VMO.
    /// @param reqId Monotonic RPC request ID counter.
    /// @param outVmo Receives the created VMO handle on success.
    /// @param outMapBytes Receives the page-rounded mapped byte size on success.
    /// @param outFileBytes Receives the exact loaded file byte length on success.
    /// @returns True when the file existed, fit within <paramref name="maxBytes"/>, and was read completely.
    private func TryLoadFileToVmo(
        fsEp uint64,
        fsRingBase uint64,
        relPath string,
        maxBytes uint64,
        mapVaddr uint64,
        ref reqId uint64,
        out outVmo uint64,
        out outMapBytes uint64,
        out outFileBytes uint64
    ) bool {
        outVmo = 0UL
        outMapBytes = 0UL
        outFileBytes = 0UL

        var i int32 = 0
        while i < relPath.Length {
            SipAbi.WriteU8(fsRingBase + SipServiceProtocol.RingPathOffset + uint64(i), uint8(relPath[i]))
            i = i + 1
        }
        SipAbi.MemoryFence()

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let lReq = reqId
        reqId = reqId + 1UL
        let lSt = SipServiceProtocol.CallSessionBlocking(
            fsEp,
            fsRingBase,
            SipServiceProtocol.FsOpLookupPath,
            SipServiceProtocol.FsFlagRingPath,
            lReq,
            0UL,
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(relPath.Length),
            out r0,
            out r1,
            out r2,
            out r3
        )
        if lSt != SipServiceProtocol.RpcOk || r0 == 0UL || (r2 & 0xFFFFUL) != 2UL {
            return false
        }
        let fileIno = r0

        let sReq = reqId
        reqId = reqId + 1UL
        let sSt = SipServiceProtocol.CallSessionBlocking(
            fsEp,
            fsRingBase,
            SipServiceProtocol.FsOpStatEntry,
            0U,
            sReq,
            fileIno,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if sSt != SipServiceProtocol.RpcOk || r1 == 0UL || r1 > maxBytes {
            return false
        }
        let fileBytes = r1
        let mapBytes = (fileBytes + 4095UL) & 0xFFFFFFFFFFFFF000UL

        var vmo uint64 = 0UL
        var rwGrant uint64 = 0UL
        var mapped uint64 = 0UL
        let rwRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(mapBytes, out vmo) != 0L || SipAbi.VmoGrant(vmo, rwRights, out rwGrant) != 0L {
            if vmo != 0UL {
                let _ = SipAbi.CapRevoke(vmo, 1UL)
            }
            return false
        }
        if !SipServiceProtocol.SendHandleBlocking(fsEp, rwGrant) {
            let _ = SipAbi.CapRevoke(rwGrant, 1UL)
            let _ = SipAbi.CapRevoke(vmo, 1UL)
            return false
        }
        let rReq = reqId
        reqId = reqId + 1UL
        let rSt = SipServiceProtocol.CallSessionBlocking(
            fsEp,
            fsRingBase,
            SipServiceProtocol.FsOpReadRange,
            0U,
            rReq,
            fileIno,
            0UL,
            fileBytes,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if rSt != SipServiceProtocol.RpcOk || r0 != fileBytes {
            let _ = SipAbi.CapRevoke(vmo, 1UL)
            return false
        }
        if SipAbi.VmoMap(0UL, vmo, mapVaddr, 0UL, mapBytes, SipAbi.ProtRead, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(vmo, 1UL)
            return false
        }
        outVmo = vmo
        outMapBytes = mapBytes
        outFileBytes = fileBytes
        return true
    }

    /// Unmaps and closes only the `.ucode` VMO on failed parse.
    private func ReleaseUcodeVmo() void {
        if _ucodeVmo != 0UL {
            if UcodeBaseAddr != 0UL && _ucodeMapBytes > 0UL {
                let _ = SipAbi.VmoUnmap(0UL, _ucodeVmo, UcodeBaseAddr, 0UL, _ucodeMapBytes)
            }
            let _ = SipAbi.CapRevoke(_ucodeVmo, 1UL)
            _ucodeVmo = 0UL
        }
        UcodeBaseAddr = 0UL
        UcodeByteLen = 0UL
        _ucodeMapBytes = 0UL
    }

    /// Unmaps and closes only the `.pnvm` VMO on failed validation.
    private func ReleasePnvmVmo() void {
        if _pnvmVmo != 0UL {
            if PnvmBaseAddr != 0UL && _pnvmMapBytes > 0UL {
                let _ = SipAbi.VmoUnmap(0UL, _pnvmVmo, PnvmBaseAddr, 0UL, _pnvmMapBytes)
            }
            let _ = SipAbi.CapRevoke(_pnvmVmo, 1UL)
            _pnvmVmo = 0UL
        }
        PnvmBaseAddr = 0UL
        PnvmByteLen = 0UL
        _pnvmMapBytes = 0UL
    }
}
