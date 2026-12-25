package Basalt.Sip.UsbInput

import Basalt.Sip.Common

/// Parsed or boot-configured bit layout describing one USB HID Interrupt IN keyboard or mouse report stream.
public class HidPipeFormat {
    /// Logical HID pipe kind (0=unused, 1=keyboard, 2=mouse).
    public var Kind uint32 = 0U

    /// Expected leading Report ID byte (1..255), or 0 when reports carry no Report ID prefix.
    public var ReportId uint32 = 0U

    /// True when keyboard modifier bits (usages 0xE0..0xE7) are present at <see cref="ModBitOffset"/>.
    public var HasModBits bool = false

    /// Bit offset of the 8-bit keyboard modifier bitfield within the report payload.
    public var ModBitOffset uint32 = 0U

    /// Bit offset of the first 8-bit keyboard usage-code array element (for example 6KRO boot reports).
    public var ArrayBitOffset uint32 = 0U

    /// Number of 8-bit keyboard usage-code array elements (0 when absent, up to 16).
    public var ArrayCount uint32 = 0U

    /// Bit offset of the first 1-bit NKRO keyboard usage bitmap entry.
    public var BitmapBitOffset uint32 = 0U

    /// Number of 1-bit NKRO keyboard usage bitmap bits (0 when absent, up to 256).
    public var BitmapBitCount uint32 = 0U

    /// Starting HID Page 0x07 usage ID corresponding to bit 0 of the NKRO bitmap.
    public var BitmapUsageMin uint32 = 0U

    /// Bit offset of the mouse button bitmask (Usage Page 0x09).
    public var ButtonBitOffset uint32 = 0U

    /// Number of mouse button bits (0..8).
    public var ButtonBitCount uint32 = 0U

    /// Bit offset of the signed relative mouse X delta field (Usage 0x30).
    public var XBitOffset uint32 = 0U

    /// Bit width of the signed relative mouse X delta field (8, 12, 16, or 32).
    public var XBitSize uint32 = 0U

    /// Bit offset of the signed relative mouse Y delta field (Usage 0x31).
    public var YBitOffset uint32 = 0U

    /// Bit width of the signed relative mouse Y delta field (8, 12, 16, or 32).
    public var YBitSize uint32 = 0U

    /// Bit offset of the signed relative mouse vertical scroll wheel field (Usage 0x38).
    public var WheelBitOffset uint32 = 0U

    /// Bit width of the signed relative mouse vertical scroll wheel field (0 when absent).
    public var WheelBitSize uint32 = 0U

    /// Initializes a cleared <see cref="HidPipeFormat"/> descriptor.
    public init() {
        Reset()
    }

    /// Resets all format fields to unused defaults.
    public func Reset() void {
        Kind = 0U
        ReportId = 0U
        HasModBits = false
        ModBitOffset = 0U
        ArrayBitOffset = 0U
        ArrayCount = 0U
        BitmapBitOffset = 0U
        BitmapBitCount = 0U
        BitmapUsageMin = 0U
        ButtonBitOffset = 0U
        ButtonBitCount = 0U
        XBitOffset = 0U
        XBitSize = 0U
        YBitOffset = 0U
        YBitSize = 0U
        WheelBitOffset = 0U
        WheelBitSize = 0U
    }

    /// Configures this format for the standard 8-byte USB HID Boot Protocol Keyboard report.
    public func ConfigureBootKeyboard() void {
        Reset()
        Kind = 1U
        HasModBits = true
        ModBitOffset = 0U
        ArrayBitOffset = 16U
        ArrayCount = 6U
    }

    /// Configures this format for the standard 3-byte USB HID Boot Protocol Mouse report.
    public func ConfigureBootMouse() void {
        Reset()
        Kind = 2U
        ButtonBitOffset = 0U
        ButtonBitCount = 5U
        XBitOffset = 8U
        XBitSize = 8U
        YBitOffset = 16U
        YBitSize = 8U
        WheelBitOffset = 24U
        WheelBitSize = 8U
    }
}

/// Parses USB HID 1.11 Report Descriptors into deterministic keyboard (6KRO/NKRO) and mouse (8/12/16-bit relative) bit layouts.
public shared class HidReportDescriptorParser {
    /// Parses a USB HID Report Descriptor at <paramref name="descAddr"/> into <paramref name="outFmt"/>.
    /// @param descAddr Mapped virtual address of the fetched HID Report Descriptor bytes.
    /// @param descLen Byte length of the HID Report Descriptor.
    /// @param outFmt Target format object populated on success.
    /// @returns True when a supported Keyboard or Mouse Application Collection was parsed.
    public func TryParse(descAddr uint64, descLen uint32, outFmt HidPipeFormat) bool {
        outFmt.Reset()
        if descLen < 6U {
            return false
        }

        var stkCap int32 = 16
        var stkPage = [16]uint32{}
        var stkSize = [16]uint32{}
        var stkCount = [16]uint32{}
        var stkReportId = [16]uint32{}
        var stkDepth int32 = 0

        let bitPos = [256]uint32{}
        let bitInit = [256]uint32{}
        let usages = [8]uint32{}

        var usagePage uint32 = 0U
        var reportSize uint32 = 0U
        var reportCount uint32 = 0U
        var curReportId uint32 = 0U
        var colDepth uint32 = 0U
        var appKind uint32 = 0U

        var usageCount int32 = 0
        var usageMin uint32 = 0U
        var hasRange = false

        var pos uint32 = 0U
        while pos < descLen {
            let hdr = uint32(SipAbi.ReadU8(descAddr + uint64(pos)))
            pos = pos + 1U
            if hdr == 0xFEU {
                if (descLen - pos) < 2U {
                    break
                }
                let longLen = uint32(SipAbi.ReadU8(descAddr + uint64(pos)))
                if (2U + longLen) > (descLen - pos) {
                    break
                }
                pos = pos + 2U + longLen
                continue
            }

            let sizeCode = hdr & 3U
            let dataBytes uint32 = if sizeCode == 3U {
                4U
            } else {
                sizeCode
            }
            if pos + dataBytes > descLen {
                break
            }

            var uVal uint32 = 0U
            if dataBytes == 1U {
                uVal = uint32(SipAbi.ReadU8(descAddr + uint64(pos)))
            } else if dataBytes == 2U {
                uVal = uint32(SipAbi.ReadU16(descAddr + uint64(pos)))
            } else if dataBytes == 4U {
                uVal = SipAbi.ReadU32(descAddr + uint64(pos))
            }
            pos = pos + dataBytes

            let tagType = hdr & 0xFCU
            if tagType == 0x04U {
                usagePage = uVal
            } else if tagType == 0x74U {
                reportSize = uVal
            } else if tagType == 0x94U {
                reportCount = uVal
            } else if tagType == 0x84U {
                curReportId = uVal & 0xFFU
            } else if tagType == 0xA4U {
                if stkDepth >= stkCap {
                    let newCap = stkCap * 2
                    let nextPage = [newCap]uint32{}
                    let nextSize = [newCap]uint32{}
                    let nextCount = [newCap]uint32{}
                    let nextReportId = [newCap]uint32{}
                    var si int32 = 0
                    while si < stkDepth {
                        nextPage[si] = stkPage[si]
                        nextSize[si] = stkSize[si]
                        nextCount[si] = stkCount[si]
                        nextReportId[si] = stkReportId[si]
                        si = si + 1
                    }
                    SipHeap.Release(stkPage)
                    SipHeap.Release(stkSize)
                    SipHeap.Release(stkCount)
                    SipHeap.Release(stkReportId)
                    stkPage = nextPage
                    stkSize = nextSize
                    stkCount = nextCount
                    stkReportId = nextReportId
                    stkCap = newCap
                }
                stkPage[stkDepth] = usagePage
                stkSize[stkDepth] = reportSize
                stkCount[stkDepth] = reportCount
                stkReportId[stkDepth] = curReportId
                stkDepth = stkDepth + 1
            } else if tagType == 0xB4U {
                if stkDepth > 0 {
                    stkDepth = stkDepth - 1
                    usagePage = stkPage[stkDepth]
                    reportSize = stkSize[stkDepth]
                    reportCount = stkCount[stkDepth]
                    curReportId = stkReportId[stkDepth]
                }
            } else if tagType == 0x08U {
                if usageCount < 8 {
                    usages[usageCount] = uVal & 0xFFFFU
                    usageCount = usageCount + 1
                }
            } else if tagType == 0x18U {
                usageMin = uVal & 0xFFFFU
                hasRange = true
            } else if tagType == 0x28U {
                hasRange = true
            } else if tagType == 0xA0U {
                if colDepth == 0U && uVal == 1U {
                    let topUsage = if usageCount > 0 {
                        usages[0]
                    } else if hasRange {
                        usageMin
                    } else {
                        0U
                    }
                    if usagePage == 0x01U && (topUsage == 0x06U || topUsage == 0x07U) {
                        appKind = 1U
                    } else if usagePage == 0x01U && (topUsage == 0x02U || topUsage == 0x01U) {
                        appKind = 2U
                    } else {
                        appKind = 0U
                    }
                }
                colDepth = colDepth + 1U
                usageCount = 0
                usageMin = 0U
                hasRange = false
            } else if tagType == 0xC0U {
                if colDepth > 0U {
                    colDepth = colDepth - 1U
                    if colDepth == 0U {
                        appKind = 0U
                    }
                }
                usageCount = 0
                usageMin = 0U
                hasRange = false
            } else if tagType == 0x80U {
                if reportSize > 64U || reportCount > 256U {
                    outFmt.Reset()
                    SipHeap.Release(stkPage)
                    SipHeap.Release(stkSize)
                    SipHeap.Release(stkCount)
                    SipHeap.Release(stkReportId)
                    SipHeap.Release(bitPos)
                    SipHeap.Release(bitInit)
                    SipHeap.Release(usages)
                    return false
                }
                let totalBits = reportSize * reportCount
                let idSlot = int32(curReportId & 0xFFU)
                if bitInit[idSlot] == 0U {
                    bitInit[idSlot] = 1U
                    bitPos[idSlot] = if curReportId != 0U {
                        8U
                    } else {
                        0U
                    }
                }
                let startBit = bitPos[idSlot]
                if startBit > 8192U || totalBits > (8192U - startBit) {
                    outFmt.Reset()
                    SipHeap.Release(stkPage)
                    SipHeap.Release(stkSize)
                    SipHeap.Release(stkCount)
                    SipHeap.Release(stkReportId)
                    SipHeap.Release(bitPos)
                    SipHeap.Release(bitInit)
                    SipHeap.Release(usages)
                    return false
                }
                let isConst = (uVal & 1U) != 0U
                let isVar = (uVal & 2U) != 0U
                let isRel = (uVal & 4U) != 0U

                if !isConst && totalBits > 0U {
                    if appKind == 1U && (outFmt.Kind == 0U || (outFmt.Kind == 1U && outFmt.ReportId == curReportId)) {
                        if usagePage == 0x07U &&
                            isVar &&
                            reportSize == 1U &&
                            hasRange &&
                            usageMin == 0xE0U &&
                            reportCount >= 8U {
                            outFmt.Kind = 1U
                            outFmt.ReportId = curReportId
                            outFmt.HasModBits = true
                            outFmt.ModBitOffset = startBit
                        } else if usagePage == 0x07U &&
                            !isVar &&
                            reportSize == 8U &&
                            reportCount >= 1U &&
                            outFmt.ArrayCount == 0U {
                            outFmt.Kind = 1U
                            outFmt.ReportId = curReportId
                            outFmt.ArrayBitOffset = startBit
                            outFmt.ArrayCount = if reportCount > 16U {
                                16U
                            } else {
                                reportCount
                            }
                        } else if usagePage == 0x07U &&
                            isVar &&
                            reportSize == 1U &&
                            reportCount >= 16U &&
                            (!hasRange || usageMin < 0xE0U) &&
                            outFmt.BitmapBitCount == 0U {
                            outFmt.Kind = 1U
                            outFmt.ReportId = curReportId
                            outFmt.BitmapBitOffset = startBit
                            outFmt.BitmapBitCount = if reportCount > 256U {
                                256U
                            } else {
                                reportCount
                            }
                            outFmt.BitmapUsageMin = if hasRange {
                                usageMin
                            } else {
                                0U
                            }
                        }
                    } else if appKind == 2U &&
                        (outFmt.Kind == 0U || (outFmt.Kind == 2U && outFmt.ReportId == curReportId)) {
                        if usagePage == 0x09U &&
                            isVar &&
                            reportSize == 1U &&
                            reportCount >= 1U &&
                            outFmt.ButtonBitCount == 0U {
                            outFmt.Kind = 2U
                            outFmt.ReportId = curReportId
                            outFmt.ButtonBitOffset = startBit
                            outFmt.ButtonBitCount = if reportCount > 8U {
                                8U
                            } else {
                                reportCount
                            }
                        } else if usagePage == 0x01U && isVar && isRel && reportSize >= 8U && reportSize <= 32U {
                            var k uint32 = 0U
                            while k < reportCount {
                                let u = if int32(k) < usageCount {
                                    usages[int32(k)]
                                } else if hasRange {
                                    usageMin + k
                                } else {
                                    0U
                                }
                                if u == 0x30U && outFmt.XBitSize == 0U {
                                    outFmt.Kind = 2U
                                    outFmt.ReportId = curReportId
                                    outFmt.XBitOffset = startBit + (k * reportSize)
                                    outFmt.XBitSize = reportSize
                                } else if u == 0x31U && outFmt.YBitSize == 0U {
                                    outFmt.Kind = 2U
                                    outFmt.ReportId = curReportId
                                    outFmt.YBitOffset = startBit + (k * reportSize)
                                    outFmt.YBitSize = reportSize
                                } else if u == 0x38U && outFmt.WheelBitSize == 0U {
                                    outFmt.Kind = 2U
                                    outFmt.ReportId = curReportId
                                    outFmt.WheelBitOffset = startBit + (k * reportSize)
                                    outFmt.WheelBitSize = reportSize
                                }
                                k = k + 1U
                            }
                        }
                    }
                }
                bitPos[idSlot] = startBit + totalBits
                usageCount = 0
                usageMin = 0U
                hasRange = false
            } else if tagType == 0x90U || tagType == 0xB0U {
                usageCount = 0
                usageMin = 0U
                hasRange = false
            }
        }

        SipHeap.Release(stkPage)
        SipHeap.Release(stkSize)
        SipHeap.Release(stkCount)
        SipHeap.Release(stkReportId)
        SipHeap.Release(bitPos)
        SipHeap.Release(bitInit)
        SipHeap.Release(usages)
        if outFmt.Kind == 1U && (outFmt.ArrayCount > 0U || outFmt.BitmapBitCount > 0U) {
            return true
        }
        if outFmt.Kind == 2U && outFmt.XBitSize > 0U && outFmt.YBitSize > 0U {
            return true
        }
        outFmt.Reset()
        return false
    }

    /// Reads an unsigned little-endian bitfield of <paramref name="bitCount"/> bits at <paramref name="bitOffset"/> from a HID report buffer.
    /// @param bufAddr Mapped DMA virtual address of the HID report buffer.
    /// @param byteLen Valid transferred byte length of the report.
    /// @param bitOffset Zero-based starting bit offset.
    /// @param bitCount Number of bits to read (1..32).
    /// @returns Extracted unsigned integer value, or 0 when out of bounds.
    public func ReadUnsignedBits(bufAddr uint64, byteLen uint32, bitOffset uint32, bitCount uint32) uint32 {
        if bitCount == 0U || bitCount > 32U || (uint64(bitOffset) + uint64(bitCount)) > (uint64(byteLen) * 8UL) {
            return 0U
        }
        var res uint32 = 0U
        var i uint32 = 0U
        while i < bitCount {
            let absBit = bitOffset + i
            let bVal = uint32(SipAbi.ReadU8(bufAddr + uint64(absBit >> 3)))
            if ((bVal >> int32(absBit & 7U)) & 1U) != 0U {
                res = res | (1U << int32(i))
            }
            i = i + 1U
        }
        return res
    }

    /// Reads a signed two's-complement little-endian bitfield of <paramref name="bitCount"/> bits at <paramref name="bitOffset"/> from a HID report buffer.
    /// @param bufAddr Mapped DMA virtual address of the HID report buffer.
    /// @param byteLen Valid transferred byte length of the report.
    /// @param bitOffset Zero-based starting bit offset.
    /// @param bitCount Number of bits to read (1..32).
    /// @returns Sign-extended 32-bit integer value, or 0 when out of bounds.
    public func ReadSignedBits(bufAddr uint64, byteLen uint32, bitOffset uint32, bitCount uint32) int32 {
        let raw = ReadUnsignedBits(bufAddr, byteLen, bitOffset, bitCount)
        if bitCount == 0U || bitCount >= 32U {
            return int32(raw)
        }
        let signBit = 1U << int32(bitCount - 1U)
        if (raw & signBit) != 0U {
            let mask = 0xFFFFFFFFU << int32(bitCount)
            return int32(raw | mask)
        }
        return int32(raw)
    }
}
