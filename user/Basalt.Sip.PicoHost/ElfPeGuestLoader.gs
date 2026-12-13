package Basalt.Sip.PicoHost

import Basalt.Sip.Common

/// Pure Ring-3 G# W^X loader for unmodified static ELF64 and Windows PE32+ guest binaries inside a Pico-process.
public shared class ElfPeGuestLoader {
    /// Temporary scratch virtual address used while populating RX or RO guest VMOs via derived RW grants.
    public const LoaderScratchBase uint64 = 0x0000007003000000UL

    /// Guard-paged 16 KiB guest stack mapped base address (lower guard at 0x6000000000, upper guard at 0x6000005000).
    public const GuestStackBase uint64 = 0x0000006000001000UL

    /// Byte size of the guest initial stack VMO (16 KiB).
    public const GuestStackBytes uint64 = 16384UL

    /// Mapped virtual address of the synthetic Windows x64 TEB and PEB page.
    public const GuestTebBase uint64 = 0x0000006000100000UL

    /// Standard 4 KiB page mask clearing low 12 offset bits.
    public const PageMask uint64 = 0xFFFFFFFFFFFFF000UL

    /// Standard 4 KiB page size in bytes.
    public const Page4K uint64 = 4096UL

    /// Parses and W^X-loads an unmodified static x86_64 ELF64 executable from rawImageAddr into the current Pico-process.
    /// @param rawImageAddr Virtual address of the read-only raw ELF64 file VMO.
    /// @param rawLength Total byte length of the raw ELF64 file image.
    /// @param entryRip Receives the resolved guest ELF64 entry instruction pointer.
    /// @param guestRsp Receives the initialized 16-byte-aligned System V initial stack pointer.
    /// @param loadedBase Receives the lowest mapped ELF64 virtual base address.
    /// @returns Zero on success, or a non-zero error code.
    public func LoadElf64(
        rawImageAddr uint64,
        rawLength uint64,
        out entryRip uint64,
        out guestRsp uint64,
        out loadedBase uint64
    ) int64 {
        entryRip = 0UL
        guestRsp = 0UL
        loadedBase = 0UL

        if rawImageAddr == 0UL || rawLength < 64UL {
            return -1L
        }
        let magic = SipAbi.ReadU32(rawImageAddr + 0x00UL)
        if magic != 0x464C457Fu {
            return -2L
        }
        let elfClass = SipAbi.ReadU8(rawImageAddr + 0x04UL)
        let elfData = SipAbi.ReadU8(rawImageAddr + 0x05UL)
        let elfType = SipAbi.ReadU16(rawImageAddr + 0x10UL)
        let elfMachine = SipAbi.ReadU16(rawImageAddr + 0x12UL)
        if elfClass != 2 || elfData != 1 || elfType != 2 || elfMachine != 62 {
            return -3L
        }

        let eEntry = SipAbi.ReadU64(rawImageAddr + 0x18UL)
        let ePhoff = SipAbi.ReadU64(rawImageAddr + 0x20UL)
        let ePhentsize = uint64(SipAbi.ReadU16(rawImageAddr + 0x36UL))
        let ePhnum = uint64(SipAbi.ReadU16(rawImageAddr + 0x38UL))
        if ePhentsize < 56UL || ePhnum == 0UL || ePhnum > 16UL {
            return -4L
        }
        if ePhoff + (ePhnum * ePhentsize) > rawLength {
            return -5L
        }

        var minBase uint64 = 0xFFFFFFFFFFFFFFFFUL
        var loadedCount uint64 = 0UL
        var idx uint64 = 0UL
        while idx < ePhnum {
            let ph = rawImageAddr + ePhoff + (idx * ePhentsize)
            let pType = SipAbi.ReadU32(ph + 0x00UL)
            if pType == 1u {
                let pFlags = SipAbi.ReadU32(ph + 0x04UL)
                let pOffset = SipAbi.ReadU64(ph + 0x08UL)
                let pVaddr = SipAbi.ReadU64(ph + 0x10UL)
                let pFilesz = SipAbi.ReadU64(ph + 0x20UL)
                let pMemsz = SipAbi.ReadU64(ph + 0x28UL)

                let isExec = (pFlags & 1u) != 0u
                let isWrite = (pFlags & 2u) != 0u
                if isExec && isWrite {
                    return -6L
                }
                if pMemsz < pFilesz || pOffset + pFilesz > rawLength {
                    return -7L
                }
                if pMemsz > 0UL {
                    let pageBase = pVaddr & PageMask
                    let leadPad = pVaddr - pageBase
                    let mapBytes = (leadPad + pMemsz + (Page4K - 1UL)) & PageMask
                    let mapSt = MapGuestSegment(
                        rawImageAddr + pOffset,
                        pFilesz,
                        pageBase,
                        leadPad,
                        mapBytes,
                        isWrite,
                        isExec
                    )
                    if mapSt != 0L {
                        return mapSt
                    }
                    if pageBase < minBase {
                        minBase = pageBase
                    }
                    loadedCount = loadedCount + 1UL
                }
            }
            idx = idx + 1UL
        }

        if loadedCount == 0UL || minBase == 0xFFFFFFFFFFFFFFFFUL {
            return -8L
        }

        var stackVmo uint64 = 0UL
        let stCreate = SipAbi.VmoCreate(GuestStackBytes, out stackVmo)
        if stCreate != 0L {
            return -9L
        }
        var mappedStack uint64 = 0UL
        let stMap = SipAbi.VmoMap(
            0UL,
            stackVmo,
            GuestStackBase,
            0UL,
            GuestStackBytes,
            SipAbi.ProtReadWrite,
            out mappedStack
        )
        if stMap != 0L {
            return -10L
        }

        let stackTop = GuestStackBase + GuestStackBytes
        let argStrAddr = stackTop - 16UL
        SipAbi.WriteU64(argStrAddr, 0x00666C6574736567UL)

        let sp = stackTop - 96UL
        SipAbi.WriteU64(sp + 0x00UL, 1UL)
        SipAbi.WriteU64(sp + 0x08UL, argStrAddr)
        SipAbi.WriteU64(sp + 0x10UL, 0UL)
        SipAbi.WriteU64(sp + 0x18UL, 0UL)
        SipAbi.WriteU64(sp + 0x20UL, 6UL)
        SipAbi.WriteU64(sp + 0x28UL, 4096UL)
        SipAbi.WriteU64(sp + 0x30UL, 0UL)
        SipAbi.WriteU64(sp + 0x38UL, 0UL)

        entryRip = eEntry
        guestRsp = sp
        loadedBase = minBase
        return 0L
    }

    /// Parses and W^X-loads an unmodified x86_64 Windows PE32+ executable from rawImageAddr into the current Pico-process.
    /// @param rawImageAddr Virtual address of the read-only raw PE32+ file VMO.
    /// @param rawLength Total byte length of the raw PE32+ file image.
    /// @param entryRip Receives the resolved guest PE32+ entry instruction pointer.
    /// @param guestRsp Receives the initialized Windows x64 initial stack pointer.
    /// @param loadedBase Receives the mapped PE32+ ImageBase virtual address.
    /// @param tebBase Receives the mapped synthetic Windows TEB virtual address for GS_BASE.
    /// @returns Zero on success, or a non-zero error code.
    public func LoadPe32Plus(
        rawImageAddr uint64,
        rawLength uint64,
        out entryRip uint64,
        out guestRsp uint64,
        out loadedBase uint64,
        out tebBase uint64
    ) int64 {
        entryRip = 0UL
        guestRsp = 0UL
        loadedBase = 0UL
        tebBase = 0UL

        if rawImageAddr == 0UL || rawLength < 128UL {
            return -20L
        }
        if SipAbi.ReadU16(rawImageAddr + 0x00UL) != 0x5A4D {
            return -21L
        }
        let peOff = uint64(SipAbi.ReadU32(rawImageAddr + 0x3CUL))
        if peOff + 24UL > rawLength {
            return -22L
        }
        let peHdr = rawImageAddr + peOff
        if SipAbi.ReadU32(peHdr + 0x00UL) != 0x00004550u {
            return -23L
        }
        if SipAbi.ReadU16(peHdr + 0x04UL) != 0x8664 {
            return -24L
        }
        let secCount = uint64(SipAbi.ReadU16(peHdr + 0x06UL))
        let optSize = uint64(SipAbi.ReadU16(peHdr + 0x14UL))
        if secCount == 0UL || secCount > 16UL || optSize < 112UL {
            return -25L
        }
        if SipAbi.ReadU16(peHdr + 0x18UL) != 0x020B {
            return -26L
        }

        let entryRva = uint64(SipAbi.ReadU32(peHdr + 0x28UL))
        let imageBase = SipAbi.ReadU64(peHdr + 0x30UL)
        let secTable = peHdr + 24UL + optSize
        if peOff + 24UL + optSize + (secCount * 40UL) > rawLength {
            return -27L
        }

        var idx uint64 = 0UL
        while idx < secCount {
            let sec = secTable + (idx * 40UL)
            let virtSize = uint64(SipAbi.ReadU32(sec + 0x08UL))
            let virtAddr = uint64(SipAbi.ReadU32(sec + 0x0CUL))
            let rawSize = uint64(SipAbi.ReadU32(sec + 0x10UL))
            let rawPtr = uint64(SipAbi.ReadU32(sec + 0x14UL))
            let chars = SipAbi.ReadU32(sec + 0x24UL)

            if (chars & 0x02000000u) == 0u {
                let span = if virtSize > rawSize {
                    virtSize
                } else {
                    rawSize
                }
                if span > 0UL {
                    let isExec = (chars & 0x20000000u) != 0u
                    let isWrite = (chars & 0x80000000u) != 0u
                    if isExec && isWrite {
                        return -28L
                    }
                    if rawSize > 0UL && (rawPtr + rawSize > rawLength) {
                        return -29L
                    }
                    let alignedSpan = (span + (Page4K - 1UL)) & PageMask
                    let copyBytes = if rawSize < alignedSpan {
                        rawSize
                    } else {
                        alignedSpan
                    }
                    let mapSt = MapGuestSegment(
                        rawImageAddr + rawPtr,
                        copyBytes,
                        imageBase + virtAddr,
                        0UL,
                        alignedSpan,
                        isWrite,
                        isExec
                    )
                    if mapSt != 0L {
                        return mapSt
                    }
                }
            }
            idx = idx + 1UL
        }

        var stackVmo uint64 = 0UL
        if SipAbi.VmoCreate(GuestStackBytes, out stackVmo) != 0L {
            return -30L
        }
        var mappedStack uint64 = 0UL
        if SipAbi.VmoMap(
            0UL,
            stackVmo,
            GuestStackBase,
            0UL,
            GuestStackBytes,
            SipAbi.ProtReadWrite,
            out mappedStack
        ) != 0L {
            return -31L
        }

        var tebVmo uint64 = 0UL
        if SipAbi.VmoCreate(Page4K, out tebVmo) != 0L {
            return -32L
        }
        var mappedTeb uint64 = 0UL
        if SipAbi.VmoMap(0UL, tebVmo, GuestTebBase, 0UL, Page4K, SipAbi.ProtReadWrite, out mappedTeb) != 0L {
            return -33L
        }

        let pebAddr = GuestTebBase + 0x200UL
        SipAbi.WriteU64(GuestTebBase + 0x08UL, GuestStackBase + GuestStackBytes)
        SipAbi.WriteU64(GuestTebBase + 0x10UL, GuestStackBase)
        SipAbi.WriteU64(GuestTebBase + 0x30UL, GuestTebBase)
        SipAbi.WriteU64(GuestTebBase + 0x40UL, 4000UL)
        SipAbi.WriteU64(GuestTebBase + 0x48UL, 4001UL)
        SipAbi.WriteU64(GuestTebBase + 0x60UL, pebAddr)
        SipAbi.WriteU64(pebAddr + 0x10UL, imageBase)

        entryRip = imageBase + entryRva
        guestRsp = (GuestStackBase + GuestStackBytes) - 40UL
        loadedBase = imageBase
        tebBase = GuestTebBase
        return 0L
    }

    /// Maps one guest segment with strict W^X enforcement, revoking any temporary RW staging mapping before RX/RO mapping.
    /// @param rawSrc Source address of raw segment bytes in the raw guest image VMO.
    /// @param fileBytes Number of initialized file bytes to copy.
    /// @param pageBase Target 4 KiB-aligned guest virtual base address.
    /// @param leadPad Byte offset within the first mapped page where rawSrc begins.
    /// @param mapBytes Page-rounded total virtual mapping size in bytes.
    /// @param isWrite True for writable non-executable data segments.
    /// @param isExec True for executable non-writable code segments.
    /// @returns Zero on success, or a negative status code.
    public func MapGuestSegment(
        rawSrc uint64,
        fileBytes uint64,
        pageBase uint64,
        leadPad uint64,
        mapBytes uint64,
        isWrite bool,
        isExec bool
    ) int64 {
        var segVmo uint64 = 0UL
        if SipAbi.VmoCreate(mapBytes, out segVmo) != 0L {
            return -40L
        }

        if isWrite {
            var mapped uint64 = 0UL
            if SipAbi.VmoMap(0UL, segVmo, pageBase, 0UL, mapBytes, SipAbi.ProtReadWrite, out mapped) != 0L {
                return -41L
            }
            CopyBytes(pageBase + leadPad, rawSrc, fileBytes)
            return 0L
        }

        var rwGrant uint64 = 0UL
        let rwRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap
        if SipAbi.VmoGrant(segVmo, rwRights, out rwGrant) != 0L {
            return -42L
        }
        var staging uint64 = 0UL
        if SipAbi.VmoMap(0UL, rwGrant, LoaderScratchBase, 0UL, mapBytes, SipAbi.ProtReadWrite, out staging) != 0L {
            return -43L
        }
        CopyBytes(LoaderScratchBase + leadPad, rawSrc, fileBytes)

        if SipAbi.CapRevoke(segVmo, 0UL) != 0L {
            return -44L
        }

        let finalProt = if isExec {
            SipAbi.ProtReadExec
        } else {
            SipAbi.ProtRead
        }
        var finalMapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, segVmo, pageBase, 0UL, mapBytes, finalProt, out finalMapped) != 0L {
            return -45L
        }
        return 0L
    }

    /// Copies len bytes from src to dst in Ring 3.
    /// @param dst Destination writable Ring-3 virtual address.
    /// @param src Source readable Ring-3 virtual address.
    /// @param len Number of bytes to copy.
    public func CopyBytes(dst uint64, src uint64, len uint64) void {
        var i uint64 = 0UL
        while i < len {
            let b = SipAbi.ReadU8(src + i)
            SipAbi.WriteU8(dst + i, b)
            i = i + 1UL
        }
    }
}
