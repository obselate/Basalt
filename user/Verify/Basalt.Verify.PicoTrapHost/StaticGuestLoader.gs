package Basalt.Verify.PicoTrapHost

import Basalt.Sip.Common

/// Minimal Ring-3 W^X static loader for unmodified x86_64 ELF64 ET_EXEC and Windows PE32+ verification guests.
public shared class StaticGuestLoader {
    /// Temporary scratch virtual address used while populating RX or RO guest VMOs via derived RW grants.
    public const LoaderScratchBase uint64 = 0x0000007003000000UL

    /// Guard-paged guest main stack mapped base address.
    public const GuestStackBase uint64 = 0x0000006000001000UL

    /// Byte size of the guest initial stack VMO (16 KB).
    public const GuestStackBytes uint64 = 16384UL

    /// Mapped virtual address of the synthetic Windows x64 TEB and PEB page.
    public const GuestTebBase uint64 = 0x0000006000100000UL

    /// Exclusive virtual address ceiling separating guest mappings from the host image at 0x70_0000_0000.
    public const GuestVaCeiling uint64 = 0x0000007000000000UL

    /// Standard 4 KB page mask clearing low 12 offset bits.
    public const PageMask uint64 = 0xFFFFFFFFFFFFF000UL

    /// Standard 4 KB page size in bytes.
    public const Page4K uint64 = 4096UL

    /// Validates that a guest buffer range stays strictly inside the lower canonical guest region below GuestVaCeiling.
    /// @param addr Starting virtual address.
    /// @param len Byte length of the mapping.
    /// @returns True when the range is valid and does not overlap host addresses.
    public func IsValidGuestBuffer(addr uint64, len uint64) bool {
        if addr < 0x10000UL || len == 0UL || len > GuestVaCeiling {
            return false
        }
        return addr <= (GuestVaCeiling - len)
    }

    /// Parses and W^X-loads an unmodified static x86_64 ELF64 executable from <paramref name="rawImageAddr"/>.
    /// @param rawImageAddr Virtual address of the read-only raw ELF64 file VMO.
    /// @param rawLength Total byte length of the raw ELF64 file image.
    /// @param entryRip Receives the resolved guest ELF64 entry instruction pointer.
    /// @param guestRsp Receives the initialized 16-byte-aligned System V initial stack pointer.
    /// @param loadedBase Receives the lowest mapped ELF64 virtual base address.
    /// @returns Zero on success, or a negative error code.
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
        if SipAbi.ReadU32(rawImageAddr + 0x00UL) != 0x464C457Fu {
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
        if ePhentsize < 56UL || ePhnum == 0UL || ePhnum > 32UL {
            return -4L
        }
        let phTableBytes = ePhnum * ePhentsize
        if ePhoff > rawLength || phTableBytes > (rawLength - ePhoff) {
            return -5L
        }

        var minBase uint64 = 0xFFFFFFFFFFFFFFFFUL
        var loadedCount uint64 = 0UL
        var idx uint64 = 0UL
        while idx < ePhnum {
            let ph = rawImageAddr + ePhoff + (idx * ePhentsize)
            if SipAbi.ReadU32(ph + 0x00UL) == 1u {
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
                if pMemsz < pFilesz || pMemsz > 33554432UL || pOffset > rawLength || pFilesz > (rawLength - pOffset) {
                    return -7L
                }
                if pMemsz > 0UL {
                    let pageBase = pVaddr & PageMask
                    let leadPad = pVaddr - pageBase
                    let mapBytes = (leadPad + pMemsz + (Page4K - 1UL)) & PageMask
                    if mapBytes == 0UL || !IsValidGuestBuffer(pageBase, mapBytes) {
                        return -7L
                    }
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

        if loadedCount == 0UL || minBase == 0xFFFFFFFFFFFFFFFFUL || eEntry < 0x10000UL || eEntry >= GuestVaCeiling {
            return -8L
        }

        var stackVmo uint64 = 0UL
        if SipAbi.VmoCreate(GuestStackBytes, out stackVmo) != 0L {
            return -9L
        }
        var mappedStack uint64 = 0UL
        if SipAbi.VmoMap(0UL, stackVmo, GuestStackBase, 0UL, GuestStackBytes, SipAbi.ProtReadWrite, out mappedStack) !=
        0L {
            let _ = SipAbi.CapRevoke(stackVmo, 1UL)
            return -10L
        }

        let stackTop = GuestStackBase + GuestStackBytes
        let randAddr = stackTop - 32UL
        SipAbi.WriteU64(randAddr + 0UL, 0x9E3779B97F4A7C15UL)
        SipAbi.WriteU64(randAddr + 8UL, 0xBF58476D1CE4E5B9UL)

        let strArena = stackTop - 64UL
        SipAbi.WriteU64(strArena + 0UL, 0x7070612F6E69622FUL)
        SipAbi.WriteU64(strArena + 8UL, 0UL)

        let sp = (strArena - 256UL) & 0xFFFFFFFFFFFFFFF0UL
        var off uint64 = 0UL
        SipAbi.WriteU64(sp + off, 1UL)
        off = off + 8UL
        SipAbi.WriteU64(sp + off, strArena)
        off = off + 8UL
        SipAbi.WriteU64(sp + off, 0UL)
        off = off + 8UL
        SipAbi.WriteU64(sp + off, 0UL)
        off = off + 8UL
        off = WriteAuxvPair(sp, off, 6UL, 4096UL)
        off = WriteAuxvPair(sp, off, 9UL, eEntry)
        off = WriteAuxvPair(sp, off, 25UL, randAddr)
        off = WriteAuxvPair(sp, off, 31UL, strArena)
        let _ = WriteAuxvPair(sp, off, 0UL, 0UL)

        entryRip = eEntry
        guestRsp = sp
        loadedBase = minBase
        return 0L
    }

    /// Parses and W^X-loads an unmodified static x86_64 Windows PE32+ executable from <paramref name="rawImageAddr"/>.
    /// @param rawImageAddr Virtual address of the read-only raw PE32+ file VMO.
    /// @param rawLength Total byte length of the raw PE32+ file image.
    /// @param entryRip Receives the resolved guest PE32+ entry instruction pointer.
    /// @param guestRsp Receives the initialized Windows x64 initial stack pointer.
    /// @param loadedBase Receives the mapped PE32+ ImageBase virtual address.
    /// @param tebBase Receives the mapped synthetic Windows TEB virtual address for GS_BASE.
    /// @returns Zero on success, or a negative error code.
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
        if peOff > rawLength || 24UL > (rawLength - peOff) {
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
        let sizeOfImage = uint64(SipAbi.ReadU32(peHdr + 0x50UL))
        let secTable = peHdr + 24UL + optSize
        let hdrTail = 24UL + optSize + (secCount * 40UL)
        if hdrTail > (rawLength - peOff) ||
            sizeOfImage == 0UL ||
            sizeOfImage > 67108864UL ||
            !IsValidGuestBuffer(imageBase, sizeOfImage) {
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
                    if span > 33554432UL || (rawSize > 0UL && (rawPtr > rawLength || rawSize > (rawLength - rawPtr))) {
                        return -29L
                    }
                    let alignedSpan = (span + (Page4K - 1UL)) & PageMask
                    if alignedSpan == 0UL || !IsValidGuestBuffer(imageBase + virtAddr, alignedSpan) {
                        return -29L
                    }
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
        if SipAbi.VmoMap(0UL, stackVmo, GuestStackBase, 0UL, GuestStackBytes, SipAbi.ProtReadWrite, out mappedStack) !=
        0L {
            let _ = SipAbi.CapRevoke(stackVmo, 1UL)
            return -31L
        }

        var tebVmo uint64 = 0UL
        if SipAbi.VmoCreate(Page4K, out tebVmo) != 0L {
            return -32L
        }
        var mappedTeb uint64 = 0UL
        if SipAbi.VmoMap(0UL, tebVmo, GuestTebBase, 0UL, Page4K, SipAbi.ProtReadWrite, out mappedTeb) != 0L {
            let _ = SipAbi.CapRevoke(tebVmo, 1UL)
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

    /// Maps one guest segment with strict W^X enforcement, revoking any temporary RW staging mapping before RX or RO mapping.
    /// @param rawSrc Source address of raw segment bytes in the raw guest image VMO.
    /// @param fileBytes Number of initialized file bytes to copy.
    /// @param pageBase Target 4 KB-aligned guest virtual base address.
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
                let _ = SipAbi.CapRevoke(segVmo, 1UL)
                return -41L
            }
            CopyBytes(pageBase + leadPad, rawSrc, fileBytes)
            return 0L
        }

        var rwGrant uint64 = 0UL
        let rwRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap
        if SipAbi.VmoGrant(segVmo, rwRights, out rwGrant) != 0L {
            let _ = SipAbi.CapRevoke(segVmo, 1UL)
            return -42L
        }
        var staging uint64 = 0UL
        if SipAbi.VmoMap(0UL, rwGrant, LoaderScratchBase, 0UL, mapBytes, SipAbi.ProtReadWrite, out staging) != 0L {
            let _ = SipAbi.CapRevoke(segVmo, 1UL)
            return -43L
        }
        CopyBytes(LoaderScratchBase + leadPad, rawSrc, fileBytes)

        if SipAbi.CapRevoke(segVmo, 0UL) != 0L {
            let _ = SipAbi.CapRevoke(segVmo, 1UL)
            return -44L
        }

        let finalProt = if isExec {
            SipAbi.ProtReadExec
        } else {
            SipAbi.ProtRead
        }
        var finalMapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, segVmo, pageBase, 0UL, mapBytes, finalProt, out finalMapped) != 0L {
            let _ = SipAbi.CapRevoke(segVmo, 1UL)
            return -45L
        }
        return 0L
    }

    /// Writes one 16-byte System V ELF64 auxiliary vector pair onto the initial guest stack.
    /// @param sp Base stack pointer.
    /// @param off Current byte offset from <paramref name="sp"/>.
    /// @param auxType Auxiliary vector entry tag.
    /// @param auxVal Auxiliary vector entry value.
    /// @returns Updated byte offset (<paramref name="off"/> + 16).
    private func WriteAuxvPair(sp uint64, off uint64, auxType uint64, auxVal uint64) uint64 {
        SipAbi.WriteU64(sp + off + 0UL, auxType)
        SipAbi.WriteU64(sp + off + 8UL, auxVal)
        return off + 16UL
    }

    /// Copies <paramref name="len"/> bytes from <paramref name="src"/> to <paramref name="dst"/> in Ring 3.
    /// @param dst Destination writable Ring-3 virtual address.
    /// @param src Source readable Ring-3 virtual address.
    /// @param len Number of bytes to copy.
    public func CopyBytes(dst uint64, src uint64, len uint64) void {
        if len > 0UL {
            SipAbi.MemCopy(dst, src, len)
        }
    }
}
