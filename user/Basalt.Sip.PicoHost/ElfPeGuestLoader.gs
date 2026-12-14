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
    ) int64 -> LoadElf64WithAuxv(rawImageAddr, rawLength, 0UL, out entryRip, out guestRsp, out loadedBase)

    /// Parses and W^X-loads an unmodified static x86_64 ELF64 executable with optional AT_BASALT_DLSYM auxiliary vector entry.
    /// @param rawImageAddr Virtual address of the read-only raw ELF64 file VMO.
    /// @param rawLength Total byte length of the raw ELF64 file image.
    /// @param basaltDlsymAddr Optional System V dlsym entry address injected via AT_BASALT_DLSYM, or 0 to omit.
    /// @param entryRip Receives the resolved guest ELF64 entry instruction pointer.
    /// @param guestRsp Receives the initialized 16-byte-aligned System V initial stack pointer.
    /// @param loadedBase Receives the lowest mapped ELF64 virtual base address.
    /// @returns Zero on success, or a non-zero error code.
    public func LoadElf64WithAuxv(
        rawImageAddr uint64,
        rawLength uint64,
        basaltDlsymAddr uint64,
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

        let sp = stackTop - 128UL
        SipAbi.WriteU64(sp + 0x00UL, 1UL)
        SipAbi.WriteU64(sp + 0x08UL, argStrAddr)
        SipAbi.WriteU64(sp + 0x10UL, 0UL)
        SipAbi.WriteU64(sp + 0x18UL, 0UL)
        SipAbi.WriteU64(sp + 0x20UL, 6UL)
        SipAbi.WriteU64(sp + 0x28UL, 4096UL)
        if basaltDlsymAddr != 0UL {
            SipAbi.WriteU64(sp + 0x30UL, 9UL)
            SipAbi.WriteU64(sp + 0x38UL, eEntry)
            SipAbi.WriteU64(sp + 0x40UL, PicoLauncherProtocol.AuxvBasaltDlsym)
            SipAbi.WriteU64(sp + 0x48UL, basaltDlsymAddr)
            SipAbi.WriteU64(sp + 0x50UL, 0UL)
            SipAbi.WriteU64(sp + 0x58UL, 0UL)
        } else {
            SipAbi.WriteU64(sp + 0x30UL, 0UL)
            SipAbi.WriteU64(sp + 0x38UL, 0UL)
        }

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
    ) int64 -> LoadPe32PlusWithImports(
        rawImageAddr,
        rawLength,
        false,
        out entryRip,
        out guestRsp,
        out loadedBase,
        out tebBase
    )

    /// Parses and W^X-loads an unmodified x86_64 Windows PE32+ executable with optional DataDirectory[1] IAT resolution during staging.
    /// @param rawImageAddr Virtual address of the read-only raw PE32+ file VMO.
    /// @param rawLength Total byte length of the raw PE32+ file image.
    /// @param resolveImports True to patch DataDirectory[1] PE32+ import address tables against projected boundary DLLs.
    /// @param entryRip Receives the resolved guest PE32+ entry instruction pointer.
    /// @param guestRsp Receives the initialized Windows x64 initial stack pointer.
    /// @param loadedBase Receives the mapped PE32+ ImageBase virtual address.
    /// @param tebBase Receives the mapped synthetic Windows TEB virtual address for GS_BASE.
    /// @returns Zero on success, or a non-zero error code.
    public func LoadPe32PlusWithImports(
        rawImageAddr uint64,
        rawLength uint64,
        resolveImports bool,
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
        let importRva = if optSize >= 128UL {
            uint64(SipAbi.ReadU32(peHdr + 0x90UL))
        } else {
            0UL
        }
        let importSize = if optSize >= 128UL {
            uint64(SipAbi.ReadU32(peHdr + 0x94UL))
        } else {
            0UL
        }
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
                    let mapSt = MapPeSectionWithOptionalImports(
                        rawImageAddr,
                        rawLength,
                        secTable,
                        secCount,
                        resolveImports,
                        importRva,
                        importSize,
                        rawImageAddr + rawPtr,
                        copyBytes,
                        imageBase + virtAddr,
                        virtAddr,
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
        if resolveImports {
            SipAbi.WriteU64(guestRsp, PicoSyncTable.GetWinThreadExitThunkAddr())
        }
        loadedBase = imageBase
        tebBase = GuestTebBase
        return 0L
    }

    /// Maps one PE32+ section with strict W^X enforcement, patching any DataDirectory[1] IAT slots inside the section while writable.
    /// @param rawImageAddr Virtual base of raw PE32+ image VMO.
    /// @param rawLength Exact raw PE32+ file byte length.
    /// @param secTable Pointer to PE32+ section header table inside rawImageAddr.
    /// @param secCount Number of PE32+ section headers.
    /// @param resolveImports True to resolve PE32+ imports overlapping this section.
    /// @param importRva RVA of DataDirectory[1] import descriptor table.
    /// @param importSize Byte size of DataDirectory[1] import descriptor table.
    /// @param rawSrc Source pointer to section raw bytes.
    /// @param fileBytes Number of section bytes to copy.
    /// @param pageBase Target 4 KiB-aligned guest virtual base address.
    /// @param sectionRva Section virtual RVA relative to ImageBase.
    /// @param mapBytes Page-rounded total virtual mapping size.
    /// @param isWrite True for writable non-executable sections.
    /// @param isExec True for executable non-writable sections.
    /// @returns Zero on success, or a negative status code.
    private func MapPeSectionWithOptionalImports(
        rawImageAddr uint64,
        rawLength uint64,
        secTable uint64,
        secCount uint64,
        resolveImports bool,
        importRva uint64,
        importSize uint64,
        rawSrc uint64,
        fileBytes uint64,
        pageBase uint64,
        sectionRva uint64,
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
            CopyBytes(pageBase, rawSrc, fileBytes)
            if resolveImports && importRva != 0UL && importSize >= 20UL {
                let impSt = PatchImportsInStagedSection(
                    rawImageAddr,
                    rawLength,
                    secTable,
                    secCount,
                    importRva,
                    sectionRva,
                    mapBytes,
                    pageBase
                )
                if impSt != 0L {
                    return impSt
                }
            }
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
        CopyBytes(LoaderScratchBase, rawSrc, fileBytes)
        if resolveImports && importRva != 0UL && importSize >= 20UL {
            let impSt = PatchImportsInStagedSection(
                rawImageAddr,
                rawLength,
                secTable,
                secCount,
                importRva,
                sectionRva,
                mapBytes,
                LoaderScratchBase
            )
            if impSt != 0L {
                let _ = SipAbi.CapRevoke(segVmo, 0UL)
                return impSt
            }
        }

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

    /// Walks DataDirectory[1] IMAGE_IMPORT_DESCRIPTOR entries and patches any FirstThunk IAT entries inside the staged section.
    /// @param rawImageAddr Virtual base of raw PE32+ file VMO.
    /// @param rawLength Exact raw PE32+ file byte length.
    /// @param secTable Pointer to PE32+ section header table inside rawImageAddr.
    /// @param secCount Number of PE32+ section headers.
    /// @param importRva RVA of DataDirectory[1] import descriptor table.
    /// @param sectionRva Section starting RVA.
    /// @param sectionSpan Section mapped byte span.
    /// @param stageBase Writable staging address for the section.
    /// @returns Zero on success, or negative error code on malformed or unresolved import.
    private func PatchImportsInStagedSection(
        rawImageAddr uint64,
        rawLength uint64,
        secTable uint64,
        secCount uint64,
        importRva uint64,
        sectionRva uint64,
        sectionSpan uint64,
        stageBase uint64
    ) int64 {
        var descOff uint64 = 0UL
        if !TryRvaToFileOffset(secTable, secCount, importRva, rawLength, out descOff) {
            return -34L
        }
        var dIdx uint64 = 0UL
        while dIdx < 32UL {
            let off = descOff + (dIdx * 20UL)
            if off + 20UL > rawLength {
                return -34L
            }
            let oftRva = uint64(SipAbi.ReadU32(rawImageAddr + off + 0x00UL))
            let nameRva = uint64(SipAbi.ReadU32(rawImageAddr + off + 0x0CUL))
            let ftRva = uint64(SipAbi.ReadU32(rawImageAddr + off + 0x10UL))
            if oftRva == 0UL && nameRva == 0UL && ftRva == 0UL {
                break
            }
            if ftRva >= sectionRva && ftRva < (sectionRva + sectionSpan) {
                var dllNameOff uint64 = 0UL
                let lookupRva = if oftRva != 0UL {
                    oftRva
                } else {
                    ftRva
                }
                var lookupOff uint64 = 0UL
                if !TryRvaToFileOffset(secTable, secCount, nameRva, rawLength, out dllNameOff) ||
                    !TryRvaToFileOffset(secTable, secCount, lookupRva, rawLength, out lookupOff) {
                    return -35L
                }
                var tIdx uint64 = 0UL
                while tIdx < 128UL {
                    let tOff = lookupOff + (tIdx * 8UL)
                    if tOff + 8UL > rawLength {
                        return -35L
                    }
                    let thunkVal = SipAbi.ReadU64(rawImageAddr + tOff)
                    if thunkVal == 0UL {
                        break
                    }
                    if (thunkVal & 0x8000000000000000UL) != 0UL {
                        return -36L
                    }
                    var hintOff uint64 = 0UL
                    if !TryRvaToFileOffset(secTable, secCount, thunkVal & 0x7FFFFFFFUL, rawLength, out hintOff) {
                        return -36L
                    }
                    let resolved = Win64ModuleProjector.ResolveExportByDllAndName(
                        rawImageAddr + dllNameOff,
                        rawImageAddr + hintOff + 2UL
                    )
                    if resolved == 0UL {
                        return -37L
                    }
                    let iatOff = (ftRva - sectionRva) + (tIdx * 8UL)
                    if iatOff + 8UL > sectionSpan {
                        return -38L
                    }
                    SipAbi.WriteU64(stageBase + iatOff, resolved)
                    tIdx = tIdx + 1UL
                }
            }
            dIdx = dIdx + 1UL
        }
        return 0L
    }

    /// Translates a PE32+ Relative Virtual Address (RVA) into its raw file byte offset using the PE section headers.
    /// @param secTable Pointer to PE32+ section header table inside rawImageAddr.
    /// @param secCount Number of PE32+ section headers.
    /// @param rva Relative Virtual Address to translate.
    /// @param rawLength Total raw PE32+ file byte length.
    /// @param outOffset Receives the translated raw file offset.
    /// @returns True when <paramref name="rva"/> maps inside a valid raw section.
    private func TryRvaToFileOffset(
        secTable uint64,
        secCount uint64,
        rva uint64,
        rawLength uint64,
        out outOffset uint64
    ) bool {
        outOffset = 0UL
        var i uint64 = 0UL
        while i < secCount {
            let sec = secTable + (i * 40UL)
            let vSize = uint64(SipAbi.ReadU32(sec + 0x08UL))
            let vAddr = uint64(SipAbi.ReadU32(sec + 0x0CUL))
            let rSize = uint64(SipAbi.ReadU32(sec + 0x10UL))
            let rPtr = uint64(SipAbi.ReadU32(sec + 0x14UL))
            let span = if vSize > rSize {
                vSize
            } else {
                rSize
            }
            if rva >= vAddr && rva < (vAddr + span) {
                let delta = rva - vAddr
                if delta < rSize && (rPtr + delta) < rawLength {
                    outOffset = rPtr + delta
                    return true
                }
                return false
            }
            i = i + 1UL
        }
        return false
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
