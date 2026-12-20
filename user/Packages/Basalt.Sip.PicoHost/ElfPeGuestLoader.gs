package Basalt.Sip.PicoHost

import Basalt.Sip.Common

/// Pure Ring-3 G# W^X loader for unmodified ELF64 (ET_EXEC and ET_DYN static-PIE) and Windows PE32+ executables and user-mode DLLs inside a Pico-process.
public shared class ElfPeGuestLoader {
    /// Temporary scratch virtual address used while populating RX or RO guest VMOs via derived RW grants.
    public const LoaderScratchBase uint64 = 0x0000007003000000UL

    /// Temporary scratch virtual address used while populating RX or RO user-mode DLL VMOs during nested PE32+ import resolution.
    public const DllLoaderScratchBase uint64 = 0x0000007003400000UL

    /// Guard-paged guest main stack mapped base address (lower guard at 0x60_0000_0000).
    public const GuestStackBase uint64 = 0x0000006000001000UL

    /// Byte size of the Stage 4 guest initial stack VMO (16 KB).
    public const GuestStackBytes uint64 = 16384UL

    /// Byte size of the Wave 3D/4A Linux ELF64 initial main stack VMO (512 KB).
    public const LinuxMainStackBytes uint64 = 524288UL

    /// Byte size of the Wave 3D/4A Windows PE32+ initial main stack VMO (64 KB).
    public const Win64MainStackBytes uint64 = 65536UL

    /// Default virtual load bias applied to position-independent ET_DYN ELF64 executables (256 MB).
    public const ElfPieLoadBias uint64 = 0x0000000010000000UL

    /// Fixed virtual load bias applied to the Ring-3 ELF64 PT_INTERP dynamic linker (LDBASALT.SO).
    public const ElfInterpLoadBias uint64 = 0x0000006800000000UL

    /// Active recursive PE32+ image load depth used to assign disjoint scratch virtual apertures for transitive DLL imports.
    private var _peLoadDepth int32 = 0

    /// Mapped virtual address of the synthetic Windows x64 TEB and PEB page.
    public const GuestTebBase uint64 = 0x0000006000100000UL

    /// Standard 4 KB page mask clearing low 12 offset bits.
    public const PageMask uint64 = 0xFFFFFFFFFFFFF000UL

    /// Standard 4 KB page size in bytes.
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

    /// Parses and W^X-loads an unmodified x86_64 ELF64 executable (ET_EXEC or ET_DYN PIE) with default argc=1 and System V auxiliary vector setup.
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
    ) int64 -> LoadElf64WithArgsAndAuxv(
        rawImageAddr,
        rawLength,
        basaltDlsymAddr,
        0UL,
        0UL,
        out entryRip,
        out guestRsp,
        out loadedBase
    )

    /// Parses and W^X-loads an unmodified x86_64 ELF64 executable (ET_EXEC or ET_DYN PIE) with optional CLI arguments and System V auxiliary vector setup.
    /// @param rawImageAddr Virtual address of the read-only raw ELF64 file VMO.
    /// @param rawLength Total byte length of the raw ELF64 file image.
    /// @param basaltDlsymAddr Optional System V dlsym entry address injected via AT_BASALT_DLSYM, or 0 to omit.
    /// @param argc Number of CLI argument strings in <paramref name="argvBlobAddr"/> (0 defaults to argc=1, argv=["/bin/app"]).
    /// @param argvBlobAddr Virtual address of up to 512 bytes of consecutive null-terminated ASCII CLI argument strings, or 0.
    /// @param entryRip Receives the resolved guest ELF64 entry instruction pointer.
    /// @param guestRsp Receives the initialized 16-byte-aligned System V initial stack pointer.
    /// @param loadedBase Receives the lowest mapped ELF64 virtual base address.
    /// @returns Zero on success, or a non-zero error code.
    public func LoadElf64WithArgsAndAuxv(
        rawImageAddr uint64,
        rawLength uint64,
        basaltDlsymAddr uint64,
        argc uint64,
        argvBlobAddr uint64,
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
        if elfClass != 2 || elfData != 1 || (elfType != 2 && elfType != 3) || elfMachine != 62 {
            return -3L
        }

        let loadBias = if elfType == 3 {
            ElfPieLoadBias
        } else {
            0UL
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
        var phdrVaddr uint64 = 0UL
        var interpOff uint64 = 0UL
        var interpSize uint64 = 0UL
        var loadedCount uint64 = 0UL
        var idx uint64 = 0UL
        while idx < ePhnum {
            let ph = rawImageAddr + ePhoff + (idx * ePhentsize)
            let pType = SipAbi.ReadU32(ph + 0x00UL)
            if pType == 3u {
                interpOff = SipAbi.ReadU64(ph + 0x08UL)
                interpSize = SipAbi.ReadU64(ph + 0x20UL)
            } else if pType == 6u {
                phdrVaddr = loadBias + SipAbi.ReadU64(ph + 0x10UL)
            } else if pType == 1u {
                let pFlags = SipAbi.ReadU32(ph + 0x04UL)
                let pOffset = SipAbi.ReadU64(ph + 0x08UL)
                let pVaddr = loadBias + SipAbi.ReadU64(ph + 0x10UL)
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
                if pOffset == 0UL && phdrVaddr == 0UL {
                    phdrVaddr = pVaddr + ePhoff
                }
                if pMemsz > 0UL {
                    let pageBase = pVaddr & PageMask
                    let leadPad = pVaddr - pageBase
                    let mapBytes = (leadPad + pMemsz + (Page4K - 1UL)) & PageMask
                    if mapBytes == 0UL || !PicoVmSpace.IsValidGuestBuffer(pageBase, mapBytes) {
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

        if loadedCount == 0UL || minBase == 0xFFFFFFFFFFFFFFFFUL {
            return -8L
        }

        var interpBase uint64 = 0UL
        var interpEntry uint64 = 0UL
        if interpSize > 0UL {
            if interpOff >= rawLength || interpSize > 256UL || interpSize > (rawLength - interpOff) {
                return -12L
            }
            let interpSt = LoadElf64Interpreter(rawImageAddr + interpOff, out interpBase, out interpEntry)
            if interpSt != 0L {
                return interpSt
            }
        }

        let stackBytes = if PicoLibraryOsHost.IsLibraryOsActive {
            LinuxMainStackBytes
        } else {
            GuestStackBytes
        }
        var stackVmo uint64 = 0UL
        let stCreate = SipAbi.VmoCreate(stackBytes, out stackVmo)
        if stCreate != 0L {
            return -9L
        }
        var mappedStack uint64 = 0UL
        let stMap = SipAbi.VmoMap(0UL, stackVmo, GuestStackBase, 0UL, stackBytes, SipAbi.ProtReadWrite, out mappedStack)
        if stMap != 0L {
            let _ = SipAbi.CapRevoke(stackVmo, 1UL)
            return -10L
        }
        if PicoLibraryOsHost.IsLibraryOsActive {
            let _ = PicoVmSpace.RegisterExistingVmo(GuestStackBase, stackBytes, stackVmo, PicoVmSpace.KindOwnedVmo)
        }

        let stackTop = GuestStackBase + stackBytes
        let randAddr = stackTop - 32UL
        SipAbi.WriteU64(randAddr + 0UL, 0x9E3779B97F4A7C15UL)
        SipAbi.WriteU64(randAddr + 8UL, 0xBF58476D1CE4E5B9UL)

        let strArena = stackTop - 560UL
        let argPtrs = [16]uint64{}
        var actualArgc int32 = 0
        if argc >= 1UL && argc <= 16UL && argvBlobAddr >= 0x10000UL {
            SipAbi.MemCopy(strArena, argvBlobAddr, PicoLauncherProtocol.MaxArgvBlobBytes)
            SipAbi.WriteU8(strArena + PicoLauncherProtocol.MaxArgvBlobBytes - 1UL, 0U)
            var scanPos uint64 = 0UL
            while uint64(actualArgc) < argc && scanPos < PicoLauncherProtocol.MaxArgvBlobBytes {
                argPtrs[actualArgc] = strArena + scanPos
                actualArgc = actualArgc + 1
                while scanPos < PicoLauncherProtocol.MaxArgvBlobBytes && SipAbi.ReadU8(strArena + scanPos) != 0U {
                    scanPos = scanPos + 1UL
                }
                scanPos = scanPos + 1UL
            }
            if actualArgc == 0 {
                return -11L
            }
        } else {
            SipAbi.WriteU64(strArena + 0UL, 0x7070612F6E69622FUL)
            SipAbi.WriteU64(strArena + 8UL, 0UL)
            argPtrs[0] = strArena
            actualArgc = 1
        }

        let resolvedEntry = loadBias + eEntry
        if resolvedEntry < 0x10000UL || resolvedEntry >= PicoVmSpace.GuestVaCeiling {
            return -8L
        }
        var auxvPairs uint64 = 12UL
        if phdrVaddr != 0UL {
            auxvPairs = auxvPairs + 3UL
        }
        if basaltDlsymAddr != 0UL {
            auxvPairs = auxvPairs + 1UL
        }
        let totalWords = uint64(actualArgc) + 3UL + (auxvPairs * 2UL)
        let sp = (strArena - (totalWords * 8UL)) & 0xFFFFFFFFFFFFFFF0UL
        var off uint64 = 0UL
        SipAbi.WriteU64(sp + off, uint64(actualArgc))
        off = off + 8UL
        var argIdx int32 = 0
        while argIdx < actualArgc {
            SipAbi.WriteU64(sp + off, argPtrs[argIdx])
            off = off + 8UL
            argIdx = argIdx + 1
        }
        SipAbi.WriteU64(sp + off, 0UL)
        off = off + 8UL
        SipAbi.WriteU64(sp + off, 0UL)
        off = off + 8UL

        if phdrVaddr != 0UL {
            off = WriteAuxvPair(sp, off, 3UL, phdrVaddr)
            off = WriteAuxvPair(sp, off, 4UL, ePhentsize)
            off = WriteAuxvPair(sp, off, 5UL, ePhnum)
        }
        off = WriteAuxvPair(sp, off, 6UL, 4096UL)
        off = WriteAuxvPair(sp, off, 7UL, interpBase)
        off = WriteAuxvPair(sp, off, 8UL, 0UL)
        off = WriteAuxvPair(sp, off, 9UL, resolvedEntry)
        off = WriteAuxvPair(sp, off, 11UL, 1000UL)
        off = WriteAuxvPair(sp, off, 12UL, 1000UL)
        off = WriteAuxvPair(sp, off, 13UL, 1000UL)
        off = WriteAuxvPair(sp, off, 14UL, 1000UL)
        off = WriteAuxvPair(sp, off, 23UL, 0UL)
        off = WriteAuxvPair(sp, off, 25UL, randAddr)
        off = WriteAuxvPair(sp, off, 31UL, argPtrs[0])
        if basaltDlsymAddr != 0UL {
            off = WriteAuxvPair(sp, off, PicoLauncherProtocol.AuxvBasaltDlsym, basaltDlsymAddr)
        }
        let _ = WriteAuxvPair(sp, off, 0UL, 0UL)

        entryRip = if interpEntry != 0UL {
            interpEntry
        } else {
            resolvedEntry
        }
        guestRsp = sp
        loadedBase = minBase
        return 0L
    }

    /// Loads an ELF64 PT_INTERP dynamic linker from BasaltFS v2 at ElfInterpLoadBias with strict W^X VMOs.
    /// @param interpPathAddr Null-terminated ASCII PT_INTERP path inside the raw executable VMO.
    /// @param outInterpBase Receives ElfInterpLoadBias on success.
    /// @param outInterpEntry Receives ElfInterpLoadBias plus the interpreter e_entry offset.
    /// @returns Zero on success, or a negative error code.
    private func LoadElf64Interpreter(
        interpPathAddr uint64,
        out outInterpBase uint64,
        out outInterpEntry uint64
    ) int64 {
        outInterpBase = 0UL
        outInterpEntry = 0UL

        var vfsSlot int32 = -1
        if PicoVfsClient.OpenHostPath(interpPathAddr, 0UL, true, out vfsSlot) != 0L || vfsSlot < 0 {
            return -13L
        }
        var rawAddr uint64 = 0UL
        var rawLen uint64 = 0UL
        if !PicoVfsClient.TryGetMappedView(vfsSlot, out rawAddr, out rawLen) || rawLen < 64UL {
            let _ = PicoVfsClient.Close(vfsSlot)
            return -14L
        }

        if SipAbi.ReadU32(rawAddr + 0x00UL) != 0x464C457Fu || SipAbi.ReadU8(rawAddr + 0x04UL) != 2 || SipAbi.ReadU8(
            rawAddr + 0x05UL
        ) != 1 ||
            SipAbi.ReadU16(rawAddr + 0x10UL) != 3 || SipAbi.ReadU16(rawAddr + 0x12UL) != 62 {
            let _ = PicoVfsClient.Close(vfsSlot)
            return -15L
        }

        let iEntry = SipAbi.ReadU64(rawAddr + 0x18UL)
        let iPhoff = SipAbi.ReadU64(rawAddr + 0x20UL)
        let iPhentsize = uint64(SipAbi.ReadU16(rawAddr + 0x36UL))
        let iPhnum = uint64(SipAbi.ReadU16(rawAddr + 0x38UL))
        if iPhentsize < 56UL ||
            iPhnum == 0UL ||
            iPhnum > 32UL ||
            iPhoff > rawLen ||
            (iPhnum * iPhentsize) > (rawLen - iPhoff) {
            let _ = PicoVfsClient.Close(vfsSlot)
            return -16L
        }

        var segCount uint64 = 0UL
        var idx uint64 = 0UL
        while idx < iPhnum {
            let ph = rawAddr + iPhoff + (idx * iPhentsize)
            if SipAbi.ReadU32(ph + 0x00UL) == 1u {
                let pFlags = SipAbi.ReadU32(ph + 0x04UL)
                let pOffset = SipAbi.ReadU64(ph + 0x08UL)
                let pVaddr = ElfInterpLoadBias + SipAbi.ReadU64(ph + 0x10UL)
                let pFilesz = SipAbi.ReadU64(ph + 0x20UL)
                let pMemsz = SipAbi.ReadU64(ph + 0x28UL)
                let isExec = (pFlags & 1u) != 0u
                let isWrite = (pFlags & 2u) != 0u
                if (isExec && isWrite) ||
                    pMemsz < pFilesz ||
                    pMemsz > 33554432UL ||
                    pOffset > rawLen ||
                    pFilesz > (rawLen - pOffset) {
                    let _ = PicoVfsClient.Close(vfsSlot)
                    return -17L
                }
                if pMemsz > 0UL {
                    let pageBase = pVaddr & PageMask
                    let leadPad = pVaddr - pageBase
                    let mapBytes = (leadPad + pMemsz + (Page4K - 1UL)) & PageMask
                    if mapBytes == 0UL || !PicoVmSpace.IsValidGuestBuffer(pageBase, mapBytes) {
                        let _ = PicoVfsClient.Close(vfsSlot)
                        return -17L
                    }
                    let mapSt = MapGuestSegment(
                        rawAddr + pOffset,
                        pFilesz,
                        pageBase,
                        leadPad,
                        mapBytes,
                        isWrite,
                        isExec
                    )
                    if mapSt != 0L {
                        let _ = PicoVfsClient.Close(vfsSlot)
                        return mapSt
                    }
                    segCount = segCount + 1UL
                }
            }
            idx = idx + 1UL
        }

        let _ = PicoVfsClient.Close(vfsSlot)
        if segCount == 0UL {
            return -18L
        }
        outInterpBase = ElfInterpLoadBias
        outInterpEntry = ElfInterpLoadBias + iEntry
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

    /// Parses and W^X-loads an unmodified x86_64 Windows PE32+ executable with optional DataDirectory[1] IAT resolution and relocation.
    /// @param rawImageAddr Virtual address of the read-only raw PE32+ file VMO.
    /// @param rawLength Total byte length of the raw PE32+ file image.
    /// @param resolveImports True to patch DataDirectory[1] PE32+ import address tables against projected and user-mode DLLs.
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

        var imageSize uint64 = 0UL
        let coreSt = LoadPe32PlusImageCore(
            rawImageAddr,
            rawLength,
            0UL,
            resolveImports,
            out entryRip,
            out loadedBase,
            out imageSize
        )
        if coreSt != 0L {
            return coreSt
        }

        let stackBytes = if PicoLibraryOsHost.IsLibraryOsActive {
            Win64MainStackBytes
        } else {
            GuestStackBytes
        }
        var stackVmo uint64 = 0UL
        if SipAbi.VmoCreate(stackBytes, out stackVmo) != 0L {
            return -30L
        }
        var mappedStack uint64 = 0UL
        if SipAbi.VmoMap(0UL, stackVmo, GuestStackBase, 0UL, stackBytes, SipAbi.ProtReadWrite, out mappedStack) != 0L {
            let _ = SipAbi.CapRevoke(stackVmo, 1UL)
            return -31L
        }
        if PicoLibraryOsHost.IsLibraryOsActive {
            let _ = PicoVmSpace.RegisterExistingVmo(GuestStackBase, stackBytes, stackVmo, PicoVmSpace.KindOwnedVmo)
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
        if PicoLibraryOsHost.IsLibraryOsActive {
            let _ = PicoVmSpace.RegisterExistingVmo(GuestTebBase, Page4K, tebVmo, PicoVmSpace.KindOwnedVmo)
        }

        let pebAddr = GuestTebBase + 0x200UL
        SipAbi.WriteU64(GuestTebBase + 0x08UL, GuestStackBase + stackBytes)
        SipAbi.WriteU64(GuestTebBase + 0x10UL, GuestStackBase)
        SipAbi.WriteU64(GuestTebBase + 0x30UL, GuestTebBase)
        SipAbi.WriteU64(GuestTebBase + 0x40UL, 4000UL)
        SipAbi.WriteU64(GuestTebBase + 0x48UL, 4001UL)
        SipAbi.WriteU64(GuestTebBase + 0x60UL, pebAddr)
        SipAbi.WriteU64(pebAddr + 0x10UL, loadedBase)

        guestRsp = (GuestStackBase + stackBytes) - 40UL
        if resolveImports {
            SipAbi.WriteU64(guestRsp, PicoSyncTable.GetWinThreadExitThunkAddr())
        }
        tebBase = GuestTebBase
        return 0L
    }

    /// Maps a PE32+ executable or user-mode DLL at its preferred base or <paramref name="targetBaseOverride"/> with W^X, DIR64 relocations, and IAT resolution.
    /// @param rawImageAddr Virtual address of the raw PE32+ file bytes.
    /// @param rawLength Exact raw PE32+ file byte length.
    /// @param targetBaseOverride Explicit 4 KB-aligned target base address for relocation, or 0 to use ImageBase.
    /// @param resolveImports True to patch DataDirectory[1] IAT imports during staging.
    /// @param entryRip Receives the relocated entry point address (or 0 if AddressOfEntryPoint is 0).
    /// @param actualBase Receives the mapped virtual base address of the PE32+ image.
    /// @param imageSize Receives OptionalHeader.SizeOfImage.
    /// @returns Zero on success, or a negative error code.
    public func LoadPe32PlusImageCore(
        rawImageAddr uint64,
        rawLength uint64,
        targetBaseOverride uint64,
        resolveImports bool,
        out entryRip uint64,
        out actualBase uint64,
        out imageSize uint64
    ) int64 {
        entryRip = 0UL
        actualBase = 0UL
        imageSize = 0UL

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
        let preferredBase = SipAbi.ReadU64(peHdr + 0x30UL)
        let sizeOfImage = uint64(SipAbi.ReadU32(peHdr + 0x50UL))
        let sizeOfHeaders = uint64(SipAbi.ReadU32(peHdr + 0x54UL))
        let targetBase = if targetBaseOverride != 0UL {
            targetBaseOverride
        } else {
            preferredBase
        }
        let relocDelta = targetBase - preferredBase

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
        let relocRva = if optSize >= 160UL {
            uint64(SipAbi.ReadU32(peHdr + 0xB0UL))
        } else {
            0UL
        }
        let relocSize = if optSize >= 160UL {
            uint64(SipAbi.ReadU32(peHdr + 0xB4UL))
        } else {
            0UL
        }
        let secTable = peHdr + 24UL + optSize
        let hdrTail = 24UL + optSize + (secCount * 40UL)
        if hdrTail > (rawLength - peOff) ||
            sizeOfImage == 0UL ||
            sizeOfImage > 67108864UL ||
            !PicoVmSpace.IsValidGuestBuffer(targetBase, sizeOfImage) {
            return -27L
        }

        if _peLoadDepth >= 6 {
            return -27L
        }
        let curDepth = _peLoadDepth
        _peLoadDepth = _peLoadDepth + 1
        let scratchBase = if curDepth == 0 {
            LoaderScratchBase
        } else {
            DllLoaderScratchBase + (uint64(curDepth - 1) * 0x00200000UL)
        }

        if targetBaseOverride != 0UL {
            let hdrBytes = if sizeOfHeaders > 0UL && sizeOfHeaders <= rawLength && sizeOfHeaders <= Page4K {
                sizeOfHeaders
            } else if rawLength < Page4K {
                rawLength
            } else {
                Page4K
            }
            let hdrSt = MapGuestSegmentAtScratch(
                rawImageAddr,
                hdrBytes,
                targetBase,
                0UL,
                Page4K,
                false,
                false,
                scratchBase
            )
            if hdrSt != 0L {
                _peLoadDepth = curDepth
                return hdrSt
            }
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
                        _peLoadDepth = curDepth
                        return -28L
                    }
                    if span > 33554432UL || (rawSize > 0UL && (rawPtr > rawLength || rawSize > (rawLength - rawPtr))) {
                        _peLoadDepth = curDepth
                        return -29L
                    }
                    let alignedSpan = (span + (Page4K - 1UL)) & PageMask
                    if alignedSpan == 0UL || !PicoVmSpace.IsValidGuestBuffer(targetBase + virtAddr, alignedSpan) {
                        _peLoadDepth = curDepth
                        return -29L
                    }
                    let copyBytes = if rawSize < alignedSpan {
                        rawSize
                    } else {
                        alignedSpan
                    }
                    let mapSt = MapPeSectionWithRelocsAndImports(
                        rawImageAddr,
                        rawLength,
                        secTable,
                        secCount,
                        resolveImports,
                        importRva,
                        importSize,
                        relocRva,
                        relocSize,
                        relocDelta,
                        rawImageAddr + rawPtr,
                        copyBytes,
                        targetBase + virtAddr,
                        virtAddr,
                        alignedSpan,
                        isWrite,
                        isExec,
                        scratchBase
                    )
                    if mapSt != 0L {
                        _peLoadDepth = curDepth
                        return mapSt
                    }
                }
            }
            idx = idx + 1UL
        }

        _peLoadDepth = curDepth
        entryRip = if entryRva != 0UL {
            targetBase + entryRva
        } else {
            0UL
        }
        actualBase = targetBase
        imageSize = sizeOfImage
        return 0L
    }

    /// Maps one PE32+ section with strict W^X enforcement, applying DIR64 base relocations and DataDirectory[1] IAT patching while writable.
    /// @param rawImageAddr Virtual base of raw PE32+ image VMO.
    /// @param rawLength Exact raw PE32+ file byte length.
    /// @param secTable Pointer to PE32+ section header table inside rawImageAddr.
    /// @param secCount Number of PE32+ section headers.
    /// @param resolveImports True to resolve PE32+ imports overlapping this section.
    /// @param importRva RVA of DataDirectory[1] import descriptor table.
    /// @param importSize Byte size of DataDirectory[1] import descriptor table.
    /// @param relocRva RVA of DataDirectory[5] base relocation table.
    /// @param relocSize Byte size of DataDirectory[5] base relocation table.
    /// @param relocDelta Signed relocation delta (targetBase - preferredBase).
    /// @param rawSrc Source pointer to section raw bytes.
    /// @param fileBytes Number of section bytes to copy.
    /// @param pageBase Target 4 KB-aligned guest virtual base address.
    /// @param sectionRva Section virtual RVA relative to ImageBase.
    /// @param mapBytes Page-rounded total virtual mapping size.
    /// @param isWrite True for writable non-executable sections.
    /// @param isExec True for executable non-writable sections.
    /// @param scratchBase Temporary RW staging virtual base address for RX or RO sections.
    /// @returns Zero on success, or a negative status code.
    private func MapPeSectionWithRelocsAndImports(
        rawImageAddr uint64,
        rawLength uint64,
        secTable uint64,
        secCount uint64,
        resolveImports bool,
        importRva uint64,
        importSize uint64,
        relocRva uint64,
        relocSize uint64,
        relocDelta uint64,
        rawSrc uint64,
        fileBytes uint64,
        pageBase uint64,
        sectionRva uint64,
        mapBytes uint64,
        isWrite bool,
        isExec bool,
        scratchBase uint64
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
            CopyBytes(pageBase, rawSrc, fileBytes)
            if relocDelta != 0UL && relocRva != 0UL && relocSize >= 8UL {
                let relSt = ApplyPeRelocationsInStagedSection(
                    rawImageAddr,
                    rawLength,
                    secTable,
                    secCount,
                    relocRva,
                    relocSize,
                    relocDelta,
                    sectionRva,
                    mapBytes,
                    pageBase
                )
                if relSt != 0L {
                    let _ = SipAbi.VmoUnmap(0UL, segVmo, pageBase, 0UL, mapBytes)
                    let _ = SipAbi.CapRevoke(segVmo, 1UL)
                    return relSt
                }
            }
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
                    let _ = SipAbi.VmoUnmap(0UL, segVmo, pageBase, 0UL, mapBytes)
                    let _ = SipAbi.CapRevoke(segVmo, 1UL)
                    return impSt
                }
            }
            if PicoLibraryOsHost.IsLibraryOsActive {
                let _ = PicoVmSpace.RegisterExistingVmo(pageBase, mapBytes, segVmo, PicoVmSpace.KindOwnedVmo)
            }
            return 0L
        }

        var rwGrant uint64 = 0UL
        let rwRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap
        if SipAbi.VmoGrant(segVmo, rwRights, out rwGrant) != 0L {
            let _ = SipAbi.CapRevoke(segVmo, 1UL)
            return -42L
        }
        var staging uint64 = 0UL
        if SipAbi.VmoMap(0UL, rwGrant, scratchBase, 0UL, mapBytes, SipAbi.ProtReadWrite, out staging) != 0L {
            let _ = SipAbi.CapRevoke(segVmo, 1UL)
            return -43L
        }
        CopyBytes(scratchBase, rawSrc, fileBytes)
        if relocDelta != 0UL && relocRva != 0UL && relocSize >= 8UL {
            let relSt = ApplyPeRelocationsInStagedSection(
                rawImageAddr,
                rawLength,
                secTable,
                secCount,
                relocRva,
                relocSize,
                relocDelta,
                sectionRva,
                mapBytes,
                scratchBase
            )
            if relSt != 0L {
                let _ = SipAbi.CapRevoke(segVmo, 1UL)
                return relSt
            }
        }
        if resolveImports && importRva != 0UL && importSize >= 20UL {
            let impSt = PatchImportsInStagedSection(
                rawImageAddr,
                rawLength,
                secTable,
                secCount,
                importRva,
                sectionRva,
                mapBytes,
                scratchBase
            )
            if impSt != 0L {
                let _ = SipAbi.CapRevoke(segVmo, 1UL)
                return impSt
            }
        }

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
        if PicoLibraryOsHost.IsLibraryOsActive {
            let _ = PicoVmSpace.RegisterExistingVmo(pageBase, mapBytes, segVmo, PicoVmSpace.KindOwnedVmo)
        }
        return 0L
    }

    /// Walks PE32+ DataDirectory[5] base relocation blocks and applies IMAGE_REL_BASED_DIR64 entries overlapping the staged section.
    /// @param rawImageAddr Virtual base of raw PE32+ image VMO.
    /// @param rawLength Exact raw PE32+ file byte length.
    /// @param secTable Pointer to PE32+ section header table inside rawImageAddr.
    /// @param secCount Number of PE32+ section headers.
    /// @param relocRva RVA of DataDirectory[5] base relocation directory.
    /// @param relocSize Byte size of DataDirectory[5] base relocation directory.
    /// @param relocDelta Relocation delta added to each DIR64 64-bit slot.
    /// @param sectionRva Section starting RVA.
    /// @param sectionSpan Section mapped byte span.
    /// @param stageBase Writable staging virtual base address.
    /// @returns Zero on success, or negative error code on malformed relocation block.
    private func ApplyPeRelocationsInStagedSection(
        rawImageAddr uint64,
        rawLength uint64,
        secTable uint64,
        secCount uint64,
        relocRva uint64,
        relocSize uint64,
        relocDelta uint64,
        sectionRva uint64,
        sectionSpan uint64,
        stageBase uint64
    ) int64 {
        var relocOff uint64 = 0UL
        if !TryRvaToFileOffset(secTable, secCount, relocRva, rawLength, out relocOff) {
            return -39L
        }
        var cursor uint64 = 0UL
        while cursor + 8UL <= relocSize {
            if cursor > (rawLength - relocOff) || 8UL > (rawLength - relocOff - cursor) {
                return -39L
            }
            let pageRva = uint64(SipAbi.ReadU32(rawImageAddr + relocOff + cursor + 0UL))
            let blockSize = uint64(SipAbi.ReadU32(rawImageAddr + relocOff + cursor + 4UL))
            if blockSize < 8UL ||
                (blockSize & 1UL) != 0UL ||
                blockSize > (relocSize - cursor) ||
                blockSize > (rawLength - relocOff - cursor) {
                break
            }
            var entOff uint64 = 8UL
            while entOff + 2UL <= blockSize {
                let ent = uint64(SipAbi.ReadU16(rawImageAddr + relocOff + cursor + entOff))
                let relType = ent >> 12
                let relOff = ent & 0x0FFFUL
                if relType == 10UL {
                    let targetRva = pageRva + relOff
                    if targetRva >= sectionRva && (targetRva + 8UL) <= (sectionRva + sectionSpan) {
                        let slotAddr = stageBase + (targetRva - sectionRva)
                        let orig = SipAbi.ReadU64(slotAddr)
                        SipAbi.WriteU64(slotAddr, orig + relocDelta)
                    }
                }
                entOff = entOff + 2UL
            }
            cursor = cursor + blockSize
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
                    var resolved uint64 = 0UL
                    if (thunkVal & 0x8000000000000000UL) != 0UL {
                        resolved = Win64ModuleProjector.ResolveExportByDllAndName(
                            rawImageAddr + dllNameOff,
                            thunkVal & 0xFFFFUL
                        )
                    } else {
                        var hintOff uint64 = 0UL
                        if !TryRvaToFileOffset(secTable, secCount, thunkVal & 0x7FFFFFFFUL, rawLength, out hintOff) {
                            return -36L
                        }
                        resolved = Win64ModuleProjector.ResolveExportByDllAndName(
                            rawImageAddr + dllNameOff,
                            rawImageAddr + hintOff + 2UL
                        )
                    }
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
    ) int64 -> MapGuestSegmentAtScratch(
        rawSrc,
        fileBytes,
        pageBase,
        leadPad,
        mapBytes,
        isWrite,
        isExec,
        LoaderScratchBase
    )

    /// Maps one guest segment with strict W^X enforcement using an explicit temporary RW staging virtual base address.
    /// @param rawSrc Source address of raw segment bytes in the raw guest image VMO.
    /// @param fileBytes Number of initialized file bytes to copy.
    /// @param pageBase Target 4 KB-aligned guest virtual base address.
    /// @param leadPad Byte offset within the first mapped page where rawSrc begins.
    /// @param mapBytes Page-rounded total virtual mapping size in bytes.
    /// @param isWrite True for writable non-executable data segments.
    /// @param isExec True for executable non-writable code segments.
    /// @param scratchBase Temporary RW staging virtual base address for RX or RO mappings.
    /// @returns Zero on success, or a negative status code.
    private func MapGuestSegmentAtScratch(
        rawSrc uint64,
        fileBytes uint64,
        pageBase uint64,
        leadPad uint64,
        mapBytes uint64,
        isWrite bool,
        isExec bool,
        scratchBase uint64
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
            if PicoLibraryOsHost.IsLibraryOsActive {
                let _ = PicoVmSpace.RegisterExistingVmo(pageBase, mapBytes, segVmo, PicoVmSpace.KindOwnedVmo)
            }
            return 0L
        }

        var rwGrant uint64 = 0UL
        let rwRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap
        if SipAbi.VmoGrant(segVmo, rwRights, out rwGrant) != 0L {
            let _ = SipAbi.CapRevoke(segVmo, 1UL)
            return -42L
        }
        var staging uint64 = 0UL
        if SipAbi.VmoMap(0UL, rwGrant, scratchBase, 0UL, mapBytes, SipAbi.ProtReadWrite, out staging) != 0L {
            let _ = SipAbi.CapRevoke(segVmo, 1UL)
            return -43L
        }
        CopyBytes(scratchBase + leadPad, rawSrc, fileBytes)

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
        if PicoLibraryOsHost.IsLibraryOsActive {
            let _ = PicoVmSpace.RegisterExistingVmo(pageBase, mapBytes, segVmo, PicoVmSpace.KindOwnedVmo)
        }
        return 0L
    }

    /// Writes one 16-byte System V ELF64 auxiliary vector (type, value) pair onto the initial guest stack.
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

    /// Copies len bytes from src to dst in Ring 3.
    /// @param dst Destination writable Ring-3 virtual address.
    /// @param src Source readable Ring-3 virtual address.
    /// @param len Number of bytes to copy.
    public func CopyBytes(dst uint64, src uint64, len uint64) void {
        if len > 0UL {
            SipAbi.MemCopy(dst, src, len)
        }
    }
}
