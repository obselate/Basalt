package Basalt.Sip.Supervisor

import Basalt.Sip.Common

/// Pure Ring-3 G# PE32+ child loader supporting relocation and W^X section mapping via public Calls 0, 1, 2, 3, 4, 7, and 10.
public shared class Ring3PeChildLauncher {
    /// Fixed scratch virtual base in the supervisor address space for mapping raw read-only boot image VMOs.
    public const RawImageScratchBase uint64 = 0x0000008010000000UL

    /// Fixed scratch virtual base in the supervisor address space for staging writable child PE32+ sections.
    public const SectionScratchBase uint64 = 0x0000008012000000UL

    /// Maximum raw PE32+ image byte length supported by the Ring-3 loader (16 MB).
    public const MaxImageBytes uint64 = 16777216UL

    /// Maximum number of PE32+ sections supported per Ring-3 launched child SIP.
    public const MaxTrackedSections uint64 = 24UL

    /// Maximum non-kernel canonical Ring-3 virtual address accepted for child PE32+ mappings.
    private const UserMapLimit uint64 = 0x00007FFF00000000UL

    /// Expected host PE32+ COFF machine identifier (`0x8664` x64 or `0xAA64` ARM64), or `0` before detection.
    private var _expectedMachine uint16 = 0U

    /// Records the active host PE32+ COFF machine identifier enforced on all subsequent child launches.
    /// @param machine Active host COFF machine (`0x8664` or `0xAA64`).
    public func SetExpectedMachine(machine uint16) void {
        if machine == 0x8664U || machine == 0xAA64U {
            _expectedMachine = machine
        }
    }

    /// Loads a staged PE32+ SIP image VMO at its preferred image base into a freshly created child task and spawns its entry thread.
    /// @param imageVmoHandle Read-only VMO handle holding the raw PE32+ image bytes.
    /// @param imageBytes Exact valid byte length of the PE32+ image.
    /// @param childFlags Additional TaskFlags (such as FreezeOnFault or PicoProcess) combined with BootstrapChannel and FaultTag.
    /// @param faultEp Validated supervisor fault channel endpoint handle, or 0.
    /// @param launchTag Non-zero 64-bit launch correlation tag recorded in FaultRecord.FaultingTask.
    /// @param trackedVmosBase Virtual address of a 24-qword caller buffer receiving created section VMO handles for later cleanup.
    /// @param outTrackedCount Receives the number of section VMO handles written to <paramref name="trackedVmosBase"/>.
    /// @param outChildTask Receives the parent's packed Task capability handle.
    /// @param outChildThread Receives the spawned thread capability handle.
    /// @param outSupBootEp Receives the supervisor's end of the bootstrap channel connected to child slot 0.
    /// @param outBootRingVmo Receives the backing ring VMO handle of the bootstrap channel.
    /// @returns True when the child was created, loaded with strict W^X, and spawned cleanly.
    public func LaunchPeChild(
        imageVmoHandle uint64,
        imageBytes uint64,
        childFlags uint64,
        faultEp uint64,
        launchTag uint64,
        trackedVmosBase uint64,
        out outTrackedCount uint64,
        out outChildTask uint64,
        out outChildThread uint64,
        out outSupBootEp uint64,
        out outBootRingVmo uint64
    ) bool -> LaunchPeChildAtBase(
        imageVmoHandle,
        imageBytes,
        childFlags,
        faultEp,
        launchTag,
        0UL,
        trackedVmosBase,
        out outTrackedCount,
        out outChildTask,
        out outChildThread,
        out outSupBootEp,
        out outBootRingVmo
    )

    /// Loads a staged PE32+ SIP image VMO into a freshly created child task at <paramref name="preferredBaseOverride"/> (applying DIR64 base relocations when relocated) and spawns its entry thread.
    /// @param imageVmoHandle Read-only VMO handle holding the raw PE32+ image bytes.
    /// @param imageBytes Exact valid byte length of the PE32+ image.
    /// @param childFlags Additional TaskFlags combined with BootstrapChannel and FaultTag.
    /// @param faultEp Validated supervisor fault channel endpoint handle, or 0.
    /// @param launchTag Non-zero 64-bit launch correlation tag recorded in FaultRecord.FaultingTask.
    /// @param preferredBaseOverride Explicit 4 KB-aligned target virtual base address, or 0 to use PE OptionalHeader.ImageBase.
    /// @param trackedVmosBase Virtual address of a 24-qword caller buffer receiving created section VMO handles for later cleanup.
    /// @param outTrackedCount Receives the number of section VMO handles written to <paramref name="trackedVmosBase"/>.
    /// @param outChildTask Receives the parent's packed Task capability handle.
    /// @param outChildThread Receives the spawned thread capability handle.
    /// @param outSupBootEp Receives the supervisor's end of the bootstrap channel connected to child slot 0.
    /// @param outBootRingVmo Receives the backing ring VMO handle of the bootstrap channel.
    /// @returns True when the child was created, relocated if needed, loaded with strict W^X, and spawned cleanly.
    public func LaunchPeChildAtBase(
        imageVmoHandle uint64,
        imageBytes uint64,
        childFlags uint64,
        faultEp uint64,
        launchTag uint64,
        preferredBaseOverride uint64,
        trackedVmosBase uint64,
        out outTrackedCount uint64,
        out outChildTask uint64,
        out outChildThread uint64,
        out outSupBootEp uint64,
        out outBootRingVmo uint64
    ) bool -> LaunchPeChildCore(
        imageVmoHandle,
        imageBytes,
        childFlags,
        faultEp,
        launchTag,
        preferredBaseOverride,
        false,
        0UL,
        0UL,
        0UL,
        trackedVmosBase,
        out outTrackedCount,
        out outChildTask,
        out outChildThread,
        out outSupBootEp,
        out outBootRingVmo
    )

    /// Loads a staged PE32+ image VMO into a resource-quota-bounded child task and spawns its entry thread.
    /// @param imageVmoHandle Read-only VMO handle holding the raw PE32+ image bytes.
    /// @param imageBytes Exact valid byte length of the PE32+ image.
    /// @param childFlags Additional TaskFlags combined with BootstrapChannel, FaultTag, and ResourceQuota.
    /// @param faultEp Validated supervisor fault channel endpoint handle, or 0.
    /// @param launchTag Non-zero 64-bit launch correlation tag recorded in FaultRecord.FaultingTask.
    /// @param preferredBaseOverride Explicit 4 KB-aligned target virtual base address, or 0 for PE ImageBase.
    /// @param maxFrames Maximum 4 KB physical frames permitted across the child subtree.
    /// @param maxHandles Maximum simultaneous live capability handles across the child subtree.
    /// @param maxThreads Maximum simultaneous live threads across the child subtree.
    /// @param trackedVmosBase Virtual address of a 24-qword caller buffer receiving created section VMO handles.
    /// @param outTrackedCount Receives the number of section VMO handles written to <paramref name="trackedVmosBase"/>.
    /// @param outChildTask Receives the parent's packed Task capability handle.
    /// @param outChildThread Receives the spawned thread capability handle.
    /// @param outSupBootEp Receives the supervisor's end of the bootstrap channel connected to child slot 0.
    /// @param outBootRingVmo Receives the backing ring VMO handle of the bootstrap channel.
    /// @returns True when the quota-bounded child was created, loaded with strict W^X, and spawned cleanly.
    public func LaunchPeChildWithQuota(
        imageVmoHandle uint64,
        imageBytes uint64,
        childFlags uint64,
        faultEp uint64,
        launchTag uint64,
        preferredBaseOverride uint64,
        maxFrames uint64,
        maxHandles uint64,
        maxThreads uint64,
        trackedVmosBase uint64,
        out outTrackedCount uint64,
        out outChildTask uint64,
        out outChildThread uint64,
        out outSupBootEp uint64,
        out outBootRingVmo uint64
    ) bool -> LaunchPeChildCore(
        imageVmoHandle,
        imageBytes,
        childFlags,
        faultEp,
        launchTag,
        preferredBaseOverride,
        true,
        maxFrames,
        maxHandles,
        maxThreads,
        trackedVmosBase,
        out outTrackedCount,
        out outChildTask,
        out outChildThread,
        out outSupBootEp,
        out outBootRingVmo
    )

    /// Shared PE32+ Ring-3 child loader core supporting optional relocation and hierarchical subtree resource quotas.
    /// @param imageVmoHandle Read-only VMO handle holding the raw PE32+ image bytes.
    /// @param imageBytes Exact valid byte length of the PE32+ image.
    /// @param childFlags Additional TaskFlags combined with BootstrapChannel and FaultTag.
    /// @param faultEp Validated supervisor fault channel endpoint handle, or 0.
    /// @param launchTag Non-zero 64-bit launch correlation tag.
    /// @param preferredBaseOverride Explicit 4 KB-aligned virtual base address, or 0 for PE ImageBase.
    /// @param useQuota True to enforce hierarchical subtree quotas via Call 10 ResourceQuota.
    /// @param maxFrames Subtree physical frame budget when <paramref name="useQuota"/> is true.
    /// @param maxHandles Subtree handle budget when <paramref name="useQuota"/> is true.
    /// @param maxThreads Subtree thread budget when <paramref name="useQuota"/> is true.
    /// @param trackedVmosBase Caller buffer receiving created section VMO handles.
    /// @param outTrackedCount Receives section VMO handle count.
    /// @param outChildTask Receives created Task handle.
    /// @param outChildThread Receives spawned Thread handle.
    /// @param outSupBootEp Receives parent bootstrap channel endpoint.
    /// @param outBootRingVmo Receives bootstrap channel ring VMO handle.
    /// @returns True when launch succeeded cleanly.
    private func LaunchPeChildCore(
        imageVmoHandle uint64,
        imageBytes uint64,
        childFlags uint64,
        faultEp uint64,
        launchTag uint64,
        preferredBaseOverride uint64,
        useQuota bool,
        maxFrames uint64,
        maxHandles uint64,
        maxThreads uint64,
        trackedVmosBase uint64,
        out outTrackedCount uint64,
        out outChildTask uint64,
        out outChildThread uint64,
        out outSupBootEp uint64,
        out outBootRingVmo uint64
    ) bool {
        outTrackedCount = 0UL
        outChildTask = 0UL
        outChildThread = 0UL
        outSupBootEp = 0UL
        outBootRingVmo = 0UL

        if (preferredBaseOverride & 4095UL) != 0UL {
            return false
        }

        let rawMapBytes = (imageBytes + 4095UL) & 0xFFFFFFFFFFFFF000UL
        if rawMapBytes == 0UL || rawMapBytes > MaxImageBytes {
            return false
        }

        var rawBase uint64 = 0UL
        if SipAbi.VmoMap(
            0UL,
            imageVmoHandle,
            RawImageScratchBase,
            0UL,
            rawMapBytes,
            SipAbi.ProtRead,
            out rawBase
        ) != 0L {
            return false
        }

        if SipAbi.ReadU16(rawBase) != 0x5A4DU {
            let _ = SipAbi.VmoUnmap(0UL, imageVmoHandle, RawImageScratchBase, 0UL, rawMapBytes)
            return false
        }
        let peOff = uint64(SipAbi.ReadU32(rawBase + 0x3CUL))
        if peOff + 264UL > imageBytes || SipAbi.ReadU32(rawBase + peOff) != 0x00004550U {
            let _ = SipAbi.VmoUnmap(0UL, imageVmoHandle, RawImageScratchBase, 0UL, rawMapBytes)
            return false
        }

        let coffMachine = SipAbi.ReadU16(rawBase + peOff + 4UL)
        let sectionCount = uint64(SipAbi.ReadU16(rawBase + peOff + 6UL))
        let optHeaderSize = uint64(SipAbi.ReadU16(rawBase + peOff + 20UL))
        let optOff = peOff + 24UL
        let secTableOff = optOff + optHeaderSize
        let validMachine = (coffMachine == 0x8664U || coffMachine == 0xAA64U) &&
            (_expectedMachine == 0U || coffMachine == _expectedMachine)
        if !validMachine || optHeaderSize < 112UL || SipAbi.ReadU16(rawBase + optOff) != 0x020BU ||
            sectionCount == 0UL ||
            sectionCount > MaxTrackedSections ||
            secTableOff +
            (sectionCount * 40UL) > imageBytes {
            let _ = SipAbi.VmoUnmap(0UL, imageVmoHandle, RawImageScratchBase, 0UL, rawMapBytes)
            return false
        }

        let entryRva = uint64(SipAbi.ReadU32(rawBase + optOff + 16UL))
        let imageBase = SipAbi.ReadU64(rawBase + optOff + 24UL)
        let sizeOfImage = uint64(SipAbi.ReadU32(rawBase + optOff + 56UL))
        let sizeOfHeaders = uint64(SipAbi.ReadU32(rawBase + optOff + 60UL))
        let targetBase = if preferredBaseOverride != 0UL {
            preferredBaseOverride
        } else {
            imageBase
        }
        let targetEnd = targetBase + sizeOfImage
        if targetBase < 0x10000UL ||
            (targetBase & 4095UL) != 0UL ||
            targetBase >= UserMapLimit ||
            sizeOfImage == 0UL ||
            sizeOfImage > MaxImageBytes ||
            targetEnd > UserMapLimit ||
            targetEnd < targetBase {
            let _ = SipAbi.VmoUnmap(0UL, imageVmoHandle, RawImageScratchBase, 0UL, rawMapBytes)
            return false
        }
        let relocDelta = targetBase - imageBase
        let entryRip = targetBase + entryRva

        let maxAllowedMapped = if useQuota && maxFrames > 0UL && (maxFrames * 4096UL) < MaxImageBytes {
            maxFrames * 4096UL
        } else {
            MaxImageBytes
        }
        if !ValidateSectionsBeforeLaunch(
            rawBase,
            secTableOff,
            sectionCount,
            imageBytes,
            targetBase,
            entryRva,
            sizeOfHeaders,
            maxAllowedMapped
        ) {
            let _ = SipAbi.VmoUnmap(0UL, imageVmoHandle, RawImageScratchBase, 0UL, rawMapBytes)
            return false
        }

        var relocFileOff uint64 = 0UL
        var relocSize uint64 = 0UL
        if relocDelta != 0UL {
            if optHeaderSize < 160UL {
                let _ = SipAbi.VmoUnmap(0UL, imageVmoHandle, RawImageScratchBase, 0UL, rawMapBytes)
                return false
            }
            let numDataDirs = uint64(SipAbi.ReadU32(rawBase + optOff + 108UL))
            let relocRva = uint64(SipAbi.ReadU32(rawBase + optOff + 152UL))
            relocSize = uint64(SipAbi.ReadU32(rawBase + optOff + 156UL))
            if numDataDirs <= 5UL ||
                relocRva == 0UL ||
                relocSize < 8UL ||
                !TryRvaToFileOffset(
                rawBase,
                secTableOff,
                sectionCount,
                imageBytes,
                relocRva,
                relocSize,
                out relocFileOff
            ) {
                let _ = SipAbi.VmoUnmap(0UL, imageVmoHandle, RawImageScratchBase, 0UL, rawMapBytes)
                return false
            }
        }

        var bootRingVmo uint64 = 0UL
        var supBootEp uint64 = 0UL
        var childBootEp uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out bootRingVmo) != 0L || SipAbi.ChannelCreate(
            bootRingVmo,
            16UL,
            out supBootEp,
            out childBootEp
        ) != 0L {
            if bootRingVmo != 0UL {
                let _ = SipAbi.CapRevoke(bootRingVmo, 1UL)
            }
            let _ = SipAbi.VmoUnmap(0UL, imageVmoHandle, RawImageScratchBase, 0UL, rawMapBytes)
            return false
        }

        var childTask uint64 = 0UL
        var childLocalBootEp uint64 = 0UL
        let flags = childFlags | SipAbi.TaskFlagBootstrapChannel | SipAbi.TaskFlagFaultTag
        var createSt int64 = 0L
        if useQuota {
            createSt = SipAbi.TaskCreateWithBootstrapAndQuota(
                childFlags,
                faultEp,
                childBootEp,
                launchTag,
                maxFrames,
                maxHandles,
                maxThreads,
                out childTask,
                out childLocalBootEp
            )
        } else {
            createSt = SipAbi.TaskCreateWithBootstrap(
                flags,
                faultEp,
                childBootEp,
                launchTag,
                out childTask,
                out childLocalBootEp
            )
        }
        if createSt != 0L || childLocalBootEp == 0UL {
            let _ = SipAbi.CapRevoke(supBootEp, 0UL)
            let _ = SipAbi.CapRevoke(childBootEp, 0UL)
            let _ = SipAbi.CapRevoke(bootRingVmo, 1UL)
            let _ = SipAbi.VmoUnmap(0UL, imageVmoHandle, RawImageScratchBase, 0UL, rawMapBytes)
            return false
        }

        var tracked uint64 = 0UL
        var secIdx uint64 = 0UL
        var loadOk = true

        var hasRvaZero = false
        var chkIdx uint64 = 0UL
        while chkIdx < sectionCount {
            let chkSh = rawBase + secTableOff + (chkIdx * 40UL)
            if SipAbi.ReadU32(chkSh + 12UL) == 0U {
                hasRvaZero = true
                break
            }
            chkIdx = chkIdx + 1UL
        }

        if !hasRvaZero && sizeOfHeaders > 0UL && sectionCount < MaxTrackedSections {
            var hdrCopy = sizeOfHeaders
            if hdrCopy > 4096UL {
                hdrCopy = 4096UL
            }
            if hdrCopy > imageBytes {
                hdrCopy = imageBytes
            }
            var hdrVmo uint64 = 0UL
            var hdrScratch uint64 = 0UL
            var hdrMapped uint64 = 0UL
            if SipAbi.VmoCreate(4096UL, out hdrVmo) != 0L {
                loadOk = false
            } else {
                SipAbi.WriteU64(trackedVmosBase + (tracked * 8UL), hdrVmo)
                tracked = tracked + 1UL
                if SipAbi.VmoMap(
                    0UL,
                    hdrVmo,
                    SectionScratchBase,
                    0UL,
                    4096UL,
                    SipAbi.ProtReadWrite,
                    out hdrScratch
                ) != 0L {
                    loadOk = false
                } else {
                    SipAbi.MemCopy(SectionScratchBase, rawBase, hdrCopy)
                    SipAbi.MemoryFence()
                    let hdrUnmapSt = SipAbi.VmoUnmap(0UL, hdrVmo, SectionScratchBase, 0UL, 4096UL)
                    if hdrUnmapSt != 0L {
                        loadOk = false
                    } else if SipAbi.VmoMap(
                        childTask,
                        hdrVmo,
                        targetBase,
                        0UL,
                        4096UL,
                        SipAbi.ProtRead,
                        out hdrMapped
                    ) != 0L {
                        loadOk = false
                    }
                }
            }
        }

        while loadOk && secIdx < sectionCount {
            let sh = rawBase + secTableOff + (secIdx * 40UL)
            let virtSize = uint64(SipAbi.ReadU32(sh + 8UL))
            let virtRva = uint64(SipAbi.ReadU32(sh + 12UL))
            let rawSize = uint64(SipAbi.ReadU32(sh + 16UL))
            let rawPtr = uint64(SipAbi.ReadU32(sh + 20UL))
            let chars = SipAbi.ReadU32(sh + 36UL)

            let span = if virtSize > rawSize {
                virtSize
            } else {
                rawSize
            }
            if (chars & 0x02000000U) == 0U && span > 0UL {
                let mapBytes = (span + 4095UL) & 0xFFFFFFFFFFFFF000UL
                let targetVirt = targetBase + virtRva
                let isExec = (chars & 0x20000000U) != 0U
                let isWrite = (chars & 0x80000000U) != 0U
                if isExec && isWrite {
                    loadOk = false
                    break
                }

                var secVmo uint64 = 0UL
                var scratchMapped uint64 = 0UL
                if SipAbi.VmoCreate(mapBytes, out secVmo) != 0L {
                    loadOk = false
                    break
                }
                SipAbi.WriteU64(trackedVmosBase + (tracked * 8UL), secVmo)
                tracked = tracked + 1UL

                if SipAbi.VmoMap(
                    0UL,
                    secVmo,
                    SectionScratchBase,
                    0UL,
                    mapBytes,
                    SipAbi.ProtReadWrite,
                    out scratchMapped
                ) != 0L {
                    loadOk = false
                    break
                }

                var copyBytes = rawSize
                if copyBytes > span {
                    copyBytes = span
                }
                if rawPtr + copyBytes > imageBytes {
                    let _ = SipAbi.VmoUnmap(0UL, secVmo, SectionScratchBase, 0UL, mapBytes)
                    loadOk = false
                    break
                }
                if copyBytes > 0UL {
                    SipAbi.MemCopy(SectionScratchBase, rawBase + rawPtr, copyBytes)
                }
                if relocDelta != 0UL &&
                    !ApplySectionRelocations(
                    rawBase + relocFileOff,
                    relocSize,
                    virtRva,
                    mapBytes,
                    SectionScratchBase,
                    relocDelta
                ) {
                    let _ = SipAbi.VmoUnmap(0UL, secVmo, SectionScratchBase, 0UL, mapBytes)
                    loadOk = false
                    break
                }
                SipAbi.MemoryFence()

                if SipAbi.VmoUnmap(0UL, secVmo, SectionScratchBase, 0UL, mapBytes) != 0L {
                    loadOk = false
                    break
                }

                let finalProt = if isExec {
                    SipAbi.ProtReadExec
                } else if isWrite {
                    SipAbi.ProtReadWrite
                } else {
                    SipAbi.ProtRead
                }
                var childMapped uint64 = 0UL
                if SipAbi.VmoMap(childTask, secVmo, targetVirt, 0UL, mapBytes, finalProt, out childMapped) != 0L {
                    loadOk = false
                    break
                }
            }
            secIdx = secIdx + 1UL
        }

        let _ = SipAbi.VmoUnmap(0UL, imageVmoHandle, RawImageScratchBase, 0UL, rawMapBytes)

        if !loadOk {
            CleanupTrackedVmos(trackedVmosBase, tracked)
            let _ = SipAbi.CapRevoke(childTask, 0UL)
            let _ = SipAbi.CapRevoke(supBootEp, 0UL)
            let _ = SipAbi.CapRevoke(bootRingVmo, 1UL)
            return false
        }

        var childThread uint64 = 0UL
        if SipAbi.ThreadSpawn(childTask, entryRip, 0UL, childLocalBootEp, out childThread) != 0L || childThread == 0UL {
            CleanupTrackedVmos(trackedVmosBase, tracked)
            let _ = SipAbi.CapRevoke(childTask, 0UL)
            let _ = SipAbi.CapRevoke(supBootEp, 0UL)
            let _ = SipAbi.CapRevoke(bootRingVmo, 1UL)
            return false
        }

        outTrackedCount = tracked
        outChildTask = childTask
        outChildThread = childThread
        outSupBootEp = supBootEp
        outBootRingVmo = bootRingVmo
        return true
    }

    /// Pre-validates all PE32+ section headers for page alignment, W^X, bounded mapped RAM, non-overlap, file bounds, and executable entry point before allocating any child task or VMO.
    /// @param rawBase Mapped base virtual address of the raw PE32+ image.
    /// @param secTableOff Byte offset to the COFF section header table.
    /// @param sectionCount Number of COFF section headers.
    /// @param imageBytes Exact valid byte length of the raw PE32+ image.
    /// @param targetBase Validated page-aligned target virtual base address in the child task.
    /// @param entryRva PE OptionalHeader AddressOfEntryPoint RVA.
    /// @param sizeOfHeaders PE OptionalHeader SizeOfHeaders byte count.
    /// @param maxTotalMapped Maximum cumulative mapped virtual bytes permitted across all sections.
    /// @returns True when every section passes strict bounds, W^X, non-overlap, and entry-point checks.
    private func ValidateSectionsBeforeLaunch(
        rawBase uint64,
        secTableOff uint64,
        sectionCount uint64,
        imageBytes uint64,
        targetBase uint64,
        entryRva uint64,
        sizeOfHeaders uint64,
        maxTotalMapped uint64
    ) bool {
        var hasRvaZero = false
        var checkIdx uint64 = 0UL
        while checkIdx < sectionCount {
            let sh = rawBase + secTableOff + (checkIdx * 40UL)
            if SipAbi.ReadU32(sh + 12UL) == 0U {
                hasRvaZero = true
                break
            }
            checkIdx = checkIdx + 1UL
        }

        var totalMapped uint64 = if !hasRvaZero && sizeOfHeaders > 0UL && sectionCount < MaxTrackedSections {
            4096UL
        } else {
            0UL
        }
        var entryInExec = false
        var i uint64 = 0UL
        while i < sectionCount {
            let sh = rawBase + secTableOff + (i * 40UL)
            let virtSize = uint64(SipAbi.ReadU32(sh + 8UL))
            let virtRva = uint64(SipAbi.ReadU32(sh + 12UL))
            let rawSize = uint64(SipAbi.ReadU32(sh + 16UL))
            let rawPtr = uint64(SipAbi.ReadU32(sh + 20UL))
            let chars = SipAbi.ReadU32(sh + 36UL)
            let span = if virtSize > rawSize {
                virtSize
            } else {
                rawSize
            }
            if (chars & 0x02000000U) == 0U && span > 0UL {
                if (virtRva & 4095UL) != 0UL || span > maxTotalMapped {
                    return false
                }
                let mapBytes = (span + 4095UL) & 0xFFFFFFFFFFFFF000UL
                if mapBytes == 0UL || mapBytes > maxTotalMapped || totalMapped + mapBytes > maxTotalMapped {
                    return false
                }
                totalMapped = totalMapped + mapBytes
                let endRva = virtRva + mapBytes
                if endRva < virtRva || targetBase + endRva < targetBase || targetBase + endRva > UserMapLimit {
                    return false
                }
                if !hasRvaZero && sizeOfHeaders > 0UL && virtRva < 4096UL {
                    return false
                }
                let isExec = (chars & 0x20000000U) != 0U
                let isWrite = (chars & 0x80000000U) != 0U
                if isExec && isWrite {
                    return false
                }
                let copyBytes = if rawSize > span {
                    span
                } else {
                    rawSize
                }
                if rawPtr + copyBytes < rawPtr || rawPtr + copyBytes > imageBytes {
                    return false
                }
                if isExec && entryRva >= virtRva && entryRva < endRva {
                    entryInExec = true
                }
                var j uint64 = 0UL
                while j < i {
                    let shPrev = rawBase + secTableOff + (j * 40UL)
                    let prevChars = SipAbi.ReadU32(shPrev + 36UL)
                    let prevVirt = uint64(SipAbi.ReadU32(shPrev + 8UL))
                    let prevRaw = uint64(SipAbi.ReadU32(shPrev + 16UL))
                    let prevSpan = if prevVirt > prevRaw {
                        prevVirt
                    } else {
                        prevRaw
                    }
                    if (prevChars & 0x02000000U) == 0U && prevSpan > 0UL {
                        let prevRva = uint64(SipAbi.ReadU32(shPrev + 12UL))
                        let prevMap = (prevSpan + 4095UL) & 0xFFFFFFFFFFFFF000UL
                        if virtRva < prevRva + prevMap && endRva > prevRva {
                            return false
                        }
                    }
                    j = j + 1UL
                }
            }
            i = i + 1UL
        }
        return entryInExec
    }

    /// Translates a PE32+ relative virtual address range to a bounds-checked raw file offset via section headers.
    /// @param rawBase Mapped base virtual address of the raw PE32+ image.
    /// @param secTableOff Byte offset to the COFF section header table.
    /// @param sectionCount Number of COFF section headers.
    /// @param imageBytes Exact valid byte length of the raw PE32+ image.
    /// @param rva Target relative virtual address.
    /// @param byteLen Required byte length starting at <paramref name="rva"/>.
    /// @param outFileOff Receives the resolved file byte offset on success.
    /// @returns True when the RVA range falls wholly within one initialized section in the raw image.
    private func TryRvaToFileOffset(
        rawBase uint64,
        secTableOff uint64,
        sectionCount uint64,
        imageBytes uint64,
        rva uint64,
        byteLen uint64,
        out outFileOff uint64
    ) bool {
        outFileOff = 0UL
        var i uint64 = 0UL
        while i < sectionCount {
            let sh = rawBase + secTableOff + (i * 40UL)
            let virtRva = uint64(SipAbi.ReadU32(sh + 12UL))
            let rawSize = uint64(SipAbi.ReadU32(sh + 16UL))
            let rawPtr = uint64(SipAbi.ReadU32(sh + 20UL))
            if rva >= virtRva && rva + byteLen <= virtRva + rawSize {
                let fileOff = rawPtr + (rva - virtRva)
                if fileOff + byteLen <= imageBytes {
                    outFileOff = fileOff
                    return true
                }
            }
            i = i + 1UL
        }
        return false
    }

    /// Applies all PE32+ IMAGE_REL_BASED_DIR64 base relocations targeting the currently staged section scratch buffer.
    /// @param relocBase Virtual address of the raw .reloc base relocation table.
    /// @param relocSize Total byte length of the .reloc directory.
    /// @param secVirtRva Starting relative virtual address of the section being staged.
    /// @param secMapBytes Page-rounded virtual byte length of the section being staged.
    /// @param secScratchBase Writable scratch base address holding the section bytes.
    /// @param relocDelta Signed-compatible 64-bit relocation delta (targetBase - preferredBase).
    /// @returns True when every relocation block was valid and all matching DIR64 fixups were applied.
    private func ApplySectionRelocations(
        relocBase uint64,
        relocSize uint64,
        secVirtRva uint64,
        secMapBytes uint64,
        secScratchBase uint64,
        relocDelta uint64
    ) bool {
        var pos uint64 = 0UL
        while pos + 8UL <= relocSize {
            let pageRva = uint64(SipAbi.ReadU32(relocBase + pos))
            let blockSize = uint64(SipAbi.ReadU32(relocBase + pos + 4UL))
            if blockSize < 8UL || (blockSize & 1UL) != 0UL || pos + blockSize > relocSize {
                return false
            }
            var entryOff uint64 = 8UL
            while entryOff < blockSize {
                let entry = uint64(SipAbi.ReadU16(relocBase + pos + entryOff))
                let relType = entry >> 12
                let relOff = entry & 0x0FFFUL
                if relType == 10UL {
                    let targetRva = pageRva + relOff
                    if targetRva >= secVirtRva && targetRva + 8UL <= secVirtRva + secMapBytes {
                        let patchAddr = secScratchBase + (targetRva - secVirtRva)
                        let currentVal = SipAbi.ReadU64(patchAddr)
                        SipAbi.WriteU64(patchAddr, currentVal + relocDelta)
                    }
                } else if relType != 0UL {
                    return false
                }
                entryOff = entryOff + 2UL
            }
            pos = pos + blockSize
        }
        return true
    }

    /// Closes and destroys every tracked section VMO created for a Ring-3 child launch.
    /// @param trackedVmosBase Virtual base address of the tracked VMO handle array.
    /// @param count Number of section VMO handles to close.
    public func CleanupTrackedVmos(trackedVmosBase uint64, count uint64) void {
        var i uint64 = 0UL
        while i < count {
            let h = SipAbi.ReadU64(trackedVmosBase + (i * 8UL))
            if h != 0UL {
                let _ = SipAbi.CapRevoke(h, 1UL)
                SipAbi.WriteU64(trackedVmosBase + (i * 8UL), 0UL)
            }
            i = i + 1UL
        }
    }
}
