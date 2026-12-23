package Basalt.Sip.KernelChecks

import Basalt.Sip.Common

/// Ring-3 PE32+ child loader, raw payload launcher, fault ring drainer, and BasaltBootInfo lookup helper for kernel checks.
public shared class ChildPeLauncher {
    /// Fixed scratch virtual base for mapping raw read-only boot image VMOs during PE loading.
    public const RawImageScratchBase uint64 = 0x0000008010000000UL

    /// Fixed scratch virtual base for copying and relocating PE sections before mapping into child tasks.
    public const SectionScratchBase uint64 = 0x0000008012000000UL

    /// Maximum supported PE32+ image byte length (16 MB).
    public const MaxImageBytes uint64 = 16777216UL

    /// Maximum supported COFF section count per loaded PE32+ image.
    public const MaxTrackedSections uint64 = 24UL

    /// 8-byte ASCII image tag for SUPERVISOR.EXE.
    public const ImageTagSupervisor uint64 = 0x5349565245505553UL

    /// 8-byte ASCII image tag for RINGBENCH.EXE (truncated to 8 chars: RINGBENC).
    public const ImageTagRingBench uint64 = 0x434E4542474E4952UL

    /// 8-byte ASCII image tag for PICOHOST.EXE.
    public const ImageTagPicoHost uint64 = 0x54534F484F434950UL

    /// 8-byte ASCII image tag for PICOTRAP.EXE.
    public const ImageTagPicoTrap uint64 = 0x504152544F434950UL

    /// 8-byte ASCII image tag for GUESTELF.ELF.
    public const ImageTagGuestElf uint64 = 0x464C455453455547UL

    /// 8-byte ASCII image tag for GUESTPE.EXE.
    public const ImageTagGuestPe uint64 = 0x0045505453455547UL

    /// 8-byte ASCII image tag for NVME.EXE.
    public const ImageTagNvme uint64 = 0x00000000454D564EUL

    /// 8-byte ASCII image tag for ABIFUZZ.EXE.
    public const ImageTagAbiFuzz uint64 = 0x005A5A5546494241UL

    /// 8-byte ASCII image tag for CHAOS.EXE.
    public const ImageTagChaos uint64 = 0x000000534F414843UL

    /// 8-byte ASCII image tag for ABIV1.EXE.
    public const ImageTagAbiV1 uint64 = 0x0000003156494241UL

    /// 8-byte ASCII image tag for ABICLNT.EXE.
    public const ImageTagAbiClient uint64 = 0x00544E4C43494241UL

    /// 8-byte ASCII image tag for KERNCHK.EXE.
    public const ImageTagKernChk uint64 = 0x004B48434E52454BUL

    /// Searches BasaltBootInfo for a staged image matching <paramref name="nameTag"/>.
    /// @param bootInfoVaddr Mapped read-only BasaltBootInfo virtual base address.
    /// @param nameTag 8-byte ASCII image identifier tag.
    /// @param outImageVmo Receives the read-only image VMO handle.
    /// @param outByteLen Receives the exact byte length of the staged binary.
    /// @returns True when a matching image descriptor was found.
    public func FindBootImage(
        bootInfoVaddr uint64,
        nameTag uint64,
        out outImageVmo uint64,
        out outByteLen uint64
    ) bool {
        outImageVmo = 0UL
        outByteLen = 0UL
        let imgCount = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x30UL))
        let imgTableOff = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x34UL))
        var i uint64 = 0UL
        while i < imgCount {
            let entry = bootInfoVaddr + imgTableOff + (i * 32UL)
            if SipAbi.ReadU64(entry + 0x00UL) == nameTag {
                let vmo = SipAbi.ReadU64(entry + 0x08UL)
                let len = SipAbi.ReadU64(entry + 0x10UL)
                if vmo != 0UL && len > 0UL {
                    outImageVmo = vmo
                    outByteLen = len
                    return true
                }
            }
            i = i + 1UL
        }
        return false
    }

    /// Searches BasaltBootInfo for the PCIe NVMe controller entry and extracts BAR0 and MSI-X metadata.
    /// @param bootInfoVaddr Mapped BasaltBootInfo virtual base address.
    /// @param outRootDevCap Receives the root DeviceCap handle.
    /// @param outBar0Size Receives the page-rounded byte length of BAR0.
    /// @param outMsixVectors Receives the MSI-X vector count.
    /// @param outTableExclOff Receives the page-aligned MSI-X table excluded byte offset within BAR0.
    /// @returns True when an NVMe PCIe device entry was found.
    public func FindNvmeDevice(
        bootInfoVaddr uint64,
        out outRootDevCap uint64,
        out outBar0Size uint64,
        out outMsixVectors uint64,
        out outTableExclOff uint64
    ) bool {
        outRootDevCap = 0UL
        outBar0Size = 0UL
        outMsixVectors = 0UL
        outTableExclOff = 0UL
        let devCount = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x28UL))
        let devTableOff = uint64(SipAbi.ReadU32(bootInfoVaddr + 0x2CUL))
        var i uint64 = 0UL
        while i < devCount {
            let entry = bootInfoVaddr + devTableOff + (i * 128UL)
            let classRev = SipAbi.ReadU32(entry + 0x10UL)
            if (classRev >> 8) == 0x010802U {
                let rootCap = SipAbi.ReadU64(entry + 0x00UL)
                let bar0 = SipAbi.ReadU64(entry + 0x28UL)
                let msixCount = uint64(SipAbi.ReadU16(entry + 0x14UL))
                let tableExclOff = uint64(SipAbi.ReadU32(entry + 0x58UL))
                if rootCap != 0UL && bar0 >= 0x2000UL {
                    outRootDevCap = rootCap
                    outBar0Size = bar0
                    outMsixVectors = msixCount
                    outTableExclOff = tableExclOff
                    return true
                }
            }
            i = i + 1UL
        }
        return false
    }

    /// Loads a PE32+ image VMO into a new child task without spawning its entry thread so the caller can map extra VMOs first.
    /// @param imageVmoHandle Read-only VMO handle holding the PE32+ binary.
    /// @param imageBytes Exact byte length of the PE32+ binary.
    /// @param childFlags Additional TaskFlags combined with BootstrapChannel and FaultTag.
    /// @param faultEp Supervisor fault channel endpoint handle, or 0.
    /// @param launchTag Non-zero launch correlation tag recorded in FaultRecord.FaultingTask.
    /// @param trackedVmosBase Caller buffer receiving created section VMO handles (24 qwords).
    /// @param outTrackedCount Receives number of tracked section VMOs written.
    /// @param outChildTask Receives the created child Task handle.
    /// @param outEntryRip Receives the resolved entry instruction pointer.
    /// @param outImageBase Receives the PE OptionalHeader.ImageBase virtual address.
    /// @param outSupBootEp Receives the parent side of the child bootstrap channel.
    /// @param outChildLocalEp Receives the child-local bootstrap endpoint handle installed at slot 0.
    /// @param outBootRingVmo Receives the backing ring VMO handle of the bootstrap channel.
    /// @returns True when the PE32+ image was mapped with strict W^X into the child task.
    public func LoadPeTask(
        imageVmoHandle uint64,
        imageBytes uint64,
        childFlags uint64,
        faultEp uint64,
        launchTag uint64,
        trackedVmosBase uint64,
        out outTrackedCount uint64,
        out outChildTask uint64,
        out outEntryRip uint64,
        out outImageBase uint64,
        out outSupBootEp uint64,
        out outChildLocalEp uint64,
        out outBootRingVmo uint64
    ) bool {
        outTrackedCount = 0UL
        outChildTask = 0UL
        outEntryRip = 0UL
        outImageBase = 0UL
        outSupBootEp = 0UL
        outChildLocalEp = 0UL
        outBootRingVmo = 0UL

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

        let sectionCount = uint64(SipAbi.ReadU16(rawBase + peOff + 6UL))
        let optHeaderSize = uint64(SipAbi.ReadU16(rawBase + peOff + 20UL))
        let optOff = peOff + 24UL
        let secTableOff = optOff + optHeaderSize
        if optHeaderSize < 112UL || SipAbi.ReadU16(rawBase + optOff) != 0x020BU ||
            sectionCount == 0UL ||
            sectionCount > MaxTrackedSections ||
            secTableOff +
            (sectionCount * 40UL) > imageBytes {
            let _ = SipAbi.VmoUnmap(0UL, imageVmoHandle, RawImageScratchBase, 0UL, rawMapBytes)
            return false
        }

        let entryRva = uint64(SipAbi.ReadU32(rawBase + optOff + 16UL))
        let imageBase = SipAbi.ReadU64(rawBase + optOff + 24UL)
        let entryRip = imageBase + entryRva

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
        if SipAbi.TaskCreateWithBootstrap(
            flags,
            faultEp,
            childBootEp,
            launchTag,
            out childTask,
            out childLocalBootEp
        ) != 0L ||
            childLocalBootEp == 0UL {
            let _ = SipAbi.CapRevoke(supBootEp, 0UL)
            let _ = SipAbi.CapRevoke(childBootEp, 0UL)
            let _ = SipAbi.CapRevoke(bootRingVmo, 1UL)
            let _ = SipAbi.VmoUnmap(0UL, imageVmoHandle, RawImageScratchBase, 0UL, rawMapBytes)
            return false
        }

        var tracked uint64 = 0UL
        var secIdx uint64 = 0UL
        var loadOk = true
        while secIdx < sectionCount {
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
                let targetVirt = imageBase + virtRva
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

        outTrackedCount = tracked
        outChildTask = childTask
        outEntryRip = entryRip
        outImageBase = imageBase
        outSupBootEp = supBootEp
        outChildLocalEp = childLocalBootEp
        outBootRingVmo = bootRingVmo
        return true
    }

    /// Loads a PE32+ image VMO into a new child task and spawns its entry thread with the child-local bootstrap endpoint in RDI.
    /// @param imageVmoHandle Read-only VMO handle holding the PE32+ binary.
    /// @param imageBytes Exact byte length of the PE32+ binary.
    /// @param childFlags Additional TaskFlags combined with BootstrapChannel and FaultTag.
    /// @param faultEp Supervisor fault channel endpoint handle, or 0.
    /// @param launchTag Non-zero launch correlation tag.
    /// @param trackedVmosBase Caller buffer receiving created section VMO handles.
    /// @param outTrackedCount Receives number of tracked section VMOs written.
    /// @param outChildTask Receives the created child Task handle.
    /// @param outChildThread Receives the spawned entry Thread handle.
    /// @param outSupBootEp Receives the parent side of the child bootstrap channel.
    /// @param outBootRingVmo Receives the backing ring VMO handle of the bootstrap channel.
    /// @returns True when the child task was loaded and spawned cleanly.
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
    ) bool {
        outChildThread = 0UL
        var entryRip uint64 = 0UL
        var imageBase uint64 = 0UL
        var childLocalEp uint64 = 0UL
        if !LoadPeTask(
            imageVmoHandle,
            imageBytes,
            childFlags,
            faultEp,
            launchTag,
            trackedVmosBase,
            out outTrackedCount,
            out outChildTask,
            out entryRip,
            out imageBase,
            out outSupBootEp,
            out childLocalEp,
            out outBootRingVmo
        ) {
            return false
        }
        if SipAbi.ThreadSpawn(outChildTask, entryRip, 0UL, childLocalEp, out outChildThread) != 0L ||
            outChildThread == 0UL {
            CleanupTrackedVmos(trackedVmosBase, outTrackedCount)
            let _ = SipAbi.CapRevoke(outChildTask, 0UL)
            let _ = SipAbi.CapRevoke(outSupBootEp, 0UL)
            let _ = SipAbi.CapRevoke(outBootRingVmo, 1UL)
            outTrackedCount = 0UL
            outChildTask = 0UL
            outSupBootEp = 0UL
            outBootRingVmo = 0UL
            return false
        }
        return true
    }

    /// Creates a 4 KB read-execute code VMO populated with raw machine code bytes from <paramref name="codeStart"/> to <paramref name="codeEnd"/>.
    /// @param codeStart Starting virtual address of the payload bytes inside KERNCHK.EXE.
    /// @param codeEnd Exclusive ending virtual address of the payload bytes.
    /// @param outCodeVmo Receives the newly created 4 KB VMO handle.
    /// @returns True when the code VMO was created and populated cleanly.
    public func CreateCodeVmo(codeStart uint64, codeEnd uint64, out outCodeVmo uint64) bool {
        outCodeVmo = 0UL
        let len = codeEnd - codeStart
        if len == 0UL || len > 4096UL {
            return false
        }
        var vmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out vmo) != 0L || SipAbi.VmoMap(
            0UL,
            vmo,
            SectionScratchBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if vmo != 0UL {
                let _ = SipAbi.CapRevoke(vmo, 1UL)
            }
            return false
        }
        SipAbi.MemCopy(SectionScratchBase, codeStart, len)
        SipAbi.MemoryFence()
        if SipAbi.VmoUnmap(0UL, vmo, SectionScratchBase, 0UL, 4096UL) != 0L {
            let _ = SipAbi.CapRevoke(vmo, 1UL)
            return false
        }
        outCodeVmo = vmo
        return true
    }

    /// Closes all tracked section VMO handles previously recorded by <see cref="LoadPeTask"/>.
    /// @param trackedVmosBase Base virtual address of the tracked section VMO handle buffer.
    /// @param count Number of section VMO handles stored in the buffer.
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

    /// Waits for and drains the next unread FaultRecord from <paramref name="faultRingVaddr"/> by advancing ReadSeq.
    /// @param faultEp Supervisor fault channel endpoint handle.
    /// @param faultRingVaddr Mapped fault channel ring VMO virtual base address.
    /// @param outTask Receives FaultRecord.FaultingTask.
    /// @param outKind Receives FaultRecord.FaultKind.
    /// @param outRip Receives FaultRecord.FaultRip.
    /// @param outAddr Receives FaultRecord.FaultAddress.
    /// @param outFrozenToken Receives FaultRecord.FrozenStateHandle.
    /// @returns True when one record was drained cleanly.
    public func DrainNextFaultRecord(
        faultEp uint64,
        faultRingVaddr uint64,
        out outTask uint64,
        out outKind uint64,
        out outRip uint64,
        out outAddr uint64,
        out outFrozenToken uint64
    ) bool {
        outTask = 0UL
        outKind = 0UL
        outRip = 0UL
        outAddr = 0UL
        outFrozenToken = 0UL

        let readSeq = SipAbi.ReadU32(faultRingVaddr + 0x04UL)
        var writeSeq = SipAbi.ReadU32(faultRingVaddr + 0x00UL)
        while readSeq == writeSeq {
            var waitIdx uint64 = 0UL
            if SipAbi.WaitSetWait(0UL, faultEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx) != 0L {
                return false
            }
            writeSeq = SipAbi.ReadU32(faultRingVaddr + 0x00UL)
        }
        SipAbi.MemoryFence()

        let rawMask = SipAbi.ReadU32(faultRingVaddr + 0x08UL)
        let capMask = if rawMask != 0U {
            uint64(rawMask)
        } else {
            15UL
        }
        let faultSlot = faultRingVaddr + 0x40UL + ((uint64(readSeq) & capMask) * 48UL)
        outTask = SipAbi.ReadU64(faultSlot + 0x00UL)
        outKind = uint64(SipAbi.ReadU32(faultSlot + 0x08UL))
        outRip = SipAbi.ReadU64(faultSlot + 0x10UL)
        outAddr = SipAbi.ReadU64(faultSlot + 0x18UL)
        outFrozenToken = SipAbi.ReadU64(faultSlot + 0x20UL)
        SipAbi.MemoryFence()
        SipAbi.WriteU32(faultRingVaddr + 0x04UL, readSeq + 1U)
        return true
    }
}
