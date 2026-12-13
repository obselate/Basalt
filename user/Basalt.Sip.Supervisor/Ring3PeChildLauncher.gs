package Basalt.Sip.Supervisor

import Basalt.Sip.Common

/// Pure Ring-3 G# PE32+ child loader mapping section VMOs with W^X transitions via public Calls 0, 1, 2, 3, 4, 7, and 10.
public shared class Ring3PeChildLauncher {
    /// Fixed scratch virtual base in the supervisor address space for mapping raw read-only boot image VMOs.
    public const RawImageScratchBase uint64 = 0x0000008010000000UL

    /// Fixed scratch virtual base in the supervisor address space for staging writable child PE32+ sections.
    public const SectionScratchBase uint64 = 0x0000008011000000UL

    /// Maximum number of PE32+ sections supported per Ring-3 launched child SIP.
    public const MaxTrackedSections uint64 = 12UL

    /// Loads a staged PE32+ SIP image VMO into a freshly created child task with an atomic bootstrap channel and spawns its entry thread.
    /// @param imageVmoHandle Read-only VMO handle holding the raw PE32+ image bytes.
    /// @param imageBytes Exact valid byte length of the PE32+ image.
    /// @param childFlags Additional TaskFlags (such as FreezeOnFault or PicoProcess) combined with BootstrapChannel and FaultTag.
    /// @param faultEp Validated supervisor fault channel endpoint handle, or 0.
    /// @param launchTag Non-zero 64-bit launch correlation tag recorded in FaultRecord.FaultingTask.
    /// @param trackedVmosBase Virtual address of a 12-qword caller buffer receiving created section VMO handles for later cleanup.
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
    ) bool {
        outTrackedCount = 0UL
        outChildTask = 0UL
        outChildThread = 0UL
        outSupBootEp = 0UL
        outBootRingVmo = 0UL

        let rawMapBytes = (imageBytes + 4095UL) & 0xFFFFFFFFFFFFF000UL
        if rawMapBytes == 0UL || rawMapBytes > 65536UL {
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
        if SipAbi.ReadU16(rawBase + optOff) != 0x020BU || sectionCount == 0UL || sectionCount > MaxTrackedSections {
            let _ = SipAbi.VmoUnmap(0UL, imageVmoHandle, RawImageScratchBase, 0UL, rawMapBytes)
            return false
        }

        let entryRva = uint64(SipAbi.ReadU32(rawBase + optOff + 16UL))
        let imageBase = SipAbi.ReadU64(rawBase + optOff + 24UL)
        let entryRip = imageBase + entryRva
        let secTableOff = optOff + optHeaderSize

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
            if span > 0UL {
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
                var b uint64 = 0UL
                while b < copyBytes {
                    SipAbi.WriteU8(SectionScratchBase + b, SipAbi.ReadU8(rawBase + rawPtr + b))
                    b = b + 1UL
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
