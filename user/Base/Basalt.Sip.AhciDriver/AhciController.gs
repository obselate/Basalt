package Basalt.Sip.AhciDriver

import Basalt.Sip.Common

/// Hardware PCIe AHCI 1.3.1 controller driver performing BIOS handoff, port discovery, ATA IDENTIFY, GPT BasaltFS partition scoping, and 64-bit PRDT scatter-gather DMA over IOMMU.
public shared class AhciController {
    /// Fixed Ring-3 virtual address where PCIe AHCI ABAR (BAR 5 or fallback BAR 0) is mapped uncacheable RW+NX.
    public const AbarBase uint64 = 0x0000008002200000UL

    /// Fixed Ring-3 virtual address where the 16 KB AHCI command-list, FIS, command-table, and scratch VMO is mapped.
    public const WorkVaddr uint64 = 0x0000008002400000UL

    /// Non-identity 4 GB I/O virtual base address bound for the 16 KB AHCI workspace VMO.
    public const WorkIova uint64 = 0x0000000100000000UL

    /// Total byte size of the AHCI DMA workspace VMO (four 4 KB pages).
    public const WorkVmoBytes uint64 = 16384UL

    /// Byte offset inside the workspace VMO for the 256-byte Received FIS area.
    private const FisOffset uint64 = 0x0400UL

    /// Byte offset inside the workspace VMO for Slot 0 Command Table (CFIS + 128-entry PRDT).
    private const CmdTableOffset uint64 = 0x1000UL

    /// Byte offset inside the workspace VMO for the 4 KB IDENTIFY and GPT sector scratch buffer.
    private const ScratchOffset uint64 = 0x2000UL

    /// Maximum 4 KB PRDT scatter-gather pages submitted in one AHCI DMA EXT command (512 KB).
    public const MaxPrdtPages uint64 = 128UL

    /// ATA command opcode for IDENTIFY DEVICE.
    private const AtaCmdIdentify uint8 = 0xECU

    /// ATA command opcode for 48-bit LBA READ DMA EXT.
    private const AtaCmdReadDmaExt uint8 = 0x25U

    /// ATA command opcode for 48-bit LBA WRITE DMA EXT.
    private const AtaCmdWriteDmaExt uint8 = 0x35U

    /// ATA command opcode for 48-bit FLUSH CACHE EXT.
    private const AtaCmdFlushCacheExt uint8 = 0xEAU

    /// Initializes the AHCI HBA behind the IOMMU, probes all implemented ports, and locates the first attached SATA disk while populating <paramref name="provGuard"/>.
    /// @param devCap Leased DeviceCap capability handle for the PCIe AHCI controller.
    /// @param abarIndex PCI BAR index hosting ABAR (5 per AHCI spec, or 0 fallback).
    /// @param tscHz Platform calibrated TSC frequency in Hz.
    /// @param provGuard Non-destructive GPT provisioning guard populated with foreign, ESP, and BasaltFS extents.
    /// @param outAbarVirt Receives the Ring-3 mapped ABAR virtual base address.
    /// @param outWorkVmo Receives the 16 KB DMA workspace VMO handle.
    /// @param outIrq Receives the bound MSI or MSI-X IrqEvent handle.
    /// @param outPortBase Receives the mapped register base address of the active SATA port.
    /// @param outPortBit Receives the single-bit mask (1 << port) for global HBA.IS acknowledgement.
    /// @param outTotalSectors Receives total physical 512-byte sectors reported by ATA IDENTIFY.
    /// @param outPartBaseLba Receives the starting 512-byte sector LBA of the authorized BasaltFS extent, or 0 if unprovisioned.
    /// @param outVisibleBlocks Receives the count of authorized BasaltFS 512-byte sectors exposed to normal clients, or 0 if unprovisioned.
    /// @param outSerialWord Receives the unswapped 8-byte little-endian ASCII serial prefix.
    /// @param outHasWriteCache Receives true when the drive advertises an enabled volatile write cache.
    /// @param outReadOnlyFat32 Receives true when the drive is a read-only superfloppy FAT32 media volume.
    /// @returns 1 when an attached SATA disk is ready, 2 when no SATA disk is present, or a negative error code.
    public func Initialize(
        devCap uint64,
        abarIndex uint64,
        tscHz uint64,
        provGuard DiskProvisionGuard,
        out outAbarVirt uint64,
        out outWorkVmo uint64,
        out outIrq uint64,
        out outPortBase uint64,
        out outPortBit uint32,
        out outTotalSectors uint64,
        out outPartBaseLba uint64,
        out outVisibleBlocks uint64,
        out outSerialWord uint64,
        out outHasWriteCache bool,
        out outReadOnlyFat32 bool
    ) int32 {
        outAbarVirt = 0UL
        outWorkVmo = 0UL
        outIrq = 0UL
        outPortBase = 0UL
        outPortBit = 0U
        outTotalSectors = 0UL
        outPartBaseLba = 0UL
        outVisibleBlocks = 0UL
        outSerialWord = 0UL
        outHasWriteCache = false
        outReadOnlyFat32 = false

        var abarVirt uint64 = 0UL
        var workVmo uint64 = 0UL
        var workMapped uint64 = 0UL
        var hbaIrq uint64 = 0UL

        if SipAbi.MmioMapBar(devCap, abarIndex, AbarBase, out abarVirt) != 0L {
            return -1
        }
        if SipAbi.VmoCreate(WorkVmoBytes, out workVmo) != 0L || SipAbi.VmoMap(
            0UL,
            workVmo,
            WorkVaddr,
            0UL,
            WorkVmoBytes,
            SipAbi.ProtReadWrite,
            out workMapped
        ) != 0L ||
            SipAbi.IommuBindVmo(devCap, workVmo, WorkIova, SipAbi.DmaReadWrite) != 0L || SipAbi.IrqBindEvent(
            devCap,
            0UL,
            out hbaIrq
        ) != 0L {
            CleanupHardware(devCap, workVmo, hbaIrq)
            return -2
        }

        outAbarVirt = abarVirt
        outWorkVmo = workVmo
        outIrq = hbaIrq

        let safeTscHz = if tscHz >= 1000000UL {
            tscHz
        } else {
            2000000000UL
        }

        let cap2 = SipAbi.ReadU32(abarVirt + 0x24UL)
        if (cap2 & 1U) != 0U {
            let bohc = SipAbi.ReadU32(abarVirt + 0x28UL)
            SipAbi.WriteU32(abarVirt + 0x28UL, bohc | 2U)
            let bohDeadline = SipAbi.ReadTsc() + (safeTscHz / 40UL)
            while (SipAbi.ReadU32(abarVirt + 0x28UL) & 1U) != 0U && SipAbi.ReadTsc() < bohDeadline {
                let _ = SipAbi.ThreadYield()
            }
        }

        let cap = SipAbi.ReadU32(abarVirt + 0x00UL)
        if (cap & 0x80000000U) == 0U {
            CleanupHardware(devCap, workVmo, hbaIrq)
            outWorkVmo = 0UL
            outIrq = 0UL
            return -3
        }

        let ghcCur = SipAbi.ReadU32(abarVirt + 0x04UL)
        SipAbi.WriteU32(abarVirt + 0x04UL, ghcCur | 0x80000000U)
        SipAbi.WriteU32(abarVirt + 0x08UL, SipAbi.ReadU32(abarVirt + 0x08UL))
        SipAbi.WriteU32(abarVirt + 0x04UL, 0x80000002U)

        let pi = SipAbi.ReadU32(abarVirt + 0x0CUL)
        var p uint32 = 0U
        while p < 32U {
            let portBit = 1U << int32(p)
            if (pi & portBit) != 0U {
                let portBase = abarVirt + 0x100UL + (uint64(p) * 0x80UL)
                let ssts = SipAbi.ReadU32(portBase + 0x28UL)
                let det = ssts & 0x0FU
                let ipm = (ssts >> 8) & 0x0FU
                let sig = SipAbi.ReadU32(portBase + 0x24UL)
                if det == 3U && ipm == 1U && sig != 0xEB140101U && sig != 0x96690101U && sig != 0xC33C0101U {
                    if ProbeAndConfigurePort(
                        abarVirt,
                        portBase,
                        portBit,
                        hbaIrq,
                        safeTscHz,
                        provGuard,
                        out outTotalSectors,
                        out outPartBaseLba,
                        out outVisibleBlocks,
                        out outSerialWord,
                        out outHasWriteCache,
                        out outReadOnlyFat32
                    ) {
                        outPortBase = portBase
                        outPortBit = portBit
                        return 1
                    }
                    StopPort(portBase, safeTscHz)
                }
            }
            p = p + 1U
        }

        CleanupHardware(devCap, workVmo, hbaIrq)
        outWorkVmo = 0UL
        outIrq = 0UL
        return 2
    }

    /// Submits a 48-bit LBA READ DMA EXT or WRITE DMA EXT command across up to 128 4 KB PRDT scatter-gather pages.
    /// @param abarVirt Mapped ABAR virtual base address.
    /// @param portBase Mapped active port register base address.
    /// @param portBit Single-bit port mask for global HBA.IS clearing.
    /// @param hbaIrq Bound MSI or MSI-X IrqEvent handle.
    /// @param tscHz Calibrated platform TSC frequency in Hz.
    /// @param isWrite True for WRITE DMA EXT, false for READ DMA EXT.
    /// @param lba Starting 512-byte sector LBA.
    /// @param sectorCount Number of 512-byte sectors (1..1024).
    /// @param basePageIova 4 KB-aligned starting IOVA inside a registered client DMA buffer.
    /// @returns True when the hardware DMA transfer completed without task-file error.
    public func SubmitDmaExt(
        abarVirt uint64,
        portBase uint64,
        portBit uint32,
        hbaIrq uint64,
        tscHz uint64,
        isWrite bool,
        lba uint64,
        sectorCount uint64,
        basePageIova uint64
    ) bool {
        if sectorCount == 0UL || sectorCount > (MaxPrdtPages * 8UL) {
            return false
        }
        let totalBytes = sectorCount * 512UL
        let prdtCount = (totalBytes + 4095UL) >> 12
        if prdtCount == 0UL || prdtCount > MaxPrdtPages {
            return false
        }

        let cmd = if isWrite {
            AtaCmdWriteDmaExt
        } else {
            AtaCmdReadDmaExt
        }
        return IssueSlot0Command(
            abarVirt,
            portBase,
            portBit,
            hbaIrq,
            tscHz,
            cmd,
            isWrite,
            0x40U,
            lba,
            sectorCount,
            basePageIova,
            totalBytes,
            prdtCount
        )
    }

    /// Issues ATA FLUSH CACHE EXT (0xEA) to commit volatile drive write-cache contents to non-volatile media.
    /// @param abarVirt Mapped ABAR virtual base address.
    /// @param portBase Mapped active port register base address.
    /// @param portBit Single-bit port mask for global HBA.IS clearing.
    /// @param hbaIrq Bound MSI or MSI-X IrqEvent handle.
    /// @param tscHz Calibrated platform TSC frequency in Hz.
    /// @returns True when FLUSH CACHE EXT completed cleanly.
    public func SubmitFlushExt(
        abarVirt uint64,
        portBase uint64,
        portBit uint32,
        hbaIrq uint64,
        tscHz uint64
    ) bool -> IssueSlot0Command(
        abarVirt,
        portBase,
        portBit,
        hbaIrq,
        tscHz,
        AtaCmdFlushCacheExt,
        false,
        0x40U,
        0UL,
        0UL,
        0UL,
        0UL,
        0UL
    )

    /// Stops an AHCI port command engine cleanly before shutdown or controller teardown.
    /// @param portBase Mapped port register base address, or 0.
    /// @param tscHz Calibrated platform TSC frequency in Hz.
    public func StopPort(portBase uint64, tscHz uint64) void {
        if portBase == 0UL {
            return
        }
        let cmd0 = SipAbi.ReadU32(portBase + 0x18UL)
        SipAbi.WriteU32(portBase + 0x18UL, cmd0 & 0xFFFFFFFEU)
        let waitBudget = if tscHz >= 1000000UL {
            tscHz / 2UL
        } else {
            500000000UL
        }
        let d1 = SipAbi.ReadTsc() + waitBudget
        while (SipAbi.ReadU32(portBase + 0x18UL) & 0x8000U) != 0U && SipAbi.ReadTsc() < d1 {
            let _ = SipAbi.ThreadYield()
        }
        let cmd1 = SipAbi.ReadU32(portBase + 0x18UL)
        SipAbi.WriteU32(portBase + 0x18UL, cmd1 & 0xFFFFFFEFU)
        let d2 = SipAbi.ReadTsc() + waitBudget
        while (SipAbi.ReadU32(portBase + 0x18UL) & 0x4000U) != 0U && SipAbi.ReadTsc() < d2 {
            let _ = SipAbi.ThreadYield()
        }
    }

    /// Executes AHCI 1.3.1 Section 6.2.2 fatal error recovery after TFES, HBFS, HBDS, or IFS by stopping ST, clearing error status, issuing COMRESET if still busy, and restarting FRE and ST.
    /// @param abarVirt Mapped ABAR virtual base address.
    /// @param portBase Mapped active port register base address.
    /// @param portBit Single-bit port mask for global HBA.IS clearing.
    /// @param tscHz Calibrated platform TSC frequency in Hz.
    private func RecoverPortFatalError(abarVirt uint64, portBase uint64, portBit uint32, tscHz uint64) void {
        let waitBudget = if tscHz >= 1000000UL {
            tscHz / 2UL
        } else {
            500000000UL
        }
        let cmd0 = SipAbi.ReadU32(portBase + 0x18UL)
        SipAbi.WriteU32(portBase + 0x18UL, cmd0 & 0xFFFFFFFEU)
        SipAbi.MemoryFence()
        let crDeadline = SipAbi.ReadTsc() + waitBudget
        while (SipAbi.ReadU32(portBase + 0x18UL) & 0x8000U) != 0U && SipAbi.ReadTsc() < crDeadline {
            let _ = SipAbi.ThreadYield()
        }

        SipAbi.WriteU32(portBase + 0x30UL, 0xFFFFFFFFU)
        SipAbi.WriteU32(portBase + 0x10UL, 0xFFFFFFFFU)
        SipAbi.WriteU32(abarVirt + 0x08UL, portBit)
        SipAbi.MemoryFence()

        let stillStuck = (SipAbi.ReadU32(portBase + 0x18UL) & 0x8000U) != 0U ||
            (SipAbi.ReadU32(portBase + 0x20UL) & 0x88U) != 0U
        if stillStuck {
            let sctl = SipAbi.ReadU32(portBase + 0x2CUL)
            SipAbi.WriteU32(portBase + 0x2CUL, (sctl & 0xFFFFFFF0U) | 0x01U)
            SipAbi.MemoryFence()
            let holdTicks = if tscHz >= 1000000UL {
                tscHz / 500UL
            } else {
                2000000UL
            }
            let holdDeadline = SipAbi.ReadTsc() + holdTicks
            while SipAbi.ReadTsc() < holdDeadline {
                SipAbi.SpinPause()
            }
            SipAbi.WriteU32(portBase + 0x2CUL, sctl & 0xFFFFFFF0U)
            SipAbi.MemoryFence()
            let detDeadline = SipAbi.ReadTsc() + waitBudget
            while (SipAbi.ReadU32(portBase + 0x28UL) & 0x0FU) != 3U && SipAbi.ReadTsc() < detDeadline {
                let _ = SipAbi.ThreadYield()
            }
            SipAbi.WriteU32(portBase + 0x30UL, 0xFFFFFFFFU)
            SipAbi.WriteU32(portBase + 0x10UL, 0xFFFFFFFFU)
            SipAbi.WriteU32(abarVirt + 0x08UL, portBit)
            let bsyDeadline = SipAbi.ReadTsc() + (waitBudget * 2UL)
            while (SipAbi.ReadU32(portBase + 0x20UL) & 0x88U) != 0U && SipAbi.ReadTsc() < bsyDeadline {
                let _ = SipAbi.ThreadYield()
            }
        }

        let cmdRestart = SipAbi.ReadU32(portBase + 0x18UL) | 0x10U
        SipAbi.WriteU32(portBase + 0x18UL, cmdRestart)
        SipAbi.MemoryFence()
        SipAbi.WriteU32(portBase + 0x18UL, cmdRestart | 0x01U)
        SipAbi.MemoryFence()
    }

    /// Unbinds and revokes the AHCI workspace VMO and interrupt event capability.
    /// @param devCap Leased AHCI DeviceCap handle.
    /// @param workVmo Workspace VMO handle, or 0.
    /// @param hbaIrq Bound IrqEvent handle, or 0.
    public func CleanupHardware(devCap uint64, workVmo uint64, hbaIrq uint64) void {
        if hbaIrq != 0UL {
            let _ = SipAbi.CapRevoke(hbaIrq, 0UL)
        }
        if workVmo != 0UL {
            if devCap != 0UL {
                let _ = SipAbi.IommuUnbindVmo(devCap, workVmo, WorkIova)
            }
            let _ = SipAbi.VmoUnmap(0UL, workVmo, WorkVaddr, 0UL, WorkVmoBytes)
            let _ = SipAbi.CapRevoke(workVmo, 1UL)
        }
    }

    /// Configures one active SATA port, issues IDENTIFY DEVICE, and inspects GPT partitions into <paramref name="provGuard"/>.
    /// @param abarVirt Mapped ABAR virtual base address.
    /// @param portBase Mapped port register base address.
    /// @param portBit Single-bit port mask for HBA.IS acknowledgement.
    /// @param hbaIrq Bound IrqEvent handle.
    /// @param tscHz Calibrated platform TSC frequency in Hz.
    /// @param provGuard Non-destructive GPT provisioning guard populated with foreign, ESP, and BasaltFS extents.
    /// @param outTotalSectors Receives total physical 512-byte sectors reported by ATA IDENTIFY.
    /// @param outPartBaseLba Receives authorized starting 512-byte sector LBA, or 0 if unprovisioned.
    /// @param outVisibleBlocks Receives authorized sector count, or 0 if unprovisioned.
    /// @param outSerialWord Receives unswapped 8-byte ASCII serial prefix.
    /// @param outHasWriteCache Receives true when volatile write cache is enabled.
    /// @param outReadOnlyFat32 Receives true when the port hosts a read-only superfloppy FAT32 media volume.
    /// @returns True when the port hosts a reachable SATA disk with at least 128 sectors.
    private func ProbeAndConfigurePort(
        abarVirt uint64,
        portBase uint64,
        portBit uint32,
        hbaIrq uint64,
        tscHz uint64,
        provGuard DiskProvisionGuard,
        out outTotalSectors uint64,
        out outPartBaseLba uint64,
        out outVisibleBlocks uint64,
        out outSerialWord uint64,
        out outHasWriteCache bool,
        out outReadOnlyFat32 bool
    ) bool {
        outTotalSectors = 0UL
        outPartBaseLba = 0UL
        outVisibleBlocks = 0UL
        outSerialWord = 0UL
        outHasWriteCache = false
        outReadOnlyFat32 = false

        StopPort(portBase, tscHz)
        SipAbi.MemZero(WorkVaddr, WorkVmoBytes)
        SipAbi.MemoryFence()

        SipAbi.WriteU32(portBase + 0x00UL, uint32(WorkIova & 0xFFFFFFFFUL))
        SipAbi.WriteU32(portBase + 0x04UL, uint32(WorkIova >> 32))
        let fisIova = WorkIova + FisOffset
        SipAbi.WriteU32(portBase + 0x08UL, uint32(fisIova & 0xFFFFFFFFUL))
        SipAbi.WriteU32(portBase + 0x0CUL, uint32(fisIova >> 32))
        SipAbi.WriteU32(portBase + 0x30UL, 0xFFFFFFFFU)
        SipAbi.WriteU32(portBase + 0x10UL, 0xFFFFFFFFU)
        SipAbi.WriteU32(portBase + 0x14UL, 0x7DC0003FU)

        let waitBudget = tscHz / 4UL
        let crDeadline = SipAbi.ReadTsc() + waitBudget
        while (SipAbi.ReadU32(portBase + 0x18UL) & 0x8000U) != 0U && SipAbi.ReadTsc() < crDeadline {
            let _ = SipAbi.ThreadYield()
        }
        let cmdStart = SipAbi.ReadU32(portBase + 0x18UL) | 0x10U
        SipAbi.WriteU32(portBase + 0x18UL, cmdStart)
        SipAbi.WriteU32(portBase + 0x18UL, cmdStart | 0x01U)

        let readyDeadline = SipAbi.ReadTsc() + tscHz
        while (SipAbi.ReadU32(portBase + 0x20UL) & 0x88U) != 0U && SipAbi.ReadTsc() < readyDeadline {
            let _ = SipAbi.ThreadYield()
        }
        if (SipAbi.ReadU32(portBase + 0x20UL) & 0x88U) != 0U {
            return false
        }

        let scratchIova = WorkIova + ScratchOffset
        let scratchVaddr = WorkVaddr + ScratchOffset
        SipAbi.MemZero(scratchVaddr, 4096UL)
        if !IssueSlot0Command(
            abarVirt,
            portBase,
            portBit,
            hbaIrq,
            tscHz,
            AtaCmdIdentify,
            false,
            0x00U,
            0UL,
            1UL,
            scratchIova,
            512UL,
            1UL
        ) {
            return false
        }

        var serialWord uint64 = 0UL
        var k uint64 = 0UL
        while k < 4UL {
            let w = uint64(SipAbi.ReadU16(scratchVaddr + 20UL + (k * 2UL)))
            let c0 = (w >> 8) & 0xFFUL
            let c1 = w & 0xFFUL
            serialWord = serialWord | (c0 << int32((k * 16UL) + 0UL))
            serialWord = serialWord | (c1 << int32((k * 16UL) + 8UL))
            k = k + 1UL
        }

        let cmdSet83 = SipAbi.ReadU16(scratchVaddr + 166UL)
        let totalSectors = if (cmdSet83 & 0x0400U) != 0U {
            SipAbi.ReadU64(scratchVaddr + 200UL)
        } else {
            uint64(SipAbi.ReadU32(scratchVaddr + 120UL))
        }
        if totalSectors < 128UL {
            return false
        }

        let cmdSet82 = SipAbi.ReadU16(scratchVaddr + 164UL)
        let cmdEn85 = SipAbi.ReadU16(scratchVaddr + 170UL)
        let hasWc = (cmdSet82 & 0x0020U) != 0U && (cmdEn85 & 0x0020U) != 0U

        let word106 = SipAbi.ReadU16(scratchVaddr + 212UL)
        let wordsPerLogicalSector = SipAbi.ReadU32(scratchVaddr + 234UL)
        let sectorSizeOk = !(
            ((word106 & 0xC000U) == 0x4000U) && ((word106 & 0x1000U) != 0U) && (wordsPerLogicalSector != 256U)
        )
        provGuard.SectorSizeOk = sectorSizeOk

        outTotalSectors = totalSectors
        outSerialWord = serialWord
        outHasWriteCache = hasWc
        let _ = InspectPartitionSafety(
            abarVirt,
            portBase,
            portBit,
            hbaIrq,
            tscHz,
            totalSectors,
            provGuard,
            out outPartBaseLba,
            out outVisibleBlocks,
            out outReadOnlyFat32
        )
        return true
    }

    /// Scans the SATA drive read-only to populate <paramref name="provGuard"/> and locate a whole-disk BasaltFS volume or dedicated BasaltFS GPT partition.
    /// @param abarVirt Mapped ABAR virtual base address.
    /// @param portBase Mapped active port register base address.
    /// @param portBit Single-bit port mask for HBA.IS acknowledgement.
    /// @param hbaIrq Bound IrqEvent handle.
    /// @param tscHz Calibrated platform TSC frequency in Hz.
    /// @param totalSectors Total 512-byte sectors reported by ATA IDENTIFY.
    /// @param provGuard Non-destructive GPT provisioning guard populated with foreign, ESP, and BasaltFS extents.
    /// @param outPartBaseLba Receives authorized starting 512-byte sector LBA.
    /// @param outVisibleBlocks Receives authorized 512-byte sector count.
    /// @param outReadOnlyFat32 Receives true when LBA 0 is a superfloppy FAT32 volume exposed strictly read-only.
    /// @returns True when normal client writes are authorized to the returned BasaltFS extent.
    public func InspectPartitionSafety(
        abarVirt uint64,
        portBase uint64,
        portBit uint32,
        hbaIrq uint64,
        tscHz uint64,
        totalSectors uint64,
        provGuard DiskProvisionGuard,
        out outPartBaseLba uint64,
        out outVisibleBlocks uint64,
        out outReadOnlyFat32 bool
    ) bool {
        provGuard.BeginScan()
        outPartBaseLba = 0UL
        outVisibleBlocks = 0UL
        outReadOnlyFat32 = false

        if !provGuard.SectorSizeOk || totalSectors < 68UL {
            let _ = provGuard.ClassifyLayout(
                provGuard.SectorSizeOk,
                false,
                totalSectors,
                false,
                false,
                false,
                false,
                false,
                0UL,
                false,
                false,
                false
            )
            provGuard.LockForeignIntervals()
            return false
        }

        let scratchIova = WorkIova + ScratchOffset
        let scratchVaddr = WorkVaddr + ScratchOffset
        SipAbi.MemZero(scratchVaddr, 4096UL)
        if !SubmitDmaExt(abarVirt, portBase, portBit, hbaIrq, tscHz, false, 0UL, 8UL, scratchIova) {
            let _ = provGuard.ClassifyLayout(
                true,
                false,
                totalSectors,
                false,
                false,
                false,
                false,
                false,
                0UL,
                false,
                false,
                false
            )
            provGuard.LockForeignIntervals()
            return false
        }

        if SipAbi.ReadU64(scratchVaddr) == SipServiceProtocol.BasaltFsSuperblockMagic {
            let _ = provGuard.ClassifyLayout(
                true,
                true,
                totalSectors,
                true,
                false,
                false,
                false,
                false,
                0UL,
                false,
                false,
                false
            )
            outPartBaseLba = 0UL
            outVisibleBlocks = totalSectors
            provGuard.LockForeignIntervals()
            return true
        }

        if SipAbi.ReadU16(scratchVaddr + 510UL) == 0xAA55U && SipAbi.ReadU32(scratchVaddr + 82UL) == 0x33544146U &&
            SipAbi.ReadU8(scratchVaddr + 86UL) == 0x32U {
            let _ = provGuard.ClassifyLayout(
                true,
                true,
                totalSectors,
                true,
                false,
                false,
                false,
                false,
                0UL,
                false,
                false,
                false
            )
            outPartBaseLba = 0UL
            outVisibleBlocks = totalSectors
            outReadOnlyFat32 = true
            provGuard.LockForeignIntervals()
            return true
        }

        var block0NonZero uint64 = 0UL
        var zOff uint64 = 0UL
        while zOff < 4096UL {
            block0NonZero = block0NonZero | SipAbi.ReadU64(scratchVaddr + zOff)
            zOff = zOff + 8UL
        }

        var hasMbrSig = false
        var hasEe = false
        provGuard.InspectMbr(scratchVaddr, out hasMbrSig, out hasEe)
        let hasPrimaryGptSig = SipAbi.ReadU64(scratchVaddr + 512UL) == SipServiceProtocol.GptHeaderMagic
        var altLba uint64 = 0UL
        var firstUsable uint64 = 0UL
        var lastUsable uint64 = 0UL
        var expectedEntCrc uint32 = 0U
        let primaryHdrOk = provGuard.VerifyPrimaryGptHeader(
            scratchVaddr + 512UL,
            totalSectors,
            out altLba,
            out firstUsable,
            out lastUsable,
            out expectedEntCrc
        )

        if block0NonZero == 0UL {
            SipAbi.MemZero(scratchVaddr, 4096UL)
            if SubmitDmaExt(abarVirt, portBase, portBit, hbaIrq, tscHz, false, 8UL, 8UL, scratchIova) && SipAbi.ReadU64(
                scratchVaddr
            ) == SipServiceProtocol
                .BasaltFsSuperblockMagic {
                let _ = provGuard.ClassifyLayout(
                    true,
                    true,
                    totalSectors,
                    true,
                    false,
                    false,
                    false,
                    false,
                    0UL,
                    false,
                    false,
                    false
                )
                outPartBaseLba = 0UL
                outVisibleBlocks = totalSectors
                provGuard.LockForeignIntervals()
                return true
            }
        }

        var readOk = true
        var primaryGptValid = false
        var trailing33Zero = false
        if primaryHdrOk {
            var entCrc = provGuard.Crc32Init()
            var entriesInRange = true
            var chunk uint64 = 0UL
            while chunk < 4UL {
                let curLba = 2UL + (chunk * 8UL)
                SipAbi.MemZero(scratchVaddr, 4096UL)
                if !SubmitDmaExt(abarVirt, portBase, portBit, hbaIrq, tscHz, false, curLba, 8UL, scratchIova) {
                    readOk = false
                    break
                }
                entCrc = provGuard.Crc32Update(entCrc, scratchVaddr, 4096UL)
                var idx uint64 = 0UL
                while idx < 32UL {
                    let rec = scratchVaddr + (idx * 128UL)
                    let guidLo = SipAbi.ReadU64(rec + 0UL)
                    let guidHi = SipAbi.ReadU64(rec + 8UL)
                    let firstLba = SipAbi.ReadU64(rec + 32UL)
                    let lastLba = SipAbi.ReadU64(rec + 40UL)
                    if guidLo != 0UL || guidHi != 0UL {
                        if firstLba < firstUsable || lastLba < firstLba || lastLba > lastUsable {
                            entriesInRange = false
                        }
                    }
                    provGuard.RecordPartitionEntry(guidLo, guidHi, firstLba, lastLba, totalSectors)
                    idx = idx + 1UL
                }
                chunk = chunk + 1UL
            }
            if readOk && entriesInRange && provGuard.Crc32Finish(entCrc) == expectedEntCrc {
                primaryGptValid = true
                if altLba != (totalSectors - 1UL) {
                    trailing33Zero = CheckRangeAllZeroAhci(
                        abarVirt,
                        portBase,
                        portBit,
                        hbaIrq,
                        tscHz,
                        totalSectors - 33UL,
                        33UL,
                        out readOk
                    )
                }
            }
        }

        var hasBackupGptSig = false
        var headAndTailZero = false
        if readOk && !hasMbrSig && !hasEe && !hasPrimaryGptSig {
            SipAbi.MemZero(scratchVaddr, 4096UL)
            if !SubmitDmaExt(abarVirt, portBase, portBit, hbaIrq, tscHz, false, totalSectors - 8UL, 8UL, scratchIova) {
                readOk = false
            } else {
                hasBackupGptSig = SipAbi.ReadU64(scratchVaddr + (7UL * 512UL)) == SipServiceProtocol.GptHeaderMagic
                if !hasBackupGptSig && block0NonZero == 0UL {
                    let scanSec = if totalSectors < 2048UL {
                        totalSectors
                    } else {
                        2048UL
                    }
                    let headZero = CheckRangeAllZeroAhci(
                        abarVirt,
                        portBase,
                        portBit,
                        hbaIrq,
                        tscHz,
                        8UL,
                        scanSec - 8UL,
                        out readOk
                    )
                    if readOk && headZero {
                        headAndTailZero = CheckRangeAllZeroAhci(
                            abarVirt,
                            portBase,
                            portBit,
                            hbaIrq,
                            tscHz,
                            totalSectors - scanSec,
                            scanSec,
                            out readOk
                        )
                    }
                }
            }
        }

        let state = provGuard.ClassifyLayout(
            true,
            readOk,
            totalSectors,
            false,
            hasMbrSig,
            hasEe,
            hasPrimaryGptSig,
            primaryGptValid,
            altLba,
            trailing33Zero,
            hasBackupGptSig,
            headAndTailZero
        )
        provGuard.LockForeignIntervals()
        if state == SipServiceProtocol.DiskLayoutGpt &&
            provGuard.BasaltFirst >= 34UL &&
            provGuard.BasaltLast >= provGuard.BasaltFirst &&
            provGuard.BasaltLast < totalSectors &&
            (provGuard.BasaltLast - provGuard.BasaltFirst + 1UL) >= 32768UL {
            outPartBaseLba = provGuard.BasaltFirst
            outVisibleBlocks = (provGuard.BasaltLast - provGuard.BasaltFirst) + 1UL
            return true
        }
        return false
    }

    /// Scans <paramref name="sectorCount"/> 512-byte sectors starting at <paramref name="startLba"/> read-only over AHCI and returns true only if every byte is zero.
    /// @param abarVirt Mapped ABAR virtual base address.
    /// @param portBase Mapped active port register base address.
    /// @param portBit Single-bit port mask for HBA.IS acknowledgement.
    /// @param hbaIrq Bound IrqEvent handle.
    /// @param tscHz Calibrated platform TSC frequency in Hz.
    /// @param startLba Starting 512-byte physical sector LBA.
    /// @param sectorCount Number of 512-byte sectors to check.
    /// @param outReadOk Receives false if any DMA read failed.
    /// @returns True when all reads succeeded and every byte in the range was zero.
    private func CheckRangeAllZeroAhci(
        abarVirt uint64,
        portBase uint64,
        portBit uint32,
        hbaIrq uint64,
        tscHz uint64,
        startLba uint64,
        sectorCount uint64,
        out outReadOk bool
    ) bool {
        outReadOk = true
        let scratchIova = WorkIova + ScratchOffset
        let scratchVaddr = WorkVaddr + ScratchOffset
        var rem = sectorCount
        var curLba = startLba
        while rem > 0UL {
            let chunk = if rem >= 8UL {
                8UL
            } else {
                rem
            }
            let readBase = if chunk == 8UL {
                curLba
            } else {
                curLba + chunk - 8UL
            }
            let byteSkip = if chunk == 8UL {
                0UL
            } else {
                (8UL - chunk) * 512UL
            }
            SipAbi.MemZero(scratchVaddr, 4096UL)
            if !SubmitDmaExt(abarVirt, portBase, portBit, hbaIrq, tscHz, false, readBase, 8UL, scratchIova) {
                outReadOk = false
                return false
            }
            var off = byteSkip
            while off < 4096UL {
                if SipAbi.ReadU64(scratchVaddr + off) != 0UL {
                    return false
                }
                off = off + 8UL
            }
            curLba = curLba + chunk
            rem = rem - chunk
        }
        return true
    }

    /// Populates Slot 0 Command Header, H2D Register FIS, and PRDT scatter-gather entries, issues PxCI bit 0, and awaits MSI/MSI-X completion.
    /// @param abarVirt Mapped ABAR virtual base address.
    /// @param portBase Mapped active port register base address.
    /// @param portBit Single-bit port mask for global HBA.IS clearing.
    /// @param hbaIrq Bound IrqEvent handle.
    /// @param tscHz Calibrated platform TSC frequency in Hz.
    /// @param ataCmd ATA command byte (0xEC, 0x25, 0x35, or 0xEA).
    /// @param isWrite True for host-to-device DMA writes.
    /// @param deviceReg ATA Device register byte (0x40 for LBA mode, 0x00 for IDENTIFY).
    /// @param lba 48-bit starting sector LBA.
    /// @param sectorCount Sector count (0..1024).
    /// @param basePageIova Starting 4 KB-aligned IOVA for PRDT entries, or 0 when prdtCount is 0.
    /// @param totalBytes Exact transfer byte length, or 0 when prdtCount is 0.
    /// @param prdtCount Number of 4 KB PRDT entries (0..128).
    /// @returns True when Slot 0 completed with zero task-file errors.
    private func IssueSlot0Command(
        abarVirt uint64,
        portBase uint64,
        portBit uint32,
        hbaIrq uint64,
        tscHz uint64,
        ataCmd uint8,
        isWrite bool,
        deviceReg uint8,
        lba uint64,
        sectorCount uint64,
        basePageIova uint64,
        totalBytes uint64,
        prdtCount uint64
    ) bool {
        let readyDeadline = SipAbi.ReadTsc() + tscHz
        while ((SipAbi.ReadU32(portBase + 0x20UL) & 0x88U) != 0U || (SipAbi.ReadU32(portBase + 0x38UL) & 1U) != 0U) &&
            SipAbi.ReadTsc() < readyDeadline {
            let _ = SipAbi.ThreadYield()
        }
        if (SipAbi.ReadU32(portBase + 0x20UL) & 0x88U) != 0U || (SipAbi.ReadU32(portBase + 0x38UL) & 1U) != 0U {
            return false
        }

        let cmdTblVaddr = WorkVaddr + CmdTableOffset
        let cmdTblIova = WorkIova + CmdTableOffset
        SipAbi.MemZero(WorkVaddr, 32UL)
        SipAbi.MemZero(cmdTblVaddr, 128UL)

        var dw0 uint32 = 5U | (uint32(prdtCount) << 16)
        if isWrite {
            dw0 = dw0 | 0x40U
        }
        SipAbi.WriteU32(WorkVaddr + 0x00UL, dw0)
        SipAbi.WriteU32(WorkVaddr + 0x04UL, 0U)
        SipAbi.WriteU32(WorkVaddr + 0x08UL, uint32(cmdTblIova & 0xFFFFFFFFUL))
        SipAbi.WriteU32(WorkVaddr + 0x0CUL, uint32(cmdTblIova >> 32))

        SipAbi.WriteU8(cmdTblVaddr + 0UL, 0x27U)
        SipAbi.WriteU8(cmdTblVaddr + 1UL, 0x80U)
        SipAbi.WriteU8(cmdTblVaddr + 2UL, ataCmd)
        SipAbi.WriteU8(cmdTblVaddr + 3UL, 0U)
        SipAbi.WriteU8(cmdTblVaddr + 4UL, uint8(lba & 0xFFUL))
        SipAbi.WriteU8(cmdTblVaddr + 5UL, uint8((lba >> 8) & 0xFFUL))
        SipAbi.WriteU8(cmdTblVaddr + 6UL, uint8((lba >> 16) & 0xFFUL))
        SipAbi.WriteU8(cmdTblVaddr + 7UL, deviceReg)
        SipAbi.WriteU8(cmdTblVaddr + 8UL, uint8((lba >> 24) & 0xFFUL))
        SipAbi.WriteU8(cmdTblVaddr + 9UL, uint8((lba >> 32) & 0xFFUL))
        SipAbi.WriteU8(cmdTblVaddr + 10UL, uint8((lba >> 40) & 0xFFUL))
        SipAbi.WriteU8(cmdTblVaddr + 11UL, 0U)
        SipAbi.WriteU8(cmdTblVaddr + 12UL, uint8(sectorCount & 0xFFUL))
        SipAbi.WriteU8(cmdTblVaddr + 13UL, uint8((sectorCount >> 8) & 0xFFUL))

        var rem = totalBytes
        var i uint64 = 0UL
        while i < prdtCount {
            let chunk = if rem > 4096UL {
                4096UL
            } else {
                rem
            }
            let pageIova = basePageIova + (i * 4096UL)
            let prdtEntry = cmdTblVaddr + 0x80UL + (i * 16UL)
            SipAbi.WriteU32(prdtEntry + 0x00UL, uint32(pageIova & 0xFFFFFFFFUL))
            SipAbi.WriteU32(prdtEntry + 0x04UL, uint32(pageIova >> 32))
            SipAbi.WriteU32(prdtEntry + 0x08UL, 0U)
            var dbc = uint32(chunk - 1UL)
            if i + 1UL == prdtCount {
                dbc = dbc | 0x80000000U
            }
            SipAbi.WriteU32(prdtEntry + 0x0CUL, dbc)
            rem = rem - chunk
            i = i + 1UL
        }

        SipAbi.WriteU32(portBase + 0x10UL, 0xFFFFFFFFU)
        SipAbi.WriteU32(abarVirt + 0x08UL, portBit)
        SipAbi.MemoryFence()
        SipAbi.WriteU32(portBase + 0x38UL, 1U)

        let totalDeadline = SipAbi.ReadTsc() + (tscHz * 2UL)
        let stepTicks = tscHz / 200UL
        while true {
            let pxIs = SipAbi.ReadU32(portBase + 0x10UL)
            let pxCi = SipAbi.ReadU32(portBase + 0x38UL)
            if pxIs != 0U {
                SipAbi.WriteU32(portBase + 0x10UL, pxIs)
                SipAbi.WriteU32(abarVirt + 0x08UL, portBit)
            }
            if (pxIs & 0x78000000U) != 0U {
                RecoverPortFatalError(abarVirt, portBase, portBit, tscHz)
                return false
            }
            if (pxCi & 1U) == 0U {
                let tfd = SipAbi.ReadU32(portBase + 0x20UL)
                return (tfd & 0x01U) == 0U
            }
            let now = SipAbi.ReadTsc()
            if now >= totalDeadline {
                return false
            }
            let remTicks = totalDeadline - now
            let waitDelta = if remTicks < stepTicks {
                remTicks
            } else {
                stepTicks
            }
            var waitIdx uint64 = 0UL
            let _ = SipAbi.WaitSetWait(0UL, hbaIrq, 1UL, SipAbi.WaitAny, waitDelta, out waitIdx)
        }
        return false
    }
}
