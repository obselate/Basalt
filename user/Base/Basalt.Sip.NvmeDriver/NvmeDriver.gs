package Basalt.Sip.NvmeDriver

import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Ring-3 G# PCIe NVMe driver SIP exercising MmioMapBar, IommuBindVmo, IrqBindEvent, MSI-X waits, and DMA containment.
public shared class NvmeDriverProgram {
    /// Default Ring-3 virtual base address of the coordination VMO when spawned with coordVaddr equal to zero.
    public const CoordBase uint64 = 0x0000008002000000UL

    /// Fixed Ring-3 virtual address where PCIe NVMe BAR0 is mapped uncacheable RW+NX.
    public const Bar0Base uint64 = 0x0000008002200000UL

    /// Fixed Ring-3 virtual address where the 16 KB Admin and I/O queue VMO is mapped.
    public const QueueVaddr uint64 = 0x0000008002400000UL

    /// Fixed Ring-3 virtual address where the 16 KB Identify and sector data VMO is mapped.
    public const DataVaddr uint64 = 0x0000008002500000UL

    /// Non-identity 4 GB I/O virtual base address bound for the 16 KB NVMe queue VMO.
    public const QueueIova uint64 = 0x0000000100000000UL

    /// Non-identity 8 GB I/O virtual base address bound for the 16 KB NVMe data VMO.
    public const DataIova uint64 = 0x0000000200000000UL

    /// Non-identity 12 GB I/O virtual base address used to verify derived-VMO DMA revocation.
    public const DerivedIova uint64 = 0x0000000300000000UL

    /// Byte size of the NVMe queue and data VMOs (four 4 KB pages each).
    public const BufferVmoBytes uint64 = 16384UL

    /// Byte size of the multi-queue NVMe queue and data VMOs used in continuous DMA Mode 4 (six 4 KB pages each).
    public const MultiQueueVmoBytes uint64 = 24576UL

    /// Execution mode running Identify, 8-sector Write and Read DMA, and derived-VMO revocation.
    public const ModeIdentifyAndRw uint64 = 1UL

    /// Execution mode issuing an intentional rogue DMA Read targeting an unbound physical canary address.
    public const ModeRogueDma uint64 = 2UL

    /// Execution mode run after supervisor respawn to verify persisted 8-sector readback integrity.
    public const ModeRespawnReadback uint64 = 3UL

    /// Execution mode running continuous 2-queue NVMe DMA until force-killed mid-DMA during chaos testing.
    public const ModeContinuousMultiQueueDma uint64 = 4UL

    /// Autonomous bootstrap sub-mode running the production multi-client zero-copy block-I/O service.
    public const ModeBlockService uint64 = 10UL

    /// Autonomous bootstrap sub-mode running the supervisor-backed persistent 64 MB RAM-disk block service.
    public const ModeRamDiskBlockService uint64 = 11UL

    /// Number of entries in each NVMe Submission and Completion Queue.
    private const QueueDepth uint32 = 16U

    /// Number of 512-byte sectors written and verified (8 sectors = 4096 bytes).
    private const SectorCount uint64 = 8UL

    /// Maximum poll iterations waiting for NVMe controller RDY transitions.
    private const ReadySpinLimit uint64 = 50000000UL

    /// Bounded TSC tick delta per WaitSetWait step while awaiting NVMe CQE MSI-X delivery.
    private const IrqWaitStepTicks uint64 = 50000000UL

    /// Expected 8-byte little-endian ASCII serial ("deadbeef") required before issuing raw test sector writes.
    private const QualificationDiskSerial uint64 = 0x6665656264616564UL

    /// Entry point invoked by SipStart with execution mode or Ring-3 bootstrap channel handle and optional coordination VMO address.
    /// @param mode Execution mode selector (1..4), or packed child bootstrap channel handle (> 0xFFFF) in autonomous mode.
    /// @param coordVaddr Virtual base address of the coordination VMO, or 0 to use CoordBase.
    @UnmanagedCallersOnly(EntryPoint: "SipMain")
    public func Main(mode uint64, coordVaddr uint64) void {
        if mode > 0xFFFFUL {
            RunAutonomousBootstrapMode(mode)
            return
        }
        let baseAddr = if coordVaddr != 0UL {
            coordVaddr
        } else {
            CoordBase
        }
        let devCap = SipAbi.ReadU64(baseAddr + 0x00UL)
        let doneEp = SipAbi.ReadU64(baseAddr + 0x08UL)
        let seed = SipAbi.ReadU64(baseAddr + 0x10UL)
        let rogueIova = SipAbi.ReadU64(baseAddr + 0x18UL)

        if mode == ModeContinuousMultiQueueDma {
            RunContinuousMultiQueueDma(baseAddr, devCap, doneEp, seed, rogueIova)
            return
        }

        RunStandardNvmeFlow(mode, baseAddr, devCap, doneEp, seed, rogueIova, false)
    }

    /// Executes autonomous Ring-3 NVMe bootstrap receiving its leased DeviceCap and coordination VMO over <paramref name="childBootEp"/>.
    /// @param childBootEp Packed bootstrap channel endpoint handle installed at slot 0 by Call 10 TaskCreate.
    private func RunAutonomousBootstrapMode(childBootEp uint64) void {
        var devCap uint64 = 0UL
        var coordVmo uint64 = 0UL
        if !RecvHandleBlocking(childBootEp, out devCap) || !RecvHandleBlocking(childBootEp, out coordVmo) {
            let _ = SipAbi.RingSignal(childBootEp)
            return
        }

        var mappedCoord uint64 = 0UL
        if SipAbi.VmoMap(0UL, coordVmo, CoordBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mappedCoord) != 0L {
            let _ = SipAbi.RingSignal(childBootEp)
            return
        }

        let subMode = SipAbi.ReadU64(CoordBase + 0x00UL)
        let seed = SipAbi.ReadU64(CoordBase + 0x08UL)
        let bar0Size = SipAbi.ReadU64(CoordBase + 0x10UL)
        let msixVectors = SipAbi.ReadU64(CoordBase + 0x18UL)
        if subMode == ModeRamDiskBlockService {
            NvmeBlockService.RunRamDisk(devCap, bar0Size, msixVectors, childBootEp, coordVmo, CoordBase)
            return
        }

        if subMode == ModeBlockService {
            if bar0Size < 0x2000UL || msixVectors < 1UL {
                let _ = SipAbi.VmoUnmap(0UL, coordVmo, CoordBase, 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(coordVmo, 1UL)
                let _ = SipAbi.RingSignal(childBootEp)
                return
            }
            NvmeBlockService.Run(devCap, msixVectors, childBootEp, coordVmo, CoordBase)
            return
        }

        if subMode == 20UL || subMode == 22UL || subMode == 23UL || subMode == 24UL {
            if subMode == 24UL {
                let cycleId = SipAbi.ReadU64(CoordBase + 0x28UL)
                RunContinuousMultiQueueDma(CoordBase, devCap, childBootEp, seed, cycleId)
                return
            }
            let rogueIova = SipAbi.ReadU64(CoordBase + 0x28UL)
            let checkMode = if subMode == 20UL {
                ModeIdentifyAndRw
            } else if subMode == 22UL {
                ModeRogueDma
            } else {
                ModeRespawnReadback
            }
            RunStandardNvmeFlow(checkMode, CoordBase, devCap, childBootEp, seed, rogueIova, false)
            return
        }

        if bar0Size < 0x4000UL || msixVectors < 2UL {
            let _ = SipAbi.VmoUnmap(0UL, coordVmo, CoordBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(coordVmo, 1UL)
            let _ = SipAbi.RingSignal(childBootEp)
            return
        }

        if SipAbi.CapRevoke(coordVmo, 1UL) != 0L {
            FailAndSignal(CoordBase, childBootEp, 0xDEAD0901UL)
            return
        }

        let effectiveMode = if subMode == 1UL {
            ModeIdentifyAndRw
        } else {
            ModeRespawnReadback
        }
        RunStandardNvmeFlow(effectiveMode, CoordBase, devCap, childBootEp, seed, 0UL, true)
        if SipAbi.ReadU64(CoordBase + 0x20UL) == 1UL && (subMode == 1UL || subMode == 2UL) {
            let _ = SipAbi.ReadU64(0x0000000000000FE0UL)
        }
    }

    /// Blocks on <paramref name="ep"/> until one capability handle is dequeued via Call 6 HandleTransferRecv.
    /// @param ep Receiver channel endpoint handle.
    /// @param outHandle Receives the dequeued packed 64-bit capability handle.
    /// @returns True when a non-zero capability handle was received.
    private func RecvHandleBlocking(ep uint64, out outHandle uint64) bool {
        outHandle = 0UL
        var st = SipAbi.HandleTransferRecv(ep, out outHandle)
        while st == -9L {
            var waitIdx uint64 = 0UL
            if SipAbi.WaitSetWait(0UL, ep, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx) != 0L {
                return false
            }
            st = SipAbi.HandleTransferRecv(ep, out outHandle)
        }
        return st == 0L && outHandle != 0UL
    }

    /// Runs the standard NVMe Admin+I/O bring-up, sector write/readback, and selective DMA verification flow.
    /// @param mode Execution mode selector (1 identify+rw, 2 rogue DMA, 3 post-respawn readback).
    /// @param baseAddr Mapped coordination VMO virtual base address.
    /// @param devCap Exclusive or leased NVMe DeviceCap capability handle.
    /// @param doneEp Completion channel endpoint handle, or 0.
    /// @param seed Deterministic run seed.
    /// @param rogueIova Unbound physical canary IOVA for ModeRogueDma.
    /// @param autonomousMode True when launched by the autonomous Ring-3 supervisor.
    private func RunStandardNvmeFlow(
        mode uint64,
        baseAddr uint64,
        devCap uint64,
        doneEp uint64,
        seed uint64,
        rogueIova uint64,
        autonomousMode bool
    ) void {
        var barVirt uint64 = 0UL
        if SipAbi.MmioMapBar(devCap, 0UL, Bar0Base, out barVirt) != 0L {
            FailAndSignal(baseAddr, doneEp, 0xDEAD0001UL)
            return
        }

        let ccCur = SipAbi.ReadU32(barVirt + 0x14UL)
        if (ccCur & 1U) != 0U {
            SipAbi.WriteU32(barVirt + 0x14UL, ccCur & 0xFFFFFFFEU)
            if !WaitControllerReady(barVirt, false) {
                FailAndSignal(baseAddr, doneEp, 0xDEAD0002UL)
                return
            }
        }

        var queueVmo uint64 = 0UL
        var dataVmo uint64 = 0UL
        var mappedQueue uint64 = 0UL
        var mappedData uint64 = 0UL
        if SipAbi.VmoCreate(BufferVmoBytes, out queueVmo) != 0L || SipAbi.VmoCreate(BufferVmoBytes, out dataVmo) != 0L {
            FailAndSignal(baseAddr, doneEp, 0xDEAD0003UL)
            return
        }
        if SipAbi.VmoMap(0UL, queueVmo, QueueVaddr, 0UL, BufferVmoBytes, SipAbi.ProtReadWrite, out mappedQueue) != 0L ||
            SipAbi.VmoMap(0UL, dataVmo, DataVaddr, 0UL, BufferVmoBytes, SipAbi.ProtReadWrite, out mappedData) != 0L {
            FailAndSignal(baseAddr, doneEp, 0xDEAD0004UL)
            return
        }
        if SipAbi.IommuBindVmo(devCap, queueVmo, QueueIova, SipAbi.DmaReadWrite) != 0L || SipAbi.IommuBindVmo(
            devCap,
            dataVmo,
            DataIova,
            SipAbi.DmaReadWrite
        ) != 0L {
            FailAndSignal(baseAddr, doneEp, 0xDEAD0005UL)
            return
        }

        var adminIrq uint64 = 0UL
        var ioIrq uint64 = 0UL
        if SipAbi.IrqBindEvent(devCap, 0UL, out adminIrq) != 0L || SipAbi.IrqBindEvent(devCap, 1UL, out ioIrq) != 0L {
            FailAndSignal(baseAddr, doneEp, 0xDEAD0006UL)
            return
        }

        let capReg = SipAbi.ReadU64(barVirt + 0x00UL)
        let dstrd = int32((capReg >> 32) & 0xFUL)
        let dstrdBytes = 4UL << dstrd

        SipAbi.WriteU32(barVirt + 0x24UL, 0x000F000FU)
        SipAbi.WriteU32(barVirt + 0x28UL, uint32(QueueIova & 0xFFFFFFFFUL))
        SipAbi.WriteU32(barVirt + 0x2CUL, uint32(QueueIova >> 32))
        let acqIova = QueueIova + 0x1000UL
        SipAbi.WriteU32(barVirt + 0x30UL, uint32(acqIova & 0xFFFFFFFFUL))
        SipAbi.WriteU32(barVirt + 0x34UL, uint32(acqIova >> 32))
        SipAbi.MemoryFence()

        SipAbi.WriteU32(barVirt + 0x14UL, 0x00460001U)
        if !WaitControllerReady(barVirt, true) {
            FailAndSignal(baseAddr, doneEp, 0xDEAD0007UL)
            return
        }

        var adminSqTail uint32 = 0U
        var adminCqHead uint32 = 0U
        var adminPhase uint32 = 1U
        var adminIrqCount uint64 = 0UL
        var nextCid uint32 = 1U

        if !SubmitAndAwait(
            barVirt,
            dstrdBytes,
            0UL,
            QueueVaddr + 0x0000UL,
            QueueVaddr + 0x1000UL,
            adminIrq,
            0x06U,
            nextCid,
            0U,
            DataIova,
            1U,
            0U,
            0U,
            ref adminSqTail,
            ref adminCqHead,
            ref adminPhase,
            ref adminIrqCount
        ) {
            FailAndSignal(baseAddr, doneEp, 0xDEAD0410UL)
            return
        }
        nextCid = nextCid + 1U
        if SipAbi.ReadU64(DataVaddr + 0x04UL) != QualificationDiskSerial {
            FailAndSignal(baseAddr, doneEp, 0xDEAD0411UL)
            return
        }

        if !SubmitAndAwait(
            barVirt,
            dstrdBytes,
            0UL,
            QueueVaddr + 0x0000UL,
            QueueVaddr + 0x1000UL,
            adminIrq,
            0x06U,
            nextCid,
            0U,
            DataIova,
            1U,
            0U,
            0U,
            ref adminSqTail,
            ref adminCqHead,
            ref adminPhase,
            ref adminIrqCount
        ) {
            FailAndSignal(baseAddr, doneEp, 0xDEAD0008UL)
            return
        }
        nextCid = nextCid + 1U

        let serial0 = SipAbi.ReadU64(DataVaddr + 0x04UL)
        SipAbi.WriteU64(baseAddr + 0x28UL, serial0)

        if !SubmitAndAwait(
            barVirt,
            dstrdBytes,
            0UL,
            QueueVaddr + 0x0000UL,
            QueueVaddr + 0x1000UL,
            adminIrq,
            0x06U,
            nextCid,
            1U,
            DataIova,
            0U,
            0U,
            0U,
            ref adminSqTail,
            ref adminCqHead,
            ref adminPhase,
            ref adminIrqCount
        ) {
            FailAndSignal(baseAddr, doneEp, 0xDEAD0009UL)
            return
        }
        nextCid = nextCid + 1U

        let nsBlocks = SipAbi.ReadU64(DataVaddr + 0x00UL)
        SipAbi.WriteU64(baseAddr + 0x30UL, nsBlocks)

        let ioCqIova = QueueIova + 0x3000UL
        if !SubmitAndAwait(
            barVirt,
            dstrdBytes,
            0UL,
            QueueVaddr + 0x0000UL,
            QueueVaddr + 0x1000UL,
            adminIrq,
            0x05U,
            nextCid,
            0U,
            ioCqIova,
            0x000F0001U,
            0x00010003U,
            0U,
            ref adminSqTail,
            ref adminCqHead,
            ref adminPhase,
            ref adminIrqCount
        ) {
            FailAndSignal(baseAddr, doneEp, 0xDEAD000AUL)
            return
        }
        nextCid = nextCid + 1U

        let ioSqIova = QueueIova + 0x2000UL
        if !SubmitAndAwait(
            barVirt,
            dstrdBytes,
            0UL,
            QueueVaddr + 0x0000UL,
            QueueVaddr + 0x1000UL,
            adminIrq,
            0x01U,
            nextCid,
            0U,
            ioSqIova,
            0x000F0001U,
            0x00010001U,
            0U,
            ref adminSqTail,
            ref adminCqHead,
            ref adminPhase,
            ref adminIrqCount
        ) {
            FailAndSignal(baseAddr, doneEp, 0xDEAD000BUL)
            return
        }
        nextCid = nextCid + 1U

        var ioSqTail uint32 = 0U
        var ioCqHead uint32 = 0U
        var ioPhase uint32 = 1U
        var ioIrqCount uint64 = 0UL

        if mode == ModeRogueDma {
            WriteSqe(QueueVaddr + 0x2000UL, ioSqTail, 0x02U, nextCid, 1U, rogueIova, 0U, 0U, 7U)
            ioSqTail = (ioSqTail + 1U) & (QueueDepth - 1U)
            SipAbi.MemoryFence()
            SipAbi.WriteU32(barVirt + 0x1000UL + (2UL * dstrdBytes), ioSqTail)
            SipAbi.MemoryFence()
            var waitIdx uint64 = 0UL
            SipAbi.WaitSetWait(0UL, ioIrq, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx)
            FailAndSignal(baseAddr, doneEp, 0xDEAD00EEUL)
            return
        }

        if mode == ModeIdentifyAndRw {
            if serial0 != QualificationDiskSerial {
                FailAndSignal(baseAddr, doneEp, 0xDEAD000FUL)
                return
            }
            FillPattern(DataVaddr + 0x1000UL, seed)
            if !SubmitAndAwait(
                barVirt,
                dstrdBytes,
                1UL,
                QueueVaddr + 0x2000UL,
                QueueVaddr + 0x3000UL,
                ioIrq,
                0x01U,
                nextCid,
                1U,
                DataIova + 0x1000UL,
                0U,
                0U,
                7U,
                ref ioSqTail,
                ref ioCqHead,
                ref ioPhase,
                ref ioIrqCount
            ) {
                FailAndSignal(baseAddr, doneEp, 0xDEAD000CUL)
                return
            }
            nextCid = nextCid + 1U
        }

        ZeroPage(DataVaddr + 0x2000UL)
        if !SubmitAndAwait(
            barVirt,
            dstrdBytes,
            1UL,
            QueueVaddr + 0x2000UL,
            QueueVaddr + 0x3000UL,
            ioIrq,
            0x02U,
            nextCid,
            1U,
            DataIova + 0x2000UL,
            0U,
            0U,
            7U,
            ref ioSqTail,
            ref ioCqHead,
            ref ioPhase,
            ref ioIrqCount
        ) {
            FailAndSignal(baseAddr, doneEp, 0xDEAD000DUL)
            return
        }

        if !VerifyPattern(DataVaddr + 0x2000UL, seed) {
            FailAndSignal(baseAddr, doneEp, 0xDEAD000EUL)
            return
        }

        if autonomousMode {
            if !VerifySelectiveIovaRecycle(devCap) {
                FailAndSignal(baseAddr, doneEp, 0xDEAD0010UL)
                return
            }
            SipAbi.WriteU64(baseAddr + 0x50UL, 1UL)
        } else if mode == ModeIdentifyAndRw {
            if !VerifyDerivedDmaRevoke(devCap) {
                FailAndSignal(baseAddr, doneEp, 0xDEAD000FUL)
                return
            }
            SipAbi.WriteU64(baseAddr + 0x50UL, 1UL)
        }

        SipAbi.WriteU64(baseAddr + 0x38UL, SectorCount)
        SipAbi.WriteU64(baseAddr + 0x40UL, adminIrqCount)
        SipAbi.WriteU64(baseAddr + 0x48UL, ioIrqCount)
        SipAbi.WriteU64(baseAddr + 0x20UL, 1UL)
        SipAbi.MemoryFence()

        if doneEp != 0UL {
            SipAbi.RingSignal(doneEp)
        }

        if !autonomousMode && mode == ModeIdentifyAndRw && doneEp != 0UL {
            var releaseIdx uint64 = 0UL
            SipAbi.WaitSetWait(0UL, doneEp, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out releaseIdx)
        }
    }

    /// Brings up Admin plus two hardware I/O queues (QID 1 and QID 2), verifies multi-queue DMA, and saturates both queues until force-killed.
    /// @param baseAddr Coordination VMO virtual base address.
    /// @param devCap Exclusive NVMe DeviceCap capability handle.
    /// @param doneEp Optional completion channel endpoint handle.
    /// @param seed Deterministic run seed.
    /// @param cycleId One-based chaos restart cycle identifier.
    private func RunContinuousMultiQueueDma(
        baseAddr uint64,
        devCap uint64,
        doneEp uint64,
        seed uint64,
        cycleId uint64
    ) void {
        var barVirt uint64 = 0UL
        if SipAbi.MmioMapBar(devCap, 0UL, Bar0Base, out barVirt) != 0L {
            FailAndSignal(baseAddr, doneEp, 0xDEAD0401UL)
            return
        }

        let ccCur = SipAbi.ReadU32(barVirt + 0x14UL)
        if (ccCur & 1U) != 0U {
            SipAbi.WriteU32(barVirt + 0x14UL, ccCur & 0xFFFFFFFEU)
            if !WaitControllerReady(barVirt, false) {
                FailAndSignal(baseAddr, doneEp, 0xDEAD0402UL)
                return
            }
        }

        var queueVmo uint64 = 0UL
        var dataVmo uint64 = 0UL
        var mappedQueue uint64 = 0UL
        var mappedData uint64 = 0UL
        if SipAbi.VmoCreate(MultiQueueVmoBytes, out queueVmo) != 0L || SipAbi.VmoCreate(
            MultiQueueVmoBytes,
            out dataVmo
        ) != 0L {
            FailAndSignal(baseAddr, doneEp, 0xDEAD0403UL)
            return
        }
        if SipAbi.VmoMap(
            0UL,
            queueVmo,
            QueueVaddr,
            0UL,
            MultiQueueVmoBytes,
            SipAbi.ProtReadWrite,
            out mappedQueue
        ) != 0L ||
            SipAbi.VmoMap(
            0UL,
            dataVmo,
            DataVaddr,
            0UL,
            MultiQueueVmoBytes,
            SipAbi.ProtReadWrite,
            out mappedData
        ) != 0L {
            FailAndSignal(baseAddr, doneEp, 0xDEAD0404UL)
            return
        }
        if SipAbi.IommuBindVmo(devCap, queueVmo, QueueIova, SipAbi.DmaReadWrite) != 0L || SipAbi.IommuBindVmo(
            devCap,
            dataVmo,
            DataIova,
            SipAbi.DmaReadWrite
        ) != 0L {
            FailAndSignal(baseAddr, doneEp, 0xDEAD0405UL)
            return
        }

        var adminIrq uint64 = 0UL
        var ioIrq1 uint64 = 0UL
        var ioIrq2 uint64 = 0UL
        if SipAbi.IrqBindEvent(devCap, 0UL, out adminIrq) != 0L || SipAbi.IrqBindEvent(devCap, 1UL, out ioIrq1) != 0L ||
            SipAbi.IrqBindEvent(devCap, 2UL, out ioIrq2) != 0L {
            FailAndSignal(baseAddr, doneEp, 0xDEAD0406UL)
            return
        }

        let capReg = SipAbi.ReadU64(barVirt + 0x00UL)
        let dstrd = int32((capReg >> 32) & 0xFUL)
        let dstrdBytes = 4UL << dstrd

        SipAbi.WriteU32(barVirt + 0x24UL, 0x000F000FU)
        SipAbi.WriteU32(barVirt + 0x28UL, uint32(QueueIova & 0xFFFFFFFFUL))
        SipAbi.WriteU32(barVirt + 0x2CUL, uint32(QueueIova >> 32))
        let acqIova = QueueIova + 0x1000UL
        SipAbi.WriteU32(barVirt + 0x30UL, uint32(acqIova & 0xFFFFFFFFUL))
        SipAbi.WriteU32(barVirt + 0x34UL, uint32(acqIova >> 32))
        SipAbi.MemoryFence()

        SipAbi.WriteU32(barVirt + 0x14UL, 0x00460001U)
        if !WaitControllerReady(barVirt, true) {
            FailAndSignal(baseAddr, doneEp, 0xDEAD0407UL)
            return
        }

        var adminSqTail uint32 = 0U
        var adminCqHead uint32 = 0U
        var adminPhase uint32 = 1U
        var adminIrqCount uint64 = 0UL
        var nextCid uint32 = 1U

        if !SubmitAndAwait(
            barVirt,
            dstrdBytes,
            0UL,
            QueueVaddr + 0x0000UL,
            QueueVaddr + 0x1000UL,
            adminIrq,
            0x06U,
            nextCid,
            0U,
            DataIova,
            1U,
            0U,
            0U,
            ref adminSqTail,
            ref adminCqHead,
            ref adminPhase,
            ref adminIrqCount
        ) {
            FailAndSignal(baseAddr, doneEp, 0xDEAD0410UL)
            return
        }
        nextCid = nextCid + 1U
        if SipAbi.ReadU64(DataVaddr + 0x04UL) != QualificationDiskSerial {
            FailAndSignal(baseAddr, doneEp, 0xDEAD0411UL)
            return
        }

        if !SubmitAndAwait(
            barVirt,
            dstrdBytes,
            0UL,
            QueueVaddr + 0x0000UL,
            QueueVaddr + 0x1000UL,
            adminIrq,
            0x05U,
            nextCid,
            0U,
            QueueIova + 0x3000UL,
            0x000F0001U,
            0x00010003U,
            0U,
            ref adminSqTail,
            ref adminCqHead,
            ref adminPhase,
            ref adminIrqCount
        ) {
            FailAndSignal(baseAddr, doneEp, 0xDEAD0408UL)
            return
        }
        nextCid = nextCid + 1U

        if !SubmitAndAwait(
            barVirt,
            dstrdBytes,
            0UL,
            QueueVaddr + 0x0000UL,
            QueueVaddr + 0x1000UL,
            adminIrq,
            0x01U,
            nextCid,
            0U,
            QueueIova + 0x2000UL,
            0x000F0001U,
            0x00010001U,
            0U,
            ref adminSqTail,
            ref adminCqHead,
            ref adminPhase,
            ref adminIrqCount
        ) {
            FailAndSignal(baseAddr, doneEp, 0xDEAD0409UL)
            return
        }
        nextCid = nextCid + 1U

        if !SubmitAndAwait(
            barVirt,
            dstrdBytes,
            0UL,
            QueueVaddr + 0x0000UL,
            QueueVaddr + 0x1000UL,
            adminIrq,
            0x05U,
            nextCid,
            0U,
            QueueIova + 0x5000UL,
            0x000F0002U,
            0x00020003U,
            0U,
            ref adminSqTail,
            ref adminCqHead,
            ref adminPhase,
            ref adminIrqCount
        ) {
            FailAndSignal(baseAddr, doneEp, 0xDEAD040AUL)
            return
        }
        nextCid = nextCid + 1U

        if !SubmitAndAwait(
            barVirt,
            dstrdBytes,
            0UL,
            QueueVaddr + 0x0000UL,
            QueueVaddr + 0x1000UL,
            adminIrq,
            0x01U,
            nextCid,
            0U,
            QueueIova + 0x4000UL,
            0x000F0002U,
            0x00020001U,
            0U,
            ref adminSqTail,
            ref adminCqHead,
            ref adminPhase,
            ref adminIrqCount
        ) {
            FailAndSignal(baseAddr, doneEp, 0xDEAD040BUL)
            return
        }
        nextCid = nextCid + 1U

        var io1SqTail uint32 = 0U
        var io1CqHead uint32 = 0U
        var io1Phase uint32 = 1U
        var io1Irqs uint64 = 0UL

        var io2SqTail uint32 = 0U
        var io2CqHead uint32 = 0U
        var io2Phase uint32 = 1U
        var io2Irqs uint64 = 0UL

        let seedQ1 = seed ^ (cycleId * 0x9E3779B97F4A7C15UL)
        let seedQ2 = seed ^ ((cycleId + 0x10000UL) * 0x517CC1B727220A95UL)
        FillPattern(DataVaddr + 0x0000UL, seedQ1)
        FillPattern(DataVaddr + 0x2000UL, seedQ2)

        if (cycleId & 63UL) == 1UL {
            if !SubmitAndAwait(
                barVirt,
                dstrdBytes,
                1UL,
                QueueVaddr + 0x2000UL,
                QueueVaddr + 0x3000UL,
                ioIrq1,
                0x01U,
                nextCid,
                1U,
                DataIova + 0x0000UL,
                16U,
                0U,
                7U,
                ref io1SqTail,
                ref io1CqHead,
                ref io1Phase,
                ref io1Irqs
            ) {
                FailAndSignal(baseAddr, doneEp, 0xDEAD040CUL)
                return
            }
            nextCid = nextCid + 1U

            if !SubmitAndAwait(
                barVirt,
                dstrdBytes,
                2UL,
                QueueVaddr + 0x4000UL,
                QueueVaddr + 0x5000UL,
                ioIrq2,
                0x01U,
                nextCid,
                1U,
                DataIova + 0x2000UL,
                24U,
                0U,
                7U,
                ref io2SqTail,
                ref io2CqHead,
                ref io2Phase,
                ref io2Irqs
            ) {
                FailAndSignal(baseAddr, doneEp, 0xDEAD040DUL)
                return
            }
            nextCid = nextCid + 1U

            ZeroPage(DataVaddr + 0x1000UL)
            ZeroPage(DataVaddr + 0x3000UL)
            if !SubmitAndAwait(
                barVirt,
                dstrdBytes,
                1UL,
                QueueVaddr + 0x2000UL,
                QueueVaddr + 0x3000UL,
                ioIrq1,
                0x02U,
                nextCid,
                1U,
                DataIova + 0x1000UL,
                16U,
                0U,
                7U,
                ref io1SqTail,
                ref io1CqHead,
                ref io1Phase,
                ref io1Irqs
            ) ||
                !VerifyPattern(DataVaddr + 0x1000UL, seedQ1) {
                FailAndSignal(baseAddr, doneEp, 0xDEAD040EUL)
                return
            }
            nextCid = nextCid + 1U

            if !SubmitAndAwait(
                barVirt,
                dstrdBytes,
                2UL,
                QueueVaddr + 0x4000UL,
                QueueVaddr + 0x5000UL,
                ioIrq2,
                0x02U,
                nextCid,
                1U,
                DataIova + 0x3000UL,
                24U,
                0U,
                7U,
                ref io2SqTail,
                ref io2CqHead,
                ref io2Phase,
                ref io2Irqs
            ) ||
                !VerifyPattern(DataVaddr + 0x3000UL, seedQ2) {
                FailAndSignal(baseAddr, doneEp, 0xDEAD040FUL)
                return
            }
            nextCid = nextCid + 1U
        }

        let sq1Db = barVirt + 0x1000UL + (2UL * dstrdBytes)
        let cq1Db = barVirt + 0x1000UL + (3UL * dstrdBytes)
        let sq2Db = barVirt + 0x1000UL + (4UL * dstrdBytes)
        let cq2Db = barVirt + 0x1000UL + (5UL * dstrdBytes)

        var signaled uint64 = 0UL
        var pollSpins uint64 = 0UL
        var inFlight1 uint32 = 0U
        var inFlight2 uint32 = 0U
        while true {
            while inFlight1 < 4U {
                let op1 = if (nextCid & 1U) == 0U {
                    0x01U
                } else {
                    0x02U
                }
                let prp1 = if op1 == 0x01U {
                    DataIova + 0x0000UL
                } else {
                    DataIova + 0x1000UL
                }
                WriteSqe(QueueVaddr + 0x2000UL, io1SqTail, op1, nextCid, 1U, prp1, 16U, 0U, 7U)
                io1SqTail = (io1SqTail + 1U) & (QueueDepth - 1U)
                nextCid = nextCid + 1U
                inFlight1 = inFlight1 + 1U
            }
            while inFlight2 < 4U {
                let op2 = if (nextCid & 1U) == 0U {
                    0x01U
                } else {
                    0x02U
                }
                let prp2 = if op2 == 0x01U {
                    DataIova + 0x2000UL
                } else {
                    DataIova + 0x3000UL
                }
                WriteSqe(QueueVaddr + 0x4000UL, io2SqTail, op2, nextCid, 1U, prp2, 24U, 0U, 7U)
                io2SqTail = (io2SqTail + 1U) & (QueueDepth - 1U)
                nextCid = nextCid + 1U
                inFlight2 = inFlight2 + 1U
            }
            SipAbi.MemoryFence()
            SipAbi.WriteU32(sq1Db, io1SqTail)
            SipAbi.WriteU32(sq2Db, io2SqTail)

            if signaled == 0UL {
                signaled = 1UL
                SipAbi.WriteU64(baseAddr + 0x58UL, cycleId)
                SipAbi.WriteU64(baseAddr + 0x20UL, 1UL)
                SipAbi.MemoryFence()
                if doneEp != 0UL {
                    let _ = SipAbi.RingSignal(doneEp)
                }
            }

            let cqe1 = QueueVaddr + 0x3000UL + (uint64(io1CqHead) * 16UL)
            if ((SipAbi.ReadU32(cqe1 + 0x0CUL) >> 16) & 1U) == io1Phase {
                let nh1 = io1CqHead + 1U
                if nh1 >= QueueDepth {
                    io1CqHead = 0U
                    io1Phase = io1Phase ^ 1U
                } else {
                    io1CqHead = nh1
                }
                if inFlight1 > 0U {
                    inFlight1 = inFlight1 - 1U
                }
                SipAbi.WriteU32(cq1Db, io1CqHead)
            }

            let cqe2 = QueueVaddr + 0x5000UL + (uint64(io2CqHead) * 16UL)
            if ((SipAbi.ReadU32(cqe2 + 0x0CUL) >> 16) & 1U) == io2Phase {
                let nh2 = io2CqHead + 1U
                if nh2 >= QueueDepth {
                    io2CqHead = 0U
                    io2Phase = io2Phase ^ 1U
                } else {
                    io2CqHead = nh2
                }
                if inFlight2 > 0U {
                    inFlight2 = inFlight2 - 1U
                }
                SipAbi.WriteU32(cq2Db, io2CqHead)
            }
            pollSpins = pollSpins + 1UL
            if signaled != 0UL && (pollSpins & 63UL) == 63UL {
                let _ = SipAbi.ThreadYield()
            } else {
                SipAbi.SpinPause()
            }
        }
    }

    /// Writes one 64-byte NVMe Submission Queue Entry into <paramref name="sqVaddr"/> at slot <paramref name="slot"/>.
    /// @param sqVaddr Virtual base address of the Submission Queue page.
    /// @param slot Zero-based queue entry index (0 to 15).
    /// @param opcode NVMe command opcode byte.
    /// @param cid Command identifier written into DW0 upper 16 bits.
    /// @param nsid Target NVMe namespace identifier (0 for Admin).
    /// @param prp1 4 KB-aligned IOVA for PRP1.
    /// @param dw10 Command-specific dword 10.
    /// @param dw11 Command-specific dword 11.
    /// @param dw12 Command-specific dword 12.
    public func WriteSqe(
        sqVaddr uint64,
        slot uint32,
        opcode uint32,
        cid uint32,
        nsid uint32,
        prp1 uint64,
        dw10 uint32,
        dw11 uint32,
        dw12 uint32
    ) void {
        let entry = sqVaddr + (uint64(slot) * 64UL)
        var off uint64 = 0UL
        while off < 64UL {
            SipAbi.WriteU64(entry + off, 0UL)
            off = off + 8UL
        }
        SipAbi.WriteU32(entry + 0x00UL, (opcode & 0xFFU) | ((cid & 0xFFFFU) << 16))
        SipAbi.WriteU32(entry + 0x04UL, nsid)
        SipAbi.WriteU64(entry + 0x18UL, prp1)
        SipAbi.WriteU32(entry + 0x28UL, dw10)
        SipAbi.WriteU32(entry + 0x2CUL, dw11)
        SipAbi.WriteU32(entry + 0x30UL, dw12)
    }

    /// Writes one 64-byte NVMe Submission Queue Entry with both PRP1 and PRP2/PRP-list IOVA fields into <paramref name="sqVaddr"/>.
    /// @param sqVaddr Virtual base address of the Submission Queue page.
    /// @param slot Zero-based queue entry index (0 to 15).
    /// @param opcode NVMe command opcode byte.
    /// @param cid Command identifier written into DW0 upper 16 bits.
    /// @param nsid Target NVMe namespace identifier.
    /// @param prp1 4 KB-aligned IOVA for PRP1.
    /// @param prp2 4 KB-aligned IOVA for second page or PRP list page, or 0 for single-page transfers.
    /// @param dw10 Command-specific dword 10.
    /// @param dw11 Command-specific dword 11.
    /// @param dw12 Command-specific dword 12.
    public func WriteSqePrp(
        sqVaddr uint64,
        slot uint32,
        opcode uint32,
        cid uint32,
        nsid uint32,
        prp1 uint64,
        prp2 uint64,
        dw10 uint32,
        dw11 uint32,
        dw12 uint32
    ) void {
        let entry = sqVaddr + (uint64(slot) * 64UL)
        SipAbi.MemZero(entry, 64UL)
        SipAbi.WriteU32(entry + 0x00UL, (opcode & 0xFFU) | ((cid & 0xFFFFU) << 16))
        SipAbi.WriteU32(entry + 0x04UL, nsid)
        SipAbi.WriteU64(entry + 0x18UL, prp1)
        SipAbi.WriteU64(entry + 0x20UL, prp2)
        SipAbi.WriteU32(entry + 0x28UL, dw10)
        SipAbi.WriteU32(entry + 0x2CUL, dw11)
        SipAbi.WriteU32(entry + 0x30UL, dw12)
    }

    /// Submits one multi-page PRP-list NVMe command, rings the SQ tail doorbell, awaits its MSI-X IrqEvent via WaitSetWait, and checks CQE status.
    /// @param barVirt Mapped BAR0 Ring-3 virtual base address.
    /// @param dstrdBytes NVMe doorbell stride in bytes.
    /// @param qid Queue identifier (0 for Admin, 1 for I/O).
    /// @param sqVaddr Virtual base address of the Submission Queue page.
    /// @param cqVaddr Virtual base address of the Completion Queue page.
    /// @param irqHandle Bound IrqEvent capability handle for this queue's MSI-X vector.
    /// @param opcode NVMe command opcode byte.
    /// @param cid Unique 16-bit command identifier.
    /// @param nsid Target NVMe namespace identifier.
    /// @param prp1 4 KB-aligned IOVA for PRP1.
    /// @param prp2 4 KB-aligned IOVA for second page or PRP list page, or 0.
    /// @param dw10 Command-specific dword 10.
    /// @param dw11 Command-specific dword 11.
    /// @param dw12 Command-specific dword 12.
    /// @param sqTail Running Submission Queue tail index updated on submission.
    /// @param cqHead Running Completion Queue head index updated on completion.
    /// @param phase Expected Completion Queue phase bit flipped on wrap.
    /// @param irqWakeups Running count of WaitSetWait interrupt wakeups observed.
    /// @returns True when the CQE completes with zero NVMe status code.
    public func SubmitAndAwaitPrp(
        barVirt uint64,
        dstrdBytes uint64,
        qid uint64,
        sqVaddr uint64,
        cqVaddr uint64,
        irqHandle uint64,
        opcode uint32,
        cid uint32,
        nsid uint32,
        prp1 uint64,
        prp2 uint64,
        dw10 uint32,
        dw11 uint32,
        dw12 uint32,
        ref sqTail uint32,
        ref cqHead uint32,
        ref phase uint32,
        ref irqWakeups uint64
    ) bool {
        WriteSqePrp(sqVaddr, sqTail, opcode, cid, nsid, prp1, prp2, dw10, dw11, dw12)
        sqTail = (sqTail + 1U) & (QueueDepth - 1U)
        SipAbi.MemoryFence()
        let sqDoorbell = barVirt + 0x1000UL + ((2UL * qid) * dstrdBytes)
        SipAbi.WriteU32(sqDoorbell, sqTail)

        let cqeAddr = cqVaddr + (uint64(cqHead) * 16UL)
        var dw3 uint32 = 0U
        var fastPoll uint64 = 0UL
        while fastPoll < 64UL {
            SipAbi.MemoryFence()
            dw3 = SipAbi.ReadU32(cqeAddr + 0x0CUL)
            if ((dw3 >> 16) & 1U) == phase {
                break
            }
            SipAbi.SpinPause()
            fastPoll = fastPoll + 1UL
        }

        var spins uint64 = 0UL
        while ((dw3 >> 16) & 1U) != phase && spins < 128UL {
            var waitIdx uint64 = 0UL
            let wst = SipAbi.WaitSetWait(0UL, irqHandle, 1UL, SipAbi.WaitAny, IrqWaitStepTicks, out waitIdx)
            if wst == 0L {
                irqWakeups = irqWakeups + 1UL
            } else if wst != -9L {
                return false
            }
            SipAbi.MemoryFence()
            dw3 = SipAbi.ReadU32(cqeAddr + 0x0CUL)
            spins = spins + 1UL
        }

        if ((dw3 >> 16) & 1U) != phase {
            return false
        }
        let statusField = (dw3 >> 17) & 0x7FFFU
        let nextHead = cqHead + 1U
        if nextHead >= QueueDepth {
            cqHead = 0U
            phase = phase ^ 1U
        } else {
            cqHead = nextHead
        }
        let cqDoorbell = barVirt + 0x1000UL + (((2UL * qid) + 1UL) * dstrdBytes)
        SipAbi.WriteU32(cqDoorbell, cqHead)
        return statusField == 0U
    }

    /// Submits one NVMe command, rings the SQ tail doorbell, awaits its MSI-X IrqEvent via WaitSetWait, and checks CQE status.
    /// @param barVirt Mapped BAR0 Ring-3 virtual base address.
    /// @param dstrdBytes NVMe doorbell stride in bytes.
    /// @param qid Queue identifier (0 for Admin, 1 for I/O).
    /// @param sqVaddr Virtual base address of the Submission Queue page.
    /// @param cqVaddr Virtual base address of the Completion Queue page.
    /// @param irqHandle Bound IrqEvent capability handle for this queue's MSI-X vector.
    /// @param opcode NVMe command opcode byte.
    /// @param cid Unique 16-bit command identifier.
    /// @param nsid Target NVMe namespace identifier.
    /// @param prp1 4 KB-aligned IOVA for PRP1.
    /// @param dw10 Command-specific dword 10.
    /// @param dw11 Command-specific dword 11.
    /// @param dw12 Command-specific dword 12.
    /// @param sqTail Running Submission Queue tail index updated on submission.
    /// @param cqHead Running Completion Queue head index updated on completion.
    /// @param phase Expected Completion Queue phase bit flipped on wrap.
    /// @param irqWakeups Running count of WaitSetWait interrupt wakeups observed.
    /// @returns True when the CQE completes with zero NVMe status code.
    public func SubmitAndAwait(
        barVirt uint64,
        dstrdBytes uint64,
        qid uint64,
        sqVaddr uint64,
        cqVaddr uint64,
        irqHandle uint64,
        opcode uint32,
        cid uint32,
        nsid uint32,
        prp1 uint64,
        dw10 uint32,
        dw11 uint32,
        dw12 uint32,
        ref sqTail uint32,
        ref cqHead uint32,
        ref phase uint32,
        ref irqWakeups uint64
    ) bool {
        WriteSqe(sqVaddr, sqTail, opcode, cid, nsid, prp1, dw10, dw11, dw12)
        sqTail = (sqTail + 1U) & (QueueDepth - 1U)
        SipAbi.MemoryFence()
        let sqDoorbell = barVirt + 0x1000UL + ((2UL * qid) * dstrdBytes)
        SipAbi.WriteU32(sqDoorbell, sqTail)

        let cqeAddr = cqVaddr + (uint64(cqHead) * 16UL)
        var dw3 uint32 = 0U
        var spins uint64 = 0UL
        while spins < 128UL {
            SipAbi.MemoryFence()
            dw3 = SipAbi.ReadU32(cqeAddr + 0x0CUL)
            if ((dw3 >> 16) & 1U) == phase {
                break
            }
            var waitIdx uint64 = 0UL
            let wst = SipAbi.WaitSetWait(0UL, irqHandle, 1UL, SipAbi.WaitAny, IrqWaitStepTicks, out waitIdx)
            if wst == 0L {
                irqWakeups = irqWakeups + 1UL
            } else if wst != -9L {
                return false
            }
            spins = spins + 1UL
        }

        if ((dw3 >> 16) & 1U) != phase {
            return false
        }
        let statusField = (dw3 >> 17) & 0x7FFFU
        let nextHead = cqHead + 1U
        if nextHead >= QueueDepth {
            cqHead = 0U
            phase = phase ^ 1U
        } else {
            cqHead = nextHead
        }
        let cqDoorbell = barVirt + 0x1000UL + (((2UL * qid) + 1UL) * dstrdBytes)
        SipAbi.WriteU32(cqDoorbell, cqHead)
        return statusField == 0U
    }

    /// Polls NVMe CSTS.RDY until it matches <paramref name="expectReady"/> or times out.
    /// @param barVirt Mapped BAR0 virtual base address.
    /// @param expectReady True to wait for RDY=1, or false to wait for RDY=0.
    /// @returns True when CSTS.RDY reaches the expected state without CFS fatal error.
    public func WaitControllerReady(barVirt uint64, expectReady bool) bool {
        var i uint64 = 0UL
        while i < ReadySpinLimit {
            let csts = SipAbi.ReadU32(barVirt + 0x1CUL)
            if (csts & 2U) != 0U {
                return false
            }
            let isReady = (csts & 1U) != 0U
            if isReady == expectReady {
                return true
            }
            SipAbi.SpinPause()
            i = i + 1UL
        }
        return false
    }

    /// Verifies that binding an attenuated derived VMO grant for DMA succeeds and that CapRevoke synchronously unbinds it.
    /// @param devCap Exclusive DeviceCap capability handle.
    /// @returns True when derived DMA bind, revocation, rejected rebind, and root close all succeed cleanly.
    private func VerifyDerivedDmaRevoke(devCap uint64) bool {
        var rootVmo uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out rootVmo) != 0L {
            return false
        }
        var derivedVmo uint64 = 0UL
        let grantRights = SipAbi.RightsRead | SipAbi.RightsMap
        if SipAbi.VmoGrant(rootVmo, grantRights, out derivedVmo) != 0L {
            SipAbi.CapRevoke(rootVmo, 1UL)
            return false
        }
        let rwDenied = SipAbi.IommuBindVmo(devCap, derivedVmo, DerivedIova, SipAbi.DmaReadWrite)
        if rwDenied == 0L {
            SipAbi.CapRevoke(rootVmo, 1UL)
            return false
        }
        if SipAbi.IommuBindVmo(devCap, derivedVmo, DerivedIova, SipAbi.DmaRead) != 0L {
            SipAbi.CapRevoke(rootVmo, 1UL)
            return false
        }
        if SipAbi.CapRevoke(rootVmo, 0UL) != 0L {
            SipAbi.CapRevoke(rootVmo, 1UL)
            return false
        }
        let rebindSt = SipAbi.IommuBindVmo(devCap, derivedVmo, DerivedIova, SipAbi.DmaRead)
        let closeSt = SipAbi.CapRevoke(rootVmo, 1UL)
        return rebindSt != 0L && closeSt == 0L
    }

    /// Verifies selective single-IOVA unbind and rebind via Call 12 DmaNone while Admin and I/O queue DMA bindings remain active.
    /// @param devCap Active leased DeviceCap capability handle.
    /// @returns True when bind, selective unbind, rebind at the same IOVA, second unbind, and VMO close all succeed.
    private func VerifySelectiveIovaRecycle(devCap uint64) bool {
        var scratchVmo uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out scratchVmo) != 0L {
            return false
        }
        let ok = SipAbi.IommuBindVmo(devCap, scratchVmo, DerivedIova, SipAbi.DmaReadWrite) == 0L &&
            SipAbi.IommuUnbindVmo(devCap, scratchVmo, DerivedIova) == 0L && SipAbi.IommuBindVmo(
            devCap,
            scratchVmo,
            DerivedIova,
            SipAbi.DmaRead
        ) == 0L &&
            SipAbi.IommuUnbindVmo(devCap, scratchVmo, DerivedIova) == 0L
        let closeSt = SipAbi.CapRevoke(scratchVmo, 1UL)
        return ok && closeSt == 0L
    }

    /// Fills one 4 KB page (8 sectors) with a deterministic seed-derived 64-bit pattern.
    /// @param pageVaddr Ring-3 virtual base address of the 4 KB page.
    /// @param seed Deterministic run seed.
    private func FillPattern(pageVaddr uint64, seed uint64) void {
        var i uint64 = 0UL
        while i < 512UL {
            let word = (seed ^ 0xBA5A170500000000UL) + (i * 0x9E3779B97F4A7C15UL)
            SipAbi.WriteU64(pageVaddr + (i * 8UL), word)
            i = i + 1UL
        }
        SipAbi.MemoryFence()
    }

    /// Zeroes one 4 KB page before an NVMe DMA readback operation.
    /// @param pageVaddr Ring-3 virtual base address of the 4 KB page.
    private func ZeroPage(pageVaddr uint64) void {
        var i uint64 = 0UL
        while i < 512UL {
            SipAbi.WriteU64(pageVaddr + (i * 8UL), 0UL)
            i = i + 1UL
        }
        SipAbi.MemoryFence()
    }

    /// Verifies that every 64-bit word in a 4 KB page matches the deterministic pattern for <paramref name="seed"/>.
    /// @param pageVaddr Ring-3 virtual base address of the readback 4 KB page.
    /// @param seed Deterministic run seed.
    /// @returns True when all 512 words match without mismatch.
    private func VerifyPattern(pageVaddr uint64, seed uint64) bool {
        SipAbi.MemoryFence()
        var i uint64 = 0UL
        while i < 512UL {
            let expected = (seed ^ 0xBA5A170500000000UL) + (i * 0x9E3779B97F4A7C15UL)
            if SipAbi.ReadU64(pageVaddr + (i * 8UL)) != expected {
                return false
            }
            i = i + 1UL
        }
        return true
    }

    /// Records a diagnostic failure code into the coordination VMO and signals <paramref name="doneEp"/>.
    /// @param baseAddr Coordination VMO virtual base address.
    /// @param doneEp Completion channel endpoint handle, or 0.
    /// @param code Non-zero error diagnostic code.
    private func FailAndSignal(baseAddr uint64, doneEp uint64, code uint64) void {
        SipAbi.WriteU64(baseAddr + 0x20UL, code)
        SipAbi.MemoryFence()
        if doneEp != 0UL {
            SipAbi.RingSignal(doneEp)
        }
    }
}
