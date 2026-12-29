package Basalt.Sip.UsbInput

import Basalt.Sip.Common

/// Ring-3 USB Mass Storage Bulk-Only Transport (BOT) SCSI block service scoped strictly to a dedicated GPT BasaltFS partition.
public shared class UsbMassStorage {
    /// Offset of the 64-TRB Bulk-OUT Transfer Ring inside XhciController.DmaVirtBase.
    public const OffBulkOutRing uint64 = 0x20000UL

    /// Offset of the 64-TRB Bulk-IN Transfer Ring inside XhciController.DmaVirtBase.
    public const OffBulkInRing uint64 = 0x20800UL

    /// Offset of the 31-byte Command Block Wrapper (CBW) staging buffer inside DmaVirtBase.
    private const OffCbw uint64 = 0x21000UL

    /// Offset of the 13-byte Command Status Wrapper (CSW) staging buffer inside DmaVirtBase.
    private const OffCsw uint64 = 0x21800UL

    /// Offset of the 64 KB DMA sector bounce buffer inside DmaVirtBase.
    private const OffBounce uint64 = 0x22000UL

    /// Maximum bytes transferred per single SCSI BOT data phase (64 KB = 128 512-byte sectors).
    private const MaxBounceBytes uint64 = 65536UL

    /// Virtual mapping base for BLK.USB client-registered buffer VMOs (2 MB per slot).
    private const ClientBufBase uint64 = 0x0000008010000000UL

    /// Maximum concurrent BLK.USB client sessions.
    public const MaxBlockClients int32 = 4

    /// Maximum registered VMO buffers per BLK.USB client session.
    private const MaxBufsPerClient int32 = 4

    /// Maximum 4 KB pages allowed per registered BLK.USB client buffer (2 MB).
    private const MaxPagesPerBuffer uint64 = 512UL

    /// True when a USB Mass Storage device with a verified dedicated GPT BasaltFS partition is active.
    public var IsReady bool = false

    /// True when read-only hardware compatibility mode forbids all SCSI write and sync commands.
    public var ReadOnlyLockout bool = false

    /// Active xHCI device Slot ID of the USB Mass Storage device, or 0 if absent.
    public var SlotId uint32 = 0U

    /// Authorized starting 512-byte LBA of the GPT BasaltFS partition.
    public var PartitionBaseLba512 uint64 = 0UL

    /// Authorized visible 512-byte sector count inside the GPT BasaltFS partition.
    public var VisibleBlocks512 uint64 = 0UL

    /// Total physical 512-byte sector count reported by SCSI READ CAPACITY.
    public var TotalBlocks512 uint64 = 0UL

    /// Logical sector size reported by SCSI READ CAPACITY (512 or 4096 bytes).
    public var LogicalBlockBytes uint32 = 512U

    /// 8-byte ASCII serial or product identifier reported by BlkOpQueryGeometry.
    public var SerialWord uint64 = 0x30535542544C5342UL

    /// Zero-based xHCI controller index owning the active USB Mass Storage device, or -1 if absent.
    private var _ownerCtrlIndex int32 = -1

    /// Mapped DMA virtual base address of the owning xHCI controller.
    private var _ownerDmaVirt uint64 = 0UL

    /// IOMMU DMA IOVA base address of the owning xHCI controller.
    private var _ownerDmaIova uint64 = 0UL

    /// Bulk-OUT Device Context Index (epNum * 2).
    private var _outDci uint32 = 0U

    /// Bulk-IN Device Context Index (epNum * 2 + 1).
    private var _inDci uint32 = 0U

    /// Monotonic CBW command tag counter.
    private var _nextTag uint32 = 1U

    /// Flat registered client buffer VMO handle table (MaxBlockClients * MaxBufsPerClient).
    private var _bufVmo[]uint64 = [16]uint64{}

    /// Flat registered client buffer page-count table.
    private var _bufPages[]uint64 = [16]uint64{}

    /// Flat registered client buffer DMA-rights table.
    private var _bufRights[]uint64 = [16]uint64{}

    /// Resets all USB Mass Storage device and client buffer state prior to hardware initialization.
    public func ResetState() void {
        IsReady = false
        ReadOnlyLockout = false
        SlotId = 0U
        _ownerCtrlIndex = -1
        _ownerDmaVirt = 0UL
        _ownerDmaIova = 0UL
        PartitionBaseLba512 = 0UL
        VisibleBlocks512 = 0UL
        TotalBlocks512 = 0UL
        LogicalBlockBytes = 512U
        SerialWord = 0x30535542544C5342UL
        _outDci = 0U
        _inDci = 0U
        _nextTag = 1U
        var i int32 = 0
        while i < 16 {
            _bufVmo[i] = 0UL
            _bufPages[i] = 0UL
            _bufRights[i] = 0UL
            i = i + 1
        }
    }

    /// Probes a configured USB Mass Storage Bulk-Only Transport device and authorizes read-write access strictly when a dedicated GPT BasaltFS partition is found.
    /// @param ctrlIndex Zero-based index of the owning xHCI controller.
    /// @param dmaVirt Mapped DMA virtual base address of the owning xHCI controller.
    /// @param dmaIova IOMMU DMA IOVA base address of the owning xHCI controller.
    /// @param slotId xHCI device Slot ID.
    /// @param outDci Bulk-OUT Device Context Index.
    /// @param inDci Bulk-IN Device Context Index.
    /// @returns True when a dedicated GPT BasaltFS partition was verified and mounted for BLK.USB.
    public func InitializeDevice(
        ctrlIndex int32,
        dmaVirt uint64,
        dmaIova uint64,
        slotId uint32,
        outDci uint32,
        inDci uint32
    ) bool {
        if IsReady || ctrlIndex < 0 || dmaVirt == 0UL || slotId == 0U || outDci == 0U || inDci == 0U {
            return false
        }
        _ownerCtrlIndex = ctrlIndex
        _ownerDmaVirt = dmaVirt
        _ownerDmaIova = dmaIova
        SlotId = slotId
        _outDci = outDci
        _inDci = inDci
        _nextTag = 1U

        var ready = false
        var attempt int32 = 0
        while attempt < 20 {
            if RunScsiTestUnitReady() {
                ready = true
                break
            }
            let _ = RunScsiRequestSense()
            attempt = attempt + 1
            if attempt < 20 {
                UsbInputProgram.WaitOnControllerMs(ctrlIndex, 25UL)
            }
        }
        if !ready {
            DetachIfSlot(ctrlIndex, slotId)
            return false
        }

        let _ = RunScsiInquiry()

        var totalDeviceBlocks uint64 = 0UL
        var blockLen uint32 = 512U
        if !RunScsiReadCapacity(out totalDeviceBlocks, out blockLen) {
            DetachIfSlot(ctrlIndex, slotId)
            return false
        }
        if (blockLen != 512U && blockLen != 4096U) || totalDeviceBlocks < 64UL {
            DetachIfSlot(ctrlIndex, slotId)
            return false
        }
        LogicalBlockBytes = blockLen

        if !InspectGptForBasaltPartition(totalDeviceBlocks) {
            DetachIfSlot(ctrlIndex, slotId)
            return false
        }

        IsReady = true
        return true
    }

    /// Detaches USB Mass Storage state when the owning device slot is unplugged or torn down.
    /// @param ctrlIndex Zero-based index of the reporting xHCI controller.
    /// @param slotId Detached xHCI device Slot ID.
    public func DetachIfSlot(ctrlIndex int32, slotId uint32) void {
        if _ownerCtrlIndex == ctrlIndex && SlotId == slotId && slotId != 0U {
            IsReady = false
            SlotId = 0U
            _ownerCtrlIndex = -1
            _ownerDmaVirt = 0UL
            _ownerDmaIova = 0UL
            _outDci = 0U
            _inDci = 0U
        }
    }

    /// Releases all registered client buffer VMO mappings on shutdown.
    public func Shutdown() void {
        var c int32 = 0
        while c < MaxBlockClients {
            CloseClientSession(c)
            c = c + 1
        }
        IsReady = false
        SlotId = 0U
        _ownerCtrlIndex = -1
        _ownerDmaVirt = 0UL
        _ownerDmaIova = 0UL
    }

    /// Unmaps and closes all registered client buffers for one disconnected BLK.USB session slot.
    /// @param sessionSlot Zero-based BLK.USB client session slot (0..3).
    public func CloseClientSession(sessionSlot int32) void {
        if sessionSlot < 0 || sessionSlot >= MaxBlockClients {
            return
        }
        let baseSlot = sessionSlot * MaxBufsPerClient
        var b int32 = 0
        while b < MaxBufsPerClient {
            let flat = baseSlot + b
            if _bufVmo[flat] != 0UL {
                let vaddr = ClientBufBase + (uint64(flat) * 0x200000UL)
                let _ = SipAbi.VmoUnmap(0UL, _bufVmo[flat], vaddr, 0UL, _bufPages[flat] * 4096UL)
                let _ = SipAbi.CapRevoke(_bufVmo[flat], 1UL)
                _bufVmo[flat] = 0UL
                _bufPages[flat] = 0UL
                _bufRights[flat] = 0UL
            }
            b = b + 1
        }
    }

    /// Dispatches one standard BLK.* or read-only admin inspection RPC request against the USB Mass Storage device.
    /// @param sessionSlot Zero-based BLK.USB client session slot (0..3).
    /// @param isAdmin True when Supervisor authorized admin disk layout inspection on this session.
    /// @param ep Client channel endpoint handle for handle transfers.
    /// @param opCode Block-I/O operation code.
    /// @param arg0 First 64-bit request argument.
    /// @param arg1 Second 64-bit request argument.
    /// @param arg2 Third 64-bit request argument.
    /// @param arg3 Fourth 64-bit request argument.
    /// @param outR0 Receives response Res0.
    /// @param outR1 Receives response Res1.
    /// @param outR2 Receives response Res2.
    /// @param outR3 Receives response Res3.
    /// @returns Signed RPC status code.
    public func HandleBlockRequest(
        sessionSlot int32,
        isAdmin bool,
        ep uint64,
        opCode uint32,
        arg0 uint64,
        arg1 uint64,
        arg2 uint64,
        arg3 uint64,
        out outR0 uint64,
        out outR1 uint64,
        out outR2 uint64,
        out outR3 uint64
    ) int32 {
        outR0 = 0UL
        outR1 = 0UL
        outR2 = 0UL
        outR3 = 0UL
        if !IsReady || sessionSlot < 0 || sessionSlot >= MaxBlockClients {
            return SipServiceProtocol.RpcErrIo
        }

        if opCode == SipServiceProtocol.BlkOpQueryGeometry {
            outR0 = VisibleBlocks512
            outR1 = 512UL
            outR2 = MaxPagesPerBuffer
            outR3 = SerialWord
            return SipServiceProtocol.RpcOk
        }

        if opCode == SipServiceProtocol.BlkOpQueryDiskLayout {
            if !isAdmin {
                return SipServiceProtocol.RpcErrDenied
            }
            outR0 = TotalBlocks512
            outR1 = 512UL | (uint64(SipServiceProtocol.DiskLayoutData) << 48)
            outR2 = VisibleBlocks512
            outR3 = SerialWord
            return SipServiceProtocol.RpcOk
        }

        if opCode == SipServiceProtocol.BlkOpWriteDiskProvision ||
            opCode == SipServiceProtocol.BlkOpFlushDiskRaw ||
            opCode == SipServiceProtocol.BlkOpRebindBasaltPartition ||
            opCode == SipServiceProtocol.BlkOpAuthorizeErase {
            return SipServiceProtocol.RpcErrDenied
        }

        if opCode == SipServiceProtocol.BlkOpRegisterBuffer {
            var vmoHandle uint64 = 0UL
            if !SipServiceProtocol.TryRecvHandleNonBlocking(ep, out vmoHandle) {
                return SipServiceProtocol.RpcErrInvalid
            }
            let pageCount = (arg0 + 4095UL) >> 12
            let dmaRights = if arg1 == 0UL {
                SipAbi.DmaReadWrite
            } else {
                arg1
            }
            if pageCount == 0UL || pageCount > MaxPagesPerBuffer || (dmaRights & 3UL) == 0UL {
                let _ = SipAbi.CapRevoke(vmoHandle, 1UL)
                return SipServiceProtocol.RpcErrInvalid
            }
            let baseSlot = sessionSlot * MaxBufsPerClient
            var freeIdx int32 = -1
            var b int32 = 0
            while b < MaxBufsPerClient {
                if _bufVmo[baseSlot + b] == 0UL {
                    freeIdx = b
                    break
                }
                b = b + 1
            }
            if freeIdx < 0 {
                let _ = SipAbi.CapRevoke(vmoHandle, 1UL)
                return SipServiceProtocol.RpcErrNoSpace
            }
            let flat = baseSlot + freeIdx
            let vaddr = ClientBufBase + (uint64(flat) * 0x200000UL)
            let mapProt = if (dmaRights & SipAbi.DmaWrite) != 0UL {
                SipAbi.ProtReadWrite
            } else {
                SipAbi.ProtRead
            }
            var mapped uint64 = 0UL
            if SipAbi.VmoMap(0UL, vmoHandle, vaddr, 0UL, pageCount * 4096UL, mapProt, out mapped) != 0L {
                let _ = SipAbi.CapRevoke(vmoHandle, 1UL)
                return SipServiceProtocol.RpcErrDenied
            }
            _bufVmo[flat] = vmoHandle
            _bufPages[flat] = pageCount
            _bufRights[flat] = dmaRights
            outR0 = uint64(freeIdx)
            outR1 = vaddr
            return SipServiceProtocol.RpcOk
        }

        if opCode == SipServiceProtocol.BlkOpUnregisterBuffer {
            if arg0 >= uint64(MaxBufsPerClient) {
                return SipServiceProtocol.RpcErrInvalid
            }
            let flat = (sessionSlot * MaxBufsPerClient) + int32(arg0)
            if _bufVmo[flat] == 0UL {
                return SipServiceProtocol.RpcErrNotFound
            }
            let vaddr = ClientBufBase + (uint64(flat) * 0x200000UL)
            let _ = SipAbi.VmoUnmap(0UL, _bufVmo[flat], vaddr, 0UL, _bufPages[flat] * 4096UL)
            let _ = SipAbi.CapRevoke(_bufVmo[flat], 1UL)
            _bufVmo[flat] = 0UL
            _bufPages[flat] = 0UL
            _bufRights[flat] = 0UL
            return SipServiceProtocol.RpcOk
        }

        let isRawRead = opCode == SipServiceProtocol.BlkOpReadDiskRaw
        if opCode == SipServiceProtocol.BlkOpReadBlocks || opCode == SipServiceProtocol.BlkOpWriteBlocks || isRawRead {
            if isRawRead && !isAdmin {
                return SipServiceProtocol.RpcErrDenied
            }
            let maxSectors = MaxPagesPerBuffer * 8UL
            let limitBlocks = if isRawRead {
                TotalBlocks512
            } else {
                VisibleBlocks512
            }
            if arg0 >= uint64(MaxBufsPerClient) ||
                arg3 == 0UL ||
                arg3 > maxSectors ||
                arg2 >= limitBlocks ||
                arg3 > (limitBlocks - arg2) {
                return SipServiceProtocol.RpcErrInvalid
            }
            let flat = (sessionSlot * MaxBufsPerClient) + int32(arg0)
            if _bufVmo[flat] == 0UL {
                return SipServiceProtocol.RpcErrNotFound
            }
            let pagesNeeded = (arg3 + 7UL) >> 3
            if arg1 > _bufPages[flat] || pagesNeeded > (_bufPages[flat] - arg1) {
                return SipServiceProtocol.RpcErrInvalid
            }
            let isWrite = opCode == SipServiceProtocol.BlkOpWriteBlocks
            if isWrite && ReadOnlyLockout {
                return SipServiceProtocol.RpcErrDenied
            }
            if isWrite && (_bufRights[flat] & SipAbi.DmaRead) == 0UL {
                return SipServiceProtocol.RpcErrDenied
            }
            if !isWrite && (_bufRights[flat] & SipAbi.DmaWrite) == 0UL {
                return SipServiceProtocol.RpcErrDenied
            }

            let clientBase = ClientBufBase + (uint64(flat) * 0x200000UL) + (arg1 * 4096UL)
            let bounceVirt = _ownerDmaVirt + OffBounce
            let sectorsPerChunk = MaxBounceBytes / 512UL
            var remSectors = arg3
            var curLba512 = if isRawRead {
                arg2
            } else {
                PartitionBaseLba512 + arg2
            }
            var byteOff uint64 = 0UL
            while remSectors > 0UL {
                let chunk512 = if remSectors > sectorsPerChunk {
                    sectorsPerChunk
                } else {
                    remSectors
                }
                let chunkBytes = chunk512 * 512UL
                if isWrite {
                    SipAbi.MemCopy(bounceVirt, clientBase + byteOff, chunkBytes)
                    SipAbi.MemoryFence()
                    if !TransferSectors512(curLba512, uint32(chunk512), true) {
                        return SipServiceProtocol.RpcErrIo
                    }
                } else {
                    if !TransferSectors512(curLba512, uint32(chunk512), false) {
                        return SipServiceProtocol.RpcErrIo
                    }
                    SipAbi.MemoryFence()
                    SipAbi.MemCopy(clientBase + byteOff, bounceVirt, chunkBytes)
                }
                remSectors = remSectors - chunk512
                curLba512 = curLba512 + chunk512
                byteOff = byteOff + chunkBytes
            }
            outR0 = arg3
            return SipServiceProtocol.RpcOk
        }

        if opCode == SipServiceProtocol.BlkOpFlush {
            if ReadOnlyLockout {
                return SipServiceProtocol.RpcErrDenied
            }
            if !RunScsiSyncCache() {
                return SipServiceProtocol.RpcErrIo
            }
            return SipServiceProtocol.RpcOk
        }

        return SipServiceProtocol.RpcErrInvalid
    }

    /// Reads LBA 0 and GPT headers strictly read-only to authorize a whole-disk BasaltFS volume or dedicated BasaltFS GPT partition.
    /// @param totalDeviceBlocks Total logical blocks reported by SCSI READ CAPACITY.
    /// @returns True when a whole-disk BasaltFS superblock or a dedicated GPT BasaltFS partition of at least 16 MB was located.
    private func InspectGptForBasaltPartition(totalDeviceBlocks uint64) bool {
        let scale512 = uint64(LogicalBlockBytes / 512U)
        let totalSectors512 = totalDeviceBlocks * scale512
        TotalBlocks512 = totalSectors512
        let bounceVirt = _ownerDmaVirt + OffBounce
        let hdrSectors512 = if scale512 > 1UL {
            uint32(scale512 * 2UL)
        } else {
            8U
        }
        if !TransferSectors512(0UL, hdrSectors512, false) {
            return false
        }
        if totalSectors512 >= 32768UL && SipAbi.ReadU64(bounceVirt) == SipServiceProtocol.BasaltFsSuperblockMagic {
            PartitionBaseLba512 = 0UL
            VisibleBlocks512 = totalSectors512
            return true
        }
        let gptHdrOff = uint64(LogicalBlockBytes)
        if SipAbi.ReadU64(bounceVirt + gptHdrOff) != SipServiceProtocol.GptHeaderMagic {
            if totalSectors512 >= 32768UL && TransferSectors512(8UL, 8U, false) && SipAbi.ReadU64(
                bounceVirt
            ) == SipServiceProtocol.BasaltFsSuperblockMagic {
                PartitionBaseLba512 = 0UL
                VisibleBlocks512 = totalSectors512
                return true
            }
            return false
        }
        let partEntryLba = SipAbi.ReadU64(bounceVirt + gptHdrOff + 72UL)
        let numPartEntries = uint64(SipAbi.ReadU32(bounceVirt + gptHdrOff + 80UL))
        let partEntrySize = uint64(SipAbi.ReadU32(bounceVirt + gptHdrOff + 84UL))
        if partEntryLba < 2UL || partEntrySize != 128UL || numPartEntries == 0UL || numPartEntries > 128UL {
            return false
        }

        let entriesBytes = numPartEntries * 128UL
        let entriesSectors512 = (entriesBytes + 511UL) >> 9
        let readSectors512 = if entriesSectors512 < 8UL {
            8UL
        } else if entriesSectors512 > 32UL {
            32UL
        } else {
            entriesSectors512
        }
        let startLba512 = partEntryLba * scale512
        if !TransferSectors512(startLba512, uint32(readSectors512), false) {
            return false
        }

        var idx uint64 = 0UL
        while idx < numPartEntries && (idx * 128UL) + 128UL <= (readSectors512 * 512UL) {
            let ent = bounceVirt + (idx * 128UL)
            let typeLow = SipAbi.ReadU64(ent + 0UL)
            let typeHigh = SipAbi.ReadU64(ent + 8UL)
            let firstLba = SipAbi.ReadU64(ent + 32UL)
            let lastLba = SipAbi.ReadU64(ent + 40UL)
            if typeLow == SipServiceProtocol.BasaltFsPartitionGuidLow &&
                typeHigh == SipServiceProtocol.BasaltFsPartitionGuidHigh &&
                firstLba >= 34UL &&
                lastLba >= firstLba &&
                lastLba < totalDeviceBlocks {
                let partStart512 = firstLba * scale512
                let partCount512 = (lastLba - firstLba + 1UL) * scale512
                if partCount512 >= 32768UL && (partStart512 + partCount512) <= totalSectors512 {
                    PartitionBaseLba512 = partStart512
                    VisibleBlocks512 = partCount512
                    return true
                }
            }
            idx = idx + 1UL
        }
        return false
    }

    /// Transfers <paramref name="count512"/> 512-byte sectors starting at <paramref name="lba512"/> via SCSI READ(10)/(16) or WRITE(10)/(16).
    /// @param lba512 Starting 512-byte logical block address.
    /// @param count512 Number of 512-byte sectors to transfer (at most 128).
    /// @param isWrite True for WRITE, false for READ.
    /// @returns True when the BOT command, data stage, and CSW succeeded.
    private func TransferSectors512(lba512 uint64, count512 uint32, isWrite bool) bool {
        let scale = uint64(LogicalBlockBytes / 512U)
        if scale == 0UL || (lba512 % scale) != 0UL || (uint64(count512) % scale) != 0UL {
            return false
        }
        let devLba = lba512 / scale
        let devCount = uint32(uint64(count512) / scale)
        let dataBytes = count512 * 512U
        let cbw = _ownerDmaVirt + OffCbw
        SipAbi.MemZero(cbw, 32UL)

        if devLba <= 0xFFFFFFFFUL && devCount <= 0xFFFFU {
            let op uint8 = if isWrite {
                0x2AU
            } else {
                0x28U
            }
            SipAbi.WriteU8(cbw + 15UL, op)
            WriteBe32(cbw + 17UL, uint32(devLba))
            WriteBe16(cbw + 22UL, uint16(devCount))
            return ExecuteBotTransaction(dataBytes, isWrite, 10U)
        }

        let op16 uint8 = if isWrite {
            0x8AU
        } else {
            0x88U
        }
        SipAbi.WriteU8(cbw + 15UL, op16)
        WriteBe64(cbw + 17UL, devLba)
        WriteBe32(cbw + 25UL, devCount)
        return ExecuteBotTransaction(dataBytes, isWrite, 16U)
    }

    /// Executes SCSI TEST UNIT READY (0x00).
    /// @returns True when the unit reports Ready.
    private func RunScsiTestUnitReady() bool {
        SipAbi.MemZero(_ownerDmaVirt + OffCbw, 32UL)
        return ExecuteBotTransaction(0U, false, 6U)
    }

    /// Executes SCSI REQUEST SENSE (0x03) to clear unit-attention conditions after reset.
    /// @returns True when the 18-byte sense response completed.
    private func RunScsiRequestSense() bool {
        let cbw = _ownerDmaVirt + OffCbw
        SipAbi.MemZero(cbw, 32UL)
        SipAbi.WriteU8(cbw + 15UL, 0x03U)
        SipAbi.WriteU8(cbw + 19UL, 18U)
        return ExecuteBotTransaction(18U, false, 6U)
    }

    /// Executes SCSI INQUIRY (0x12) and extracts an 8-byte ASCII product identifier into <see cref="SerialWord"/>.
    /// @returns True when the 36-byte inquiry response completed.
    private func RunScsiInquiry() bool {
        let cbw = _ownerDmaVirt + OffCbw
        SipAbi.MemZero(cbw, 32UL)
        SipAbi.WriteU8(cbw + 15UL, 0x12U)
        SipAbi.WriteU8(cbw + 19UL, 36U)
        if !ExecuteBotTransaction(36U, false, 6U) {
            return false
        }
        let word = SipAbi.ReadU64(_ownerDmaVirt + OffBounce + 16UL)
        if word != 0UL {
            SerialWord = word
        }
        return true
    }

    /// Executes SCSI READ CAPACITY(10) and falls back to READ CAPACITY(16) for drives larger than 2 TB.
    /// @param outTotalBlocks Receives total logical blocks on the device.
    /// @param outBlockBytes Receives logical block length in bytes.
    /// @returns True when capacity geometry was read cleanly.
    private func RunScsiReadCapacity(out outTotalBlocks uint64, out outBlockBytes uint32) bool {
        outTotalBlocks = 0UL
        outBlockBytes = 512U
        let cbw = _ownerDmaVirt + OffCbw
        let bounce = _ownerDmaVirt + OffBounce
        SipAbi.MemZero(cbw, 32UL)
        SipAbi.WriteU8(cbw + 15UL, 0x25U)
        if !ExecuteBotTransaction(8U, false, 10U) {
            return false
        }
        let lastLba32 = ReadBe32(bounce + 0UL)
        let blkLen32 = ReadBe32(bounce + 4UL)
        if lastLba32 != 0xFFFFFFFFU {
            outTotalBlocks = uint64(lastLba32) + 1UL
            outBlockBytes = blkLen32
            return true
        }

        SipAbi.MemZero(cbw, 32UL)
        SipAbi.WriteU8(cbw + 15UL, 0x9EU)
        SipAbi.WriteU8(cbw + 16UL, 0x10U)
        WriteBe32(cbw + 25UL, 32U)
        if !ExecuteBotTransaction(32U, false, 16U) {
            return false
        }
        outTotalBlocks = ReadBe64(bounce + 0UL) + 1UL
        outBlockBytes = ReadBe32(bounce + 8UL)
        return true
    }

    /// Executes SCSI SYNCHRONIZE CACHE(10) (0x35) to flush device write caches to non-volatile media.
    /// @returns True when the cache flush command completed.
    private func RunScsiSyncCache() bool {
        let cbw = _ownerDmaVirt + OffCbw
        SipAbi.MemZero(cbw, 32UL)
        SipAbi.WriteU8(cbw + 15UL, 0x35U)
        return ExecuteBotTransaction(0U, false, 10U)
    }

    /// Runs a complete USB BOT CBW -> optional Data -> CSW transaction over xHCI Bulk-OUT and Bulk-IN pipes.
    /// @param dataLen Number of data phase bytes (0 for no-data commands).
    /// @param isWrite True for host-to-device data phase, false for device-to-host.
    /// @param cdbLen SCSI Command Descriptor Block byte length (6..16).
    /// @returns True when CSW signature, tag, and status (0 = Passed) all match.
    private func ExecuteBotTransaction(dataLen uint32, isWrite bool, cdbLen uint8) bool {
        let tag = _nextTag
        _nextTag = _nextTag + 1U
        let cbw = _ownerDmaVirt + OffCbw
        let csw = _ownerDmaVirt + OffCsw
        SipAbi.WriteU32(cbw + 0UL, 0x43425355U)
        SipAbi.WriteU32(cbw + 4UL, tag)
        SipAbi.WriteU32(cbw + 8UL, dataLen)
        let dirFlag uint8 = if dataLen > 0U && !isWrite {
            0x80U
        } else {
            0x00U
        }
        SipAbi.WriteU8(cbw + 12UL, dirFlag)
        SipAbi.WriteU8(cbw + 13UL, 0U)
        SipAbi.WriteU8(cbw + 14UL, cdbLen)
        SipAbi.MemZero(csw, 16UL)
        SipAbi.MemoryFence()

        if !UsbInputProgram.SubmitBulkOnController(
            _ownerCtrlIndex,
            SlotId,
            _outDci,
            false,
            _ownerDmaIova + OffCbw,
            31U
        ) {
            return false
        }
        var dataOk = true
        if dataLen > 0U {
            let dataDci = if isWrite {
                _outDci
            } else {
                _inDci
            }
            dataOk = UsbInputProgram.SubmitBulkOnController(
                _ownerCtrlIndex,
                SlotId,
                dataDci,
                !isWrite,
                _ownerDmaIova + OffBounce,
                dataLen
            )
        }
        var cswOk = UsbInputProgram.SubmitBulkOnController(
            _ownerCtrlIndex,
            SlotId,
            _inDci,
            true,
            _ownerDmaIova + OffCsw,
            13U
        )
        if !cswOk {
            cswOk = UsbInputProgram.SubmitBulkOnController(
                _ownerCtrlIndex,
                SlotId,
                _inDci,
                true,
                _ownerDmaIova + OffCsw,
                13U
            )
        }
        if !cswOk {
            return false
        }
        SipAbi.MemoryFence()
        let sig = SipAbi.ReadU32(csw + 0UL)
        let respTag = SipAbi.ReadU32(csw + 4UL)
        let status = SipAbi.ReadU8(csw + 12UL)
        return dataOk && sig == 0x53425355U && respTag == tag && status == 0U
    }

    /// Writes a big-endian 16-bit value at <paramref name="dst"/>.
    /// @param dst Writable Ring-3 destination address.
    /// @param val 16-bit value to store.
    private func WriteBe16(dst uint64, val uint16) void {
        SipAbi.WriteU8(dst + 0UL, uint8((val >> 8) & 0xFFU))
        SipAbi.WriteU8(dst + 1UL, uint8(val & 0xFFU))
    }

    /// Writes a big-endian 32-bit value at <paramref name="dst"/>.
    /// @param dst Writable Ring-3 destination address.
    /// @param val 32-bit value to store.
    private func WriteBe32(dst uint64, val uint32) void {
        SipAbi.WriteU8(dst + 0UL, uint8((val >> 24) & 0xFFU))
        SipAbi.WriteU8(dst + 1UL, uint8((val >> 16) & 0xFFU))
        SipAbi.WriteU8(dst + 2UL, uint8((val >> 8) & 0xFFU))
        SipAbi.WriteU8(dst + 3UL, uint8(val & 0xFFU))
    }

    /// Writes a big-endian 64-bit value at <paramref name="dst"/>.
    /// @param dst Writable Ring-3 destination address.
    /// @param val 64-bit value to store.
    private func WriteBe64(dst uint64, val uint64) void {
        WriteBe32(dst + 0UL, uint32(val >> 32))
        WriteBe32(dst + 4UL, uint32(val & 0xFFFFFFFFUL))
    }

    /// Reads a big-endian 32-bit unsigned integer from <paramref name="src"/>.
    /// @param src Readable Ring-3 source address.
    /// @returns Decoded 32-bit unsigned integer.
    private func ReadBe32(src uint64) uint32 ->
    (uint32(SipAbi.ReadU8(src + 0UL)) << 24) |
    (uint32(SipAbi.ReadU8(src + 1UL)) << 16) |
    (uint32(SipAbi.ReadU8(src + 2UL)) << 8) |
    uint32(SipAbi.ReadU8(src + 3UL))

    /// Reads a big-endian 64-bit unsigned integer from <paramref name="src"/>.
    /// @param src Readable Ring-3 source address.
    /// @returns Decoded 64-bit unsigned integer.
    private func ReadBe64(src uint64) uint64 -> (uint64(ReadBe32(src + 0UL)) << 32) | uint64(ReadBe32(src + 4UL))
}
