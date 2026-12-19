package Basalt.Sip.Common

/// Shared zero-copy IPC session ring layouts, service tags, RPC opcodes, and capability-transfer helpers for Wave 3B Ring-3 G# SIPs.
public shared class SipServiceProtocol {
    /// 8-byte little-endian ASCII image tag for SUPERVISOR.EXE.
    public const ImageTagSupervisor uint64 = 0x5349565245505553UL

    /// 8-byte little-endian ASCII image tag for NVME.EXE.
    public const ImageTagNvme uint64 = 0x00000000454D564EUL

    /// 8-byte little-endian ASCII image tag for AHCI.EXE.
    public const ImageTagAhci uint64 = 0x0000000049434841UL

    /// 8-byte little-endian ASCII image tag for FS.EXE.
    public const ImageTagFs uint64 = 0x0000000000005346UL

    /// 8-byte little-endian ASCII image tag for SHELL.EXE.
    public const ImageTagShell uint64 = 0x0000004C4C454853UL

    /// 8-byte little-endian ASCII image tag for CONSOLE.EXE.
    public const ImageTagConsole uint64 = 0x00454C4F534E4F43UL

    /// 8-byte little-endian ASCII image tag for SYSQUAL.EXE.
    public const ImageTagSysQual uint64 = 0x004C415551535953UL

    /// 8-byte little-endian ASCII service tag for Supervisor capability directory (SUP.DIR).
    public const ServiceTagSupDir uint64 = 0x005249442E505553UL

    /// 8-byte little-endian ASCII service tag for the Ring-3 NVMe block driver (BLK.NVME).
    public const ServiceTagBlockNvme uint64 = 0x454D564E2E4B4C42UL

    /// 8-byte little-endian ASCII service tag for the Ring-3 PCIe AHCI SATA block driver (BLK.AHCI).
    public const ServiceTagBlockAhci uint64 = 0x494348412E4B4C42UL

    /// 8-byte little-endian ASCII service tag for the Ring-3 USB Mass Storage block driver (BLK.USB).
    public const ServiceTagBlockUsb uint64 = 0x004253552E4B4C42UL

    /// 8-byte little-endian ASCII service tag for the Ring-3 USB Ethernet packet bridge (NET.USB).
    public const ServiceTagNetUsb uint64 = 0x004253552E54454EUL

    /// 8-byte little-endian ASCII service tag for the root BasaltFS v2 service (FS.ROOT).
    public const ServiceTagFsRoot uint64 = 0x00544F4F522E5346UL

    /// Magic signature validating an initialized 4 KB SPSC session ring VMO.
    public const SessionRingMagic uint64 = 0xBA5A173B52494E47UL

    /// Ring slot mask for 16-entry power-of-two request and response rings.
    public const RingSlotMask uint32 = 15U

    /// Byte offset to the 16-slot 64-byte request ring inside a 4 KB session ring VMO.
    public const ReqSlotsOffset uint64 = 0x040UL

    /// Byte offset to the 16-slot 64-byte response ring inside a 4 KB session ring VMO.
    public const RespSlotsOffset uint64 = 0x440UL

    /// Byte size of one request or response ring slot.
    public const SlotStride uint64 = 64UL

    /// RPC status code indicating success.
    public const RpcOk int32 = 0

    /// RPC status code indicating invalid arguments or malformed request.
    public const RpcErrInvalid int32 = -1

    /// RPC status code indicating target object or service was not found.
    public const RpcErrNotFound int32 = -2

    /// RPC status code indicating permission or capability denial.
    public const RpcErrDenied int32 = -3

    /// RPC status code indicating an object with the requested name already exists.
    public const RpcErrExists int32 = -4

    /// RPC status code indicating out of memory, table slots, or disk blocks.
    public const RpcErrNoSpace int32 = -5

    /// RPC status code indicating the peer service endpoint closed or crashed.
    public const RpcErrPeerClosed int32 = -10

    /// RPC status code indicating an underlying hardware or DMA I/O error.
    public const RpcErrIo int32 = -12

    /// RPC status code indicating a payload exceeds the single-VMO whole-file limit and requires streaming range I/O.
    public const RpcErrTooLarge int32 = -13

    /// RPC status code indicating an unrecognized or unsupported volume or file format.
    public const RpcErrUnsupportedFormat int32 = -14

    /// RPC status code indicating a DNS query returned NXDOMAIN or no matching address records.
    public const RpcErrDnsNotFound int32 = -15

    /// RPC status code indicating TLS certificate signature or trust anchor verification failed.
    public const RpcErrTlsUntrustedCert int32 = -16

    /// RPC status code indicating TLS certificate SAN hostname verification failed.
    public const RpcErrTlsHostnameMismatch int32 = -17

    /// RPC status code indicating a TLS 1.3 protocol handshake or AEAD record verification failure.
    public const RpcErrTlsHandshakeFailed int32 = -18

    /// RPC status code indicating an X.509 certificate notBefore/notAfter validity window check failed against UTC wall-clock time.
    public const RpcErrTlsCertExpired int32 = -19

    /// RPC status code indicating an HTTPS redirect attempted an insecure downgrade to plaintext HTTP.
    public const RpcErrTlsDowngrade int32 = -26

    /// RPC status code indicating an HTTP redirect chain exceeded the bounded hop limit.
    public const RpcErrTooManyRedirects int32 = -27

    /// Directory opcode requesting brokered peer-to-peer connection to a registered service tag.
    public const DirOpConnect uint32 = 1U

    /// Directory opcode enumerating registered service descriptors into a caller-transferred output VMO.
    public const DirOpListServices uint32 = 2U

    /// Directory opcode requesting Supervisor to start (1), stop (2), or restart (3) a named service tag.
    public const DirOpServiceControl uint32 = 3U

    /// Directory opcode requesting Supervisor to execute a Ring-0 system audit (1), reboot (2), or halt (3).
    public const DirOpSystemControl uint32 = 4U

    /// Privileged console directory opcode requesting an admin provisioning block session on BLK.NVME, BLK.AHCI, or BLK.USB.
    public const DirOpConnectAdminBlock uint32 = 25U

    /// Privileged console directory opcode granting a read-only leaf VMO for the staged kernel EFI binary (arg0=0) or a Base SIP image tag.
    public const DirOpGetBootImageVmo uint32 = 26U

    /// Privileged console directory opcode transmitting optional serial echo bytes and draining non-blocking UART RX bytes via Ring 0.
    public const DirOpConsoleSerialIo uint32 = 27U

    /// Control request flag authorizing non-destructive raw disk inspection and ESP/BasaltFS provisioning on an accepted block session.
    public const CtrlFlagAdminProvision uint32 = 1U

    /// Control request flag enforcing read-only physical disk lockout during hardware compatibility mode.
    public const CtrlFlagReadOnlyCompat uint32 = 2U

    /// BootFlags bit 5 indicating read-only hardware compatibility mode (profile=hwcheck).
    public const BootFlagHardwareCompat uint8 = 0x20U

    /// Supervisor control opcode forwarding a linearly transferred client session endpoint and ring VMO to a service.
    public const CtrlOpAcceptClient uint32 = 10U

    /// Supervisor control opcode forwarding a linearly transferred BLK.USB client session endpoint and ring VMO to XHCI.EXE.
    public const CtrlOpAcceptBlockClient uint32 = 11U

    /// Supervisor control opcode forwarding a linearly transferred NET.USB packet bridge endpoint and 128 KB ring VMO to XHCI.EXE.
    public const CtrlOpAcceptNetClient uint32 = 12U

    /// Supervisor control opcode instructing a service to unbind hardware resources and exit cleanly.
    public const CtrlOpShutdown uint32 = 254U

    /// NVMe block ring opcode querying namespace block count, block size, max pages, and serial word.
    public const BlkOpQueryGeometry uint32 = 1U

    /// NVMe block ring opcode binding a client-transferred VMO grant into the hardware IOMMU SLPT.
    public const BlkOpRegisterBuffer uint32 = 2U

    /// NVMe block ring opcode unbinding a previously registered DMA buffer slot and closing its handle.
    public const BlkOpUnregisterBuffer uint32 = 3U

    /// NVMe block ring opcode performing zero-copy DMA read from NVMe LBAs into a registered VMO buffer.
    public const BlkOpReadBlocks uint32 = 4U

    /// NVMe block ring opcode performing zero-copy DMA write from a registered VMO buffer to NVMe LBAs.
    public const BlkOpWriteBlocks uint32 = 5U

    /// NVMe block ring opcode issuing NVMe Flush when volatile write cache is enabled.
    public const BlkOpFlush uint32 = 6U

    /// Admin provisioning block opcode returning total physical disk sectors, foreign partition count, visible BasaltFS sectors, and serial word.
    public const BlkOpQueryDiskLayout uint32 = 10U

    /// Admin provisioning block opcode reading raw physical disk sectors into a registered client DMA buffer.
    public const BlkOpReadDiskRaw uint32 = 11U

    /// Admin provisioning block opcode writing raw physical sectors strictly outside pre-existing foreign GPT partitions.
    public const BlkOpWriteDiskProvision uint32 = 12U

    /// Admin provisioning block opcode flushing raw physical disk caches after provisioning writes.
    public const BlkOpFlushDiskRaw uint32 = 13U

    /// Admin provisioning block opcode rescanning the disk GPT to bind a newly created BasaltFS v2 partition extent.
    public const BlkOpRebindBasaltPartition uint32 = 14U

    /// Controlled fault-injection opcode triggering deterministic NVMe driver crash for supervised respawn verification.
    public const BlkOpInjectCrashForTest uint32 = 255U

    /// Guard magic required in Arg0 of BlkOpInjectCrashForTest to authorize controlled crash injection.
    public const CrashInjectMagic uint64 = 0xFA173B00DEADBEEFUL

    /// Low 64 bits of the standard UEFI EFI System Partition GPT type GUID (C12A7328-F81F-11D2-BA4B-00A0C93EC93B).
    public const EspPartitionGuidLow uint64 = 0x11D2F81FC12A7328UL

    /// High 64 bits of the standard UEFI EFI System Partition GPT type GUID (C12A7328-F81F-11D2-BA4B-00A0C93EC93B).
    public const EspPartitionGuidHigh uint64 = 0x3BC93EC9A0004BBAUL

    /// Low 64 bits of the dedicated BasaltFS v2 GPT partition type GUID.
    public const BasaltFsPartitionGuidLow uint64 = 0x4F534653BA5A1701UL

    /// High 64 bits of the dedicated BasaltFS v2 GPT partition type GUID.
    public const BasaltFsPartitionGuidHigh uint64 = 0x544C415341420080UL

    /// Standard 8-byte UEFI GPT header signature ("EFI PART").
    public const GptHeaderMagic uint64 = 0x5452415020494645UL

    /// Deterministic QEMU verification NVMe serial prefix ("deadbeef") authorizing whole-disk qualification I/O.
    public const QemuNvmeSerialMagic uint64 = 0x6665656264616564UL

    /// BasaltFS v2 committed superblock magic identifying a dedicated Basalt volume on LBA 0 or LBA 8.
    public const BasaltFsSuperblockMagic uint64 = 0xBA5A174653563032UL

    /// Byte size of the persistent supervisor-owned RAM-disk fallback VMO (64 MB = 131,072 512-byte sectors).
    public const RamDiskBytes uint64 = 67108864UL

    /// Default 8-byte ASCII serial identifier reported when NVME.EXE runs on the RAM-disk fallback ("BRAMDISK").
    public const RamDiskSerialMagic uint64 = 0x4B5349444D415242UL

    /// BasaltFS v2 opcode querying volume block counts, live inode count, and committed superblock generation.
    public const FsOpStatVolume uint32 = 1U

    /// BasaltFS v2 opcode creating a subdirectory under a parent directory inode.
    public const FsOpMkdir uint32 = 2U

    /// BasaltFS v2 opcode creating or overwriting a file from a caller-transferred read-only VMO grant.
    public const FsOpWriteFile uint32 = 3U

    /// BasaltFS v2 opcode opening a file and returning a zero-copy attenuated read-only page-cache VMO grant.
    public const FsOpReadFileRoVmo uint32 = 4U

    /// BasaltFS v2 opcode listing typed 96-byte directory entry records into a caller-transferred output VMO grant.
    public const FsOpListDir uint32 = 5U

    /// BasaltFS v2 opcode dropping cached page VMOs and remounting volume metadata from block storage.
    public const FsOpRemountFromDisk uint32 = 6U

    /// BasaltFS v2 opcode deleting a regular file under a parent directory inode and freeing its disk blocks.
    public const FsOpUnlink uint32 = 7U

    /// BasaltFS v2 opcode deleting an empty directory under a parent directory inode.
    public const FsOpRmdir uint32 = 8U

    /// BasaltFS v2 opcode atomically renaming or moving a file or directory inode to a new parent and name.
    public const FsOpRename uint32 = 9U

    /// BasaltFS v2 opcode formatting a fresh BasaltFS v2 volume on the active block backend when authorized with FormatConfirmMagic.
    public const FsOpFormatVolume uint32 = 10U

    /// BasaltFS v2 opcode querying the active block backend service tag, capacity, used blocks, and hardware serial word.
    public const FsOpQueryBackend uint32 = 11U

    /// Confirmation guard magic required in Arg0 of FsOpFormatVolume ("FORMATOK").
    public const FormatConfirmMagic uint64 = 0x4B4F54414D524F46UL

    /// BasaltFS v2 opcode minting a subtree-locked attenuated client session over transferred (serverEp, serverRingGrant).
    public const FsOpOpenScopedSession uint32 = 12U

    /// BasaltFS v2 opcode resolving a relative or absolute UTF-8 path against a base directory inode inside FS.EXE.
    public const FsOpLookupPath uint32 = 13U

    /// BasaltFS v2 opcode querying inode kind, byte length, content hash, and parent inode identifier.
    public const FsOpStatEntry uint32 = 14U

    /// BasaltFS v2 opcode listing variable-length 8-byte-aligned UTF-8 directory entries with pagination cursor into an output VMO.
    public const FsOpListDirUtf8 uint32 = 15U

    /// BasaltFS v2 opcode opening a chunked multi-GB write stream under a parent directory for a leaf UTF-8 filename.
    public const FsOpOpenWriteStream uint32 = 16U

    /// BasaltFS v2 opcode appending up to 4 MB of chunk bytes from a caller VMO grant to an active write stream.
    public const FsOpWriteStreamChunk uint32 = 17U

    /// BasaltFS v2 opcode atomically committing a write stream to its directory entry and persisting A/B CoW metadata.
    public const FsOpCommitWriteStream uint32 = 18U

    /// BasaltFS v2 opcode reading up to 4 MB from an arbitrary byte offset of a regular file into a caller writable VMO grant.
    public const FsOpReadRange uint32 = 19U

    /// BasaltFS v2 opcode flushing any pending deferred-sync Copy-on-Write transaction atomically to disk.
    public const FsOpSyncVolume uint32 = 20U

    /// Admin-only BasaltFS v2 opcode setting the allocation group rover hint and returning the mounted allocation group count.
    public const FsOpSetAllocGroupHint uint32 = 21U

    /// BasaltFS v2 opcode querying 40-bit createdUtcSec and modifiedUtcSec timestamps for an inode inside the caller subtree.
    public const FsOpQueryTimestamps uint32 = 22U

    /// Admin-only BasaltFS v2 opcode updating the resident FS.EXE UTC wall clock anchor after an SNTP network sync.
    public const FsOpSetUtcClock uint32 = 23U

    /// Admin-only FS.ROOT opcode mounting a secondary BasaltFS v2, read-only FAT32, or external KindFsDriver volume at `/volumes/<label>`.
    public const FsOpMountVolume uint32 = 24U

    /// Admin-only FS.ROOT opcode flushing and unmounting a previously mounted volume at `/volumes/<label>`.
    public const FsOpUnmountVolume uint32 = 25U

    /// FS.ROOT opcode enumerating active mounted volumes under `/volumes/<label>` into a caller-transferred output VMO grant.
    public const FsOpListMounts uint32 = 26U

    /// Request flag requesting a read-only mount on `FsOpMountVolume`.
    public const FsFlagMountReadOnly uint32 = 16U

    /// Request flag indicating `FsOpMountVolume` carries a caller-transferred RAM block device VMO instead of connecting to a `BLK.*` service tag.
    public const FsFlagMountRamVmo uint32 = 32U

    /// Mount filesystem kind selector requesting automatic superblock/BPB probing (`BasaltFS v2` then `FAT32`).
    public const MountFsKindAuto uint32 = 0U

    /// Mount filesystem kind selector for a secondary `BasaltFS v2` volume.
    public const MountFsKindBasaltFs uint32 = 1U

    /// Mount filesystem kind selector for a read-only `FAT32` volume.
    public const MountFsKindFat32 uint32 = 2U

    /// Mount filesystem kind selector for an external Ring-3 `KindFsDriver` session endpoint.
    public const MountFsKindExternal uint32 = 3U

    /// Bit 30 set on synthetic inode identifiers routed to a secondary mounted volume slot under `/volumes/<label>`.
    public const MountedInodeBit uint32 = 0x40000000U

    /// Fixed byte stride of one mount descriptor record returned by `FsOpListMounts` (64 bytes).
    public const MountRecordBytes uint64 = 64UL

    /// Encodes a zero-based mount slot index (`0..3`) and 24-bit local inode into a routed mounted inode identifier.
    /// @param slot Zero-based mount table slot index (`0..3`).
    /// @param localInode Local inode identifier inside the mounted volume (`1..0xFFFFFF`).
    /// @returns Routed 32-bit inode identifier with <see cref="MountedInodeBit"/> set.
    public func EncodeMountedInode(slot int32, localInode uint32) uint32 ->
    MountedInodeBit | (uint32(slot + 1) << 24) | (localInode & 0x00FFFFFFU)

    /// Returns true when <paramref name="inodeId"/> belongs to a secondary mounted volume under `/volumes/<label>`.
    /// @param inodeId Candidate 32-bit inode identifier.
    /// @returns True when <see cref="MountedInodeBit"/> is set.
    public func IsMountedInode(inodeId uint32) bool -> (inodeId & MountedInodeBit) != 0U

    /// Extracts the zero-based mount slot index (`0..3`) from a routed mounted inode identifier, or -1 if invalid.
    /// @param inodeId Routed 32-bit inode identifier.
    /// @returns Zero-based mount slot index (`0..3`), or -1 if not a valid mounted inode.
    public func DecodeMountedSlot(inodeId uint32) int32 {
        if (inodeId & MountedInodeBit) == 0U {
            return -1
        }
        let encoded = int32((inodeId >> 24) & 0x3FU)
        if encoded < 1 || encoded > 4 {
            return -1
        }
        return encoded - 1
    }

    /// Extracts the 24-bit local inode identifier from a routed mounted inode identifier.
    /// @param inodeId Routed 32-bit inode identifier.
    /// @returns Local 24-bit inode identifier.
    public func DecodeMountedLocalInode(inodeId uint32) uint32 -> inodeId & 0x00FFFFFFU

    /// Byte offset inside NET.EXE and FS.EXE control rings where Supervisor stages a 128-byte BasaltBootPlatformExt copy prior to launch.
    public const PlatformExtCtrlRingOffset uint64 = 0x900UL

    /// Controlled admin-only fault-injection opcode simulating mid-commit power loss tearing and disk remount recovery.
    public const FsOpSimulatePowerLoss uint32 = 250U

    /// Request flag indicating Name0 holds the session-ring byte offset (>= 0x840) and Name1 holds the UTF-8 path byte length.
    public const FsFlagRingPath uint32 = 1U

    /// Request flag deferring immediate superblock flush so batched Copy-on-Write updates commit on FsOpSyncVolume or checkpoint.
    public const FsFlagNoSync uint32 = 2U

    /// Request flag rejecting file creation when an entry with the same name already exists in the parent directory.
    public const FsFlagCreateExclusive uint32 = 4U

    /// Request flag permitting atomic regular-file replacement during FsOpRename when destination is an existing regular file.
    public const FsFlagReplaceExisting uint32 = 8U

    /// Byte offset inside each 4 KB SPSC session ring VMO reserved for zero-extra-VMO UTF-8 path arguments (+0x840..+0xFFF).
    public const RingPathOffset uint64 = 0x840UL

    /// Maximum byte length of a UTF-8 path stored inside the upper region of a 4 KB session ring VMO.
    public const RingPathMaxBytes uint32 = 1024U

    /// Maximum byte length of one validated UTF-8 filename component in BasaltFS v2.
    public const MaxUtf8NameBytes uint32 = 255U

    /// Scoped FS session right permitting read, lookup, stat, and directory listing inside the session subtree.
    public const FsSessionRightRead uint32 = 1U

    /// Scoped FS session right permitting file creation, mutation, rename, unlink, and mkdir inside the session subtree.
    public const FsSessionRightWrite uint32 = 2U

    /// Scoped FS session right permitting volume format, remount, protected system writes, and admin fault-injection gates.
    public const FsSessionRightAdmin uint32 = 4U

    /// Full root FS session rights bitmask (Read | Write | Admin).
    public const FsSessionRightsAll uint32 = 7U

    /// Initializes a 4 KB SPSC session ring VMO header and clears its sequence cursors.
    /// @param ringVaddr Mapped 4 KB virtual base address of the session ring VMO.
    /// @param serverEpoch Initial server epoch counter stored in the ring header.
    public func InitSessionRing(ringVaddr uint64, serverEpoch uint32) void {
        SipAbi.MemZero(ringVaddr, 4096UL)
        SipAbi.WriteU64(ringVaddr + 0x00UL, SessionRingMagic)
        SipAbi.WriteU32(ringVaddr + 0x18UL, RingSlotMask)
        SipAbi.WriteU32(ringVaddr + 0x1CUL, serverEpoch)
        SipAbi.MemoryFence()
    }

    /// Enqueues one request slot into <paramref name="ringVaddr"/> and signals <paramref name="ep"/> without waiting for the response.
    /// @param ep Client channel endpoint handle.
    /// @param ringVaddr Mapped 4 KB session ring virtual base address.
    /// @param opCode Request operation identifier.
    /// @param flags Request flags bitmask.
    /// @param reqId Caller-assigned correlation identifier.
    /// @param arg0 First 64-bit argument word.
    /// @param arg1 Second 64-bit argument word.
    /// @param arg2 Third 64-bit argument word.
    /// @param arg3 Fourth 64-bit argument word.
    /// @param name0 First 8-byte inline ASCII name chunk.
    /// @param name1 Second 8-byte inline ASCII name chunk.
    /// @returns RpcOk when enqueued and signaled, or an explicit negative RPC error code.
    public func SendRequestAndSignal(
        ep uint64,
        ringVaddr uint64,
        opCode uint32,
        flags uint32,
        reqId uint64,
        arg0 uint64,
        arg1 uint64,
        arg2 uint64,
        arg3 uint64,
        name0 uint64,
        name1 uint64
    ) int32 {
        let reqWrite = SipAbi.ReadU32(ringVaddr + 0x08UL)
        let reqRead = SipAbi.ReadU32(ringVaddr + 0x0CUL)
        if (reqWrite - reqRead) > RingSlotMask {
            return RpcErrNoSpace
        }

        let slot = ringVaddr + ReqSlotsOffset + (uint64(reqWrite & RingSlotMask) * SlotStride)
        SipAbi.WriteU32(slot + 0x00UL, opCode)
        SipAbi.WriteU32(slot + 0x04UL, flags)
        SipAbi.WriteU64(slot + 0x08UL, reqId)
        SipAbi.WriteU64(slot + 0x10UL, arg0)
        SipAbi.WriteU64(slot + 0x18UL, arg1)
        SipAbi.WriteU64(slot + 0x20UL, arg2)
        SipAbi.WriteU64(slot + 0x28UL, arg3)
        SipAbi.WriteU64(slot + 0x30UL, name0)
        SipAbi.WriteU64(slot + 0x38UL, name1)
        SipAbi.WriteU32(ringVaddr + 0x08UL, reqWrite + 1U)

        let sigSt = SipAbi.RingSignal(ep)
        if sigSt == -10L {
            return RpcErrPeerClosed
        }
        if sigSt != 0L {
            return RpcErrIo
        }
        return RpcOk
    }

    /// Enqueues one request slot into <paramref name="ringVaddr"/>, signals <paramref name="ep"/>, and awaits the matching response.
    /// @param ep Client channel endpoint handle.
    /// @param ringVaddr Mapped 4 KB session ring virtual base address.
    /// @param opCode Request operation identifier.
    /// @param flags Request flags bitmask.
    /// @param reqId Caller-assigned correlation identifier.
    /// @param arg0 First 64-bit argument word.
    /// @param arg1 Second 64-bit argument word.
    /// @param arg2 Third 64-bit argument word.
    /// @param arg3 Fourth 64-bit argument word.
    /// @param name0 First 8-byte inline ASCII name chunk.
    /// @param name1 Second 8-byte inline ASCII name chunk.
    /// @param outRes0 Receives response Res0 word.
    /// @param outRes1 Receives response Res1 word.
    /// @param outRes2 Receives response Res2 word.
    /// @param outRes3 Receives response Res3 word.
    /// @returns Signed RPC status code, or RpcErrPeerClosed (-10) if the peer closed or faulted.
    public func CallSessionBlocking(
        ep uint64,
        ringVaddr uint64,
        opCode uint32,
        flags uint32,
        reqId uint64,
        arg0 uint64,
        arg1 uint64,
        arg2 uint64,
        arg3 uint64,
        name0 uint64,
        name1 uint64,
        out outRes0 uint64,
        out outRes1 uint64,
        out outRes2 uint64,
        out outRes3 uint64
    ) int32 {
        outRes0 = 0UL
        outRes1 = 0UL
        outRes2 = 0UL
        outRes3 = 0UL

        let sendSt = SendRequestAndSignal(ep, ringVaddr, opCode, flags, reqId, arg0, arg1, arg2, arg3, name0, name1)
        if sendSt != RpcOk {
            return sendSt
        }

        return AwaitResponseBlocking(ep, ringVaddr, reqId, out outRes0, out outRes1, out outRes2, out outRes3)
    }

    /// Blocks on <paramref name="ep"/> until the next response slot is published in <paramref name="ringVaddr"/>.
    /// @param ep Client channel endpoint handle.
    /// @param ringVaddr Mapped 4 KB session ring virtual base address.
    /// @param expectedReqId Expected response correlation identifier.
    /// @param outRes0 Receives response Res0 word.
    /// @param outRes1 Receives response Res1 word.
    /// @param outRes2 Receives response Res2 word.
    /// @param outRes3 Receives response Res3 word.
    /// @returns Signed RPC status code, or RpcErrPeerClosed (-10) if the peer closed before responding.
    public func AwaitResponseBlocking(
        ep uint64,
        ringVaddr uint64,
        expectedReqId uint64,
        out outRes0 uint64,
        out outRes1 uint64,
        out outRes2 uint64,
        out outRes3 uint64
    ) int32 {
        outRes0 = 0UL
        outRes1 = 0UL
        outRes2 = 0UL
        outRes3 = 0UL

        let respRead = SipAbi.ReadU32(ringVaddr + 0x14UL)
        var respWrite = SipAbi.ReadU32(ringVaddr + 0x10UL)
        while respRead == respWrite {
            var waitIdx uint64 = 0UL
            let wSt = SipAbi.WaitSetWait(0UL, ep, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx)
            respWrite = SipAbi.ReadU32(ringVaddr + 0x10UL)
            if respRead != respWrite {
                break
            }
            if wSt == -10L {
                return RpcErrPeerClosed
            }
            if wSt != 0L {
                return RpcErrIo
            }
        }

        let slot = ringVaddr + RespSlotsOffset + (uint64(respRead & RingSlotMask) * SlotStride)
        let status = int32(SipAbi.ReadU32(slot + 0x00UL))
        let reqId = SipAbi.ReadU64(slot + 0x08UL)
        outRes0 = SipAbi.ReadU64(slot + 0x10UL)
        outRes1 = SipAbi.ReadU64(slot + 0x18UL)
        outRes2 = SipAbi.ReadU64(slot + 0x20UL)
        outRes3 = SipAbi.ReadU64(slot + 0x28UL)
        SipAbi.WriteU32(ringVaddr + 0x14UL, respRead + 1U)

        if reqId != expectedReqId {
            return RpcErrIo
        }
        return status
    }

    /// Attempts to dequeue one unread request slot from <paramref name="ringVaddr"/>.
    /// @param ringVaddr Mapped 4 KB session ring virtual base address.
    /// @param outOpCode Receives the request opcode.
    /// @param outFlags Receives the request flags.
    /// @param outReqId Receives the request correlation identifier.
    /// @param outArg0 Receives Arg0.
    /// @param outArg1 Receives Arg1.
    /// @param outArg2 Receives Arg2.
    /// @param outArg3 Receives Arg3.
    /// @param outName0 Receives inline ASCII Name0.
    /// @param outName1 Receives inline ASCII Name1.
    /// @returns True when a pending request was dequeued and ReqReadSeq advanced.
    public func TryPopRequest(
        ringVaddr uint64,
        out outOpCode uint32,
        out outFlags uint32,
        out outReqId uint64,
        out outArg0 uint64,
        out outArg1 uint64,
        out outArg2 uint64,
        out outArg3 uint64,
        out outName0 uint64,
        out outName1 uint64
    ) bool {
        outOpCode = 0U
        outFlags = 0U
        outReqId = 0UL
        outArg0 = 0UL
        outArg1 = 0UL
        outArg2 = 0UL
        outArg3 = 0UL
        outName0 = 0UL
        outName1 = 0UL

        let reqRead = SipAbi.ReadU32(ringVaddr + 0x0CUL)
        let reqWrite = SipAbi.ReadU32(ringVaddr + 0x08UL)
        if reqRead == reqWrite {
            return false
        }

        let slot = ringVaddr + ReqSlotsOffset + (uint64(reqRead & RingSlotMask) * SlotStride)
        outOpCode = SipAbi.ReadU32(slot + 0x00UL)
        outFlags = SipAbi.ReadU32(slot + 0x04UL)
        outReqId = SipAbi.ReadU64(slot + 0x08UL)
        outArg0 = SipAbi.ReadU64(slot + 0x10UL)
        outArg1 = SipAbi.ReadU64(slot + 0x18UL)
        outArg2 = SipAbi.ReadU64(slot + 0x20UL)
        outArg3 = SipAbi.ReadU64(slot + 0x28UL)
        outName0 = SipAbi.ReadU64(slot + 0x30UL)
        outName1 = SipAbi.ReadU64(slot + 0x38UL)
        SipAbi.WriteU32(ringVaddr + 0x0CUL, reqRead + 1U)
        return true
    }

    /// Enqueues one response slot into <paramref name="ringVaddr"/> and signals <paramref name="ep"/>.
    /// @param ep Server channel endpoint handle.
    /// @param ringVaddr Mapped 4 KB session ring virtual base address.
    /// @param status Signed RPC status code.
    /// @param reqId Correlation identifier copied from the request.
    /// @param res0 Primary result word.
    /// @param res1 Secondary result word.
    /// @param res2 Third result word.
    /// @param res3 Fourth result word.
    /// @returns True when the response was published cleanly.
    public func PushResponseAndSignal(
        ep uint64,
        ringVaddr uint64,
        status int32,
        reqId uint64,
        res0 uint64,
        res1 uint64,
        res2 uint64,
        res3 uint64
    ) bool {
        let respWrite = SipAbi.ReadU32(ringVaddr + 0x10UL)
        let respRead = SipAbi.ReadU32(ringVaddr + 0x14UL)
        if (respWrite - respRead) > RingSlotMask {
            return false
        }

        let slot = ringVaddr + RespSlotsOffset + (uint64(respWrite & RingSlotMask) * SlotStride)
        SipAbi.WriteU32(slot + 0x00UL, uint32(status))
        SipAbi.WriteU32(slot + 0x04UL, 0U)
        SipAbi.WriteU64(slot + 0x08UL, reqId)
        SipAbi.WriteU64(slot + 0x10UL, res0)
        SipAbi.WriteU64(slot + 0x18UL, res1)
        SipAbi.WriteU64(slot + 0x20UL, res2)
        SipAbi.WriteU64(slot + 0x28UL, res3)
        SipAbi.WriteU64(slot + 0x30UL, 0UL)
        SipAbi.WriteU64(slot + 0x38UL, 0UL)
        SipAbi.WriteU32(ringVaddr + 0x10UL, respWrite + 1U)
        let _ = SipAbi.RingSignal(ep)
        return true
    }

    /// Linearly transfers one capability handle over <paramref name="ep"/>, yielding briefly if the inbox is full.
    /// @param ep Sender channel endpoint handle.
    /// @param handle Packed 64-bit capability handle to transfer linearly.
    /// @returns True when the linear transfer succeeded.
    public func SendHandleBlocking(ep uint64, handle uint64) bool {
        var slotTok uint64 = 0UL
        var spins uint64 = 0UL
        while spins < 256UL {
            let st = SipAbi.HandleTransferSend(ep, handle, out slotTok)
            if st == 0L {
                return true
            }
            if st != -6L {
                return false
            }
            let _ = SipAbi.ThreadYield()
            spins = spins + 1UL
        }
        return false
    }

    /// Receives one linearly transferred capability handle from <paramref name="ep"/>, blocking via WaitSetWait if empty.
    /// @param ep Receiver channel endpoint handle.
    /// @param outHandle Receives the non-zero transferred capability handle.
    /// @returns True when a handle was received before peer closure.
    public func RecvHandleBlocking(ep uint64, out outHandle uint64) bool {
        outHandle = 0UL
        var st = SipAbi.HandleTransferRecv(ep, out outHandle)
        while st == -9L {
            var waitIdx uint64 = 0UL
            let wSt = SipAbi.WaitSetWait(0UL, ep, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out waitIdx)
            st = SipAbi.HandleTransferRecv(ep, out outHandle)
            if st == 0L {
                break
            }
            if wSt != 0L && st != -9L {
                return false
            }
            if wSt == -10L {
                return false
            }
        }
        return st == 0L && outHandle != 0UL
    }

    /// Computes a deterministic 64-bit FNV-1a digest over <paramref name="byteLen"/> bytes starting at <paramref name="vaddr"/>.
    /// @param vaddr Mapped readable Ring-3 virtual base address.
    /// @param byteLen Exact number of bytes to hash.
    /// @returns 64-bit FNV-1a content hash.
    public func ComputeFnv1a64(vaddr uint64, byteLen uint64) uint64 ->
    ComputeFnv1a64Continue(0xCBF29CE484222325UL, vaddr, byteLen)

    /// Continues a streaming 64-bit FNV-1a digest from <paramref name="seed"/> over <paramref name="byteLen"/> bytes at <paramref name="vaddr"/>.
    /// @param seed Running 64-bit FNV-1a state (use 0xCBF29CE484222325UL initially).
    /// @param vaddr Mapped readable Ring-3 virtual base address.
    /// @param byteLen Exact number of bytes to fold into the digest.
    /// @returns Updated 64-bit FNV-1a content hash.
    public func ComputeFnv1a64Continue(seed uint64, vaddr uint64, byteLen uint64) uint64 {
        var hash = seed
        var i uint64 = 0UL
        while i < byteLen {
            let b = uint64(SipAbi.ReadU8(vaddr + i))
            hash = (hash ^ b) * 0x00000100000001B3UL
            i = i + 1UL
        }
        return hash
    }

    /// Copies a UTF-8 path slice into the upper path area of a 4 KB SPSC session ring VMO.
    /// @param ringVaddr Mapped 4 KB client session ring virtual base address.
    /// @param src Source byte array containing UTF-8 path bytes.
    /// @param off Starting offset inside <paramref name="src"/>.
    /// @param len Byte length to copy (1..1024).
    /// @returns True when the slice fit inside the ring path buffer and was written cleanly.
    public func WriteRingPathSlice(ringVaddr uint64, src[]uint8, off int32, len int32) bool {
        if len <= 0 || uint32(len) > RingPathMaxBytes {
            return false
        }
        var i int32 = 0
        while i < len {
            SipAbi.WriteU8(ringVaddr + RingPathOffset + uint64(i), src[off + i])
            i = i + 1
        }
        SipAbi.MemoryFence()
        return true
    }

    /// Copies a UTF-8 path from mapped Ring-3 memory into the upper path area of a 4 KB SPSC session ring VMO.
    /// @param ringVaddr Mapped 4 KB client session ring virtual base address.
    /// @param srcVaddr Readable Ring-3 source address.
    /// @param byteLen Byte length to copy (1..1024).
    /// @returns True when the bytes fit inside the ring path buffer and were copied cleanly.
    public func WriteRingPathMemory(ringVaddr uint64, srcVaddr uint64, byteLen uint32) bool {
        if byteLen == 0U || byteLen > RingPathMaxBytes {
            return false
        }
        SipAbi.MemCopy(ringVaddr + RingPathOffset, srcVaddr, uint64(byteLen))
        SipAbi.MemoryFence()
        return true
    }

    /// Validates one BasaltFS v2 UTF-8 filename component (1..255 bytes, no NUL, no '/', not '.' or '..', and strictly well-formed UTF-8).
    /// @param vaddr Mapped readable virtual base address of the filename bytes.
    /// @param byteLen Exact byte length of the filename component.
    /// @returns True when the byte sequence is a legal BasaltFS v2 component name.
    public func IsValidUtf8Name(vaddr uint64, byteLen uint32) bool {
        if byteLen == 0U || byteLen > MaxUtf8NameBytes {
            return false
        }
        if byteLen == 1U && SipAbi.ReadU8(vaddr) == 0x2EU {
            return false
        }
        if byteLen == 2U && SipAbi.ReadU8(vaddr) == 0x2EU && SipAbi.ReadU8(vaddr + 1UL) == 0x2EU {
            return false
        }

        var i uint32 = 0U
        while i < byteLen {
            let b0 = uint32(SipAbi.ReadU8(vaddr + uint64(i)))
            if b0 == 0U || b0 == 0x2FU {
                return false
            }
            if b0 < 0x80U {
                i = i + 1U
                continue
            }
            if b0 >= 0xC2U && b0 <= 0xDFU {
                if (i + 1U) >= byteLen {
                    return false
                }
                let b1 = uint32(SipAbi.ReadU8(vaddr + uint64(i + 1U)))
                if (b1 & 0xC0U) != 0x80U {
                    return false
                }
                i = i + 2U
                continue
            }
            if b0 >= 0xE0U && b0 <= 0xEFU {
                if (i + 2U) >= byteLen {
                    return false
                }
                let b1 = uint32(SipAbi.ReadU8(vaddr + uint64(i + 1U)))
                let b2 = uint32(SipAbi.ReadU8(vaddr + uint64(i + 2U)))
                if (b1 & 0xC0U) != 0x80U || (b2 & 0xC0U) != 0x80U {
                    return false
                }
                if b0 == 0xE0U && b1 < 0xA0U {
                    return false
                }
                if b0 == 0xEDU && b1 >= 0xA0U {
                    return false
                }
                i = i + 3U
                continue
            }
            if b0 >= 0xF0U && b0 <= 0xF4U {
                if (i + 3U) >= byteLen {
                    return false
                }
                let b1 = uint32(SipAbi.ReadU8(vaddr + uint64(i + 1U)))
                let b2 = uint32(SipAbi.ReadU8(vaddr + uint64(i + 2U)))
                let b3 = uint32(SipAbi.ReadU8(vaddr + uint64(i + 3U)))
                if (b1 & 0xC0U) != 0x80U || (b2 & 0xC0U) != 0x80U || (b3 & 0xC0U) != 0x80U {
                    return false
                }
                if b0 == 0xF0U && b1 < 0x90U {
                    return false
                }
                if b0 == 0xF4U && b1 >= 0x90U {
                    return false
                }
                i = i + 4U
                continue
            }
            return false
        }
        return true
    }

    /// Encodes two 8-byte ASCII name chunks into a 16-byte buffer at <paramref name="dstVaddr"/>.
    /// @param dstVaddr Writable Ring-3 destination address (at least 16 bytes).
    /// @param name0 First 8-byte little-endian ASCII chunk.
    /// @param name1 Second 8-byte little-endian ASCII chunk.
    public func WriteInlineName16(dstVaddr uint64, name0 uint64, name1 uint64) void {
        SipAbi.WriteU64(dstVaddr + 0x00UL, name0)
        SipAbi.WriteU64(dstVaddr + 0x08UL, name1)
    }

    /// Computes the non-null ASCII length of a 16-byte inline name encoded in <paramref name="name0"/> and <paramref name="name1"/>.
    /// @param name0 First 8-byte little-endian ASCII chunk.
    /// @param name1 Second 8-byte little-endian ASCII chunk.
    /// @returns Character count in the range 0..16.
    public func MeasureInlineName16(name0 uint64, name1 uint64) uint32 {
        var len uint32 = 0U
        var i int32 = 0
        while i < 8 {
            let c = (name0 >> (i * 8)) & 0xFFUL
            if c == 0UL {
                return len
            }
            len = len + 1U
            i = i + 1
        }
        i = 0
        while i < 8 {
            let c = (name1 >> (i * 8)) & 0xFFUL
            if c == 0UL {
                return len
            }
            len = len + 1U
            i = i + 1
        }
        return len
    }
}
