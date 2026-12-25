namespace Basalt.Sip.Common
{
    /// <summary>Shared zero-copy IPC session ring layouts, service tags, RPC opcodes, and capability-transfer helpers for Ring-3 SIPs.</summary>
    public static class SipServiceProtocol
    {
        /// <summary>8-byte little-endian ASCII image tag for SUPERVISOR.EXE.</summary>
        public const ulong ImageTagSupervisor = 0x5349565245505553UL;

        /// <summary>8-byte little-endian ASCII image tag for NVME.EXE.</summary>
        public const ulong ImageTagNvme = 0x00000000454D564EUL;

        /// <summary>8-byte little-endian ASCII image tag for AHCI.EXE.</summary>
        public const ulong ImageTagAhci = 0x0000000049434841UL;

        /// <summary>8-byte little-endian ASCII image tag for FS.EXE.</summary>
        public const ulong ImageTagFs = 0x0000000000005346UL;

        /// <summary>8-byte little-endian ASCII image tag for CONSOLE.EXE.</summary>
        public const ulong ImageTagConsole = 0x00454C4F534E4F43UL;

        /// <summary>8-byte little-endian ASCII service tag for Supervisor capability directory (SUP.DIR).</summary>
        public const ulong ServiceTagSupDir = 0x005249442E505553UL;

        /// <summary>8-byte little-endian ASCII service tag for the Ring-3 NVMe block driver (BLK.NVME).</summary>
        public const ulong ServiceTagBlockNvme = 0x454D564E2E4B4C42UL;

        /// <summary>8-byte little-endian ASCII service tag for the Ring-3 PCIe AHCI SATA block driver (BLK.AHCI).</summary>
        public const ulong ServiceTagBlockAhci = 0x494348412E4B4C42UL;

        /// <summary>8-byte little-endian ASCII service tag for the Ring-3 USB Mass Storage block driver (BLK.USB).</summary>
        public const ulong ServiceTagBlockUsb = 0x004253552E4B4C42UL;

        /// <summary>8-byte little-endian ASCII service tag for the Ring-3 USB Ethernet packet bridge (NET.USB).</summary>
        public const ulong ServiceTagNetUsb = 0x004253552E54454EUL;

        /// <summary>8-byte little-endian ASCII service tag for the root BasaltFS service (FS.ROOT).</summary>
        public const ulong ServiceTagFsRoot = 0x00544F4F522E5346UL;

        /// <summary>Magic signature validating an initialized 4 KB SPSC session ring VMO.</summary>
        public const ulong SessionRingMagic = 0xBA5A173B52494E47UL;

        /// <summary>Ring slot mask for 16-entry power-of-two request and response rings.</summary>
        public const uint RingSlotMask = 15U;

        /// <summary>Byte offset to the 16-slot 64-byte request ring inside a 4 KB session ring VMO.</summary>
        public const ulong ReqSlotsOffset = 0x040UL;

        /// <summary>Byte offset to the 16-slot 64-byte response ring inside a 4 KB session ring VMO.</summary>
        public const ulong RespSlotsOffset = 0x440UL;

        /// <summary>Byte size of one request or response ring slot.</summary>
        public const ulong SlotStride = 64UL;

        /// <summary>RPC status code indicating success.</summary>
        public const int RpcOk = 0;

        /// <summary>Sentinel status returned by a service handler when the reply will be sent asynchronously later via <c>TrySendReply</c>.</summary>
        public const int RpcDeferred = 0x7FFFFFFF;

        /// <summary>RPC status code indicating invalid arguments or malformed request.</summary>
        public const int RpcErrInvalid = -1;

        /// <summary>RPC status code indicating target object or service was not found.</summary>
        public const int RpcErrNotFound = -2;

        /// <summary>RPC status code indicating permission or capability denial.</summary>
        public const int RpcErrDenied = -3;

        /// <summary>RPC status code indicating an object with the requested name already exists.</summary>
        public const int RpcErrExists = -4;

        /// <summary>RPC status code indicating out of memory, table slots, or disk blocks.</summary>
        public const int RpcErrNoSpace = -5;

        /// <summary>RPC status code indicating the peer service endpoint closed or crashed.</summary>
        public const int RpcErrPeerClosed = -10;

        /// <summary>RPC status code indicating an underlying hardware or DMA I/O error.</summary>
        public const int RpcErrIo = -12;

        /// <summary>RPC status code indicating a payload exceeds the single-VMO whole-file limit and requires streaming range I/O.</summary>
        public const int RpcErrTooLarge = -13;

        /// <summary>RPC status code indicating an unrecognized or unsupported volume or file format.</summary>
        public const int RpcErrUnsupportedFormat = -14;

        /// <summary>RPC status code indicating a DNS query returned NXDOMAIN or no matching address records.</summary>
        public const int RpcErrDnsNotFound = -15;

        /// <summary>RPC status code indicating TLS certificate signature or trust anchor verification failed.</summary>
        public const int RpcErrTlsUntrustedCert = -16;

        /// <summary>RPC status code indicating TLS certificate SAN hostname verification failed.</summary>
        public const int RpcErrTlsHostnameMismatch = -17;

        /// <summary>RPC status code indicating a TLS 1.3 protocol handshake or AEAD record verification failure.</summary>
        public const int RpcErrTlsHandshakeFailed = -18;

        /// <summary>RPC status code indicating an X.509 certificate notBefore/notAfter validity window check failed against UTC wall-clock time.</summary>
        public const int RpcErrTlsCertExpired = -19;

        /// <summary>RPC status code indicating an HTTPS redirect attempted an insecure downgrade to plaintext HTTP.</summary>
        public const int RpcErrTlsDowngrade = -26;

        /// <summary>RPC status code indicating an HTTP redirect chain exceeded the bounded hop limit.</summary>
        public const int RpcErrTooManyRedirects = -27;

        /// <summary>RPC status code indicating a non-reentrant Supervisor operation is currently in progress.</summary>
        public const int RpcErrBusy = -28;

        /// <summary>RPC status code indicating required hardware entropy is unavailable for key generation or TLS.</summary>
        public const int RpcErrNoEntropy = -29;

        /// <summary>RPC status code indicating local credential generation or persistence failed.</summary>
        public const int RpcErrKeyPersistFailed = -30;

        /// <summary>Directory opcode requesting brokered peer-to-peer connection to a registered service tag.</summary>
        public const uint DirOpConnect = 1U;

        /// <summary>Directory opcode enumerating registered service descriptors into a caller-transferred output VMO.</summary>
        public const uint DirOpListServices = 2U;

        /// <summary>Directory opcode requesting Supervisor to start (1), stop (2), or restart (3) a named service tag.</summary>
        public const uint DirOpServiceControl = 3U;

        /// <summary>Directory opcode requesting Supervisor to execute a Ring-0 system audit (1), reboot (2), or halt (3).</summary>
        public const uint DirOpSystemControl = 4U;

        /// <summary>Directory opcode listing installed `.bpkg` packages into a caller-transferred output VMO.</summary>
        public const uint DirOpPkgList = 7U;

        /// <summary>Directory opcode launching an installed foreground native `KindApp` package with an 8 KB stdio VMO.</summary>
        public const uint DirOpPkgRunApp = 14U;

        /// <summary>`DirOpPkgRunApp` request flag launching a detached concurrent `KindApp` without blocking Supervisor or requiring a caller stdio VMO.</summary>
        public const uint DirFlagRunAppDetached = 1U;

        /// <summary>System control command executing a Ring-0 system audit.</summary>
        public const ulong SysCtrlAudit = 1UL;

        /// <summary>System control command requesting system reboot.</summary>
        public const ulong SysCtrlReboot = 2UL;

        /// <summary>System control command requesting system halt.</summary>
        public const ulong SysCtrlHalt = 3UL;

        /// <summary>Read-only system control command querying Supervisor's monotonic UTC wall clock anchor.</summary>
        public const ulong SysCtrlQueryUtcClock = 8UL;

        /// <summary>Filtered SUP.DIR opcode opening a read-only subtree-locked FS.ROOT session rooted at the calling package directory `/pkgs/&lt;id&gt;/`.</summary>
        public const uint DirOpOpenPkgRoot = 11U;

        /// <summary>Filtered SUP.DIR opcode leasing an unclaimed PCIe DeviceCap matching the caller granted `pci.*` capability and class or vendor filter.</summary>
        public const uint DirOpAcquirePciDevice = 12U;

        /// <summary>Filtered SUP.DIR opcode attaching a 128 KB shared-memory L2 Ethernet packet-ring bridge on NET.EXE for an authorized `pci.network` package.</summary>
        public const uint DirOpAttachNetLink = 13U;

        /// <summary>Filtered SUP.DIR opcode returning all six BAR sizes, prefetchable mask, physical bases, and MSI-X metadata for a leased PCIe device.</summary>
        public const uint DirOpQueryPciDeviceBars = 15U;

        /// <summary>Filtered SUP.DIR opcode leasing an attenuated RW+Map+Transfer handle to the UEFI GOP framebuffer for `pci.display` or privileged callers.</summary>
        public const uint DirOpAcquireGopFramebuffer = 16U;

        /// <summary>Bit 31 in `CtrlOpAcceptClient` arg0 indicating a trusted Supervisor or privileged Base OS caller.</summary>
        public const uint CallerCapPrivileged = 0x80000000U;

        /// <summary>Privileged console directory opcode requesting an admin provisioning block session on BLK.NVME, BLK.AHCI, or BLK.USB.</summary>
        public const uint DirOpConnectAdminBlock = 25U;

        /// <summary>Privileged console directory opcode granting a read-only leaf VMO for the staged kernel EFI binary (arg0=0) or a Base SIP image tag.</summary>
        public const uint DirOpGetBootImageVmo = 26U;

        /// <summary>Privileged console directory opcode transmitting optional serial echo bytes and draining non-blocking UART RX bytes via Ring 0.</summary>
        public const uint DirOpConsoleSerialIo = 27U;

        /// <summary>Control request flag authorizing non-destructive raw disk inspection and ESP/BasaltFS provisioning on an accepted block session.</summary>
        public const uint CtrlFlagAdminProvision = 1U;

        /// <summary>Control request flag enforcing read-only physical disk lockout during hardware compatibility mode.</summary>
        public const uint CtrlFlagReadOnlyCompat = 2U;

        /// <summary>BootFlags bit 5 indicating read-only hardware compatibility mode (profile=hwcheck).</summary>
        public const byte BootFlagHardwareCompat = 0x20;

        /// <summary>Supervisor control opcode forwarding a linearly transferred client session endpoint and ring VMO to a service.</summary>
        public const uint CtrlOpAcceptClient = 10U;

        /// <summary>Supervisor control opcode forwarding a linearly transferred BLK.USB client session endpoint and ring VMO to XHCI.EXE.</summary>
        public const uint CtrlOpAcceptBlockClient = 11U;

        /// <summary>Supervisor control opcode forwarding a linearly transferred NET.USB packet bridge endpoint and 128 KB ring VMO to XHCI.EXE.</summary>
        public const uint CtrlOpAcceptNetClient = 12U;

        /// <summary>Supervisor control opcode instructing a service to unbind hardware resources and exit cleanly.</summary>
        public const uint CtrlOpShutdown = 254U;

        /// <summary>Block ring opcode querying namespace block count, block size, max pages, and serial word.</summary>
        public const uint BlkOpQueryGeometry = 1U;

        /// <summary>Block ring opcode binding a client-transferred VMO grant into the hardware IOMMU SLPT.</summary>
        public const uint BlkOpRegisterBuffer = 2U;

        /// <summary>Block ring opcode unbinding a previously registered DMA buffer slot and closing its handle.</summary>
        public const uint BlkOpUnregisterBuffer = 3U;

        /// <summary>Block ring opcode performing zero-copy DMA read from LBAs into a registered VMO buffer.</summary>
        public const uint BlkOpReadBlocks = 4U;

        /// <summary>Block ring opcode performing zero-copy DMA write from a registered VMO buffer to LBAs.</summary>
        public const uint BlkOpWriteBlocks = 5U;

        /// <summary>Block ring opcode issuing Flush when volatile write cache is enabled.</summary>
        public const uint BlkOpFlush = 6U;

        /// <summary>Admin provisioning block opcode returning total physical disk sectors, foreign partition count, visible BasaltFS sectors, and serial word.</summary>
        public const uint BlkOpQueryDiskLayout = 10U;

        /// <summary>Admin provisioning block opcode reading raw physical disk sectors into a registered client DMA buffer.</summary>
        public const uint BlkOpReadDiskRaw = 11U;

        /// <summary>Admin provisioning block opcode writing raw physical sectors strictly outside pre-existing foreign GPT partitions.</summary>
        public const uint BlkOpWriteDiskProvision = 12U;

        /// <summary>Admin provisioning block opcode flushing raw physical disk caches after provisioning writes.</summary>
        public const uint BlkOpFlushDiskRaw = 13U;

        /// <summary>Admin provisioning block opcode rescanning the disk GPT to bind a newly created BasaltFS partition extent.</summary>
        public const uint BlkOpRebindBasaltPartition = 14U;

        /// <summary>Admin provisioning block opcode explicitly authorizing whole-disk erase when Arg0 matches EraseDiskConfirmMagic and Arg1 matches total sectors.</summary>
        public const uint BlkOpAuthorizeErase = 15U;

        /// <summary>Guard magic required in Arg0 of BlkOpAuthorizeErase to unlock partition table writes on non-blank non-GPT disks.</summary>
        public const ulong EraseDiskConfirmMagic = 0xE2A5E0D15C00B5A1UL;

        /// <summary>Driver layout classification indicating a read failure or unsupported logical sector size.</summary>
        public const uint DiskLayoutUnreadable = 0U;

        /// <summary>Driver layout classification indicating both the first 1 MB and last 1 MB are entirely zero.</summary>
        public const uint DiskLayoutBlank = 1U;

        /// <summary>Driver layout classification indicating a valid protective MBR and verified GPT with safe trailing metadata.</summary>
        public const uint DiskLayoutGpt = 2U;

        /// <summary>Driver layout classification indicating an MBR partition table without a protective 0xEE entry.</summary>
        public const uint DiskLayoutMbr = 3U;

        /// <summary>Driver layout classification indicating a damaged, unsupported, or unsafe GPT layout.</summary>
        public const uint DiskLayoutGptBad = 4U;

        /// <summary>Driver layout classification indicating non-zero unpartitioned data or whole-disk filesystem contents.</summary>
        public const uint DiskLayoutData = 5U;

        /// <summary>Controlled fault-injection opcode triggering deterministic driver crash for supervised respawn verification.</summary>
        public const uint BlkOpInjectCrashForTest = 255U;

        /// <summary>Guard magic required in Arg0 of BlkOpInjectCrashForTest to authorize controlled crash injection.</summary>
        public const ulong CrashInjectMagic = 0xFA173B00DEADBEEFUL;

        /// <summary>Low 64 bits of the standard UEFI EFI System Partition GPT type GUID.</summary>
        public const ulong EspPartitionGuidLow = 0x11D2F81FC12A7328UL;

        /// <summary>High 64 bits of the standard UEFI EFI System Partition GPT type GUID.</summary>
        public const ulong EspPartitionGuidHigh = 0x3BC93EC9A0004BBAUL;

        /// <summary>Low 64 bits of the dedicated BasaltFS GPT partition type GUID.</summary>
        public const ulong BasaltFsPartitionGuidLow = 0x4F534653BA5A1701UL;

        /// <summary>High 64 bits of the dedicated BasaltFS GPT partition type GUID.</summary>
        public const ulong BasaltFsPartitionGuidHigh = 0x544C415341420080UL;

        /// <summary>Standard 8-byte UEFI GPT header signature ("EFI PART").</summary>
        public const ulong GptHeaderMagic = 0x5452415020494645UL;

        /// <summary>BasaltFS committed superblock magic identifying a dedicated Basalt volume on block 0 or block 1.</summary>
        public const ulong BasaltFsSuperblockMagic = 0xBA5A174653563031UL;

        /// <summary>Byte size of the persistent supervisor-owned RAM-disk fallback VMO (64 MB).</summary>
        public const ulong RamDiskBytes = 67108864UL;

        /// <summary>Default 8-byte ASCII serial identifier reported when NVME.EXE runs on the RAM-disk fallback ("BRAMDISK").</summary>
        public const ulong RamDiskSerialMagic = 0x4B5349444D415242UL;

        /// <summary>8-byte ASCII serial identifier reported by FS.EXE when an unrecognized physical BasaltFS volume was left untouched and temporary memory storage is active ("HELDDISK").</summary>
        public const ulong HeldVolumeSerialMagic = 0x4B534944444C4548UL;

        /// <summary>BasaltFS opcode querying volume block counts, live inode count, and committed superblock generation.</summary>
        public const uint FsOpStatVolume = 1U;

        /// <summary>BasaltFS opcode creating a subdirectory under a parent directory inode.</summary>
        public const uint FsOpMkdir = 2U;

        /// <summary>BasaltFS opcode creating or overwriting a file from a caller-transferred read-only VMO grant.</summary>
        public const uint FsOpWriteFile = 3U;

        /// <summary>BasaltFS opcode opening a file and returning a zero-copy attenuated read-only page-cache VMO grant.</summary>
        public const uint FsOpReadFileRoVmo = 4U;

        /// <summary>BasaltFS opcode listing typed 96-byte directory entry records into a caller-transferred output VMO grant.</summary>
        public const uint FsOpListDir = 5U;

        /// <summary>BasaltFS opcode dropping cached page VMOs and remounting volume metadata from block storage.</summary>
        public const uint FsOpRemountFromDisk = 6U;

        /// <summary>BasaltFS opcode deleting a regular file under a parent directory inode and freeing its disk blocks.</summary>
        public const uint FsOpUnlink = 7U;

        /// <summary>BasaltFS opcode deleting an empty directory under a parent directory inode.</summary>
        public const uint FsOpRmdir = 8U;

        /// <summary>BasaltFS opcode atomically renaming or moving a file or directory inode to a new parent and name.</summary>
        public const uint FsOpRename = 9U;

        /// <summary>BasaltFS opcode formatting a fresh BasaltFS volume on the active block backend when authorized with FormatConfirmMagic.</summary>
        public const uint FsOpFormatVolume = 10U;

        /// <summary>BasaltFS opcode querying the active block backend service tag, capacity, used blocks, and hardware serial word.</summary>
        public const uint FsOpQueryBackend = 11U;

        /// <summary>Confirmation guard magic required in Arg0 of FsOpFormatVolume ("FORMATOK").</summary>
        public const ulong FormatConfirmMagic = 0x4B4F54414D524F46UL;

        /// <summary>BasaltFS opcode minting a subtree-locked attenuated client session over transferred (serverEp, serverRingGrant).</summary>
        public const uint FsOpOpenScopedSession = 12U;

        /// <summary>BasaltFS opcode resolving a relative or absolute UTF-8 path against a base directory inode inside FS.EXE.</summary>
        public const uint FsOpLookupPath = 13U;

        /// <summary>BasaltFS opcode querying inode kind, byte length, content hash, and parent inode identifier.</summary>
        public const uint FsOpStatEntry = 14U;

        /// <summary>BasaltFS opcode listing variable-length 8-byte-aligned UTF-8 directory entries with pagination cursor into an output VMO.</summary>
        public const uint FsOpListDirUtf8 = 15U;

        /// <summary>BasaltFS opcode opening a chunked multi-GB write stream under a parent directory for a leaf UTF-8 filename.</summary>
        public const uint FsOpOpenWriteStream = 16U;

        /// <summary>BasaltFS opcode appending up to 4 MB of chunk bytes from a caller VMO grant to an active write stream.</summary>
        public const uint FsOpWriteStreamChunk = 17U;

        /// <summary>BasaltFS opcode atomically committing a write stream to its directory entry and persisting A/B CoW metadata.</summary>
        public const uint FsOpCommitWriteStream = 18U;

        /// <summary>BasaltFS opcode reading up to 4 MB from an arbitrary byte offset of a regular file into a caller writable VMO grant.</summary>
        public const uint FsOpReadRange = 19U;

        /// <summary>BasaltFS opcode flushing any pending deferred-sync Copy-on-Write transaction atomically to disk.</summary>
        public const uint FsOpSyncVolume = 20U;

        /// <summary>Admin-only BasaltFS opcode setting the allocation group rover hint and returning the mounted allocation group count.</summary>
        public const uint FsOpSetAllocGroupHint = 21U;

        /// <summary>BasaltFS opcode querying 40-bit createdUtcSec and modifiedUtcSec timestamps for an inode inside the caller subtree.</summary>
        public const uint FsOpQueryTimestamps = 22U;

        /// <summary>Admin-only BasaltFS opcode updating the resident FS.EXE UTC wall clock anchor after an SNTP network sync.</summary>
        public const uint FsOpSetUtcClock = 23U;

        /// <summary>Admin-only FS.ROOT opcode mounting a secondary BasaltFS, read-only FAT32, or external KindFsDriver volume at `/volumes/&lt;label&gt;`.</summary>
        public const uint FsOpMountVolume = 24U;

        /// <summary>Admin-only FS.ROOT opcode flushing and unmounting a previously mounted volume at `/volumes/&lt;label&gt;`.</summary>
        public const uint FsOpUnmountVolume = 25U;

        /// <summary>FS.ROOT opcode enumerating active mounted volumes under `/volumes/&lt;label&gt;` into a caller-transferred output VMO grant.</summary>
        public const uint FsOpListMounts = 26U;

        /// <summary>BasaltFS opcode aborting an uncommitted chunked write stream and reclaiming its deferred extents.</summary>
        public const uint FsOpAbortWriteStream = 27U;

        /// <summary>Request flag requesting a read-only mount on `FsOpMountVolume`.</summary>
        public const uint FsFlagMountReadOnly = 16U;

        /// <summary>Request flag indicating `FsOpMountVolume` carries a caller-transferred RAM block device VMO.</summary>
        public const uint FsFlagMountRamVmo = 32U;

        /// <summary>Mount filesystem kind selector requesting automatic superblock/BPB probing.</summary>
        public const uint MountFsKindAuto = 0U;

        /// <summary>Mount filesystem kind selector for a secondary `BasaltFS` volume.</summary>
        public const uint MountFsKindBasaltFs = 1U;

        /// <summary>Mount filesystem kind selector for a read-only `FAT32` volume.</summary>
        public const uint MountFsKindFat32 = 2U;

        /// <summary>Mount filesystem kind selector for an external Ring-3 `KindFsDriver` session endpoint.</summary>
        public const uint MountFsKindExternal = 3U;

        /// <summary>Bit 30 set on synthetic inode identifiers routed to a secondary mounted volume slot under `/volumes/&lt;label&gt;`.</summary>
        public const uint MountedInodeBit = 0x40000000U;

        /// <summary>Fixed byte stride of one mount descriptor record returned by `FsOpListMounts` (64 bytes).</summary>
        public const ulong MountRecordBytes = 64UL;

        /// <summary>Byte offset inside NET.EXE and FS.EXE control rings where Supervisor stages a 128-byte BasaltBootPlatformExt copy prior to launch.</summary>
        public const ulong PlatformExtCtrlRingOffset = 0x900UL;

        /// <summary>Controlled admin-only fault-injection opcode simulating mid-commit power loss tearing and disk remount recovery.</summary>
        public const uint FsOpSimulatePowerLoss = 250U;

        /// <summary>Request flag indicating Name0 holds the session-ring byte offset (&gt;= 0x840) and Name1 holds the UTF-8 path byte length.</summary>
        public const uint FsFlagRingPath = 1U;

        /// <summary>Request flag deferring immediate superblock flush so batched Copy-on-Write updates commit on FsOpSyncVolume or checkpoint.</summary>
        public const uint FsFlagNoSync = 2U;

        /// <summary>Request flag rejecting file creation when an entry with the same name already exists in the parent directory.</summary>
        public const uint FsFlagCreateExclusive = 4U;

        /// <summary>Request flag permitting atomic regular-file replacement during FsOpRename when destination is an existing regular file.</summary>
        public const uint FsFlagReplaceExisting = 8U;

        /// <summary>Byte offset inside each 4 KB SPSC session ring VMO reserved for zero-extra-VMO UTF-8 path arguments (+0x840..+0xFFF).</summary>
        public const ulong RingPathOffset = 0x840UL;

        /// <summary>Maximum byte length of a UTF-8 path stored inside the upper region of a 4 KB session ring VMO.</summary>
        public const uint RingPathMaxBytes = 1024U;

        /// <summary>Maximum byte length of one validated UTF-8 filename component in BasaltFS.</summary>
        public const uint MaxUtf8NameBytes = 255U;

        /// <summary>Scoped FS session right permitting read, lookup, stat, and directory listing inside the session subtree.</summary>
        public const uint FsSessionRightRead = 1U;

        /// <summary>Scoped FS session right permitting file creation, mutation, rename, unlink, and mkdir inside the session subtree.</summary>
        public const uint FsSessionRightWrite = 2U;

        /// <summary>Scoped FS session right permitting volume format, remount, protected system writes, and admin fault-injection gates.</summary>
        public const uint FsSessionRightAdmin = 4U;

        /// <summary>Full root FS session rights bitmask (Read | Write | Admin).</summary>
        public const uint FsSessionRightsAll = 7U;

        /// <summary>Encodes a zero-based mount slot index (`0..3`) and 24-bit local inode into a routed mounted inode identifier.</summary>
        /// <param name="slot">Zero-based mount table slot index (`0..3`).</param>
        /// <param name="localInode">Local inode identifier inside the mounted volume (`1..0xFFFFFF`).</param>
        /// <returns>Routed 32-bit inode identifier with <see cref="MountedInodeBit"/> set.</returns>
        public static uint EncodeMountedInode(int slot, uint localInode)
            => MountedInodeBit | ((uint)(slot + 1) << 24) | (localInode & 0x00FFFFFFU);

        /// <summary>Returns true when <paramref name="inodeId"/> belongs to a secondary mounted volume under `/volumes/&lt;label&gt;`.</summary>
        /// <param name="inodeId">Candidate 32-bit inode identifier.</param>
        /// <returns>True when <see cref="MountedInodeBit"/> is set.</returns>
        public static bool IsMountedInode(uint inodeId) => (inodeId & MountedInodeBit) != 0U;

        /// <summary>Extracts the zero-based mount slot index (`0..3`) from a routed mounted inode identifier, or -1 if invalid.</summary>
        /// <param name="inodeId">Routed 32-bit inode identifier.</param>
        /// <returns>Zero-based mount slot index (`0..3`), or -1 if not a valid mounted inode.</returns>
        public static int DecodeMountedSlot(uint inodeId)
        {
            if ((inodeId & MountedInodeBit) == 0U)
            {
                return -1;
            }
            int encoded = (int)((inodeId >> 24) & 0x3FU);
            if (encoded < 1 || encoded > 4)
            {
                return -1;
            }
            return encoded - 1;
        }

        /// <summary>Extracts the 24-bit local inode identifier from a routed mounted inode identifier.</summary>
        /// <param name="inodeId">Routed 32-bit inode identifier.</param>
        /// <returns>Local 24-bit inode identifier.</returns>
        public static uint DecodeMountedLocalInode(uint inodeId) => inodeId & 0x00FFFFFFU;

        /// <summary>Attempts to read a little-endian 64-bit unsigned integer from <paramref name="buf"/> at <paramref name="off"/> without throwing.</summary>
        /// <param name="buf">Source byte array.</param>
        /// <param name="off">Zero-based starting byte offset.</param>
        /// <param name="value">Receives the decoded 64-bit unsigned integer on success, or 0 on failure.</param>
        /// <returns>True when 8 bytes were readable from <paramref name="buf"/> at <paramref name="off"/>.</returns>
        public static bool TryReadU64Le(byte[] buf, int off, out ulong value)
        {
            if (buf == null || off < 0 || off > (buf.Length - 8))
            {
                value = 0UL;
                return false;
            }
            value = (ulong)buf[off + 0]
                | ((ulong)buf[off + 1] << 8)
                | ((ulong)buf[off + 2] << 16)
                | ((ulong)buf[off + 3] << 24)
                | ((ulong)buf[off + 4] << 32)
                | ((ulong)buf[off + 5] << 40)
                | ((ulong)buf[off + 6] << 48)
                | ((ulong)buf[off + 7] << 56);
            return true;
        }

        /// <summary>Reads a little-endian 64-bit unsigned integer from <paramref name="buf"/> at <paramref name="off"/>, returning 0 when null or out of range.</summary>
        /// <param name="buf">Source byte array.</param>
        /// <param name="off">Zero-based starting byte offset.</param>
        /// <returns>Decoded 64-bit unsigned integer, or 0 when <paramref name="buf"/> is null or out of bounds.</returns>
        public static ulong ReadU64Le(byte[] buf, int off) => TryReadU64Le(buf, off, out ulong val) ? val : 0UL;

        /// <summary>Attempts to write a little-endian 64-bit unsigned integer into <paramref name="buf"/> at <paramref name="off"/> without throwing.</summary>
        /// <param name="buf">Destination byte array.</param>
        /// <param name="off">Zero-based starting byte offset.</param>
        /// <param name="val">64-bit unsigned integer to write.</param>
        /// <returns>True when 8 bytes were written into <paramref name="buf"/> at <paramref name="off"/>.</returns>
        public static bool TryWriteU64Le(byte[] buf, int off, ulong val)
        {
            if (buf == null || off < 0 || off > (buf.Length - 8))
            {
                return false;
            }
            buf[off + 0] = (byte)(val & 0xFFUL);
            buf[off + 1] = (byte)((val >> 8) & 0xFFUL);
            buf[off + 2] = (byte)((val >> 16) & 0xFFUL);
            buf[off + 3] = (byte)((val >> 24) & 0xFFUL);
            buf[off + 4] = (byte)((val >> 32) & 0xFFUL);
            buf[off + 5] = (byte)((val >> 40) & 0xFFUL);
            buf[off + 6] = (byte)((val >> 48) & 0xFFUL);
            buf[off + 7] = (byte)((val >> 56) & 0xFFUL);
            return true;
        }

        /// <summary>Writes a little-endian 64-bit unsigned integer into <paramref name="buf"/> at <paramref name="off"/>, ignoring null or out-of-range buffers.</summary>
        /// <param name="buf">Destination byte array.</param>
        /// <param name="off">Zero-based starting byte offset.</param>
        /// <param name="val">64-bit unsigned integer to write.</param>
        public static void WriteU64Le(byte[] buf, int off, ulong val)
        {
            _ = TryWriteU64Le(buf, off, val);
        }

        /// <summary>Initializes a 4 KB SPSC session ring VMO header and clears its sequence cursors.</summary>
        /// <param name="ringVaddr">Mapped 4 KB virtual base address of the session ring VMO.</param>
        /// <param name="serverEpoch">Initial server epoch counter stored in the ring header.</param>
        public static void InitSessionRing(ulong ringVaddr, uint serverEpoch)
        {
            SipAbi.MemZero(ringVaddr, 4096UL);
            SipAbi.WriteU64(ringVaddr + 0x00UL, SessionRingMagic);
            SipAbi.WriteU32(ringVaddr + 0x18UL, RingSlotMask);
            SipAbi.WriteU32(ringVaddr + 0x1CUL, serverEpoch);
            SipAbi.MemoryFence();
        }

        /// <summary>Enqueues one request slot into <paramref name="ringVaddr"/> and signals <paramref name="ep"/> without waiting for the response.</summary>
        /// <param name="ep">Client channel endpoint handle.</param>
        /// <param name="ringVaddr">Mapped 4 KB session ring virtual base address.</param>
        /// <param name="opCode">Request operation identifier.</param>
        /// <param name="flags">Request flags bitmask.</param>
        /// <param name="reqId">Caller-assigned correlation identifier.</param>
        /// <param name="arg0">First 64-bit argument word.</param>
        /// <param name="arg1">Second 64-bit argument word.</param>
        /// <param name="arg2">Third 64-bit argument word.</param>
        /// <param name="arg3">Fourth 64-bit argument word.</param>
        /// <param name="name0">First 8-byte inline ASCII name chunk.</param>
        /// <param name="name1">Second 8-byte inline ASCII name chunk.</param>
        /// <returns>RpcOk when enqueued and signaled, or an explicit negative RPC error code.</returns>
        public static int SendRequestAndSignal(
            ulong ep,
            ulong ringVaddr,
            uint opCode,
            uint flags,
            ulong reqId,
            ulong arg0,
            ulong arg1,
            ulong arg2,
            ulong arg3,
            ulong name0,
            ulong name1)
        {
            long pSt = SipAbi.WaitSetWait(0UL, ep, 1UL, SipAbi.WaitAny, 0UL, out _);
            if (pSt == 0L)
            {
                pSt = SipAbi.WaitSetWait(0UL, ep, 1UL, SipAbi.WaitAny, 0UL, out _);
            }
            if (pSt == (long)Basalt.Sdk.Abi.BasaltStatus.PeerClosed)
            {
                return RpcErrPeerClosed;
            }
            if (pSt != 0L && pSt != (long)Basalt.Sdk.Abi.BasaltStatus.TimedOut)
            {
                return RpcErrIo;
            }

            uint reqWrite = SipAbi.ReadU32(ringVaddr + 0x08UL);
            uint reqRead = SipAbi.ReadU32(ringVaddr + 0x0CUL);
            if ((reqWrite - reqRead) > RingSlotMask)
            {
                return RpcErrNoSpace;
            }

            ulong slot = ringVaddr + ReqSlotsOffset + ((ulong)(reqWrite & RingSlotMask) * SlotStride);
            SipAbi.WriteU32(slot + 0x00UL, opCode);
            SipAbi.WriteU32(slot + 0x04UL, flags);
            SipAbi.WriteU64(slot + 0x08UL, reqId);
            SipAbi.WriteU64(slot + 0x10UL, arg0);
            SipAbi.WriteU64(slot + 0x18UL, arg1);
            SipAbi.WriteU64(slot + 0x20UL, arg2);
            SipAbi.WriteU64(slot + 0x28UL, arg3);
            SipAbi.WriteU64(slot + 0x30UL, name0);
            SipAbi.WriteU64(slot + 0x38UL, name1);
            SipAbi.WriteU32(ringVaddr + 0x08UL, reqWrite + 1U);

            long sigSt = SipAbi.RingSignal(ep);
            if (sigSt == -10L)
            {
                return RpcErrPeerClosed;
            }
            if (sigSt != 0L)
            {
                return RpcErrIo;
            }
            return RpcOk;
        }

        /// <summary>Enqueues one request slot into <paramref name="ringVaddr"/>, signals <paramref name="ep"/>, and awaits the matching response.</summary>
        /// <param name="ep">Client channel endpoint handle.</param>
        /// <param name="ringVaddr">Mapped 4 KB session ring virtual base address.</param>
        /// <param name="opCode">Request operation identifier.</param>
        /// <param name="flags">Request flags bitmask.</param>
        /// <param name="reqId">Caller-assigned correlation identifier.</param>
        /// <param name="arg0">First 64-bit argument word.</param>
        /// <param name="arg1">Second 64-bit argument word.</param>
        /// <param name="arg2">Third 64-bit argument word.</param>
        /// <param name="arg3">Fourth 64-bit argument word.</param>
        /// <param name="name0">First 8-byte inline ASCII name chunk.</param>
        /// <param name="name1">Second 8-byte inline ASCII name chunk.</param>
        /// <param name="outRes0">Receives response Res0 word.</param>
        /// <param name="outRes1">Receives response Res1 word.</param>
        /// <param name="outRes2">Receives response Res2 word.</param>
        /// <param name="outRes3">Receives response Res3 word.</param>
        /// <returns>Signed RPC status code, or RpcErrPeerClosed (-10) if the peer closed or faulted.</returns>
        public static int CallSessionBlocking(
            ulong ep,
            ulong ringVaddr,
            uint opCode,
            uint flags,
            ulong reqId,
            ulong arg0,
            ulong arg1,
            ulong arg2,
            ulong arg3,
            ulong name0,
            ulong name1,
            out ulong outRes0,
            out ulong outRes1,
            out ulong outRes2,
            out ulong outRes3)
        {
            outRes0 = 0UL;
            outRes1 = 0UL;
            outRes2 = 0UL;
            outRes3 = 0UL;

            int sendSt = SendRequestAndSignal(ep, ringVaddr, opCode, flags, reqId, arg0, arg1, arg2, arg3, name0, name1);
            if (sendSt != RpcOk)
            {
                return sendSt;
            }
            return AwaitResponseBlocking(ep, ringVaddr, reqId, out outRes0, out outRes1, out outRes2, out outRes3);
        }

        /// <summary>Blocks on <paramref name="ep"/> until the next response slot is published in <paramref name="ringVaddr"/>.</summary>
        /// <param name="ep">Client channel endpoint handle.</param>
        /// <param name="ringVaddr">Mapped 4 KB session ring virtual base address.</param>
        /// <param name="expectedReqId">Expected response correlation identifier.</param>
        /// <param name="outRes0">Receives response Res0 word.</param>
        /// <param name="outRes1">Receives response Res1 word.</param>
        /// <param name="outRes2">Receives response Res2 word.</param>
        /// <param name="outRes3">Receives response Res3 word.</param>
        /// <returns>Signed RPC status code, or RpcErrPeerClosed (-10) if the peer closed before responding.</returns>
        public static int AwaitResponseBlocking(
            ulong ep,
            ulong ringVaddr,
            ulong expectedReqId,
            out ulong outRes0,
            out ulong outRes1,
            out ulong outRes2,
            out ulong outRes3)
        {
            outRes0 = 0UL;
            outRes1 = 0UL;
            outRes2 = 0UL;
            outRes3 = 0UL;

            uint respRead = 0U;
            uint respWrite = 0U;
            while (true)
            {
                long wSt = SipAbi.WaitSetWait(0UL, ep, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out _);
                if (wSt == -10L)
                {
                    return RpcErrPeerClosed;
                }
                if (wSt != 0L)
                {
                    return RpcErrIo;
                }
                respRead = SipAbi.ReadU32(ringVaddr + 0x14UL);
                respWrite = SipAbi.ReadU32(ringVaddr + 0x10UL);
                if (respRead != respWrite)
                {
                    break;
                }
                _ = SipAbi.ThreadYield();
            }

            ulong slot = ringVaddr + RespSlotsOffset + ((ulong)(respRead & RingSlotMask) * SlotStride);
            int status = (int)SipAbi.ReadU32(slot + 0x00UL);
            ulong reqId = SipAbi.ReadU64(slot + 0x08UL);
            outRes0 = SipAbi.ReadU64(slot + 0x10UL);
            outRes1 = SipAbi.ReadU64(slot + 0x18UL);
            outRes2 = SipAbi.ReadU64(slot + 0x20UL);
            outRes3 = SipAbi.ReadU64(slot + 0x28UL);
            SipAbi.WriteU32(ringVaddr + 0x14UL, respRead + 1U);

            if (reqId != expectedReqId)
            {
                return RpcErrIo;
            }
            return status;
        }

        /// <summary>Attempts to dequeue one completed response slot from <paramref name="ringVaddr"/> without blocking.</summary>
        /// <param name="ringVaddr">Mapped 4 KB session ring virtual base address.</param>
        /// <param name="outStatus">Receives the signed RPC status code.</param>
        /// <param name="outReqId">Receives the response correlation identifier.</param>
        /// <param name="outRes0">Receives Res0.</param>
        /// <param name="outRes1">Receives Res1.</param>
        /// <param name="outRes2">Receives Res2.</param>
        /// <param name="outRes3">Receives Res3.</param>
        /// <returns>True when a pending response was dequeued and RespReadSeq advanced.</returns>
        public static bool TryPopResponse(
            ulong ringVaddr,
            out int outStatus,
            out ulong outReqId,
            out ulong outRes0,
            out ulong outRes1,
            out ulong outRes2,
            out ulong outRes3)
        {
            outStatus = 0;
            outReqId = 0UL;
            outRes0 = 0UL;
            outRes1 = 0UL;
            outRes2 = 0UL;
            outRes3 = 0UL;
            uint respRead = SipAbi.ReadU32(ringVaddr + 0x14UL);
            uint respWrite = SipAbi.ReadU32(ringVaddr + 0x10UL);
            if (respRead == respWrite)
            {
                return false;
            }
            SipAbi.MemoryFence();
            ulong slot = ringVaddr + RespSlotsOffset + ((ulong)(respRead & RingSlotMask) * SlotStride);
            outStatus = (int)SipAbi.ReadU32(slot + 0x00UL);
            outReqId = SipAbi.ReadU64(slot + 0x08UL);
            outRes0 = SipAbi.ReadU64(slot + 0x10UL);
            outRes1 = SipAbi.ReadU64(slot + 0x18UL);
            outRes2 = SipAbi.ReadU64(slot + 0x20UL);
            outRes3 = SipAbi.ReadU64(slot + 0x28UL);
            SipAbi.WriteU32(ringVaddr + 0x14UL, respRead + 1U);
            return true;
        }

        /// <summary>Attempts to dequeue one unread request slot from <paramref name="ringVaddr"/>.</summary>
        /// <param name="ringVaddr">Mapped 4 KB session ring virtual base address.</param>
        /// <param name="outOpCode">Receives the request opcode.</param>
        /// <param name="outFlags">Receives the request flags.</param>
        /// <param name="outReqId">Receives the request correlation identifier.</param>
        /// <param name="outArg0">Receives Arg0.</param>
        /// <param name="outArg1">Receives Arg1.</param>
        /// <param name="outArg2">Receives Arg2.</param>
        /// <param name="outArg3">Receives Arg3.</param>
        /// <param name="outName0">Receives inline ASCII Name0.</param>
        /// <param name="outName1">Receives inline ASCII Name1.</param>
        /// <returns>True when a pending request was dequeued and ReqReadSeq advanced.</returns>
        public static bool TryPopRequest(
            ulong ringVaddr,
            out uint outOpCode,
            out uint outFlags,
            out ulong outReqId,
            out ulong outArg0,
            out ulong outArg1,
            out ulong outArg2,
            out ulong outArg3,
            out ulong outName0,
            out ulong outName1)
        {
            outOpCode = 0U;
            outFlags = 0U;
            outReqId = 0UL;
            outArg0 = 0UL;
            outArg1 = 0UL;
            outArg2 = 0UL;
            outArg3 = 0UL;
            outName0 = 0UL;
            outName1 = 0UL;

            uint reqRead = SipAbi.ReadU32(ringVaddr + 0x0CUL);
            uint reqWrite = SipAbi.ReadU32(ringVaddr + 0x08UL);
            if (reqRead == reqWrite)
            {
                return false;
            }

            ulong slot = ringVaddr + ReqSlotsOffset + ((ulong)(reqRead & RingSlotMask) * SlotStride);
            outOpCode = SipAbi.ReadU32(slot + 0x00UL);
            outFlags = SipAbi.ReadU32(slot + 0x04UL);
            outReqId = SipAbi.ReadU64(slot + 0x08UL);
            outArg0 = SipAbi.ReadU64(slot + 0x10UL);
            outArg1 = SipAbi.ReadU64(slot + 0x18UL);
            outArg2 = SipAbi.ReadU64(slot + 0x20UL);
            outArg3 = SipAbi.ReadU64(slot + 0x28UL);
            outName0 = SipAbi.ReadU64(slot + 0x30UL);
            outName1 = SipAbi.ReadU64(slot + 0x38UL);
            SipAbi.WriteU32(ringVaddr + 0x0CUL, reqRead + 1U);
            return true;
        }

        /// <summary>Enqueues one response slot into <paramref name="ringVaddr"/> and signals <paramref name="ep"/>.</summary>
        /// <param name="ep">Server channel endpoint handle.</param>
        /// <param name="ringVaddr">Mapped 4 KB session ring virtual base address.</param>
        /// <param name="status">Signed RPC status code.</param>
        /// <param name="reqId">Correlation identifier copied from the request.</param>
        /// <param name="res0">Primary result word.</param>
        /// <param name="res1">Secondary result word.</param>
        /// <param name="res2">Third result word.</param>
        /// <param name="res3">Fourth result word.</param>
        /// <returns>True when the response was published cleanly.</returns>
        public static bool PushResponseAndSignal(
            ulong ep,
            ulong ringVaddr,
            int status,
            ulong reqId,
            ulong res0,
            ulong res1,
            ulong res2,
            ulong res3)
        {
            uint respWrite = SipAbi.ReadU32(ringVaddr + 0x10UL);
            uint respRead = SipAbi.ReadU32(ringVaddr + 0x14UL);
            if ((respWrite - respRead) > RingSlotMask)
            {
                return false;
            }

            ulong slot = ringVaddr + RespSlotsOffset + ((ulong)(respWrite & RingSlotMask) * SlotStride);
            SipAbi.WriteU32(slot + 0x00UL, (uint)status);
            SipAbi.WriteU32(slot + 0x04UL, 0U);
            SipAbi.WriteU64(slot + 0x08UL, reqId);
            SipAbi.WriteU64(slot + 0x10UL, res0);
            SipAbi.WriteU64(slot + 0x18UL, res1);
            SipAbi.WriteU64(slot + 0x20UL, res2);
            SipAbi.WriteU64(slot + 0x28UL, res3);
            SipAbi.WriteU64(slot + 0x30UL, 0UL);
            SipAbi.WriteU64(slot + 0x38UL, 0UL);
            SipAbi.WriteU32(ringVaddr + 0x10UL, respWrite + 1U);
            _ = SipAbi.RingSignal(ep);
            return true;
        }

        /// <summary>Linearly transfers one capability handle over <paramref name="ep"/>, yielding while the inbox is full or busy.</summary>
        /// <param name="ep">Sender channel endpoint handle.</param>
        /// <param name="handle">Packed 64-bit capability handle to transfer linearly.</param>
        /// <returns>True when the linear transfer succeeded.</returns>
        public static bool SendHandleBlocking(ulong ep, ulong handle)
        {
            for (ulong spins = 0UL; spins < 200000UL; spins++)
            {
                long st = SipAbi.HandleTransferSend(ep, handle, out _);
                if (st == 0L)
                {
                    return true;
                }
                if (st != -6L && st != -11L)
                {
                    return false;
                }
                _ = SipAbi.ThreadYield();
            }
            return false;
        }

        /// <summary>Receives one linearly transferred capability handle from <paramref name="ep"/> without blocking an untrusted client channel indefinitely.</summary>
        /// <param name="ep">Receiver channel endpoint handle.</param>
        /// <param name="outHandle">Receives the non-zero transferred capability handle.</param>
        /// <returns>True when a handle was already queued in the endpoint inbox.</returns>
        public static bool TryRecvHandleNonBlocking(ulong ep, out ulong outHandle)
        {
            outHandle = 0UL;
            long st = SipAbi.HandleTransferRecv(ep, out outHandle);
            return st == 0L && outHandle != 0UL;
        }

        /// <summary>Receives one linearly transferred capability handle from <paramref name="ep"/>, blocking via WaitSetWait if empty.</summary>
        /// <param name="ep">Receiver channel endpoint handle.</param>
        /// <param name="outHandle">Receives the non-zero transferred capability handle.</param>
        /// <returns>True when a handle was received before peer closure.</returns>
        public static bool RecvHandleBlocking(ulong ep, out ulong outHandle)
        {
            outHandle = 0UL;
            long st = SipAbi.HandleTransferRecv(ep, out outHandle);
            while (st == -9L)
            {
                long wSt = SipAbi.WaitSetWait(0UL, ep, 1UL, SipAbi.WaitAny, SipAbi.NoDeadline, out _);
                st = SipAbi.HandleTransferRecv(ep, out outHandle);
                if (st == 0L)
                {
                    break;
                }
                if (wSt != 0L && st != -9L)
                {
                    return false;
                }
                if (wSt == -10L)
                {
                    return false;
                }
            }
            return st == 0L && outHandle != 0UL;
        }

        /// <summary>Computes a deterministic 64-bit FNV-1a digest over <paramref name="byteLen"/> bytes starting at <paramref name="vaddr"/>.</summary>
        /// <param name="vaddr">Mapped readable Ring-3 virtual base address.</param>
        /// <param name="byteLen">Exact number of bytes to hash.</param>
        /// <returns>64-bit FNV-1a content hash.</returns>
        public static ulong ComputeFnv1a64(ulong vaddr, ulong byteLen)
            => ComputeFnv1a64Continue(0xCBF29CE484222325UL, vaddr, byteLen);

        /// <summary>Continues a streaming 64-bit FNV-1a digest from <paramref name="seed"/> over <paramref name="byteLen"/> bytes at <paramref name="vaddr"/>.</summary>
        /// <param name="seed">Running 64-bit FNV-1a state.</param>
        /// <param name="vaddr">Mapped readable Ring-3 virtual base address.</param>
        /// <param name="byteLen">Exact number of bytes to fold into the digest.</param>
        /// <returns>Updated 64-bit FNV-1a content hash.</returns>
        public static ulong ComputeFnv1a64Continue(ulong seed, ulong vaddr, ulong byteLen)
        {
            ulong hash = seed;
            for (ulong i = 0UL; i < byteLen; i++)
            {
                ulong b = SipAbi.ReadU8(vaddr + i);
                hash = (hash ^ b) * 0x00000100000001B3UL;
            }
            return hash;
        }

        /// <summary>Copies a UTF-8 path slice into the upper path area of a 4 KB SPSC session ring VMO.</summary>
        /// <param name="ringVaddr">Mapped 4 KB client session ring virtual base address.</param>
        /// <param name="src">Source byte array containing UTF-8 path bytes.</param>
        /// <param name="off">Starting offset inside <paramref name="src"/>.</param>
        /// <param name="len">Byte length to copy (1..1024).</param>
        /// <returns>True when the slice fit inside the ring path buffer and was written cleanly.</returns>
        public static bool WriteRingPathSlice(ulong ringVaddr, byte[] src, int off, int len)
        {
            if (src == null || len <= 0 || (uint)len > RingPathMaxBytes || off < 0 || off > (src.Length - len))
            {
                return false;
            }
            for (int i = 0; i < len; i++)
            {
                SipAbi.WriteU8(ringVaddr + RingPathOffset + (ulong)i, src[off + i]);
            }
            SipAbi.MemoryFence();
            return true;
        }

        /// <summary>Copies a UTF-8 path from mapped Ring-3 memory into the upper path area of a 4 KB SPSC session ring VMO.</summary>
        /// <param name="ringVaddr">Mapped 4 KB client session ring virtual base address.</param>
        /// <param name="srcVaddr">Readable Ring-3 source address.</param>
        /// <param name="byteLen">Byte length to copy (1..1024).</param>
        /// <returns>True when the bytes fit inside the ring path buffer and were copied cleanly.</returns>
        public static bool WriteRingPathMemory(ulong ringVaddr, ulong srcVaddr, uint byteLen)
        {
            if (byteLen == 0U || byteLen > RingPathMaxBytes)
            {
                return false;
            }
            SipAbi.MemCopy(ringVaddr + RingPathOffset, srcVaddr, (ulong)byteLen);
            SipAbi.MemoryFence();
            return true;
        }

        /// <summary>Validates one BasaltFS UTF-8 filename component (1..255 bytes, no NUL, no '/', not '.' or '..', and strictly well-formed UTF-8).</summary>
        /// <param name="vaddr">Mapped readable virtual base address of the filename bytes.</param>
        /// <param name="byteLen">Exact byte length of the filename component.</param>
        /// <returns>True when the byte sequence is a legal BasaltFS component name.</returns>
        public static bool IsValidUtf8Name(ulong vaddr, uint byteLen)
        {
            if (byteLen == 0U || byteLen > MaxUtf8NameBytes)
            {
                return false;
            }
            if (byteLen == 1U && SipAbi.ReadU8(vaddr) == 0x2E)
            {
                return false;
            }
            if (byteLen == 2U && SipAbi.ReadU8(vaddr) == 0x2E && SipAbi.ReadU8(vaddr + 1UL) == 0x2E)
            {
                return false;
            }

            uint i = 0U;
            while (i < byteLen)
            {
                uint b0 = SipAbi.ReadU8(vaddr + (ulong)i);
                if (b0 == 0U || b0 == 0x2FU)
                {
                    return false;
                }
                if (b0 < 0x80U)
                {
                    i++;
                    continue;
                }
                if (b0 >= 0xC2U && b0 <= 0xDFU)
                {
                    if ((i + 1U) >= byteLen)
                    {
                        return false;
                    }
                    uint b1 = SipAbi.ReadU8(vaddr + (ulong)(i + 1U));
                    if ((b1 & 0xC0U) != 0x80U)
                    {
                        return false;
                    }
                    i += 2U;
                    continue;
                }
                if (b0 >= 0xE0U && b0 <= 0xEFU)
                {
                    if ((i + 2U) >= byteLen)
                    {
                        return false;
                    }
                    uint b1 = SipAbi.ReadU8(vaddr + (ulong)(i + 1U));
                    uint b2 = SipAbi.ReadU8(vaddr + (ulong)(i + 2U));
                    if ((b1 & 0xC0U) != 0x80U || (b2 & 0xC0U) != 0x80U)
                    {
                        return false;
                    }
                    if (b0 == 0xE0U && b1 < 0xA0U)
                    {
                        return false;
                    }
                    if (b0 == 0xEDU && b1 >= 0xA0U)
                    {
                        return false;
                    }
                    i += 3U;
                    continue;
                }
                if (b0 >= 0xF0U && b0 <= 0xF4U)
                {
                    if ((i + 3U) >= byteLen)
                    {
                        return false;
                    }
                    uint b1 = SipAbi.ReadU8(vaddr + (ulong)(i + 1U));
                    uint b2 = SipAbi.ReadU8(vaddr + (ulong)(i + 2U));
                    uint b3 = SipAbi.ReadU8(vaddr + (ulong)(i + 3U));
                    if ((b1 & 0xC0U) != 0x80U || (b2 & 0xC0U) != 0x80U || (b3 & 0xC0U) != 0x80U)
                    {
                        return false;
                    }
                    if (b0 == 0xF0U && b1 < 0x90U)
                    {
                        return false;
                    }
                    if (b0 == 0xF4U && b1 >= 0x90U)
                    {
                        return false;
                    }
                    i += 4U;
                    continue;
                }
                return false;
            }
            return true;
        }

        /// <summary>Encodes two 8-byte ASCII name chunks into a 16-byte buffer at <paramref name="dstVaddr"/>.</summary>
        /// <param name="dstVaddr">Writable Ring-3 destination address (at least 16 bytes).</param>
        /// <param name="name0">First 8-byte little-endian ASCII chunk.</param>
        /// <param name="name1">Second 8-byte little-endian ASCII chunk.</param>
        public static void WriteInlineName16(ulong dstVaddr, ulong name0, ulong name1)
        {
            SipAbi.WriteU64(dstVaddr + 0x00UL, name0);
            SipAbi.WriteU64(dstVaddr + 0x08UL, name1);
        }

        /// <summary>Computes the non-null ASCII length of a 16-byte inline name encoded in <paramref name="name0"/> and <paramref name="name1"/>.</summary>
        /// <param name="name0">First 8-byte little-endian ASCII chunk.</param>
        /// <param name="name1">Second 8-byte little-endian ASCII chunk.</param>
        /// <returns>Character count in the range 0..16.</returns>
        public static uint MeasureInlineName16(ulong name0, ulong name1)
        {
            uint len = 0U;
            for (int i = 0; i < 8; i++)
            {
                if (((name0 >> (i * 8)) & 0xFFUL) == 0UL)
                {
                    return len;
                }
                len++;
            }
            for (int i = 0; i < 8; i++)
            {
                if (((name1 >> (i * 8)) & 0xFFUL) == 0UL)
                {
                    return len;
                }
                len++;
            }
            return len;
        }
    }
}
