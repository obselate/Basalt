package Basalt.Sip.PicoHost

import Basalt.Sip.Common

/// Capability-scoped BasaltFS v2 client inside Basalt.Sip.PicoHost enforcing chroot containment, zero-copy RO reads, writable file persistence, unlink, and directory enumeration.
public shared class PicoVfsClient {
    /// Maximum concurrently open foreign file descriptors or Win32 file handles.
    public const MaxOpenFiles int32 = 16

    /// Virtual base address for the pre-brokered 4 KB FS.ROOT session ring.
    private const FsRingBase uint64 = 0x0000007002000000UL

    /// Virtual base address for the 4 KB directory-listing scratch VMO.
    private const DirScratchBase uint64 = 0x0000007002010000UL

    /// Virtual base address for mapped open file VMOs (4 MB stride per slot across 0x70_0400_0000..0x70_0800_0000).
    private const OpenFileMapBase uint64 = 0x0000007004000000UL

    /// Stride in bytes reserved per open file mapping slot (4 MB).
    private const OpenFileSlotStride uint64 = 0x00400000UL

    /// Default writable file backing buffer capacity per open writable handle (512 KB).
    private const WritableBufBytes uint64 = 524288UL

    /// Descriptor kind for an unused slot.
    public const FdKindClosed uint32 = 0U

    /// Descriptor kind for a zero-copy read-only BasaltFS v2 file mapping.
    public const FdKindRoFile uint32 = 1U

    /// Descriptor kind for a buffered writable BasaltFS v2 file committed on flush or close.
    public const FdKindRwFile uint32 = 2U

    /// Descriptor kind for the capability-scoped BasaltFS v2 root directory handle.
    public const FdKindScopedDir uint32 = 3U

    /// Descriptor kind for virtual /dev/null.
    public const FdKindDevNull uint32 = 4U

    /// Descriptor kind for virtual /dev/urandom.
    public const FdKindDevRandom uint32 = 5U

    /// Verified count of denied parent-directory traversal escape attempts ("..").
    public var TraversalDeniedCount uint64 = 0UL

    /// Verified count of writable files flushed and persisted to BasaltFS v2.
    public var WrittenFilesCount uint64 = 0UL

    /// Active FS.ROOT session channel endpoint handle.
    private var _fsEp uint64 = 0UL

    /// Active FS.ROOT 4 KB session ring VMO grant.
    private var _fsRingVmo uint64 = 0UL

    /// Root 4 KB scratch VMO used for FsOpListDir directory enumeration and case-insensitive lookup.
    private var _dirScratchVmo uint64 = 0UL

    /// Capability-scoped directory inode ID restricting all foreign file lookups.
    private var _scopedRootInode uint32 = 0U

    /// Monotonic RPC request correlation counter.
    private var _nextReqId uint64 = 1UL

    /// Deterministic PRNG state backing /dev/urandom reads and getrandom fallback.
    private var _rngState uint64 = 0x9E3779B97F4A7C15UL

    /// Per-slot descriptor kinds (FdKind*).
    private var _fdKind[]uint32 = [16]uint32{}

    /// Per-slot VMO handles backing open files.
    private var _fdVmo[]uint64 = [16]uint64{}

    /// Per-slot exact valid file byte lengths.
    private var _fdByteLen[]uint64 = [16]uint64{}

    /// Per-slot mapped VMO capacity byte lengths.
    private var _fdMapBytes[]uint64 = [16]uint64{}

    /// Per-slot current read, write, or directory entry cursor offsets.
    private var _fdCursor[]uint64 = [16]uint64{}

    /// Per-slot BasaltFS v2 inode identifiers.
    private var _fdInode[]uint64 = [16]uint64{}

    /// Per-slot dirty flags indicating uncommitted writable file mutations.
    private var _fdDirty[]uint32 = [16]uint32{}

    /// Per-slot UTF-8 filename byte lengths (1..255) for BasaltFS v2 writable commits.
    private var _fdNameLen[]uint32 = [16]uint32{}

    /// Flat per-slot UTF-8 filename byte buffer (16 slots x 256 bytes).
    private var _fdNameBuf[]uint8 = [4096]uint8{}

    /// Scratch UTF-8 filename buffer populated under lock 0x08 during Open and Unlink.
    private var _curNameBuf[]uint8 = [256]uint8{}

    /// Case-insensitive match scratch UTF-8 buffer populated under lock 0x08.
    private var _matchNameBuf[]uint8 = [256]uint8{}

    /// Initializes the capability-scoped VFS client with pre-brokered FS.ROOT handles and root inode.
    /// @param fsEp Pre-brokered FS.ROOT session endpoint handle.
    /// @param fsRingVmo Pre-brokered 4 KB FS.ROOT session ring VMO grant.
    /// @param scopedRootInode Authorized directory inode identifier confining all opens.
    /// @returns True when the FS.ROOT ring and directory scratch VMO mapped cleanly.
    public func Initialize(fsEp uint64, fsRingVmo uint64, scopedRootInode uint32) bool {
        _fsEp = fsEp
        _fsRingVmo = fsRingVmo
        _dirScratchVmo = 0UL
        _scopedRootInode = scopedRootInode
        _nextReqId = 1UL
        _rngState = 0x9E3779B97F4A7C15UL ^ uint64(scopedRootInode)
        TraversalDeniedCount = 0UL
        WrittenFilesCount = 0UL

        var i int32 = 0
        while i < MaxOpenFiles {
            _fdKind[i] = FdKindClosed
            _fdVmo[i] = 0UL
            _fdByteLen[i] = 0UL
            _fdMapBytes[i] = 0UL
            _fdCursor[i] = 0UL
            _fdInode[i] = 0UL
            _fdDirty[i] = 0U
            _fdNameLen[i] = 0U
            i = i + 1
        }

        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, fsRingVmo, FsRingBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            return false
        }
        if SipAbi.VmoCreate(4096UL, out _dirScratchVmo) != 0L || SipAbi.VmoMap(
            0UL,
            _dirScratchVmo,
            DirScratchBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if _dirScratchVmo != 0UL {
                let _ = SipAbi.CapRevoke(_dirScratchVmo, 1UL)
                _dirScratchVmo = 0UL
            }
            return false
        }
        return true
    }

    /// Fills <paramref name="byteCount"/> bytes at <paramref name="dstBuf"/> with deterministic SplitMix64 entropy.
    /// @param dstBuf Writable guest destination address.
    /// @param byteCount Number of bytes to fill.
    /// @returns Number of bytes written.
    public func FillRandomBytes(dstBuf uint64, byteCount uint64) uint64 {
        if byteCount == 0UL || byteCount > 65536UL || !PicoVmSpace.IsValidGuestBuffer(dstBuf, byteCount) {
            return 0UL
        }
        PicoSyncTable.AcquireSpinLock(0x08UL)
        var i uint64 = 0UL
        while i < byteCount {
            _rngState = _rngState + 0x9E3779B97F4A7C15UL
            var z = _rngState
            z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9UL
            z = (z ^ (z >> 27)) * 0x94D049BB133111EBUL
            z = z ^ (z >> 31)
            var b uint64 = 0UL
            while b < 8UL && i < byteCount {
                SipAbi.WriteU8(dstBuf + i, uint8((z >> (int32(b) * 8)) & 0xFFUL))
                i = i + 1UL
                b = b + 1UL
            }
        }
        PicoSyncTable.ReleaseSpinLock(0x08UL)
        return byteCount
    }

    /// Opens a read-only file strictly inside ScopedRootInode.
    /// @param pathAddr Guest virtual address of a null-terminated ASCII file path.
    /// @param outSlot Receives the allocated 0-based VFS slot index (0..7).
    /// @returns 0 on success, or negative Linux errno.
    public func OpenReadOnly(pathAddr uint64, out outSlot int32) int64 -> Open(pathAddr, 0UL, false, out outSlot)

    /// Opens a scoped file, directory, /dev/null, or /dev/urandom respecting Linux O_* access and creation flags.
    /// @param pathAddr Guest virtual address of a null-terminated ASCII path.
    /// @param linuxFlags Linux openat flags (O_RDONLY=0, O_WRONLY=1, O_RDWR=2, O_CREAT=0x40, O_TRUNC=0x200, O_APPEND=0x400, O_DIRECTORY=0x10000).
    /// @param caseInsensitive True to lowercase Windows filenames and allow case-insensitive BasaltFS v2 lookup.
    /// @param outSlot Receives the allocated 0-based VFS slot index (0..7).
    /// @returns 0 on success, or negative Linux errno.
    public func Open(pathAddr uint64, linuxFlags uint64, caseInsensitive bool, out outSlot int32) int64 -> OpenCore(
        pathAddr,
        linuxFlags,
        caseInsensitive,
        false,
        out outSlot
    )

    /// Opens a scoped file from a validated PicoHost-internal path buffer (such as PT_INTERP or PE import names inside raw image VMOs).
    /// @param pathAddr Host virtual address of a null-terminated ASCII path.
    /// @param linuxFlags Linux openat flags.
    /// @param caseInsensitive True to allow case-insensitive BasaltFS v2 lookup.
    /// @param outSlot Receives the allocated 0-based VFS slot index (0..7).
    /// @returns 0 on success, or negative Linux errno.
    public func OpenHostPath(
        pathAddr uint64,
        linuxFlags uint64,
        caseInsensitive bool,
        out outSlot int32
    ) int64 -> OpenCore(pathAddr, linuxFlags, caseInsensitive, true, out outSlot)

    /// Shared open implementation enforcing guest address bounds unless <paramref name="allowHostPtr"/> is set for internal image loaders.
    /// @param pathAddr Null-terminated ASCII path pointer.
    /// @param linuxFlags Linux openat flags.
    /// @param caseInsensitive True to allow case-insensitive BasaltFS v2 lookup.
    /// @param allowHostPtr True when <paramref name="pathAddr"/> originates from a validated PicoHost loader mapping.
    /// @param outSlot Receives the allocated 0-based VFS slot index (0..7).
    /// @returns 0 on success, or negative Linux errno.
    private func OpenCore(
        pathAddr uint64,
        linuxFlags uint64,
        caseInsensitive bool,
        allowHostPtr bool,
        out outSlot int32
    ) int64 {
        outSlot = -1
        let pathOk = if allowHostPtr {
            pathAddr >= 0x10000UL
        } else {
            PicoVmSpace.IsValidGuestBuffer(pathAddr, 1UL)
        }
        if !pathOk || _fsEp == 0UL || _scopedRootInode == 0U {
            return -22L
        }

        PicoSyncTable.AcquireSpinLock(0x08UL)
        var nameLen uint32 = 0U
        let cls = ClassifyScopedPathLocked(pathAddr, caseInsensitive, out nameLen)
        if cls < 0L {
            if cls == -13L {
                TraversalDeniedCount = TraversalDeniedCount + 1UL
            }
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return cls
        }

        let slot = FindFreeSlotLocked()
        if slot < 0 {
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return -24L
        }

        if cls == 100L {
            _fdKind[slot] = FdKindDevNull
            _fdCursor[slot] = 0UL
            _fdByteLen[slot] = 0UL
            outSlot = slot
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return 0L
        }
        if cls == 101L {
            _fdKind[slot] = FdKindDevRandom
            _fdCursor[slot] = 0UL
            _fdByteLen[slot] = 0UL
            outSlot = slot
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return 0L
        }
        if cls == 102L {
            _fdKind[slot] = FdKindScopedDir
            _fdInode[slot] = uint64(_scopedRootInode)
            _fdCursor[slot] = 0UL
            _fdByteLen[slot] = 0UL
            outSlot = slot
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return 0L
        }
        if (linuxFlags & 0x10000UL) != 0UL {
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return -20L
        }

        let wantWrite = (linuxFlags & 3UL) != 0UL || (linuxFlags & 0x40UL) != 0UL
        let wantCreate = (linuxFlags & 0x40UL) != 0UL
        let wantTrunc = (linuxFlags & 0x200UL) != 0UL
        let wantAppend = (linuxFlags & 0x400UL) != 0UL

        if wantWrite {
            var rwVmo uint64 = 0UL
            var mapped uint64 = 0UL
            let mapAddr = OpenFileMapBase + (uint64(slot) * OpenFileSlotStride)
            if SipAbi.VmoCreate(WritableBufBytes, out rwVmo) != 0L || SipAbi.VmoMap(
                0UL,
                rwVmo,
                mapAddr,
                0UL,
                WritableBufBytes,
                SipAbi.ProtReadWrite,
                out mapped
            ) != 0L {
                if rwVmo != 0UL {
                    let _ = SipAbi.CapRevoke(rwVmo, 1UL)
                }
                PicoSyncTable.ReleaseSpinLock(0x08UL)
                return -12L
            }

            var existingInode uint64 = 0UL
            var existingLen uint64 = 0UL
            var loadedExisting = false
            if !wantTrunc {
                var tmpRoVmo uint64 = 0UL
                let rdSt = OpenFsReadOnlyUtf8Locked(
                    _curNameBuf,
                    nameLen,
                    out tmpRoVmo,
                    out existingInode,
                    out existingLen
                )
                if rdSt == 0L && tmpRoVmo != 0UL {
                    if existingLen > WritableBufBytes {
                        let _ = SipAbi.CapRevoke(tmpRoVmo, 1UL)
                        let _ = SipAbi.VmoUnmap(0UL, rwVmo, mapAddr, 0UL, WritableBufBytes)
                        let _ = SipAbi.CapRevoke(rwVmo, 1UL)
                        PicoSyncTable.ReleaseSpinLock(0x08UL)
                        return -27L
                    }
                    let copyMapBytes = (existingLen + 4095UL) & ElfPeGuestLoader.PageMask
                    var tmpMapped uint64 = 0UL
                    if SipAbi.VmoMap(
                        0UL,
                        tmpRoVmo,
                        ElfPeGuestLoader.LoaderScratchBase,
                        0UL,
                        copyMapBytes,
                        SipAbi.ProtRead,
                        out tmpMapped
                    ) == 0L {
                        SipAbi.MemCopy(mapAddr, ElfPeGuestLoader.LoaderScratchBase, existingLen)
                        let _ = SipAbi.VmoUnmap(0UL, tmpRoVmo, ElfPeGuestLoader.LoaderScratchBase, 0UL, copyMapBytes)
                        loadedExisting = true
                    }
                    let _ = SipAbi.CapRevoke(tmpRoVmo, 1UL)
                } else if !wantCreate {
                    let _ = SipAbi.VmoUnmap(0UL, rwVmo, mapAddr, 0UL, WritableBufBytes)
                    let _ = SipAbi.CapRevoke(rwVmo, 1UL)
                    PicoSyncTable.ReleaseSpinLock(0x08UL)
                    return -2L
                }
            }

            _fdKind[slot] = FdKindRwFile
            _fdVmo[slot] = rwVmo
            _fdByteLen[slot] = if loadedExisting {
                existingLen
            } else {
                0UL
            }
            _fdMapBytes[slot] = WritableBufBytes
            _fdCursor[slot] = if wantAppend {
                _fdByteLen[slot]
            } else {
                0UL
            }
            _fdInode[slot] = existingInode
            _fdDirty[slot] = if wantCreate || wantTrunc {
                1U
            } else {
                0U
            }
            StoreSlotNameLocked(slot, _curNameBuf, nameLen)
            outSlot = slot
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return 0L
        }

        var roVmo uint64 = 0UL
        var fileInode uint64 = 0UL
        var fileLen uint64 = 0UL
        var rdSt = OpenFsReadOnlyUtf8Locked(_curNameBuf, nameLen, out roVmo, out fileInode, out fileLen)
        if rdSt != 0L && caseInsensitive {
            var matchedLen uint32 = 0U
            if TryFindCaseInsensitiveUtf8Locked(_curNameBuf, nameLen, out matchedLen) {
                rdSt = OpenFsReadOnlyUtf8Locked(_matchNameBuf, matchedLen, out roVmo, out fileInode, out fileLen)
                if rdSt == 0L {
                    var mi uint32 = 0U
                    while mi < matchedLen {
                        _curNameBuf[int32(mi)] = _matchNameBuf[int32(mi)]
                        mi = mi + 1U
                    }
                    nameLen = matchedLen
                }
            }
        }
        if rdSt != 0L || roVmo == 0UL || fileLen == 0UL {
            if roVmo != 0UL {
                let _ = SipAbi.CapRevoke(roVmo, 1UL)
            }
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return -2L
        }

        let mapBytes = (fileLen + 4095UL) & ElfPeGuestLoader.PageMask
        if mapBytes == 0UL || mapBytes > OpenFileSlotStride {
            let _ = SipAbi.CapRevoke(roVmo, 1UL)
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return -27L
        }

        let mapAddr = OpenFileMapBase + (uint64(slot) * OpenFileSlotStride)
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, roVmo, mapAddr, 0UL, mapBytes, SipAbi.ProtRead, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(roVmo, 1UL)
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return -12L
        }

        _fdKind[slot] = FdKindRoFile
        _fdVmo[slot] = roVmo
        _fdByteLen[slot] = fileLen
        _fdMapBytes[slot] = mapBytes
        _fdCursor[slot] = 0UL
        _fdInode[slot] = fileInode
        _fdDirty[slot] = 0U
        StoreSlotNameLocked(slot, _curNameBuf, nameLen)
        outSlot = slot
        PicoSyncTable.ReleaseSpinLock(0x08UL)
        return 0L
    }

    /// Returns the mapped virtual base address and exact byte length of an open file slot (used for in-process user-mode PE DLL loading).
    /// @param slot Zero-based VFS slot index (0..7).
    /// @param outBaseAddr Receives the mapped virtual base address inside OpenFileMapBase.
    /// @param outByteLen Receives the exact file byte length.
    /// @returns True when <paramref name="slot"/> is an open file mapping.
    public func TryGetMappedView(slot int32, out outBaseAddr uint64, out outByteLen uint64) bool {
        outBaseAddr = 0UL
        outByteLen = 0UL
        if slot < 0 || slot >= MaxOpenFiles {
            return false
        }
        PicoSyncTable.AcquireSpinLock(0x08UL)
        if _fdKind[slot] != FdKindRoFile && _fdKind[slot] != FdKindRwFile {
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return false
        }
        outBaseAddr = OpenFileMapBase + (uint64(slot) * OpenFileSlotStride)
        outByteLen = _fdByteLen[slot]
        PicoSyncTable.ReleaseSpinLock(0x08UL)
        return true
    }

    /// Reads up to <paramref name="count"/> bytes from open file <paramref name="slot"/> into <paramref name="dstBuf"/> and advances the cursor.
    /// @param slot Zero-based VFS file slot index (0..7).
    /// @param dstBuf Guest writable destination buffer address.
    /// @param count Maximum bytes to read.
    /// @returns Number of bytes read, or a negative Linux errno.
    public func Read(slot int32, dstBuf uint64, count uint64) int64 {
        if slot < 0 || slot >= MaxOpenFiles || !PicoVmSpace.IsValidGuestBuffer(dstBuf, count) {
            return -9L
        }
        PicoSyncTable.AcquireSpinLock(0x08UL)
        let kind = _fdKind[slot]
        if kind == FdKindClosed {
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return -9L
        }
        if kind == FdKindDevNull {
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return 0L
        }
        if kind == FdKindDevRandom {
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return int64(FillRandomBytes(dstBuf, count))
        }
        if kind == FdKindScopedDir {
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return -21L
        }
        let cur = _fdCursor[slot]
        let total = _fdByteLen[slot]
        if cur >= total || count == 0UL {
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return 0L
        }
        var toRead = total - cur
        if toRead > count {
            toRead = count
        }
        let srcAddr = OpenFileMapBase + (uint64(slot) * OpenFileSlotStride) + cur
        SipAbi.MemCopy(dstBuf, srcAddr, toRead)
        _fdCursor[slot] = cur + toRead
        PicoSyncTable.ReleaseSpinLock(0x08UL)
        return int64(toRead)
    }

    /// Reads up to <paramref name="count"/> bytes from open file <paramref name="slot"/> at <paramref name="offset"/> without moving the cursor.
    /// @param slot Zero-based VFS file slot index (0..7).
    /// @param dstBuf Guest writable destination buffer address.
    /// @param count Maximum bytes to read.
    /// @param offset Absolute byte offset inside the file.
    /// @returns Number of bytes read, or a negative Linux errno.
    public func PRead(slot int32, dstBuf uint64, count uint64, offset uint64) int64 {
        if slot < 0 || slot >= MaxOpenFiles || !PicoVmSpace.IsValidGuestBuffer(dstBuf, count) {
            return -9L
        }
        PicoSyncTable.AcquireSpinLock(0x08UL)
        if _fdKind[slot] != FdKindRoFile && _fdKind[slot] != FdKindRwFile {
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return -9L
        }
        let total = _fdByteLen[slot]
        if offset >= total || count == 0UL {
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return 0L
        }
        var toRead = total - offset
        if toRead > count {
            toRead = count
        }
        let srcAddr = OpenFileMapBase + (uint64(slot) * OpenFileSlotStride) + offset
        SipAbi.MemCopy(dstBuf, srcAddr, toRead)
        PicoSyncTable.ReleaseSpinLock(0x08UL)
        return int64(toRead)
    }

    /// Writes up to <paramref name="count"/> bytes from <paramref name="srcBuf"/> into open writable file <paramref name="slot"/> and advances the cursor.
    /// @param slot Zero-based VFS file slot index (0..7).
    /// @param srcBuf Guest readable source buffer address.
    /// @param count Byte count to write.
    /// @returns Number of bytes written, or a negative Linux errno.
    public func Write(slot int32, srcBuf uint64, count uint64) int64 {
        if slot < 0 || slot >= MaxOpenFiles || !PicoVmSpace.IsValidGuestBuffer(srcBuf, count) {
            return -9L
        }
        PicoSyncTable.AcquireSpinLock(0x08UL)
        let kind = _fdKind[slot]
        if kind == FdKindDevNull {
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return int64(count)
        }
        if kind != FdKindRwFile {
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return -9L
        }
        if count == 0UL {
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return 0L
        }
        let cur = _fdCursor[slot]
        let cap = _fdMapBytes[slot]
        if cur >= cap {
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return -28L
        }
        var toWrite = count
        if toWrite > (cap - cur) {
            toWrite = cap - cur
        }
        let dstAddr = OpenFileMapBase + (uint64(slot) * OpenFileSlotStride) + cur
        SipAbi.MemCopy(dstAddr, srcBuf, toWrite)
        _fdCursor[slot] = cur + toWrite
        if _fdCursor[slot] > _fdByteLen[slot] {
            _fdByteLen[slot] = _fdCursor[slot]
        }
        _fdDirty[slot] = 1U
        PicoSyncTable.ReleaseSpinLock(0x08UL)
        return int64(toWrite)
    }

    /// Writes up to <paramref name="count"/> bytes from <paramref name="srcBuf"/> into open writable file <paramref name="slot"/> at <paramref name="offset"/>.
    /// @param slot Zero-based VFS file slot index (0..7).
    /// @param srcBuf Guest readable source buffer address.
    /// @param count Byte count to write.
    /// @param offset Absolute byte offset inside the file.
    /// @returns Number of bytes written, or a negative Linux errno.
    public func PWrite(slot int32, srcBuf uint64, count uint64, offset uint64) int64 {
        if slot < 0 || slot >= MaxOpenFiles || !PicoVmSpace.IsValidGuestBuffer(srcBuf, count) {
            return -9L
        }
        PicoSyncTable.AcquireSpinLock(0x08UL)
        if _fdKind[slot] != FdKindRwFile {
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return -9L
        }
        let cap = _fdMapBytes[slot]
        if offset >= cap {
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return -28L
        }
        var toWrite = count
        if toWrite > (cap - offset) {
            toWrite = cap - offset
        }
        let dstAddr = OpenFileMapBase + (uint64(slot) * OpenFileSlotStride) + offset
        SipAbi.MemCopy(dstAddr, srcBuf, toWrite)
        if offset + toWrite > _fdByteLen[slot] {
            _fdByteLen[slot] = offset + toWrite
        }
        _fdDirty[slot] = 1U
        PicoSyncTable.ReleaseSpinLock(0x08UL)
        return int64(toWrite)
    }

    /// Commits any dirty buffered mutations on open writable file <paramref name="slot"/> atomically to BasaltFS v2 via FsOpWriteFile.
    /// @param slot Zero-based VFS file slot index (0..7).
    /// @returns 0 on success, or a negative Linux errno.
    public func Flush(slot int32) int64 {
        if slot < 0 || slot >= MaxOpenFiles {
            return -9L
        }
        PicoSyncTable.AcquireSpinLock(0x08UL)
        let st = FlushLocked(slot)
        PicoSyncTable.ReleaseSpinLock(0x08UL)
        return st
    }

    /// Commits all dirty open writable file slots to BasaltFS v2 prior to publishing guest exit telemetry.
    public func FlushAll() void {
        PicoSyncTable.AcquireSpinLock(0x08UL)
        var i int32 = 0
        while i < MaxOpenFiles {
            if _fdKind[i] == FdKindRwFile {
                let _ = FlushLocked(i)
            }
            i = i + 1
        }
        PicoSyncTable.ReleaseSpinLock(0x08UL)
    }

    /// Deletes a scoped regular file inside ScopedRootInode via FsOpUnlink while enforcing traversal containment.
    /// @param pathAddr Guest virtual address of null-terminated ASCII path.
    /// @param caseInsensitive True for Windows case-insensitive lookup.
    /// @returns 0 on success, -13 (-EACCES) on traversal escape, or -2 (-ENOENT) if absent.
    public func Unlink(pathAddr uint64, caseInsensitive bool) int64 {
        if !PicoVmSpace.IsValidGuestBuffer(pathAddr, 1UL) || _fsEp == 0UL || _scopedRootInode == 0U {
            return -22L
        }
        PicoSyncTable.AcquireSpinLock(0x08UL)
        var nameLen uint32 = 0U
        let cls = ClassifyScopedPathLocked(pathAddr, caseInsensitive, out nameLen)
        if cls < 0L {
            if cls == -13L {
                TraversalDeniedCount = TraversalDeniedCount + 1UL
            }
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return cls
        }
        if cls != 0L {
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return -13L
        }

        if !SipServiceProtocol.WriteRingPathSlice(FsRingBase, _curNameBuf, 0, int32(nameLen)) {
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return -22L
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _fsEp,
            FsRingBase,
            SipServiceProtocol.FsOpUnlink,
            SipServiceProtocol.FsFlagRingPath,
            AllocReqIdLocked(),
            uint64(_scopedRootInode),
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(nameLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        PicoSyncTable.ReleaseSpinLock(0x08UL)
        if st == SipServiceProtocol.RpcOk {
            return 0L
        }
        if st == SipServiceProtocol.RpcErrNotFound {
            return -2L
        }
        return -5L
    }

    /// Repositions the read or write cursor of open file <paramref name="slot"/>.
    /// @param slot Zero-based VFS file slot index (0..7).
    /// @param offset Signed seek offset.
    /// @param whence Seek origin (0=SEEK_SET, 1=SEEK_CUR, 2=SEEK_END).
    /// @returns Updated file offset, or a negative Linux errno.
    public func Seek(slot int32, offset int64, whence uint64) int64 {
        if slot < 0 || slot >= MaxOpenFiles {
            return -9L
        }
        PicoSyncTable.AcquireSpinLock(0x08UL)
        if _fdKind[slot] == FdKindClosed {
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return -9L
        }
        var basePos int64 = 0L
        if whence == 0UL {
            basePos = 0L
        } else if whence == 1UL {
            basePos = int64(_fdCursor[slot])
        } else if whence == 2UL {
            basePos = int64(_fdByteLen[slot])
        } else {
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return -22L
        }
        let nextPos = basePos + offset
        if nextPos < 0L {
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return -22L
        }
        _fdCursor[slot] = uint64(nextPos)
        PicoSyncTable.ReleaseSpinLock(0x08UL)
        return nextPos
    }

    /// Returns the exact byte length of open file <paramref name="slot"/>.
    /// @param slot Zero-based VFS file slot index (0..7).
    /// @param outSize Receives the exact byte length.
    /// @returns True when <paramref name="slot"/> is open.
    public func TryGetFileSize(slot int32, out outSize uint64) bool {
        outSize = 0UL
        if slot < 0 || slot >= MaxOpenFiles {
            return false
        }
        PicoSyncTable.AcquireSpinLock(0x08UL)
        if _fdKind[slot] == FdKindClosed {
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return false
        }
        outSize = _fdByteLen[slot]
        PicoSyncTable.ReleaseSpinLock(0x08UL)
        return true
    }

    /// Retrieves descriptor kind, inode identifier, and byte size for an open VFS slot.
    /// @param slot Zero-based VFS slot index (0..7).
    /// @param outKind Receives the FdKind* value.
    /// @param outInode Receives the BasaltFS v2 inode identifier.
    /// @param outSize Receives the exact file byte length.
    /// @returns True when <paramref name="slot"/> is open.
    public func TryStatSlot(slot int32, out outKind uint32, out outInode uint64, out outSize uint64) bool {
        outKind = FdKindClosed
        outInode = 0UL
        outSize = 0UL
        if slot < 0 || slot >= MaxOpenFiles {
            return false
        }
        PicoSyncTable.AcquireSpinLock(0x08UL)
        let k = _fdKind[slot]
        if k == FdKindClosed {
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return false
        }
        outKind = k
        outInode = _fdInode[slot]
        outSize = _fdByteLen[slot]
        PicoSyncTable.ReleaseSpinLock(0x08UL)
        return true
    }

    /// Queries metadata for a scoped path without keeping a file descriptor open.
    /// @param pathAddr Guest virtual address of a null-terminated ASCII path.
    /// @param outKind Receives FdKindScopedDir, FdKindRoFile, FdKindDevNull, or FdKindDevRandom.
    /// @param outInode Receives the BasaltFS v2 inode identifier.
    /// @param outSize Receives the exact file byte length.
    /// @returns 0 on success, or negative Linux errno.
    public func StatPath(pathAddr uint64, out outKind uint32, out outInode uint64, out outSize uint64) int64 {
        outKind = FdKindClosed
        outInode = 0UL
        outSize = 0UL
        if !PicoVmSpace.IsValidGuestBuffer(pathAddr, 1UL) || _fsEp == 0UL || _scopedRootInode == 0U {
            return -22L
        }
        PicoSyncTable.AcquireSpinLock(0x08UL)
        var nameLen uint32 = 0U
        let cls = ClassifyScopedPathLocked(pathAddr, false, out nameLen)
        if cls < 0L {
            if cls == -13L {
                TraversalDeniedCount = TraversalDeniedCount + 1UL
            }
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return cls
        }
        if cls == 100L {
            outKind = FdKindDevNull
            outInode = 9001UL
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return 0L
        }
        if cls == 101L {
            outKind = FdKindDevRandom
            outInode = 9002UL
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return 0L
        }
        if cls == 102L {
            outKind = FdKindScopedDir
            outInode = uint64(_scopedRootInode)
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return 0L
        }

        if !SipServiceProtocol.WriteRingPathSlice(FsRingBase, _curNameBuf, 0, int32(nameLen)) {
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return -22L
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _fsEp,
            FsRingBase,
            SipServiceProtocol.FsOpLookupPath,
            SipServiceProtocol.FsFlagRingPath,
            AllocReqIdLocked(),
            uint64(_scopedRootInode),
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(nameLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        PicoSyncTable.ReleaseSpinLock(0x08UL)
        if st != SipServiceProtocol.RpcOk || r0 == 0UL {
            return -2L
        }
        let fsKind = uint32(r2 & 0xFFFFUL)
        outKind = if fsKind == 1U {
            FdKindScopedDir
        } else {
            FdKindRoFile
        }
        outInode = r0
        outSize = r3
        return 0L
    }

    /// Formats directory entries for an open scoped directory descriptor into standard Linux linux_dirent64 records.
    /// @param slot Zero-based VFS slot index referencing an open FdKindScopedDir descriptor.
    /// @param dstBuf Writable guest destination buffer for linux_dirent64 records.
    /// @param maxBytes Maximum destination buffer byte size.
    /// @returns Number of bytes written (0 at end of directory), or a negative Linux errno.
    public func GetDents64(slot int32, dstBuf uint64, maxBytes uint64) int64 {
        if slot < 0 || slot >= MaxOpenFiles || !PicoVmSpace.IsValidGuestBuffer(dstBuf, maxBytes) {
            return -9L
        }
        PicoSyncTable.AcquireSpinLock(0x08UL)
        if _fdKind[slot] != FdKindScopedDir {
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return -20L
        }
        var count uint64 = 0UL
        if !ListScopedDirIntoScratchLocked(out count) {
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return -5L
        }

        var cursor = _fdCursor[slot]
        var written uint64 = 0UL
        while cursor < count {
            let rec = DirScratchBase + (cursor * 64UL)
            let ino = uint64(SipAbi.ReadU32(rec + 0x00UL))
            let fsKind = SipAbi.ReadU32(rec + 0x04UL)
            let nameLen = uint64(SipAbi.ReadU32(rec + 0x0CUL))
            if nameLen == 0UL || nameLen > 16UL {
                cursor = cursor + 1UL
                continue
            }
            let reclen = (19UL + nameLen + 1UL + 7UL) & 0xFFFFFFFFFFFFFFF8UL
            if written + reclen > maxBytes {
                break
            }
            let dst = dstBuf + written
            SipAbi.MemZero(dst, reclen)
            SipAbi.WriteU64(dst + 0x00UL, ino)
            SipAbi.WriteU64(dst + 0x08UL, cursor + 1UL)
            SipAbi.WriteU16(dst + 0x10UL, uint16(reclen))
            let dType = if fsKind == 1U {
                uint8(4U)
            } else {
                uint8(8U)
            }
            SipAbi.WriteU8(dst + 0x12UL, dType)
            SipAbi.MemCopy(dst + 0x13UL, rec + 0x28UL, nameLen)
            SipAbi.WriteU8(dst + 0x13UL + nameLen, 0U)
            written = written + reclen
            cursor = cursor + 1UL
        }
        _fdCursor[slot] = cursor
        PicoSyncTable.ReleaseSpinLock(0x08UL)
        return int64(written)
    }

    /// Zero-copy maps a page-aligned read-only view of open file <paramref name="slot"/> at <paramref name="targetVirt"/>.
    /// @param slot Zero-based VFS file slot index (0..7).
    /// @param targetVirt Target 4 KB-aligned guest virtual base address.
    /// @param fileOffset Page-aligned byte offset inside the file VMO.
    /// @param mapBytes Page-aligned byte length to map read-only.
    /// @param outVmoHandle Receives the VMO handle mapped at <paramref name="targetVirt"/>.
    /// @returns True when the zero-copy read-only mapping succeeded.
    public func MapFileReadOnlyAt(
        slot int32,
        targetVirt uint64,
        fileOffset uint64,
        mapBytes uint64,
        out outVmoHandle uint64
    ) bool {
        outVmoHandle = 0UL
        if slot < 0 ||
            slot >= MaxOpenFiles ||
            (fileOffset & 4095UL) != 0UL ||
            (mapBytes & 4095UL) != 0UL ||
            mapBytes == 0UL {
            return false
        }
        PicoSyncTable.AcquireSpinLock(0x08UL)
        if (_fdKind[slot] != FdKindRoFile && _fdKind[slot] != FdKindRwFile) ||
            (fileOffset + mapBytes) > _fdMapBytes[slot] {
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return false
        }
        let vmo = _fdVmo[slot]
        var mapped uint64 = 0UL
        let st = SipAbi.VmoMap(0UL, vmo, targetVirt, fileOffset, mapBytes, SipAbi.ProtRead, out mapped)
        PicoSyncTable.ReleaseSpinLock(0x08UL)
        if st != 0L {
            return false
        }
        outVmoHandle = vmo
        return true
    }

    /// Closes open file <paramref name="slot"/>, committing any dirty writable file to BasaltFS v2 before releasing its mapping and VMO.
    /// @param slot Zero-based VFS file slot index (0..7).
    /// @returns True when the slot was open and closed cleanly.
    public func Close(slot int32) bool {
        if slot < 0 || slot >= MaxOpenFiles {
            return false
        }
        PicoSyncTable.AcquireSpinLock(0x08UL)
        let kind = _fdKind[slot]
        if kind == FdKindClosed {
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return false
        }
        var flushOk = true
        if kind == FdKindRwFile {
            flushOk = FlushLocked(slot) == 0L
        }
        if (kind == FdKindRoFile || kind == FdKindRwFile) && _fdVmo[slot] != 0UL {
            let mapAddr = OpenFileMapBase + (uint64(slot) * OpenFileSlotStride)
            let _ = SipAbi.VmoUnmap(0UL, _fdVmo[slot], mapAddr, 0UL, _fdMapBytes[slot])
            let _ = SipAbi.CapRevoke(_fdVmo[slot], 1UL)
        }
        _fdKind[slot] = FdKindClosed
        _fdVmo[slot] = 0UL
        _fdByteLen[slot] = 0UL
        _fdMapBytes[slot] = 0UL
        _fdCursor[slot] = 0UL
        _fdInode[slot] = 0UL
        _fdDirty[slot] = 0U
        _fdNameLen[slot] = 0U
        PicoSyncTable.ReleaseSpinLock(0x08UL)
        return flushOk
    }

    /// Closes all open VFS files, unmaps the scratch and FS.ROOT rings, and revokes all handles.
    public func Shutdown() void {
        var i int32 = 0
        while i < MaxOpenFiles {
            if _fdKind[i] != FdKindClosed {
                let _ = Close(i)
            }
            i = i + 1
        }
        if _dirScratchVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _dirScratchVmo, DirScratchBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_dirScratchVmo, 1UL)
            _dirScratchVmo = 0UL
        }
        if _fsEp != 0UL {
            let _ = SipAbi.CapRevoke(_fsEp, 0UL)
            _fsEp = 0UL
        }
        if _fsRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _fsRingVmo, FsRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_fsRingVmo, 1UL)
            _fsRingVmo = 0UL
        }
    }

    /// Commits a dirty writable file slot to BasaltFS v2 via FsOpWriteFile while holding lock 0x08.
    /// @param slot Zero-based VFS file slot index.
    /// @returns 0 on success, or negative Linux errno.
    private func FlushLocked(slot int32) int64 {
        if _fdKind[slot] != FdKindRwFile {
            return 0L
        }
        if _fdDirty[slot] == 0U || _fdByteLen[slot] == 0UL {
            return 0L
        }
        let nLen = _fdNameLen[slot]
        if nLen == 0U || !SipServiceProtocol.WriteRingPathSlice(FsRingBase, _fdNameBuf, slot * 256, int32(nLen)) {
            return -22L
        }
        var roGrant uint64 = 0UL
        let roRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoGrant(_fdVmo[slot], roRights, out roGrant) != 0L {
            return -12L
        }
        if !SipServiceProtocol.SendHandleBlocking(_fsEp, roGrant) {
            let _ = SipAbi.CapRevoke(roGrant, 1UL)
            return -5L
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let wrSt = SipServiceProtocol.CallSessionBlocking(
            _fsEp,
            FsRingBase,
            SipServiceProtocol.FsOpWriteFile,
            SipServiceProtocol.FsFlagRingPath,
            AllocReqIdLocked(),
            uint64(_scopedRootInode),
            _fdByteLen[slot],
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(nLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        if wrSt != SipServiceProtocol.RpcOk {
            return -5L
        }
        _fdInode[slot] = r0
        _fdDirty[slot] = 0U
        WrittenFilesCount = WrittenFilesCount + 1UL
        return 0L
    }

    /// Stores a validated 1..255 byte UTF-8 filename into per-slot storage while holding lock 0x08.
    /// @param slot Zero-based VFS file slot index.
    /// @param nameBuf Source UTF-8 byte array.
    /// @param nameLen Byte length (1..255).
    private func StoreSlotNameLocked(slot int32, nameBuf[]uint8, nameLen uint32) void {
        _fdNameLen[slot] = nameLen
        let dstBase = slot * 256
        var i uint32 = 0U
        while i < nameLen && i < 255U {
            _fdNameBuf[dstBase + int32(i)] = nameBuf[int32(i)]
            i = i + 1U
        }
    }

    /// Opens a file read-only from BasaltFS v2 by 1..255 byte UTF-8 filename inside ScopedRootInode while holding lock 0x08.
    /// @param nameBuf Source UTF-8 filename buffer.
    /// @param nameLen Byte length (1..255).
    /// @param outRoVmo Receives the zero-copy read-only VMO grant handle.
    /// @param outInode Receives the opened file inode identifier.
    /// @param outByteLen Receives the exact file byte length.
    /// @returns 0 on success, or negative Linux errno.
    private func OpenFsReadOnlyUtf8Locked(
        nameBuf[]uint8,
        nameLen uint32,
        out outRoVmo uint64,
        out outInode uint64,
        out outByteLen uint64
    ) int64 {
        outRoVmo = 0UL
        outInode = 0UL
        outByteLen = 0UL
        if nameLen == 0U || !SipServiceProtocol.WriteRingPathSlice(FsRingBase, nameBuf, 0, int32(nameLen)) {
            return -22L
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let rdSt = SipServiceProtocol.CallSessionBlocking(
            _fsEp,
            FsRingBase,
            SipServiceProtocol.FsOpReadFileRoVmo,
            SipServiceProtocol.FsFlagRingPath,
            AllocReqIdLocked(),
            uint64(_scopedRootInode),
            0UL,
            0UL,
            0UL,
            SipServiceProtocol.RingPathOffset,
            uint64(nameLen),
            out r0,
            out r1,
            out r2,
            out r3
        )
        if rdSt != SipServiceProtocol.RpcOk || r1 == 0UL {
            return -2L
        }
        var roVmo uint64 = 0UL
        if !SipServiceProtocol.RecvHandleBlocking(_fsEp, out roVmo) {
            return -5L
        }
        outRoVmo = roVmo
        outInode = r0
        outByteLen = r1
        return 0L
    }

    /// Populates DirScratchBase with 64-byte directory entry records for ScopedRootInode while holding lock 0x08.
    /// @param outCount Receives the number of directory entries written into DirScratchBase.
    /// @returns True when FsOpListDir succeeded.
    private func ListScopedDirIntoScratchLocked(out outCount uint64) bool {
        outCount = 0UL
        if _dirScratchVmo == 0UL {
            return false
        }
        var grant uint64 = 0UL
        let rwRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoGrant(_dirScratchVmo, rwRights, out grant) != 0L {
            return false
        }
        if !SipServiceProtocol.SendHandleBlocking(_fsEp, grant) {
            let _ = SipAbi.CapRevoke(grant, 1UL)
            return false
        }
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            _fsEp,
            FsRingBase,
            SipServiceProtocol.FsOpListDir,
            0U,
            AllocReqIdLocked(),
            uint64(_scopedRootInode),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if st != SipServiceProtocol.RpcOk {
            return false
        }
        outCount = r0
        return true
    }

    /// Searches ScopedRootInode directory entries via FsOpListDirUtf8 for an ASCII case-insensitive UTF-8 filename match (up to 255 bytes) while holding lock 0x08.
    /// @param targetBuf Lowercased target filename bytes.
    /// @param targetLen Target byte length (1..255).
    /// @param outMatchLen Receives matched stored filename byte length copied into <see cref="_matchNameBuf"/>.
    /// @returns True when a matching filename was found.
    private func TryFindCaseInsensitiveUtf8Locked(targetBuf[]uint8, targetLen uint32, out outMatchLen uint32) bool {
        outMatchLen = 0U
        if _dirScratchVmo == 0UL {
            return false
        }
        var cursor uint64 = 0UL
        var page int32 = 0
        while page < 32 {
            var grant uint64 = 0UL
            let rwRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
            if SipAbi.VmoGrant(_dirScratchVmo, rwRights, out grant) != 0L {
                return false
            }
            if !SipServiceProtocol.SendHandleBlocking(_fsEp, grant) {
                let _ = SipAbi.CapRevoke(grant, 1UL)
                return false
            }
            var r0 uint64 = 0UL
            var r1 uint64 = 0UL
            var r2 uint64 = 0UL
            var r3 uint64 = 0UL
            let st = SipServiceProtocol.CallSessionBlocking(
                _fsEp,
                FsRingBase,
                SipServiceProtocol.FsOpListDirUtf8,
                0U,
                AllocReqIdLocked(),
                uint64(_scopedRootInode),
                cursor,
                4096UL,
                0UL,
                0UL,
                0UL,
                out r0,
                out r1,
                out r2,
                out r3
            )
            if st != SipServiceProtocol.RpcOk {
                return false
            }
            var off uint64 = 0UL
            var i uint64 = 0UL
            while i < r0 && off < 4096UL {
                let rec = DirScratchBase + off
                let recLen = uint64(SipAbi.ReadU16(rec + 0x18UL))
                if recLen < 32UL || (off + recLen) > 4096UL {
                    break
                }
                let eLen = uint32(SipAbi.ReadU16(rec + 0x1AUL))
                if eLen == targetLen {
                    var eq = true
                    var j uint32 = 0U
                    while j < eLen {
                        var ch = SipAbi.ReadU8(rec + 0x20UL + uint64(j))
                        let raw = ch
                        if ch >= 0x41U && ch <= 0x5AU {
                            ch = uint8(ch + 0x20U)
                        }
                        if ch != targetBuf[int32(j)] {
                            eq = false
                            break
                        }
                        _matchNameBuf[int32(j)] = raw
                        j = j + 1U
                    }
                    if eq {
                        outMatchLen = eLen
                        return true
                    }
                }
                off = off + recLen
                i = i + 1UL
            }
            if r1 == 0UL {
                break
            }
            cursor = r1
            page = page + 1
        }
        return false
    }

    /// Classifies a null-terminated guest path into traversal denial (-13), missing system path (-2), virtual device (100/101), scoped dir (102), or 1..255 byte single-component UTF-8 filename (0) copied into <see cref="_curNameBuf"/>.
    /// @param pathAddr Guest virtual address of null-terminated UTF-8 path.
    /// @param lowercaseAscii True to normalize uppercase A..Z to lowercase.
    /// @param outNameLen Receives extracted filename byte length when returning 0.
    /// @returns 0 for scoped file, 100 for /dev/null, 101 for /dev/urandom, 102 for scoped root dir, or negative errno.
    private func ClassifyScopedPathLocked(pathAddr uint64, lowercaseAscii bool, out outNameLen uint32) int64 {
        outNameLen = 0U

        var scan uint64 = 0UL
        var compStart = true
        while scan < 512UL {
            let ch = SipAbi.ReadU8(pathAddr + scan)
            if ch == 0U {
                break
            }
            if compStart && ch == 0x2EU {
                let n1 = SipAbi.ReadU8(pathAddr + scan + 1UL)
                let n2 = SipAbi.ReadU8(pathAddr + scan + 2UL)
                if n1 == 0x2EU && (n2 == 0U || n2 == 0x2FU || n2 == 0x5CU) {
                    return -13L
                }
            }
            compStart = ch == 0x2FU || ch == 0x5CU
            scan = scan + 1UL
        }

        if MatchPrefixDevNull(pathAddr) {
            return 100L
        }
        if MatchPrefixDevRandom(pathAddr) {
            return 101L
        }
        if IsVirtualSystemPrefix(pathAddr) {
            return -2L
        }

        let b0 = SipAbi.ReadU8(pathAddr)
        let b1 = SipAbi.ReadU8(pathAddr + 1UL)
        let b2 = SipAbi.ReadU8(pathAddr + 2UL)
        if b0 == 0U {
            return -2L
        }
        if (b0 == 0x2EU && b1 == 0U) ||
            (b0 == 0x2EU && (b1 == 0x2FU || b1 == 0x5CU) && b2 == 0U) ||
            ((b0 == 0x2FU || b0 == 0x5CU) && b1 == 0U) {
            return 102L
        }

        var pos uint64 = 0UL
        let libPrefixLen = MatchScopedLibPrefix(pathAddr)
        if libPrefixLen > 0UL {
            pos = libPrefixLen
        } else if b0 == 0x2EU && (b1 == 0x2FU || b1 == 0x5CU) {
            pos = 2UL
        } else if b0 == 0x2FU || b0 == 0x5CU {
            pos = 1UL
        }

        var len uint32 = 0U
        while len < 260U {
            var ch = SipAbi.ReadU8(pathAddr + pos)
            if ch == 0U {
                break
            }
            if ch == 0x2FU || ch == 0x5CU {
                return -2L
            }
            if len >= SipServiceProtocol.MaxUtf8NameBytes {
                return -22L
            }
            if lowercaseAscii && ch >= 0x41U && ch <= 0x5AU {
                ch = uint8(ch + 0x20U)
            }
            _curNameBuf[int32(len)] = ch
            len = len + 1U
            pos = pos + 1UL
        }
        if len == 0U {
            return -22L
        }
        outNameLen = len
        return 0L
    }

    /// Checks whether <paramref name="p"/> equals "/dev/null".
    /// @param p Guest ASCII string pointer.
    /// @returns True on exact match.
    private func MatchPrefixDevNull(p uint64) bool -> SipAbi.ReadU8(p + 0UL) == 0x2FU && SipAbi.ReadU8(
        p + 1UL
    ) == 0x64U &&
        SipAbi.ReadU8(p + 2UL) == 0x65U && SipAbi.ReadU8(p + 3UL) == 0x76U && SipAbi.ReadU8(p + 4UL) == 0x2FU &&
        SipAbi.ReadU8(p + 5UL) == 0x6EU && SipAbi.ReadU8(p + 6UL) == 0x75U && SipAbi.ReadU8(p + 7UL) == 0x6CU &&
        SipAbi.ReadU8(p + 8UL) == 0x6CU && SipAbi.ReadU8(p + 9UL) == 0U

    /// Checks whether <paramref name="p"/> equals "/dev/urandom" or "/dev/random".
    /// @param p Guest ASCII string pointer.
    /// @returns True on match.
    private func MatchPrefixDevRandom(p uint64) bool {
        if SipAbi.ReadU8(p + 0UL) != 0x2FU || SipAbi.ReadU8(p + 1UL) != 0x64U || SipAbi.ReadU8(p + 2UL) != 0x65U ||
            SipAbi.ReadU8(p + 3UL) != 0x76U || SipAbi.ReadU8(p + 4UL) != 0x2FU {
            return false
        }
        let c5 = SipAbi.ReadU8(p + 5UL)
        let off = if c5 == 0x75U {
            6UL
        } else {
            5UL
        }
        return SipAbi.ReadU8(p + off + 0UL) == 0x72U && SipAbi.ReadU8(p + off + 1UL) == 0x61U && SipAbi.ReadU8(
            p + off + 2UL
        ) == 0x6EU &&
            SipAbi.ReadU8(p + off + 3UL) == 0x64U && SipAbi.ReadU8(p + off + 4UL) == 0x6FU && SipAbi.ReadU8(
            p + off + 5UL
        ) == 0x6DU &&
            SipAbi.ReadU8(p + off + 6UL) == 0U
    }

    /// Returns the byte length of a leading "/lib/" (5) or "/lib64/" (7) prefix when followed by a non-empty leaf name, or 0 otherwise.
    /// @param p Guest ASCII string pointer.
    /// @returns 5 for "/lib/<name>", 7 for "/lib64/<name>", or 0 if not a scoped library prefix.
    private func MatchScopedLibPrefix(p uint64) uint64 {
        if SipAbi.ReadU8(p + 0UL) != 0x2FU || SipAbi.ReadU8(p + 1UL) != 0x6CU || SipAbi.ReadU8(p + 2UL) != 0x69U ||
            SipAbi.ReadU8(p + 3UL) != 0x62U {
            return 0UL
        }
        let b4 = SipAbi.ReadU8(p + 4UL)
        if b4 == 0x2FU && SipAbi.ReadU8(p + 5UL) != 0U {
            return 5UL
        }
        if b4 == 0x36U && SipAbi.ReadU8(p + 5UL) == 0x34U && SipAbi.ReadU8(p + 6UL) == 0x2FU && SipAbi.ReadU8(
            p + 7UL
        ) != 0U {
            return 7UL
        }
        return 0UL
    }

    /// Checks whether <paramref name="p"/> begins with /proc/, /sys/, /etc/, /usr/, or bare /lib without a scoped leaf.
    /// @param p Guest ASCII string pointer.
    /// @returns True when the path targets a non-existent host system prefix.
    private func IsVirtualSystemPrefix(p uint64) bool {
        if SipAbi.ReadU8(p + 0UL) != 0x2FU {
            return false
        }
        let b1 = SipAbi.ReadU8(p + 1UL)
        let b2 = SipAbi.ReadU8(p + 2UL)
        let b3 = SipAbi.ReadU8(p + 3UL)
        let b4 = SipAbi.ReadU8(p + 4UL)
        let b5 = SipAbi.ReadU8(p + 5UL)
        if b1 == 0x70U && b2 == 0x72U && b3 == 0x6FU && b4 == 0x63U && b5 == 0x2FU {
            return true
        }
        if b1 == 0x73U && b2 == 0x79U && b3 == 0x73U && b4 == 0x2FU {
            return true
        }
        if b1 == 0x65U && b2 == 0x74U && b3 == 0x63U && b4 == 0x2FU {
            return true
        }
        if b1 == 0x75U && b2 == 0x73U && b3 == 0x72U && b4 == 0x2FU {
            return true
        }
        if b1 == 0x6CU && b2 == 0x69U && b3 == 0x62U && MatchScopedLibPrefix(p) == 0UL {
            return true
        }
        return false
    }

    /// Finds an unused VFS slot index in 0..7 while holding lock 0x08.
    /// @returns Free slot index, or -1 if full.
    private func FindFreeSlotLocked() int32 {
        var i int32 = 0
        while i < MaxOpenFiles {
            if _fdKind[i] == FdKindClosed {
                return i
            }
            i = i + 1
        }
        return -1
    }

    /// Allocates the next monotonic FS.ROOT RPC correlation identifier while holding the VFS lock.
    /// @returns Unique non-zero request identifier.
    private func AllocReqIdLocked() uint64 {
        let id = _nextReqId
        _nextReqId = _nextReqId + 1UL
        return id
    }
}
