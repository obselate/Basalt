package Basalt.Sip.PicoHost

import Basalt.Sip.Common

/// Capability-scoped BasaltFS v1 client inside Basalt.Sip.PicoHost enforcing directory chroot containment and zero-copy RO VMO reads.
public shared class PicoVfsClient {
    /// Maximum concurrently open foreign file descriptors / Win32 file handles.
    public const MaxOpenFiles int32 = 8

    /// Virtual base address for the pre-brokered 4 KiB FS.ROOT session ring.
    private const FsRingBase uint64 = 0x0000007002000000UL

    /// Virtual base address for mapped read-only open file VMOs (1 MiB stride per slot).
    private const OpenFileMapBase uint64 = 0x0000007004000000UL

    /// Stride in bytes reserved per open file mapping slot (1 MiB).
    private const OpenFileSlotStride uint64 = 0x00100000UL

    /// Verified count of denied path-traversal escape attempts ("..").
    public var TraversalDeniedCount uint64 = 0UL

    /// Active FS.ROOT session channel endpoint handle.
    private var _fsEp uint64 = 0UL

    /// Active FS.ROOT 4 KiB session ring VMO grant.
    private var _fsRingVmo uint64 = 0UL

    /// Capability-scoped directory inode ID restricting all foreign file lookups.
    private var _scopedRootInode uint32 = 0U

    /// Monotonic RPC request correlation counter.
    private var _nextReqId uint64 = 1UL

    /// Per-slot active flags (1 when open).
    private var _fdActive[]uint32 = [8]uint32{}

    /// Per-slot zero-copy read-only BasaltFS v1 page-cache VMO grants.
    private var _fdVmo[]uint64 = [8]uint64{}

    /// Per-slot exact valid file byte lengths.
    private var _fdByteLen[]uint64 = [8]uint64{}

    /// Per-slot page-rounded VMO mapped byte lengths.
    private var _fdMapBytes[]uint64 = [8]uint64{}

    /// Per-slot current read cursor offsets.
    private var _fdCursor[]uint64 = [8]uint64{}

    /// Initializes the capability-scoped VFS client with pre-brokered FS.ROOT handles and root inode.
    /// @param fsEp Pre-brokered FS.ROOT session endpoint handle.
    /// @param fsRingVmo Pre-brokered 4 KiB FS.ROOT session ring VMO grant.
    /// @param scopedRootInode Authorized directory inode identifier confining all opens.
    /// @returns True when the FS.ROOT ring mapped cleanly.
    public func Initialize(fsEp uint64, fsRingVmo uint64, scopedRootInode uint32) bool {
        _fsEp = fsEp
        _fsRingVmo = fsRingVmo
        _scopedRootInode = scopedRootInode
        _nextReqId = 1UL
        TraversalDeniedCount = 0UL

        var i int32 = 0
        while i < MaxOpenFiles {
            _fdActive[i] = 0U
            _fdVmo[i] = 0UL
            _fdByteLen[i] = 0UL
            _fdMapBytes[i] = 0UL
            _fdCursor[i] = 0UL
            i = i + 1
        }

        var mapped uint64 = 0UL
        return SipAbi.VmoMap(0UL, fsRingVmo, FsRingBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) == 0L
    }

    /// Validates a null-terminated ASCII path against directory-traversal rules and opens the matching file read-only inside ScopedRootInode.
    /// @param pathAddr Guest virtual address of a null-terminated ASCII file path.
    /// @param outSlot Receives the allocated 0-based VFS slot index (0..7).
    /// @returns 0 on success, -13 (-EACCES) on traversal escape denial, -2 (-ENOENT) if missing, or -24 (-EMFILE) if full.
    public func OpenReadOnly(pathAddr uint64, out outSlot int32) int64 {
        outSlot = -1
        if pathAddr < 0x10000UL || _fsEp == 0UL || _scopedRootInode == 0U {
            return -22L
        }

        var name0 uint64 = 0UL
        var name1 uint64 = 0UL
        let parseSt = ParseScopedSingleFileName(pathAddr, out name0, out name1)
        if parseSt != 0L {
            if parseSt == -13L {
                PicoSyncTable.AcquireSpinLock(0x08UL)
                TraversalDeniedCount = TraversalDeniedCount + 1UL
                PicoSyncTable.ReleaseSpinLock(0x08UL)
            }
            return parseSt
        }

        PicoSyncTable.AcquireSpinLock(0x08UL)
        var slot int32 = -1
        var i int32 = 0
        while i < MaxOpenFiles {
            if _fdActive[i] == 0U {
                slot = i
                break
            }
            i = i + 1
        }
        if slot < 0 {
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return -24L
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let reqId = AllocReqIdLocked()
        let rdSt = SipServiceProtocol.CallSessionBlocking(
            _fsEp,
            FsRingBase,
            SipServiceProtocol.FsOpReadFileRoVmo,
            0U,
            reqId,
            uint64(_scopedRootInode),
            0UL,
            0UL,
            0UL,
            name0,
            name1,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if rdSt != SipServiceProtocol.RpcOk || r1 == 0UL {
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return -2L
        }

        var roVmo uint64 = 0UL
        if !SipServiceProtocol.RecvHandleBlocking(_fsEp, out roVmo) {
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return -5L
        }

        let mapBytes = (r1 + 4095UL) & ElfPeGuestLoader.PageMask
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

        _fdActive[slot] = 1U
        _fdVmo[slot] = roVmo
        _fdByteLen[slot] = r1
        _fdMapBytes[slot] = mapBytes
        _fdCursor[slot] = 0UL
        outSlot = slot
        PicoSyncTable.ReleaseSpinLock(0x08UL)
        return 0L
    }

    /// Reads up to <paramref name="count"/> bytes from open file <paramref name="slot"/> into <paramref name="dstBuf"/> and advances the cursor.
    /// @param slot Zero-based VFS file slot index (0..7).
    /// @param dstBuf Guest writable destination buffer address.
    /// @param count Maximum bytes to read.
    /// @returns Number of bytes read, or a negative Linux errno.
    public func Read(slot int32, dstBuf uint64, count uint64) int64 {
        if slot < 0 || slot >= MaxOpenFiles || dstBuf < 0x10000UL {
            return -9L
        }
        PicoSyncTable.AcquireSpinLock(0x08UL)
        if _fdActive[slot] == 0U {
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return -9L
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
        if slot < 0 || slot >= MaxOpenFiles || dstBuf < 0x10000UL {
            return -9L
        }
        PicoSyncTable.AcquireSpinLock(0x08UL)
        if _fdActive[slot] == 0U {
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

    /// Repositions the read cursor of open file <paramref name="slot"/>.
    /// @param slot Zero-based VFS file slot index (0..7).
    /// @param offset Signed seek offset.
    /// @param whence Seek origin (0=SEEK_SET, 1=SEEK_CUR, 2=SEEK_END).
    /// @returns Updated file offset, or a negative Linux errno.
    public func Seek(slot int32, offset int64, whence uint64) int64 {
        if slot < 0 || slot >= MaxOpenFiles {
            return -9L
        }
        PicoSyncTable.AcquireSpinLock(0x08UL)
        if _fdActive[slot] == 0U {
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
        if _fdActive[slot] == 0U {
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return false
        }
        outSize = _fdByteLen[slot]
        PicoSyncTable.ReleaseSpinLock(0x08UL)
        return true
    }

    /// Zero-copy maps a page-aligned read-only view of open file <paramref name="slot"/> at <paramref name="targetVirt"/>.
    /// @param slot Zero-based VFS file slot index (0..7).
    /// @param targetVirt Target 4 KiB-aligned guest virtual base address.
    /// @param fileOffset Page-aligned byte offset inside the file VMO.
    /// @param mapBytes Page-aligned byte length to map read-only.
    /// @param outVmoHandle Receives the VMO handle mapped at <paramref name="targetVirt"/> (caller must track for unmap).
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
        if _fdActive[slot] == 0U || (fileOffset + mapBytes) > _fdMapBytes[slot] {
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

    /// Closes open file <paramref name="slot"/>, unmapping its internal view and revoking its read-only VMO grant.
    /// @param slot Zero-based VFS file slot index (0..7).
    /// @returns True when the slot was open and closed cleanly.
    public func Close(slot int32) bool {
        if slot < 0 || slot >= MaxOpenFiles {
            return false
        }
        PicoSyncTable.AcquireSpinLock(0x08UL)
        if _fdActive[slot] == 0U {
            PicoSyncTable.ReleaseSpinLock(0x08UL)
            return false
        }
        let mapAddr = OpenFileMapBase + (uint64(slot) * OpenFileSlotStride)
        let _ = SipAbi.VmoUnmap(0UL, _fdVmo[slot], mapAddr, 0UL, _fdMapBytes[slot])
        let _ = SipAbi.CapRevoke(_fdVmo[slot], 1UL)
        _fdActive[slot] = 0U
        _fdVmo[slot] = 0UL
        _fdByteLen[slot] = 0UL
        _fdMapBytes[slot] = 0UL
        _fdCursor[slot] = 0UL
        PicoSyncTable.ReleaseSpinLock(0x08UL)
        return true
    }

    /// Closes all open VFS files, unmaps the FS.ROOT ring, and revokes all handles.
    public func Shutdown() void {
        var i int32 = 0
        while i < MaxOpenFiles {
            if _fdActive[i] != 0U {
                let _ = Close(i)
            }
            i = i + 1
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

    /// Parses a scoped single-component ASCII filename while rejecting any ".." or directory-separator traversal escape.
    /// @param pathAddr Guest virtual address of null-terminated ASCII path.
    /// @param outName0 Receives first 8-byte little-endian ASCII filename chunk.
    /// @param outName1 Receives second 8-byte little-endian ASCII filename chunk.
    /// @returns 0 on valid single-component filename, -13 (-EACCES) on traversal escape, or -22 (-EINVAL) if malformed.
    private func ParseScopedSingleFileName(pathAddr uint64, out outName0 uint64, out outName1 uint64) int64 {
        outName0 = 0UL
        outName1 = 0UL
        var pos uint64 = 0UL
        let b0 = SipAbi.ReadU8(pathAddr)
        let b1 = SipAbi.ReadU8(pathAddr + 1UL)
        if b0 == 0x2E && (b1 == 0x2F || b1 == 0x5C) {
            pos = 2UL
        } else if b0 == 0x2F || b0 == 0x5C {
            pos = 1UL
        }

        var n0 uint64 = 0UL
        var n1 uint64 = 0UL
        var len uint64 = 0UL
        var prevDot = false
        while len < 64UL {
            let ch = SipAbi.ReadU8(pathAddr + pos)
            if ch == 0 {
                break
            }
            if ch == 0x2E && prevDot {
                return -13L
            }
            if ch == 0x2F || ch == 0x5C {
                return -13L
            }
            prevDot = ch == 0x2E
            if len >= 16UL {
                return -22L
            }
            if len < 8UL {
                n0 = n0 | (uint64(ch) << (int32(len) * 8))
            } else {
                n1 = n1 | (uint64(ch) << (int32(len - 8UL) * 8))
            }
            len = len + 1UL
            pos = pos + 1UL
        }
        if len == 0UL {
            return -22L
        }
        outName0 = n0
        outName1 = n1
        return 0L
    }

    /// Allocates the next monotonic FS.ROOT RPC correlation identifier while holding the VFS lock.
    /// @returns Unique non-zero request identifier.
    private func AllocReqIdLocked() uint64 {
        let id = _nextReqId
        _nextReqId = _nextReqId + 1UL
        return id
    }
}
