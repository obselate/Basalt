package Basalt.Sip.PicoHost

import Basalt.Sip.Common

/// Virtual memory region manager for Ring-3 Pico-processes supporting PROT_NONE reservations, MAP_FIXED, subrange mprotect, and subrange munmap.
public shared class PicoVmSpace {
    /// Maximum concurrently tracked virtual memory regions inside one Pico-process.
    public const MaxRegions int32 = 128

    /// Region kind indicating an unused table slot.
    public const KindFree uint32 = 0U

    /// Region kind indicating an owned anonymous, segment, or stack VMO mapping.
    public const KindOwnedVmo uint32 = 1U

    /// Region kind indicating a borrowed read-only VFS file VMO mapping.
    public const KindBorrowedVmo uint32 = 2U

    /// Region kind indicating an unbacked PROT_NONE virtual address reservation.
    public const KindProtNone uint32 = 3U

    /// Strict upper virtual-address ceiling separating guest mappings from PicoHost internal rings and buffers (0x70_0000_0000).
    public const GuestVaCeiling uint64 = 0x0000007000000000UL

    /// Temporary 4 MB RW staging aperture for populating private file-backed mmap VMOs before W^X RX or RO mapping.
    private const PrivateStageBase uint64 = 0x0000007008800000UL

    /// Validates that a guest buffer range [<paramref name="addr"/>, <paramref name="addr"/> + <paramref name="len"/>) lies strictly inside guest virtual space below <see cref="GuestVaCeiling"/> without wraparound.
    /// @param addr Starting guest virtual address.
    /// @param len Byte length of the guest buffer.
    /// @returns True when the entire range lies within [0x10000, GuestVaCeiling).
    public func IsValidGuestBuffer(addr uint64, len uint64) bool ->
    addr >= 0x10000UL && addr < GuestVaCeiling && len <= (GuestVaCeiling - addr)

    /// Maximum byte size supported for one private file-backed mmap call (4 MB).
    private const MaxPrivateFileMapBytes uint64 = 4194304UL

    /// Next 4 KB-aligned virtual base address for dynamic guest allocations and reservations.
    private var _allocCursor uint64 = 0x0000005000000000UL

    /// Per-slot mapped or reserved virtual start addresses.
    private var _addr[]uint64 = [128]uint64{}

    /// Per-slot page-aligned virtual byte lengths.
    private var _bytes[]uint64 = [128]uint64{}

    /// Per-slot backing VMO handles (0 for PROT_NONE reservations).
    private var _vmo[]uint64 = [128]uint64{}

    /// Per-slot byte offsets inside the backing VMO.
    private var _vmoOff[]uint64 = [128]uint64{}

    /// Per-slot region kinds (0=free, 1=owned VMO, 2=borrowed VMO, 3=PROT_NONE).
    private var _kind[]uint32 = [128]uint32{}

    /// Resets all tracked virtual memory region descriptors and restores the allocation cursor.
    public func Reset() void {
        _allocCursor = PicoHostProgram.GuestAllocStart
        var i int32 = 0
        while i < MaxRegions {
            _addr[i] = 0UL
            _bytes[i] = 0UL
            _vmo[i] = 0UL
            _vmoOff[i] = 0UL
            _kind[i] = KindFree
            i = i + 1
        }
    }

    /// Reserves a page-aligned PROT_NONE virtual address range with zero physical frame consumption until committed via mprotect.
    /// @param byteLength Requested reservation length in bytes (up to 512 MB).
    /// @returns Reserved virtual base address, or 0 on failure.
    public func ReserveProtNone(byteLength uint64) uint64 {
        let aligned = (byteLength + 4095UL) & ElfPeGuestLoader.PageMask
        if aligned == 0UL || aligned > 536870912UL {
            return 0UL
        }
        PicoSyncTable.AcquireSpinLock(0x10UL)
        let slot = FindFreeSlotLocked()
        if slot < 0 {
            PicoSyncTable.ReleaseSpinLock(0x10UL)
            return 0UL
        }
        if aligned >= 0x04000000UL {
            _allocCursor = (_allocCursor + 0x03FFFFFFUL) & 0xFFFFFFFFFC000000UL
        }
        let target = _allocCursor
        _allocCursor = target + aligned + 4096UL
        _addr[slot] = target
        _bytes[slot] = aligned
        _vmo[slot] = 0UL
        _vmoOff[slot] = 0UL
        _kind[slot] = KindProtNone
        PicoSyncTable.ReleaseSpinLock(0x10UL)
        return target
    }

    /// Allocates and maps a page-rounded anonymous guest VMO, honoring MAP_FIXED address placement when requested.
    /// @param hintAddr Requested virtual address when <paramref name="isFixed"/> is true.
    /// @param byteLength Requested byte length (rounded up to 4 KB).
    /// @param isFixed True when MAP_FIXED requires placement at <paramref name="hintAddr"/>.
    /// @param mapProt Basalt MapProt protection mask (ProtRead or ProtReadWrite).
    /// @returns Mapped Ring-3 virtual base address, or 0 on failure.
    public func AllocAnonymous(hintAddr uint64, byteLength uint64, isFixed bool, mapProt uint64) uint64 {
        let aligned = (byteLength + 4095UL) & ElfPeGuestLoader.PageMask
        if aligned == 0UL || aligned > 33554432UL {
            return 0UL
        }
        PicoSyncTable.AcquireSpinLock(0x10UL)
        var target = _allocCursor
        if isFixed {
            if !IsValidGuestBuffer(hintAddr, aligned) || (hintAddr & 4095UL) != 0UL {
                PicoSyncTable.ReleaseSpinLock(0x10UL)
                return 0UL
            }
            let _ = UnmapRangeLocked(hintAddr, aligned)
            target = hintAddr
        }
        let slot = FindFreeSlotLocked()
        if slot < 0 {
            PicoSyncTable.ReleaseSpinLock(0x10UL)
            return 0UL
        }
        var vmo uint64 = 0UL
        if SipAbi.VmoCreate(aligned, out vmo) != 0L {
            PicoSyncTable.ReleaseSpinLock(0x10UL)
            return 0UL
        }
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, vmo, target, 0UL, aligned, mapProt, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(vmo, 1UL)
            PicoSyncTable.ReleaseSpinLock(0x10UL)
            return 0UL
        }
        if !isFixed {
            _allocCursor = target + aligned + 4096UL
        }
        _addr[slot] = mapped
        _bytes[slot] = aligned
        _vmo[slot] = vmo
        _vmoOff[slot] = 0UL
        _kind[slot] = KindOwnedVmo
        PicoSyncTable.ReleaseSpinLock(0x10UL)
        return mapped
    }

    /// Registers an already-mapped guest segment, stack, brk, or DLL VMO for subrange mprotect and teardown tracking.
    /// @param baseAddr Mapped 4 KB-aligned Ring-3 virtual base address.
    /// @param byteLength Page-aligned mapped byte length.
    /// @param vmoHandle Backing VMO capability handle.
    /// @param kind Region kind (KindOwnedVmo or KindBorrowedVmo).
    /// @returns True when recorded into a free slot.
    public func RegisterExistingVmo(baseAddr uint64, byteLength uint64, vmoHandle uint64, kind uint32) bool {
        if baseAddr < 0x10000UL || byteLength == 0UL || vmoHandle == 0UL {
            return false
        }
        PicoSyncTable.AcquireSpinLock(0x10UL)
        let slot = FindFreeSlotLocked()
        if slot < 0 {
            PicoSyncTable.ReleaseSpinLock(0x10UL)
            return false
        }
        _addr[slot] = baseAddr
        _bytes[slot] = byteLength
        _vmo[slot] = vmoHandle
        _vmoOff[slot] = 0UL
        _kind[slot] = kind
        PicoSyncTable.ReleaseSpinLock(0x10UL)
        return true
    }

    /// Maps a zero-copy read-only VFS file slice into the dynamic allocation aperture and tracks it as a borrowed VMO.
    /// @param vfsSlot Open VFS slot index.
    /// @param fileOffset Page-aligned byte offset inside the file VMO.
    /// @param byteLength Requested mapping length (rounded up to 4 KB).
    /// @returns Mapped Ring-3 virtual base address, or 0 on failure.
    public func MapVfsFileReadOnly(vfsSlot int32, fileOffset uint64, byteLength uint64) uint64 {
        let aligned = (byteLength + 4095UL) & ElfPeGuestLoader.PageMask
        if aligned == 0UL {
            return 0UL
        }
        PicoSyncTable.AcquireSpinLock(0x10UL)
        let slot = FindFreeSlotLocked()
        if slot < 0 {
            PicoSyncTable.ReleaseSpinLock(0x10UL)
            return 0UL
        }
        let target = _allocCursor
        var vmo uint64 = 0UL
        if !PicoVfsClient.MapFileReadOnlyAt(vfsSlot, target, fileOffset, aligned, out vmo) {
            PicoSyncTable.ReleaseSpinLock(0x10UL)
            return 0UL
        }
        _allocCursor = target + aligned + 4096UL
        _addr[slot] = target
        _bytes[slot] = aligned
        _vmo[slot] = vmo
        _vmoOff[slot] = fileOffset
        _kind[slot] = KindBorrowedVmo
        PicoSyncTable.ReleaseSpinLock(0x10UL)
        return target
    }

    /// Maps a private copy-on-write VFS file slice into guest memory with strict W^X enforcement and optional MAP_FIXED placement.
    /// @param reqAddr Hint or fixed target virtual address.
    /// @param length Requested byte length (rounded up to 4 KB).
    /// @param linuxProt Linux PROT_* bitmask (0=NONE, 1=READ, 2=WRITE, 4=EXEC, WRITE|EXEC denied).
    /// @param fixedMap True when MAP_FIXED requires exact placement at <paramref name="reqAddr"/>.
    /// @param fileBase Readable mapped virtual base address of the source VFS file.
    /// @param fileLen Exact byte length of the source VFS file.
    /// @param fileOff Page-aligned byte offset inside the source VFS file.
    /// @returns Mapped Ring-3 virtual base address, or a negative Linux errno.
    public func MapVfsFilePrivate(
        reqAddr uint64,
        length uint64,
        linuxProt uint64,
        fixedMap bool,
        fileBase uint64,
        fileLen uint64,
        fileOff uint64
    ) int64 {
        if (linuxProt & 6UL) == 6UL {
            return -22L
        }
        if length == 0UL || (fileOff & 4095UL) != 0UL || fileBase < 0x10000UL {
            return -22L
        }
        let aligned = (length + 4095UL) & ElfPeGuestLoader.PageMask
        if aligned == 0UL || aligned > MaxPrivateFileMapBytes {
            return -12L
        }

        PicoSyncTable.AcquireSpinLock(0x10UL)
        var target = _allocCursor
        if fixedMap {
            if !IsValidGuestBuffer(reqAddr, aligned) || (reqAddr & 4095UL) != 0UL {
                PicoSyncTable.ReleaseSpinLock(0x10UL)
                return -22L
            }
            let _ = UnmapRangeLocked(reqAddr, aligned)
            target = reqAddr
        }
        let slot = FindFreeSlotLocked()
        if slot < 0 {
            PicoSyncTable.ReleaseSpinLock(0x10UL)
            return -12L
        }

        var vmo uint64 = 0UL
        if SipAbi.VmoCreate(aligned, out vmo) != 0L {
            PicoSyncTable.ReleaseSpinLock(0x10UL)
            return -12L
        }

        var copyLen uint64 = 0UL
        if fileOff < fileLen {
            let avail = fileLen - fileOff
            copyLen = if avail < length {
                avail
            } else {
                length
            }
            if copyLen > aligned {
                copyLen = aligned
            }
        }

        let isWrite = (linuxProt & 2UL) != 0UL
        let isExec = (linuxProt & 4UL) != 0UL
        var mapped uint64 = 0UL

        if isWrite {
            if SipAbi.VmoMap(0UL, vmo, target, 0UL, aligned, SipAbi.ProtReadWrite, out mapped) != 0L {
                let _ = SipAbi.CapRevoke(vmo, 1UL)
                PicoSyncTable.ReleaseSpinLock(0x10UL)
                return -12L
            }
            if copyLen > 0UL {
                SipAbi.MemCopy(mapped, fileBase + fileOff, copyLen)
            }
        } else {
            var rwGrant uint64 = 0UL
            let rwRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap
            var stage uint64 = 0UL
            if SipAbi.VmoGrant(vmo, rwRights, out rwGrant) != 0L || SipAbi.VmoMap(
                0UL,
                rwGrant,
                PrivateStageBase,
                0UL,
                aligned,
                SipAbi.ProtReadWrite,
                out stage
            ) != 0L {
                let _ = SipAbi.CapRevoke(vmo, 1UL)
                PicoSyncTable.ReleaseSpinLock(0x10UL)
                return -12L
            }
            if copyLen > 0UL {
                SipAbi.MemCopy(stage, fileBase + fileOff, copyLen)
            }
            if SipAbi.CapRevoke(vmo, 0UL) != 0L {
                let _ = SipAbi.CapRevoke(vmo, 1UL)
                PicoSyncTable.ReleaseSpinLock(0x10UL)
                return -12L
            }
            let finalProt = if isExec {
                SipAbi.ProtReadExec
            } else {
                SipAbi.ProtRead
            }
            if SipAbi.VmoMap(0UL, vmo, target, 0UL, aligned, finalProt, out mapped) != 0L {
                let _ = SipAbi.CapRevoke(vmo, 1UL)
                PicoSyncTable.ReleaseSpinLock(0x10UL)
                return -12L
            }
        }

        if !fixedMap {
            _allocCursor = target + aligned + 4096UL
        }
        _addr[slot] = mapped
        _bytes[slot] = aligned
        _vmo[slot] = vmo
        _vmoOff[slot] = 0UL
        _kind[slot] = KindOwnedVmo
        PicoSyncTable.ReleaseSpinLock(0x10UL)
        return int64(mapped)
    }

    /// Applies Linux mprotect semantics across a page-aligned range, enforcing W^X, committing PROT_NONE reservations, and unmapping PROT_NONE guard pages.
    /// @param baseAddr Starting guest virtual address.
    /// @param byteLength Byte length to protect.
    /// @param linuxProt Linux PROT_* bitmask (0=NONE, 1=READ, 2=WRITE, 4=EXEC).
    /// @returns 0 on success, or negative Linux errno.
    public func ProtectRange(baseAddr uint64, byteLength uint64, linuxProt uint64) int64 {
        if (linuxProt & 6UL) == 6UL {
            return -13L
        }
        if !IsValidGuestBuffer(baseAddr, byteLength) || byteLength == 0UL {
            return -22L
        }
        let reqStart = baseAddr & ElfPeGuestLoader.PageMask
        let reqEnd = (baseAddr + byteLength + 4095UL) & ElfPeGuestLoader.PageMask
        if reqEnd <= reqStart || reqEnd > GuestVaCeiling {
            return -22L
        }
        let reqLen = reqEnd - reqStart
        if reqLen == 0UL {
            return 0L
        }

        PicoSyncTable.AcquireSpinLock(0x10UL)
        if linuxProt == 0UL {
            let _ = UnmapRangeLocked(reqStart, reqLen)
            let slot = FindFreeSlotLocked()
            if slot >= 0 {
                _addr[slot] = reqStart
                _bytes[slot] = reqLen
                _vmo[slot] = 0UL
                _vmoOff[slot] = 0UL
                _kind[slot] = KindProtNone
            }
            PicoSyncTable.ReleaseSpinLock(0x10UL)
            return 0L
        }

        let newProt = if (linuxProt & 4UL) != 0UL {
            SipAbi.ProtReadExec
        } else if (linuxProt & 2UL) != 0UL {
            SipAbi.ProtReadWrite
        } else {
            SipAbi.ProtRead
        }

        var cur = reqStart
        while cur < reqEnd {
            let idx = FindContainingRegionLocked(cur)
            if idx < 0 {
                PicoSyncTable.ReleaseSpinLock(0x10UL)
                return -12L
            }
            let mStart = _addr[idx]
            let mEnd = mStart + _bytes[idx]
            let segEnd = if reqEnd < mEnd {
                reqEnd
            } else {
                mEnd
            }
            let segLen = segEnd - cur
            let kind = _kind[idx]
            if kind == KindProtNone {
                let splitSt = ReplaceProtNoneSliceLocked(idx, cur, segEnd, newProt)
                if splitSt != 0L {
                    PicoSyncTable.ReleaseSpinLock(0x10UL)
                    return splitSt
                }
            } else if kind == KindOwnedVmo {
                let vmo = _vmo[idx]
                let vmoOff = _vmoOff[idx] + (cur - mStart)
                var mapped uint64 = 0UL
                if SipAbi.VmoMap(0UL, vmo, cur, vmoOff, segLen, newProt | SipAbi.ProtReplace, out mapped) != 0L {
                    PicoSyncTable.ReleaseSpinLock(0x10UL)
                    return -13L
                }
            } else {
                if (linuxProt & 2UL) != 0UL {
                    PicoSyncTable.ReleaseSpinLock(0x10UL)
                    return -13L
                }
            }
            cur = segEnd
        }

        PicoSyncTable.ReleaseSpinLock(0x10UL)
        return 0L
    }

    /// Unmaps an exact or partial page-aligned virtual range, splitting overlapping regions and revoking unreferenced owned VMOs.
    /// @param baseAddr Starting guest virtual address.
    /// @param byteLength Byte length to unmap (0 unmaps the entire region starting at <paramref name="baseAddr"/>).
    /// @returns 0 on success, or -22 (-EINVAL) on invalid address.
    public func UnmapRange(baseAddr uint64, byteLength uint64) int64 {
        if baseAddr < 0x10000UL || baseAddr >= GuestVaCeiling || (baseAddr & 4095UL) != 0UL {
            return -22L
        }
        if byteLength > (GuestVaCeiling - baseAddr) {
            return -22L
        }
        PicoSyncTable.AcquireSpinLock(0x10UL)
        var alignedLen = (byteLength + 4095UL) & ElfPeGuestLoader.PageMask
        if byteLength > 0UL && (alignedLen == 0UL || alignedLen > (GuestVaCeiling - baseAddr)) {
            PicoSyncTable.ReleaseSpinLock(0x10UL)
            return -22L
        }
        if alignedLen == 0UL {
            let idx = FindExactStartLocked(baseAddr)
            if idx < 0 {
                PicoSyncTable.ReleaseSpinLock(0x10UL)
                return -22L
            }
            alignedLen = _bytes[idx]
        }
        let st = UnmapRangeLocked(baseAddr, alignedLen)
        PicoSyncTable.ReleaseSpinLock(0x10UL)
        return st
    }

    /// Unmaps and revokes all tracked VMOs and clears all reservations during sandbox teardown.
    public func ShutdownAll() void {
        PicoSyncTable.AcquireSpinLock(0x10UL)
        var i int32 = 0
        while i < MaxRegions {
            if (_kind[i] == KindOwnedVmo || _kind[i] == KindBorrowedVmo) && _vmo[i] != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, _vmo[i], _addr[i], _vmoOff[i], _bytes[i])
            }
            i = i + 1
        }
        i = 0
        while i < MaxRegions {
            if _kind[i] == KindOwnedVmo && _vmo[i] != 0UL {
                let targetVmo = _vmo[i]
                let _ = SipAbi.CapRevoke(targetVmo, 1UL)
                var j = i
                while j < MaxRegions {
                    if _vmo[j] == targetVmo {
                        _vmo[j] = 0UL
                        _kind[j] = KindFree
                        _addr[j] = 0UL
                        _bytes[j] = 0UL
                        _vmoOff[j] = 0UL
                    }
                    j = j + 1
                }
            } else {
                _vmo[i] = 0UL
                _kind[i] = KindFree
                _addr[i] = 0UL
                _bytes[i] = 0UL
                _vmoOff[i] = 0UL
            }
            i = i + 1
        }
        PicoSyncTable.ReleaseSpinLock(0x10UL)
    }

    /// Commits a subrange [segStart, segEnd) inside a PROT_NONE reservation slot by creating and mapping a fresh owned VMO.
    /// @param idx Slot index of the enclosing PROT_NONE reservation.
    /// @param segStart Inclusive 4 KB-aligned virtual start address to commit.
    /// @param segEnd Exclusive 4 KB-aligned virtual end address to commit.
    /// @param mapProt Basalt MapProt protection flags for the committed VMO.
    /// @returns 0 on success, or negative Linux errno.
    private func ReplaceProtNoneSliceLocked(idx int32, segStart uint64, segEnd uint64, mapProt uint64) int64 {
        let rStart = _addr[idx]
        let rEnd = rStart + _bytes[idx]
        let segLen = segEnd - segStart
        let hasLeft = segStart > rStart
        let hasRight = segEnd < rEnd

        let newSlot = FindFreeSlotLocked()
        if newSlot < 0 {
            return -12L
        }
        var rightSlot int32 = -1
        if hasLeft && hasRight {
            _kind[newSlot] = KindOwnedVmo
            rightSlot = FindFreeSlotLocked()
            _kind[newSlot] = KindFree
            if rightSlot < 0 {
                return -12L
            }
        }

        var vmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(segLen, out vmo) != 0L || SipAbi.VmoMap(
            0UL,
            vmo,
            segStart,
            0UL,
            segLen,
            mapProt,
            out mapped
        ) != 0L {
            if vmo != 0UL {
                let _ = SipAbi.CapRevoke(vmo, 1UL)
            }
            return -12L
        }

        if !hasLeft && !hasRight {
            _kind[idx] = KindFree
            _addr[idx] = 0UL
            _bytes[idx] = 0UL
        } else if !hasLeft && hasRight {
            _addr[idx] = segEnd
            _bytes[idx] = rEnd - segEnd
        } else if hasLeft && !hasRight {
            _bytes[idx] = segStart - rStart
        } else {
            _bytes[idx] = segStart - rStart
            _addr[rightSlot] = segEnd
            _bytes[rightSlot] = rEnd - segEnd
            _vmo[rightSlot] = 0UL
            _vmoOff[rightSlot] = 0UL
            _kind[rightSlot] = KindProtNone
        }

        _addr[newSlot] = segStart
        _bytes[newSlot] = segLen
        _vmo[newSlot] = vmo
        _vmoOff[newSlot] = 0UL
        _kind[newSlot] = KindOwnedVmo
        return 0L
    }

    /// Unmaps all overlapping tracked regions inside [reqStart, reqStart + reqLen) while holding spinlock 0x10.
    /// @param reqStart 4 KB-aligned inclusive start virtual address.
    /// @param reqLen 4 KB-aligned non-zero byte length.
    /// @returns 0 on success.
    private func UnmapRangeLocked(reqStart uint64, reqLen uint64) int64 {
        let reqEnd = reqStart + reqLen
        var i int32 = 0
        while i < MaxRegions {
            let kind = _kind[i]
            if kind != KindFree {
                let mStart = _addr[i]
                let mEnd = mStart + _bytes[i]
                if mEnd > reqStart && mStart < reqEnd {
                    let ovStart = if reqStart > mStart {
                        reqStart
                    } else {
                        mStart
                    }
                    let ovEnd = if reqEnd < mEnd {
                        reqEnd
                    } else {
                        mEnd
                    }
                    let ovLen = ovEnd - ovStart
                    let vmo = _vmo[i]
                    let vmoOff = _vmoOff[i]
                    if (kind == KindOwnedVmo || kind == KindBorrowedVmo) && vmo != 0UL {
                        let _ = SipAbi.VmoUnmap(0UL, vmo, ovStart, vmoOff + (ovStart - mStart), ovLen)
                    }

                    let hasLeft = ovStart > mStart
                    let hasRight = ovEnd < mEnd
                    if !hasLeft && !hasRight {
                        _kind[i] = KindFree
                        _addr[i] = 0UL
                        _bytes[i] = 0UL
                        _vmo[i] = 0UL
                        _vmoOff[i] = 0UL
                    } else if !hasLeft && hasRight {
                        let trim = ovEnd - mStart
                        _addr[i] = ovEnd
                        _bytes[i] = mEnd - ovEnd
                        if kind != KindProtNone {
                            _vmoOff[i] = vmoOff + trim
                        }
                    } else if hasLeft && !hasRight {
                        _bytes[i] = ovStart - mStart
                    } else {
                        let rSlot = FindFreeSlotLocked()
                        _bytes[i] = ovStart - mStart
                        if rSlot >= 0 {
                            _addr[rSlot] = ovEnd
                            _bytes[rSlot] = mEnd - ovEnd
                            _vmo[rSlot] = vmo
                            _vmoOff[rSlot] = if kind != KindProtNone {
                                vmoOff + (ovEnd - mStart)
                            } else {
                                0UL
                            }
                            _kind[rSlot] = kind
                        }
                    }

                    if kind == KindOwnedVmo && vmo != 0UL && !IsVmoReferencedLocked(vmo) {
                        let _ = SipAbi.CapRevoke(vmo, 1UL)
                    }
                }
            }
            i = i + 1
        }
        return 0L
    }

    /// Checks whether any active region slot still references <paramref name="vmo"/> while holding lock 0x10.
    /// @param vmo Backing VMO handle to search for.
    /// @returns True when at least one active slot references <paramref name="vmo"/>.
    private func IsVmoReferencedLocked(vmo uint64) bool {
        var i int32 = 0
        while i < MaxRegions {
            if _kind[i] != KindFree && _vmo[i] == vmo {
                return true
            }
            i = i + 1
        }
        return false
    }

    /// Finds an active region slot whose interval contains <paramref name="vaddr"/> while holding lock 0x10.
    /// @param vaddr Virtual address to locate.
    /// @returns Matching slot index, or -1 if unmapped.
    private func FindContainingRegionLocked(vaddr uint64) int32 {
        var i int32 = 0
        while i < MaxRegions {
            if _kind[i] != KindFree && vaddr >= _addr[i] && vaddr < (_addr[i] + _bytes[i]) {
                return i
            }
            i = i + 1
        }
        return -1
    }

    /// Finds an active region slot starting exactly at <paramref name="baseAddr"/> while holding lock 0x10.
    /// @param baseAddr Starting virtual address.
    /// @returns Matching slot index, or -1 if not found.
    private func FindExactStartLocked(baseAddr uint64) int32 {
        var i int32 = 0
        while i < MaxRegions {
            if _kind[i] != KindFree && _addr[i] == baseAddr {
                return i
            }
            i = i + 1
        }
        return -1
    }

    /// Finds the first unused slot in the virtual memory region table while holding lock 0x10.
    /// @returns Free slot index (0..127), or -1 when full.
    private func FindFreeSlotLocked() int32 {
        var i int32 = 0
        while i < MaxRegions {
            if _kind[i] == KindFree {
                return i
            }
            i = i + 1
        }
        return -1
    }
}
