package Basalt.Sip.Fs

import Basalt.Sip.Common
import Basalt.Sip.Heap

/// Multi-volume mount table routing `/volumes/<label>` across up to 4 secondary `BasaltFS v2`, read-only `FAT32`, and external `KindFsDriver` mounts.
public class VolumeMountTable {
    /// Maximum concurrently mounted secondary volumes under `/volumes/<label>`.
    public const MaxMounts int32 = 4

    /// Fixed byte stride per mount label slot (`1..31` ASCII bytes).
    private const LabelStride int32 = 32

    /// Disjoint 4 KB internal path scratch VMO base used to forward sub-paths into mounted volumes.
    private const MountScratchBase uint64 = 0x0000008003100000UL

    /// Disjoint 8 KB probe window for auto-detecting BasaltFS v2 superblocks vs FAT32 BPB on RAM VMOs.
    private const MountProbeBase uint64 = 0x0000008003102000UL

    /// Disjoint 16 KB window for up to 4 external `KindFsDriver` 4 KB session rings (`0x110000..0x113FFF`).
    private const ExtMountRingBase uint64 = 0x0000008003110000UL

    /// Disjoint 64 KB window for mapping caller output VMOs when synthesizing `/volumes` entries or encoding mounted inodes.
    private const MountListDstBase uint64 = 0x0000008003120000UL

    /// Disjoint 64 KB temporary staging window for encoding mounted inode prefixes on directory listings.
    private const MountListSrcBase uint64 = 0x0000008003140000UL

    /// Supervisor directory endpoint handle used by secondary mounts to connect to `BLK.*`.
    private let _dirEp uint64

    /// Mapped Supervisor directory session ring virtual base address.
    private let _dirRingVaddr uint64

    /// Backing 4 KB VMO handle for <see cref="MountScratchBase"/>.
    private var _scratchVmo uint64

    /// Per-slot active flag (0 = free, 1 = mounted).
    private let _active[]uint8

    /// Per-slot resolved filesystem kind (`MountFsKindBasaltFs`, `MountFsKindFat32`, `MountFsKindExternal`).
    private let _fsKind[]uint32

    /// Per-slot read-only enforcement flag (1 = read-only).
    private let _readOnly[]uint8

    /// Per-slot backing block or driver service tag.
    private let _backendTag[]uint64

    /// Per-slot label ASCII byte lengths (`1..31`).
    private let _labelLens[]int32

    /// Flat label byte pool (`MaxMounts * LabelStride` bytes).
    private let _labels[]uint8

    /// Active secondary `BasaltFsVolume` instances indexed by mount slot (`0..3`).
    private let _basaltVols[]BasaltFsVolume

    /// Active read-only `Fat32MountedVolume` instances indexed by mount slot (`0..3`).
    private let _fatVols[]Fat32MountedVolume

    /// External `KindFsDriver` client channel endpoints indexed by mount slot (`0..3`).
    private let _extEp[]uint64

    /// External `KindFsDriver` 4 KB session ring VMO handles indexed by mount slot (`0..3`).
    private let _extRingVmo[]uint64

    /// Monotonic RPC correlation counter for external `KindFsDriver` forwarding calls.
    private var _extReqId uint64

    /// Initializes an empty multi-volume mount table.
    /// @param dirEp Supervisor directory channel endpoint handle.
    /// @param dirRingVaddr Mapped virtual base address of the Supervisor directory ring.
    public init(dirEp uint64, dirRingVaddr uint64) {
        _dirEp = dirEp
        _dirRingVaddr = dirRingVaddr
        _scratchVmo = 0UL
        _active = [4]uint8{}
        _fsKind = [4]uint32{}
        _readOnly = [4]uint8{}
        _backendTag = [4]uint64{}
        _labelLens = [4]int32{}
        _labels = [128]uint8{}
        _basaltVols = [4]BasaltFsVolume{}
        _fatVols = [4]Fat32MountedVolume{}
        _extEp = [4]uint64{}
        _extRingVmo = [4]uint64{}
        _extReqId = 1UL
    }

    /// Allocates internal scratch VMO backing <see cref="MountScratchBase"/>.
    /// @returns True when initialized cleanly.
    public func Initialize() bool {
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out _scratchVmo) != 0L {
            return false
        }
        let st = SipAbi.VmoMap(0UL, _scratchVmo, MountScratchBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped)
        if st != 0L {
            let _ = SipAbi.CapRevoke(_scratchVmo, 1UL)
            _scratchVmo = 0UL
            return false
        }
        SipAbi.MemZero(MountScratchBase, 4096UL)
        return true
    }

    /// Flushes and unmounts all active secondary volumes and releases internal scratch resources cleanly.
    public func ShutdownAll() void {
        var s int32 = 0
        while s < MaxMounts {
            if _active[s] != 0U {
                ReleaseMountSlot(s)
            }
            s = s + 1
        }
        if _scratchVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, _scratchVmo, MountScratchBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(_scratchVmo, 1UL)
            _scratchVmo = 0UL
        }
        SipHeap.Release(_active)
        SipHeap.Release(_fsKind)
        SipHeap.Release(_readOnly)
        SipHeap.Release(_backendTag)
        SipHeap.Release(_labelLens)
        SipHeap.Release(_labels)
        SipHeap.Release(_basaltVols)
        SipHeap.Release(_fatVols)
        SipHeap.Release(_extEp)
        SipHeap.Release(_extRingVmo)
    }

    /// Aborts any uncommitted write streams owned by disconnected <paramref name="clientSlot"/> across all mounted `BasaltFS v2` volumes.
    /// @param clientSlot Disconnected client session slot index.
    public func OnClientDisconnected(clientSlot int32) void {
        var s int32 = 0
        while s < MaxMounts {
            if _active[s] != 0U && _fsKind[s] == SipServiceProtocol.MountFsKindBasaltFs {
                _basaltVols[s].OnClientDisconnected(clientSlot)
            }
            s = s + 1
        }
    }

    /// Flushes all active writable secondary `BasaltFS v2` volumes.
    public func SyncAll() void {
        var s int32 = 0
        while s < MaxMounts {
            if _active[s] != 0U && _fsKind[s] == SipServiceProtocol.MountFsKindBasaltFs && _readOnly[s] == 0U {
                let _ = _basaltVols[s].SyncVolume()
            }
            s = s + 1
        }
    }

    /// Handles `FsOpMountVolume`, mounting a secondary `BasaltFS v2`, read-only `FAT32`, or external `KindFsDriver` at `/volumes/<label>`.
    /// @param ep Caller client channel endpoint handle (for receiving optional RAM VMO or external session handles).
    /// @param ringAddr Mapped 4 KB caller session ring base address carrying the mount label at `RingPathOffset`.
    /// @param isAdminRoot True only when called on a full-rights root session (`rootIno == 1 && isAdmin`).
    /// @param flags Mount flags (`FsFlagRingPath`, `FsFlagMountReadOnly`, `FsFlagMountRamVmo`).
    /// @param arg0 Block service tag (`BLK.NVME`, `BLK.AHCI`, `BLK.USB`) or RAM VMO byte length when `FsFlagMountRamVmo` is set.
    /// @param arg1 Requested filesystem kind (`MountFsKindAuto`, `MountFsKindBasaltFs`, `MountFsKindFat32`, `MountFsKindExternal`).
    /// @param arg2 Optional `FormatConfirmMagic` authorizing initial BasaltFS v2 format on an unformatted secondary disk/RAM VMO.
    /// @param name0 Ring offset of mount label.
    /// @param name1 Byte length of mount label.
    /// @param outR0 Receives encoded mount root inode (`EncodeMountedInode(slot, 1U)`).
    /// @param outR1 Receives resolved filesystem kind code.
    /// @returns RpcOk on success, or an explicit negative RPC error code.
    public func HandleMountVolume(
        ep uint64,
        ringAddr uint64,
        isAdminRoot bool,
        flags uint32,
        arg0 uint64,
        arg1 uint64,
        arg2 uint64,
        name0 uint64,
        name1 uint64,
        out outR0 uint64,
        out outR1 uint64
    ) int32 {
        outR0 = 0UL
        outR1 = 0UL

        let isRam = (flags & SipServiceProtocol.FsFlagMountRamVmo) != 0U
        let reqKind = uint32(arg1 & 0xFFFFFFFFUL)
        var ramVmo uint64 = 0UL
        var extEp uint64 = 0UL
        var extRingVmo uint64 = 0UL

        if reqKind == SipServiceProtocol.MountFsKindExternal {
            let gotEp = SipServiceProtocol.TryRecvHandleNonBlocking(ep, out extEp)
            let gotRing = gotEp && SipServiceProtocol.TryRecvHandleNonBlocking(ep, out extRingVmo)
            if !gotRing {
                if extEp != 0UL {
                    let _ = SipAbi.CapRevoke(extEp, 0UL)
                }
                if extRingVmo != 0UL {
                    let _ = SipAbi.CapRevoke(extRingVmo, 1UL)
                }
                return SipServiceProtocol.RpcErrInvalid
            }
        } else if isRam {
            if !SipServiceProtocol.TryRecvHandleNonBlocking(ep, out ramVmo) || ramVmo == 0UL {
                return SipServiceProtocol.RpcErrInvalid
            }
        }

        if !isAdminRoot {
            CleanupMountTransfers(ramVmo, extEp, extRingVmo)
            return SipServiceProtocol.RpcErrDenied
        }

        let labelBuf = [32]uint8{}
        var labelLen int32 = 0
        let labelOk = ReadValidatedLabel(flags, ringAddr, name0, name1, labelBuf, out labelLen)
        if !labelOk {
            SipHeap.Release(labelBuf)
            CleanupMountTransfers(ramVmo, extEp, extRingVmo)
            return SipServiceProtocol.RpcErrInvalid
        }
        if FindSlotByLabelSlice(labelBuf, labelLen) >= 0 {
            SipHeap.Release(labelBuf)
            CleanupMountTransfers(ramVmo, extEp, extRingVmo)
            return SipServiceProtocol.RpcErrExists
        }
        let slot = FindFreeSlot()
        if slot < 0 {
            SipHeap.Release(labelBuf)
            CleanupMountTransfers(ramVmo, extEp, extRingVmo)
            return SipServiceProtocol.RpcErrNoSpace
        }

        let wantRo = (flags & SipServiceProtocol.FsFlagMountReadOnly) != 0U
        let allowFormat = arg2 == SipServiceProtocol.FormatConfirmMagic && !wantRo
        let slotIndex = slot + 1

        if reqKind == SipServiceProtocol.MountFsKindExternal {
            var mapped uint64 = 0UL
            let extRingAddr = ExtMountRingBase + (uint64(slot) * 4096UL)
            let mapSt = SipAbi.VmoMap(0UL, extRingVmo, extRingAddr, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped)
            if mapSt != 0L {
                SipHeap.Release(labelBuf)
                CleanupMountTransfers(0UL, extEp, extRingVmo)
                return SipServiceProtocol.RpcErrDenied
            }
            StoreSlotMeta(slot, SipServiceProtocol.MountFsKindExternal, wantRo, arg0, labelBuf, labelLen)
            _extEp[slot] = extEp
            _extRingVmo[slot] = extRingVmo
            SipHeap.Release(labelBuf)
            outR0 = uint64(SipServiceProtocol.EncodeMountedInode(slot, 1U))
            outR1 = uint64(SipServiceProtocol.MountFsKindExternal)
            return SipServiceProtocol.RpcOk
        }

        var resolvedKind = reqKind
        if resolvedKind == SipServiceProtocol.MountFsKindAuto && isRam {
            resolvedKind = ProbeRamVmoFsKind(ramVmo, arg0)
            if resolvedKind == 0U && allowFormat {
                resolvedKind = SipServiceProtocol.MountFsKindBasaltFs
            }
        }

        if resolvedKind == SipServiceProtocol.MountFsKindBasaltFs ||
            (resolvedKind == SipServiceProtocol.MountFsKindAuto && !isRam) {
            let bTag = if isRam {
                SipServiceProtocol.RamDiskSerialMagic
            } else {
                arg0
            }
            let rBytes = if isRam {
                arg0
            } else {
                0UL
            }
            let vol = BasaltFsVolume(_dirEp, _dirRingVaddr, bTag, slotIndex, ramVmo, rBytes, wantRo)
            if vol.InitializeSecondaryMount(allowFormat) {
                StoreSlotMeta(slot, SipServiceProtocol.MountFsKindBasaltFs, wantRo, bTag, labelBuf, labelLen)
                _basaltVols[slot] = vol
                SipHeap.Release(labelBuf)
                outR0 = uint64(SipServiceProtocol.EncodeMountedInode(slot, 1U))
                outR1 = uint64(SipServiceProtocol.MountFsKindBasaltFs)
                return SipServiceProtocol.RpcOk
            }
            vol.Shutdown()
            SipHeap.Release(vol)
            if resolvedKind == SipServiceProtocol.MountFsKindBasaltFs {
                SipHeap.Release(labelBuf)
                return SipServiceProtocol.RpcErrUnsupportedFormat
            }
            ramVmo = 0UL
        }

        if resolvedKind == SipServiceProtocol.MountFsKindFat32 ||
            (resolvedKind == SipServiceProtocol.MountFsKindAuto && !isRam) {
            let bTag = if isRam {
                SipServiceProtocol.RamDiskSerialMagic
            } else {
                arg0
            }
            let rBytes = if isRam {
                arg0
            } else {
                0UL
            }
            let fat = Fat32MountedVolume(_dirEp, _dirRingVaddr, bTag, slotIndex, ramVmo, rBytes)
            if fat.InitializeAndMount() {
                StoreSlotMeta(slot, SipServiceProtocol.MountFsKindFat32, true, bTag, labelBuf, labelLen)
                _fatVols[slot] = fat
                SipHeap.Release(labelBuf)
                outR0 = uint64(SipServiceProtocol.EncodeMountedInode(slot, 1U))
                outR1 = uint64(SipServiceProtocol.MountFsKindFat32)
                return SipServiceProtocol.RpcOk
            }
            fat.Shutdown()
            SipHeap.Release(fat)
            SipHeap.Release(labelBuf)
            return SipServiceProtocol.RpcErrUnsupportedFormat
        }

        SipHeap.Release(labelBuf)
        CleanupMountTransfers(ramVmo, extEp, extRingVmo)
        return SipServiceProtocol.RpcErrUnsupportedFormat
    }

    /// Handles `FsOpUnmountVolume`, rejecting non-admin callers or mounts held by open scoped sessions or write streams.
    /// @param ringAddr Mapped 4 KB caller session ring base address carrying the mount label.
    /// @param isAdminRoot True only when called on a full-rights root session.
    /// @param flags Request flags (`FsFlagRingPath`).
    /// @param name0 Ring offset or inline chunk 0 of mount label.
    /// @param name1 Byte length or inline chunk 1 of mount label.
    /// @param clientEp Active client endpoint table (`MaxClients = 32`).
    /// @param clientRootInode Per-client subtree root inode table.
    /// @param maxClients Length of <paramref name="clientEp"/>.
    /// @returns RpcOk when unmounted cleanly, RpcErrDenied if unprivileged, RpcErrExists if busy, or RpcErrNotFound.
    public func HandleUnmountVolume(
        ringAddr uint64,
        isAdminRoot bool,
        flags uint32,
        name0 uint64,
        name1 uint64,
        clientEp[]uint64,
        clientRootInode[]uint32,
        maxClients int32
    ) int32 {
        if !isAdminRoot {
            return SipServiceProtocol.RpcErrDenied
        }
        let labelBuf = [32]uint8{}
        var labelLen int32 = 0
        let ok = ReadValidatedLabel(flags, ringAddr, name0, name1, labelBuf, out labelLen)
        let slot = if ok {
            FindSlotByLabelSlice(labelBuf, labelLen)
        } else {
            -1
        }
        SipHeap.Release(labelBuf)
        if !ok {
            return SipServiceProtocol.RpcErrInvalid
        }
        if slot < 0 {
            return SipServiceProtocol.RpcErrNotFound
        }

        var c int32 = 0
        while c < maxClients {
            if clientEp[c] != 0UL && SipServiceProtocol.DecodeMountedSlot(clientRootInode[c]) == slot {
                return SipServiceProtocol.RpcErrExists
            }
            c = c + 1
        }
        if _fsKind[slot] == SipServiceProtocol.MountFsKindBasaltFs && _basaltVols[slot].HasActiveStreams() {
            return SipServiceProtocol.RpcErrExists
        }

        ReleaseMountSlot(slot)
        return SipServiceProtocol.RpcOk
    }

    /// Handles `FsOpListMounts`, writing 64-byte mount descriptor records into a caller-transferred writable VMO grant.
    /// @param outVmoGrant Caller writable 4 KB output VMO grant.
    /// @param outCount Receives active mounted volume count (`0..4`).
    /// @returns RpcOk on success, or negative RPC status.
    public func HandleListMounts(outVmoGrant uint64, out outCount uint64) int32 {
        outCount = 0UL
        var mapped uint64 = 0UL
        let mapSt = SipAbi.VmoMap(0UL, outVmoGrant, MountListDstBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped)
        if mapSt != 0L {
            let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }
        SipAbi.MemZero(MountListDstBase, 4096UL)

        var count uint64 = 0UL
        var s int32 = 0
        while s < MaxMounts {
            if _active[s] != 0U {
                var totalB uint64 = 0UL
                var usedB uint64 = 0UL
                var liveIno uint64 = 0UL
                var gen uint64 = 0UL
                if _fsKind[s] == SipServiceProtocol.MountFsKindBasaltFs {
                    _basaltVols[s].StatVolume(out totalB, out usedB, out liveIno, out gen)
                } else if _fsKind[s] == SipServiceProtocol.MountFsKindFat32 {
                    _fatVols[s].StatVolume(out totalB, out usedB, out liveIno, out gen)
                }
                let rec = MountListDstBase + (count * SipServiceProtocol.MountRecordBytes)
                SipAbi.WriteU32(rec + 0x00UL, _fsKind[s])
                SipAbi.WriteU32(rec + 0x04UL, uint32(_readOnly[s]))
                SipAbi.WriteU64(rec + 0x08UL, _backendTag[s])
                SipAbi.WriteU64(rec + 0x10UL, totalB)
                SipAbi.WriteU64(rec + 0x18UL, usedB)
                SipAbi.WriteU32(rec + 0x20UL, SipServiceProtocol.EncodeMountedInode(s, 1U))
                let copyLen = if _labelLens[s] > 24 {
                    24
                } else {
                    _labelLens[s]
                }
                SipAbi.WriteU16(rec + 0x24UL, uint16(copyLen))
                var i int32 = 0
                while i < copyLen {
                    SipAbi.WriteU8(rec + 0x28UL + uint64(i), _labels[(s * LabelStride) + i])
                    i = i + 1
                }
                count = count + 1UL
            }
            s = s + 1
        }

        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, outVmoGrant, MountListDstBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
        outCount = count
        return SipServiceProtocol.RpcOk
    }

    /// Checks whether a mounted inode identifier <paramref name="inodeId"/> is an active directory inside <paramref name="scopedRoot"/>.
    /// @param inodeId Candidate routed mounted inode identifier.
    /// @param scopedRoot Caller's session subtree root inode (`InodeRoot` or a mounted inode in the same slot).
    /// @returns True when valid and within subtree.
    public func IsLiveMountedDirectoryInSubtree(inodeId uint32, scopedRoot uint32) bool {
        let slot = SipServiceProtocol.DecodeMountedSlot(inodeId)
        if slot < 0 || _active[slot] == 0U {
            return false
        }
        var localScope uint32 = 1U
        if SipServiceProtocol.IsMountedInode(scopedRoot) {
            if SipServiceProtocol.DecodeMountedSlot(scopedRoot) != slot {
                return false
            }
            localScope = SipServiceProtocol.DecodeMountedLocalInode(scopedRoot)
        } else if scopedRoot != BasaltFsVolume.InodeRoot && scopedRoot != BasaltFsVolume.InodeVolumes {
            return false
        }
        let localIno = SipServiceProtocol.DecodeMountedLocalInode(inodeId)
        if _fsKind[slot] == SipServiceProtocol.MountFsKindBasaltFs {
            return _basaltVols[slot].IsLiveDirectoryInSubtree(localIno, localScope)
        }
        if _fsKind[slot] == SipServiceProtocol.MountFsKindFat32 {
            return _fatVols[slot].IsLiveDirectoryInSubtree(localIno, localScope)
        }
        return localIno == 1U
    }

    /// Checks whether <paramref name="inodeId"/> lies within <paramref name="scopedRoot"/> for mounted volumes.
    /// @param inodeId Target mounted inode ID.
    /// @param scopedRoot Caller's session subtree root inode.
    /// @returns True when permitted.
    public func IsMountedInSubtree(inodeId uint32, scopedRoot uint32) bool {
        let slot = SipServiceProtocol.DecodeMountedSlot(inodeId)
        if slot < 0 || _active[slot] == 0U {
            return false
        }
        var localScope uint32 = 1U
        if SipServiceProtocol.IsMountedInode(scopedRoot) {
            if SipServiceProtocol.DecodeMountedSlot(scopedRoot) != slot {
                return false
            }
            localScope = SipServiceProtocol.DecodeMountedLocalInode(scopedRoot)
        } else if scopedRoot != BasaltFsVolume.InodeRoot && scopedRoot != BasaltFsVolume.InodeVolumes {
            return false
        }
        let localIno = SipServiceProtocol.DecodeMountedLocalInode(inodeId)
        if _fsKind[slot] == SipServiceProtocol.MountFsKindBasaltFs {
            return _basaltVols[slot].IsInSubtree(localIno, localScope)
        }
        if _fsKind[slot] == SipServiceProtocol.MountFsKindFat32 {
            return _fatVols[slot].IsInSubtree(localIno, localScope)
        }
        return true
    }

    /// Attempts to intercept and resolve a `FsOpLookupPath` traversing `/volumes/<label>[/...]` or starting from a mounted inode.
    /// @param rootIno Caller's session subtree root inode.
    /// @param baseIno Caller's base directory inode (`arg0`).
    /// @param flags Request flags (`FsFlagRingPath`).
    /// @param ringAddr Mapped 4 KB caller session ring base address.
    /// @param name0 Inline chunk 0 or ring path byte offset.
    /// @param name1 Inline chunk 1 or ring path byte length.
    /// @param outHandled Set true when this mount table handled the lookup (and <paramref name="outStatus"/> is authoritative).
    /// @param outStatus Receives RPC status when <paramref name="outHandled"/> is true.
    /// @param outR0 Receives resolved encoded inode ID (or 0 if final leaf missing).
    /// @param outR1 Receives encoded parent inode ID.
    /// @param outR2 Receives packed `(leafOff << 32) | (leafLen << 16) | kind`.
    /// @param outR3 Receives regular file byte length.
    public func TryRouteLookupPath(
        rootIno uint32,
        baseIno uint32,
        flags uint32,
        ringAddr uint64,
        name0 uint64,
        name1 uint64,
        out outHandled bool,
        out outStatus int32,
        out outR0 uint64,
        out outR1 uint64,
        out outR2 uint64,
        out outR3 uint64
    ) void {
        outHandled = false
        outStatus = SipServiceProtocol.RpcOk
        outR0 = 0UL
        outR1 = 0UL
        outR2 = 0UL
        outR3 = 0UL

        if SipServiceProtocol.IsMountedInode(rootIno) || SipServiceProtocol.IsMountedInode(baseIno) {
            outHandled = true
            let refIno = if SipServiceProtocol.IsMountedInode(baseIno) {
                baseIno
            } else {
                rootIno
            }
            let slot = SipServiceProtocol.DecodeMountedSlot(refIno)
            if slot < 0 || _active[slot] == 0U || !IsMountedInSubtree(refIno, rootIno) {
                outStatus = SipServiceProtocol.RpcErrDenied
                return
            }
            let localScope = if SipServiceProtocol.IsMountedInode(rootIno) {
                SipServiceProtocol.DecodeMountedLocalInode(rootIno)
            } else {
                1U
            }
            let localBase = if baseIno == 0U {
                localScope
            } else {
                SipServiceProtocol.DecodeMountedLocalInode(baseIno)
            }
            outStatus = LookupInsideMountedSlot(
                slot,
                localScope,
                localBase,
                flags,
                ringAddr,
                name0,
                name1,
                out outR0,
                out outR1,
                out outR2,
                out outR3
            )
            return
        }

        if rootIno != BasaltFsVolume.InodeRoot && rootIno != BasaltFsVolume.InodeVolumes {
            return
        }

        var pLen uint32 = 0U
        if !CopyCallerPathToScratch(flags, ringAddr, name0, name1, out pLen) || pLen == 0U {
            return
        }

        let isAbs = SipAbi.ReadU8(MountScratchBase) == 0x2FU
        var pos uint32 = 0U
        if isAbs && rootIno == BasaltFsVolume.InodeRoot {
            if !MatchesPrefixAt(MountScratchBase, pLen, "/volumes/") {
                return
            }
            pos = 9U
        } else if baseIno == BasaltFsVolume.InodeVolumes || (isAbs && rootIno == BasaltFsVolume.InodeVolumes) {
            while pos < pLen && SipAbi.ReadU8(MountScratchBase + uint64(pos)) == 0x2FU {
                pos = pos + 1U
            }
        } else {
            return
        }

        if pos >= pLen {
            return
        }
        let labelStart = pos
        while pos < pLen && SipAbi.ReadU8(MountScratchBase + uint64(pos)) != 0x2FU {
            pos = pos + 1U
        }
        let labelLen = int32(pos - labelStart)
        let slot = FindSlotByMem(MountScratchBase + uint64(labelStart), labelLen)
        if slot < 0 {
            return
        }

        outHandled = true
        while pos < pLen && SipAbi.ReadU8(MountScratchBase + uint64(pos)) == 0x2FU {
            pos = pos + 1U
        }
        if pos >= pLen {
            outStatus = SipServiceProtocol.RpcOk
            outR0 = uint64(SipServiceProtocol.EncodeMountedInode(slot, 1U))
            outR1 = uint64(BasaltFsVolume.InodeVolumes)
            outR2 = (uint64(labelStart) << 32) | (uint64(labelLen) << 16) | uint64(InodeTree.KindDirectory)
            outR3 = 0UL
            return
        }

        let subLen = pLen - pos
        SipAbi.WriteU8(MountScratchBase + SipServiceProtocol.RingPathOffset, 0x2FU)
        var k uint32 = 0U
        while k < subLen && (k + 1U) < SipServiceProtocol.RingPathMaxBytes {
            let b = SipAbi.ReadU8(MountScratchBase + uint64(pos + k))
            SipAbi.WriteU8(MountScratchBase + SipServiceProtocol.RingPathOffset + 1UL + uint64(k), b)
            k = k + 1U
        }
        SipAbi.MemoryFence()
        outStatus = LookupInsideMountedSlot(
            slot,
            1U,
            1U,
            SipServiceProtocol.FsFlagRingPath,
            MountScratchBase,
            SipServiceProtocol.RingPathOffset,
            uint64(k + 1U),
            out outR0,
            out outR1,
            out outR2,
            out outR3
        )
    }

    /// Appends active mount labels as directory entries into `/volumes` listings (`FsOpListDirUtf8` or `FsOpListDir`).
    /// @param outVmoGrant Caller writable output VMO grant.
    /// @param isUtf8 True for `FsOpListDirUtf8`, false for 64-byte legacy `FsOpListDir`.
    /// @param startCursor Pagination start cursor for UTF-8 listings.
    /// @param outBufBytes Requested output VMO byte length.
    /// @param outCount Receives number of synthesized mount entries written.
    /// @param outNextCursor Receives next cursor (always 0 for `<= 4` mounts).
    /// @returns RpcOk on success, or negative RPC status.
    public func ListVolumesDirectory(
        outVmoGrant uint64,
        isUtf8 bool,
        startCursor uint64,
        outBufBytes uint64,
        out outCount uint64,
        out outNextCursor uint64
    ) int32 {
        outCount = 0UL
        outNextCursor = 0UL
        let mapBytes = if !isUtf8 || outBufBytes < 4096UL {
            4096UL
        } else if outBufBytes > 65536UL {
            65536UL
        } else {
            (outBufBytes + 4095UL) & 0xFFFFFFFFFFFFF000UL
        }
        var mapped uint64 = 0UL
        let mapSt = SipAbi.VmoMap(0UL, outVmoGrant, MountListDstBase, 0UL, mapBytes, SipAbi.ProtReadWrite, out mapped)
        if mapSt != 0L {
            let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }
        SipAbi.MemZero(MountListDstBase, mapBytes)

        var seen uint64 = 0UL
        var written uint64 = 0UL
        var used uint64 = 0UL
        var s int32 = 0
        while s < MaxMounts {
            if _active[s] != 0U {
                let encIno = SipServiceProtocol.EncodeMountedInode(s, 1U)
                let nLen = uint32(_labelLens[s])
                if isUtf8 {
                    if seen >= startCursor {
                        let recLen = uint64((32U + nLen + 7U) & 0xFFFFFFF8U)
                        if (used + recLen) <= mapBytes {
                            let dst = MountListDstBase + used
                            SipAbi.WriteU32(dst + 0x00UL, encIno)
                            SipAbi.WriteU32(dst + 0x04UL, InodeTree.KindDirectory)
                            SipAbi.WriteU64(dst + 0x08UL, 0UL)
                            SipAbi.WriteU64(dst + 0x10UL, 0UL)
                            SipAbi.WriteU16(dst + 0x18UL, uint16(recLen))
                            SipAbi.WriteU16(dst + 0x1AUL, uint16(nLen))
                            var c uint32 = 0U
                            while c < nLen {
                                SipAbi.WriteU8(dst + 0x20UL + uint64(c), _labels[(s * LabelStride) + int32(c)])
                                c = c + 1U
                            }
                            used = used + recLen
                            written = written + 1UL
                        }
                    }
                    seen = seen + 1UL
                } else if written < 64UL {
                    let dst = MountListDstBase + (written * 64UL)
                    SipAbi.WriteU32(dst + 0x00UL, encIno)
                    SipAbi.WriteU32(dst + 0x04UL, InodeTree.KindDirectory)
                    SipAbi.WriteU32(dst + 0x08UL, BasaltFsVolume.InodeVolumes)
                    SipAbi.WriteU32(dst + 0x0CUL, nLen)
                    let copyN = if nLen > 16U {
                        16U
                    } else {
                        nLen
                    }
                    var c uint32 = 0U
                    while c < copyN {
                        SipAbi.WriteU8(dst + 0x28UL + uint64(c), _labels[(s * LabelStride) + int32(c)])
                        c = c + 1U
                    }
                    written = written + 1UL
                }
            }
            s = s + 1
        }

        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, outVmoGrant, MountListDstBase, 0UL, mapBytes)
        let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
        outCount = written
        return SipServiceProtocol.RpcOk
    }

    /// Dispatches an inode-targeted filesystem RPC onto the owning secondary mount slot when `arg0` is a mounted inode.
    /// @param clientSlot Calling client session slot index (`0..31`).
    /// @param ep Calling client endpoint handle.
    /// @param rootIno Caller's session subtree root inode.
    /// @param canRead True when caller holds read right.
    /// @param canWrite True when caller holds write right.
    /// @param ringAddr Mapped 4 KB caller session ring base address.
    /// @param opCode Filesystem RPC opcode.
    /// @param flags Request flags.
    /// @param arg0 Primary mounted inode argument.
    /// @param arg1 Secondary argument (size, destination inode, offset, or cursor).
    /// @param arg2 Tertiary argument (buffer capacity or read length).
    /// @param name0 Inline chunk 0 or ring path offset.
    /// @param name1 Inline chunk 1 or ring path byte length.
    /// @param outR0 Receives response word 0 (with child inodes re-encoded for the mount slot).
    /// @param outR1 Receives response word 1.
    /// @param outR2 Receives response word 2.
    /// @param outR3 Receives response word 3.
    /// @returns Signed RPC status code.
    public func DispatchMountedInodeOp(
        clientSlot int32,
        ep uint64,
        rootIno uint32,
        canRead bool,
        canWrite bool,
        ringAddr uint64,
        opCode uint32,
        flags uint32,
        arg0 uint64,
        arg1 uint64,
        arg2 uint64,
        name0 uint64,
        name1 uint64,
        out outR0 uint64,
        out outR1 uint64,
        out outR2 uint64,
        out outR3 uint64
    ) int32 {
        outR0 = 0UL
        outR1 = 0UL
        outR2 = 0UL
        outR3 = 0UL

        let mountedIno = uint32(arg0)
        let slot = SipServiceProtocol.DecodeMountedSlot(mountedIno)
        let validSlot = slot >= 0 && _active[slot] != 0U && IsMountedInSubtree(mountedIno, rootIno)
        let localIno = SipServiceProtocol.DecodeMountedLocalInode(mountedIno)
        let localScope = if SipServiceProtocol.IsMountedInode(rootIno) {
            SipServiceProtocol.DecodeMountedLocalInode(rootIno)
        } else {
            1U
        }
        let isRo = if slot >= 0 {
            _readOnly[slot] != 0U
        } else {
            true
        }

        if opCode == SipServiceProtocol.FsOpStatEntry {
            if !canRead || !validSlot {
                return SipServiceProtocol.RpcErrDenied
            }
            let st = StatInSlot(slot, localScope, localIno, out outR0, out outR1, out outR2, out outR3)
            if st == SipServiceProtocol.RpcOk {
                outR3 = if localIno == 1U && !SipServiceProtocol.IsMountedInode(rootIno) {
                    uint64(BasaltFsVolume.InodeVolumes)
                } else {
                    uint64(SipServiceProtocol.EncodeMountedInode(slot, uint32(outR3)))
                }
            }
            return st
        }
        if opCode == SipServiceProtocol.FsOpQueryTimestamps {
            if !canRead || !validSlot {
                return SipServiceProtocol.RpcErrDenied
            }
            if _fsKind[slot] == SipServiceProtocol.MountFsKindBasaltFs {
                return _basaltVols[slot].QueryTimestamps(
                    localScope,
                    localIno,
                    out outR0,
                    out outR1,
                    out outR2,
                    out outR3
                )
            }
            if _fsKind[slot] == SipServiceProtocol.MountFsKindFat32 {
                return _fatVols[slot].QueryTimestamps(localScope, localIno, out outR0, out outR1, out outR2, out outR3)
            }
            return SipServiceProtocol.RpcErrUnsupportedFormat
        }
        if opCode == SipServiceProtocol.FsOpMkdir {
            if !canWrite || !validSlot || isRo || _fsKind[slot] != SipServiceProtocol.MountFsKindBasaltFs {
                return SipServiceProtocol.RpcErrDenied
            }
            let st = _basaltVols[slot].MakeDirectory(localIno, flags, ringAddr, name0, name1, out outR0, out outR1)
            if st == SipServiceProtocol.RpcOk && outR0 != 0UL {
                outR0 = uint64(SipServiceProtocol.EncodeMountedInode(slot, uint32(outR0)))
            }
            return st
        }
        if opCode == SipServiceProtocol.FsOpWriteFile {
            var srcGrant uint64 = 0UL
            if !SipServiceProtocol.TryRecvHandleNonBlocking(ep, out srcGrant) {
                return SipServiceProtocol.RpcErrInvalid
            }
            if !canWrite || !validSlot || isRo || _fsKind[slot] != SipServiceProtocol.MountFsKindBasaltFs {
                let _ = SipAbi.CapRevoke(srcGrant, 1UL)
                return SipServiceProtocol.RpcErrDenied
            }
            let st = _basaltVols[slot].WriteFileFromVmo(
                localIno,
                arg1,
                flags,
                ringAddr,
                name0,
                name1,
                srcGrant,
                out outR0,
                out outR1,
                out outR2
            )
            if st == SipServiceProtocol.RpcOk && outR0 != 0UL {
                outR0 = uint64(SipServiceProtocol.EncodeMountedInode(slot, uint32(outR0)))
            }
            return st
        }
        if opCode == SipServiceProtocol.FsOpReadFileRoVmo {
            if !canRead || !validSlot {
                return SipServiceProtocol.RpcErrDenied
            }
            var roGrant uint64 = 0UL
            var st int32 = SipServiceProtocol.RpcErrUnsupportedFormat
            if _fsKind[slot] == SipServiceProtocol.MountFsKindBasaltFs {
                st = _basaltVols[slot].OpenFileReadOnlyVmo(
                    localScope,
                    localIno,
                    flags,
                    ringAddr,
                    name0,
                    name1,
                    out roGrant,
                    out outR0,
                    out outR1,
                    out outR2
                )
            } else if _fsKind[slot] == SipServiceProtocol.MountFsKindFat32 {
                st = _fatVols[slot].OpenFileReadOnlyVmo(
                    localScope,
                    localIno,
                    flags,
                    ringAddr,
                    name0,
                    name1,
                    out roGrant,
                    out outR0,
                    out outR1,
                    out outR2
                )
            }
            if st != SipServiceProtocol.RpcOk {
                return st
            }
            if !SipServiceProtocol.SendHandleBlocking(ep, roGrant) {
                let _ = SipAbi.CapRevoke(roGrant, 1UL)
                return SipServiceProtocol.RpcErrIo
            }
            if outR0 != 0UL {
                outR0 = uint64(SipServiceProtocol.EncodeMountedInode(slot, uint32(outR0)))
            }
            return SipServiceProtocol.RpcOk
        }
        if opCode == SipServiceProtocol.FsOpListDir || opCode == SipServiceProtocol.FsOpListDirUtf8 {
            var outGrant uint64 = 0UL
            if !SipServiceProtocol.TryRecvHandleNonBlocking(ep, out outGrant) {
                return SipServiceProtocol.RpcErrInvalid
            }
            if !canRead || !validSlot {
                let _ = SipAbi.CapRevoke(outGrant, 1UL)
                return SipServiceProtocol.RpcErrDenied
            }
            return ListMountedDirectoryEncoded(
                slot,
                localScope,
                localIno,
                opCode == SipServiceProtocol.FsOpListDirUtf8,
                arg1,
                arg2,
                outGrant,
                out outR0,
                out outR1
            )
        }
        if opCode == SipServiceProtocol.FsOpReadRange {
            var outGrant uint64 = 0UL
            if !SipServiceProtocol.TryRecvHandleNonBlocking(ep, out outGrant) {
                return SipServiceProtocol.RpcErrInvalid
            }
            if !canRead || !validSlot {
                let _ = SipAbi.CapRevoke(outGrant, 1UL)
                return SipServiceProtocol.RpcErrDenied
            }
            if _fsKind[slot] == SipServiceProtocol.MountFsKindBasaltFs {
                return _basaltVols[slot].ReadFileRange(
                    localScope,
                    localIno,
                    arg1,
                    arg2,
                    outGrant,
                    out outR0,
                    out outR1,
                    out outR2
                )
            }
            if _fsKind[slot] == SipServiceProtocol.MountFsKindFat32 {
                return _fatVols[slot].ReadFileRange(
                    localScope,
                    localIno,
                    arg1,
                    arg2,
                    outGrant,
                    out outR0,
                    out outR1,
                    out outR2
                )
            }
            let _ = SipAbi.CapRevoke(outGrant, 1UL)
            return SipServiceProtocol.RpcErrUnsupportedFormat
        }
        if opCode == SipServiceProtocol.FsOpUnlink {
            if !canWrite || !validSlot || isRo || _fsKind[slot] != SipServiceProtocol.MountFsKindBasaltFs {
                return SipServiceProtocol.RpcErrDenied
            }
            return _basaltVols[slot].UnlinkFile(localIno, flags, ringAddr, name0, name1, out outR0, out outR1)
        }
        if opCode == SipServiceProtocol.FsOpRmdir {
            if !canWrite || !validSlot || isRo || _fsKind[slot] != SipServiceProtocol.MountFsKindBasaltFs {
                return SipServiceProtocol.RpcErrDenied
            }
            return _basaltVols[slot].RemoveDirectory(localIno, flags, ringAddr, name0, name1, out outR0, out outR1)
        }
        if opCode == SipServiceProtocol.FsOpRename {
            let dstIno = uint32(arg1)
            let dstSlot = SipServiceProtocol.DecodeMountedSlot(dstIno)
            if dstSlot != slot {
                return SipServiceProtocol.RpcErrInvalid
            }
            if !canWrite || !validSlot || isRo || _fsKind[slot] != SipServiceProtocol.MountFsKindBasaltFs {
                return SipServiceProtocol.RpcErrDenied
            }
            if !IsMountedInSubtree(dstIno, rootIno) {
                return SipServiceProtocol.RpcErrDenied
            }
            let localDst = SipServiceProtocol.DecodeMountedLocalInode(dstIno)
            return _basaltVols[slot].RenameEntry(localIno, localDst, flags, ringAddr, name0, name1, out outR0)
        }
        if opCode == SipServiceProtocol.FsOpOpenWriteStream {
            if !canWrite || !validSlot || isRo || _fsKind[slot] != SipServiceProtocol.MountFsKindBasaltFs {
                return SipServiceProtocol.RpcErrDenied
            }
            let st = _basaltVols[slot].OpenWriteStream(clientSlot, localIno, flags, ringAddr, name0, name1, out outR0)
            if st == SipServiceProtocol.RpcOk && outR0 != 0UL {
                outR0 = (uint64(slot + 1) << 16) | outR0
            }
            return st
        }
        return SipServiceProtocol.RpcErrInvalid
    }

    /// Dispatches a chunked write-stream chunk or commit RPC when <paramref name="streamId"/> encodes a mounted slot (`bits 16..19 != 0`).
    /// @param clientSlot Calling client session slot index.
    /// @param ep Calling client endpoint handle.
    /// @param canWrite True when caller holds write right.
    /// @param opCode Either `FsOpWriteStreamChunk` or `FsOpCommitWriteStream`.
    /// @param streamId Encoded stream identifier.
    /// @param arg1 Chunk byte length for `FsOpWriteStreamChunk`.
    /// @param outR0 Receives response word 0.
    /// @param outR1 Receives response word 1.
    /// @param outR2 Receives response word 2.
    /// @returns Signed RPC status code.
    public func DispatchMountedStreamOp(
        clientSlot int32,
        ep uint64,
        canWrite bool,
        opCode uint32,
        streamId uint64,
        arg1 uint64,
        out outR0 uint64,
        out outR1 uint64,
        out outR2 uint64
    ) int32 {
        outR0 = 0UL
        outR1 = 0UL
        outR2 = 0UL
        let slotEnc = int32((streamId >> 16) & 0xFUL)
        let slot = slotEnc - 1
        let localStream = streamId & 0xFFFFUL
        let slotValid = slot >= 0 && slot < MaxMounts && _active[slot] != 0U
        let isBfs = slotValid && _fsKind[slot] == SipServiceProtocol.MountFsKindBasaltFs
        let slotWritable = isBfs && _readOnly[slot] == 0U
        if opCode == SipServiceProtocol.FsOpWriteStreamChunk {
            var chunkGrant uint64 = 0UL
            if !SipServiceProtocol.TryRecvHandleNonBlocking(ep, out chunkGrant) {
                return SipServiceProtocol.RpcErrInvalid
            }
            if !canWrite || !slotWritable {
                let _ = SipAbi.CapRevoke(chunkGrant, 1UL)
                return SipServiceProtocol.RpcErrDenied
            }
            return _basaltVols[slot].WriteStreamChunk(clientSlot, localStream, arg1, chunkGrant, out outR0)
        }
        if opCode == SipServiceProtocol.FsOpAbortWriteStream {
            if !canWrite || !slotWritable {
                return SipServiceProtocol.RpcErrDenied
            }
            return _basaltVols[slot].AbortWriteStream(clientSlot, localStream)
        }
        if !canWrite || !slotWritable {
            return SipServiceProtocol.RpcErrDenied
        }
        let st = _basaltVols[slot].CommitWriteStream(clientSlot, localStream, out outR0, out outR1, out outR2)
        if st == SipServiceProtocol.RpcOk && outR0 != 0UL {
            outR0 = uint64(SipServiceProtocol.EncodeMountedInode(slot, uint32(outR0)))
        }
        return st
    }

    /// Resolves a path inside mount <paramref name="slot"/> and re-encodes returned inode and parent IDs.
    /// @param slot Mount slot index (`0..3`).
    /// @param localScope Local subtree root inode.
    /// @param localBase Local relative base directory inode.
    /// @param flags Path flags.
    /// @param ringAddr Readable ring virtual base address.
    /// @param name0 Inline chunk 0 or ring byte offset.
    /// @param name1 Inline chunk 1 or ring byte length.
    /// @param outR0 Receives encoded resolved inode (or 0).
    /// @param outR1 Receives encoded parent inode.
    /// @param outR2 Receives packed leaf metadata.
    /// @param outR3 Receives byte length.
    /// @returns Signed RPC status code.
    private func LookupInsideMountedSlot(
        slot int32,
        localScope uint32,
        localBase uint32,
        flags uint32,
        ringAddr uint64,
        name0 uint64,
        name1 uint64,
        out outR0 uint64,
        out outR1 uint64,
        out outR2 uint64,
        out outR3 uint64
    ) int32 {
        outR0 = 0UL
        outR1 = 0UL
        outR2 = 0UL
        outR3 = 0UL
        var st int32 = SipServiceProtocol.RpcErrUnsupportedFormat
        if _fsKind[slot] == SipServiceProtocol.MountFsKindBasaltFs {
            st = _basaltVols[slot].LookupPath(
                localScope,
                localBase,
                flags,
                ringAddr,
                name0,
                name1,
                out outR0,
                out outR1,
                out outR2,
                out outR3
            )
        } else if _fsKind[slot] == SipServiceProtocol.MountFsKindFat32 {
            st = _fatVols[slot].LookupPath(
                localScope,
                localBase,
                flags,
                ringAddr,
                name0,
                name1,
                out outR0,
                out outR1,
                out outR2,
                out outR3
            )
        } else if _fsKind[slot] == SipServiceProtocol.MountFsKindExternal && _extEp[slot] != 0UL {
            let extRing = ExtMountRingBase + (uint64(slot) * 4096UL)
            if (flags & SipServiceProtocol.FsFlagRingPath) != 0U &&
                name0 >= SipServiceProtocol.RingPathOffset &&
                name0 < 4096UL &&
                name1 <= (4096UL - name0) {
                SipAbi.MemCopy(extRing + SipServiceProtocol.RingPathOffset, ringAddr + name0, name1)
                SipAbi.MemoryFence()
                st = SipServiceProtocol.CallSessionBlocking(
                    _extEp[slot],
                    extRing,
                    SipServiceProtocol.FsOpLookupPath,
                    SipServiceProtocol.FsFlagRingPath,
                    NextExtReqId(),
                    uint64(localBase),
                    0UL,
                    0UL,
                    0UL,
                    SipServiceProtocol.RingPathOffset,
                    name1,
                    out outR0,
                    out outR1,
                    out outR2,
                    out outR3
                )
            }
        }
        if st == SipServiceProtocol.RpcOk {
            if outR0 != 0UL {
                outR0 = uint64(SipServiceProtocol.EncodeMountedInode(slot, uint32(outR0)))
            }
            if outR1 != 0UL {
                outR1 = uint64(SipServiceProtocol.EncodeMountedInode(slot, uint32(outR1)))
            }
        }
        return st
    }

    /// Queries local entry metadata inside mount <paramref name="slot"/>.
    /// @param slot Mount slot index (`0..3`).
    /// @param localScope Local subtree root inode.
    /// @param localIno Local target inode.
    /// @param outR0 Receives kind.
    /// @param outR1 Receives byte length.
    /// @param outR2 Receives hash.
    /// @param outR3 Receives local parent inode.
    /// @returns Signed RPC status code.
    private func StatInSlot(
        slot int32,
        localScope uint32,
        localIno uint32,
        out outR0 uint64,
        out outR1 uint64,
        out outR2 uint64,
        out outR3 uint64
    ) int32 {
        outR0 = 0UL
        outR1 = 0UL
        outR2 = 0UL
        outR3 = 0UL
        if _fsKind[slot] == SipServiceProtocol.MountFsKindBasaltFs {
            return _basaltVols[slot].StatEntry(localScope, localIno, out outR0, out outR1, out outR2, out outR3)
        }
        if _fsKind[slot] == SipServiceProtocol.MountFsKindFat32 {
            return _fatVols[slot].StatEntry(localScope, localIno, out outR0, out outR1, out outR2, out outR3)
        }
        return SipServiceProtocol.RpcErrUnsupportedFormat
    }

    /// Lists a mounted directory via a temporary VMO and copies records into <paramref name="outVmoGrant"/> with mounted inode prefixes applied.
    /// @param slot Mount slot index (`0..3`).
    /// @param localScope Local subtree root inode.
    /// @param localDir Local target directory inode.
    /// @param isUtf8 True for `FsOpListDirUtf8`, false for legacy 64-byte `FsOpListDir`.
    /// @param startCursor Pagination start cursor for UTF-8 listings.
    /// @param outBufBytes Requested output VMO byte capacity.
    /// @param outVmoGrant Caller writable output VMO grant.
    /// @param outCount Receives number of records written.
    /// @param outNextCursor Receives next pagination cursor.
    /// @returns Signed RPC status code.
    private func ListMountedDirectoryEncoded(
        slot int32,
        localScope uint32,
        localDir uint32,
        isUtf8 bool,
        startCursor uint64,
        outBufBytes uint64,
        outVmoGrant uint64,
        out outCount uint64,
        out outNextCursor uint64
    ) int32 {
        outCount = 0UL
        outNextCursor = 0UL
        let clamped = if !isUtf8 || outBufBytes < 4096UL {
            4096UL
        } else if outBufBytes > 65536UL {
            65536UL
        } else {
            (outBufBytes + 4095UL) & 0xFFFFFFFFFFFFF000UL
        }

        var tmpVmo uint64 = 0UL
        var tmpGrant uint64 = 0UL
        let rwGrant = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(clamped, out tmpVmo) != 0L {
            let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
            return SipServiceProtocol.RpcErrNoSpace
        }
        if SipAbi.VmoGrant(tmpVmo, rwGrant, out tmpGrant) != 0L {
            let _ = SipAbi.CapRevoke(tmpVmo, 1UL)
            let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }

        var st int32 = SipServiceProtocol.RpcErrUnsupportedFormat
        if _fsKind[slot] == SipServiceProtocol.MountFsKindBasaltFs {
            if isUtf8 {
                st = _basaltVols[slot].ListDirectoryUtf8(
                    localScope,
                    localDir,
                    startCursor,
                    clamped,
                    tmpGrant,
                    out outCount,
                    out outNextCursor
                )
            } else {
                st = _basaltVols[slot].ListDirectoryLegacy(localScope, localDir, tmpGrant, out outCount)
            }
        } else if _fsKind[slot] == SipServiceProtocol.MountFsKindFat32 {
            if isUtf8 {
                st = _fatVols[slot].ListDirectoryUtf8(
                    localScope,
                    localDir,
                    startCursor,
                    clamped,
                    tmpGrant,
                    out outCount,
                    out outNextCursor
                )
            } else {
                st = _fatVols[slot].ListDirectoryLegacy(localScope, localDir, tmpGrant, out outCount)
            }
        } else {
            let _ = SipAbi.CapRevoke(tmpGrant, 1UL)
        }

        if st != SipServiceProtocol.RpcOk {
            let _ = SipAbi.CapRevoke(tmpVmo, 1UL)
            let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
            return st
        }

        var mapped uint64 = 0UL
        let mSrc = SipAbi.VmoMap(0UL, tmpVmo, MountListSrcBase, 0UL, clamped, SipAbi.ProtRead, out mapped)
        let mDst = if mSrc == 0L {
            SipAbi.VmoMap(0UL, outVmoGrant, MountListDstBase, 0UL, clamped, SipAbi.ProtReadWrite, out mapped)
        } else {
            -1L
        }
        if mSrc != 0L || mDst != 0L {
            if mSrc == 0L {
                let _ = SipAbi.VmoUnmap(0UL, tmpVmo, MountListSrcBase, 0UL, clamped)
            }
            let _ = SipAbi.CapRevoke(tmpVmo, 1UL)
            let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
            return SipServiceProtocol.RpcErrDenied
        }

        SipAbi.MemCopy(MountListDstBase, MountListSrcBase, clamped)
        if isUtf8 {
            var off uint64 = 0UL
            var i uint64 = 0UL
            while i < outCount && off < clamped {
                let rec = MountListDstBase + off
                let recLen = uint64(SipAbi.ReadU16(rec + 0x18UL))
                if recLen < 32UL || (off + recLen) > clamped {
                    break
                }
                let localId = SipAbi.ReadU32(rec + 0x00UL)
                SipAbi.WriteU32(rec + 0x00UL, SipServiceProtocol.EncodeMountedInode(slot, localId))
                off = off + recLen
                i = i + 1UL
            }
        } else {
            var i uint64 = 0UL
            while i < outCount && i < 64UL {
                let rec = MountListDstBase + (i * 64UL)
                let localId = SipAbi.ReadU32(rec + 0x00UL)
                let localPar = SipAbi.ReadU32(rec + 0x08UL)
                SipAbi.WriteU32(rec + 0x00UL, SipServiceProtocol.EncodeMountedInode(slot, localId))
                SipAbi.WriteU32(rec + 0x08UL, SipServiceProtocol.EncodeMountedInode(slot, localPar))
                i = i + 1UL
            }
        }

        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, outVmoGrant, MountListDstBase, 0UL, clamped)
        let _ = SipAbi.VmoUnmap(0UL, tmpVmo, MountListSrcBase, 0UL, clamped)
        let _ = SipAbi.CapRevoke(tmpVmo, 1UL)
        let _ = SipAbi.CapRevoke(outVmoGrant, 1UL)
        return SipServiceProtocol.RpcOk
    }

    /// Probes the first 8 KB of a RAM block VMO to distinguish BasaltFS v2 superblocks from a FAT32 BPB.
    /// @param ramVmo Transferred RAM block VMO handle.
    /// @param ramBytes Byte length of <paramref name="ramVmo"/>.
    /// @returns Detected `MountFsKind*` code, or 0 if unrecognized.
    private func ProbeRamVmoFsKind(ramVmo uint64, ramBytes uint64) uint32 {
        if ramBytes < 65536UL {
            return 0U
        }
        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, ramVmo, MountProbeBase, 0UL, 8192UL, SipAbi.ProtRead, out mapped) != 0L {
            return 0U
        }
        let m0 = SipAbi.ReadU64(MountProbeBase + 0x0000UL)
        let m1 = SipAbi.ReadU64(MountProbeBase + 0x1000UL)
        let sig = SipAbi.ReadU16(MountProbeBase + 510UL)
        let _ = SipAbi.VmoUnmap(0UL, ramVmo, MountProbeBase, 0UL, 8192UL)
        if m0 == SipServiceProtocol.BasaltFsSuperblockMagic || m1 == SipServiceProtocol.BasaltFsSuperblockMagic {
            return SipServiceProtocol.MountFsKindBasaltFs
        }
        if sig == 0xAA55U {
            return SipServiceProtocol.MountFsKindFat32
        }
        return 0U
    }

    /// Shuts down and clears mount slot <paramref name="slot"/> cleanly.
    /// @param slot Mount slot index (`0..3`).
    private func ReleaseMountSlot(slot int32) void {
        if _fsKind[slot] == SipServiceProtocol.MountFsKindBasaltFs {
            _basaltVols[slot].Shutdown()
            SipHeap.Release(_basaltVols[slot])
        } else if _fsKind[slot] == SipServiceProtocol.MountFsKindFat32 {
            _fatVols[slot].Shutdown()
            SipHeap.Release(_fatVols[slot])
        } else if _fsKind[slot] == SipServiceProtocol.MountFsKindExternal {
            if _extEp[slot] != 0UL {
                let _ = SipAbi.CapRevoke(_extEp[slot], 0UL)
                _extEp[slot] = 0UL
            }
            if _extRingVmo[slot] != 0UL {
                let extRing = ExtMountRingBase + (uint64(slot) * 4096UL)
                let _ = SipAbi.VmoUnmap(0UL, _extRingVmo[slot], extRing, 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(_extRingVmo[slot], 1UL)
                _extRingVmo[slot] = 0UL
            }
        }
        _active[slot] = 0U
        _fsKind[slot] = 0U
        _readOnly[slot] = 0U
        _backendTag[slot] = 0UL
        _labelLens[slot] = 0
    }

    /// Records metadata for a newly activated mount slot.
    /// @param slot Mount slot index (`0..3`).
    /// @param fsKind Resolved `MountFsKind*` code.
    /// @param readOnly True if mounted read-only.
    /// @param backendTag Backing block or driver service tag.
    /// @param labelBuf Validated ASCII mount label bytes.
    /// @param labelLen Validated label byte length.
    private func StoreSlotMeta(
        slot int32,
        fsKind uint32,
        readOnly bool,
        backendTag uint64,
        labelBuf[]uint8,
        labelLen int32
    ) void {
        _active[slot] = 1U
        _fsKind[slot] = fsKind
        _readOnly[slot] = if readOnly {
            1U
        } else {
            0U
        }
        _backendTag[slot] = backendTag
        _labelLens[slot] = labelLen
        var i int32 = 0
        while i < labelLen {
            _labels[(slot * LabelStride) + i] = labelBuf[i]
            i = i + 1
        }
    }

    /// Revokes transferred mount handles on early error.
    /// @param ramVmo Transferred RAM VMO handle, or 0.
    /// @param extEp Transferred external session endpoint handle, or 0.
    /// @param extRingVmo Transferred external session ring VMO handle, or 0.
    private func CleanupMountTransfers(ramVmo uint64, extEp uint64, extRingVmo uint64) void {
        if ramVmo != 0UL {
            let _ = SipAbi.CapRevoke(ramVmo, 1UL)
        }
        if extEp != 0UL {
            let _ = SipAbi.CapRevoke(extEp, 0UL)
        }
        if extRingVmo != 0UL {
            let _ = SipAbi.CapRevoke(extRingVmo, 1UL)
        }
    }

    /// Reads and validates a mount label (`1..31` lowercase ASCII `[a-z0-9_-]`) from caller ring or inline args.
    /// @param flags Request flags (`FsFlagRingPath`).
    /// @param ringAddr Caller ring virtual base address.
    /// @param name0 Inline chunk 0 or ring offset.
    /// @param name1 Inline chunk 1 or byte length.
    /// @param dst Destination 32-byte array.
    /// @param outLen Receives validated byte length.
    /// @returns True when the label is valid.
    private func ReadValidatedLabel(
        flags uint32,
        ringAddr uint64,
        name0 uint64,
        name1 uint64,
        dst[]uint8,
        out outLen int32
    ) bool {
        outLen = 0
        var len uint32 = 0U
        if !CopyCallerPathToScratch(flags, ringAddr, name0, name1, out len) || len == 0U || len > 31U {
            return false
        }
        var i uint32 = 0U
        while i < len {
            var b = SipAbi.ReadU8(MountScratchBase + uint64(i))
            if b >= 65U && b <= 90U {
                b = b + 32U
            }
            let isLower = b >= 97U && b <= 122U
            let isDigit = b >= 48U && b <= 57U
            let isSym = b == 45U || b == 95U
            if !isLower && !isDigit && !isSym {
                return false
            }
            dst[int32(i)] = b
            i = i + 1U
        }
        outLen = int32(len)
        return true
    }

    /// Copies a caller path argument into <see cref="MountScratchBase"/>.
    /// @param flags Request flags.
    /// @param ringAddr Caller session ring virtual base address.
    /// @param name0 Inline chunk 0 or ring byte offset.
    /// @param name1 Inline chunk 1 or ring byte length.
    /// @param outLen Receives byte length copied.
    /// @returns True when valid.
    private func CopyCallerPathToScratch(
        flags uint32,
        ringAddr uint64,
        name0 uint64,
        name1 uint64,
        out outLen uint32
    ) bool {
        outLen = 0U
        if (flags & SipServiceProtocol.FsFlagRingPath) != 0U {
            if name0 < SipServiceProtocol.RingPathOffset ||
                name0 >= 4096UL ||
                name1 > uint64(SipServiceProtocol.RingPathMaxBytes) ||
                name1 > (4096UL - name0) {
                return false
            }
            if name1 > 0UL {
                SipAbi.MemCopy(MountScratchBase, ringAddr + name0, name1)
            }
            outLen = uint32(name1)
            return true
        }
        SipServiceProtocol.WriteInlineName16(MountScratchBase, name0, name1)
        outLen = SipServiceProtocol.MeasureInlineName16(name0, name1)
        return true
    }

    /// Finds an active mount slot matching <paramref name="labelBuf"/> (`len` bytes), or returns -1.
    /// @param labelBuf Label byte buffer.
    /// @param labelLen Label byte length.
    /// @returns Slot index (`0..3`), or -1.
    private func FindSlotByLabelSlice(labelBuf[]uint8, labelLen int32) int32 {
        var s int32 = 0
        while s < MaxMounts {
            if _active[s] != 0U && _labelLens[s] == labelLen {
                var ok = true
                var i int32 = 0
                while i < labelLen {
                    if _labels[(s * LabelStride) + i] != labelBuf[i] {
                        ok = false
                        break
                    }
                    i = i + 1
                }
                if ok {
                    return s
                }
            }
            s = s + 1
        }
        return -1
    }

    /// Finds an active mount slot matching the ASCII bytes at <paramref name="addr"/> case-insensitively, or returns -1.
    /// @param addr Readable virtual address of candidate label.
    /// @param len Byte length.
    /// @returns Slot index (`0..3`), or -1.
    private func FindSlotByMem(addr uint64, len int32) int32 {
        if len <= 0 || len > 31 {
            return -1
        }
        var s int32 = 0
        while s < MaxMounts {
            if _active[s] != 0U && _labelLens[s] == len {
                var ok = true
                var i int32 = 0
                while i < len {
                    var b = SipAbi.ReadU8(addr + uint64(i))
                    if b >= 65U && b <= 90U {
                        b = b + 32U
                    }
                    if _labels[(s * LabelStride) + i] != b {
                        ok = false
                        break
                    }
                    i = i + 1
                }
                if ok {
                    return s
                }
            }
            s = s + 1
        }
        return -1
    }

    /// Returns the first unused mount slot index (`0..3`), or -1 when all 4 slots are mounted.
    /// @returns Free slot index, or -1.
    private func FindFreeSlot() int32 {
        var s int32 = 0
        while s < MaxMounts {
            if _active[s] == 0U {
                return s
            }
            s = s + 1
        }
        return -1
    }

    /// Returns true when the bytes at <paramref name="addr"/> (`totalLen` bytes) start with <paramref name="prefix"/>.
    /// @param addr Readable source address.
    /// @param totalLen Total valid byte length.
    /// @param prefix Expected ASCII prefix literal.
    /// @returns True when matching.
    private func MatchesPrefixAt(addr uint64, totalLen uint32, prefix string) bool {
        if totalLen < uint32(prefix.Length) {
            return false
        }
        var i int32 = 0
        while i < prefix.Length {
            if SipAbi.ReadU8(addr + uint64(i)) != uint8(prefix[i]) {
                return false
            }
            i = i + 1
        }
        return true
    }

    /// Allocates the next monotonic request ID for external `KindFsDriver` forwarding.
    /// @returns Non-zero 64-bit request ID.
    private func NextExtReqId() uint64 {
        let id = _extReqId
        _extReqId = _extReqId + 1UL
        return id
    }
}
