package Basalt.Sip.Fs

import Basalt.Sip.Common
import Basalt.Sip.Heap

/// Tracks up to 8 concurrent uncommitted chunked multi-GB write streams with automatic rollback and extent cleanup on client disconnect.
public class FsWriteStreamTable {
    /// Maximum concurrent open write streams supported across all connected sessions.
    public const MaxStreams int32 = 8

    /// Non-zero when the stream slot is open and accepting chunks.
    public let Active[]uint8

    /// Owning client session slot index (0..31) used for disconnect cleanup and authorization.
    public let ClientSlot[]int32

    /// Target parent directory inode identifier for commit.
    public let ParentInode[]uint32

    /// Request flags captured at FsOpOpenWriteStream time (such as FsFlagCreateExclusive or FsFlagNoSync).
    public let Flags[]uint32

    /// Byte length of the validated UTF-8 leaf filename (1..255).
    public let NameLen[]uint32

    /// Flat 256-byte-per-slot validated UTF-8 filename storage.
    public let NameBuf[]uint8

    /// Running byte length written so far to this stream.
    public let TotalBytes[]uint64

    /// Running 64-bit FNV-1a digest folded across all committed chunks.
    public let RunningHash[]uint64

    /// In-progress 16-qword (128-byte) inode record template holding extents and allocated block counts.
    public let Rec16[]uint64

    /// Initializes an empty write-stream table.
    public init() {
        Active = [8]uint8{}
        ClientSlot = [8]int32{}
        ParentInode = [8]uint32{}
        Flags = [8]uint32{}
        NameLen = [8]uint32{}
        NameBuf = [2048]uint8{}
        TotalBytes = [8]uint64{}
        RunningHash = [8]uint64{}
        Rec16 = [128]uint64{}
    }

    /// Allocates a free write-stream slot and records its target directory, validated UTF-8 filename, and owner session.
    /// @param clientSlot Owning client session slot index.
    /// @param parentInode Target parent directory inode identifier.
    /// @param flags Request flags bitmask.
    /// @param nameVaddr Readable virtual base address of the validated UTF-8 filename.
    /// @param nameLen Filename byte length (1..255).
    /// @param outStreamId Receives the one-based stream identifier (1..8).
    /// @returns True when a stream slot was allocated.
    public func OpenStream(
        clientSlot int32,
        parentInode uint32,
        flags uint32,
        nameVaddr uint64,
        nameLen uint32,
        out outStreamId uint64
    ) bool {
        outStreamId = 0UL
        if nameLen < 1U || nameLen > 255U || nameVaddr == 0UL {
            return false
        }
        var s int32 = 0
        while s < MaxStreams {
            if Active[s] == 0U {
                Active[s] = 1U
                ClientSlot[s] = clientSlot
                ParentInode[s] = parentInode
                Flags[s] = flags
                NameLen[s] = nameLen
                TotalBytes[s] = 0UL
                RunningHash[s] = 0xCBF29CE484222325UL
                let nameBase = s * 256
                var i uint32 = 0U
                while i < nameLen {
                    NameBuf[nameBase + int32(i)] = SipAbi.ReadU8(nameVaddr + uint64(i))
                    i = i + 1U
                }
                let recBase = s * 16
                var q int32 = 0
                while q < 16 {
                    Rec16[recBase + q] = 0UL
                    q = q + 1
                }
                outStreamId = uint64(s + 1)
                return true
            }
            s = s + 1
        }
        return false
    }

    /// Validates that <paramref name="streamId"/> is open and owned by <paramref name="clientSlot"/>, returning its zero-based slot index.
    /// @param streamId One-based stream identifier.
    /// @param clientSlot Caller client session slot index.
    /// @returns Zero-based stream slot index (0..7), or -1 if invalid or unauthorized.
    public func ValidateOwner(streamId uint64, clientSlot int32) int32 {
        if streamId == 0UL || streamId > uint64(MaxStreams) {
            return -1
        }
        let s = int32(streamId - 1UL)
        if Active[s] == 0U || ClientSlot[s] != clientSlot {
            return -1
        }
        return s
    }

    /// Copies the stream's 16-qword inode record template into <paramref name="dst16"/>.
    /// @param slot Zero-based stream slot index.
    /// @param dst16 Destination 16-qword array.
    public func CopyRecOut(slot int32, dst16[]uint64) void {
        let baseIdx = slot * 16
        var q int32 = 0
        while q < 16 {
            dst16[q] = Rec16[baseIdx + q]
            q = q + 1
        }
    }

    /// Stores an updated 16-qword inode record template back into stream slot <paramref name="slot"/>.
    /// @param slot Zero-based stream slot index.
    /// @param src16 Source 16-qword array.
    public func CopyRecIn(slot int32, src16[]uint64) void {
        let baseIdx = slot * 16
        var q int32 = 0
        while q < 16 {
            Rec16[baseIdx + q] = src16[q]
            q = q + 1
        }
    }

    /// Aborts one open write stream and defers all uncommitted data and extent-tree blocks for reclamation.
    /// @param slot Zero-based stream slot index.
    /// @param cache Shared metadata block cache.
    /// @param alloc Shared Copy-on-Write block allocator.
    public func AbortSlot(slot int32, cache MetadataBlockCache, alloc AllocationGroupAllocator) void {
        if slot < 0 || slot >= MaxStreams || Active[slot] == 0U {
            return
        }
        let tmp = [16]uint64{}
        CopyRecOut(slot, tmp)
        ExtentMap.DeferFreeAll(cache, alloc, tmp)
        SipHeap.Release(tmp)
        Active[slot] = 0U
    }

    /// Aborts all uncommitted streams belonging to a disconnected client session.
    /// @param clientSlot Disconnected client session slot index.
    /// @param cache Shared metadata block cache.
    /// @param alloc Shared Copy-on-Write block allocator.
    /// @returns True when at least one uncommitted stream was aborted and deferred blocks require cleanup.
    public func AbortClientStreams(clientSlot int32, cache MetadataBlockCache, alloc AllocationGroupAllocator) bool {
        var any = false
        var s int32 = 0
        while s < MaxStreams {
            if Active[s] != 0U && ClientSlot[s] == clientSlot {
                AbortSlot(s, cache, alloc)
                any = true
            }
            s = s + 1
        }
        return any
    }

    /// Marks every stream inactive without touching allocator state (used during remount or format).
    public func ClearAll() void {
        var s int32 = 0
        while s < MaxStreams {
            Active[s] = 0U
            s = s + 1
        }
    }

    /// Releases heap arrays owned by this stream table.
    public func Release() void {
        SipHeap.Release(Active)
        SipHeap.Release(ClientSlot)
        SipHeap.Release(ParentInode)
        SipHeap.Release(Flags)
        SipHeap.Release(NameLen)
        SipHeap.Release(NameBuf)
        SipHeap.Release(TotalBytes)
        SipHeap.Release(RunningHash)
        SipHeap.Release(Rec16)
    }
}
