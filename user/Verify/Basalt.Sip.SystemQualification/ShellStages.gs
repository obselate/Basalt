package Basalt.Sip.SystemQualification

import Basalt.ConsoleCore
import Basalt.Sip.Common

/// Pipeline stage querying SUP.DIR for registered services and emitting typed <see cref="ServiceRecordObject"/> items.
public class SvcListStage : IShellStage {
    /// Initializes a new service-listing pipeline stage.
    public init() { }

    /// Queries SUP.DIR via DirOpListServices and materializes typed <see cref="ServiceRecordObject"/> records.
    /// @param ctx Active shell execution context.
    /// @param input Ignored upstream objects.
    /// @param inCount Ignored upstream item count.
    /// @param output Destination array receiving emitted service records.
    /// @param outCount Receives emitted service record count.
    /// @returns True when SUP.DIR enumeration succeeded.
    public func Execute(
        ctx ShellContext,
        input[]ShellObject,
        inCount int32,
        output[]ShellObject,
        out outCount int32
    ) bool {
        let _ = input
        let _ = inCount
        outCount = 0

        var outVmo uint64 = 0UL
        var outGrant uint64 = 0UL
        let grantRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(4096UL, out outVmo) != 0L || SipAbi.VmoGrant(outVmo, grantRights, out outGrant) != 0L {
            if outVmo != 0UL {
                let _ = SipAbi.CapRevoke(outVmo, 1UL)
            }
            return false
        }
        if !SipServiceProtocol.SendHandleBlocking(ctx.DirEp, outGrant) {
            let _ = SipAbi.CapRevoke(outVmo, 1UL)
            return false
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            ctx.DirEp,
            ctx.DirRingVaddr,
            SipServiceProtocol.DirOpListServices,
            0U,
            ctx.AllocReqId(),
            0UL,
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
        if st != SipServiceProtocol.RpcOk || r0 > uint64(ShellContext.MaxBatchItems) {
            let _ = SipAbi.CapRevoke(outVmo, 1UL)
            return false
        }

        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, outVmo, ctx.ScratchVaddr, 0UL, 4096UL, SipAbi.ProtRead, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(outVmo, 1UL)
            return false
        }

        var idx uint64 = 0UL
        while idx < r0 {
            let rec = ctx.ScratchVaddr + (idx * 32UL)
            let tag = SipAbi.ReadU64(rec + 0x00UL)
            let launchTag = SipAbi.ReadU64(rec + 0x08UL)
            let restarts = SipAbi.ReadU32(rec + 0x10UL)
            let sessions = SipAbi.ReadU32(rec + 0x14UL)
            let statusFlags = SipAbi.ReadU32(rec + 0x18UL)
            output[int32(idx)] = ServiceRecordObject(tag, launchTag, restarts, sessions, (statusFlags & 1U) != 0U)
            idx = idx + 1UL
        }

        let _ = SipAbi.VmoUnmap(0UL, outVmo, ctx.ScratchVaddr, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(outVmo, 1UL)
        outCount = int32(r0)
        return true
    }
}

/// Pipeline filter retaining only healthy <see cref="ServiceRecordObject"/> items via G# smart-cast narrowing.
public class WhereHealthyServiceStage : IShellStage {
    /// Initializes a new healthy-service filter stage.
    public init() { }

    /// Filters <paramref name="input"/> for healthy <see cref="ServiceRecordObject"/> entries.
    /// @param ctx Active shell execution context.
    /// @param input Upstream typed objects.
    /// @param inCount Count of upstream objects.
    /// @param output Destination buffer receiving cloned matching records.
    /// @param outCount Receives count of healthy services emitted.
    /// @returns True after filtering completes.
    public func Execute(
        ctx ShellContext,
        input[]ShellObject,
        inCount int32,
        output[]ShellObject,
        out outCount int32
    ) bool {
        let _ = ctx
        var kept int32 = 0
        var i int32 = 0
        while i < inCount {
            let item = input[i]
            if item is ServiceRecordObject {
                if item.IsHealthy && kept < ShellContext.MaxBatchItems {
                    output[kept] = ServiceRecordObject(
                        item.ServiceTag,
                        item.LaunchTag,
                        item.RestartCount,
                        item.ActiveSessions,
                        item.IsHealthy
                    )
                    kept = kept + 1
                }
            }
            i = i + 1
        }
        outCount = kept
        return true
    }
}

/// Pipeline stage creating a directory on FS.ROOT and emitting its typed <see cref="FileEntryObject"/>.
public class FsMkdirStage : IShellStage {
    /// Parent directory inode identifier.
    private let _parentId uint32

    /// First 8-byte inline ASCII directory name chunk.
    private let _name0 uint64

    /// Second 8-byte inline ASCII directory name chunk.
    private let _name1 uint64

    /// Initializes a directory-creation stage.
    /// @param parentId Parent directory inode identifier (1 for root).
    /// @param name0 First 8-byte ASCII name chunk.
    /// @param name1 Second 8-byte ASCII name chunk.
    public init(parentId uint32, name0 uint64, name1 uint64) {
        _parentId = parentId
        _name0 = name0
        _name1 = name1
    }

    /// Invokes FsOpMkdir on FS.ROOT and emits one <see cref="FileEntryObject"/> describing the created directory.
    /// @param ctx Active shell execution context.
    /// @param input Ignored upstream objects.
    /// @param inCount Ignored upstream item count.
    /// @param output Destination buffer receiving the new directory entry.
    /// @param outCount Receives 1 on success.
    /// @returns True when FsOpMkdir succeeded.
    public func Execute(
        ctx ShellContext,
        input[]ShellObject,
        inCount int32,
        output[]ShellObject,
        out outCount int32
    ) bool {
        let _ = input
        let _ = inCount
        outCount = 0

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpMkdir,
            0U,
            ctx.AllocReqId(),
            uint64(_parentId),
            0UL,
            0UL,
            0UL,
            _name0,
            _name1,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if st != SipServiceProtocol.RpcOk || r0 == 0UL {
            return false
        }
        output[0] = FileEntryObject(uint32(r0), 1U, _parentId, 0UL, 0UL, _name0, _name1)
        outCount = 1
        return true
    }
}

/// Pipeline source stage synthesizing a deterministic seeded payload VMO and emitting a live <see cref="VmoCapabilityObject"/>.
public class VmoEmitStage : IShellStage {
    /// Exact payload byte length to generate.
    private let _byteLen uint64

    /// Deterministic 64-bit payload seed.
    private let _seed uint64

    /// Initializes a deterministic VMO payload emitter stage.
    /// @param byteLen Exact payload byte length (1..65536).
    /// @param seed Deterministic 64-bit seed.
    public init(byteLen uint64, seed uint64) {
        _byteLen = byteLen
        _seed = seed
    }

    /// Allocates a root VMO, fills it with deterministic seeded words, computes its FNV-1a digest, and emits a <see cref="VmoCapabilityObject"/>.
    /// @param ctx Active shell execution context.
    /// @param input Ignored upstream objects.
    /// @param inCount Ignored upstream item count.
    /// @param output Destination array receiving the live VMO capability object.
    /// @param outCount Receives 1 on success.
    /// @returns True when the VMO was created and populated cleanly.
    public func Execute(
        ctx ShellContext,
        input[]ShellObject,
        inCount int32,
        output[]ShellObject,
        out outCount int32
    ) bool {
        let _ = input
        let _ = inCount
        outCount = 0

        let mapBytes = (_byteLen + 4095UL) & 0xFFFFFFFFFFFFF000UL
        var vmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(mapBytes, out vmo) != 0L || SipAbi.VmoMap(
            0UL,
            vmo,
            ctx.ScratchVaddr,
            0UL,
            mapBytes,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if vmo != 0UL {
                let _ = SipAbi.CapRevoke(vmo, 1UL)
            }
            return false
        }

        var off uint64 = 0UL
        while off + 8UL <= _byteLen {
            let word = (_seed ^ 0xBA5A173B00000000UL) + (off * 0x9E3779B97F4A7C15UL)
            SipAbi.WriteU64(ctx.ScratchVaddr + off, word)
            off = off + 8UL
        }
        while off < _byteLen {
            SipAbi.WriteU8(ctx.ScratchVaddr + off, uint8((_seed + off) & 0xFFUL))
            off = off + 1UL
        }
        SipAbi.MemoryFence()
        let digest = SipServiceProtocol.ComputeFnv1a64(ctx.ScratchVaddr, _byteLen)
        let _ = SipAbi.VmoUnmap(0UL, vmo, ctx.ScratchVaddr, 0UL, mapBytes)

        output[0] = VmoCapabilityObject(vmo, _byteLen, digest, 0U, false)
        outCount = 1
        return true
    }
}

/// Pipeline sink/transform stage persisting an upstream <see cref="VmoCapabilityObject"/> to FS.ROOT via attenuated read-only grant transfer.
public class FsWriteVmoStage : IShellStage {
    /// Destination directory inode identifier.
    private let _parentId uint32

    /// First 8-byte inline ASCII filename chunk.
    private let _name0 uint64

    /// Second 8-byte inline ASCII filename chunk.
    private let _name1 uint64

    /// Initializes a filesystem VMO write stage.
    /// @param parentId Destination directory inode identifier.
    /// @param name0 First 8-byte ASCII filename chunk.
    /// @param name1 Second 8-byte ASCII filename chunk.
    public init(parentId uint32, name0 uint64, name1 uint64) {
        _parentId = parentId
        _name0 = name0
        _name1 = name1
    }

    /// Attenuates the upstream VMO to Read+Map+Transfer, sends FsOpWriteFile to FS.ROOT, closes the upstream root VMO, and emits a <see cref="FileEntryObject"/>.
    /// @param ctx Active shell execution context.
    /// @param input Upstream objects containing one <see cref="VmoCapabilityObject"/>.
    /// @param inCount Upstream item count.
    /// @param output Destination buffer receiving the persisted file entry.
    /// @param outCount Receives 1 on success.
    /// @returns True when the file persisted with matching FNV-1a digest.
    public func Execute(
        ctx ShellContext,
        input[]ShellObject,
        inCount int32,
        output[]ShellObject,
        out outCount int32
    ) bool {
        outCount = 0
        if inCount != 1 {
            return false
        }
        let item = input[0]
        if item is VmoCapabilityObject {
            let rootVmo = item.VmoHandle
            var roGrant uint64 = 0UL
            let roRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
            if SipAbi.VmoGrant(rootVmo, roRights, out roGrant) != 0L || !SipServiceProtocol.SendHandleBlocking(
                ctx.FsEp,
                roGrant
            ) {
                let _ = SipAbi.CapRevoke(rootVmo, 1UL)
                return false
            }

            var r0 uint64 = 0UL
            var r1 uint64 = 0UL
            var r2 uint64 = 0UL
            var r3 uint64 = 0UL
            let st = SipServiceProtocol.CallSessionBlocking(
                ctx.FsEp,
                ctx.FsRingVaddr,
                SipServiceProtocol.FsOpWriteFile,
                0U,
                ctx.AllocReqId(),
                uint64(_parentId),
                item.ByteLength,
                0UL,
                0UL,
                _name0,
                _name1,
                out r0,
                out r1,
                out r2,
                out r3
            )
            let _ = SipAbi.CapRevoke(rootVmo, 1UL)
            if st != SipServiceProtocol.RpcOk || r0 == 0UL || r2 != item.ContentHash64 {
                return false
            }
            output[0] = FileEntryObject(uint32(r0), 2U, _parentId, item.ByteLength, r2, _name0, _name1)
            outCount = 1
            return true
        }
        return false
    }
}

/// Pipeline stage listing all entries in one FS.ROOT directory as typed <see cref="FileEntryObject"/> items.
public class FsLsStage : IShellStage {
    /// Target directory inode identifier.
    private let _dirInodeId uint32

    /// Initializes a directory-listing stage.
    /// @param dirInodeId One-based directory inode identifier.
    public init(dirInodeId uint32) {
        _dirInodeId = dirInodeId
    }

    /// Invokes FsOpListDir on FS.ROOT and emits typed <see cref="FileEntryObject"/> items.
    /// @param ctx Active shell execution context.
    /// @param input Ignored upstream objects.
    /// @param inCount Ignored upstream item count.
    /// @param output Destination buffer receiving directory entries.
    /// @param outCount Receives count of emitted entries.
    /// @returns True when FsOpListDir succeeded.
    public func Execute(
        ctx ShellContext,
        input[]ShellObject,
        inCount int32,
        output[]ShellObject,
        out outCount int32
    ) bool {
        let _ = input
        let _ = inCount
        outCount = 0

        var outVmo uint64 = 0UL
        var outGrant uint64 = 0UL
        let grantRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(4096UL, out outVmo) != 0L || SipAbi.VmoGrant(outVmo, grantRights, out outGrant) != 0L {
            if outVmo != 0UL {
                let _ = SipAbi.CapRevoke(outVmo, 1UL)
            }
            return false
        }
        if !SipServiceProtocol.SendHandleBlocking(ctx.FsEp, outGrant) {
            let _ = SipAbi.CapRevoke(outVmo, 1UL)
            return false
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpListDir,
            0U,
            ctx.AllocReqId(),
            uint64(_dirInodeId),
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
        if st != SipServiceProtocol.RpcOk || r0 > uint64(ShellContext.MaxBatchItems) {
            let _ = SipAbi.CapRevoke(outVmo, 1UL)
            return false
        }

        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, outVmo, ctx.ScratchVaddr, 0UL, 4096UL, SipAbi.ProtRead, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(outVmo, 1UL)
            return false
        }

        var idx uint64 = 0UL
        while idx < r0 {
            let rec = ctx.ScratchVaddr + (idx * 64UL)
            let id = SipAbi.ReadU32(rec + 0x00UL)
            let kind = SipAbi.ReadU32(rec + 0x04UL)
            let parent = SipAbi.ReadU32(rec + 0x08UL)
            let byteLen = SipAbi.ReadU64(rec + 0x10UL)
            let hash64 = SipAbi.ReadU64(rec + 0x20UL)
            let n0 = SipAbi.ReadU64(rec + 0x28UL)
            let n1 = SipAbi.ReadU64(rec + 0x30UL)
            output[int32(idx)] = FileEntryObject(id, kind, parent, byteLen, hash64, n0, n1)
            idx = idx + 1UL
        }

        let _ = SipAbi.VmoUnmap(0UL, outVmo, ctx.ScratchVaddr, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(outVmo, 1UL)
        outCount = int32(r0)
        return true
    }
}

/// Pipeline filter retaining only regular <see cref="FileEntryObject"/> items with ByteLength greater than or equal to a threshold.
public class WhereFileMinBytesStage : IShellStage {
    /// Minimum inclusive byte length required to pass the filter.
    private let _minBytes uint64

    /// Initializes a minimum-byte-size file filter stage.
    /// @param minBytes Minimum inclusive file byte length.
    public init(minBytes uint64) {
        _minBytes = minBytes
    }

    /// Filters <paramref name="input"/> for regular files matching <see cref="_minBytes"/> via G# smart-cast narrowing.
    /// @param ctx Active shell execution context.
    /// @param input Upstream objects.
    /// @param inCount Upstream item count.
    /// @param output Destination buffer receiving matching file records.
    /// @param outCount Receives count of matching files.
    /// @returns True after filtering completes.
    public func Execute(
        ctx ShellContext,
        input[]ShellObject,
        inCount int32,
        output[]ShellObject,
        out outCount int32
    ) bool {
        let _ = ctx
        var kept int32 = 0
        var i int32 = 0
        while i < inCount {
            let item = input[i]
            if item is FileEntryObject {
                if item.Kind == 2U && item.ByteLength >= _minBytes && kept < ShellContext.MaxBatchItems {
                    output[kept] = FileEntryObject(
                        item.InodeId,
                        item.Kind,
                        item.ParentInodeId,
                        item.ByteLength,
                        item.ContentHash64,
                        item.Name0,
                        item.Name1
                    )
                    kept = kept + 1
                }
            }
            i = i + 1
        }
        outCount = kept
        return true
    }
}

/// Pipeline stage opening each upstream <see cref="FileEntryObject"/> via FS.ROOT FsOpReadFileRoVmo and emitting a live read-only <see cref="VmoCapabilityObject"/>.
public class FsOpenRoStage : IShellStage {
    /// Initializes a zero-copy read-only VMO open stage.
    public init() { }

    /// Opens each regular file in <paramref name="input"/> and emits its attenuated read-only VMO capability handle.
    /// @param ctx Active shell execution context.
    /// @param input Upstream file entry objects.
    /// @param inCount Upstream item count.
    /// @param output Destination buffer receiving live <see cref="VmoCapabilityObject"/> handles.
    /// @param outCount Receives count of opened VMO capabilities.
    /// @returns True when every upstream file opened cleanly.
    public func Execute(
        ctx ShellContext,
        input[]ShellObject,
        inCount int32,
        output[]ShellObject,
        out outCount int32
    ) bool {
        var emitted int32 = 0
        var i int32 = 0
        while i < inCount {
            let item = input[i]
            if item is FileEntryObject {
                if item.Kind == 2U {
                    var r0 uint64 = 0UL
                    var r1 uint64 = 0UL
                    var r2 uint64 = 0UL
                    var r3 uint64 = 0UL
                    let st = SipServiceProtocol.CallSessionBlocking(
                        ctx.FsEp,
                        ctx.FsRingVaddr,
                        SipServiceProtocol.FsOpReadFileRoVmo,
                        0U,
                        ctx.AllocReqId(),
                        uint64(item.InodeId),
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
                    var roVmo uint64 = 0UL
                    if st != SipServiceProtocol.RpcOk || !SipServiceProtocol.RecvHandleBlocking(ctx.FsEp, out roVmo) ||
                        r1 != item.ByteLength ||
                        r2 != item.ContentHash64 {
                        if roVmo != 0UL {
                            let _ = SipAbi.CapRevoke(roVmo, 1UL)
                        }
                        CloseEmittedVmos(output, emitted)
                        outCount = 0
                        return false
                    }
                    output[emitted] = VmoCapabilityObject(roVmo, r1, r2, uint32(r0), true)
                    emitted = emitted + 1
                }
            }
            i = i + 1
        }
        outCount = emitted
        return true
    }

    /// Closes any already-emitted read-only VMO handles on partial stage failure.
    /// @param output Output array holding emitted VMO capability objects.
    /// @param count Number of entries populated so far.
    private func CloseEmittedVmos(output[]ShellObject, count int32) void {
        var i int32 = 0
        while i < count {
            let obj = output[i]
            if obj is VmoCapabilityObject {
                let _ = SipAbi.CapRevoke(obj.VmoHandle, 1UL)
            }
            i = i + 1
        }
    }
}

/// Pipeline sink stage proving read-only VMO attenuation (ProtReadWrite returns AccessDenied -3), verifying exact FNV-1a digest, and closing each VMO grant.
public class VmoVerifyRoStage : IShellStage {
    /// Initializes a read-only VMO verification stage.
    public init() { }

    /// Verifies capability attenuation and content hash for every <see cref="VmoCapabilityObject"/> in <paramref name="input"/>.
    /// @param ctx Active shell execution context whose verification counters are incremented.
    /// @param input Upstream live VMO capability objects.
    /// @param inCount Upstream item count.
    /// @param output Destination buffer receiving one summary <see cref="VolumeStatObject"/> or empty.
    /// @param outCount Receives 0 on success.
    /// @returns True when every VMO denied writable mapping and matched its expected FNV-1a hash.
    public func Execute(
        ctx ShellContext,
        input[]ShellObject,
        inCount int32,
        output[]ShellObject,
        out outCount int32
    ) bool {
        let _ = output
        outCount = 0
        if inCount == 0 {
            return false
        }

        var allOk = true
        var i int32 = 0
        while i < inCount {
            let item = input[i]
            if item is VmoCapabilityObject {
                let vmo = item.VmoHandle
                let mapBytes = (item.ByteLength + 4095UL) & 0xFFFFFFFFFFFFF000UL
                var mapped uint64 = 0UL
                let rwSt = SipAbi.VmoMap(0UL, vmo, ctx.ScratchVaddr, 0UL, mapBytes, SipAbi.ProtReadWrite, out mapped)
                if rwSt != -3L {
                    allOk = false
                } else {
                    ctx.RoWriteDenialsVerified = ctx.RoWriteDenialsVerified + 1UL
                }
                if SipAbi.VmoMap(0UL, vmo, ctx.ScratchVaddr, 0UL, mapBytes, SipAbi.ProtRead, out mapped) == 0L {
                    let actualHash = SipServiceProtocol.ComputeFnv1a64(ctx.ScratchVaddr, item.ByteLength)
                    let _ = SipAbi.VmoUnmap(0UL, vmo, ctx.ScratchVaddr, 0UL, mapBytes)
                    if actualHash == item.ContentHash64 {
                        ctx.FilesVerified = ctx.FilesVerified + 1UL
                    } else {
                        allOk = false
                    }
                } else {
                    allOk = false
                }
                let _ = SipAbi.CapRevoke(vmo, 1UL)
            } else {
                allOk = false
            }
            i = i + 1
        }
        return allOk
    }
}
