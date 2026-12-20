package Basalt.Sip.Shell

import Basalt.Sip.Common
import Basalt.Sip.Heap

/// Base type for typed records and live capability objects flowing through Basalt structured shell pipelines.
public open class ShellObject {
    /// Numeric kind identifier for this shell record.
    public var ObjectKindId uint32

    /// Initializes a new shell pipeline object with its kind identifier.
    /// @param kindId Numeric object kind identifier.
    public init(kindId uint32) {
        ObjectKindId = kindId
    }
}

/// Typed service registry record emitted by SvcListStage from SUP.DIR.
public class ServiceRecordObject : ShellObject {
    /// 8-byte little-endian ASCII service tag.
    public var ServiceTag uint64

    /// 64-bit launch correlation tag owned by Supervisor.
    public var LaunchTag uint64

    /// Number of supervisor-driven restarts observed for this service.
    public var RestartCount uint32

    /// Number of brokered client connections accepted by this service.
    public var ActiveSessions uint32

    /// True when the service is currently online and healthy.
    public var IsHealthy bool

    /// Initializes a new structured service record.
    /// @param serviceTag 8-byte ASCII service tag.
    /// @param launchTag 64-bit launch correlation tag.
    /// @param restartCount Cumulative restart count.
    /// @param activeSessions Active brokered session count.
    /// @param isHealthy True when online and healthy.
    public init(serviceTag uint64, launchTag uint64, restartCount uint32, activeSessions uint32, isHealthy bool) : base(
        1U
    ) {
        ServiceTag = serviceTag
        LaunchTag = launchTag
        RestartCount = restartCount
        ActiveSessions = activeSessions
        IsHealthy = isHealthy
    }
}

/// Typed filesystem directory or regular file record emitted by FsMkdirStage, FsWriteVmoStage, and FsLsStage.
public class FileEntryObject : ShellObject {
    /// One-based inode identifier in BasaltFS v2.
    public var InodeId uint32

    /// Inode kind (1 directory, 2 regular file).
    public var Kind uint32

    /// Parent directory inode identifier.
    public var ParentInodeId uint32

    /// Exact byte length of the file payload.
    public var ByteLength uint64

    /// 64-bit FNV-1a content digest stored in the inode.
    public var ContentHash64 uint64

    /// First 8-byte inline ASCII name chunk.
    public var Name0 uint64

    /// Second 8-byte inline ASCII name chunk.
    public var Name1 uint64

    /// Initializes a new structured filesystem entry object.
    /// @param inodeId One-based inode identifier.
    /// @param kind Inode kind (1 directory, 2 file).
    /// @param parentInodeId Parent directory inode identifier.
    /// @param byteLength Exact byte length.
    /// @param contentHash64 64-bit FNV-1a digest.
    /// @param name0 First 8-byte ASCII name chunk.
    /// @param name1 Second 8-byte ASCII name chunk.
    public init(
        inodeId uint32,
        kind uint32,
        parentInodeId uint32,
        byteLength uint64,
        contentHash64 uint64,
        name0 uint64,
        name1 uint64
    ) : base(2U) {
        InodeId = inodeId
        Kind = kind
        ParentInodeId = parentInodeId
        ByteLength = byteLength
        ContentHash64 = contentHash64
        Name0 = name0
        Name1 = name1
    }
}

/// Typed pipeline object carrying a live Basalt VMO capability handle across shell stages without copying payload text.
public class VmoCapabilityObject : ShellObject {
    /// Live packed 64-bit Basalt VMO capability handle.
    public var VmoHandle uint64

    /// Exact valid payload byte length inside the VMO.
    public var ByteLength uint64

    /// Expected 64-bit FNV-1a content hash of the payload.
    public var ContentHash64 uint64

    /// Source inode identifier when opened from BasaltFS v2, or 0 for newly emitted VMOs.
    public var SourceInodeId uint32

    /// True when the carried VMO handle is strictly read-only attenuated.
    public var IsReadOnly bool

    /// Initializes a new live VMO capability stream object.
    /// @param vmoHandle Live 64-bit Basalt VMO handle.
    /// @param byteLength Exact payload byte length.
    /// @param contentHash64 Expected 64-bit FNV-1a digest.
    /// @param sourceInodeId Source filesystem inode identifier, or 0.
    /// @param isReadOnly True when attenuated read-only without Write rights.
    public init(
        vmoHandle uint64,
        byteLength uint64,
        contentHash64 uint64,
        sourceInodeId uint32,
        isReadOnly bool
    ) : base(3U) {
        VmoHandle = vmoHandle
        ByteLength = byteLength
        ContentHash64 = contentHash64
        SourceInodeId = sourceInodeId
        IsReadOnly = isReadOnly
    }
}

/// Typed volume statistics object emitted by FsStatStage.
public class VolumeStatObject : ShellObject {
    /// Total 4 KB blocks in the mounted volume.
    public var TotalBlocks4K uint64

    /// Allocated 4 KB blocks in the mounted volume.
    public var UsedBlocks4K uint64

    /// Count of active directory and file inodes.
    public var LiveInodes uint64

    /// Current committed A/B superblock generation.
    public var CommitGeneration uint64

    /// Initializes a new volume statistics object.
    /// @param totalBlocks Total 4 KB blocks.
    /// @param usedBlocks Allocated 4 KB blocks.
    /// @param liveInodes Active inode count.
    /// @param commitGeneration Committed superblock generation.
    public init(totalBlocks uint64, usedBlocks uint64, liveInodes uint64, commitGeneration uint64) : base(4U) {
        TotalBlocks4K = totalBlocks
        UsedBlocks4K = usedBlocks
        LiveInodes = liveInodes
        CommitGeneration = commitGeneration
    }
}

/// Mutable execution context holding active SUP.DIR and FS.ROOT channels, scratch window, and monotonic request sequence for shell stages.
public class ShellContext {
    /// Maximum structured items carried in one pipeline batch.
    public const MaxBatchItems int32 = 32

    /// Supervisor capability directory channel endpoint handle.
    public var DirEp uint64

    /// Mapped virtual base address of the Supervisor directory ring.
    public var DirRingVaddr uint64

    /// Connected FS.ROOT client channel endpoint handle.
    public var FsEp uint64

    /// Mapped virtual base address of the FS.ROOT session ring.
    public var FsRingVaddr uint64

    /// Virtual base address of the temporary scratch mapping window.
    public var ScratchVaddr uint64

    /// Running monotonic RPC request correlation counter.
    public var NextReqId uint64

    /// Count of verified read-only VMO write-denial checks performed by VmoVerifyRoStage.
    public var RoWriteDenialsVerified uint64

    /// Count of verified file payload hash checks performed by VmoVerifyRoStage.
    public var FilesVerified uint64

    /// Initializes a new shell execution context.
    /// @param dirEp Supervisor directory channel endpoint handle.
    /// @param dirRingVaddr Mapped 4 KB directory ring virtual address.
    /// @param fsEp FS.ROOT client session channel endpoint handle.
    /// @param fsRingVaddr Mapped 4 KB FS.ROOT ring virtual address.
    /// @param scratchVaddr Temporary scratch virtual address for mapping VMOs.
    public init(dirEp uint64, dirRingVaddr uint64, fsEp uint64, fsRingVaddr uint64, scratchVaddr uint64) {
        DirEp = dirEp
        DirRingVaddr = dirRingVaddr
        FsEp = fsEp
        FsRingVaddr = fsRingVaddr
        ScratchVaddr = scratchVaddr
        NextReqId = 1UL
        RoWriteDenialsVerified = 0UL
        FilesVerified = 0UL
    }

    /// Allocates and returns the next monotonic RPC correlation identifier.
    /// @returns Non-zero 64-bit correlation identifier.
    public func AllocReqId() uint64 {
        let id = NextReqId
        NextReqId = NextReqId + 1UL
        return id
    }
}

/// Composable structured shell pipeline stage transforming a typed array of <see cref="ShellObject"/> items.
public interface IShellStage {
    /// Executes this stage against <paramref name="input"/> and writes resulting objects into <paramref name="output"/>.
    /// @param ctx Active shell execution context.
    /// @param input Upstream typed object array.
    /// @param inCount Number of valid items in <paramref name="input"/>.
    /// @param output Destination typed object array (capacity MaxBatchItems).
    /// @param outCount Receives number of valid items written to <paramref name="output"/>.
    /// @returns True when the stage succeeded without RPC or invariant errors.
    func Execute(ctx ShellContext, input[]ShellObject, inCount int32, output[]ShellObject, out outCount int32) bool;
}

/// Helper utilities for running multi-stage typed pipelines and recycling intermediate ShellObject allocations cleanly.
public shared class ShellPipeline {
    /// Releases all <see cref="ShellObject"/> instances inside <paramref name="items"/> up to <paramref name="count"/> back to the per-SIP heap.
    /// @param items Object buffer to clear.
    /// @param count Number of active entries to release.
    public func ReleaseItems(items[]ShellObject, count int32) void {
        var i int32 = 0
        while i < count {
            SipHeap.Release(items[i])
            i = i + 1
        }
    }

    /// Runs an ordered array of <see cref="IShellStage"/> stages through ping-pong typed object buffers, releasing all intermediate objects.
    /// @param ctx Active shell execution context.
    /// @param stages Ordered pipeline stages to compose.
    /// @param stageCount Number of stages in <paramref name="stages"/>.
    /// @param finalOutput Destination buffer receiving the final stage's typed objects.
    /// @param outFinalCount Receives count of objects emitted by the last stage.
    /// @returns True when every stage in the pipeline succeeded.
    public func RunChain(
        ctx ShellContext,
        stages[]IShellStage,
        stageCount int32,
        finalOutput[]ShellObject,
        out outFinalCount int32
    ) bool {
        outFinalCount = 0
        if stageCount <= 0 {
            return true
        }

        let bufA = [32]ShellObject{}
        let bufB = [32]ShellObject{}
        var curCount int32 = 0
        var useAAsInput = true

        var s int32 = 0
        while s < stageCount {
            let isLast = s == (stageCount - 1)
            let inBuf = if useAAsInput {
                bufA
            } else {
                bufB
            }
            let outBuf = if isLast {
                finalOutput
            } else if useAAsInput {
                bufB
            } else {
                bufA
            }
            var nextCount int32 = 0
            let ok = stages[s].Execute(ctx, inBuf, curCount, outBuf, out nextCount)
            if curCount > 0 {
                ReleaseItems(inBuf, curCount)
            }
            if !ok {
                if !isLast && nextCount > 0 {
                    ReleaseItems(outBuf, nextCount)
                }
                SipHeap.Release(bufA)
                SipHeap.Release(bufB)
                return false
            }
            curCount = nextCount
            useAAsInput = !useAAsInput
            s = s + 1
        }

        SipHeap.Release(bufA)
        SipHeap.Release(bufB)
        outFinalCount = curCount
        return true
    }
}

/// Shared brokered service-connection helper for ConsoleCore, Base Console, Desktop Shell, and System Qualification SIPs.
public shared class ShellServiceConnector {
    /// Allocates a client-owned 4 KB session ring VMO and requests a brokered peer-to-peer service channel from SUP.DIR.
    /// @param dirEp Supervisor directory channel endpoint handle.
    /// @param dirRingVaddr Mapped virtual base address of the directory ring.
    /// @param serviceTag Target 8-byte ASCII service tag.
    /// @param ringMapVaddr Virtual address in the caller SIP where the new session ring is mapped.
    /// @param reqId Correlation identifier for DirOpConnect.
    /// @param outClientEp Receives the connected client session endpoint handle.
    /// @param outRingVmo Receives the client-mapped 4 KB derived ring VMO grant handle (server owns root VMO).
    /// @returns True when the brokered connection succeeded.
    public func ConnectService(
        dirEp uint64,
        dirRingVaddr uint64,
        serviceTag uint64,
        ringMapVaddr uint64,
        reqId uint64,
        out outClientEp uint64,
        out outRingVmo uint64
    ) bool {
        outClientEp = 0UL
        outRingVmo = 0UL

        var ringVmo uint64 = 0UL
        var mapped uint64 = 0UL
        var clientEp uint64 = 0UL
        var serverEp uint64 = 0UL
        var clientGrant uint64 = 0UL
        let clientRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(4096UL, out ringVmo) != 0L || SipAbi.VmoGrant(
            ringVmo,
            clientRights,
            out clientGrant
        ) != 0L ||
            SipAbi.VmoMap(0UL, clientGrant, ringMapVaddr, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
            SipAbi.ChannelCreate(ringVmo, 16UL, out clientEp, out serverEp) != 0L {
            if serverEp != 0UL {
                let _ = SipAbi.CapRevoke(serverEp, 0UL)
            }
            if clientEp != 0UL {
                let _ = SipAbi.CapRevoke(clientEp, 0UL)
            }
            if clientGrant != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, clientGrant, ringMapVaddr, 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(clientGrant, 1UL)
            }
            if ringVmo != 0UL {
                let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            }
            return false
        }

        SipServiceProtocol.InitSessionRing(ringMapVaddr, 1U)
        if !SipServiceProtocol.SendHandleBlocking(dirEp, serverEp) {
            let _ = SipAbi.CapRevoke(serverEp, 0UL)
            let _ = SipAbi.CapRevoke(clientEp, 0UL)
            let _ = SipAbi.VmoUnmap(0UL, clientGrant, ringMapVaddr, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(clientGrant, 1UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return false
        }
        if !SipServiceProtocol.SendHandleBlocking(dirEp, ringVmo) {
            let _ = SipAbi.CapRevoke(clientEp, 0UL)
            let _ = SipAbi.VmoUnmap(0UL, clientGrant, ringMapVaddr, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(clientGrant, 1UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return false
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            dirEp,
            dirRingVaddr,
            SipServiceProtocol.DirOpConnect,
            0U,
            reqId,
            serviceTag,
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
            let _ = SipAbi.CapRevoke(clientEp, 0UL)
            let _ = SipAbi.VmoUnmap(0UL, clientGrant, ringMapVaddr, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(clientGrant, 1UL)
            return false
        }

        outClientEp = clientEp
        outRingVmo = clientGrant
        return true
    }
}
