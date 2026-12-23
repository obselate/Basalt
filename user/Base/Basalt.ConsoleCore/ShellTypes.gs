package Basalt.ConsoleCore

import Basalt.Sip.Common

/// Mutable execution context holding active SUP.DIR and FS.ROOT channels, scratch window, and monotonic request sequence for console operations.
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

    /// Count of verified read-only VMO write-denial checks.
    public var RoWriteDenialsVerified uint64

    /// Count of verified file payload hash checks.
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

/// Shared brokered service-connection helper for ConsoleCore, Base Console, and System Qualification SIPs.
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
