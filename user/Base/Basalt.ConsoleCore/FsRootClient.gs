package Basalt.ConsoleCore

import Basalt.Sip.Common

/// Shared BasaltFS helper routines for creating directories, writing files from VMOs, and opening zero-copy read-only file VMOs.
public shared class FsRootClient {
    /// Virtual mapping base for the 4 KB scratch VMO used to stage small 16-byte binary configuration files.
    private const SmallScratchBase uint64 = 0x0000008008050000UL

    /// Ensures one BasaltFS directory exists under <paramref name="parentInode"/> and returns its inode ID.
    /// @param ctx Active shell execution context.
    /// @param parentInode Parent directory inode identifier.
    /// @param name0 First 8-byte ASCII name chunk.
    /// @param name1 Second 8-byte ASCII name chunk.
    /// @param outInode Receives the created or existing directory inode identifier.
    /// @returns True when the directory exists or was created via FsOpMkdir.
    public func FsMkdir(ctx ShellContext, parentInode uint32, name0 uint64, name1 uint64, out outInode uint32) bool {
        outInode = 0U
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
            uint64(parentInode),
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
        if st == SipServiceProtocol.RpcOk && r0 != 0UL {
            outInode = uint32(r0 & 0xFFFFFFFFUL)
            return true
        }
        if st == SipServiceProtocol.RpcErrExists {
            let lookSt = SipServiceProtocol.CallSessionBlocking(
                ctx.FsEp,
                ctx.FsRingVaddr,
                SipServiceProtocol.FsOpLookupPath,
                0U,
                ctx.AllocReqId(),
                uint64(parentInode),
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
            if lookSt == SipServiceProtocol.RpcOk && r0 != 0UL && (r2 & 0xFFFFUL) == 1UL {
                outInode = uint32(r0 & 0xFFFFFFFFUL)
                return true
            }
        }
        return false
    }

    /// Persists an existing read-only VMO image into BasaltFS under <paramref name="dirInode"/> via FsOpWriteFile.
    /// @param ctx Active shell execution context.
    /// @param dirInode Target parent directory inode identifier.
    /// @param name0 First 8-byte ASCII filename chunk.
    /// @param name1 Second 8-byte ASCII filename chunk.
    /// @param srcVmo Readable VMO handle with RightsGrant.
    /// @param byteLen Exact valid file byte length.
    /// @param outInode Receives the created file inode identifier.
    /// @returns True when FsOpWriteFile succeeded.
    public func FsWriteFromExistingVmo(
        ctx ShellContext,
        dirInode uint32,
        name0 uint64,
        name1 uint64,
        srcVmo uint64,
        byteLen uint64,
        out outInode uint32
    ) bool {
        outInode = 0U
        var grant uint64 = 0UL
        let roRights = SipAbi.RightsRead | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoGrant(srcVmo, roRights, out grant) != 0L {
            return false
        }
        if !SipServiceProtocol.SendHandleBlocking(ctx.FsEp, grant) {
            let _ = SipAbi.CapRevoke(grant, 1UL)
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
            uint64(dirInode),
            byteLen,
            0UL,
            0UL,
            name0,
            name1,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if st != SipServiceProtocol.RpcOk || r0 == 0UL {
            return false
        }
        outInode = uint32(r0 & 0xFFFFFFFFUL)
        return true
    }

    /// Writes a 16-byte four-word binary configuration file into BasaltFS under <paramref name="dirInode"/>.
    /// @param ctx Active shell execution context.
    /// @param dirInode Target directory inode identifier.
    /// @param name0 First 8-byte ASCII filename chunk.
    /// @param name1 Second 8-byte ASCII filename chunk.
    /// @param w0 First 32-bit word stored at offset 0.
    /// @param w1 Second 32-bit word stored at offset 4.
    /// @param w2 Third 32-bit word stored at offset 8.
    /// @param w3 Fourth 32-bit word stored at offset 12.
    /// @param outInode Receives the created file inode identifier.
    /// @returns True when the file persisted cleanly.
    public func FsWriteConfig16(
        ctx ShellContext,
        dirInode uint32,
        name0 uint64,
        name1 uint64,
        w0 uint32,
        w1 uint32,
        w2 uint32,
        w3 uint32,
        out outInode uint32
    ) bool {
        outInode = 0U
        var vmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(4096UL, out vmo) != 0L || SipAbi.VmoMap(
            0UL,
            vmo,
            SmallScratchBase,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L {
            if vmo != 0UL {
                let _ = SipAbi.CapRevoke(vmo, 1UL)
            }
            return false
        }
        SipAbi.WriteU32(SmallScratchBase + 0x00UL, w0)
        SipAbi.WriteU32(SmallScratchBase + 0x04UL, w1)
        SipAbi.WriteU32(SmallScratchBase + 0x08UL, w2)
        SipAbi.WriteU32(SmallScratchBase + 0x0CUL, w3)
        SipAbi.MemoryFence()
        let ok = FsWriteFromExistingVmo(ctx, dirInode, name0, name1, vmo, 16UL, out outInode)
        let _ = SipAbi.VmoUnmap(0UL, vmo, SmallScratchBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(vmo, 1UL)
        return ok
    }

    /// Re-opens a persisted BasaltFS file as a zero-copy attenuated read-only VMO grant via FsOpReadFileRoVmo.
    /// @param ctx Active shell execution context.
    /// @param inodeId Persisted file inode identifier.
    /// @param outRoVmo Receives the zero-copy read-only VMO grant handle.
    /// @param outByteLen Receives the exact file byte length.
    /// @returns True when the file opened cleanly.
    public func FsReadRoVmo(ctx ShellContext, inodeId uint32, out outRoVmo uint64, out outByteLen uint64) bool {
        outRoVmo = 0UL
        outByteLen = 0UL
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
            uint64(inodeId),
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
        if st != SipServiceProtocol.RpcOk || r1 == 0UL {
            return false
        }
        var roVmo uint64 = 0UL
        if !SipServiceProtocol.RecvHandleBlocking(ctx.FsEp, out roVmo) {
            return false
        }
        outRoVmo = roVmo
        outByteLen = r1
        return true
    }
}
