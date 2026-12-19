using System;
using Basalt.Sdk.Abi;
using Basalt.Sip.Common;

namespace Basalt.Sdk.Driver
{
    /// <summary>Volume summary returned by <see cref="IFilesystemBackend.StatVolume"/>.</summary>
    public readonly struct FilesystemVolumeInfo
    {
        /// <summary>Total volume blocks.</summary>
        public readonly ulong TotalBlocks;

        /// <summary>Used volume blocks.</summary>
        public readonly ulong UsedBlocks;

        /// <summary>Active live inode count.</summary>
        public readonly ulong LiveInodes;

        /// <summary>Monotonic committed superblock generation.</summary>
        public readonly ulong Generation;

        /// <summary>Initializes a new filesystem volume info summary.</summary>
        /// <param name="totalBlocks">Total blocks.</param>
        /// <param name="usedBlocks">Used blocks.</param>
        /// <param name="liveInodes">Live inode count.</param>
        /// <param name="generation">Superblock generation.</param>
        public FilesystemVolumeInfo(ulong totalBlocks, ulong usedBlocks, ulong liveInodes, ulong generation)
        {
            TotalBlocks = totalBlocks;
            UsedBlocks = usedBlocks;
            LiveInodes = liveInodes;
            Generation = generation;
        }
    }

    /// <summary>Backend interface implemented by Ring-3 `KindFsDriver` packages mounted under `/volumes/&lt;label&gt;` via <see cref="FsDriverHost"/>.</summary>
    public interface IFilesystemBackend
    {
        /// <summary>Queries overall volume capacity and generation metrics.</summary>
        /// <returns>Current <see cref="FilesystemVolumeInfo"/>.</returns>
        FilesystemVolumeInfo StatVolume();

        /// <summary>Resolves a UTF-8 path relative to <paramref name="baseInode"/> (or volume root when 0).</summary>
        /// <param name="baseInode">Base directory inode identifier.</param>
        /// <param name="utf8Path">UTF-8 path bytes.</param>
        /// <param name="stat">Receives resolved inode metadata.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        int LookupPath(uint baseInode, ReadOnlySpan<byte> utf8Path, out BasaltFsStat stat);

        /// <summary>Queries metadata for an existing <paramref name="inode"/>.</summary>
        /// <param name="inode">Target inode identifier.</param>
        /// <param name="stat">Receives inode metadata.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        int StatEntry(uint inode, out BasaltFsStat stat);

        /// <summary>Reads up to <paramref name="destination"/> length bytes from regular file <paramref name="inode"/> starting at <paramref name="offset"/>.</summary>
        /// <param name="inode">Regular file inode identifier.</param>
        /// <param name="offset">Starting byte offset.</param>
        /// <param name="destination">Target mutable byte span.</param>
        /// <param name="bytesRead">Receives exact bytes read.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        int ReadRange(uint inode, ulong offset, Span<byte> destination, out int bytesRead);

        /// <summary>Writes a regular file named <paramref name="utf8Name"/> inside <paramref name="parentInode"/>.</summary>
        /// <param name="parentInode">Parent directory inode.</param>
        /// <param name="utf8Name">Leaf UTF-8 filename.</param>
        /// <param name="data">Complete file payload bytes.</param>
        /// <param name="createdInode">Receives created or updated file inode.</param>
        /// <returns>Signed RPC status code (0 on success, `RpcErrDenied` for read-only drivers).</returns>
        int WriteFile(uint parentInode, ReadOnlySpan<byte> utf8Name, ReadOnlySpan<byte> data, out uint createdInode);

        /// <summary>Creates a directory named <paramref name="utf8Name"/> inside <paramref name="parentInode"/>.</summary>
        /// <param name="parentInode">Parent directory inode.</param>
        /// <param name="utf8Name">Leaf UTF-8 directory name.</param>
        /// <param name="createdInode">Receives created directory inode.</param>
        /// <returns>Signed RPC status code (0 on success, `RpcErrDenied` for read-only drivers).</returns>
        int Mkdir(uint parentInode, ReadOnlySpan<byte> utf8Name, out uint createdInode);

        /// <summary>Deletes a regular file named <paramref name="utf8Name"/> inside <paramref name="parentInode"/>.</summary>
        /// <param name="parentInode">Parent directory inode.</param>
        /// <param name="utf8Name">Leaf UTF-8 filename.</param>
        /// <returns>Signed RPC status code (0 on success, `RpcErrDenied` for read-only drivers).</returns>
        int Unlink(uint parentInode, ReadOnlySpan<byte> utf8Name);

        /// <summary>Deletes an empty directory named <paramref name="utf8Name"/> inside <paramref name="parentInode"/>.</summary>
        /// <param name="parentInode">Parent directory inode.</param>
        /// <param name="utf8Name">Leaf UTF-8 directory name.</param>
        /// <returns>Signed RPC status code (0 on success, `RpcErrDenied` for read-only drivers).</returns>
        int Rmdir(uint parentInode, ReadOnlySpan<byte> utf8Name);

        /// <summary>Lists directory entries of <paramref name="dirInode"/> into <paramref name="outputBuffer"/> in `FsOpListDirUtf8` packed format.</summary>
        /// <param name="dirInode">Directory inode identifier.</param>
        /// <param name="cursor">Pagination cursor (0 for start).</param>
        /// <param name="outputBuffer">Target mutable byte buffer.</param>
        /// <param name="entryCount">Receives number of entries serialized.</param>
        /// <param name="nextCursor">Receives next pagination cursor (0 when complete).</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        int ListDirUtf8(uint dirInode, ulong cursor, Span<byte> outputBuffer, out uint entryCount, out ulong nextCursor);

        /// <summary>Flushes any pending metadata or data writes to the underlying storage backend.</summary>
        /// <returns>Signed RPC status code (0 on success).</returns>
        int Sync();
    }

    /// <summary>Standard <see cref="IServiceRequestHandler"/> adapter exposing an <see cref="IFilesystemBackend"/> over Basalt's `KindFsDriver` `FsOp*` protocol.</summary>
    public sealed unsafe class FsDriverHost : IServiceRequestHandler
    {
        /// <summary>Maximum single range read or file write transfer size (4 MB).</summary>
        private const ulong MaxTransferBytes = 4194304UL;

        /// <summary>Underlying filesystem implementation.</summary>
        private readonly IFilesystemBackend _backend;

        /// <summary>Reusable 1024-byte path decoding scratch buffer.</summary>
        private readonly byte[] _pathBuf = new byte[SipServiceProtocol.RingPathMaxBytes];

        /// <summary>Initializes a new external filesystem driver host around <paramref name="backend"/>.</summary>
        /// <param name="backend">Filesystem backend implementation.</param>
        public FsDriverHost(IFilesystemBackend backend)
        {
            _backend = backend;
        }

        /// <summary>Dispatches one incoming `FsOp*` RPC request from `FS.EXE` or direct clients.</summary>
        /// <param name="request">Decoded client request.</param>
        /// <returns>Structured 4-word RPC reply.</returns>
        public RpcReply HandleRequest(ServiceRequest request)
        {
            if (_backend == null)
            {
                return new RpcReply(SipServiceProtocol.RpcErrInvalid, 0UL, 0UL, 0UL, 0UL);
            }

            if (request.OpCode == SipServiceProtocol.FsOpStatVolume)
            {
                FilesystemVolumeInfo info = _backend.StatVolume();
                return new RpcReply(SipServiceProtocol.RpcOk, info.TotalBlocks, info.UsedBlocks, info.LiveInodes, info.Generation);
            }
            if (request.OpCode == SipServiceProtocol.FsOpLookupPath)
            {
                int len = DecodePath(in request);
                if (len <= 0)
                {
                    return new RpcReply(SipServiceProtocol.RpcErrInvalid, 0UL, 0UL, 0UL, 0UL);
                }
                int st;
                BasaltFsStat stat;
                fixed (byte* pPath = _pathBuf)
                {
                    st = _backend.LookupPath((uint)request.Arg0, new ReadOnlySpan<byte>(pPath, len), out stat);
                }
                return st == SipServiceProtocol.RpcOk
                    ? new RpcReply(SipServiceProtocol.RpcOk, stat.Inode, stat.Kind, stat.Length, stat.ParentInode)
                    : new RpcReply(st, 0UL, 0UL, 0UL, 0UL);
            }
            if (request.OpCode == SipServiceProtocol.FsOpStatEntry)
            {
                int st = _backend.StatEntry((uint)request.Arg0, out BasaltFsStat stat);
                return st == SipServiceProtocol.RpcOk
                    ? new RpcReply(SipServiceProtocol.RpcOk, stat.Kind, stat.Length, stat.ContentHash, stat.ParentInode)
                    : new RpcReply(st, 0UL, 0UL, 0UL, 0UL);
            }
            if (request.OpCode == SipServiceProtocol.FsOpReadRange)
            {
                return HandleReadRange(in request);
            }
            if (request.OpCode == SipServiceProtocol.FsOpWriteFile)
            {
                return HandleWriteFile(in request);
            }
            if (request.OpCode == SipServiceProtocol.FsOpListDirUtf8)
            {
                return HandleListDirUtf8(in request);
            }
            if (request.OpCode == SipServiceProtocol.FsOpMkdir)
            {
                int len = DecodePath(in request);
                if (len <= 0)
                {
                    return new RpcReply(SipServiceProtocol.RpcErrInvalid, 0UL, 0UL, 0UL, 0UL);
                }
                int st;
                uint ino;
                fixed (byte* pPath = _pathBuf)
                {
                    st = _backend.Mkdir((uint)request.Arg0, new ReadOnlySpan<byte>(pPath, len), out ino);
                }
                return st == SipServiceProtocol.RpcOk
                    ? new RpcReply(SipServiceProtocol.RpcOk, ino, 0UL, 0UL, 0UL)
                    : new RpcReply(st, 0UL, 0UL, 0UL, 0UL);
            }
            if (request.OpCode == SipServiceProtocol.FsOpUnlink)
            {
                int len = DecodePath(in request);
                if (len <= 0)
                {
                    return new RpcReply(SipServiceProtocol.RpcErrInvalid, 0UL, 0UL, 0UL, 0UL);
                }
                int st;
                fixed (byte* pPath = _pathBuf)
                {
                    st = _backend.Unlink((uint)request.Arg0, new ReadOnlySpan<byte>(pPath, len));
                }
                return new RpcReply(st, 0UL, 0UL, 0UL, 0UL);
            }
            if (request.OpCode == SipServiceProtocol.FsOpRmdir)
            {
                int len = DecodePath(in request);
                if (len <= 0)
                {
                    return new RpcReply(SipServiceProtocol.RpcErrInvalid, 0UL, 0UL, 0UL, 0UL);
                }
                int st;
                fixed (byte* pPath = _pathBuf)
                {
                    st = _backend.Rmdir((uint)request.Arg0, new ReadOnlySpan<byte>(pPath, len));
                }
                return new RpcReply(st, 0UL, 0UL, 0UL, 0UL);
            }
            if (request.OpCode == SipServiceProtocol.FsOpSyncVolume)
            {
                int st = _backend.Sync();
                if (st != SipServiceProtocol.RpcOk)
                {
                    return new RpcReply(st, 0UL, 0UL, 0UL, 0UL);
                }
                FilesystemVolumeInfo info = _backend.StatVolume();
                return new RpcReply(SipServiceProtocol.RpcOk, info.TotalBlocks, info.UsedBlocks, info.LiveInodes, info.Generation);
            }
            return new RpcReply(SipServiceProtocol.RpcErrInvalid, 0UL, 0UL, 0UL, 0UL);
        }

        /// <summary>Idle poll hook (filesystem drivers wake purely on incoming RPC channels).</summary>
        /// <param name="host">Active service host.</param>
        /// <returns>Always false.</returns>
        public bool OnPoll(BasaltServiceHost host) => false;

        /// <summary>Client disconnect hook.</summary>
        /// <param name="clientSlot">Zero-based disconnected client slot.</param>
        public void OnClientDisconnected(int clientSlot)
        {
        }

        /// <summary>Handles `FsOpReadRange` by mapping the caller's writable VMO grant and invoking <see cref="IFilesystemBackend.ReadRange"/>.</summary>
        /// <param name="request">Decoded client request.</param>
        /// <returns>RPC reply with exact bytes read.</returns>
        private RpcReply HandleReadRange(in ServiceRequest request)
        {
            if (!SipServiceProtocol.TryRecvHandleNonBlocking(request.ClientEndpoint, out ulong outGrant) || outGrant == 0UL)
            {
                return new RpcReply(SipServiceProtocol.RpcErrInvalid, 0UL, 0UL, 0UL, 0UL);
            }
            ulong reqBytes = request.Arg2 == 0UL || request.Arg2 > MaxTransferBytes ? MaxTransferBytes : request.Arg2;
            ulong mapBytes = BasaltVaAllocator.AlignUp(reqBytes, 4096UL);
            ulong va = BasaltVaAllocator.Allocate(mapBytes);
            if (va == 0UL || BasaltAbi.VmoMap(0UL, outGrant, va, 0UL, mapBytes, MapProt.ReadWrite, out ulong mapped) != BasaltStatus.Ok)
            {
                if (va != 0UL)
                {
                    BasaltVaAllocator.Release(va, mapBytes);
                }
                _ = BasaltAbi.CapRevoke(outGrant, 1UL);
                return new RpcReply(SipServiceProtocol.RpcErrDenied, 0UL, 0UL, 0UL, 0UL);
            }
            int st = _backend.ReadRange((uint)request.Arg0, request.Arg1, new Span<byte>((byte*)mapped, (int)reqBytes), out int got);
            BasaltAbi.MemoryFence();
            _ = BasaltAbi.VmoUnmap(0UL, outGrant, mapped, 0UL, mapBytes);
            BasaltVaAllocator.Release(mapped, mapBytes);
            _ = BasaltAbi.CapRevoke(outGrant, 1UL);
            return st == SipServiceProtocol.RpcOk
                ? new RpcReply(SipServiceProtocol.RpcOk, (ulong)got, 0UL, 0UL, 0UL)
                : new RpcReply(st, 0UL, 0UL, 0UL, 0UL);
        }

        /// <summary>Handles `FsOpWriteFile` by mapping the caller's read-only VMO grant and invoking <see cref="IFilesystemBackend.WriteFile"/>.</summary>
        /// <param name="request">Decoded client request.</param>
        /// <returns>RPC reply with created inode identifier.</returns>
        private RpcReply HandleWriteFile(in ServiceRequest request)
        {
            if (!SipServiceProtocol.TryRecvHandleNonBlocking(request.ClientEndpoint, out ulong srcGrant) || srcGrant == 0UL)
            {
                return new RpcReply(SipServiceProtocol.RpcErrInvalid, 0UL, 0UL, 0UL, 0UL);
            }
            int nameLen = DecodePath(in request);
            if (nameLen <= 0 || request.Arg1 > MaxTransferBytes)
            {
                _ = BasaltAbi.CapRevoke(srcGrant, 1UL);
                return new RpcReply(SipServiceProtocol.RpcErrInvalid, 0UL, 0UL, 0UL, 0UL);
            }
            ulong mapBytes = BasaltVaAllocator.AlignUp(request.Arg1 == 0UL ? 4096UL : request.Arg1, 4096UL);
            ulong va = BasaltVaAllocator.Allocate(mapBytes);
            if (va == 0UL || BasaltAbi.VmoMap(0UL, srcGrant, va, 0UL, mapBytes, MapProt.Read, out ulong mapped) != BasaltStatus.Ok)
            {
                if (va != 0UL)
                {
                    BasaltVaAllocator.Release(va, mapBytes);
                }
                _ = BasaltAbi.CapRevoke(srcGrant, 1UL);
                return new RpcReply(SipServiceProtocol.RpcErrDenied, 0UL, 0UL, 0UL, 0UL);
            }
            int st;
            uint createdIno;
            fixed (byte* pPath = _pathBuf)
            {
                st = _backend.WriteFile(
                    (uint)request.Arg0,
                    new ReadOnlySpan<byte>(pPath, nameLen),
                    new ReadOnlySpan<byte>((byte*)mapped, (int)request.Arg1),
                    out createdIno);
            }
            _ = BasaltAbi.VmoUnmap(0UL, srcGrant, mapped, 0UL, mapBytes);
            BasaltVaAllocator.Release(mapped, mapBytes);
            _ = BasaltAbi.CapRevoke(srcGrant, 1UL);
            return st == SipServiceProtocol.RpcOk
                ? new RpcReply(SipServiceProtocol.RpcOk, createdIno, request.Arg1, 0UL, 0UL)
                : new RpcReply(st, 0UL, 0UL, 0UL, 0UL);
        }

        /// <summary>Handles `FsOpListDirUtf8` by mapping the caller's writable output VMO grant.</summary>
        /// <param name="request">Decoded client request.</param>
        /// <returns>RPC reply with serialized entry count and next pagination cursor.</returns>
        private RpcReply HandleListDirUtf8(in ServiceRequest request)
        {
            if (!SipServiceProtocol.TryRecvHandleNonBlocking(request.ClientEndpoint, out ulong outGrant) || outGrant == 0UL)
            {
                return new RpcReply(SipServiceProtocol.RpcErrInvalid, 0UL, 0UL, 0UL, 0UL);
            }
            ulong outBytes = request.Arg2 == 0UL || request.Arg2 > 65536UL ? 4096UL : request.Arg2;
            ulong mapBytes = BasaltVaAllocator.AlignUp(outBytes, 4096UL);
            ulong va = BasaltVaAllocator.Allocate(mapBytes);
            if (va == 0UL || BasaltAbi.VmoMap(0UL, outGrant, va, 0UL, mapBytes, MapProt.ReadWrite, out ulong mapped) != BasaltStatus.Ok)
            {
                if (va != 0UL)
                {
                    BasaltVaAllocator.Release(va, mapBytes);
                }
                _ = BasaltAbi.CapRevoke(outGrant, 1UL);
                return new RpcReply(SipServiceProtocol.RpcErrDenied, 0UL, 0UL, 0UL, 0UL);
            }
            int st = _backend.ListDirUtf8(
                (uint)request.Arg0,
                request.Arg1,
                new Span<byte>((byte*)mapped, (int)outBytes),
                out uint count,
                out ulong nextCursor);
            BasaltAbi.MemoryFence();
            _ = BasaltAbi.VmoUnmap(0UL, outGrant, mapped, 0UL, mapBytes);
            BasaltVaAllocator.Release(mapped, mapBytes);
            _ = BasaltAbi.CapRevoke(outGrant, 1UL);
            return st == SipServiceProtocol.RpcOk
                ? new RpcReply(SipServiceProtocol.RpcOk, count, nextCursor, 0UL, 0UL)
                : new RpcReply(st, 0UL, 0UL, 0UL, 0UL);
        }

        /// <summary>Decodes either a ring-staged UTF-8 path or inline 16-byte ASCII name into <see cref="_pathBuf"/>.</summary>
        /// <param name="request">Decoded client request.</param>
        /// <returns>Decoded byte length, or 0 if invalid.</returns>
        private int DecodePath(in ServiceRequest request)
        {
            if ((request.Flags & SipServiceProtocol.FsFlagRingPath) != 0U)
            {
                fixed (byte* pPath = _pathBuf)
                {
                    return request.TryReadRingPath(new Span<byte>(pPath, _pathBuf.Length), out int readLen) ? readLen : 0;
                }
            }
            int len = 0;
            ulong w0 = request.Name0;
            ulong w1 = request.Name1;
            for (int i = 0; i < 8; i++)
            {
                byte b = (byte)((w0 >> (i * 8)) & 0xFFUL);
                if (b == 0)
                {
                    return len;
                }
                _pathBuf[len++] = b;
            }
            for (int i = 0; i < 8; i++)
            {
                byte b = (byte)((w1 >> (i * 8)) & 0xFFUL);
                if (b == 0)
                {
                    return len;
                }
                _pathBuf[len++] = b;
            }
            return len;
        }
    }
}
