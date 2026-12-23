using System;
using Basalt.Sdk.Abi;
using Basalt.Sip.Common;

namespace Basalt.Sdk
{
    /// <summary>Metadata snapshot returned by `BasaltFs.Lookup` and `BasaltFs.Stat`.</summary>
    public readonly struct BasaltFsStat
    {
        /// <summary>Inode identifier inside the active filesystem session.</summary>
        public readonly uint Inode;

        /// <summary>Entry kind (`1` = directory, `2` = regular file).</summary>
        public readonly uint Kind;

        /// <summary>Byte length for regular files, or entry count for directories.</summary>
        public readonly ulong Length;

        /// <summary>64-bit content hash for regular files, or 0 for directories.</summary>
        public readonly ulong ContentHash;

        /// <summary>Parent directory inode identifier.</summary>
        public readonly uint ParentInode;

        /// <summary>Initializes a new filesystem stat snapshot.</summary>
        /// <param name="inode">Inode identifier.</param>
        /// <param name="kind">Entry kind (`1` = directory, `2` = file).</param>
        /// <param name="length">Byte length or entry count.</param>
        /// <param name="contentHash">Content hash.</param>
        /// <param name="parentInode">Parent directory inode.</param>
        public BasaltFsStat(uint inode, uint kind, ulong length, ulong contentHash, uint parentInode)
        {
            Inode = inode;
            Kind = kind;
            Length = length;
            ContentHash = contentHash;
            ParentInode = parentInode;
        }

        /// <summary>Gets a value indicating whether this entry is a regular file.</summary>
        public bool IsFile => Kind == 2U;

        /// <summary>Gets a value indicating whether this entry is a directory.</summary>
        public bool IsDirectory => Kind == 1U;
    }

    /// <summary>Decoded directory entry returned from an `FsOpListDirUtf8` packed listing buffer.</summary>
    public readonly struct BasaltDirEntry
    {
        /// <summary>Fixed byte size of the header preceding the UTF-8 filename inside one `FsOpListDirUtf8` record.</summary>
        public const int WireHeaderBytes = 32;

        /// <summary>Directory or file inode identifier.</summary>
        public readonly uint Inode;

        /// <summary>Entry kind (`1` = directory, `2` = regular file).</summary>
        public readonly uint Kind;

        /// <summary>Regular file byte length, or 0 for directories.</summary>
        public readonly ulong ByteLength;

        /// <summary>64-bit content hash for regular files, or 0 for directories.</summary>
        public readonly ulong ContentHash;

        /// <summary>Zero-based byte offset of the UTF-8 filename inside the caller's listing buffer.</summary>
        public readonly int NameOffset;

        /// <summary>UTF-8 filename length in bytes.</summary>
        public readonly int NameLength;

        /// <summary>Initializes a decoded `FsOpListDirUtf8` directory entry.</summary>
        /// <param name="inode">Inode identifier.</param>
        /// <param name="kind">Entry kind (`1` = directory, `2` = regular file).</param>
        /// <param name="byteLength">File byte length, or 0 for directories.</param>
        /// <param name="contentHash">64-bit content hash for regular files, or 0.</param>
        /// <param name="nameOffset">Byte offset of the UTF-8 name inside the listing buffer.</param>
        /// <param name="nameLength">UTF-8 name length in bytes.</param>
        public BasaltDirEntry(uint inode, uint kind, ulong byteLength, ulong contentHash, int nameOffset, int nameLength)
        {
            Inode = inode;
            Kind = kind;
            ByteLength = byteLength;
            ContentHash = contentHash;
            NameOffset = nameOffset;
            NameLength = nameLength;
        }

        /// <summary>Gets a value indicating whether this entry is a directory.</summary>
        public bool IsDirectory => Kind == 1U;

        /// <summary>Gets a value indicating whether this entry is a regular file.</summary>
        public bool IsFile => Kind == 2U;
    }

    /// <summary>Streaming read cursor over an open regular file inode using zero-copy `FsOpReadRange` transfers.</summary>
    public sealed class BasaltFsReadStream : IDisposable
    {
        /// <summary>Underlying filesystem session.</summary>
        private readonly ServiceSession _session;

        /// <summary>Target regular file inode.</summary>
        private readonly uint _inode;

        /// <summary>Total file byte length captured when the stream opened.</summary>
        private readonly ulong _totalLength;

        /// <summary>Current byte offset inside the file.</summary>
        private ulong _offset;

        /// <summary>Initializes a streaming file reader.</summary>
        /// <param name="session">Connected `FS.ROOT` session.</param>
        /// <param name="inode">Regular file inode identifier.</param>
        /// <param name="totalLength">Total file length in bytes.</param>
        internal BasaltFsReadStream(ServiceSession session, uint inode, ulong totalLength)
        {
            _session = session;
            _inode = inode;
            _totalLength = totalLength;
            _offset = 0UL;
        }

        /// <summary>Gets the target file inode identifier.</summary>
        public uint Inode => _inode;

        /// <summary>Gets the total byte length of the file.</summary>
        public ulong TotalLength => _totalLength;

        /// <summary>Gets or sets the current byte read offset.</summary>
        public ulong Position
        {
            get => _offset;
            set => _offset = value > _totalLength ? _totalLength : value;
        }

        /// <summary>Reads up to <paramref name="destination"/> length bytes from the current position.</summary>
        /// <param name="destination">Target mutable byte span.</param>
        /// <param name="bytesRead">Receives exact bytes read (0 on EOF).</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int Read(Span<byte> destination, out int bytesRead)
        {
            bytesRead = 0;
            if (destination.Length == 0 || _offset >= _totalLength)
            {
                return SipServiceProtocol.RpcOk;
            }
            ulong remaining = _totalLength - _offset;
            ulong reqBytes = (ulong)destination.Length < remaining ? (ulong)destination.Length : remaining;
            if (reqBytes > 4194304UL)
            {
                reqBytes = 4194304UL;
            }
            if (ScopedTempVmo.CreateAndMap(reqBytes, out ScopedTempVmo buf) != BasaltStatus.Ok)
            {
                return SipServiceProtocol.RpcErrNoSpace;
            }
            if (buf.GrantReadWrite(out ulong rwGrant) != BasaltStatus.Ok || !_session.SendHandle(rwGrant))
            {
                if (rwGrant != 0UL)
                {
                    _ = BasaltAbi.CapRevoke(rwGrant, 1UL);
                }
                buf.Release();
                return SipServiceProtocol.RpcErrIo;
            }
            RpcReply reply = _session.Call(SipServiceProtocol.FsOpReadRange, 0U, _inode, _offset, reqBytes);
            if (reply.IsOk)
            {
                int got = (int)reply.Res0;
                if (got > destination.Length)
                {
                    got = destination.Length;
                }
                _ = buf.Read(0UL, destination.Slice(0, got));
                _offset += (ulong)got;
                bytesRead = got;
            }
            buf.Release();
            return reply.Status;
        }

        /// <summary>Releases any transient state held by this read stream.</summary>
        public void Dispose()
        {
        }
    }

    /// <summary>Atomic chunked write stream over `FsOpOpenWriteStream`, `FsOpWriteStreamChunk`, and `FsOpCommitWriteStream`.</summary>
    public sealed class BasaltFsWriteStream : IDisposable
    {
        /// <summary>Underlying filesystem session.</summary>
        private readonly ServiceSession _session;

        /// <summary>Active write stream identifier assigned by `FS.EXE`.</summary>
        private ulong _streamId;

        /// <summary>True once <see cref="Commit"/> succeeded.</summary>
        private bool _committed;

        /// <summary>Initializes an open write stream handle.</summary>
        /// <param name="session">Connected `FS.ROOT` session.</param>
        /// <param name="streamId">Active stream handle ID.</param>
        internal BasaltFsWriteStream(ServiceSession session, ulong streamId)
        {
            _session = session;
            _streamId = streamId;
            _committed = false;
        }

        /// <summary>Gets the active server-assigned stream identifier.</summary>
        public ulong StreamId => _streamId;

        /// <summary>Appends <paramref name="data"/> into the open write stream in chunks up to 4 MB.</summary>
        /// <param name="data">Source bytes to append.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int Write(ReadOnlySpan<byte> data)
        {
            if (_streamId == 0UL || _committed)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            int pos = 0;
            while (pos < data.Length)
            {
                int chunk = data.Length - pos;
                if (chunk > 4194304)
                {
                    chunk = 4194304;
                }
                if (ScopedTempVmo.CreateAndMap((ulong)chunk, out ScopedTempVmo buf) != BasaltStatus.Ok)
                {
                    return SipServiceProtocol.RpcErrNoSpace;
                }
                _ = buf.Write(0UL, data.Slice(pos, chunk));
                if (buf.GrantReadOnly(out ulong roGrant) != BasaltStatus.Ok || !_session.SendHandle(roGrant))
                {
                    if (roGrant != 0UL)
                    {
                        _ = BasaltAbi.CapRevoke(roGrant, 1UL);
                    }
                    buf.Release();
                    return SipServiceProtocol.RpcErrIo;
                }
                RpcReply reply = _session.Call(SipServiceProtocol.FsOpWriteStreamChunk, 0U, _streamId, (ulong)chunk);
                buf.Release();
                if (!reply.IsOk)
                {
                    return reply.Status;
                }
                pos += chunk;
            }
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Atomically commits all written chunks into the target directory entry and persists CoW metadata.</summary>
        /// <param name="createdInode">Receives the committed file inode identifier.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int Commit(out uint createdInode)
        {
            createdInode = 0U;
            if (_streamId == 0UL || _committed)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            RpcReply reply = _session.Call(SipServiceProtocol.FsOpCommitWriteStream, 0U, _streamId);
            if (reply.IsOk)
            {
                _committed = true;
                createdInode = (uint)reply.Res0;
                _streamId = 0UL;
            }
            return reply.Status;
        }

        /// <summary>Aborts any uncommitted server-side stream state and marks this write stream closed.</summary>
        public void Dispose()
        {
            if (_streamId != 0UL && !_committed && _session != null && _session.IsConnected)
            {
                _ = _session.Call(SipServiceProtocol.FsOpAbortWriteStream, 0U, _streamId);
            }
            _streamId = 0UL;
        }
    }

    /// <summary>High-level `FS.ROOT` client facade handling path resolution, single-VMO and chunked streaming file I/O, directory operations, and volume sync.</summary>
    public sealed class BasaltFs : IDisposable
    {
        /// <summary>Threshold above which <see cref="WriteAllBytes(uint, string, ReadOnlySpan{byte})"/> automatically switches to chunked streaming writes (256 KB).</summary>
        private const int SingleVmoWriteLimit = 262144;

        /// <summary>Underlying `FS.ROOT` IPC session.</summary>
        private ServiceSession _session;

        /// <summary>True when disposing this facade also disposes <see cref="_session"/>.</summary>
        private readonly bool _ownsSession;

        /// <summary>Initializes a new `BasaltFs` facade around <paramref name="session"/>.</summary>
        /// <param name="session">Connected `FS.ROOT` session.</param>
        /// <param name="ownsSession">True to dispose <paramref name="session"/> on teardown.</param>
        private BasaltFs(ServiceSession session, bool ownsSession)
        {
            _session = session;
            _ownsSession = ownsSession;
        }

        /// <summary>Gets the underlying `FS.ROOT` <see cref="ServiceSession"/>.</summary>
        public ServiceSession Session => _session;

        /// <summary>Connects to the root `FS.ROOT` service via <paramref name="directory"/>.</summary>
        /// <param name="directory">Connected `SUP.DIR` service session.</param>
        /// <param name="fs">Receives the connected <see cref="BasaltFs"/> facade on success, or null.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public static int Connect(ServiceSession directory, out BasaltFs fs)
        {
            fs = null;
            int st = ServiceSession.Connect(directory, ServiceTags.FsRoot, out ServiceSession session);
            if (st != SipServiceProtocol.RpcOk)
            {
                return st;
            }
            fs = new BasaltFs(session, ownsSession: true);
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Opens a read-only `FS.ROOT` facade rooted at the calling package's `/pkgs/&lt;id&gt;/` directory.</summary>
        /// <param name="directory">Connected `SUP.DIR` service session.</param>
        /// <param name="fs">Receives the connected package-root <see cref="BasaltFs"/> facade on success, or null.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public static int OpenPackageRoot(ServiceSession directory, out BasaltFs fs)
        {
            fs = null;
            int st = ServiceSession.OpenPackageRoot(directory, out ServiceSession session);
            if (st != SipServiceProtocol.RpcOk)
            {
                return st;
            }
            fs = new BasaltFs(session, ownsSession: true);
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Wraps an already established `FS.ROOT` or scoped `/apps/&lt;id&gt;` <see cref="ServiceSession"/>.</summary>
        /// <param name="session">Connected filesystem session.</param>
        /// <param name="ownsSession">True when disposing this facade disposes <paramref name="session"/>.</param>
        /// <returns>Attached <see cref="BasaltFs"/> facade.</returns>
        public static BasaltFs Attach(ServiceSession session, bool ownsSession)
        {
            return new BasaltFs(session, ownsSession);
        }

        /// <summary>Resolves <paramref name="path"/> relative to <paramref name="baseInode"/> (or session root when 0) and returns its metadata.</summary>
        /// <param name="path">Absolute or relative ASCII/UTF-8 path.</param>
        /// <param name="stat">Receives entry metadata on success.</param>
        /// <param name="baseInode">Optional base directory inode (0 = session root).</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int Lookup(string path, out BasaltFsStat stat, uint baseInode = 0U)
        {
            stat = default;
            if (_session == null || !_session.IsConnected || !_session.WritePath(path, out int utf8Len))
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            RpcReply reply = _session.Call(
                SipServiceProtocol.FsOpLookupPath,
                SipServiceProtocol.FsFlagRingPath,
                baseInode,
                0UL,
                0UL,
                0UL,
                SipServiceProtocol.RingPathOffset,
                (ulong)utf8Len);
            if (!reply.IsOk)
            {
                return reply.Status;
            }
            uint resolvedInode = (uint)(reply.Res0 & 0xFFFFFFFFUL);
            if (resolvedInode == 0U)
            {
                return SipServiceProtocol.RpcErrNotFound;
            }
            stat = new BasaltFsStat(
                resolvedInode,
                (uint)(reply.Res2 & 0xFFFFUL),
                reply.Res3,
                0UL,
                (uint)(reply.Res1 & 0xFFFFFFFFUL));
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Queries metadata for an existing <paramref name="inode"/> inside the session subtree.</summary>
        /// <param name="inode">Target inode identifier.</param>
        /// <param name="stat">Receives entry metadata on success.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int Stat(uint inode, out BasaltFsStat stat)
        {
            stat = default;
            if (_session == null || !_session.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            RpcReply reply = _session.Call(SipServiceProtocol.FsOpStatEntry, 0U, inode);
            if (!reply.IsOk)
            {
                return reply.Status;
            }
            stat = new BasaltFsStat(
                inode,
                (uint)(reply.Res0 & 0xFFFFFFFFUL),
                reply.Res1,
                reply.Res2,
                (uint)(reply.Res3 & 0xFFFFFFFFUL));
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Reads an entire regular file at <paramref name="path"/> into <paramref name="destination"/>, transparently streaming files larger than 256 KB.</summary>
        /// <param name="path">Absolute or relative file path.</param>
        /// <param name="destination">Target mutable byte span.</param>
        /// <param name="bytesRead">Receives exact bytes copied.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int ReadAllBytes(string path, Span<byte> destination, out int bytesRead)
        {
            bytesRead = 0;
            int lookupSt = Lookup(path, out BasaltFsStat st);
            if (lookupSt != SipServiceProtocol.RpcOk)
            {
                return lookupSt;
            }
            if (!st.IsFile)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            if (st.Length == 0UL)
            {
                return SipServiceProtocol.RpcOk;
            }
            if (st.Length > (ulong)destination.Length)
            {
                return SipServiceProtocol.RpcErrNoSpace;
            }

            int total = 0;
            while (total < (int)st.Length)
            {
                int rSt = ReadRangeChunk(_session, st.Inode, (ulong)total, destination.Slice(total, (int)st.Length - total), out int got);
                if (rSt != SipServiceProtocol.RpcOk)
                {
                    return rSt;
                }
                if (got == 0)
                {
                    break;
                }
                total += got;
            }
            bytesRead = total;
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Executes one zero-allocation `FsOpReadRange` transfer for <paramref name="inode"/> at <paramref name="offset"/>.</summary>
        /// <param name="session">Connected `FS.ROOT` session.</param>
        /// <param name="inode">Regular file inode identifier.</param>
        /// <param name="offset">Starting byte offset inside the file.</param>
        /// <param name="destination">Target mutable byte span.</param>
        /// <param name="bytesRead">Receives exact bytes copied.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        private static int ReadRangeChunk(ServiceSession session, uint inode, ulong offset, Span<byte> destination, out int bytesRead)
        {
            bytesRead = 0;
            if (destination.Length == 0)
            {
                return SipServiceProtocol.RpcOk;
            }
            ulong reqBytes = (ulong)destination.Length > 4194304UL ? 4194304UL : (ulong)destination.Length;
            if (ScopedTempVmo.CreateAndMap(reqBytes, out ScopedTempVmo buf) != BasaltStatus.Ok)
            {
                return SipServiceProtocol.RpcErrNoSpace;
            }
            if (buf.GrantReadWrite(out ulong rwGrant) != BasaltStatus.Ok || !session.SendHandle(rwGrant))
            {
                if (rwGrant != 0UL)
                {
                    _ = BasaltAbi.CapRevoke(rwGrant, 1UL);
                }
                buf.Release();
                return SipServiceProtocol.RpcErrIo;
            }
            RpcReply reply = session.Call(SipServiceProtocol.FsOpReadRange, 0U, inode, offset, reqBytes);
            if (reply.IsOk)
            {
                int got = (int)reply.Res0;
                if (got > destination.Length)
                {
                    got = destination.Length;
                }
                _ = buf.Read(0UL, destination.Slice(0, got));
                bytesRead = got;
            }
            buf.Release();
            return reply.Status;
        }

        /// <summary>Reads the complete regular file at <paramref name="path"/> into <paramref name="destination"/> for ZeroCore G# and C# callers.</summary>
        /// <param name="path">Absolute or relative file path.</param>
        /// <param name="destination">Destination byte array.</param>
        /// <param name="bytesRead">Receives exact bytes read.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public unsafe int ReadAllBytes(string path, byte[] destination, out int bytesRead)
        {
            bytesRead = 0;
            if (destination == null || destination.Length == 0)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            fixed (byte* p = destination)
            {
                return ReadAllBytes(path, new Span<byte>(p, destination.Length), out bytesRead);
            }
        }

        /// <summary>Opens a streaming reader for the regular file at <paramref name="path"/>.</summary>
        /// <param name="path">Absolute or relative file path.</param>
        /// <param name="stream">Receives the open <see cref="BasaltFsReadStream"/> on success, or null.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int OpenReadStream(string path, out BasaltFsReadStream stream)
        {
            stream = null;
            int lookupSt = Lookup(path, out BasaltFsStat st);
            if (lookupSt != SipServiceProtocol.RpcOk)
            {
                return lookupSt;
            }
            if (!st.IsFile)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            stream = new BasaltFsReadStream(_session, st.Inode, st.Length);
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Opens an atomic chunked write stream for <paramref name="fileName"/> under <paramref name="parentInode"/>.</summary>
        /// <param name="parentInode">Parent directory inode identifier.</param>
        /// <param name="fileName">Leaf filename.</param>
        /// <param name="stream">Receives the open <see cref="BasaltFsWriteStream"/> on success, or null.</param>
        /// <param name="flags">Optional `FsFlag*` modifiers (in addition to `FsFlagRingPath`).</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int OpenWriteStream(uint parentInode, string fileName, out BasaltFsWriteStream stream, uint flags = 0U)
        {
            stream = null;
            if (_session == null || !_session.IsConnected || !_session.WritePath(fileName, out int utf8Len))
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            RpcReply reply = _session.Call(
                SipServiceProtocol.FsOpOpenWriteStream,
                flags | SipServiceProtocol.FsFlagRingPath,
                parentInode,
                0UL,
                0UL,
                0UL,
                SipServiceProtocol.RingPathOffset,
                (ulong)utf8Len);
            if (!reply.IsOk)
            {
                return reply.Status;
            }
            stream = new BasaltFsWriteStream(_session, reply.Res0);
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Writes <paramref name="data"/> atomically to <paramref name="fileName"/> inside <paramref name="parentDirPath"/>.</summary>
        /// <param name="parentDirPath">Path to existing parent directory.</param>
        /// <param name="fileName">Leaf filename.</param>
        /// <param name="data">File payload bytes.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int WriteAllBytes(string parentDirPath, string fileName, ReadOnlySpan<byte> data)
        {
            int lookupSt = Lookup(parentDirPath, out BasaltFsStat dirStat);
            if (lookupSt != SipServiceProtocol.RpcOk)
            {
                return lookupSt;
            }
            if (!dirStat.IsDirectory)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            return WriteAllBytes(dirStat.Inode, fileName, data);
        }

        /// <summary>Writes <paramref name="length"/> bytes from <paramref name="data"/> atomically to <paramref name="fileName"/> inside <paramref name="parentDirPath"/> for ZeroCore G# and C# callers.</summary>
        /// <param name="parentDirPath">Path to existing parent directory.</param>
        /// <param name="fileName">Leaf filename.</param>
        /// <param name="data">Source byte array.</param>
        /// <param name="length">Number of leading bytes from <paramref name="data"/> to write.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public unsafe int WriteAllBytes(string parentDirPath, string fileName, byte[] data, int length)
        {
            if (data == null || length < 0 || length > data.Length)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            if (length == 0)
            {
                return WriteAllBytes(parentDirPath, fileName, new ReadOnlySpan<byte>(null, 0));
            }
            fixed (byte* p = data)
            {
                return WriteAllBytes(parentDirPath, fileName, new ReadOnlySpan<byte>(p, length));
            }
        }

        /// <summary>Writes <paramref name="data"/> atomically to <paramref name="fileName"/> under <paramref name="parentInode"/>, using streaming chunks above 256 KB.</summary>
        /// <param name="parentInode">Parent directory inode identifier.</param>
        /// <param name="fileName">Leaf filename.</param>
        /// <param name="data">File payload bytes.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int WriteAllBytes(uint parentInode, string fileName, ReadOnlySpan<byte> data)
        {
            if (_session == null || !_session.IsConnected || fileName == null || fileName.Length == 0)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            if (data.Length > SingleVmoWriteLimit)
            {
                int openSt = OpenWriteStream(parentInode, fileName, out BasaltFsWriteStream stream);
                if (openSt != SipServiceProtocol.RpcOk)
                {
                    return openSt;
                }
                int wSt = stream.Write(data);
                if (wSt != SipServiceProtocol.RpcOk)
                {
                    stream.Dispose();
                    return wSt;
                }
                int cSt = stream.Commit(out _);
                stream.Dispose();
                return cSt;
            }

            ulong vmoBytes = data.Length == 0 ? 4096UL : (ulong)data.Length;
            if (ScopedTempVmo.CreateAndMap(vmoBytes, out ScopedTempVmo buf) != BasaltStatus.Ok)
            {
                return SipServiceProtocol.RpcErrNoSpace;
            }
            if (data.Length > 0)
            {
                _ = buf.Write(0UL, data);
            }
            if (buf.GrantReadOnly(out ulong roGrant) != BasaltStatus.Ok ||
                !_session.WritePath(fileName, out int utf8Len) ||
                !_session.SendHandle(roGrant))
            {
                if (roGrant != 0UL)
                {
                    _ = BasaltAbi.CapRevoke(roGrant, 1UL);
                }
                buf.Release();
                return SipServiceProtocol.RpcErrIo;
            }
            RpcReply reply = _session.Call(
                SipServiceProtocol.FsOpWriteFile,
                SipServiceProtocol.FsFlagRingPath,
                parentInode,
                (ulong)data.Length,
                0UL,
                0UL,
                SipServiceProtocol.RingPathOffset,
                (ulong)utf8Len);
            buf.Release();
            return reply.Status;
        }

        /// <summary>Creates a subdirectory named <paramref name="name"/> under <paramref name="parentInode"/>.</summary>
        /// <param name="parentInode">Parent directory inode identifier.</param>
        /// <param name="name">Subdirectory leaf name.</param>
        /// <param name="createdInode">Receives the created directory inode on success.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int Mkdir(uint parentInode, string name, out uint createdInode)
        {
            createdInode = 0U;
            if (_session == null || !_session.IsConnected || !_session.WritePath(name, out int utf8Len))
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            RpcReply reply = _session.Call(
                SipServiceProtocol.FsOpMkdir,
                SipServiceProtocol.FsFlagRingPath,
                parentInode,
                0UL,
                0UL,
                0UL,
                SipServiceProtocol.RingPathOffset,
                (ulong)utf8Len);
            if (reply.IsOk)
            {
                createdInode = (uint)reply.Res0;
            }
            return reply.Status;
        }

        /// <summary>Lists variable-length UTF-8 directory entries of <paramref name="dirInode"/> into <paramref name="outputBuffer"/>.</summary>
        /// <param name="dirInode">Directory inode identifier (0 = session root).</param>
        /// <param name="cursor">Pagination cursor (0 for first page).</param>
        /// <param name="outputBuffer">Target byte buffer receiving raw packed `FsOpListDirUtf8` records.</param>
        /// <param name="entryCount">Receives number of entries written.</param>
        /// <param name="nextCursor">Receives next pagination cursor (0 when complete).</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int ListDirRaw(
            uint dirInode,
            ulong cursor,
            Span<byte> outputBuffer,
            out uint entryCount,
            out ulong nextCursor)
        {
            entryCount = 0U;
            nextCursor = 0UL;
            if (_session == null || !_session.IsConnected || outputBuffer.Length < 64)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            if (ScopedTempVmo.CreateAndMap((ulong)outputBuffer.Length, out ScopedTempVmo buf) != BasaltStatus.Ok)
            {
                return SipServiceProtocol.RpcErrNoSpace;
            }
            if (buf.GrantReadWrite(out ulong rwGrant) != BasaltStatus.Ok || !_session.SendHandle(rwGrant))
            {
                if (rwGrant != 0UL)
                {
                    _ = BasaltAbi.CapRevoke(rwGrant, 1UL);
                }
                buf.Release();
                return SipServiceProtocol.RpcErrIo;
            }
            RpcReply reply = _session.Call(
                SipServiceProtocol.FsOpListDirUtf8,
                0U,
                dirInode,
                cursor,
                (ulong)outputBuffer.Length);
            if (reply.IsOk)
            {
                _ = buf.Read(0UL, outputBuffer);
                entryCount = (uint)reply.Res0;
                nextCursor = reply.Res1;
            }
            buf.Release();
            return reply.Status;
        }

        /// <summary>Lists variable-length UTF-8 directory entries of <paramref name="dirInode"/> into a managed byte array without requiring `System.Span`.</summary>
        /// <param name="dirInode">Directory inode identifier (0 = session root).</param>
        /// <param name="cursor">Pagination cursor (0 for first page).</param>
        /// <param name="outputBuffer">Target byte array receiving raw packed `FsOpListDirUtf8` records.</param>
        /// <param name="entryCount">Receives number of entries written.</param>
        /// <param name="nextCursor">Receives next pagination cursor (0 when complete).</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int ListDirRaw(
            uint dirInode,
            ulong cursor,
            byte[] outputBuffer,
            out uint entryCount,
            out ulong nextCursor)
        {
            entryCount = 0U;
            nextCursor = 0UL;
            if (_session == null || !_session.IsConnected || outputBuffer == null || outputBuffer.Length < 64)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            if (ScopedTempVmo.CreateAndMap((ulong)outputBuffer.Length, out ScopedTempVmo buf) != BasaltStatus.Ok)
            {
                return SipServiceProtocol.RpcErrNoSpace;
            }
            if (buf.GrantReadWrite(out ulong rwGrant) != BasaltStatus.Ok || !_session.SendHandle(rwGrant))
            {
                if (rwGrant != 0UL)
                {
                    _ = BasaltAbi.CapRevoke(rwGrant, 1UL);
                }
                buf.Release();
                return SipServiceProtocol.RpcErrIo;
            }
            RpcReply reply = _session.Call(
                SipServiceProtocol.FsOpListDirUtf8,
                0U,
                dirInode,
                cursor,
                (ulong)outputBuffer.Length);
            if (reply.IsOk)
            {
                ulong baseAddr = buf.MappedAddress;
                for (int i = 0; i < outputBuffer.Length; i++)
                {
                    outputBuffer[i] = BasaltAbi.ReadU8(baseAddr + (ulong)i);
                }
                entryCount = (uint)reply.Res0;
                nextCursor = reply.Res1;
            }
            buf.Release();
            return reply.Status;
        }

        /// <summary>Decodes one variable-length `FsOpListDirUtf8` record from <paramref name="buffer"/> at <paramref name="offset"/> and advances <paramref name="offset"/>.</summary>
        /// <param name="buffer">Packed `FsOpListDirUtf8` output buffer returned by <see cref="ListDirRaw(uint, ulong, Span{byte}, out uint, out ulong)"/>.</param>
        /// <param name="offset">In/out byte cursor inside <paramref name="buffer"/> (advanced by record length on success).</param>
        /// <param name="entry">Receives the decoded <see cref="BasaltDirEntry"/> on success.</param>
        /// <returns>True when a valid entry was decoded, or false at end-of-records or on malformed input.</returns>
        public static bool TryDecodeDirEntry(ReadOnlySpan<byte> buffer, ref int offset, out BasaltDirEntry entry)
        {
            entry = default;
            if (offset < 0 || offset > buffer.Length || (buffer.Length - offset) < BasaltDirEntry.WireHeaderBytes)
            {
                return false;
            }
            int off = offset;
            uint inode = ReadU32Le(buffer, off + 0x00);
            uint kind = ReadU32Le(buffer, off + 0x04);
            ulong byteLen = ReadU64Le(buffer, off + 0x08);
            ulong hash64 = ReadU64Le(buffer, off + 0x10);
            int recLen = ReadU16Le(buffer, off + 0x18);
            int nameLen = ReadU16Le(buffer, off + 0x1A);
            if (inode == 0U ||
                recLen < BasaltDirEntry.WireHeaderBytes ||
                (recLen & 7) != 0 ||
                recLen > (buffer.Length - off) ||
                nameLen <= 0 ||
                nameLen > (recLen - BasaltDirEntry.WireHeaderBytes))
            {
                return false;
            }
            entry = new BasaltDirEntry(inode, kind, byteLen, hash64, off + BasaltDirEntry.WireHeaderBytes, nameLen);
            offset = off + recLen;
            return true;
        }

        /// <summary>Decodes one variable-length `FsOpListDirUtf8` record from a managed byte array without requiring `System.Span`.</summary>
        /// <param name="buffer">Packed `FsOpListDirUtf8` output array.</param>
        /// <param name="validBytes">Number of valid leading bytes in <paramref name="buffer"/>.</param>
        /// <param name="offset">In/out byte cursor inside <paramref name="buffer"/> (advanced by record length on success).</param>
        /// <param name="entry">Receives the decoded <see cref="BasaltDirEntry"/> on success.</param>
        /// <returns>True when a valid entry was decoded, or false at end-of-records or on malformed input.</returns>
        public static unsafe bool TryDecodeDirEntry(byte[] buffer, int validBytes, ref int offset, out BasaltDirEntry entry)
        {
            entry = default;
            if (buffer == null || validBytes <= 0)
            {
                return false;
            }
            int bounded = validBytes > buffer.Length ? buffer.Length : validBytes;
            fixed (byte* p = buffer)
            {
                return TryDecodeDirEntry(new ReadOnlySpan<byte>(p, bounded), ref offset, out entry);
            }
        }

        /// <summary>Reads an unsigned 16-bit little-endian integer from <paramref name="src"/> at <paramref name="off"/>.</summary>
        /// <param name="src">Source byte span.</param>
        /// <param name="off">Zero-based byte offset.</param>
        /// <returns>Decoded unsigned 16-bit value.</returns>
        private static int ReadU16Le(ReadOnlySpan<byte> src, int off)
            => src[off] | (src[off + 1] << 8);

        /// <summary>Reads an unsigned 32-bit little-endian integer from <paramref name="src"/> at <paramref name="off"/>.</summary>
        /// <param name="src">Source byte span.</param>
        /// <param name="off">Zero-based byte offset.</param>
        /// <returns>Decoded unsigned 32-bit value.</returns>
        private static uint ReadU32Le(ReadOnlySpan<byte> src, int off)
            => (uint)src[off] |
               ((uint)src[off + 1] << 8) |
               ((uint)src[off + 2] << 16) |
               ((uint)src[off + 3] << 24);

        /// <summary>Reads an unsigned 64-bit little-endian integer from <paramref name="src"/> at <paramref name="off"/>.</summary>
        /// <param name="src">Source byte span.</param>
        /// <param name="off">Zero-based byte offset.</param>
        /// <returns>Decoded unsigned 64-bit value.</returns>
        private static ulong ReadU64Le(ReadOnlySpan<byte> src, int off)
            => (ulong)ReadU32Le(src, off) | ((ulong)ReadU32Le(src, off + 4) << 32);

        /// <summary>Deletes a regular file named <paramref name="fileName"/> inside <paramref name="parentInode"/>.</summary>
        /// <param name="parentInode">Parent directory inode identifier.</param>
        /// <param name="fileName">Leaf filename to unlink.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int RemoveFile(uint parentInode, string fileName)
        {
            if (_session == null || !_session.IsConnected || !_session.WritePath(fileName, out int utf8Len))
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            return _session.Call(
                SipServiceProtocol.FsOpUnlink,
                SipServiceProtocol.FsFlagRingPath,
                parentInode,
                0UL,
                0UL,
                0UL,
                SipServiceProtocol.RingPathOffset,
                (ulong)utf8Len).Status;
        }

        /// <summary>Deletes an empty directory named <paramref name="dirName"/> inside <paramref name="parentInode"/>.</summary>
        /// <param name="parentInode">Parent directory inode identifier.</param>
        /// <param name="dirName">Empty subdirectory leaf name.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int RemoveDirectory(uint parentInode, string dirName)
        {
            if (_session == null || !_session.IsConnected || !_session.WritePath(dirName, out int utf8Len))
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            return _session.Call(
                SipServiceProtocol.FsOpRmdir,
                SipServiceProtocol.FsFlagRingPath,
                parentInode,
                0UL,
                0UL,
                0UL,
                SipServiceProtocol.RingPathOffset,
                (ulong)utf8Len).Status;
        }

        /// <summary>Flushes any pending deferred-sync Copy-on-Write metadata atomically to disk.</summary>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public int Sync()
        {
            if (_session == null || !_session.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            return _session.Call(SipServiceProtocol.FsOpSyncVolume).Status;
        }

        /// <summary>Closes the underlying filesystem session if owned by this facade.</summary>
        public void Dispose()
        {
            if (_ownsSession && _session != null)
            {
                _session.Dispose();
            }
            _session = null;
        }
    }
}
