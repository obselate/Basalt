using System;
using Basalt.Sdk.Abi;
using Basalt.Sip.Common;

namespace Basalt.Sdk
{
    /// <summary>Structured 4-word response returned by a synchronous <see cref="ServiceSession"/> RPC call.</summary>
    public readonly struct RpcReply
    {
        /// <summary>Signed RPC status code (0 indicates success).</summary>
        public readonly int Status;

        /// <summary>Primary 64-bit response word (Res0).</summary>
        public readonly ulong Res0;

        /// <summary>Secondary 64-bit response word (Res1).</summary>
        public readonly ulong Res1;

        /// <summary>Third 64-bit response word (Res2).</summary>
        public readonly ulong Res2;

        /// <summary>Fourth 64-bit response word (Res3).</summary>
        public readonly ulong Res3;

        /// <summary>Initializes a new RPC reply value.</summary>
        /// <param name="status">Signed RPC status code.</param>
        /// <param name="res0">Primary response word.</param>
        /// <param name="res1">Secondary response word.</param>
        /// <param name="res2">Third response word.</param>
        /// <param name="res3">Fourth response word.</param>
        public RpcReply(int status, ulong res0, ulong res1, ulong res2, ulong res3)
        {
            Status = status;
            Res0 = res0;
            Res1 = res1;
            Res2 = res2;
            Res3 = res3;
        }

        /// <summary>Gets a value indicating whether the RPC succeeded (<see cref="Status"/> == 0).</summary>
        public bool IsOk => Status == SipServiceProtocol.RpcOk;

        /// <summary>Gets a value indicating whether this reply is deferred and must not be written to the client ring yet.</summary>
        public bool IsDeferred => Status == SipServiceProtocol.RpcDeferred;

        /// <summary>Sentinel reply instructing <see cref="BasaltServiceHost"/> to defer sending a response until the handler invokes <see cref="BasaltServiceHost.TrySendReply"/>.</summary>
        public static RpcReply Deferred => new RpcReply(SipServiceProtocol.RpcDeferred, 0UL, 0UL, 0UL, 0UL);
    }

    /// <summary>Safe Ring-3 client wrapper around a 4 KB SPSC IPC channel session brokered through `SUP.DIR`.</summary>
    public sealed class ServiceSession : IDisposable
    {
        /// <summary>Client channel endpoint capability handle.</summary>
        private ulong _endpoint;

        /// <summary>Optional owned 4 KB session ring VMO wrapper.</summary>
        private VmoBuffer _ringVmo;

        /// <summary>Mapped 4 KB session ring virtual base address.</summary>
        private ulong _ringAddress;

        /// <summary>True when <see cref="Dispose"/> must close <see cref="_endpoint"/>.</summary>
        private bool _ownsEndpoint;

        /// <summary>Monotonic per-session request correlation identifier.</summary>
        private ulong _nextRequestId;

        /// <summary>True when disposing this session must return <see cref="_ringAddress"/> to <see cref="BasaltVaAllocator"/>.</summary>
        private bool _ownsRingVa;

        /// <summary>Initializes a new service session wrapper.</summary>
        /// <param name="endpoint">Client channel endpoint handle.</param>
        /// <param name="ringVmo">Owned 4 KB ring VMO buffer, or null when externally mapped.</param>
        /// <param name="ringAddress">Mapped 4 KB ring virtual base address.</param>
        /// <param name="ownsEndpoint">True when disposing this session closes <paramref name="endpoint"/>.</param>
        /// <param name="ownsRingVa">True when disposing this session returns <paramref name="ringAddress"/> to <see cref="BasaltVaAllocator"/>.</param>
        private ServiceSession(ulong endpoint, VmoBuffer ringVmo, ulong ringAddress, bool ownsEndpoint, bool ownsRingVa)
        {
            _endpoint = endpoint;
            _ringVmo = ringVmo;
            _ringAddress = ringAddress;
            _ownsEndpoint = ownsEndpoint;
            _ownsRingVa = ownsRingVa;
            _nextRequestId = 1UL;
        }

        /// <summary>Gets the active IPC channel endpoint handle, or 0 when closed.</summary>
        public ulong Endpoint => _endpoint;

        /// <summary>Gets the mapped 4 KB session ring virtual base address, or 0 when closed.</summary>
        public ulong RingAddress => _ringAddress;

        /// <summary>Gets a value indicating whether this session holds an open channel endpoint and mapped ring.</summary>
        public bool IsConnected => _endpoint != 0UL && _ringAddress != 0UL;

        /// <summary>Wraps an already connected and mapped 4 KB session channel (such as Supervisor's `SUP.DIR` bootstrap channel).</summary>
        /// <param name="endpoint">Channel endpoint handle.</param>
        /// <param name="ringAddress">Mapped 4 KB ring virtual base address.</param>
        /// <param name="ownsEndpoint">True when disposing should close <paramref name="endpoint"/>.</param>
        /// <returns>An attached <see cref="ServiceSession"/> instance.</returns>
        public static ServiceSession Attach(ulong endpoint, ulong ringAddress, bool ownsEndpoint)
        {
            return new ServiceSession(endpoint, ringVmo: null, ringAddress, ownsEndpoint, ownsRingVa: false);
        }

        /// <summary>Connects to a registered service <paramref name="serviceTag"/> via <paramref name="directory"/> using an automatically allocated 4 KB session ring window.</summary>
        /// <param name="directory">Connected `SUP.DIR` service session.</param>
        /// <param name="serviceTag">8-byte little-endian ASCII service tag (see <see cref="ServiceTags"/>).</param>
        /// <param name="session">Receives the connected <see cref="ServiceSession"/> on success, or null on error.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public static int Connect(ServiceSession directory, ulong serviceTag, out ServiceSession session)
        {
            session = null;
            ulong va = BasaltVaAllocator.Allocate(4096UL);
            if (va == 0UL)
            {
                return SipServiceProtocol.RpcErrNoSpace;
            }
            int st = ConnectInternal(directory, SipServiceProtocol.DirOpConnect, serviceTag, va, ownsVa: true, out session);
            if (st != SipServiceProtocol.RpcOk)
            {
                BasaltVaAllocator.Release(va, 4096UL);
            }
            return st;
        }

        /// <summary>Opens a read-only `FS.ROOT` session rooted at `/pkgs/&lt;id&gt;/` mapped at <paramref name="ringVirtualBase"/>, returning null on failure.</summary>
        /// <param name="directory">Connected `SUP.DIR` service session.</param>
        /// <param name="ringVirtualBase">4 KB-aligned virtual address for the session ring.</param>
        /// <returns>Connected package-root <see cref="ServiceSession"/>, or null on error.</returns>
        public static ServiceSession OpenPackageRootOrNull(ServiceSession directory, ulong ringVirtualBase)
        {
            return ConnectInternal(directory, SipServiceProtocol.DirOpOpenPkgRoot, 0UL, ringVirtualBase, ownsVa: false, out ServiceSession s) == SipServiceProtocol.RpcOk
                ? s
                : null;
        }

        /// <summary>Connects to <paramref name="serviceTag"/> via <paramref name="directory"/> mapped at <paramref name="ringVirtualBase"/>, returning null on failure.</summary>
        /// <param name="directory">Connected `SUP.DIR` service session.</param>
        /// <param name="serviceTag">8-byte little-endian ASCII service tag.</param>
        /// <param name="ringVirtualBase">4 KB-aligned virtual address for the session ring.</param>
        /// <returns>Connected <see cref="ServiceSession"/>, or null on error.</returns>
        public static ServiceSession ConnectOrNull(ServiceSession directory, ulong serviceTag, ulong ringVirtualBase)
        {
            return ConnectInternal(directory, SipServiceProtocol.DirOpConnect, serviceTag, ringVirtualBase, ownsVa: false, out ServiceSession s) == SipServiceProtocol.RpcOk
                ? s
                : null;
        }

        /// <summary>Opens a read-only subtree-locked `FS.ROOT` session rooted at the calling package's `/pkgs/&lt;id&gt;/` directory via `DirOpOpenPkgRoot`.</summary>
        /// <param name="directory">Connected `SUP.DIR` service session.</param>
        /// <param name="session">Receives the connected read-only package-root session on success, or null on error.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public static int OpenPackageRoot(ServiceSession directory, out ServiceSession session)
        {
            session = null;
            ulong va = BasaltVaAllocator.Allocate(4096UL);
            if (va == 0UL)
            {
                return SipServiceProtocol.RpcErrNoSpace;
            }
            int st = ConnectInternal(directory, SipServiceProtocol.DirOpOpenPkgRoot, 0UL, va, ownsVa: true, out session);
            if (st != SipServiceProtocol.RpcOk)
            {
                BasaltVaAllocator.Release(va, 4096UL);
            }
            return st;
        }

        /// <summary>Connects to a registered service <paramref name="serviceTag"/> via <paramref name="directory"/> using a newly allocated 4 KB session ring at <paramref name="ringVirtualBase"/>.</summary>
        /// <param name="directory">Connected `SUP.DIR` service session.</param>
        /// <param name="serviceTag">8-byte little-endian ASCII service tag (see <see cref="ServiceTags"/>).</param>
        /// <param name="ringVirtualBase">4 KB-aligned virtual address where the new session ring will be mapped.</param>
        /// <param name="session">Receives the connected <see cref="ServiceSession"/> on success, or null on error.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public static int Connect(ServiceSession directory, ulong serviceTag, ulong ringVirtualBase, out ServiceSession session)
        {
            return ConnectInternal(directory, SipServiceProtocol.DirOpConnect, serviceTag, ringVirtualBase, ownsVa: false, out session);
        }

        /// <summary>Shared brokered session establishment path for `DirOpConnect` and `DirOpOpenPkgRoot`.</summary>
        /// <param name="directory">Connected `SUP.DIR` session.</param>
        /// <param name="dirOp">Directory broker opcode (`DirOpConnect` or `DirOpOpenPkgRoot`).</param>
        /// <param name="arg0">Primary directory RPC argument (target service tag or 0).</param>
        /// <param name="ringVirtualBase">4 KB-aligned virtual base for mapping the new session ring.</param>
        /// <param name="ownsVa">True when disposing the session releases <paramref name="ringVirtualBase"/> back to <see cref="BasaltVaAllocator"/>.</param>
        /// <param name="session">Receives the established session on success.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        private static int ConnectInternal(
            ServiceSession directory,
            uint dirOp,
            ulong arg0,
            ulong ringVirtualBase,
            bool ownsVa,
            out ServiceSession session)
        {
            session = null;
            if (directory == null || !directory.IsConnected || ringVirtualBase == 0UL)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }

            if (BasaltAbi.VmoCreate(4096UL, out ulong rootRingVmo) != BasaltStatus.Ok)
            {
                return SipServiceProtocol.RpcErrNoSpace;
            }
            if (BasaltAbi.CapGrant(rootRingVmo, CapRights.Read | CapRights.Write | CapRights.Map | CapRights.Transfer, out ulong clientRingGrant) != BasaltStatus.Ok)
            {
                _ = BasaltAbi.CapRevoke(rootRingVmo, 1UL);
                return SipServiceProtocol.RpcErrDenied;
            }
            VmoBuffer ringVmo = VmoBuffer.FromHandle(clientRingGrant, 4096UL, ownsHandle: true);
            if (ringVmo.Map(ringVirtualBase, MapProt.ReadWrite) != BasaltStatus.Ok)
            {
                ringVmo.Dispose();
                _ = BasaltAbi.CapRevoke(rootRingVmo, 1UL);
                return SipServiceProtocol.RpcErrNoSpace;
            }
            SipServiceProtocol.InitSessionRing(ringVmo.MappedAddress, 1U);

            if (BasaltAbi.ChannelCreate(rootRingVmo, 16UL, out ulong clientEp, out ulong serverEp) != BasaltStatus.Ok)
            {
                ringVmo.Dispose();
                _ = BasaltAbi.CapRevoke(rootRingVmo, 1UL);
                return SipServiceProtocol.RpcErrNoSpace;
            }

            if (!directory.SendHandle(serverEp))
            {
                _ = BasaltAbi.CapRevoke(serverEp, 0UL);
                _ = BasaltAbi.CapRevoke(clientEp, 0UL);
                ringVmo.Dispose();
                _ = BasaltAbi.CapRevoke(rootRingVmo, 1UL);
                return SipServiceProtocol.RpcErrPeerClosed;
            }
            if (!directory.SendHandle(rootRingVmo))
            {
                _ = BasaltAbi.CapRevoke(clientEp, 0UL);
                ringVmo.Dispose();
                _ = BasaltAbi.CapRevoke(rootRingVmo, 1UL);
                return SipServiceProtocol.RpcErrPeerClosed;
            }

            RpcReply reply = directory.Call(dirOp, 0U, arg0);
            if (!reply.IsOk)
            {
                _ = BasaltAbi.CapRevoke(clientEp, 0UL);
                ringVmo.Dispose();
                return reply.Status;
            }

            session = new ServiceSession(clientEp, ringVmo, ringVmo.MappedAddress, ownsEndpoint: true, ownsRingVa: ownsVa);
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Allocates the next monotonic request correlation identifier for this session.</summary>
        /// <returns>Monotonic 64-bit request identifier.</returns>
        public ulong AllocateRequestId()
        {
            ulong id = _nextRequestId;
            _nextRequestId++;
            return id;
        }

        /// <summary>Executes a synchronous blocking RPC call and returns its 4-word <see cref="RpcReply"/>.</summary>
        /// <param name="opCode">Service RPC opcode.</param>
        /// <param name="flags">Optional request flags bitmask.</param>
        /// <param name="arg0">First 64-bit request argument.</param>
        /// <param name="arg1">Second 64-bit request argument.</param>
        /// <param name="arg2">Third 64-bit request argument.</param>
        /// <param name="arg3">Fourth 64-bit request argument.</param>
        /// <param name="name0">First 8-byte inline name chunk or ring path offset.</param>
        /// <param name="name1">Second 8-byte inline name chunk or ring path length.</param>
        /// <returns>Structured <see cref="RpcReply"/> containing status and response words.</returns>
        public RpcReply Call(
            uint opCode,
            uint flags = 0U,
            ulong arg0 = 0UL,
            ulong arg1 = 0UL,
            ulong arg2 = 0UL,
            ulong arg3 = 0UL,
            ulong name0 = 0UL,
            ulong name1 = 0UL)
        {
            if (!IsConnected)
            {
                return new RpcReply(SipServiceProtocol.RpcErrPeerClosed, 0UL, 0UL, 0UL, 0UL);
            }
            ulong reqId = AllocateRequestId();
            int st = SipServiceProtocol.CallSessionBlocking(
                _endpoint,
                _ringAddress,
                opCode,
                flags,
                reqId,
                arg0,
                arg1,
                arg2,
                arg3,
                name0,
                name1,
                out ulong r0,
                out ulong r1,
                out ulong r2,
                out ulong r3);
            return new RpcReply(st, r0, r1, r2, r3);
        }

        /// <summary>Linearly transfers one capability handle to the connected peer.</summary>
        /// <param name="handle">Capability handle to transfer linearly.</param>
        /// <returns>True when the handle transfer succeeded.</returns>
        public bool SendHandle(ulong handle)
        {
            if (_endpoint == 0UL || handle == 0UL)
            {
                return false;
            }
            return SipServiceProtocol.SendHandleBlocking(_endpoint, handle);
        }

        /// <summary>Blocks until a linearly transferred capability handle is received from the peer.</summary>
        /// <param name="handle">Receives the transferred capability handle.</param>
        /// <returns>True when a valid non-zero handle was received.</returns>
        public bool ReceiveHandle(out ulong handle)
        {
            handle = 0UL;
            if (_endpoint == 0UL)
            {
                return false;
            }
            return SipServiceProtocol.RecvHandleBlocking(_endpoint, out handle);
        }

        /// <summary>Stages a UTF-8 path or hostname into the upper ring path area at <see cref="SipServiceProtocol.RingPathOffset"/>.</summary>
        /// <param name="utf8Path">UTF-8 bytes to stage (1..1024 bytes).</param>
        /// <returns>True when staged cleanly.</returns>
        public bool WritePath(ReadOnlySpan<byte> utf8Path)
        {
            if (!IsConnected || utf8Path.Length <= 0 || (uint)utf8Path.Length > SipServiceProtocol.RingPathMaxBytes)
            {
                return false;
            }
            ulong dst = _ringAddress + SipServiceProtocol.RingPathOffset;
            for (int i = 0; i < utf8Path.Length; i++)
            {
                BasaltAbi.WriteU8(dst + (ulong)i, utf8Path[i]);
            }
            BasaltAbi.MemoryFence();
            return true;
        }

        /// <summary>UTF-8 encodes a string path or hostname into the upper ring path area at <see cref="SipServiceProtocol.RingPathOffset"/>.</summary>
        /// <param name="path">String path or hostname to encode (non-empty, no NUL, valid UTF-16).</param>
        /// <param name="utf8ByteLength">Receives the exact encoded UTF-8 byte length written.</param>
        /// <returns>True when encoded cleanly within <see cref="SipServiceProtocol.RingPathMaxBytes"/>.</returns>
        public bool WritePath(string path, out int utf8ByteLength)
        {
            utf8ByteLength = 0;
            if (!IsConnected || path == null || path.Length <= 0)
            {
                return false;
            }
            ulong dst = _ringAddress + SipServiceProtocol.RingPathOffset;
            return TryWriteUtf8String(dst, (int)SipServiceProtocol.RingPathMaxBytes, path, out utf8ByteLength);
        }

        /// <summary>UTF-8 encodes a string path or hostname into the upper ring path area at <see cref="SipServiceProtocol.RingPathOffset"/>.</summary>
        /// <param name="path">String path or hostname to encode (non-empty, no NUL, valid UTF-16).</param>
        /// <returns>True when encoded cleanly within <see cref="SipServiceProtocol.RingPathMaxBytes"/>.</returns>
        public bool WritePath(string path)
        {
            return WritePath(path, out _);
        }

        /// <summary>Encodes a UTF-16 string into strict UTF-8 bytes at <paramref name="dst"/>, rejecting NUL characters and unpaired surrogates.</summary>
        /// <param name="dst">Destination virtual address.</param>
        /// <param name="maxBytes">Maximum byte capacity available at <paramref name="dst"/>.</param>
        /// <param name="value">Source UTF-16 string.</param>
        /// <param name="bytesWritten">Receives the exact encoded UTF-8 byte count.</param>
        /// <returns>True when <paramref name="value"/> was non-empty, well-formed, and fit within <paramref name="maxBytes"/>.</returns>
        public static bool TryWriteUtf8String(ulong dst, int maxBytes, string value, out int bytesWritten)
        {
            bytesWritten = 0;
            if (dst == 0UL || maxBytes <= 0 || value == null || value.Length <= 0)
            {
                return false;
            }
            int pos = 0;
            for (int i = 0; i < value.Length; i++)
            {
                uint c = value[i];
                if (c == 0U)
                {
                    return false;
                }
                if (c < 0x80U)
                {
                    if (pos + 1 > maxBytes)
                    {
                        return false;
                    }
                    BasaltAbi.WriteU8(dst + (ulong)pos++, (byte)c);
                }
                else if (c < 0x800U)
                {
                    if (pos + 2 > maxBytes)
                    {
                        return false;
                    }
                    BasaltAbi.WriteU8(dst + (ulong)pos++, (byte)(0xC0U | (c >> 6)));
                    BasaltAbi.WriteU8(dst + (ulong)pos++, (byte)(0x80U | (c & 0x3FU)));
                }
                else if (c >= 0xD800U && c <= 0xDBFFU)
                {
                    if (i + 1 >= value.Length)
                    {
                        return false;
                    }
                    uint low = value[++i];
                    if (low < 0xDC00U || low > 0xDFFFU)
                    {
                        return false;
                    }
                    uint cp = 0x10000U + (((c - 0xD800U) << 10) | (low - 0xDC00U));
                    if (pos + 4 > maxBytes)
                    {
                        return false;
                    }
                    BasaltAbi.WriteU8(dst + (ulong)pos++, (byte)(0xF0U | (cp >> 18)));
                    BasaltAbi.WriteU8(dst + (ulong)pos++, (byte)(0x80U | ((cp >> 12) & 0x3FU)));
                    BasaltAbi.WriteU8(dst + (ulong)pos++, (byte)(0x80U | ((cp >> 6) & 0x3FU)));
                    BasaltAbi.WriteU8(dst + (ulong)pos++, (byte)(0x80U | (cp & 0x3FU)));
                }
                else if (c >= 0xDC00U && c <= 0xDFFFU)
                {
                    return false;
                }
                else
                {
                    if (pos + 3 > maxBytes)
                    {
                        return false;
                    }
                    BasaltAbi.WriteU8(dst + (ulong)pos++, (byte)(0xE0U | (c >> 12)));
                    BasaltAbi.WriteU8(dst + (ulong)pos++, (byte)(0x80U | ((c >> 6) & 0x3FU)));
                    BasaltAbi.WriteU8(dst + (ulong)pos++, (byte)(0x80U | (c & 0x3FU)));
                }
            }
            BasaltAbi.MemoryFence();
            bytesWritten = pos;
            return true;
        }

        /// <summary>Closes the owned channel endpoint and unmaps/revokes the owned 4 KB session ring VMO.</summary>
        public void Dispose()
        {
            if (_ownsEndpoint && _endpoint != 0UL)
            {
                _ = BasaltAbi.CapRevoke(_endpoint, 0UL);
            }
            _endpoint = 0UL;
            _ownsEndpoint = false;
            ulong vaToRelease = _ownsRingVa ? _ringAddress : 0UL;
            _ownsRingVa = false;
            if (_ringVmo != null)
            {
                _ringVmo.Dispose();
                _ringVmo = null;
            }
            _ringAddress = 0UL;
            if (vaToRelease != 0UL)
            {
                BasaltVaAllocator.Release(vaToRelease, 4096UL);
            }
        }
    }
}
