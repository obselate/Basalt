using System;
using Basalt.Sdk.Abi;
using Basalt.Sip.Common;

namespace Basalt.Sdk.Driver
{
    /// <summary>Geometry descriptor returned by <see cref="IBlockDeviceBackend.QueryGeometry"/>.</summary>
    public readonly struct BlockDeviceGeometry
    {
        /// <summary>Total addressable logical blocks on this device.</summary>
        public readonly ulong BlockCount;

        /// <summary>Logical block size in bytes (typically `512`).</summary>
        public readonly uint BlockSizeBytes;

        /// <summary>Maximum 4 KB pages permitted per registered client DMA buffer.</summary>
        public readonly uint MaxPagesPerBuffer;

        /// <summary>8-byte ASCII serial tag reported to callers.</summary>
        public readonly ulong SerialTag;

        /// <summary>Initializes a new block device geometry descriptor.</summary>
        /// <param name="blockCount">Total logical blocks.</param>
        /// <param name="blockSizeBytes">Block size in bytes.</param>
        /// <param name="maxPagesPerBuffer">Maximum 4 KB pages per registered buffer.</param>
        /// <param name="serialTag">8-byte ASCII serial identifier.</param>
        public BlockDeviceGeometry(ulong blockCount, uint blockSizeBytes, uint maxPagesPerBuffer, ulong serialTag)
        {
            BlockCount = blockCount;
            BlockSizeBytes = blockSizeBytes;
            MaxPagesPerBuffer = maxPagesPerBuffer;
            SerialTag = serialTag;
        }
    }

    /// <summary>Backend interface implemented by Ring-3 `KindDriver` block device drivers hosted via <see cref="BlockDriverHost"/>.</summary>
    public interface IBlockDeviceBackend
    {
        /// <summary>Returns the device's block geometry and serial tag.</summary>
        /// <returns>Current <see cref="BlockDeviceGeometry"/>.</returns>
        BlockDeviceGeometry QueryGeometry();

        /// <summary>Reads <paramref name="blockCount"/> blocks starting at <paramref name="startLba"/> into <paramref name="destination"/>.</summary>
        /// <param name="startLba">Starting logical block address.</param>
        /// <param name="blockCount">Number of logical blocks to read.</param>
        /// <param name="destination">Mapped writable client DMA buffer span.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        int ReadBlocks(ulong startLba, uint blockCount, Span<byte> destination);

        /// <summary>Writes <paramref name="blockCount"/> blocks starting at <paramref name="startLba"/> from <paramref name="source"/>.</summary>
        /// <param name="startLba">Starting logical block address.</param>
        /// <param name="blockCount">Number of logical blocks to write.</param>
        /// <param name="source">Mapped readable client DMA buffer span.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        int WriteBlocks(ulong startLba, uint blockCount, ReadOnlySpan<byte> source);

        /// <summary>Flushes any volatile device write cache to stable media.</summary>
        /// <returns>Signed RPC status code (0 on success).</returns>
        int Flush();

        /// <summary>Optional periodic poll callback invoked on each service host loop iteration.</summary>
        /// <param name="host">Active <see cref="BasaltServiceHost"/>.</param>
        /// <returns>True when background work was performed.</returns>
        bool OnPoll(BasaltServiceHost host);
    }

    /// <summary>Standard <see cref="IServiceRequestHandler"/> adapter exposing an <see cref="IBlockDeviceBackend"/> over Basalt's zero-copy `BlkOp*` protocol.</summary>
    public sealed unsafe class BlockDriverHost : IServiceRequestHandler, IDisposable
    {
        /// <summary>Initial client slot capacity allocated dynamically as clients connect.</summary>
        private const int InitialClientSlots = 8;

        /// <summary>Configured maximum registered VMO buffer slots per client session.</summary>
        private readonly int _maxBuffersPerClient;

        /// <summary>Current dynamically scaled client slot capacity.</summary>
        private int _clientCapacity;

        /// <summary>Underlying block device implementation.</summary>
        private readonly IBlockDeviceBackend _backend;

        /// <summary>Registered client VMO capability handles.</summary>
        private ulong[] _bufVmo;

        /// <summary>Mapped Ring-3 virtual base addresses for registered client buffers.</summary>
        private ulong[] _bufAddr;

        /// <summary>Page counts for registered client buffers.</summary>
        private ulong[] _bufPages;

        /// <summary>DMA rights bitmasks for registered client buffers.</summary>
        private DmaRights[] _bufRights;

        /// <summary>Initializes a new block driver host around <paramref name="backend"/> with dynamically scaled client tables.</summary>
        /// <param name="backend">Block storage backend implementation.</param>
        /// <param name="maxBuffersPerClient">Maximum concurrent registered DMA buffers per client (default 16).</param>
        public BlockDriverHost(IBlockDeviceBackend backend, int maxBuffersPerClient = 16)
        {
            _backend = backend;
            _maxBuffersPerClient = maxBuffersPerClient < 1 ? 1 : maxBuffersPerClient;
            _clientCapacity = InitialClientSlots;
            int total = _clientCapacity * _maxBuffersPerClient;
            _bufVmo = new ulong[total];
            _bufAddr = new ulong[total];
            _bufPages = new ulong[total];
            _bufRights = new DmaRights[total];
        }

        /// <summary>Dispatches one incoming `BlkOp*` client RPC request.</summary>
        /// <param name="request">Decoded client RPC request.</param>
        /// <returns>Structured 4-word RPC reply.</returns>
        public RpcReply HandleRequest(ServiceRequest request)
        {
            if (_backend == null || request.ClientSlot < 0)
            {
                return new RpcReply(SipServiceProtocol.RpcErrInvalid, 0UL, 0UL, 0UL, 0UL);
            }
            EnsureClientSlot(request.ClientSlot);

            BlockDeviceGeometry geom = _backend.QueryGeometry();
            uint blockSize = geom.BlockSizeBytes == 0U ? 512U : geom.BlockSizeBytes;
            uint maxPages = geom.MaxPagesPerBuffer == 0U ? 64U : geom.MaxPagesPerBuffer;

            if (request.OpCode == SipServiceProtocol.BlkOpQueryGeometry)
            {
                return new RpcReply(SipServiceProtocol.RpcOk, geom.BlockCount, blockSize, maxPages, geom.SerialTag);
            }
            if (request.OpCode == SipServiceProtocol.BlkOpRegisterBuffer)
            {
                return HandleRegisterBuffer(in request, maxPages);
            }
            if (request.OpCode == SipServiceProtocol.BlkOpUnregisterBuffer)
            {
                return HandleUnregisterBuffer(in request);
            }
            if (request.OpCode == SipServiceProtocol.BlkOpReadBlocks || request.OpCode == SipServiceProtocol.BlkOpWriteBlocks)
            {
                return HandleBlockIo(in request, geom, blockSize, maxPages);
            }
            if (request.OpCode == SipServiceProtocol.BlkOpFlush)
            {
                int flushSt = _backend.Flush();
                return new RpcReply(flushSt, 0UL, 0UL, 0UL, 0UL);
            }
            return new RpcReply(SipServiceProtocol.RpcErrInvalid, 0UL, 0UL, 0UL, 0UL);
        }

        /// <summary>Forwards periodic poll callbacks to the underlying <see cref="IBlockDeviceBackend"/>.</summary>
        /// <param name="host">Active service host.</param>
        /// <returns>True when the backend performed work.</returns>
        public bool OnPoll(BasaltServiceHost host) => _backend != null && _backend.OnPoll(host);

        /// <summary>Unmaps and revokes all buffers registered by disconnected client <paramref name="clientSlot"/>.</summary>
        /// <param name="clientSlot">Zero-based disconnected client slot.</param>
        public void OnClientDisconnected(int clientSlot)
        {
            if (clientSlot < 0 || clientSlot >= _clientCapacity)
            {
                return;
            }
            int baseIdx = clientSlot * _maxBuffersPerClient;
            for (int b = 0; b < _maxBuffersPerClient; b++)
            {
                ReleaseBufferSlot(baseIdx + b);
            }
        }

        /// <summary>Releases every registered client buffer across all slots.</summary>
        public void Dispose()
        {
            for (int i = 0; i < _bufVmo.Length; i++)
            {
                ReleaseBufferSlot(i);
            }
        }

        /// <summary>Grows the flat per-client buffer tables on demand so <paramref name="clientSlot"/> is valid.</summary>
        /// <param name="clientSlot">Non-negative zero-based client slot index.</param>
        private void EnsureClientSlot(int clientSlot)
        {
            if (clientSlot < _clientCapacity)
            {
                return;
            }
            int nextCap = _clientCapacity;
            while (nextCap <= clientSlot)
            {
                nextCap *= 2;
            }
            int oldTotal = _bufVmo.Length;
            int nextTotal = nextCap * _maxBuffersPerClient;
            ulong[] nextVmo = new ulong[nextTotal];
            ulong[] nextAddr = new ulong[nextTotal];
            ulong[] nextPages = new ulong[nextTotal];
            DmaRights[] nextRights = new DmaRights[nextTotal];
            for (int i = 0; i < oldTotal; i++)
            {
                nextVmo[i] = _bufVmo[i];
                nextAddr[i] = _bufAddr[i];
                nextPages[i] = _bufPages[i];
                nextRights[i] = _bufRights[i];
            }
            _bufVmo = nextVmo;
            _bufAddr = nextAddr;
            _bufPages = nextPages;
            _bufRights = nextRights;
            _clientCapacity = nextCap;
        }

        /// <summary>Handles `BlkOpRegisterBuffer` by receiving and mapping the client's VMO grant.</summary>
        /// <param name="request">Decoded client request.</param>
        /// <param name="maxPages">Maximum permitted page count per buffer.</param>
        /// <returns>RPC reply containing buffer slot index and mapped address.</returns>
        private RpcReply HandleRegisterBuffer(in ServiceRequest request, uint maxPages)
        {
            if (!SipServiceProtocol.TryRecvHandleNonBlocking(request.ClientEndpoint, out ulong vmoHandle) || vmoHandle == 0UL)
            {
                return new RpcReply(SipServiceProtocol.RpcErrInvalid, 0UL, 0UL, 0UL, 0UL);
            }
            if (request.Arg0 == 0UL || request.Arg0 > (ulong)maxPages * 4096UL)
            {
                _ = BasaltAbi.CapRevoke(vmoHandle, 1UL);
                return new RpcReply(SipServiceProtocol.RpcErrInvalid, 0UL, 0UL, 0UL, 0UL);
            }
            ulong pageCount = (request.Arg0 + 4095UL) >> 12;
            DmaRights rights = request.Arg1 == 0UL ? DmaRights.ReadWrite : (DmaRights)(request.Arg1 & 3UL);
            if (pageCount == 0UL || pageCount > maxPages || rights == DmaRights.None)
            {
                _ = BasaltAbi.CapRevoke(vmoHandle, 1UL);
                return new RpcReply(SipServiceProtocol.RpcErrInvalid, 0UL, 0UL, 0UL, 0UL);
            }

            int baseIdx = request.ClientSlot * _maxBuffersPerClient;
            int freeIdx = -1;
            for (int b = 0; b < _maxBuffersPerClient; b++)
            {
                if (_bufVmo[baseIdx + b] == 0UL)
                {
                    freeIdx = b;
                    break;
                }
            }
            if (freeIdx < 0)
            {
                _ = BasaltAbi.CapRevoke(vmoHandle, 1UL);
                return new RpcReply(SipServiceProtocol.RpcErrNoSpace, 0UL, 0UL, 0UL, 0UL);
            }

            ulong mapBytes = pageCount * 4096UL;
            ulong va = BasaltVaAllocator.Allocate(mapBytes);
            MapProt prot = (rights & DmaRights.Write) != 0 ? MapProt.ReadWrite : MapProt.Read;
            if (va == 0UL || BasaltAbi.VmoMap(0UL, vmoHandle, va, 0UL, mapBytes, prot, out ulong mapped) != BasaltStatus.Ok)
            {
                if (va != 0UL)
                {
                    BasaltVaAllocator.Release(va, mapBytes);
                }
                _ = BasaltAbi.CapRevoke(vmoHandle, 1UL);
                return new RpcReply(SipServiceProtocol.RpcErrDenied, 0UL, 0UL, 0UL, 0UL);
            }

            int flat = baseIdx + freeIdx;
            _bufVmo[flat] = vmoHandle;
            _bufAddr[flat] = mapped;
            _bufPages[flat] = pageCount;
            _bufRights[flat] = rights;
            return new RpcReply(SipServiceProtocol.RpcOk, (ulong)freeIdx, mapped, 0UL, 0UL);
        }

        /// <summary>Handles `BlkOpUnregisterBuffer` by unmapping and closing the target client buffer.</summary>
        /// <param name="request">Decoded client request.</param>
        /// <returns>RPC reply status.</returns>
        private RpcReply HandleUnregisterBuffer(in ServiceRequest request)
        {
            if (request.Arg0 >= (ulong)_maxBuffersPerClient)
            {
                return new RpcReply(SipServiceProtocol.RpcErrInvalid, 0UL, 0UL, 0UL, 0UL);
            }
            int flat = (request.ClientSlot * _maxBuffersPerClient) + (int)request.Arg0;
            if (_bufVmo[flat] == 0UL)
            {
                return new RpcReply(SipServiceProtocol.RpcErrNotFound, 0UL, 0UL, 0UL, 0UL);
            }
            ReleaseBufferSlot(flat);
            return new RpcReply(SipServiceProtocol.RpcOk, 0UL, 0UL, 0UL, 0UL);
        }

        /// <summary>Handles `BlkOpReadBlocks` and `BlkOpWriteBlocks` with bounds and rights validation.</summary>
        /// <param name="request">Decoded client request.</param>
        /// <param name="geom">Device geometry.</param>
        /// <param name="blockSize">Logical block byte size.</param>
        /// <param name="maxPages">Maximum buffer pages.</param>
        /// <returns>RPC reply containing blocks transferred.</returns>
        private RpcReply HandleBlockIo(in ServiceRequest request, BlockDeviceGeometry geom, uint blockSize, uint maxPages)
        {
            ulong maxBlocks = ((ulong)maxPages * 4096UL) / blockSize;
            if (request.Arg0 >= (ulong)_maxBuffersPerClient ||
                request.Arg3 == 0UL ||
                request.Arg3 > maxBlocks ||
                request.Arg2 > geom.BlockCount ||
                request.Arg3 > (geom.BlockCount - request.Arg2))
            {
                return new RpcReply(SipServiceProtocol.RpcErrInvalid, 0UL, 0UL, 0UL, 0UL);
            }
            int flat = (request.ClientSlot * _maxBuffersPerClient) + (int)request.Arg0;
            if (_bufVmo[flat] == 0UL)
            {
                return new RpcReply(SipServiceProtocol.RpcErrNotFound, 0UL, 0UL, 0UL, 0UL);
            }
            ulong byteCount = request.Arg3 * blockSize;
            ulong pagesNeeded = (byteCount + 4095UL) >> 12;
            if (request.Arg1 > _bufPages[flat] || pagesNeeded > (_bufPages[flat] - request.Arg1))
            {
                return new RpcReply(SipServiceProtocol.RpcErrInvalid, 0UL, 0UL, 0UL, 0UL);
            }

            if (BasaltAbi.VmoProtect(0UL, _bufVmo[flat], _bufAddr[flat], 0UL, 4096UL, MapProt.ReadWrite) != BasaltStatus.Ok)
            {
                ReleaseBufferSlot(flat);
                return new RpcReply(SipServiceProtocol.RpcErrDenied, 0UL, 0UL, 0UL, 0UL);
            }
            byte* ptr = (byte*)(_bufAddr[flat] + (request.Arg1 * 4096UL));
            int ioSt;
            if (request.OpCode == SipServiceProtocol.BlkOpReadBlocks)
            {
                if ((_bufRights[flat] & DmaRights.Write) == 0)
                {
                    return new RpcReply(SipServiceProtocol.RpcErrDenied, 0UL, 0UL, 0UL, 0UL);
                }
                ioSt = _backend.ReadBlocks(request.Arg2, (uint)request.Arg3, new Span<byte>(ptr, (int)byteCount));
            }
            else
            {
                if ((_bufRights[flat] & DmaRights.Read) == 0)
                {
                    return new RpcReply(SipServiceProtocol.RpcErrDenied, 0UL, 0UL, 0UL, 0UL);
                }
                ioSt = _backend.WriteBlocks(request.Arg2, (uint)request.Arg3, new ReadOnlySpan<byte>(ptr, (int)byteCount));
            }

            return ioSt == SipServiceProtocol.RpcOk
                ? new RpcReply(SipServiceProtocol.RpcOk, request.Arg3, 0UL, 0UL, 0UL)
                : new RpcReply(ioSt, 0UL, 0UL, 0UL, 0UL);
        }

        /// <summary>Unmaps and revokes one flattened buffer slot.</summary>
        /// <param name="flatIndex">Flattened buffer index.</param>
        private void ReleaseBufferSlot(int flatIndex)
        {
            if (_bufVmo[flatIndex] != 0UL)
            {
                ulong mapBytes = _bufPages[flatIndex] * 4096UL;
                if (_bufAddr[flatIndex] != 0UL && mapBytes > 0UL)
                {
                    _ = BasaltAbi.VmoUnmap(0UL, _bufVmo[flatIndex], _bufAddr[flatIndex], 0UL, mapBytes);
                    BasaltVaAllocator.Release(_bufAddr[flatIndex], mapBytes);
                }
                _ = BasaltAbi.CapRevoke(_bufVmo[flatIndex], 1UL);
                _bufVmo[flatIndex] = 0UL;
                _bufAddr[flatIndex] = 0UL;
                _bufPages[flatIndex] = 0UL;
                _bufRights[flatIndex] = DmaRights.None;
            }
        }
    }
}
