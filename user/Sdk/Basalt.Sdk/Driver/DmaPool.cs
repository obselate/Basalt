using System;
using Basalt.Sdk.Abi;

namespace Basalt.Sdk.Driver
{
    /// <summary>Owns a physically backed DMA VMO mapped in Ring 3 and bound into a PCIe device's hardware IOMMU domain with guaranteed synchronous unbind on teardown.</summary>
    public sealed class DmaBuffer : IDisposable
    {
        /// <summary>Owning PCIe device capability handle used for synchronous IOMMU unbind.</summary>
        private ulong _deviceCap;

        /// <summary>Mapped Ring-3 VMO buffer wrapper.</summary>
        private VmoBuffer _vmo;

        /// <summary>Bound hardware IOMMU IOVA base address.</summary>
        private ulong _iova;

        /// <summary>True when disposing must release the mapped virtual address to <see cref="BasaltVaAllocator"/>.</summary>
        private bool _ownsVa;

        /// <summary>Initializes an IOMMU-bound DMA buffer.</summary>
        /// <param name="deviceCap">PCIe `DeviceCap` handle.</param>
        /// <param name="vmo">Mapped VMO buffer.</param>
        /// <param name="iova">Bound IOMMU IOVA.</param>
        /// <param name="ownsVa">True when virtual address was allocated by <see cref="BasaltVaAllocator"/>.</param>
        private DmaBuffer(ulong deviceCap, VmoBuffer vmo, ulong iova, bool ownsVa)
        {
            _deviceCap = deviceCap;
            _vmo = vmo;
            _iova = iova;
            _ownsVa = ownsVa;
        }

        /// <summary>Gets the underlying VMO capability handle, or 0 when disposed.</summary>
        public ulong Handle => _vmo != null ? _vmo.Handle : 0UL;

        /// <summary>Gets the mapped Ring-3 virtual base address, or 0 when disposed.</summary>
        public ulong VirtualAddress => _vmo != null ? _vmo.MappedAddress : 0UL;

        /// <summary>Gets the hardware IOMMU DMA address (IOVA), or 0 when disposed.</summary>
        public ulong Iova => _iova;

        /// <summary>Gets the byte length of this DMA arena.</summary>
        public ulong Length => _vmo != null ? _vmo.ByteLength : 0UL;

        /// <summary>Allocates a page-aligned DMA VMO, maps it read-write in Ring 3, and binds it into <paramref name="device"/> at <paramref name="iova"/>.</summary>
        /// <param name="device">Acquired PCIe device.</param>
        /// <param name="byteLength">Byte length (4 KB aligned, supports 2 MB superpage IOMMU mappings).</param>
        /// <param name="iova">Page-aligned target IOVA inside the device's IOMMU domain.</param>
        /// <param name="rights">IOMMU DMA access rights (typically `DmaRights.ReadWrite`).</param>
        /// <param name="buffer">Receives the bound <see cref="DmaBuffer"/> on success, or null.</param>
        /// <param name="virtualBase">Optional explicit virtual base (0 allocates automatically via <see cref="BasaltVaAllocator"/>).</param>
        /// <returns>Kernel status code (`BasaltStatus.Ok` on success).</returns>
        public static BasaltStatus AllocateAndBind(
            PcieDevice device,
            ulong byteLength,
            ulong iova,
            DmaRights rights,
            out DmaBuffer buffer,
            ulong virtualBase = 0UL)
        {
            buffer = null;
            if (device == null || device.Handle == 0UL || byteLength == 0UL || rights == DmaRights.None)
            {
                return BasaltStatus.InvalidArgument;
            }
            ulong alignedLen = BasaltVaAllocator.AlignUp(byteLength, 4096UL);
            ulong align = alignedLen >= 2097152UL ? 2097152UL : 65536UL;
            bool ownsVa = virtualBase == 0UL;
            ulong va = ownsVa ? BasaltVaAllocator.Allocate(alignedLen, align) : virtualBase;
            if (va == 0UL)
            {
                return BasaltStatus.OutOfMemory;
            }
            BasaltStatus vmoSt = VmoBuffer.CreateAndMap(alignedLen, va, MapProt.ReadWrite, out VmoBuffer vmo);
            if (vmoSt != BasaltStatus.Ok)
            {
                if (ownsVa)
                {
                    BasaltVaAllocator.Release(va, alignedLen);
                }
                return vmoSt;
            }
            BasaltAbi.MemZero(vmo.MappedAddress, alignedLen);
            BasaltAbi.MemoryFence();

            BasaltStatus bindSt = BasaltAbi.IommuBindVmo(device.Handle, vmo.Handle, iova, rights);
            if (bindSt != BasaltStatus.Ok)
            {
                ulong mapVa = vmo.MappedAddress;
                vmo.Dispose();
                if (ownsVa)
                {
                    BasaltVaAllocator.Release(mapVa, alignedLen);
                }
                return bindSt;
            }

            buffer = new DmaBuffer(device.Handle, vmo, iova, ownsVa);
            return BasaltStatus.Ok;
        }

        /// <summary>Copies bytes from <paramref name="source"/> into this DMA buffer at <paramref name="offset"/> and issues a memory fence.</summary>
        /// <param name="offset">Byte offset inside this DMA buffer.</param>
        /// <param name="source">Source byte span.</param>
        public void WriteBytes(ulong offset, ReadOnlySpan<byte> source)
        {
            if (_vmo != null)
            {
                _ = _vmo.Write(offset, source);
                BasaltAbi.MemoryFence();
            }
        }

        /// <summary>Issues a memory fence and copies bytes from this DMA buffer at <paramref name="offset"/> into <paramref name="destination"/>.</summary>
        /// <param name="offset">Byte offset inside this DMA buffer.</param>
        /// <param name="destination">Destination mutable byte span.</param>
        public void ReadBytes(ulong offset, Span<byte> destination)
        {
            if (_vmo != null)
            {
                BasaltAbi.MemoryFence();
                _ = _vmo.Read(offset, destination);
            }
        }

        /// <summary>Synchronously unbinds the IOVA from the hardware IOMMU, unmaps the VMO, and closes its handle.</summary>
        public void Dispose()
        {
            if (_vmo != null)
            {
                if (_deviceCap != 0UL && _iova != 0UL)
                {
                    _ = BasaltAbi.IommuBindVmo(_deviceCap, _vmo.Handle, _iova, DmaRights.None);
                }
                ulong mapVa = _vmo.MappedAddress;
                ulong len = _vmo.ByteLength;
                _vmo.Dispose();
                _vmo = null;
                if (_ownsVa && mapVa != 0UL)
                {
                    BasaltVaAllocator.Release(mapVa, len);
                }
            }
            _deviceCap = 0UL;
            _iova = 0UL;
            _ownsVa = false;
        }
    }

    /// <summary>Manages an IOVA-tracked pool of IOMMU-bound <see cref="DmaBuffer"/> arenas for one <see cref="PcieDevice"/> with automatic bulk teardown.</summary>
    public sealed class DmaPool : IDisposable
    {
        /// <summary>Default non-4GB-crossing IOVA arena starting address (256 MB mark).</summary>
        public const ulong DefaultIovaBase = 0x0000_0000_1000_0000UL;

        /// <summary>Maximum number of concurrent arenas tracked by one pool.</summary>
        private const int MaxBuffers = 16;

        /// <summary>Target PCIe device owning the IOMMU domain.</summary>
        private readonly PcieDevice _device;

        /// <summary>Tracked bound DMA buffers.</summary>
        private readonly DmaBuffer[] _buffers = new DmaBuffer[MaxBuffers];

        /// <summary>Active count of buffers stored in <see cref="_buffers"/>.</summary>
        private int _count;

        /// <summary>Next monotonic IOVA allocation cursor.</summary>
        private ulong _nextIova;

        /// <summary>Initializes a DMA arena pool bound to <paramref name="device"/>.</summary>
        /// <param name="device">Acquired PCIe device.</param>
        /// <param name="iovaBase">Starting IOVA base (default 256 MB, non-4GB-crossing).</param>
        public DmaPool(PcieDevice device, ulong iovaBase = DefaultIovaBase)
        {
            _device = device;
            _nextIova = iovaBase >= 4096UL ? BasaltVaAllocator.AlignUp(iovaBase, 4096UL) : DefaultIovaBase;
            _count = 0;
        }

        /// <summary>Gets the number of active DMA buffers managed by this pool.</summary>
        public int Count => _count;

        /// <summary>Allocates and binds a new DMA arena with automatic non-overlapping IOVA placement.</summary>
        /// <param name="byteLength">Requested DMA arena byte length.</param>
        /// <param name="rights">Hardware IOMMU DMA access rights.</param>
        /// <param name="buffer">Receives the bound <see cref="DmaBuffer"/> on success, or null.</param>
        /// <param name="iovaAlignment">Power-of-two IOVA alignment (default 1 MB, or 2 MB for superpage arenas).</param>
        /// <returns>Kernel status code (`BasaltStatus.Ok` on success).</returns>
        public BasaltStatus Allocate(
            ulong byteLength,
            DmaRights rights,
            out DmaBuffer buffer,
            ulong iovaAlignment = 1048576UL)
        {
            buffer = null;
            if (_device == null || _count >= MaxBuffers || byteLength == 0UL)
            {
                return BasaltStatus.OutOfMemory;
            }
            ulong alignedLen = BasaltVaAllocator.AlignUp(byteLength, 4096UL);
            ulong align = alignedLen >= 2097152UL && iovaAlignment < 2097152UL ? 2097152UL : iovaAlignment;
            ulong iova = BasaltVaAllocator.AlignUp(_nextIova, align);
            BasaltStatus st = DmaBuffer.AllocateAndBind(_device, alignedLen, iova, rights, out DmaBuffer created);
            if (st != BasaltStatus.Ok)
            {
                return st;
            }
            _nextIova = BasaltVaAllocator.AlignUp(iova + alignedLen, align);
            _buffers[_count++] = created;
            buffer = created;
            return BasaltStatus.Ok;
        }

        /// <summary>Synchronously unbinds and releases all DMA arenas managed by this pool.</summary>
        public void Dispose()
        {
            for (int i = _count - 1; i >= 0; i--)
            {
                if (_buffers[i] != null)
                {
                    _buffers[i].Dispose();
                    _buffers[i] = null;
                }
            }
            _count = 0;
        }
    }
}
