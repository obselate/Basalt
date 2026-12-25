using System;
using System.Runtime.CompilerServices;
using Basalt.Sdk.Abi;

namespace Basalt.Sdk.Driver
{
    /// <summary>Owns a physically backed DMA VMO mapped in Ring 3 and bound into a PCIe device's hardware IOMMU domain with guaranteed synchronous unbind on teardown.</summary>
    public sealed class DmaBuffer : IDisposable
    {
        /// <summary>Owning PCIe device wrapper providing the live `DeviceCap` handle.</summary>
        private PcieDevice _device;

        /// <summary>Mapped Ring-3 VMO buffer wrapper.</summary>
        private VmoBuffer _vmo;

        /// <summary>Bound hardware IOMMU IOVA base address.</summary>
        private ulong _iova;

        /// <summary>True when disposing must release the mapped virtual address to <see cref="BasaltVaAllocator"/>.</summary>
        private bool _ownsVa;

        /// <summary>Initializes an IOMMU-bound DMA buffer.</summary>
        /// <param name="device">Owning <see cref="PcieDevice"/>.</param>
        /// <param name="vmo">Mapped VMO buffer.</param>
        /// <param name="iova">Bound IOMMU IOVA.</param>
        /// <param name="ownsVa">True when virtual address was allocated by <see cref="BasaltVaAllocator"/>.</param>
        private DmaBuffer(PcieDevice device, VmoBuffer vmo, ulong iova, bool ownsVa)
        {
            _device = device;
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
            if (alignedLen == 0UL)
            {
                return BasaltStatus.InvalidArgument;
            }
            return AllocateAndBindCore(device, alignedLen, iova, rights, out buffer, virtualBase);
        }

        /// <summary>Allocates, maps, zeroes, and IOMMU-binds a validated page-aligned DMA buffer.</summary>
        /// <param name="device">Acquired PCIe device.</param>
        /// <param name="alignedLen">Page-aligned non-zero byte length.</param>
        /// <param name="iova">Page-aligned target IOVA inside the device's IOMMU domain.</param>
        /// <param name="rights">Non-zero IOMMU DMA access rights.</param>
        /// <param name="buffer">Receives the bound <see cref="DmaBuffer"/> on success, or null.</param>
        /// <param name="virtualBase">Optional explicit virtual base (0 allocates automatically via <see cref="BasaltVaAllocator"/>).</param>
        /// <returns>Kernel status code (`BasaltStatus.Ok` on success).</returns>
        [MethodImpl(MethodImplOptions.NoInlining)]
        private static BasaltStatus AllocateAndBindCore(
            PcieDevice device,
            ulong alignedLen,
            ulong iova,
            DmaRights rights,
            out DmaBuffer buffer,
            ulong virtualBase)
        {
            buffer = null;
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

            buffer = new DmaBuffer(device, vmo, iova, ownsVa);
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
                if (_device != null && _device.Handle != 0UL && _iova != 0UL)
                {
                    _ = BasaltAbi.IommuBindVmo(_device.Handle, _vmo.Handle, _iova, DmaRights.None);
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
            _device = null;
            _iova = 0UL;
            _ownsVa = false;
        }
    }

    /// <summary>Manages a thread-safe, dynamically growable, IOVA-recycling pool of owned <see cref="DmaBuffer"/> arenas and external VMO DMA bindings.</summary>
    public sealed unsafe class DmaPool : IDisposable
    {
        /// <summary>Default non-4GB-crossing IOVA arena starting address (256 MB mark).</summary>
        public const ulong DefaultIovaBase = 0x0000_0000_1000_0000UL;

        /// <summary>Exclusive upper IOVA limit enforced by the pool allocator (1 TB).</summary>
        public const ulong MaxIovaLimit = 0x0000_0100_0000_0000UL;

        /// <summary>Initial capacity of dynamically growable buffer, external-binding, and free-interval tables.</summary>
        private const int InitialCapacity = 16;

        /// <summary>Target PCIe device owning the IOMMU domain.</summary>
        private readonly PcieDevice _device;

        /// <summary>CAS spinlock word serializing concurrent IOVA and table mutations.</summary>
        private uint _lock;

        /// <summary>Starting IOVA base preserved for top-cursor clamping.</summary>
        private readonly ulong _iovaBase;

        /// <summary>Dynamically growable array of owned bound DMA buffers.</summary>
        private DmaBuffer[] _buffers = new DmaBuffer[InitialCapacity];

        /// <summary>Active count of buffers stored in <see cref="_buffers"/>.</summary>
        private int _count;

        /// <summary>Externally owned VMO handles bound into the device IOMMU.</summary>
        private ulong[] _extVmos = new ulong[InitialCapacity];

        /// <summary>IOVA bases matching <see cref="_extVmos"/>.</summary>
        private ulong[] _extIovas = new ulong[InitialCapacity];

        /// <summary>Page-aligned byte lengths matching <see cref="_extVmos"/>.</summary>
        private ulong[] _extLens = new ulong[InitialCapacity];

        /// <summary>Active count of externally bound VMO records.</summary>
        private int _extCount;

        /// <summary>Sorted starting addresses of recycled IOVA intervals.</summary>
        private ulong[] _freeIovaBases = new ulong[InitialCapacity];

        /// <summary>Byte lengths matching <see cref="_freeIovaBases"/>.</summary>
        private ulong[] _freeIovaSizes = new ulong[InitialCapacity];

        /// <summary>Active count of coalesced recycled IOVA intervals.</summary>
        private int _freeIovaCount;

        /// <summary>Next high-water IOVA allocation cursor.</summary>
        private ulong _nextIova;

        /// <summary>Initializes a DMA arena pool bound to <paramref name="device"/>.</summary>
        /// <param name="device">Acquired PCIe device.</param>
        /// <param name="iovaBase">Starting IOVA base (default 256 MB, non-4GB-crossing).</param>
        public DmaPool(PcieDevice device, ulong iovaBase = DefaultIovaBase)
        {
            _device = device;
            ulong start = iovaBase >= 4096UL && iovaBase < MaxIovaLimit
                ? BasaltVaAllocator.AlignUp(iovaBase, 4096UL)
                : DefaultIovaBase;
            _iovaBase = start != 0UL ? start : DefaultIovaBase;
            _nextIova = _iovaBase;
        }

        /// <summary>Gets the number of active owned DMA buffers managed by this pool.</summary>
        public int Count => _count;

        /// <summary>Gets the number of active external VMO DMA bindings tracked by this pool.</summary>
        public int ExternalCount => _extCount;

        /// <summary>Allocates and binds a new DMA arena with automatic recycled or high-water IOVA placement.</summary>
        /// <param name="byteLength">Requested DMA arena byte length.</param>
        /// <param name="rights">Hardware IOMMU DMA access rights.</param>
        /// <param name="buffer">Receives the bound <see cref="DmaBuffer"/> on success, or null.</param>
        /// <param name="iovaAlignment">Power-of-two IOVA alignment (&gt;= 4 KB, default 1 MB, raised to 2 MB for arenas &gt;= 2 MB).</param>
        /// <returns>Kernel status code (`BasaltStatus.Ok` on success).</returns>
        public BasaltStatus Allocate(
            ulong byteLength,
            DmaRights rights,
            out DmaBuffer buffer,
            ulong iovaAlignment = 1048576UL)
        {
            buffer = null;
            if (_device == null || _device.Handle == 0UL || byteLength == 0UL || rights == DmaRights.None)
            {
                return BasaltStatus.InvalidArgument;
            }
            if (!TryValidateAlignment(byteLength, iovaAlignment, out ulong alignedLen, out ulong align))
            {
                return BasaltStatus.InvalidArgument;
            }
            if (!TryAllocIova(alignedLen, align, out ulong iova))
            {
                return BasaltStatus.OutOfMemory;
            }
            BasaltStatus st = DmaBuffer.AllocateAndBind(_device, alignedLen, iova, rights, out DmaBuffer created);
            if (st != BasaltStatus.Ok)
            {
                FreeIova(iova, alignedLen);
                return st;
            }
            AcquireLock();
            if (_count >= _buffers.Length)
            {
                DmaBuffer[] next = new DmaBuffer[_buffers.Length * 2];
                for (int i = 0; i < _count; i++)
                {
                    next[i] = _buffers[i];
                }
                _buffers = next;
            }
            _buffers[_count++] = created;
            ReleaseLock();
            buffer = created;
            return BasaltStatus.Ok;
        }

        /// <summary>Unbinds and disposes a previously allocated <see cref="DmaBuffer"/> and recycles its IOVA range.</summary>
        /// <param name="buffer">Buffer owned by this pool.</param>
        /// <returns>True when the buffer was found, disposed, and recycled.</returns>
        public bool Free(DmaBuffer buffer)
        {
            if (buffer == null)
            {
                return false;
            }
            ulong iova = 0UL;
            ulong len = 0UL;
            bool found = false;
            AcquireLock();
            for (int i = 0; i < _count; i++)
            {
                if (ReferenceEquals(_buffers[i], buffer))
                {
                    iova = buffer.Iova;
                    len = buffer.Length;
                    _count--;
                    _buffers[i] = _buffers[_count];
                    _buffers[_count] = null;
                    found = true;
                    break;
                }
            }
            ReleaseLock();
            if (!found)
            {
                return false;
            }
            buffer.Dispose();
            if (iova != 0UL && len != 0UL)
            {
                FreeIova(iova, len);
            }
            return true;
        }

        /// <summary>Binds an externally owned VMO handle into the device IOMMU domain and tracks its IOVA for recycling.</summary>
        /// <param name="vmoHandle">Caller-owned VMO capability handle.</param>
        /// <param name="byteLength">Byte length of the VMO mapping.</param>
        /// <param name="rights">Hardware IOMMU DMA rights.</param>
        /// <param name="iova">Receives the assigned non-overlapping IOVA.</param>
        /// <param name="iovaAlignment">Power-of-two IOVA alignment (&gt;= 4 KB, default 64 KB).</param>
        /// <returns>Kernel status code (`BasaltStatus.Ok` on success).</returns>
        public BasaltStatus BindExternal(
            ulong vmoHandle,
            ulong byteLength,
            DmaRights rights,
            out ulong iova,
            ulong iovaAlignment = 65536UL)
        {
            iova = 0UL;
            if (_device == null || _device.Handle == 0UL || vmoHandle == 0UL || byteLength == 0UL || rights == DmaRights.None)
            {
                return BasaltStatus.InvalidArgument;
            }
            if (!TryValidateAlignment(byteLength, iovaAlignment, out ulong alignedLen, out ulong align))
            {
                return BasaltStatus.InvalidArgument;
            }
            return BindExternalCore(vmoHandle, alignedLen, align, rights, out iova);
        }

        /// <summary>Allocates an IOVA and binds a validated external VMO handle into the device IOMMU domain.</summary>
        /// <param name="vmoHandle">Caller-owned VMO capability handle.</param>
        /// <param name="alignedLen">Page-aligned byte length.</param>
        /// <param name="align">Effective power-of-two IOVA alignment.</param>
        /// <param name="rights">Non-zero hardware IOMMU DMA rights.</param>
        /// <param name="iova">Receives the assigned non-overlapping IOVA.</param>
        /// <returns>Kernel status code (`BasaltStatus.Ok` on success).</returns>
        [MethodImpl(MethodImplOptions.NoInlining)]
        private BasaltStatus BindExternalCore(
            ulong vmoHandle,
            ulong alignedLen,
            ulong align,
            DmaRights rights,
            out ulong iova)
        {
            iova = 0UL;
            if (!TryAllocIova(alignedLen, align, out ulong assigned))
            {
                return BasaltStatus.OutOfMemory;
            }
            BasaltStatus st = BasaltAbi.IommuBindVmo(_device.Handle, vmoHandle, assigned, rights);
            if (st != BasaltStatus.Ok)
            {
                FreeIova(assigned, alignedLen);
                return st;
            }
            AcquireLock();
            if (_extCount >= _extVmos.Length)
            {
                int nextCap = _extVmos.Length * 2;
                ulong[] nextVmos = new ulong[nextCap];
                ulong[] nextIovas = new ulong[nextCap];
                ulong[] nextLens = new ulong[nextCap];
                for (int i = 0; i < _extCount; i++)
                {
                    nextVmos[i] = _extVmos[i];
                    nextIovas[i] = _extIovas[i];
                    nextLens[i] = _extLens[i];
                }
                _extVmos = nextVmos;
                _extIovas = nextIovas;
                _extLens = nextLens;
            }
            _extVmos[_extCount] = vmoHandle;
            _extIovas[_extCount] = assigned;
            _extLens[_extCount] = alignedLen;
            _extCount++;
            ReleaseLock();
            iova = assigned;
            return BasaltStatus.Ok;
        }

        /// <summary>Unbinds a previously registered external VMO binding and recycles its IOVA range.</summary>
        /// <param name="vmoHandle">External VMO handle passed to <see cref="BindExternal"/>.</param>
        /// <param name="iova">Assigned IOVA returned by <see cref="BindExternal"/>.</param>
        /// <returns>True when the external binding was found, unbound, and recycled.</returns>
        public bool UnbindExternal(ulong vmoHandle, ulong iova)
        {
            if (_device == null && _extCount == 0)
            {
                return false;
            }
            ulong len = 0UL;
            bool found = false;
            AcquireLock();
            for (int i = 0; i < _extCount; i++)
            {
                if (_extVmos[i] == vmoHandle && _extIovas[i] == iova)
                {
                    len = _extLens[i];
                    _extCount--;
                    _extVmos[i] = _extVmos[_extCount];
                    _extIovas[i] = _extIovas[_extCount];
                    _extLens[i] = _extLens[_extCount];
                    _extVmos[_extCount] = 0UL;
                    _extIovas[_extCount] = 0UL;
                    _extLens[_extCount] = 0UL;
                    found = true;
                    break;
                }
            }
            ReleaseLock();
            if (!found)
            {
                return false;
            }
            if (_device != null && _device.Handle != 0UL)
            {
                _ = BasaltAbi.IommuBindVmo(_device.Handle, vmoHandle, iova, DmaRights.None);
            }
            FreeIova(iova, len);
            return true;
        }

        /// <summary>Synchronously unbinds all external VMO bindings and disposes all owned DMA arenas managed by this pool.</summary>
        public void Dispose()
        {
            if (_device == null && _count == 0 && _extCount == 0 && _freeIovaCount == 0)
            {
                return;
            }
            AcquireLock();
            ulong[] extVmos = _extVmos;
            ulong[] extIovas = _extIovas;
            int extCount = _extCount;
            DmaBuffer[] buffers = _buffers;
            int count = _count;
            _extVmos = new ulong[InitialCapacity];
            _extIovas = new ulong[InitialCapacity];
            _extLens = new ulong[InitialCapacity];
            _extCount = 0;
            _buffers = new DmaBuffer[InitialCapacity];
            _count = 0;
            _freeIovaCount = 0;
            _nextIova = _iovaBase;
            ReleaseLock();

            for (int i = extCount - 1; i >= 0; i--)
            {
                if (_device != null && _device.Handle != 0UL && extVmos[i] != 0UL && extIovas[i] != 0UL)
                {
                    _ = BasaltAbi.IommuBindVmo(_device.Handle, extVmos[i], extIovas[i], DmaRights.None);
                }
            }
            for (int i = count - 1; i >= 0; i--)
            {
                if (buffers[i] != null)
                {
                    buffers[i].Dispose();
                    buffers[i] = null;
                }
            }
        }

        /// <summary>Acquires the pool CAS spinlock.</summary>
        private void AcquireLock()
        {
            fixed (uint* lk = &_lock)
            {
                while (BasaltAbi.AtomicCmpXchgU32((ulong)lk, 0U, 1U) != 0U)
                {
                    BasaltAbi.SpinPause();
                }
            }
        }

        /// <summary>Releases the pool CAS spinlock with full memory ordering.</summary>
        private void ReleaseLock()
        {
            BasaltAbi.MemoryFence();
            _lock = 0U;
        }

        /// <summary>Validates byte length and power-of-two IOVA alignment with overflow checks.</summary>
        /// <param name="byteLength">Requested byte length.</param>
        /// <param name="iovaAlignment">Requested alignment boundary.</param>
        /// <param name="alignedLen">Receives page-rounded byte length.</param>
        /// <param name="effectiveAlign">Receives effective power-of-two alignment.</param>
        /// <returns>True when both values are valid and non-overflowing.</returns>
        private static bool TryValidateAlignment(ulong byteLength, ulong iovaAlignment, out ulong alignedLen, out ulong effectiveAlign)
        {
            alignedLen = 0UL;
            effectiveAlign = 0UL;
            if (iovaAlignment < 4096UL || (iovaAlignment & (iovaAlignment - 1UL)) != 0UL)
            {
                return false;
            }
            alignedLen = BasaltVaAllocator.AlignUp(byteLength, 4096UL);
            if (alignedLen == 0UL)
            {
                return false;
            }
            effectiveAlign = alignedLen >= 2097152UL && iovaAlignment < 2097152UL ? 2097152UL : iovaAlignment;
            return true;
        }

        /// <summary>Allocates a non-overlapping aligned IOVA range from the recycled free list or high-water cursor.</summary>
        /// <param name="alignedLen">Page-aligned byte length.</param>
        /// <param name="align">Power-of-two alignment boundary.</param>
        /// <param name="iova">Receives the assigned IOVA.</param>
        /// <returns>True when an IOVA range was assigned cleanly.</returns>
        private bool TryAllocIova(ulong alignedLen, ulong align, out ulong iova)
        {
            iova = 0UL;
            AcquireLock();
            for (int i = 0; i < _freeIovaCount; i++)
            {
                ulong baseIova = _freeIovaBases[i];
                ulong size = _freeIovaSizes[i];
                ulong end = baseIova + size;
                ulong aligned = BasaltVaAllocator.AlignUp(baseIova, align);
                if (aligned == 0UL || aligned >= end || (end - aligned) < alignedLen)
                {
                    continue;
                }
                ulong leading = aligned - baseIova;
                ulong trailing = end - (aligned + alignedLen);
                if (leading == 0UL && trailing == 0UL)
                {
                    RemoveFreeIovaAt(i);
                }
                else if (leading == 0UL)
                {
                    _freeIovaBases[i] = aligned + alignedLen;
                    _freeIovaSizes[i] = trailing;
                }
                else if (trailing == 0UL)
                {
                    _freeIovaSizes[i] = leading;
                }
                else
                {
                    _freeIovaSizes[i] = leading;
                    InsertFreeIovaAt(i + 1, aligned + alignedLen, trailing);
                }
                ReleaseLock();
                iova = aligned;
                return true;
            }

            ulong start = BasaltVaAllocator.AlignUp(_nextIova, align);
            if (start == 0UL || start < _iovaBase || start >= MaxIovaLimit || alignedLen > (MaxIovaLimit - start))
            {
                ReleaseLock();
                return false;
            }
            if (start > _nextIova)
            {
                FreeIovaLocked(_nextIova, start - _nextIova);
            }
            _nextIova = start + alignedLen;
            ReleaseLock();
            iova = start;
            return true;
        }

        /// <summary>Returns a freed IOVA range to the sorted coalescing free list and shrinks <see cref="_nextIova"/> when adjacent.</summary>
        /// <param name="baseIova">Starting IOVA of the freed interval.</param>
        /// <param name="size">Length in bytes of the freed interval.</param>
        private void FreeIova(ulong baseIova, ulong size)
        {
            AcquireLock();
            FreeIovaLocked(baseIova, size);
            ReleaseLock();
        }

        /// <summary>Returns a freed IOVA range to the sorted coalescing free list while holding <see cref="_lock"/>.</summary>
        /// <param name="baseIova">Starting IOVA of the freed interval.</param>
        /// <param name="size">Length in bytes of the freed interval.</param>
        private void FreeIovaLocked(ulong baseIova, ulong size)
        {
            if (baseIova < _iovaBase || size == 0UL || baseIova >= _nextIova)
            {
                return;
            }
            if (size > (_nextIova - baseIova))
            {
                size = _nextIova - baseIova;
            }
            ulong end = baseIova + size;
            int idx = 0;
            while (idx < _freeIovaCount && _freeIovaBases[idx] < baseIova)
            {
                idx++;
            }
            if (idx > 0 && baseIova < (_freeIovaBases[idx - 1] + _freeIovaSizes[idx - 1]))
            {
                return;
            }
            if (idx < _freeIovaCount && end > _freeIovaBases[idx])
            {
                return;
            }
            bool mergeLeft = idx > 0 && (_freeIovaBases[idx - 1] + _freeIovaSizes[idx - 1]) == baseIova;
            bool mergeRight = idx < _freeIovaCount && end == _freeIovaBases[idx];
            if (mergeLeft && mergeRight)
            {
                _freeIovaSizes[idx - 1] += size + _freeIovaSizes[idx];
                RemoveFreeIovaAt(idx);
                idx--;
            }
            else if (mergeLeft)
            {
                _freeIovaSizes[idx - 1] += size;
                idx--;
            }
            else if (mergeRight)
            {
                _freeIovaBases[idx] = baseIova;
                _freeIovaSizes[idx] += size;
            }
            else
            {
                InsertFreeIovaAt(idx, baseIova, size);
            }
            if (_freeIovaCount > 0 && idx == (_freeIovaCount - 1) && (_freeIovaBases[idx] + _freeIovaSizes[idx]) == _nextIova)
            {
                _nextIova = _freeIovaBases[idx];
                RemoveFreeIovaAt(idx);
            }
        }

        /// <summary>Inserts one recycled IOVA interval into the sorted arrays, growing capacity as needed.</summary>
        /// <param name="index">Insertion index.</param>
        /// <param name="baseIova">Interval starting address.</param>
        /// <param name="size">Interval length in bytes.</param>
        private void InsertFreeIovaAt(int index, ulong baseIova, ulong size)
        {
            if (_freeIovaCount >= _freeIovaBases.Length)
            {
                int nextCap = _freeIovaBases.Length * 2;
                ulong[] nextBases = new ulong[nextCap];
                ulong[] nextSizes = new ulong[nextCap];
                for (int i = 0; i < _freeIovaCount; i++)
                {
                    nextBases[i] = _freeIovaBases[i];
                    nextSizes[i] = _freeIovaSizes[i];
                }
                _freeIovaBases = nextBases;
                _freeIovaSizes = nextSizes;
            }
            for (int i = _freeIovaCount; i > index; i--)
            {
                _freeIovaBases[i] = _freeIovaBases[i - 1];
                _freeIovaSizes[i] = _freeIovaSizes[i - 1];
            }
            _freeIovaBases[index] = baseIova;
            _freeIovaSizes[index] = size;
            _freeIovaCount++;
        }

        /// <summary>Removes one recycled IOVA interval from the sorted arrays.</summary>
        /// <param name="index">Valid index in [0, _freeIovaCount - 1].</param>
        private void RemoveFreeIovaAt(int index)
        {
            _freeIovaCount--;
            for (int i = index; i < _freeIovaCount; i++)
            {
                _freeIovaBases[i] = _freeIovaBases[i + 1];
                _freeIovaSizes[i] = _freeIovaSizes[i + 1];
            }
            _freeIovaBases[_freeIovaCount] = 0UL;
            _freeIovaSizes[_freeIovaCount] = 0UL;
        }
    }
}
