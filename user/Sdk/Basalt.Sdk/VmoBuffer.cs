using System;
using Basalt.Sdk.Abi;

namespace Basalt.Sdk
{
    /// <summary>Safe Ring-3 wrapper managing a Basalt Virtual Memory Object handle, optional virtual mapping window, and deterministic cleanup.</summary>
    public sealed class VmoBuffer : IDisposable
    {
        /// <summary>Packed 64-bit VMO capability handle owned or borrowed by this buffer.</summary>
        private ulong _handle;

        /// <summary>Mapped Ring-3 virtual base address, or 0 when unmapped.</summary>
        private ulong _mappedAddress;

        /// <summary>Page-aligned byte length of the VMO.</summary>
        private ulong _byteLength;

        /// <summary>True when this instance owns <see cref="_handle"/> and must revoke it on disposal.</summary>
        private bool _ownsHandle;

        /// <summary>Initializes a new wrapper around an existing VMO handle.</summary>
        /// <param name="handle">Packed 64-bit VMO capability handle.</param>
        /// <param name="byteLength">Page-aligned byte length of the VMO.</param>
        /// <param name="ownsHandle">True when disposing this wrapper should close the handle.</param>
        private VmoBuffer(ulong handle, ulong byteLength, bool ownsHandle)
        {
            _handle = handle;
            _byteLength = byteLength;
            _ownsHandle = ownsHandle;
            _mappedAddress = 0UL;
        }

        /// <summary>Gets the packed 64-bit VMO capability handle, or 0 after disposal.</summary>
        public ulong Handle => _handle;

        /// <summary>Gets the currently mapped Ring-3 virtual base address, or 0 when unmapped.</summary>
        public ulong MappedAddress => _mappedAddress;

        /// <summary>Gets the page-aligned byte capacity of this VMO.</summary>
        public ulong ByteLength => _byteLength;

        /// <summary>Gets a value indicating whether the VMO is currently mapped into the calling task.</summary>
        public bool IsMapped => _mappedAddress != 0UL;

        /// <summary>Allocates a new zero-filled VMO rounded up to 4 KB pages.</summary>
        /// <param name="byteLength">Requested byte length (must be non-zero).</param>
        /// <param name="buffer">Receives the created <see cref="VmoBuffer"/> on success, or null on failure.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> returned by Call 0.</returns>
        public static BasaltStatus Create(ulong byteLength, out VmoBuffer buffer)
        {
            buffer = null;
            if (byteLength == 0UL)
            {
                return BasaltStatus.InvalidArgument;
            }
            ulong aligned = AlignUp4K(byteLength);
            BasaltStatus st = BasaltAbi.VmoCreate(aligned, out ulong handle);
            if (st != BasaltStatus.Ok)
            {
                return st;
            }
            buffer = new VmoBuffer(handle, aligned, ownsHandle: true);
            return BasaltStatus.Ok;
        }

        /// <summary>Allocates and immediately maps a new zero-filled VMO at <paramref name="virtualAddressHint"/>.</summary>
        /// <param name="byteLength">Requested byte length rounded up to 4 KB pages.</param>
        /// <param name="virtualAddressHint">4 KB-aligned target Ring-3 virtual base address.</param>
        /// <param name="prot">Initial W^X mapping protection flags.</param>
        /// <param name="buffer">Receives the created and mapped <see cref="VmoBuffer"/> on success, or null on failure.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> code.</returns>
        public static BasaltStatus CreateAndMap(ulong byteLength, ulong virtualAddressHint, MapProt prot, out VmoBuffer buffer)
        {
            BasaltStatus createSt = Create(byteLength, out VmoBuffer created);
            if (createSt != BasaltStatus.Ok)
            {
                buffer = null;
                return createSt;
            }
            BasaltStatus mapSt = created.Map(virtualAddressHint, prot);
            if (mapSt != BasaltStatus.Ok)
            {
                created.Dispose();
                buffer = null;
                return mapSt;
            }
            buffer = created;
            return BasaltStatus.Ok;
        }

        /// <summary>Wraps an externally received VMO capability handle.</summary>
        /// <param name="handle">Packed 64-bit VMO capability handle.</param>
        /// <param name="byteLength">Known byte length rounded up to 4 KB pages.</param>
        /// <param name="ownsHandle">True when <see cref="Dispose"/> should revoke <paramref name="handle"/>.</param>
        /// <returns>A new <see cref="VmoBuffer"/> wrapping <paramref name="handle"/>.</returns>
        public static VmoBuffer FromHandle(ulong handle, ulong byteLength, bool ownsHandle)
        {
            return new VmoBuffer(handle, AlignUp4K(byteLength), ownsHandle);
        }

        /// <summary>Maps the full VMO into the calling task at <paramref name="virtualAddressHint"/> with <paramref name="prot"/>.</summary>
        /// <param name="virtualAddressHint">4 KB-aligned target virtual address.</param>
        /// <param name="prot">W^X mapping protection mask.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> returned by Call 1.</returns>
        public BasaltStatus Map(ulong virtualAddressHint, MapProt prot)
        {
            if (_handle == 0UL || _byteLength == 0UL)
            {
                return BasaltStatus.InvalidHandle;
            }
            if (_mappedAddress != 0UL)
            {
                return BasaltStatus.InvalidArgument;
            }
            BasaltStatus st = BasaltAbi.VmoMap(0UL, _handle, virtualAddressHint, 0UL, _byteLength, prot, out ulong mapped);
            if (st == BasaltStatus.Ok)
            {
                _mappedAddress = mapped;
            }
            return st;
        }

        /// <summary>Updates W^X page protections in-place on the active mapping.</summary>
        /// <param name="prot">Replacement W^X protection flags.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> returned by Call 1.</returns>
        public BasaltStatus Protect(MapProt prot)
        {
            if (_handle == 0UL || _mappedAddress == 0UL)
            {
                return BasaltStatus.InvalidHandle;
            }
            return BasaltAbi.VmoProtect(0UL, _handle, _mappedAddress, 0UL, _byteLength, prot);
        }

        /// <summary>Unmaps the active virtual view while keeping the underlying VMO handle alive.</summary>
        /// <returns>Signed <see cref="BasaltStatus"/> code.</returns>
        public BasaltStatus Unmap()
        {
            if (_mappedAddress == 0UL || _handle == 0UL)
            {
                return BasaltStatus.Ok;
            }
            BasaltStatus st = BasaltAbi.VmoUnmap(0UL, _handle, _mappedAddress, 0UL, _byteLength);
            _mappedAddress = 0UL;
            return st;
        }

        /// <summary>Derives a monotonically attenuated grant handle with <paramref name="rights"/>.</summary>
        /// <param name="rights">Restricted capability rights bitmask.</param>
        /// <param name="derivedHandle">Receives the attenuated VMO handle on success.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> returned by Call 2.</returns>
        public BasaltStatus Grant(CapRights rights, out ulong derivedHandle)
        {
            derivedHandle = 0UL;
            if (_handle == 0UL)
            {
                return BasaltStatus.InvalidHandle;
            }
            return BasaltAbi.CapGrant(_handle, rights, out derivedHandle);
        }

        /// <summary>Derives a transferable read-only mappable grant handle for zero-copy IPC sharing.</summary>
        /// <param name="derivedHandle">Receives the read-only attenuated grant handle.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> code.</returns>
        public BasaltStatus GrantReadOnly(out ulong derivedHandle)
            => Grant(CapRights.Read | CapRights.Map | CapRights.Transfer, out derivedHandle);

        /// <summary>Derives a transferable read-write mappable grant handle for IPC output buffers.</summary>
        /// <param name="derivedHandle">Receives the read-write attenuated grant handle.</param>
        /// <returns>Signed <see cref="BasaltStatus"/> code.</returns>
        public BasaltStatus GrantReadWrite(out ulong derivedHandle)
            => Grant(CapRights.Read | CapRights.Write | CapRights.Map | CapRights.Transfer, out derivedHandle);

        /// <summary>Zero-fills the entire mapped VMO region and issues a memory fence.</summary>
        public void Clear()
        {
            if (_mappedAddress == 0UL || _byteLength == 0UL)
            {
                return;
            }
            BasaltAbi.MemZero(_mappedAddress, _byteLength);
            BasaltAbi.MemoryFence();
        }

        /// <summary>Copies bytes from <paramref name="source"/> into the mapped VMO starting at <paramref name="vmoOffset"/>.</summary>
        /// <param name="vmoOffset">Destination byte offset inside this VMO.</param>
        /// <param name="source">Source read-only byte span.</param>
        /// <returns>True when the write fit within the mapped VMO bounds.</returns>
        public unsafe bool Write(ulong vmoOffset, ReadOnlySpan<byte> source)
        {
            if (_mappedAddress == 0UL || vmoOffset > _byteLength || (ulong)source.Length > (_byteLength - vmoOffset))
            {
                return false;
            }
            if (source.Length > 0)
            {
                fixed (byte* pSrc = &source[0])
                {
                    BasaltAbi.MemCopy(_mappedAddress + vmoOffset, (ulong)pSrc, (ulong)source.Length);
                }
            }
            BasaltAbi.MemoryFence();
            return true;
        }

        /// <summary>Copies a slice from <paramref name="source"/> into the mapped VMO starting at <paramref name="vmoOffset"/>.</summary>
        /// <param name="vmoOffset">Destination byte offset inside this VMO.</param>
        /// <param name="source">Source byte array.</param>
        /// <param name="sourceOffset">Starting index inside <paramref name="source"/>.</param>
        /// <param name="count">Number of bytes to copy.</param>
        /// <returns>True when the write fit within both array and VMO bounds.</returns>
        public unsafe bool WriteBytes(ulong vmoOffset, byte[] source, int sourceOffset, int count)
        {
            if (_mappedAddress == 0UL || source == null || sourceOffset < 0 || count < 0 || (sourceOffset + count) > source.Length)
            {
                return false;
            }
            if (vmoOffset > _byteLength || (ulong)count > (_byteLength - vmoOffset))
            {
                return false;
            }
            if (count > 0)
            {
                fixed (byte* pSrc = source)
                {
                    BasaltAbi.MemCopy(_mappedAddress + vmoOffset, (ulong)(pSrc + sourceOffset), (ulong)count);
                }
            }
            BasaltAbi.MemoryFence();
            return true;
        }

        /// <summary>Copies bytes from the mapped VMO starting at <paramref name="vmoOffset"/> into <paramref name="destination"/>.</summary>
        /// <param name="vmoOffset">Source byte offset inside this VMO.</param>
        /// <param name="destination">Target mutable byte span.</param>
        /// <returns>True when the read fit within the mapped VMO bounds.</returns>
        public unsafe bool Read(ulong vmoOffset, Span<byte> destination)
        {
            if (_mappedAddress == 0UL || vmoOffset > _byteLength || (ulong)destination.Length > (_byteLength - vmoOffset))
            {
                return false;
            }
            if (destination.Length > 0)
            {
                fixed (byte* pDst = &destination[0])
                {
                    BasaltAbi.MemCopy((ulong)pDst, _mappedAddress + vmoOffset, (ulong)destination.Length);
                }
            }
            return true;
        }

        /// <summary>Copies bytes from the mapped VMO starting at <paramref name="vmoOffset"/> into a slice of <paramref name="destination"/>.</summary>
        /// <param name="vmoOffset">Source byte offset inside this VMO.</param>
        /// <param name="destination">Target byte array.</param>
        /// <param name="destOffset">Starting index inside <paramref name="destination"/>.</param>
        /// <param name="count">Number of bytes to copy.</param>
        /// <returns>True when the read fit within both array and VMO bounds.</returns>
        public unsafe bool ReadBytes(ulong vmoOffset, byte[] destination, int destOffset, int count)
        {
            if (_mappedAddress == 0UL || destination == null || destOffset < 0 || count < 0 || (destOffset + count) > destination.Length)
            {
                return false;
            }
            if (vmoOffset > _byteLength || (ulong)count > (_byteLength - vmoOffset))
            {
                return false;
            }
            if (count > 0)
            {
                fixed (byte* pDst = destination)
                {
                    BasaltAbi.MemCopy((ulong)(pDst + destOffset), _mappedAddress + vmoOffset, (ulong)count);
                }
            }
            return true;
        }

        /// <summary>Reads a 32-bit unsigned integer at <paramref name="vmoOffset"/>.</summary>
        /// <param name="vmoOffset">4-byte-aligned offset inside this VMO.</param>
        /// <returns>Loaded 32-bit value, or 0 if out of range.</returns>
        public uint ReadUInt32(ulong vmoOffset)
        {
            if (_mappedAddress == 0UL || vmoOffset > _byteLength || (_byteLength - vmoOffset) < 4UL)
            {
                return 0U;
            }
            return BasaltAbi.ReadU32(_mappedAddress + vmoOffset);
        }

        /// <summary>Writes a 32-bit unsigned integer at <paramref name="vmoOffset"/>.</summary>
        /// <param name="vmoOffset">4-byte-aligned offset inside this VMO.</param>
        /// <param name="value">Value to write.</param>
        public void WriteUInt32(ulong vmoOffset, uint value)
        {
            if (_mappedAddress != 0UL && vmoOffset <= _byteLength && (_byteLength - vmoOffset) >= 4UL)
            {
                BasaltAbi.WriteU32(_mappedAddress + vmoOffset, value);
            }
        }

        /// <summary>Reads a 64-bit unsigned integer at <paramref name="vmoOffset"/>.</summary>
        /// <param name="vmoOffset">8-byte-aligned offset inside this VMO.</param>
        /// <returns>Loaded 64-bit value, or 0 if out of range.</returns>
        public ulong ReadUInt64(ulong vmoOffset)
        {
            if (_mappedAddress == 0UL || vmoOffset > _byteLength || (_byteLength - vmoOffset) < 8UL)
            {
                return 0UL;
            }
            return BasaltAbi.ReadU64(_mappedAddress + vmoOffset);
        }

        /// <summary>Writes a 64-bit unsigned integer at <paramref name="vmoOffset"/>.</summary>
        /// <param name="vmoOffset">8-byte-aligned offset inside this VMO.</param>
        /// <param name="value">Value to write.</param>
        public void WriteUInt64(ulong vmoOffset, ulong value)
        {
            if (_mappedAddress != 0UL && vmoOffset <= _byteLength && (_byteLength - vmoOffset) >= 8UL)
            {
                BasaltAbi.WriteU64(_mappedAddress + vmoOffset, value);
            }
        }

        /// <summary>Unmaps any active virtual view and revokes the owned VMO capability handle.</summary>
        public void Dispose()
        {
            if (_mappedAddress != 0UL && _handle != 0UL)
            {
                _ = BasaltAbi.VmoUnmap(0UL, _handle, _mappedAddress, 0UL, _byteLength);
                _mappedAddress = 0UL;
            }
            if (_ownsHandle && _handle != 0UL)
            {
                _ = BasaltAbi.CapRevoke(_handle, 1UL);
            }
            _handle = 0UL;
            _byteLength = 0UL;
            _ownsHandle = false;
        }

        /// <summary>Rounds <paramref name="size"/> up to the nearest 4 KB page boundary.</summary>
        /// <param name="size">Raw byte size.</param>
        /// <returns>Page-aligned byte size (at least 4096).</returns>
        private static ulong AlignUp4K(ulong size)
        {
            if (size == 0UL)
            {
                return 4096UL;
            }
            return (size + 4095UL) & 0xFFFFFFFFFFFFF000UL;
        }
    }
}
