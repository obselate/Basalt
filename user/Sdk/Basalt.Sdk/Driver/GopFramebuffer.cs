using System;
using Basalt.Sdk.Abi;
using Basalt.Sip.Common;

namespace Basalt.Sdk.Driver
{
    /// <summary>Safe Ring-3 wrapper around a leased UEFI GOP linear framebuffer VMO acquired from `SUP.DIR`.</summary>
    public sealed class GopFramebuffer : IDisposable
    {
        /// <summary>2 MB superpage alignment threshold for linear framebuffer mappings.</summary>
        private const ulong LargeMappingAlignment = 2097152UL;

        /// <summary>Leased RW+Map+Transfer GOP framebuffer VMO handle.</summary>
        private ulong _vmoHandle;

        /// <summary>Mapped Ring-3 virtual base address, or 0 when unmapped.</summary>
        private ulong _mappedAddress;

        /// <summary>True when disposing must release <see cref="_mappedAddress"/> to <see cref="BasaltVaAllocator"/>.</summary>
        private bool _ownsVa;

        /// <summary>Initializes an acquired GOP framebuffer descriptor.</summary>
        /// <param name="vmoHandle">Leased GOP VMO handle.</param>
        /// <param name="physicalBase">Framebuffer physical base address.</param>
        /// <param name="byteLength">Page-rounded framebuffer byte length.</param>
        /// <param name="width">Visible width in pixels.</param>
        /// <param name="height">Visible height in pixels.</param>
        /// <param name="pixelsPerScanLine">Scanline stride in 32-bit pixels.</param>
        /// <param name="pixelFormat">UEFI GOP pixel format value.</param>
        private GopFramebuffer(
            ulong vmoHandle,
            ulong physicalBase,
            ulong byteLength,
            uint width,
            uint height,
            uint pixelsPerScanLine,
            uint pixelFormat)
        {
            _vmoHandle = vmoHandle;
            PhysicalBase = physicalBase;
            ByteLength = byteLength;
            Width = width;
            Height = height;
            PixelsPerScanLine = pixelsPerScanLine;
            PixelFormat = pixelFormat;
        }

        /// <summary>Gets the leased GOP framebuffer VMO handle, or 0 when disposed.</summary>
        public ulong Handle => _vmoHandle;

        /// <summary>Gets the physical base address of the UEFI GOP linear framebuffer.</summary>
        public ulong PhysicalBase { get; }

        /// <summary>Gets the page-rounded byte length of the GOP framebuffer VMO.</summary>
        public ulong ByteLength { get; }

        /// <summary>Gets the visible horizontal resolution in pixels.</summary>
        public uint Width { get; }

        /// <summary>Gets the visible vertical resolution in pixels.</summary>
        public uint Height { get; }

        /// <summary>Gets the scanline stride in 32-bit pixels.</summary>
        public uint PixelsPerScanLine { get; }

        /// <summary>Gets the UEFI GOP pixel format identifier (0=RGBX, 1=BGRX).</summary>
        public uint PixelFormat { get; }

        /// <summary>Gets the mapped Ring-3 virtual base address, or 0 when unmapped.</summary>
        public ulong MappedAddress => _mappedAddress;

        /// <summary>Requests a `pci.display`-gated attenuated GOP framebuffer VMO lease from `SUP.DIR`.</summary>
        /// <param name="directory">Connected `SUP.DIR` session.</param>
        /// <param name="framebuffer">Receives the acquired <see cref="GopFramebuffer"/> on success, or null.</param>
        /// <returns>Signed RPC status code (0 on success).</returns>
        public static int TryAcquire(ServiceSession directory, out GopFramebuffer framebuffer)
        {
            framebuffer = null;
            if (directory == null || !directory.IsConnected)
            {
                return SipServiceProtocol.RpcErrInvalid;
            }
            RpcReply reply = directory.Call(SipServiceProtocol.DirOpAcquireGopFramebuffer, 0U, 0UL, 0UL, 0UL);
            if (!reply.IsOk)
            {
                return reply.Status;
            }
            if (!directory.ReceiveHandle(out ulong vmoHandle) || vmoHandle == 0UL)
            {
                return SipServiceProtocol.RpcErrIo;
            }
            if (reply.Res0 == 0UL)
            {
                _ = BasaltAbi.CapRevoke(vmoHandle, 1UL);
                return SipServiceProtocol.RpcErrNotFound;
            }
            uint width = (uint)(reply.Res2 & 0xFFFFFFFFUL);
            uint height = (uint)((reply.Res2 >> 32) & 0xFFFFFFFFUL);
            uint stride = (uint)(reply.Res3 & 0xFFFFFFFFUL);
            uint format = (uint)((reply.Res3 >> 32) & 0xFFFFFFFFUL);
            framebuffer = new GopFramebuffer(vmoHandle, reply.Res1, reply.Res0, width, height, stride, format);
            return SipServiceProtocol.RpcOk;
        }

        /// <summary>Maps the leased GOP framebuffer read-write into Ring 3.</summary>
        /// <param name="mappedAddress">Receives the mapped virtual base address.</param>
        /// <param name="virtualBase">Optional explicit 4 KB-aligned virtual base (0 allocates automatically).</param>
        /// <returns>Signed <see cref="BasaltStatus"/> code.</returns>
        public BasaltStatus Map(out ulong mappedAddress, ulong virtualBase = 0UL)
        {
            mappedAddress = 0UL;
            if (_vmoHandle == 0UL || ByteLength == 0UL)
            {
                return BasaltStatus.InvalidHandle;
            }
            if (_mappedAddress != 0UL)
            {
                mappedAddress = _mappedAddress;
                return BasaltStatus.Ok;
            }
            ulong align = ByteLength >= LargeMappingAlignment ? LargeMappingAlignment : BasaltVaAllocator.DefaultAlignment;
            bool ownsVa = virtualBase == 0UL;
            ulong va = ownsVa ? BasaltVaAllocator.Allocate(ByteLength, align) : virtualBase;
            if (va == 0UL)
            {
                return BasaltStatus.OutOfMemory;
            }
            BasaltStatus st = BasaltAbi.VmoMap(0UL, _vmoHandle, va, 0UL, ByteLength, MapProt.ReadWrite, out ulong mapped);
            if (st != BasaltStatus.Ok)
            {
                if (ownsVa)
                {
                    BasaltVaAllocator.Release(va, ByteLength);
                }
                return st;
            }
            _mappedAddress = mapped;
            _ownsVa = ownsVa;
            mappedAddress = mapped;
            return BasaltStatus.Ok;
        }

        /// <summary>Unmaps the framebuffer, releases its virtual address window if owned, and closes the derived VMO handle.</summary>
        public void Dispose()
        {
            if (_vmoHandle != 0UL)
            {
                if (_mappedAddress != 0UL)
                {
                    _ = BasaltAbi.VmoUnmap(0UL, _vmoHandle, _mappedAddress, 0UL, ByteLength);
                    if (_ownsVa)
                    {
                        BasaltVaAllocator.Release(_mappedAddress, ByteLength);
                    }
                    _mappedAddress = 0UL;
                }
                _ = BasaltAbi.CapRevoke(_vmoHandle, 1UL);
                _vmoHandle = 0UL;
            }
            _ownsVa = false;
        }
    }
}
