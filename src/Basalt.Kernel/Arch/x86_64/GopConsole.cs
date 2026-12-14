using Basalt.Kernel.Uefi;

namespace Basalt.Kernel.Arch.X86_64
{
    /// <summary>Captures the UEFI Graphics Output Protocol linear framebuffer for early boot status banners.</summary>
    internal static unsafe class GopConsole
    {
        /// <summary>Active virtual or physical base address of the UEFI linear framebuffer.</summary>
        internal static ulong FrameBufferBase;

        /// <summary>Immutable physical base address of the UEFI linear framebuffer captured prior to higher-half rebase.</summary>
        internal static ulong PhysicalBase;

        /// <summary>Total byte size of the UEFI linear framebuffer.</summary>
        internal static ulong FrameBufferSize;

        /// <summary>Visible horizontal resolution in pixels.</summary>
        internal static uint Width;

        /// <summary>Visible vertical resolution in pixels.</summary>
        internal static uint Height;

        /// <summary>Scanline stride in 32-bit pixels.</summary>
        internal static uint Stride;

        /// <summary>UEFI GOP pixel format enumeration value captured from EFI_GRAPHICS_OUTPUT_MODE_INFORMATION.</summary>
        internal static uint PixelFormat;

        /// <summary>Queries UEFI LocateProtocol for GOP and records framebuffer geometry before ExitBootServices.</summary>
        /// <param name="systemTable">Pointer to the UEFI system table.</param>
        /// <returns>True when a valid linear framebuffer was discovered.</returns>
        internal static bool Initialize(EfiSystemTable* systemTable)
        {
            EfiGuid guid = EfiGuids.GraphicsOutputProtocol;
            void* iface = null;
            ulong status = systemTable->BootServices->LocateProtocol(&guid, null, &iface);
            if (status != 0 || iface == null)
            {
                return false;
            }
            EfiGraphicsOutputProtocol* gop = (EfiGraphicsOutputProtocol*)iface;
            if (gop->Mode == null || gop->Mode->Info == null || gop->Mode->FrameBufferBase == 0)
            {
                return false;
            }
            FrameBufferBase = gop->Mode->FrameBufferBase;
            PhysicalBase = gop->Mode->FrameBufferBase;
            FrameBufferSize = gop->Mode->FrameBufferSize;
            Width = gop->Mode->Info->HorizontalResolution;
            Height = gop->Mode->Info->VerticalResolution;
            Stride = gop->Mode->Info->PixelsPerScanLine;
            PixelFormat = gop->Mode->Info->PixelFormat;
            return true;
        }

        /// <summary>Rebases the framebuffer pointer into the kernel higher-half direct physical map.</summary>
        /// <param name="higherHalfBase">Higher-half direct physical map base address.</param>
        internal static void RebaseToHigherHalf(ulong higherHalfBase)
        {
            if (FrameBufferBase != 0 && FrameBufferBase < higherHalfBase)
            {
                FrameBufferBase += higherHalfBase;
            }
        }

        /// <summary>Draws a solid horizontal status banner at the top of the linear framebuffer.</summary>
        /// <param name="bgraColor">32-bit BGRA pixel value.</param>
        /// <param name="heightRows">Number of pixel rows to fill from the top edge.</param>
        internal static void FillBanner(uint bgraColor, uint heightRows)
        {
            if (FrameBufferBase == 0 || Width == 0 || Height == 0 || Stride == 0)
            {
                return;
            }
            uint rows = heightRows < Height ? heightRows : Height;
            uint* fb = (uint*)FrameBufferBase;
            for (uint y = 0; y < rows; y++)
            {
                uint rowOffset = y * Stride;
                for (uint x = 0; x < Width; x++)
                {
                    fb[rowOffset + x] = bgraColor;
                }
            }
        }
    }
}
