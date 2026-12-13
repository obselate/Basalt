using Basalt.Kernel.Uefi;

namespace Basalt.Kernel.Arch.X86_64
{
    internal static unsafe class GopConsole
    {
        internal static ulong FrameBufferBase;
        internal static ulong FrameBufferSize;
        internal static uint Width;
        internal static uint Height;
        internal static uint Stride;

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
            FrameBufferSize = gop->Mode->FrameBufferSize;
            Width = gop->Mode->Info->HorizontalResolution;
            Height = gop->Mode->Info->VerticalResolution;
            Stride = gop->Mode->Info->PixelsPerScanLine;
            return true;
        }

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
