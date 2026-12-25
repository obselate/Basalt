using Basalt.Kernel.Audit;
using Basalt.Kernel.Uefi;

namespace Basalt.Kernel.Platform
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

        /// <summary>Queries UEFI ConsoleOutHandle then LocateProtocol for GOP and validates framebuffer geometry before ExitBootServices.</summary>
        /// <param name="systemTable">Pointer to the UEFI system table.</param>
        /// <returns>True when a valid linear 32-bit pixel framebuffer was discovered.</returns>
        internal static bool Initialize(EfiSystemTable* systemTable)
        {
            if (systemTable == null || systemTable->BootServices == null)
            {
                return false;
            }
            EfiGuid guid = EfiGuids.GraphicsOutputProtocol;
            void* iface = null;
            if (systemTable->ConsoleOutHandle != null &&
                systemTable->BootServices->HandleProtocol(systemTable->ConsoleOutHandle, &guid, &iface) == 0 &&
                TryAdoptGopInterface(iface))
            {
                return true;
            }
            iface = null;
            if (systemTable->BootServices->LocateProtocol(&guid, null, &iface) == 0 &&
                TryAdoptGopInterface(iface))
            {
                return true;
            }
            return false;
        }

        /// <summary>Validates a candidate UEFI GOP interface and adopts its linear framebuffer geometry when safe.</summary>
        /// <param name="iface">Raw protocol interface pointer returned by HandleProtocol or LocateProtocol.</param>
        /// <returns>True when the GOP mode exposes a bounded linear 32-bit framebuffer.</returns>
        private static bool TryAdoptGopInterface(void* iface)
        {
            if (iface == null)
            {
                return false;
            }
            EfiGraphicsOutputProtocol* gop = (EfiGraphicsOutputProtocol*)iface;
            if (gop->Mode == null || gop->Mode->Info == null || gop->Mode->FrameBufferBase == 0 || gop->Mode->FrameBufferSize == 0)
            {
                return false;
            }
            uint pixelFmt = gop->Mode->Info->PixelFormat;
            uint width = gop->Mode->Info->HorizontalResolution;
            uint height = gop->Mode->Info->VerticalResolution;
            uint stride = gop->Mode->Info->PixelsPerScanLine;
            if (pixelFmt >= 3u || width == 0u || height == 0u || stride < width || stride > (0xFFFF_FFFF_FFFF_FFFFUL / 4UL) / height)
            {
                return false;
            }
            ulong minBytes = (ulong)height * (ulong)stride * 4UL;
            if (minBytes == 0UL || minBytes > gop->Mode->FrameBufferSize)
            {
                return false;
            }
            FrameBufferBase = gop->Mode->FrameBufferBase;
            PhysicalBase = gop->Mode->FrameBufferBase;
            FrameBufferSize = gop->Mode->FrameBufferSize;
            Width = width;
            Height = height;
            Stride = stride;
            PixelFormat = pixelFmt;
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

        /// <summary>Converts a 32-bit BGRA color into the active UEFI GOP native pixel layout.</summary>
        /// <param name="bgraColor">32-bit BGRA pixel color.</param>
        /// <returns>32-bit pixel value formatted for the active GOP framebuffer.</returns>
        private static uint PackNativeColor(uint bgraColor)
        {
            if (PixelFormat == 0u)
            {
                return (bgraColor & 0xFF00FF00u)
                    | ((bgraColor & 0x00FF0000u) >> 16)
                    | ((bgraColor & 0x000000FFu) << 16);
            }
            return bgraColor;
        }

        /// <summary>Draws a solid horizontal status banner at the top of the linear framebuffer.</summary>
        /// <param name="bgraColor">32-bit BGRA pixel value.</param>
        /// <param name="heightRows">Number of pixel rows to fill from the top edge.</param>
        internal static void FillBanner(uint bgraColor, uint heightRows)
        {
            FillRect(0u, 0u, Width, heightRows, bgraColor);
        }

        /// <summary>Fills a clipped rectangle in the UEFI linear framebuffer.</summary>
        /// <param name="x">Left pixel coordinate.</param>
        /// <param name="y">Top pixel coordinate.</param>
        /// <param name="width">Rectangle width in pixels.</param>
        /// <param name="height">Rectangle height in pixels.</param>
        /// <param name="bgraColor">32-bit BGRA fill color.</param>
        internal static void FillRect(uint x, uint y, uint width, uint height, uint bgraColor)
        {
            if (FrameBufferBase == 0 || Width == 0 || Height == 0 || Stride == 0 || x >= Width || y >= Height || width == 0 || height == 0)
            {
                return;
            }
            uint maxW = Width - x;
            uint maxH = Height - y;
            uint w = width < maxW ? width : maxW;
            uint h = height < maxH ? height : maxH;
            uint nativeColor = PackNativeColor(bgraColor);
            uint* fb = (uint*)FrameBufferBase;
            for (uint row = 0; row < h; row++)
            {
                ulong rowOffset = (ulong)(y + row) * (ulong)Stride + x;
                for (uint col = 0; col < w; col++)
                {
                    fb[rowOffset + col] = nativeColor;
                }
            }
        }

        /// <summary>Draws one scaled 8x16 ASCII glyph at pixel coordinates (<paramref name="x"/>, <paramref name="y"/>).</summary>
        /// <param name="x">Left pixel coordinate.</param>
        /// <param name="y">Top pixel coordinate.</param>
        /// <param name="ascii">7-bit ASCII character byte.</param>
        /// <param name="fgBgra">Foreground 32-bit BGRA color.</param>
        /// <param name="bgBgra">Background 32-bit BGRA color.</param>
        /// <param name="scale">Integer pixel scaling factor (1 or 2).</param>
        internal static void DrawChar(uint x, uint y, byte ascii, uint fgBgra, uint bgBgra, uint scale)
        {
            if (FrameBufferBase == 0 || Width == 0 || Height == 0 || Stride == 0 || scale == 0 || x >= Width || y >= Height)
            {
                return;
            }
            uint fg = PackNativeColor(fgBgra);
            uint bg = PackNativeColor(bgBgra);
            ulong topHalf = GopFont8x16.GetGlyphHalf(ascii, lowerHalf: false);
            ulong botHalf = GopFont8x16.GetGlyphHalf(ascii, lowerHalf: true);
            uint* fb = (uint*)FrameBufferBase;

            for (uint row = 0; row < 16u; row++)
            {
                ulong half = row < 8u ? topHalf : botHalf;
                byte bits = (byte)((half >> (int)((row & 7u) * 8u)) & 0xFFUL);
                for (uint sy = 0; sy < scale; sy++)
                {
                    ulong py = (ulong)y + ((ulong)row * (ulong)scale) + (ulong)sy;
                    if (py >= (ulong)Height)
                    {
                        continue;
                    }
                    ulong rowOff = py * (ulong)Stride;
                    for (uint col = 0; col < 8u; col++)
                    {
                        uint color = (bits & (1u << (int)(7u - col))) != 0u ? fg : bg;
                        for (uint sx = 0; sx < scale; sx++)
                        {
                            ulong px = (ulong)x + ((ulong)col * (ulong)scale) + (ulong)sx;
                            if (px < (ulong)Width)
                            {
                                fb[rowOff + px] = color;
                            }
                        }
                    }
                }
            }
        }

        /// <summary>Draws an ASCII string and returns the updated horizontal pixel cursor.</summary>
        /// <param name="x">Starting left pixel coordinate.</param>
        /// <param name="y">Top pixel coordinate.</param>
        /// <param name="text">ASCII string to draw.</param>
        /// <param name="fgBgra">Foreground 32-bit BGRA color.</param>
        /// <param name="bgBgra">Background 32-bit BGRA color.</param>
        /// <param name="scale">Integer pixel scaling factor.</param>
        /// <returns>Updated horizontal pixel coordinate after the last glyph.</returns>
        internal static uint DrawText(uint x, uint y, string text, uint fgBgra, uint bgBgra, uint scale)
        {
            uint step = 8u * scale;
            fixed (char* ptr = text)
            {
                int len = text.Length;
                for (int i = 0; i < len; i++)
                {
                    DrawChar(x, y, (byte)ptr[i], fgBgra, bgBgra, scale);
                    x += step;
                }
            }
            return x;
        }

        /// <summary>Draws an unsigned 64-bit integer in uppercase hexadecimal with 0x prefix.</summary>
        /// <param name="x">Starting left pixel coordinate.</param>
        /// <param name="y">Top pixel coordinate.</param>
        /// <param name="value">Unsigned integer to format.</param>
        /// <param name="fgBgra">Foreground 32-bit BGRA color.</param>
        /// <param name="bgBgra">Background 32-bit BGRA color.</param>
        /// <param name="scale">Integer pixel scaling factor.</param>
        /// <returns>Updated horizontal pixel coordinate after the last hex digit.</returns>
        internal static uint DrawHex(uint x, uint y, ulong value, uint fgBgra, uint bgBgra, uint scale)
        {
            x = DrawText(x, y, "0X", fgBgra, bgBgra, scale);
            uint step = 8u * scale;
            for (int shift = 60; shift >= 0; shift -= 4)
            {
                uint nibble = (uint)((value >> shift) & 0xFUL);
                byte ch = nibble < 10u ? (byte)('0' + nibble) : (byte)('A' + (nibble - 10u));
                DrawChar(x, y, ch, fgBgra, bgBgra, scale);
                x += step;
            }
            return x;
        }

        /// <summary>Renders a high-contrast boot failure diagnostic card with an embedded Version-4 QR code near the top of the GOP framebuffer.</summary>
        /// <param name="stageLabel">Short uppercase stage failure label.</param>
        /// <param name="statusWord">Primary status or diagnostic code.</param>
        /// <param name="detailWord">Secondary subsystem diagnostic code.</param>
        internal static void RenderBootFailureSummary(string stageLabel, ulong statusWord, ulong detailWord)
        {
            if (FrameBufferBase == 0 || Width < 320u || Height < 120u || Stride < Width)
            {
                return;
            }
            if (Height >= 220u)
            {
                DiagnosticQrCard.RenderFatalCard(stageLabel, statusWord, detailWord);
                return;
            }
            uint scale = Width >= 1920u ? 2u : 1u;
            uint cardY = 40u;
            uint cardH = 44u * scale;
            const uint bg = 0x00450A0Au;
            const uint fg = 0x00FEE2E2u;
            FillRect(16u, cardY, Width > 32u ? (Width - 32u) : Width, cardH, bg);
            uint x = DrawText(28u, cardY + (12u * scale), "[FAIL] ", fg, bg, scale);
            x = DrawText(x, cardY + (12u * scale), stageLabel, fg, bg, scale);
            x = DrawText(x, cardY + (12u * scale), " ST=", fg, bg, scale);
            x = DrawHex(x, cardY + (12u * scale), statusWord, fg, bg, scale);
            x = DrawText(x, cardY + (12u * scale), " DET=", fg, bg, scale);
            DrawHex(x, cardY + (12u * scale), detailWord, fg, bg, scale);
        }
    }
}
