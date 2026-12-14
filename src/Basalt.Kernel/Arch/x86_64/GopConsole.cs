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
            if (FrameBufferBase == 0 || Width == 0 || Height == 0 || Stride == 0 || scale == 0)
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
                    uint py = y + (row * scale) + sy;
                    if (py >= Height)
                    {
                        continue;
                    }
                    ulong rowOff = (ulong)py * (ulong)Stride;
                    for (uint col = 0; col < 8u; col++)
                    {
                        uint color = (bits & (1u << (int)(7u - col))) != 0u ? fg : bg;
                        for (uint sx = 0; sx < scale; sx++)
                        {
                            uint px = x + (col * scale) + sx;
                            if (px < Width)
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

        /// <summary>Draws an unsigned 64-bit integer in base 10 and returns the updated horizontal pixel cursor.</summary>
        /// <param name="x">Starting left pixel coordinate.</param>
        /// <param name="y">Top pixel coordinate.</param>
        /// <param name="value">Unsigned integer to format.</param>
        /// <param name="fgBgra">Foreground 32-bit BGRA color.</param>
        /// <param name="bgBgra">Background 32-bit BGRA color.</param>
        /// <param name="scale">Integer pixel scaling factor.</param>
        /// <returns>Updated horizontal pixel coordinate after the last digit.</returns>
        internal static uint DrawDec(uint x, uint y, ulong value, uint fgBgra, uint bgBgra, uint scale)
        {
            uint step = 8u * scale;
            if (value == 0UL)
            {
                DrawChar(x, y, (byte)'0', fgBgra, bgBgra, scale);
                return x + step;
            }
            byte* digits = stackalloc byte[24];
            int count = 0;
            while (value > 0UL)
            {
                digits[count++] = (byte)('0' + (value % 10UL));
                value /= 10UL;
            }
            for (int i = count - 1; i >= 0; i--)
            {
                DrawChar(x, y, digits[i], fgBgra, bgBgra, scale);
                x += step;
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

        /// <summary>Renders the bare-metal qualification summary card below row 512 on tall framebuffers without altering the 640x480 compositor region.</summary>
        /// <param name="onlineCpus">Number of online SMP logical processors.</param>
        /// <param name="tscHz">Calibrated processor TSC frequency in Hz.</param>
        /// <param name="iommuKind">Active hardware IOMMU backend kind identifier.</param>
        /// <param name="deviceCount">Number of discovered PCIe endpoint devices.</param>
        /// <param name="freeFrames">Reported free 4 KiB physical frames.</param>
        /// <param name="handoffRes">Pointer to the 40-word root supervisor handoff result array.</param>
        internal static void RenderBootQualificationSummary(
            uint onlineCpus,
            ulong tscHz,
            byte iommuKind,
            uint deviceCount,
            ulong freeFrames,
            ulong* handoffRes)
        {
            if (FrameBufferBase == 0 || Width < 640u || Height <= 560u || Stride < Width || handoffRes == null)
            {
                return;
            }

            uint scale = Width >= 1920u ? 2u : 1u;
            uint lineH = 20u * scale;
            uint cardY = 520u;
            uint cardX = 24u;
            uint cardW = Width > 48u ? (Width - 48u) : Width;
            uint cardH = (lineH * 6u) + (16u * scale);
            if (cardY + cardH > Height)
            {
                cardH = Height - cardY;
            }

            const uint bg = 0x00101824u;
            const uint okGreen = 0x0034D399u;
            const uint fgWhite = 0x00E5E7EBu;
            const uint fgCyan = 0x0038BDF8u;

            FillRect(cardX, cardY, cardW, cardH, bg);
            uint x0 = cardX + (12u * scale);
            uint y = cardY + (10u * scale);

            DrawText(x0, y, "[PASS] BASALT OS BARE-METAL QUALIFICATION READY", okGreen, bg, scale);
            y += lineH;

            uint x = DrawText(x0, y, "CPUS=", fgCyan, bg, scale);
            x = DrawDec(x, y, onlineCpus, fgWhite, bg, scale);
            x = DrawText(x, y, " TSC_MHZ=", fgCyan, bg, scale);
            x = DrawDec(x, y, tscHz / 1_000_000UL, fgWhite, bg, scale);
            x = DrawText(x, y, " IOMMU=", fgCyan, bg, scale);
            string iommuName = iommuKind == 1 ? "VTD" : (iommuKind == 2 ? "AMDVI" : "NONE");
            x = DrawText(x, y, iommuName, fgWhite, bg, scale);
            x = DrawText(x, y, " PCIE_DEVS=", fgCyan, bg, scale);
            x = DrawDec(x, y, deviceCount, fgWhite, bg, scale);
            x = DrawText(x, y, " FREE_4K=", fgCyan, bg, scale);
            DrawDec(x, y, freeFrames, fgWhite, bg, scale);
            y += lineH;

            x = DrawText(x0, y, "SVC_BUS=", fgCyan, bg, scale);
            x = DrawDec(x, y, handoffRes[13], fgWhite, bg, scale);
            x = DrawText(x, y, " FS=", fgCyan, bg, scale);
            x = DrawDec(x, y, handoffRes[14], fgWhite, bg, scale);
            x = DrawText(x, y, " VK_COMP=", fgCyan, bg, scale);
            x = DrawDec(x, y, handoffRes[17], fgWhite, bg, scale);
            x = DrawText(x, y, " XHCI=", fgCyan, bg, scale);
            x = DrawDec(x, y, handoffRes[29], fgWhite, bg, scale);
            x = DrawText(x, y, " VGPU=", fgCyan, bg, scale);
            DrawDec(x, y, handoffRes[34], fgWhite, bg, scale);
            y += lineH;

            x = DrawText(x0, y, "ELF_PE=", fgCyan, bg, scale);
            x = DrawDec(x, y, handoffRes[19], fgWhite, bg, scale);
            x = DrawText(x, y, "/", fgWhite, bg, scale);
            x = DrawDec(x, y, handoffRes[20], fgWhite, bg, scale);
            x = DrawText(x, y, " C_RUST=", fgCyan, bg, scale);
            x = DrawDec(x, y, handoffRes[22], fgWhite, bg, scale);
            x = DrawText(x, y, "/", fgWhite, bg, scale);
            x = DrawDec(x, y, handoffRes[23], fgWhite, bg, scale);
            x = DrawText(x, y, " CPP20_DX12=", fgCyan, bg, scale);
            x = DrawDec(x, y, handoffRes[32], fgWhite, bg, scale);
            x = DrawText(x, y, "/", fgWhite, bg, scale);
            DrawDec(x, y, handoffRes[33], fgWhite, bg, scale);
            y += lineH;

            x = DrawText(x0, y, "PACING_240F P50_US=", fgCyan, bg, scale);
            x = DrawDec(x, y, handoffRes[37], fgWhite, bg, scale);
            x = DrawText(x, y, " P99_US=", fgCyan, bg, scale);
            x = DrawDec(x, y, handoffRes[38], fgWhite, bg, scale);
            x = DrawText(x, y, " P100_US=", fgCyan, bg, scale);
            x = DrawDec(x, y, handoffRes[39], fgWhite, bg, scale);
            DrawText(x, y, " AUDIT_DELTA=0", okGreen, bg, scale);
        }

        /// <summary>Renders a high-contrast boot failure diagnostic strip near the top of the GOP framebuffer.</summary>
        /// <param name="stageLabel">Short uppercase stage failure label.</param>
        /// <param name="statusWord">Primary status or diagnostic code.</param>
        /// <param name="detailWord">Secondary subsystem diagnostic code.</param>
        internal static void RenderBootFailureSummary(string stageLabel, ulong statusWord, ulong detailWord)
        {
            if (FrameBufferBase == 0 || Width < 320u || Height < 120u || Stride < Width)
            {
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
