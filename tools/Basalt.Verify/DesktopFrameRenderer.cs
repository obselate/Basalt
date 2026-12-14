using System;

namespace Basalt.Verify
{
    /// <summary>Reference 640x480 B8G8R8A8 software desktop renderer verifying composited framebuffer FNV-1a digests against live Ring-3 GPUDRV.EXE and COMP.EXE output.</summary>
    internal static class DesktopFrameRenderer
    {
        /// <summary>Desktop width in pixels.</summary>
        private const int DesktopW = 640;

        /// <summary>Desktop height in pixels.</summary>
        private const int DesktopH = 480;

        /// <summary>Computes the expected 64-bit FNV-1a digest for the native two-window compositor scene.</summary>
        /// <returns>Exact 64-bit FNV-1a digest of the 640x480 B8G8R8A8 scanout framebuffer.</returns>
        internal static ulong ComputeTwoWindowCompositorHash()
        {
            uint[] winA = new uint[320 * 200];
            FillRect(winA, 320, 200, 0, 0, 320, 200, 0xFF1B2432u);
            ComputeXorTile(winA, 320, 200, 16, 16, 128, 128, 0x3Cu);
            RasterizeGradientTriangle(winA, 320, 200, 160, 24, 0xFFFF3B6Bu, 296, 176, 0xFF38BDF8u, 152, 176, 0xFF34D399u);

            uint[] winB = new uint[280 * 180];
            FillRect(winB, 280, 180, 0, 0, 280, 180, 0xFF111827u);
            FillRect(winB, 280, 180, 12, 12, 256, 28, 0xFF1F2937u);
            RasterizeGradientTriangle(winB, 280, 180, 140, 52, 0xFFF59E0Bu, 244, 160, 0xFF8B5CF6u, 36, 160, 0xFF06B6D4u);

            uint[] desktop = CreateDesktopBackdrop();
            ComposeWindow(desktop, winA, 32, 48, 320, 200);
            ComposeWindow(desktop, winB, 240, 140, 280, 180);
            return ComputeFnv1a64(desktop);
        }

        /// <summary>Computes the expected 64-bit FNV-1a digest for the concurrent Linux ELF64 and Win64 PE32+ two-window scene.</summary>
        /// <returns>Exact 64-bit FNV-1a digest of the 640x480 B8G8R8A8 scanout framebuffer.</returns>
        internal static ulong ComputeTwoGuestDesktopHash()
        {
            uint[] winLinux = new uint[260 * 180];
            FillRect(winLinux, 260, 180, 0, 0, 260, 180, 0xFF162032u);
            ComputeXorTile(winLinux, 260, 180, 12, 12, 112, 112, 0x5Au);
            RasterizeGradientTriangle(winLinux, 260, 180, 140, 20, 0xFF22D3EEu, 244, 160, 0xFF34D399u, 128, 160, 0xFF3B82F6u);

            uint[] winPe = new uint[280 * 184];
            FillRect(winPe, 280, 184, 0, 0, 280, 184, 0xFF181826u);
            FillRect(winPe, 280, 184, 14, 14, 252, 24, 0xFF27273Fu);
            RasterizeGradientTriangle(winPe, 280, 184, 140, 48, 0xFFF97316u, 248, 164, 0xFFA855F7u, 32, 164, 0xFFEC4899u);

            uint[] desktop = CreateDesktopBackdrop();
            ComposeWindow(desktop, winLinux, 36, 56, 260, 180);
            ComposeWindow(desktop, winPe, 256, 148, 280, 184);
            return ComputeFnv1a64(desktop);
        }

        /// <summary>Computes the expected 64-bit FNV-1a digest for the concurrent three-window C and Rust desktop scene.</summary>
        /// <returns>Exact 64-bit FNV-1a digest of the 640x480 B8G8R8A8 scanout framebuffer.</returns>
        internal static ulong ComputeThreeWindowDesktopHash()
        {
            uint[] winRust = new uint[200 * 160];
            FillRect(winRust, 200, 160, 0, 0, 200, 160, 0xFF122230u);
            ComputeXorTile(winRust, 200, 160, 10, 10, 88, 88, 0x33u);
            RasterizeGradientTriangle(winRust, 200, 160, 112, 18, 0xFF38BDF8u, 188, 144, 0xFF34D399u, 104, 144, 0xFF818CF8u);

            uint[] winCElf = new uint[204 * 164];
            FillRect(winCElf, 204, 164, 0, 0, 204, 164, 0xFF1E1B2Eu);
            ComputeXorTile(winCElf, 204, 164, 12, 12, 84, 84, 0x6Cu);
            RasterizeGradientTriangle(winCElf, 204, 164, 116, 20, 0xFFF59E0Bu, 190, 148, 0xFFEC4899u, 102, 148, 0xFFA855F7u);

            uint[] winCWin = new uint[208 * 168];
            FillRect(winCWin, 208, 168, 0, 0, 208, 168, 0xFF17242Au);
            FillRect(winCWin, 208, 168, 12, 12, 184, 22, 0xFF233B45u);
            RasterizeGradientTriangle(winCWin, 208, 168, 104, 44, 0xFF10B981u, 188, 152, 0xFF06B6D4u, 20, 152, 0xFFFACC15u);

            uint[] desktop = CreateDesktopBackdrop();
            ComposeWindow(desktop, winRust, 24, 48, 200, 160);
            ComposeWindow(desktop, winCElf, 216, 112, 204, 164);
            ComposeWindow(desktop, winCWin, 404, 180, 208, 168);
            return ComputeFnv1a64(desktop);
        }

        /// <summary>Computes the expected 64-bit FNV-1a digest for the concurrent C++20 dynamic ELF and Win64 DirectX 12 two-window desktop scene.</summary>
        /// <returns>Exact 64-bit FNV-1a digest of the 640x480 B8G8R8A8 scanout framebuffer.</returns>
        internal static ulong ComputeCppDx12DesktopHash()
        {
            uint[] winCpp = new uint[220 * 168];
            FillRect(winCpp, 220, 168, 0, 0, 220, 168, 0xFF142230u);
            ComputeXorTile(winCpp, 220, 168, 12, 12, 92, 92, 0x4Du);
            RasterizeGradientTriangle(winCpp, 220, 168, 118, 20, 0xFF38BDF8u, 204, 152, 0xFF34D399u, 108, 152, 0xFFA78BFAu);

            uint[] winDx12 = new uint[236 * 172];
            FillRect(winDx12, 236, 172, 0, 0, 236, 172, 0xFF1A182Cu);
            FillRect(winDx12, 236, 172, 12, 12, 212, 22, 0xFF2B3652u);
            RasterizeGradientTriangle(winDx12, 236, 172, 118, 46, 0xFFF59E0Bu, 212, 156, 0xFFEC4899u, 24, 156, 0xFF22D3EEu);

            uint[] desktop = CreateDesktopBackdrop();
            ComposeWindow(desktop, winCpp, 28, 52, 220, 168);
            ComposeWindow(desktop, winDx12, 268, 148, 236, 172);
            return ComputeFnv1a64(desktop);
        }

        /// <summary>Allocates and clears a 640x480 desktop buffer with the standard background and top status bar.</summary>
        /// <returns>Initialized 640x480 B8G8R8A8 desktop pixel buffer.</returns>
        private static uint[] CreateDesktopBackdrop()
        {
            uint[] desktop = new uint[DesktopW * DesktopH];
            FillRect(desktop, DesktopW, DesktopH, 0, 0, DesktopW, DesktopH, 0xFF141A24u);
            FillRect(desktop, DesktopW, DesktopH, 0, 0, DesktopW, 24, 0xFF1E293Bu);
            FillRect(desktop, DesktopW, DesktopH, 0, 23, DesktopW, 1, 0xFF38BDF8u);
            return desktop;
        }

        /// <summary>Draws window chrome and blits one client surface onto the desktop buffer.</summary>
        /// <param name="desktop">Destination 640x480 desktop buffer.</param>
        /// <param name="client">Source window client buffer.</param>
        /// <param name="x">Client left X coordinate.</param>
        /// <param name="y">Client top Y coordinate.</param>
        /// <param name="w">Client width in pixels.</param>
        /// <param name="h">Client height in pixels.</param>
        private static void ComposeWindow(uint[] desktop, uint[] client, int x, int y, int w, int h)
        {
            FillRect(desktop, DesktopW, DesktopH, x - 2, y - 20, w + 4, h + 22, 0xFF334155u);
            FillRect(desktop, DesktopW, DesktopH, x, y - 18, w, 18, 0xFF0F172Au);
            FillRect(desktop, DesktopW, DesktopH, x + 4, y - 13, 24, 8, 0xFF38BDF8u);
            BlitOpaque(client, w, h, desktop, DesktopW, DesktopH, x, y, w, h);
        }

        /// <summary>Fills a clipped axis-aligned rectangle inside a pixel buffer.</summary>
        /// <param name="buf">Destination B8G8R8A8 pixel buffer.</param>
        /// <param name="bufW">Buffer width in pixels.</param>
        /// <param name="bufH">Buffer height in pixels.</param>
        /// <param name="x">Left X coordinate.</param>
        /// <param name="y">Top Y coordinate.</param>
        /// <param name="w">Width in pixels.</param>
        /// <param name="h">Height in pixels.</param>
        /// <param name="color">32-bit B8G8R8A8 color value.</param>
        private static void FillRect(uint[] buf, int bufW, int bufH, int x, int y, int w, int h, uint color)
        {
            int endX = Math.Min(bufW, x + w);
            int endY = Math.Min(bufH, y + h);
            for (int py = Math.Max(0, y); py < endY; py++)
            {
                int row = py * bufW;
                for (int px = Math.Max(0, x); px < endX; px++)
                {
                    buf[row + px] = color;
                }
            }
        }

        /// <summary>Fills a deterministic compute-style XOR tile matching VulkanCommandProcessor.ComputeXorTile.</summary>
        /// <param name="buf">Destination B8G8R8A8 pixel buffer.</param>
        /// <param name="bufW">Buffer width in pixels.</param>
        /// <param name="bufH">Buffer height in pixels.</param>
        /// <param name="x">Left X coordinate.</param>
        /// <param name="y">Top Y coordinate.</param>
        /// <param name="w">Tile width in pixels.</param>
        /// <param name="h">Tile height in pixels.</param>
        /// <param name="seedMask">Pattern seed bias.</param>
        private static void ComputeXorTile(uint[] buf, int bufW, int bufH, int x, int y, int w, int h, uint seedMask)
        {
            int copyW = Math.Min(w, bufW - x);
            int copyH = Math.Min(h, bufH - y);
            for (int dy = 0; dy < copyH; dy++)
            {
                int row = ((y + dy) * bufW) + x;
                for (int dx = 0; dx < copyW; dx++)
                {
                    uint val = ((((uint)dx ^ (uint)dy) * 7u) + seedMask) & 0xFFu;
                    uint r = val & 0x7Fu;
                    uint g = (val * 3u) & 0x7Fu;
                    uint b = (val * 5u) & 0xFFu;
                    buf[row + dx] = 0xFF000000u | (r << 16) | (g << 8) | b;
                }
            }
        }

        /// <summary>Rasterizes an integer-barycentric gradient triangle matching VulkanCommandProcessor.RasterizeGradientTriangle.</summary>
        /// <param name="buf">Destination B8G8R8A8 pixel buffer.</param>
        /// <param name="bufW">Buffer width in pixels.</param>
        /// <param name="bufH">Buffer height in pixels.</param>
        /// <param name="x0">Vertex 0 X coordinate.</param>
        /// <param name="y0">Vertex 0 Y coordinate.</param>
        /// <param name="c0">Vertex 0 B8G8R8A8 color.</param>
        /// <param name="x1">Vertex 1 X coordinate.</param>
        /// <param name="y1">Vertex 1 Y coordinate.</param>
        /// <param name="c1">Vertex 1 B8G8R8A8 color.</param>
        /// <param name="x2">Vertex 2 X coordinate.</param>
        /// <param name="y2">Vertex 2 Y coordinate.</param>
        /// <param name="c2">Vertex 2 B8G8R8A8 color.</param>
        private static void RasterizeGradientTriangle(
            uint[] buf,
            int bufW,
            int bufH,
            int x0,
            int y0,
            uint c0,
            int x1,
            int y1,
            uint c1,
            int x2,
            int y2,
            uint c2)
        {
            long area = ((long)(x1 - x0) * (long)(y2 - y0)) - ((long)(y1 - y0) * (long)(x2 - x0));
            if (area == 0L)
            {
                return;
            }
            if (area < 0L)
            {
                (x1, x2) = (x2, x1);
                (y1, y2) = (y2, y1);
                (c1, c2) = (c2, c1);
                area = -area;
            }

            int minX = Math.Max(0, Math.Min(x0, Math.Min(x1, x2)));
            int maxX = Math.Min(bufW - 1, Math.Max(x0, Math.Max(x1, x2)));
            int minY = Math.Max(0, Math.Min(y0, Math.Min(y1, y2)));
            int maxY = Math.Min(bufH - 1, Math.Max(y0, Math.Max(y1, y2)));

            long b0 = c0 & 0xFFu;
            long g0 = (c0 >> 8) & 0xFFu;
            long r0 = (c0 >> 16) & 0xFFu;
            long b1 = c1 & 0xFFu;
            long g1 = (c1 >> 8) & 0xFFu;
            long r1 = (c1 >> 16) & 0xFFu;
            long b2 = c2 & 0xFFu;
            long g2 = (c2 >> 8) & 0xFFu;
            long r2 = (c2 >> 16) & 0xFFu;

            for (int py = minY; py <= maxY; py++)
            {
                int row = py * bufW;
                for (int px = minX; px <= maxX; px++)
                {
                    long w0 = ((long)(x2 - x1) * (long)(py - y1)) - ((long)(y2 - y1) * (long)(px - x1));
                    long w1 = ((long)(x0 - x2) * (long)(py - y2)) - ((long)(y0 - y2) * (long)(px - x2));
                    long w2 = ((long)(x1 - x0) * (long)(py - y0)) - ((long)(y1 - y0) * (long)(px - x0));
                    if (w0 >= 0L && w1 >= 0L && w2 >= 0L)
                    {
                        uint b = (uint)(((w0 * b0) + (w1 * b1) + (w2 * b2)) / area) & 0xFFu;
                        uint g = (uint)(((w0 * g0) + (w1 * g1) + (w2 * g2)) / area) & 0xFFu;
                        uint r = (uint)(((w0 * r0) + (w1 * r1) + (w2 * r2)) / area) & 0xFFu;
                        buf[row + px] = 0xFF000000u | (r << 16) | (g << 8) | b;
                    }
                }
            }
        }

        /// <summary>Copies a rectangular region opaquely from source to destination buffer.</summary>
        /// <param name="src">Source pixel buffer.</param>
        /// <param name="srcW">Source buffer width.</param>
        /// <param name="srcH">Source buffer height.</param>
        /// <param name="dst">Destination pixel buffer.</param>
        /// <param name="dstW">Destination buffer width.</param>
        /// <param name="dstH">Destination buffer height.</param>
        /// <param name="dstX">Destination left X coordinate.</param>
        /// <param name="dstY">Destination top Y coordinate.</param>
        /// <param name="w">Blit width in pixels.</param>
        /// <param name="h">Blit height in pixels.</param>
        private static void BlitOpaque(uint[] src, int srcW, int srcH, uint[] dst, int dstW, int dstH, int dstX, int dstY, int w, int h)
        {
            int copyW = Math.Min(w, Math.Min(srcW, dstW - dstX));
            int copyH = Math.Min(h, Math.Min(srcH, dstH - dstY));
            for (int row = 0; row < copyH; row++)
            {
                Array.Copy(src, row * srcW, dst, ((dstY + row) * dstW) + dstX, copyW);
            }
        }

        /// <summary>Computes the byte-wise little-endian 64-bit FNV-1a digest over <paramref name="pixels"/>.</summary>
        /// <param name="pixels">Source 32-bit pixel array.</param>
        /// <returns>Standard 64-bit FNV-1a digest.</returns>
        private static ulong ComputeFnv1a64(uint[] pixels)
        {
            ulong hash = 0xCBF29CE484222325UL;
            const ulong prime = 0x00000100000001B3UL;
            for (int i = 0; i < pixels.Length; i++)
            {
                uint p = pixels[i];
                hash = (hash ^ (p & 0xFFu)) * prime;
                hash = (hash ^ ((p >> 8) & 0xFFu)) * prime;
                hash = (hash ^ ((p >> 16) & 0xFFu)) * prime;
                hash = (hash ^ ((p >> 24) & 0xFFu)) * prime;
            }
            return hash;
        }
    }
}
