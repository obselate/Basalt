using System;

namespace Basalt.Verify
{
    /// <summary>Independently rasterizes the deterministic Wave 3C two-window 640x480 B8G8R8A8 desktop scene and computes its golden 64-bit FNV-1a digest.</summary>
    internal static class Wave3CFrameOracle
    {
        /// <summary>Desktop width in pixels.</summary>
        private const int DesktopW = 640;

        /// <summary>Desktop height in pixels.</summary>
        private const int DesktopH = 480;

        /// <summary>Computes the golden 64-bit FNV-1a digest expected from live Ring-3 GPUDRV.EXE + COMP.EXE desktop composition.</summary>
        /// <returns>Exact 64-bit FNV-1a digest of the 640x480 B8G8R8A8 scanout framebuffer.</returns>
        internal static ulong ComputeExpectedDesktopFrameHash()
        {
            uint[] winA = new uint[320 * 200];
            FillRect(winA, 320, 200, 0, 0, 320, 200, 0xFF1B2432u);
            ComputeXorTile(winA, 320, 200, 16, 16, 128, 128, 0x3Cu);
            RasterizeGradientTriangle(winA, 320, 200, 160, 24, 0xFFFF3B6Bu, 296, 176, 0xFF38BDF8u, 152, 176, 0xFF34D399u);

            uint[] winB = new uint[280 * 180];
            FillRect(winB, 280, 180, 0, 0, 280, 180, 0xFF111827u);
            FillRect(winB, 280, 180, 12, 12, 256, 28, 0xFF1F2937u);
            RasterizeGradientTriangle(winB, 280, 180, 140, 52, 0xFFF59E0Bu, 244, 160, 0xFF8B5CF6u, 36, 160, 0xFF06B6D4u);

            uint[] desktop = new uint[DesktopW * DesktopH];
            FillRect(desktop, DesktopW, DesktopH, 0, 0, DesktopW, DesktopH, 0xFF141A24u);
            FillRect(desktop, DesktopW, DesktopH, 0, 0, DesktopW, 24, 0xFF1E293Bu);
            FillRect(desktop, DesktopW, DesktopH, 0, 23, DesktopW, 1, 0xFF38BDF8u);

            FillRect(desktop, DesktopW, DesktopH, 30, 28, 324, 222, 0xFF334155u);
            FillRect(desktop, DesktopW, DesktopH, 32, 30, 320, 18, 0xFF0F172Au);
            FillRect(desktop, DesktopW, DesktopH, 36, 35, 24, 8, 0xFF38BDF8u);
            BlitOpaque(winA, 320, 200, desktop, DesktopW, DesktopH, 32, 48, 320, 200);

            FillRect(desktop, DesktopW, DesktopH, 238, 120, 284, 202, 0xFF334155u);
            FillRect(desktop, DesktopW, DesktopH, 240, 122, 280, 18, 0xFF0F172Au);
            FillRect(desktop, DesktopW, DesktopH, 244, 127, 24, 8, 0xFF38BDF8u);
            BlitOpaque(winB, 280, 180, desktop, DesktopW, DesktopH, 240, 140, 280, 180);

            return ComputeFnv1a64(desktop);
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
