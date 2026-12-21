using Basalt.Sdk.Abi;

namespace Basalt.Desktop.Sdk
{
    /// <summary>Deterministic integer fixed-point 2D UI canvas helpers for BGRA8888 client windows and managed pixel buffers.</summary>
    public static class BasaltDesktopCanvas
    {
        /// <summary>Blends straight-alpha <paramref name="srcBgra"/> over <paramref name="dstBgra"/> using integer SrcOver math.</summary>
        /// <param name="dstBgra">Existing destination B8G8R8A8 pixel.</param>
        /// <param name="srcBgra">Source B8G8R8A8 pixel.</param>
        /// <returns>Blended B8G8R8A8 pixel with opaque alpha.</returns>
        public static uint BlendSrcOver(uint dstBgra, uint srcBgra)
        {
            uint alpha = (srcBgra >> 24) & 0xFFU;
            if (alpha == 0U)
            {
                return dstBgra;
            }
            if (alpha == 255U)
            {
                return 0xFF000000U | (srcBgra & 0x00FFFFFFU);
            }
            return BlendCoverage(dstBgra, srcBgra, alpha);
        }

        /// <summary>Blends <paramref name="srcBgra"/> over <paramref name="dstBgra"/> weighted by coverage <paramref name="cov255"/> (0..255).</summary>
        /// <param name="dstBgra">Existing destination B8G8R8A8 pixel.</param>
        /// <param name="srcBgra">Source B8G8R8A8 color.</param>
        /// <param name="cov255">Effective coverage or alpha weight (0..255).</param>
        /// <returns>Blended B8G8R8A8 pixel with opaque alpha.</returns>
        public static uint BlendCoverage(uint dstBgra, uint srcBgra, uint cov255)
        {
            if (cov255 == 0U)
            {
                return dstBgra;
            }
            if (cov255 >= 255U)
            {
                return 0xFF000000U | (srcBgra & 0x00FFFFFFU);
            }
            uint inv = 255U - cov255;
            uint sb = srcBgra & 0xFFU;
            uint sg = (srcBgra >> 8) & 0xFFU;
            uint sr = (srcBgra >> 16) & 0xFFU;
            uint db = dstBgra & 0xFFU;
            uint dg = (dstBgra >> 8) & 0xFFU;
            uint dr = (dstBgra >> 16) & 0xFFU;
            uint ob = ((sb * cov255) + (db * inv) + 127U) / 255U;
            uint og = ((sg * cov255) + (dg * inv) + 127U) / 255U;
            uint orR = ((sr * cov255) + (dr * inv) + 127U) / 255U;
            return 0xFF000000U | (orR << 16) | (og << 8) | ob;
        }

        /// <summary>Draws an anti-aliased SDF rounded rectangle with optional inner border into a managed BGRA8888 pixel array.</summary>
        /// <param name="pixels">Destination tightly packed BGRA8888 pixel array.</param>
        /// <param name="surfaceWidth">Surface width in pixels.</param>
        /// <param name="surfaceHeight">Surface height in pixels.</param>
        /// <param name="x">Rectangle left X coordinate.</param>
        /// <param name="y">Rectangle top Y coordinate.</param>
        /// <param name="w">Rectangle width in pixels.</param>
        /// <param name="h">Rectangle height in pixels.</param>
        /// <param name="radiusPx">Uniform corner radius in pixels.</param>
        /// <param name="borderPx">Inner border thickness in pixels (0 for fill only).</param>
        /// <param name="fillBgra">32-bit B8G8R8A8 interior fill color.</param>
        /// <param name="borderBgra">32-bit B8G8R8A8 border stroke color.</param>
        public static void FillRoundedRect(
            uint[] pixels,
            uint surfaceWidth,
            uint surfaceHeight,
            int x,
            int y,
            uint w,
            uint h,
            uint radiusPx,
            uint borderPx,
            uint fillBgra,
            uint borderBgra)
        {
            if (pixels == null || w == 0U || h == 0U || surfaceWidth == 0U || surfaceHeight == 0U)
            {
                return;
            }
            if ((ulong)pixels.Length < ((ulong)surfaceWidth * (ulong)surfaceHeight))
            {
                return;
            }
            if (!ComputeClipBounds(surfaceWidth, surfaceHeight, x, y, w, h, out uint x0, out uint y0, out uint x1, out uint y1))
            {
                return;
            }
            uint maxR = w < h ? (w / 2U) : (h / 2U);
            uint r = radiusPx > maxR ? maxR : radiusPx;
            uint bPx = borderPx > maxR ? maxR : borderPx;
            uint fillA = (fillBgra >> 24) & 0xFFU;
            uint borderA = (borderBgra >> 24) & 0xFFU;
            if (fillA == 0U && (bPx == 0U || borderA == 0U))
            {
                return;
            }

            long rFixed = (long)r * 256L;
            long innerRFixed = r > bPx ? (long)(r - bPx) * 256L : 0L;
            long bFixed = (long)bPx * 256L;

            for (uint py = y0; py < y1; py++)
            {
                ulong rowBase = (ulong)py * (ulong)surfaceWidth;
                long ly = (((long)py - (long)y) * 256L) + 128L;
                long dyFromTop = ly;
                long dyFromBot = ((long)h * 256L) - ly;
                long edgeY = dyFromTop < dyFromBot ? dyFromTop : dyFromBot;
                for (uint px = x0; px < x1; px++)
                {
                    long lx = (((long)px - (long)x) * 256L) + 128L;
                    long dxFromLeft = lx;
                    long dxFromRight = ((long)w * 256L) - lx;
                    long edgeX = dxFromLeft < dxFromRight ? dxFromLeft : dxFromRight;

                    long outerDist = EvalRoundedRectSdf(edgeX, edgeY, rFixed);
                    uint outerCov = SdfCoverage255(outerDist);
                    if (outerCov == 0U)
                    {
                        continue;
                    }
                    uint dst = pixels[rowBase + px];
                    uint outPx = EvalRoundedRectPixel(dst, edgeX, edgeY, outerCov, bPx, bFixed, innerRFixed, fillBgra, fillA, borderBgra, borderA);
                    pixels[rowBase + px] = outPx;
                }
            }
        }

        /// <summary>Draws an anti-aliased SDF rounded rectangle with optional inner border into an owned <see cref="BasaltWindow"/> surface.</summary>
        /// <param name="window">Target window with an owned writable pixel buffer.</param>
        /// <param name="x">Rectangle left X coordinate.</param>
        /// <param name="y">Rectangle top Y coordinate.</param>
        /// <param name="w">Rectangle width in pixels.</param>
        /// <param name="h">Rectangle height in pixels.</param>
        /// <param name="radiusPx">Uniform corner radius in pixels.</param>
        /// <param name="borderPx">Inner border thickness in pixels (0 for fill only).</param>
        /// <param name="fillBgra">32-bit B8G8R8A8 interior fill color.</param>
        /// <param name="borderBgra">32-bit B8G8R8A8 border stroke color.</param>
        public static void FillRoundedRect(
            BasaltWindow window,
            int x,
            int y,
            uint w,
            uint h,
            uint radiusPx,
            uint borderPx,
            uint fillBgra,
            uint borderBgra)
        {
            if (window == null || window.PixelBufferAddress == 0UL || w == 0U || h == 0U)
            {
                return;
            }
            if (!ComputeClipBounds(window.Width, window.Height, x, y, w, h, out uint x0, out uint y0, out uint x1, out uint y1))
            {
                return;
            }
            uint maxR = w < h ? (w / 2U) : (h / 2U);
            uint r = radiusPx > maxR ? maxR : radiusPx;
            uint bPx = borderPx > maxR ? maxR : borderPx;
            uint fillA = (fillBgra >> 24) & 0xFFU;
            uint borderA = (borderBgra >> 24) & 0xFFU;
            if (fillA == 0U && (bPx == 0U || borderA == 0U))
            {
                return;
            }

            ulong addr = window.PixelBufferAddress;
            ulong stride = window.StrideBytes;
            long rFixed = (long)r * 256L;
            long innerRFixed = r > bPx ? (long)(r - bPx) * 256L : 0L;
            long bFixed = (long)bPx * 256L;

            for (uint py = y0; py < y1; py++)
            {
                ulong rowBase = addr + ((ulong)py * stride);
                long ly = (((long)py - (long)y) * 256L) + 128L;
                long dyFromTop = ly;
                long dyFromBot = ((long)h * 256L) - ly;
                long edgeY = dyFromTop < dyFromBot ? dyFromTop : dyFromBot;
                for (uint px = x0; px < x1; px++)
                {
                    long lx = (((long)px - (long)x) * 256L) + 128L;
                    long dxFromLeft = lx;
                    long dxFromRight = ((long)w * 256L) - lx;
                    long edgeX = dxFromLeft < dxFromRight ? dxFromLeft : dxFromRight;

                    long outerDist = EvalRoundedRectSdf(edgeX, edgeY, rFixed);
                    uint outerCov = SdfCoverage255(outerDist);
                    if (outerCov == 0U)
                    {
                        continue;
                    }
                    ulong pAddr = rowBase + ((ulong)px * 4UL);
                    uint dst = BasaltAbi.ReadU32(pAddr);
                    uint outPx = EvalRoundedRectPixel(dst, edgeX, edgeY, outerCov, bPx, bFixed, innerRFixed, fillBgra, fillA, borderBgra, borderA);
                    BasaltAbi.WriteU32(pAddr, outPx);
                }
            }
            BasaltAbi.MemoryFence();
        }

        /// <summary>Draws a vertical or horizontal linear gradient rectangle into a managed BGRA8888 pixel array.</summary>
        /// <param name="pixels">Destination tightly packed BGRA8888 pixel array.</param>
        /// <param name="surfaceWidth">Surface width in pixels.</param>
        /// <param name="surfaceHeight">Surface height in pixels.</param>
        /// <param name="x">Rectangle left X coordinate.</param>
        /// <param name="y">Rectangle top Y coordinate.</param>
        /// <param name="w">Rectangle width in pixels.</param>
        /// <param name="h">Rectangle height in pixels.</param>
        /// <param name="startBgra">Start edge B8G8R8A8 color (top or left).</param>
        /// <param name="endBgra">End edge B8G8R8A8 color (bottom or right).</param>
        /// <param name="horizontal">True for left-to-right gradient, false for top-to-bottom.</param>
        public static void FillLinearGradientRect(
            uint[] pixels,
            uint surfaceWidth,
            uint surfaceHeight,
            int x,
            int y,
            uint w,
            uint h,
            uint startBgra,
            uint endBgra,
            bool horizontal = false)
        {
            if (pixels == null || w == 0U || h == 0U || surfaceWidth == 0U || surfaceHeight == 0U)
            {
                return;
            }
            if ((ulong)pixels.Length < ((ulong)surfaceWidth * (ulong)surfaceHeight))
            {
                return;
            }
            if (!ComputeClipBounds(surfaceWidth, surfaceHeight, x, y, w, h, out uint x0, out uint y0, out uint x1, out uint y1))
            {
                return;
            }

            uint denom = horizontal ? (w > 1U ? w - 1U : 1U) : (h > 1U ? h - 1U : 1U);
            for (uint py = y0; py < y1; py++)
            {
                ulong rowBase = (ulong)py * (ulong)surfaceWidth;
                uint rowColor = horizontal ? 0U : LerpBgra(startBgra, endBgra, (uint)((long)py - (long)y), denom);
                for (uint px = x0; px < x1; px++)
                {
                    uint col = horizontal ? LerpBgra(startBgra, endBgra, (uint)((long)px - (long)x), denom) : rowColor;
                    pixels[rowBase + px] = BlendSrcOver(pixels[rowBase + px], col);
                }
            }
        }

        /// <summary>Draws a vertical or horizontal linear gradient rectangle into an owned <see cref="BasaltWindow"/> surface.</summary>
        /// <param name="window">Target window with an owned writable pixel buffer.</param>
        /// <param name="x">Rectangle left X coordinate.</param>
        /// <param name="y">Rectangle top Y coordinate.</param>
        /// <param name="w">Rectangle width in pixels.</param>
        /// <param name="h">Rectangle height in pixels.</param>
        /// <param name="startBgra">Start edge B8G8R8A8 color (top or left).</param>
        /// <param name="endBgra">End edge B8G8R8A8 color (bottom or right).</param>
        /// <param name="horizontal">True for left-to-right gradient, false for top-to-bottom.</param>
        public static void FillLinearGradientRect(
            BasaltWindow window,
            int x,
            int y,
            uint w,
            uint h,
            uint startBgra,
            uint endBgra,
            bool horizontal = false)
        {
            if (window == null || window.PixelBufferAddress == 0UL || w == 0U || h == 0U)
            {
                return;
            }
            if (!ComputeClipBounds(window.Width, window.Height, x, y, w, h, out uint x0, out uint y0, out uint x1, out uint y1))
            {
                return;
            }

            ulong addr = window.PixelBufferAddress;
            ulong stride = window.StrideBytes;
            uint denom = horizontal ? (w > 1U ? w - 1U : 1U) : (h > 1U ? h - 1U : 1U);
            bool opaque = ((startBgra >> 24) == 0xFFU) && ((endBgra >> 24) == 0xFFU);

            for (uint py = y0; py < y1; py++)
            {
                ulong rowBase = addr + ((ulong)py * stride);
                if (!horizontal && opaque)
                {
                    uint rowColor = LerpBgra(startBgra, endBgra, (uint)((long)py - (long)y), denom);
                    BasaltAbi.FillU32(rowBase + ((ulong)x0 * 4UL), rowColor, (ulong)(x1 - x0));
                    continue;
                }
                uint vColor = horizontal ? 0U : LerpBgra(startBgra, endBgra, (uint)((long)py - (long)y), denom);
                for (uint px = x0; px < x1; px++)
                {
                    uint col = horizontal ? LerpBgra(startBgra, endBgra, (uint)((long)px - (long)x), denom) : vColor;
                    ulong pAddr = rowBase + ((ulong)px * 4UL);
                    uint outPx = opaque ? col : BlendSrcOver(BasaltAbi.ReadU32(pAddr), col);
                    BasaltAbi.WriteU32(pAddr, outPx);
                }
            }
            BasaltAbi.MemoryFence();
        }

        /// <summary>Draws anti-aliased ASCII text using a standalone 5x7 vector-smoothed glyph rasterizer into a managed BGRA8888 pixel array.</summary>
        /// <param name="pixels">Destination tightly packed BGRA8888 pixel array.</param>
        /// <param name="surfaceWidth">Surface width in pixels.</param>
        /// <param name="surfaceHeight">Surface height in pixels.</param>
        /// <param name="x">Left pixel X coordinate for the first glyph.</param>
        /// <param name="y">Top pixel Y coordinate for the glyph baseline box.</param>
        /// <param name="text">ASCII text to render.</param>
        /// <param name="colorBgra">32-bit B8G8R8A8 foreground text color.</param>
        /// <param name="scale">Integer scale factor (1 or 2).</param>
        public static void DrawTextAa(
            uint[] pixels,
            uint surfaceWidth,
            uint surfaceHeight,
            int x,
            int y,
            string text,
            uint colorBgra,
            uint scale = 1U)
        {
            if (pixels == null || text == null || text.Length == 0 || surfaceWidth == 0U || surfaceHeight == 0U)
            {
                return;
            }
            if ((ulong)pixels.Length < ((ulong)surfaceWidth * (ulong)surfaceHeight))
            {
                return;
            }
            uint effScale = scale >= 2U ? 2U : 1U;
            uint cellAdvance = 6U * effScale;
            uint colorA = (colorBgra >> 24) & 0xFFU;
            if (colorA == 0U)
            {
                return;
            }

            int cursorX = x;
            for (int i = 0; i < text.Length; i++)
            {
                char raw = text[i];
                ulong bits = GlyphBits5x7(raw);
                if (bits != 0UL)
                {
                    RasterizeGlyphToArray(pixels, surfaceWidth, surfaceHeight, cursorX, y, bits, colorBgra, colorA, effScale);
                }
                cursorX += (int)cellAdvance;
            }
        }

        /// <summary>Draws anti-aliased ASCII text from a byte buffer slice into a managed BGRA8888 pixel array without allocating strings.</summary>
        /// <param name="pixels">Destination tightly packed BGRA8888 pixel array.</param>
        /// <param name="surfaceWidth">Surface width in pixels.</param>
        /// <param name="surfaceHeight">Surface height in pixels.</param>
        /// <param name="x">Left pixel X coordinate for the first glyph.</param>
        /// <param name="y">Top pixel Y coordinate for the glyph baseline box.</param>
        /// <param name="ascii">Source ASCII byte buffer.</param>
        /// <param name="offset">Starting byte index inside <paramref name="ascii"/>.</param>
        /// <param name="length">Number of ASCII bytes to render.</param>
        /// <param name="colorBgra">32-bit B8G8R8A8 foreground text color.</param>
        /// <param name="scale">Integer scale factor (1 or 2).</param>
        public static void DrawTextAa(
            uint[] pixels,
            uint surfaceWidth,
            uint surfaceHeight,
            int x,
            int y,
            byte[] ascii,
            int offset,
            int length,
            uint colorBgra,
            uint scale = 1U)
        {
            if (pixels == null || ascii == null || offset < 0 || length <= 0 || offset >= ascii.Length || surfaceWidth == 0U || surfaceHeight == 0U)
            {
                return;
            }
            if ((ulong)pixels.Length < ((ulong)surfaceWidth * (ulong)surfaceHeight))
            {
                return;
            }
            uint effScale = scale >= 2U ? 2U : 1U;
            uint cellAdvance = 6U * effScale;
            uint colorA = (colorBgra >> 24) & 0xFFU;
            if (colorA == 0U)
            {
                return;
            }
            int avail = ascii.Length - offset;
            int count = length < avail ? length : avail;
            int cursorX = x;
            for (int i = 0; i < count; i++)
            {
                ulong bits = GlyphBits5x7((char)ascii[offset + i]);
                if (bits != 0UL)
                {
                    RasterizeGlyphToArray(pixels, surfaceWidth, surfaceHeight, cursorX, y, bits, colorBgra, colorA, effScale);
                }
                cursorX += (int)cellAdvance;
            }
        }

        /// <summary>Draws anti-aliased ASCII text using a standalone 5x7 vector-smoothed glyph rasterizer into an owned <see cref="BasaltWindow"/> surface.</summary>
        /// <param name="window">Target window with an owned writable pixel buffer.</param>
        /// <param name="x">Left pixel X coordinate for the first glyph.</param>
        /// <param name="y">Top pixel Y coordinate for the glyph baseline box.</param>
        /// <param name="text">ASCII text to render.</param>
        /// <param name="colorBgra">32-bit B8G8R8A8 foreground text color.</param>
        /// <param name="scale">Integer scale factor (1 or 2).</param>
        public static void DrawTextAa(
            BasaltWindow window,
            int x,
            int y,
            string text,
            uint colorBgra,
            uint scale = 1U)
        {
            if (window == null || window.PixelBufferAddress == 0UL || text == null || text.Length == 0)
            {
                return;
            }
            uint effScale = scale >= 2U ? 2U : 1U;
            uint cellAdvance = 6U * effScale;
            uint colorA = (colorBgra >> 24) & 0xFFU;
            if (colorA == 0U)
            {
                return;
            }

            int cursorX = x;
            for (int i = 0; i < text.Length; i++)
            {
                ulong bits = GlyphBits5x7(text[i]);
                if (bits != 0UL)
                {
                    RasterizeGlyphToWindow(window, cursorX, y, bits, colorBgra, colorA, effScale);
                }
                cursorX += (int)cellAdvance;
            }
            BasaltAbi.MemoryFence();
        }

        /// <summary>Draws anti-aliased ASCII text from a byte buffer slice into an owned <see cref="BasaltWindow"/> surface without allocating strings.</summary>
        /// <param name="window">Target window with an owned writable pixel buffer.</param>
        /// <param name="x">Left pixel X coordinate for the first glyph.</param>
        /// <param name="y">Top pixel Y coordinate for the glyph baseline box.</param>
        /// <param name="ascii">Source ASCII byte buffer.</param>
        /// <param name="offset">Starting byte index inside <paramref name="ascii"/>.</param>
        /// <param name="length">Number of ASCII bytes to render.</param>
        /// <param name="colorBgra">32-bit B8G8R8A8 foreground text color.</param>
        /// <param name="scale">Integer scale factor (1 or 2).</param>
        public static void DrawTextAa(
            BasaltWindow window,
            int x,
            int y,
            byte[] ascii,
            int offset,
            int length,
            uint colorBgra,
            uint scale = 1U)
        {
            if (window == null || window.PixelBufferAddress == 0UL || ascii == null || offset < 0 || length <= 0 || offset >= ascii.Length)
            {
                return;
            }
            uint effScale = scale >= 2U ? 2U : 1U;
            uint cellAdvance = 6U * effScale;
            uint colorA = (colorBgra >> 24) & 0xFFU;
            if (colorA == 0U)
            {
                return;
            }
            int avail = ascii.Length - offset;
            int count = length < avail ? length : avail;
            int cursorX = x;
            for (int i = 0; i < count; i++)
            {
                ulong bits = GlyphBits5x7((char)ascii[offset + i]);
                if (bits != 0UL)
                {
                    RasterizeGlyphToWindow(window, cursorX, y, bits, colorBgra, colorA, effScale);
                }
                cursorX += (int)cellAdvance;
            }
            BasaltAbi.MemoryFence();
        }

        /// <summary>Rasterizes one smoothed 5x7 glyph into a managed BGRA8888 array.</summary>
        /// <param name="pixels">Destination pixel array.</param>
        /// <param name="surfaceWidth">Surface width in pixels.</param>
        /// <param name="surfaceHeight">Surface height in pixels.</param>
        /// <param name="gx">Glyph left X coordinate.</param>
        /// <param name="gy">Glyph top Y coordinate.</param>
        /// <param name="bits">35-bit 5x7 glyph bitmap.</param>
        /// <param name="colorBgra">Foreground text color.</param>
        /// <param name="colorA">Foreground alpha channel (0..255).</param>
        /// <param name="scale">Integer scale factor (1 or 2).</param>
        private static void RasterizeGlyphToArray(
            uint[] pixels,
            uint surfaceWidth,
            uint surfaceHeight,
            int gx,
            int gy,
            ulong bits,
            uint colorBgra,
            uint colorA,
            uint scale)
        {
            for (uint row = 0U; row < 7U; row++)
            {
                for (uint col = 0U; col < 5U; col++)
                {
                    EvalGlyphSubpixels(bits, col, row, scale, out uint c00, out uint c10, out uint c01, out uint c11);
                    if (scale == 1U)
                    {
                        if (c00 > 0U)
                        {
                            BlendArrayPixel(pixels, surfaceWidth, surfaceHeight, gx + (int)col, gy + (int)row, colorBgra, (c00 * colorA + 127U) / 255U);
                        }
                    }
                    else
                    {
                        int bx = gx + (int)(col * 2U);
                        int by = gy + (int)(row * 2U);
                        if (c00 > 0U)
                        {
                            BlendArrayPixel(pixels, surfaceWidth, surfaceHeight, bx, by, colorBgra, (c00 * colorA + 127U) / 255U);
                        }
                        if (c10 > 0U)
                        {
                            BlendArrayPixel(pixels, surfaceWidth, surfaceHeight, bx + 1, by, colorBgra, (c10 * colorA + 127U) / 255U);
                        }
                        if (c01 > 0U)
                        {
                            BlendArrayPixel(pixels, surfaceWidth, surfaceHeight, bx, by + 1, colorBgra, (c01 * colorA + 127U) / 255U);
                        }
                        if (c11 > 0U)
                        {
                            BlendArrayPixel(pixels, surfaceWidth, surfaceHeight, bx + 1, by + 1, colorBgra, (c11 * colorA + 127U) / 255U);
                        }
                    }
                }
            }
        }

        /// <summary>Rasterizes one smoothed 5x7 glyph into an owned <see cref="BasaltWindow"/> pixel buffer.</summary>
        /// <param name="window">Target window.</param>
        /// <param name="gx">Glyph left X coordinate.</param>
        /// <param name="gy">Glyph top Y coordinate.</param>
        /// <param name="bits">35-bit 5x7 glyph bitmap.</param>
        /// <param name="colorBgra">Foreground text color.</param>
        /// <param name="colorA">Foreground alpha channel (0..255).</param>
        /// <param name="scale">Integer scale factor (1 or 2).</param>
        private static void RasterizeGlyphToWindow(
            BasaltWindow window,
            int gx,
            int gy,
            ulong bits,
            uint colorBgra,
            uint colorA,
            uint scale)
        {
            ulong addr = window.PixelBufferAddress;
            ulong stride = window.StrideBytes;
            uint w = window.Width;
            uint h = window.Height;
            for (uint row = 0U; row < 7U; row++)
            {
                for (uint col = 0U; col < 5U; col++)
                {
                    EvalGlyphSubpixels(bits, col, row, scale, out uint c00, out uint c10, out uint c01, out uint c11);
                    if (scale == 1U)
                    {
                        if (c00 > 0U)
                        {
                            BlendVmoPixel(addr, stride, w, h, gx + (int)col, gy + (int)row, colorBgra, (c00 * colorA + 127U) / 255U);
                        }
                    }
                    else
                    {
                        int bx = gx + (int)(col * 2U);
                        int by = gy + (int)(row * 2U);
                        if (c00 > 0U)
                        {
                            BlendVmoPixel(addr, stride, w, h, bx, by, colorBgra, (c00 * colorA + 127U) / 255U);
                        }
                        if (c10 > 0U)
                        {
                            BlendVmoPixel(addr, stride, w, h, bx + 1, by, colorBgra, (c10 * colorA + 127U) / 255U);
                        }
                        if (c01 > 0U)
                        {
                            BlendVmoPixel(addr, stride, w, h, bx, by + 1, colorBgra, (c01 * colorA + 127U) / 255U);
                        }
                        if (c11 > 0U)
                        {
                            BlendVmoPixel(addr, stride, w, h, bx + 1, by + 1, colorBgra, (c11 * colorA + 127U) / 255U);
                        }
                    }
                }
            }
        }

        /// <summary>Computes diagonal-smoothed anti-aliased subpixel coverage values for one 5x7 glyph cell.</summary>
        /// <param name="bits">35-bit 5x7 glyph bitmap.</param>
        /// <param name="col">Cell column (0..4).</param>
        /// <param name="row">Cell row (0..6).</param>
        /// <param name="scale">Integer scale factor (1 or 2).</param>
        /// <param name="c00">Top-left (or 1x cell) coverage (0..255).</param>
        /// <param name="c10">Top-right 2x subpixel coverage (0..255).</param>
        /// <param name="c01">Bottom-left 2x subpixel coverage (0..255).</param>
        /// <param name="c11">Bottom-right 2x subpixel coverage (0..255).</param>
        private static void EvalGlyphSubpixels(
            ulong bits,
            uint col,
            uint row,
            uint scale,
            out uint c00,
            out uint c10,
            out uint c01,
            out uint c11)
        {
            bool on = SampleGlyphBit(bits, col, row);
            bool up = row > 0U && SampleGlyphBit(bits, col, row - 1U);
            bool dn = row < 6U && SampleGlyphBit(bits, col, row + 1U);
            bool lt = col > 0U && SampleGlyphBit(bits, col - 1U, row);
            bool rt = col < 4U && SampleGlyphBit(bits, col + 1U, row);

            if (scale == 1U)
            {
                c00 = on ? 248U : ((up && lt) || (up && rt) || (dn && lt) || (dn && rt) ? 96U : 0U);
                c10 = 0U;
                c01 = 0U;
                c11 = 0U;
                return;
            }
            c00 = on ? (up || lt ? 255U : 228U) : (up && lt ? 148U : 0U);
            c10 = on ? (up || rt ? 255U : 228U) : (up && rt ? 148U : 0U);
            c01 = on ? (dn || lt ? 255U : 228U) : (dn && lt ? 148U : 0U);
            c11 = on ? (dn || rt ? 255U : 228U) : (dn && rt ? 148U : 0U);
        }

        /// <summary>Blends a single pixel into a managed array when coordinates lie inside bounds.</summary>
        /// <param name="pixels">Destination pixel array.</param>
        /// <param name="surfaceWidth">Surface width in pixels.</param>
        /// <param name="surfaceHeight">Surface height in pixels.</param>
        /// <param name="px">Target X coordinate.</param>
        /// <param name="py">Target Y coordinate.</param>
        /// <param name="colorBgra">Foreground color.</param>
        /// <param name="cov255">Effective coverage (0..255).</param>
        private static void BlendArrayPixel(
            uint[] pixels,
            uint surfaceWidth,
            uint surfaceHeight,
            int px,
            int py,
            uint colorBgra,
            uint cov255)
        {
            if (px < 0 || py < 0 || (uint)px >= surfaceWidth || (uint)py >= surfaceHeight)
            {
                return;
            }
            ulong idx = ((ulong)(uint)py * (ulong)surfaceWidth) + (ulong)(uint)px;
            pixels[idx] = BlendCoverage(pixels[idx], colorBgra, cov255);
        }

        /// <summary>Blends a single pixel into a mapped VMO surface when coordinates lie inside bounds.</summary>
        /// <param name="addr">Surface base virtual address.</param>
        /// <param name="stride">Surface row stride in bytes.</param>
        /// <param name="surfaceWidth">Surface width in pixels.</param>
        /// <param name="surfaceHeight">Surface height in pixels.</param>
        /// <param name="px">Target X coordinate.</param>
        /// <param name="py">Target Y coordinate.</param>
        /// <param name="colorBgra">Foreground color.</param>
        /// <param name="cov255">Effective coverage (0..255).</param>
        private static void BlendVmoPixel(
            ulong addr,
            ulong stride,
            uint surfaceWidth,
            uint surfaceHeight,
            int px,
            int py,
            uint colorBgra,
            uint cov255)
        {
            if (px < 0 || py < 0 || (uint)px >= surfaceWidth || (uint)py >= surfaceHeight)
            {
                return;
            }
            ulong pAddr = addr + ((ulong)(uint)py * stride) + ((ulong)(uint)px * 4UL);
            BasaltAbi.WriteU32(pAddr, BlendCoverage(BasaltAbi.ReadU32(pAddr), colorBgra, cov255));
        }

        /// <summary>Clips signed rectangle (<paramref name="x"/>, <paramref name="y"/>, <paramref name="w"/>, <paramref name="h"/>) to surface bounds.</summary>
        /// <param name="surfaceWidth">Surface width in pixels.</param>
        /// <param name="surfaceHeight">Surface height in pixels.</param>
        /// <param name="x">Signed left X coordinate.</param>
        /// <param name="y">Signed top Y coordinate.</param>
        /// <param name="w">Width in pixels.</param>
        /// <param name="h">Height in pixels.</param>
        /// <param name="x0">Receives inclusive clipped left X.</param>
        /// <param name="y0">Receives inclusive clipped top Y.</param>
        /// <param name="x1">Receives exclusive clipped right X.</param>
        /// <param name="y1">Receives exclusive clipped bottom Y.</param>
        /// <returns>True when the clipped intersection is non-empty.</returns>
        private static bool ComputeClipBounds(
            uint surfaceWidth,
            uint surfaceHeight,
            int x,
            int y,
            uint w,
            uint h,
            out uint x0,
            out uint y0,
            out uint x1,
            out uint y1)
        {
            long lx0 = x > 0 ? (long)x : 0L;
            long ly0 = y > 0 ? (long)y : 0L;
            long lx1 = (long)x + (long)w;
            long ly1 = (long)y + (long)h;
            if (lx1 > (long)surfaceWidth)
            {
                lx1 = (long)surfaceWidth;
            }
            if (ly1 > (long)surfaceHeight)
            {
                ly1 = (long)surfaceHeight;
            }
            if (lx0 >= lx1 || ly0 >= ly1)
            {
                x0 = 0U;
                y0 = 0U;
                x1 = 0U;
                y1 = 0U;
                return false;
            }
            x0 = (uint)lx0;
            y0 = (uint)ly0;
            x1 = (uint)lx1;
            y1 = (uint)ly1;
            return true;
        }

        /// <summary>Evaluates the 8.8 fixed-point signed distance for a pixel relative to a rounded rectangle corner.</summary>
        /// <param name="edgeX">Distance from nearest vertical edge in 8.8 fixed-point pixels.</param>
        /// <param name="edgeY">Distance from nearest horizontal edge in 8.8 fixed-point pixels.</param>
        /// <param name="rFixed">Corner radius in 8.8 fixed-point pixels.</param>
        /// <returns>Signed distance in 8.8 fixed-point pixels (negative inside, positive outside).</returns>
        private static long EvalRoundedRectSdf(long edgeX, long edgeY, long rFixed)
        {
            if (rFixed > 0L && edgeX < rFixed && edgeY < rFixed)
            {
                long dx = rFixed - edgeX;
                long dy = rFixed - edgeY;
                long dist = (long)ISqrt64((ulong)((dx * dx) + (dy * dy)));
                return dist - rFixed;
            }
            return edgeX < edgeY ? -edgeX : -edgeY;
        }

        /// <summary>Maps an 8.8 fixed-point signed distance to an anti-aliased coverage value in 0..255.</summary>
        /// <param name="sdfFixed">Signed distance in 8.8 fixed-point pixels.</param>
        /// <returns>Coverage weight in 0..255.</returns>
        private static uint SdfCoverage255(long sdfFixed)
        {
            if (sdfFixed <= -128L)
            {
                return 255U;
            }
            if (sdfFixed >= 128L)
            {
                return 0U;
            }
            long c = ((128L - sdfFixed) * 255L) / 256L;
            if (c < 0L)
            {
                return 0U;
            }
            return c > 255L ? 255U : (uint)c;
        }

        /// <summary>Evaluates the final composited pixel for an anti-aliased rounded rectangle with optional border.</summary>
        /// <param name="dst">Existing destination pixel.</param>
        /// <param name="edgeX">Distance from nearest vertical edge in 8.8 fixed-point.</param>
        /// <param name="edgeY">Distance from nearest horizontal edge in 8.8 fixed-point.</param>
        /// <param name="outerCov">Outer shape AA coverage (0..255).</param>
        /// <param name="bPx">Border width in pixels.</param>
        /// <param name="bFixed">Border width in 8.8 fixed-point.</param>
        /// <param name="innerRFixed">Inner corner radius in 8.8 fixed-point.</param>
        /// <param name="fillBgra">Fill color.</param>
        /// <param name="fillA">Fill alpha (0..255).</param>
        /// <param name="borderBgra">Border color.</param>
        /// <param name="borderA">Border alpha (0..255).</param>
        /// <returns>Blended destination pixel.</returns>
        private static uint EvalRoundedRectPixel(
            uint dst,
            long edgeX,
            long edgeY,
            uint outerCov,
            uint bPx,
            long bFixed,
            long innerRFixed,
            uint fillBgra,
            uint fillA,
            uint borderBgra,
            uint borderA)
        {
            if (bPx == 0U || borderA == 0U)
            {
                uint cov = (outerCov * fillA + 127U) / 255U;
                return BlendCoverage(dst, fillBgra, cov);
            }
            long innerDist = EvalRoundedRectSdf(edgeX - bFixed, edgeY - bFixed, innerRFixed);
            uint innerCov = SdfCoverage255(innerDist);
            uint result = dst;
            if (innerCov > 0U && fillA > 0U)
            {
                uint fCov = (innerCov * fillA + 127U) / 255U;
                result = BlendCoverage(result, fillBgra, fCov);
            }
            uint borderWeight = outerCov > innerCov ? (outerCov - innerCov) : 0U;
            if (borderWeight > 0U)
            {
                uint bCov = (borderWeight * borderA + 127U) / 255U;
                result = BlendCoverage(result, borderBgra, bCov);
            }
            return result;
        }

        /// <summary>Linearly interpolates two BGRA8888 colors at integer fraction <paramref name="num"/>/<paramref name="denom"/>.</summary>
        /// <param name="c0">Start color.</param>
        /// <param name="c1">End color.</param>
        /// <param name="num">Numerator in 0..<paramref name="denom"/>.</param>
        /// <param name="denom">Positive denominator.</param>
        /// <returns>Interpolated B8G8R8A8 color.</returns>
        private static uint LerpBgra(uint c0, uint c1, uint num, uint denom)
        {
            uint t = num > denom ? denom : num;
            uint inv = denom - t;
            uint b = ((c0 & 0xFFU) * inv + (c1 & 0xFFU) * t + (denom / 2U)) / denom;
            uint g = (((c0 >> 8) & 0xFFU) * inv + ((c1 >> 8) & 0xFFU) * t + (denom / 2U)) / denom;
            uint r = (((c0 >> 16) & 0xFFU) * inv + ((c1 >> 16) & 0xFFU) * t + (denom / 2U)) / denom;
            uint a = (((c0 >> 24) & 0xFFU) * inv + ((c1 >> 24) & 0xFFU) * t + (denom / 2U)) / denom;
            return (a << 24) | (r << 16) | (g << 8) | b;
        }

        /// <summary>Computes the floor integer square root of a 64-bit unsigned integer.</summary>
        /// <param name="n">Non-negative 64-bit integer.</param>
        /// <returns>Floor square root of <paramref name="n"/>.</returns>
        private static ulong ISqrt64(ulong n)
        {
            if (n < 2UL)
            {
                return n;
            }
            ulong x = n;
            ulong y = (x + 1UL) >> 1;
            while (y < x)
            {
                x = y;
                y = (x + (n / x)) >> 1;
            }
            return x;
        }

        /// <summary>Tests bit (<paramref name="col"/>, <paramref name="row"/>) inside a 35-bit 5x7 glyph mask.</summary>
        /// <param name="bits">Packed 35-bit glyph bitmap.</param>
        /// <param name="col">Column index (0..4).</param>
        /// <param name="row">Row index (0..6).</param>
        /// <returns>True when the glyph pixel is set.</returns>
        private static bool SampleGlyphBit(ulong bits, uint col, uint row)
            => ((bits >> (int)((row * 5U) + (4U - col))) & 1UL) != 0UL;

        /// <summary>Packs seven 5-bit glyph rows into a single 35-bit unsigned integer.</summary>
        /// <param name="r0">Row 0 5-bit mask.</param>
        /// <param name="r1">Row 1 5-bit mask.</param>
        /// <param name="r2">Row 2 5-bit mask.</param>
        /// <param name="r3">Row 3 5-bit mask.</param>
        /// <param name="r4">Row 4 5-bit mask.</param>
        /// <param name="r5">Row 5 5-bit mask.</param>
        /// <param name="r6">Row 6 5-bit mask.</param>
        /// <returns>Packed 35-bit glyph mask.</returns>
        private static ulong Pack5x7(uint r0, uint r1, uint r2, uint r3, uint r4, uint r5, uint r6)
            => (ulong)r0
                | ((ulong)r1 << 5)
                | ((ulong)r2 << 10)
                | ((ulong)r3 << 15)
                | ((ulong)r4 << 20)
                | ((ulong)r5 << 25)
                | ((ulong)r6 << 30);

        /// <summary>Returns the standalone 5x7 geometric sans-serif glyph mask for an ASCII character.</summary>
        /// <param name="raw">ASCII character.</param>
        /// <returns>Packed 35-bit glyph mask, or 0 for whitespace or unsupported characters.</returns>
        private static ulong GlyphBits5x7(char raw)
        {
            char ch = (raw >= 'a' && raw <= 'z') ? (char)(raw - 32) : raw;
            switch (ch)
            {
                case '!': return Pack5x7(0x04U, 0x04U, 0x04U, 0x04U, 0x04U, 0x00U, 0x04U);
                case '-': return Pack5x7(0x00U, 0x00U, 0x00U, 0x1FU, 0x00U, 0x00U, 0x00U);
                case '.': return Pack5x7(0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x04U);
                case '/': return Pack5x7(0x01U, 0x01U, 0x02U, 0x04U, 0x08U, 0x10U, 0x10U);
                case ':': return Pack5x7(0x00U, 0x00U, 0x04U, 0x00U, 0x00U, 0x04U, 0x00U);
                case '(': return Pack5x7(0x02U, 0x04U, 0x08U, 0x08U, 0x08U, 0x04U, 0x02U);
                case ')': return Pack5x7(0x08U, 0x04U, 0x02U, 0x02U, 0x02U, 0x04U, 0x08U);
                case '[': return Pack5x7(0x0EU, 0x08U, 0x08U, 0x08U, 0x08U, 0x08U, 0x0EU);
                case ']': return Pack5x7(0x0EU, 0x02U, 0x02U, 0x02U, 0x02U, 0x02U, 0x0EU);
                case '_': return Pack5x7(0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x1FU);
                case '0': return Pack5x7(0x0EU, 0x11U, 0x13U, 0x15U, 0x19U, 0x11U, 0x0EU);
                case '1': return Pack5x7(0x04U, 0x0CU, 0x04U, 0x04U, 0x04U, 0x04U, 0x0EU);
                case '2': return Pack5x7(0x0EU, 0x11U, 0x01U, 0x06U, 0x08U, 0x10U, 0x1FU);
                case '3': return Pack5x7(0x0EU, 0x11U, 0x01U, 0x06U, 0x01U, 0x11U, 0x0EU);
                case '4': return Pack5x7(0x02U, 0x06U, 0x0AU, 0x12U, 0x1FU, 0x02U, 0x02U);
                case '5': return Pack5x7(0x1FU, 0x10U, 0x1EU, 0x01U, 0x01U, 0x11U, 0x0EU);
                case '6': return Pack5x7(0x06U, 0x08U, 0x10U, 0x1EU, 0x11U, 0x11U, 0x0EU);
                case '7': return Pack5x7(0x1FU, 0x01U, 0x02U, 0x04U, 0x08U, 0x08U, 0x08U);
                case '8': return Pack5x7(0x0EU, 0x11U, 0x11U, 0x0EU, 0x11U, 0x11U, 0x0EU);
                case '9': return Pack5x7(0x0EU, 0x11U, 0x11U, 0x0FU, 0x01U, 0x02U, 0x0CU);
                case 'A': return Pack5x7(0x0EU, 0x11U, 0x11U, 0x1FU, 0x11U, 0x11U, 0x11U);
                case 'B': return Pack5x7(0x1EU, 0x11U, 0x11U, 0x1EU, 0x11U, 0x11U, 0x1EU);
                case 'C': return Pack5x7(0x0EU, 0x11U, 0x10U, 0x10U, 0x10U, 0x11U, 0x0EU);
                case 'D': return Pack5x7(0x1CU, 0x12U, 0x11U, 0x11U, 0x11U, 0x12U, 0x1CU);
                case 'E': return Pack5x7(0x1FU, 0x10U, 0x10U, 0x1EU, 0x10U, 0x10U, 0x1FU);
                case 'F': return Pack5x7(0x1FU, 0x10U, 0x10U, 0x1EU, 0x10U, 0x10U, 0x10U);
                case 'G': return Pack5x7(0x0EU, 0x11U, 0x10U, 0x17U, 0x11U, 0x11U, 0x0FU);
                case 'H': return Pack5x7(0x11U, 0x11U, 0x11U, 0x1FU, 0x11U, 0x11U, 0x11U);
                case 'I': return Pack5x7(0x0EU, 0x04U, 0x04U, 0x04U, 0x04U, 0x04U, 0x0EU);
                case 'J': return Pack5x7(0x07U, 0x02U, 0x02U, 0x02U, 0x02U, 0x12U, 0x0CU);
                case 'K': return Pack5x7(0x11U, 0x12U, 0x14U, 0x18U, 0x14U, 0x12U, 0x11U);
                case 'L': return Pack5x7(0x10U, 0x10U, 0x10U, 0x10U, 0x10U, 0x10U, 0x1FU);
                case 'M': return Pack5x7(0x11U, 0x1BU, 0x15U, 0x15U, 0x11U, 0x11U, 0x11U);
                case 'N': return Pack5x7(0x11U, 0x19U, 0x15U, 0x13U, 0x11U, 0x11U, 0x11U);
                case 'O': return Pack5x7(0x0EU, 0x11U, 0x11U, 0x11U, 0x11U, 0x11U, 0x0EU);
                case 'P': return Pack5x7(0x1EU, 0x11U, 0x11U, 0x1EU, 0x10U, 0x10U, 0x10U);
                case 'Q': return Pack5x7(0x0EU, 0x11U, 0x11U, 0x11U, 0x15U, 0x12U, 0x0DU);
                case 'R': return Pack5x7(0x1EU, 0x11U, 0x11U, 0x1EU, 0x14U, 0x12U, 0x11U);
                case 'S': return Pack5x7(0x0EU, 0x11U, 0x10U, 0x0EU, 0x01U, 0x11U, 0x0EU);
                case 'T': return Pack5x7(0x1FU, 0x04U, 0x04U, 0x04U, 0x04U, 0x04U, 0x04U);
                case 'U': return Pack5x7(0x11U, 0x11U, 0x11U, 0x11U, 0x11U, 0x11U, 0x0EU);
                case 'V': return Pack5x7(0x11U, 0x11U, 0x11U, 0x11U, 0x11U, 0x0AU, 0x04U);
                case 'W': return Pack5x7(0x11U, 0x11U, 0x11U, 0x15U, 0x15U, 0x1BU, 0x11U);
                case 'X': return Pack5x7(0x11U, 0x11U, 0x0AU, 0x04U, 0x0AU, 0x11U, 0x11U);
                case 'Y': return Pack5x7(0x11U, 0x11U, 0x0AU, 0x04U, 0x04U, 0x04U, 0x04U);
                case 'Z': return Pack5x7(0x1FU, 0x01U, 0x02U, 0x04U, 0x08U, 0x10U, 0x1FU);
                default: return 0UL;
            }
        }
    }
}
