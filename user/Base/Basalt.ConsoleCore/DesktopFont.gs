package Basalt.ConsoleCore

import Basalt.Sip.Common

/// Stateless HiDPI 8x16 monochrome bitmap font and clipped rectangle renderer for BGRA8888 desktop window surfaces.
public shared class DesktopFont {
    /// Base glyph cell width in logical pixels at 1x scale.
    public const GlyphWidth uint32 = 8U

    /// Base glyph cell height in logical pixels at 1x scale.
    public const GlyphHeight uint32 = 16U

    /// Fills a clipped solid rectangle in a BGRA8888 surface buffer.
    /// @param bufBase Mapped virtual base address of the window swapchain surface.
    /// @param surfW Surface width in pixels.
    /// @param surfH Surface height in pixels.
    /// @param rx Rectangle left coordinate in pixels.
    /// @param ry Rectangle top coordinate in pixels.
    /// @param rw Rectangle width in pixels.
    /// @param rh Rectangle height in pixels.
    /// @param argb Packed 0xAARRGGBB color written to every covered pixel.
    public func FillRect(
        bufBase uint64,
        surfW uint32,
        surfH uint32,
        rx uint32,
        ry uint32,
        rw uint32,
        rh uint32,
        argb uint32
    ) void {
        if rx >= surfW || ry >= surfH || rw == 0U || rh == 0U {
            return
        }
        let maxW = surfW - rx
        let maxH = surfH - ry
        let cw = if rw < maxW {
            rw
        } else {
            maxW
        }
        let ch = if rh < maxH {
            rh
        } else {
            maxH
        }
        let stride = uint64(surfW) * 4UL
        var y uint32 = 0U
        while y < ch {
            let rowPtr = bufBase + (uint64(ry + y) * stride) + (uint64(rx) * 4UL)
            var x uint32 = 0U
            while x < cw {
                SipAbi.WriteU32(rowPtr + (uint64(x) * 4UL), argb)
                x = x + 1U
            }
            y = y + 1U
        }
    }

    /// Draws a clipped hollow border rectangle in a BGRA8888 surface buffer.
    /// @param bufBase Mapped virtual base address of the window swapchain surface.
    /// @param surfW Surface width in pixels.
    /// @param surfH Surface height in pixels.
    /// @param rx Rectangle left coordinate in pixels.
    /// @param ry Rectangle top coordinate in pixels.
    /// @param rw Rectangle width in pixels.
    /// @param rh Rectangle height in pixels.
    /// @param thickness Border stroke thickness in pixels.
    /// @param argb Packed 0xAARRGGBB border color.
    public func DrawBorder(
        bufBase uint64,
        surfW uint32,
        surfH uint32,
        rx uint32,
        ry uint32,
        rw uint32,
        rh uint32,
        thickness uint32,
        argb uint32
    ) void {
        if rw == 0U || rh == 0U || thickness == 0U {
            return
        }
        FillRect(bufBase, surfW, surfH, rx, ry, rw, thickness, argb)
        if rh > thickness {
            FillRect(bufBase, surfW, surfH, rx, ry + rh - thickness, rw, thickness, argb)
        }
        FillRect(bufBase, surfW, surfH, rx, ry, thickness, rh, argb)
        if rw > thickness {
            FillRect(bufBase, surfW, surfH, rx + rw - thickness, ry, thickness, rh, argb)
        }
    }

    /// Draws a single scaled 8x16 ASCII glyph at (<paramref name="px"/>, <paramref name="py"/>) with transparent background.
    /// @param bufBase Mapped virtual base address of the window swapchain surface.
    /// @param surfW Surface width in pixels.
    /// @param surfH Surface height in pixels.
    /// @param px Left pixel coordinate.
    /// @param py Top pixel coordinate.
    /// @param ch ASCII byte code (0x20..0x7E).
    /// @param scale Integer HiDPI pixel scale (1 or 2).
    /// @param fgArgb Foreground 0xAARRGGBB color.
    public func DrawChar(
        bufBase uint64,
        surfW uint32,
        surfH uint32,
        px uint32,
        py uint32,
        ch uint8,
        scale uint32,
        fgArgb uint32
    ) void {
        if ch <= 0x20U || ch > 0x7EU {
            return
        }
        let s = if scale == 0U {
            1U
        } else {
            scale
        }
        let top8 = GlyphTop64(ch)
        let bot8 = GlyphBottom64(ch)
        if top8 == 0UL && bot8 == 0UL {
            return
        }
        let stride = uint64(surfW) * 4UL
        var row int32 = 0
        while row < 16 {
            let bits = if row < 8 {
                uint8((top8 >> (row * 8)) & 0xFFUL)
            } else {
                uint8((bot8 >> ((row - 8) * 8)) & 0xFFUL)
            }
            if bits != 0U {
                let baseY = py + (uint32(row) * s)
                var col int32 = 0
                while col < 8 {
                    if (bits & uint8(0x80 >> col)) != 0U {
                        let baseX = px + (uint32(col) * s)
                        var sy uint32 = 0U
                        while sy < s {
                            let yy = baseY + sy
                            if yy < surfH {
                                let rowAddr = bufBase + (uint64(yy) * stride)
                                var sx uint32 = 0U
                                while sx < s {
                                    let xx = baseX + sx
                                    if xx < surfW {
                                        SipAbi.WriteU32(rowAddr + (uint64(xx) * 4UL), fgArgb)
                                    }
                                    sx = sx + 1U
                                }
                            }
                            sy = sy + 1U
                        }
                    }
                    col = col + 1
                }
            }
            row = row + 1
        }
    }

    /// Draws an ASCII slice from a byte buffer without allocations, clipping cleanly at <paramref name="maxCols"/>.
    /// @param bufBase Mapped virtual base address of the window swapchain surface.
    /// @param surfW Surface width in pixels.
    /// @param surfH Surface height in pixels.
    /// @param px Starting X coordinate in pixels.
    /// @param py Starting Y coordinate in pixels.
    /// @param text Source ASCII byte array.
    /// @param offset Starting byte offset in <paramref name="text"/>.
    /// @param length Number of ASCII bytes to render.
    /// @param scale Integer HiDPI pixel scale (1 or 2).
    /// @param fgArgb Foreground 0xAARRGGBB color.
    /// @param maxCols Maximum glyph columns to draw before clipping.
    /// @returns Number of glyph columns drawn.
    public func DrawBuf(
        bufBase uint64,
        surfW uint32,
        surfH uint32,
        px uint32,
        py uint32,
        text[]uint8,
        offset int32,
        length int32,
        scale uint32,
        fgArgb uint32,
        maxCols int32
    ) int32 {
        let s = if scale == 0U {
            1U
        } else {
            scale
        }
        let step = GlyphWidth * s
        var drawn int32 = 0
        var i int32 = 0
        while i < length && drawn < maxCols {
            let x = px + (uint32(drawn) * step)
            if x + step > surfW {
                break
            }
            DrawChar(bufBase, surfW, surfH, x, py, text[offset + i], s, fgArgb)
            drawn = drawn + 1
            i = i + 1
        }
        return drawn
    }

    /// Draws a frozen NativeAOT literal string directly onto a BGRA8888 surface buffer.
    /// @param bufBase Mapped virtual base address of the window swapchain surface.
    /// @param surfW Surface width in pixels.
    /// @param surfH Surface height in pixels.
    /// @param px Starting X coordinate in pixels.
    /// @param py Starting Y coordinate in pixels.
    /// @param text Frozen string literal to draw.
    /// @param scale Integer HiDPI pixel scale (1 or 2).
    /// @param fgArgb Foreground 0xAARRGGBB color.
    /// @returns Ending X pixel coordinate after the drawn string.
    public func DrawLiteral(
        bufBase uint64,
        surfW uint32,
        surfH uint32,
        px uint32,
        py uint32,
        text string,
        scale uint32,
        fgArgb uint32
    ) uint32 {
        let s = if scale == 0U {
            1U
        } else {
            scale
        }
        let step = GlyphWidth * s
        var x = px
        var i int32 = 0
        let n = text.Length
        while i < n {
            if x + step > surfW {
                break
            }
            let c = uint32(text[i])
            if c >= 0x20U && c <= 0x7EU {
                DrawChar(bufBase, surfW, surfH, x, py, uint8(c), s, fgArgb)
            }
            x = x + step
            i = i + 1
        }
        return x
    }

    /// Packs 8 glyph scanline rows (0..7) into one 64-bit little-endian bitmap word.
    /// @param r0 Top row byte.
    /// @param r1 Row 1 byte.
    /// @param r2 Row 2 byte.
    /// @param r3 Row 3 byte.
    /// @param r4 Row 4 byte.
    /// @param r5 Row 5 byte.
    /// @param r6 Row 6 byte.
    /// @param r7 Row 7 byte.
    /// @returns Packed 64-bit bitmap word.
    private func Pack8(
        r0 uint64,
        r1 uint64,
        r2 uint64,
        r3 uint64,
        r4 uint64,
        r5 uint64,
        r6 uint64,
        r7 uint64
    ) uint64 -> r0 | (r1 << 8) | (r2 << 16) | (r3 << 24) | (r4 << 32) | (r5 << 40) | (r6 << 48) | (r7 << 56)

    /// Returns rows 0..7 of the 8x16 bitmap for printable ASCII code <paramref name="ch"/>.
    /// @param ch Printable ASCII byte (0x21..0x7E).
    /// @returns Packed 8-byte bitmap for the top half of the glyph.
    private func GlyphTop64(ch uint8) uint64 {
        switch ch {
            case 0x21U {
                return Pack8(0x00UL, 0x00UL, 0x18UL, 0x3CUL, 0x3CUL, 0x18UL, 0x18UL, 0x18UL)
            }
            case 0x22U {
                return Pack8(0x00UL, 0x66UL, 0x66UL, 0x66UL, 0x24UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x23U {
                return Pack8(0x00UL, 0x00UL, 0x00UL, 0x36UL, 0x36UL, 0x7FUL, 0x36UL, 0x36UL)
            }
            case 0x24U {
                return Pack8(0x00UL, 0x18UL, 0x18UL, 0x3EUL, 0x60UL, 0x60UL, 0x3CUL, 0x06UL)
            }
            case 0x25U {
                return Pack8(0x00UL, 0x00UL, 0x60UL, 0x62UL, 0x04UL, 0x08UL, 0x10UL, 0x20UL)
            }
            case 0x26U {
                return Pack8(0x00UL, 0x00UL, 0x1CUL, 0x36UL, 0x36UL, 0x1CUL, 0x38UL, 0x6CUL)
            }
            case 0x27U {
                return Pack8(0x00UL, 0x18UL, 0x18UL, 0x18UL, 0x30UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x28U {
                return Pack8(0x00UL, 0x00UL, 0x0CUL, 0x18UL, 0x30UL, 0x30UL, 0x30UL, 0x30UL)
            }
            case 0x29U {
                return Pack8(0x00UL, 0x00UL, 0x30UL, 0x18UL, 0x0CUL, 0x0CUL, 0x0CUL, 0x0CUL)
            }
            case 0x2AU {
                return Pack8(0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x66UL, 0x3CUL, 0xFFUL, 0x3CUL)
            }
            case 0x2BU {
                return Pack8(0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x18UL, 0x18UL, 0x7EUL, 0x18UL)
            }
            case 0x2CU {
                return Pack8(0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x2DU {
                return Pack8(0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x7EUL)
            }
            case 0x2EU {
                return Pack8(0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x2FU {
                return Pack8(0x00UL, 0x00UL, 0x02UL, 0x04UL, 0x08UL, 0x08UL, 0x10UL, 0x10UL)
            }
            case 0x30U {
                return Pack8(0x00UL, 0x00UL, 0x3CUL, 0x66UL, 0x66UL, 0x6EUL, 0x76UL, 0x66UL)
            }
            case 0x31U {
                return Pack8(0x00UL, 0x00UL, 0x18UL, 0x38UL, 0x78UL, 0x18UL, 0x18UL, 0x18UL)
            }
            case 0x32U {
                return Pack8(0x00UL, 0x00UL, 0x3CUL, 0x66UL, 0x06UL, 0x06UL, 0x0CUL, 0x18UL)
            }
            case 0x33U {
                return Pack8(0x00UL, 0x00UL, 0x3CUL, 0x66UL, 0x06UL, 0x06UL, 0x1CUL, 0x06UL)
            }
            case 0x34U {
                return Pack8(0x00UL, 0x00UL, 0x0CUL, 0x1CUL, 0x3CUL, 0x6CUL, 0xCCUL, 0xFEUL)
            }
            case 0x35U {
                return Pack8(0x00UL, 0x00UL, 0x7EUL, 0x60UL, 0x60UL, 0x7CUL, 0x06UL, 0x06UL)
            }
            case 0x36U {
                return Pack8(0x00UL, 0x00UL, 0x1CUL, 0x30UL, 0x60UL, 0x7CUL, 0x66UL, 0x66UL)
            }
            case 0x37U {
                return Pack8(0x00UL, 0x00UL, 0x7EUL, 0x66UL, 0x06UL, 0x0CUL, 0x18UL, 0x18UL)
            }
            case 0x38U {
                return Pack8(0x00UL, 0x00UL, 0x3CUL, 0x66UL, 0x66UL, 0x3CUL, 0x66UL, 0x66UL)
            }
            case 0x39U {
                return Pack8(0x00UL, 0x00UL, 0x3CUL, 0x66UL, 0x66UL, 0x3EUL, 0x06UL, 0x0CUL)
            }
            case 0x3AU {
                return Pack8(0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x18UL, 0x18UL, 0x00UL, 0x00UL)
            }
            case 0x3BU {
                return Pack8(0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x18UL, 0x18UL, 0x00UL, 0x00UL)
            }
            case 0x3CU {
                return Pack8(0x00UL, 0x00UL, 0x00UL, 0x06UL, 0x0CUL, 0x18UL, 0x30UL, 0x60UL)
            }
            case 0x3DU {
                return Pack8(0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x7EUL, 0x00UL, 0x00UL)
            }
            case 0x3EU {
                return Pack8(0x00UL, 0x00UL, 0x00UL, 0x60UL, 0x30UL, 0x18UL, 0x0CUL, 0x06UL)
            }
            case 0x3FU {
                return Pack8(0x00UL, 0x00UL, 0x3CUL, 0x66UL, 0x06UL, 0x0CUL, 0x18UL, 0x18UL)
            }
            case 0x40U {
                return Pack8(0x00UL, 0x00UL, 0x3CUL, 0x66UL, 0x6EUL, 0x6EUL, 0x6EUL, 0x6CUL)
            }
            case 0x41U {
                return Pack8(0x00UL, 0x00UL, 0x18UL, 0x3CUL, 0x66UL, 0x66UL, 0x7EUL, 0x66UL)
            }
            case 0x42U {
                return Pack8(0x00UL, 0x00UL, 0x7CUL, 0x66UL, 0x66UL, 0x7CUL, 0x66UL, 0x66UL)
            }
            case 0x43U {
                return Pack8(0x00UL, 0x00UL, 0x3CUL, 0x66UL, 0x60UL, 0x60UL, 0x60UL, 0x60UL)
            }
            case 0x44U {
                return Pack8(0x00UL, 0x00UL, 0x78UL, 0x6CUL, 0x66UL, 0x66UL, 0x66UL, 0x66UL)
            }
            case 0x45U {
                return Pack8(0x00UL, 0x00UL, 0x7EUL, 0x60UL, 0x60UL, 0x7CUL, 0x60UL, 0x60UL)
            }
            case 0x46U {
                return Pack8(0x00UL, 0x00UL, 0x7EUL, 0x60UL, 0x60UL, 0x7CUL, 0x60UL, 0x60UL)
            }
            case 0x47U {
                return Pack8(0x00UL, 0x00UL, 0x3CUL, 0x66UL, 0x60UL, 0x60UL, 0x6EUL, 0x66UL)
            }
            case 0x48U {
                return Pack8(0x00UL, 0x00UL, 0x66UL, 0x66UL, 0x66UL, 0x7EUL, 0x66UL, 0x66UL)
            }
            case 0x49U {
                return Pack8(0x00UL, 0x00UL, 0x3CUL, 0x18UL, 0x18UL, 0x18UL, 0x18UL, 0x18UL)
            }
            case 0x4AU {
                return Pack8(0x00UL, 0x00UL, 0x1EUL, 0x0CUL, 0x0CUL, 0x0CUL, 0x0CUL, 0x0CUL)
            }
            case 0x4BU {
                return Pack8(0x00UL, 0x00UL, 0x66UL, 0x6CUL, 0x78UL, 0x70UL, 0x78UL, 0x6CUL)
            }
            case 0x4CU {
                return Pack8(0x00UL, 0x00UL, 0x60UL, 0x60UL, 0x60UL, 0x60UL, 0x60UL, 0x60UL)
            }
            case 0x4DU {
                return Pack8(0x00UL, 0x00UL, 0xC6UL, 0xEEUL, 0xFEUL, 0xD6UL, 0xC6UL, 0xC6UL)
            }
            case 0x4EU {
                return Pack8(0x00UL, 0x00UL, 0x66UL, 0x76UL, 0x7EUL, 0x7EUL, 0x6EUL, 0x66UL)
            }
            case 0x4FU {
                return Pack8(0x00UL, 0x00UL, 0x3CUL, 0x66UL, 0x66UL, 0x66UL, 0x66UL, 0x66UL)
            }
            case 0x50U {
                return Pack8(0x00UL, 0x00UL, 0x7CUL, 0x66UL, 0x66UL, 0x7CUL, 0x60UL, 0x60UL)
            }
            case 0x51U {
                return Pack8(0x00UL, 0x00UL, 0x3CUL, 0x66UL, 0x66UL, 0x66UL, 0x66UL, 0x66UL)
            }
            case 0x52U {
                return Pack8(0x00UL, 0x00UL, 0x7CUL, 0x66UL, 0x66UL, 0x7CUL, 0x6CUL, 0x66UL)
            }
            case 0x53U {
                return Pack8(0x00UL, 0x00UL, 0x3CUL, 0x66UL, 0x60UL, 0x3CUL, 0x06UL, 0x06UL)
            }
            case 0x54U {
                return Pack8(0x00UL, 0x00UL, 0x7EUL, 0x18UL, 0x18UL, 0x18UL, 0x18UL, 0x18UL)
            }
            case 0x55U {
                return Pack8(0x00UL, 0x00UL, 0x66UL, 0x66UL, 0x66UL, 0x66UL, 0x66UL, 0x66UL)
            }
            case 0x56U {
                return Pack8(0x00UL, 0x00UL, 0x66UL, 0x66UL, 0x66UL, 0x66UL, 0x66UL, 0x66UL)
            }
            case 0x57U {
                return Pack8(0x00UL, 0x00UL, 0xC6UL, 0xC6UL, 0xC6UL, 0xC6UL, 0xD6UL, 0xD6UL)
            }
            case 0x58U {
                return Pack8(0x00UL, 0x00UL, 0x66UL, 0x66UL, 0x3CUL, 0x18UL, 0x3CUL, 0x66UL)
            }
            case 0x59U {
                return Pack8(0x00UL, 0x00UL, 0x66UL, 0x66UL, 0x66UL, 0x3CUL, 0x18UL, 0x18UL)
            }
            case 0x5AU {
                return Pack8(0x00UL, 0x00UL, 0x7EUL, 0x06UL, 0x0CUL, 0x18UL, 0x30UL, 0x60UL)
            }
            case 0x5BU {
                return Pack8(0x00UL, 0x00UL, 0x3CUL, 0x30UL, 0x30UL, 0x30UL, 0x30UL, 0x30UL)
            }
            case 0x5CU {
                return Pack8(0x00UL, 0x00UL, 0x40UL, 0x20UL, 0x10UL, 0x10UL, 0x08UL, 0x08UL)
            }
            case 0x5DU {
                return Pack8(0x00UL, 0x00UL, 0x3CUL, 0x0CUL, 0x0CUL, 0x0CUL, 0x0CUL, 0x0CUL)
            }
            case 0x5EU {
                return Pack8(0x00UL, 0x18UL, 0x3CUL, 0x66UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x5FU {
                return Pack8(0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x60U {
                return Pack8(0x00UL, 0x30UL, 0x18UL, 0x0CUL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x61U {
                return Pack8(0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x3CUL, 0x06UL, 0x3EUL)
            }
            case 0x62U {
                return Pack8(0x00UL, 0x00UL, 0x60UL, 0x60UL, 0x60UL, 0x7CUL, 0x66UL, 0x66UL)
            }
            case 0x63U {
                return Pack8(0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x3CUL, 0x66UL, 0x60UL)
            }
            case 0x64U {
                return Pack8(0x00UL, 0x00UL, 0x06UL, 0x06UL, 0x06UL, 0x3EUL, 0x66UL, 0x66UL)
            }
            case 0x65U {
                return Pack8(0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x3CUL, 0x66UL, 0x7EUL)
            }
            case 0x66U {
                return Pack8(0x00UL, 0x00UL, 0x1CUL, 0x30UL, 0x30UL, 0x7CUL, 0x30UL, 0x30UL)
            }
            case 0x67U {
                return Pack8(0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x3EUL, 0x66UL, 0x66UL)
            }
            case 0x68U {
                return Pack8(0x00UL, 0x00UL, 0x60UL, 0x60UL, 0x60UL, 0x7CUL, 0x66UL, 0x66UL)
            }
            case 0x69U {
                return Pack8(0x00UL, 0x00UL, 0x18UL, 0x00UL, 0x00UL, 0x38UL, 0x18UL, 0x18UL)
            }
            case 0x6AU {
                return Pack8(0x00UL, 0x00UL, 0x0CUL, 0x00UL, 0x00UL, 0x1CUL, 0x0CUL, 0x0CUL)
            }
            case 0x6BU {
                return Pack8(0x00UL, 0x00UL, 0x60UL, 0x60UL, 0x60UL, 0x66UL, 0x6CUL, 0x78UL)
            }
            case 0x6CU {
                return Pack8(0x00UL, 0x00UL, 0x38UL, 0x18UL, 0x18UL, 0x18UL, 0x18UL, 0x18UL)
            }
            case 0x6DU {
                return Pack8(0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0xECUL, 0xFEUL, 0xD6UL)
            }
            case 0x6EU {
                return Pack8(0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x7CUL, 0x66UL, 0x66UL)
            }
            case 0x6FU {
                return Pack8(0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x3CUL, 0x66UL, 0x66UL)
            }
            case 0x70U {
                return Pack8(0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x7CUL, 0x66UL, 0x66UL)
            }
            case 0x71U {
                return Pack8(0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x3EUL, 0x66UL, 0x66UL)
            }
            case 0x72U {
                return Pack8(0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x6EUL, 0x76UL, 0x60UL)
            }
            case 0x73U {
                return Pack8(0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x3EUL, 0x60UL, 0x3CUL)
            }
            case 0x74U {
                return Pack8(0x00UL, 0x00UL, 0x18UL, 0x18UL, 0x7EUL, 0x18UL, 0x18UL, 0x18UL)
            }
            case 0x75U {
                return Pack8(0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x66UL, 0x66UL, 0x66UL)
            }
            case 0x76U {
                return Pack8(0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x66UL, 0x66UL, 0x66UL)
            }
            case 0x77U {
                return Pack8(0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0xC6UL, 0xC6UL, 0xD6UL)
            }
            case 0x78U {
                return Pack8(0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x66UL, 0x3CUL, 0x18UL)
            }
            case 0x79U {
                return Pack8(0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x66UL, 0x66UL, 0x66UL)
            }
            case 0x7AU {
                return Pack8(0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x7EUL, 0x0CUL, 0x18UL)
            }
            case 0x7BU {
                return Pack8(0x00UL, 0x00UL, 0x0EUL, 0x18UL, 0x18UL, 0x18UL, 0x70UL, 0x18UL)
            }
            case 0x7CU {
                return Pack8(0x00UL, 0x18UL, 0x18UL, 0x18UL, 0x18UL, 0x18UL, 0x18UL, 0x18UL)
            }
            case 0x7DU {
                return Pack8(0x00UL, 0x00UL, 0x70UL, 0x18UL, 0x18UL, 0x18UL, 0x0EUL, 0x18UL)
            }
            case 0x7EU {
                return Pack8(0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x36UL, 0x6CUL, 0x00UL)
            }
            default {
                return 0UL
            }
        }
    }

    /// Returns rows 8..15 of the 8x16 bitmap for printable ASCII code <paramref name="ch"/>.
    /// @param ch Printable ASCII byte (0x21..0x7E).
    /// @returns Packed 8-byte bitmap for the bottom half of the glyph.
    private func GlyphBottom64(ch uint8) uint64 {
        switch ch {
            case 0x21U {
                return Pack8(0x18UL, 0x00UL, 0x18UL, 0x18UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x22U {
                return Pack8(0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x23U {
                return Pack8(0x7FUL, 0x36UL, 0x36UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x24U {
                return Pack8(0x06UL, 0x7CUL, 0x18UL, 0x18UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x25U {
                return Pack8(0x46UL, 0x46UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x26U {
                return Pack8(0x66UL, 0x6CUL, 0x3BUL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x27U {
                return Pack8(0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x28U {
                return Pack8(0x30UL, 0x30UL, 0x18UL, 0x0CUL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x29U {
                return Pack8(0x0CUL, 0x0CUL, 0x18UL, 0x30UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x2AU {
                return Pack8(0x66UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x2BU {
                return Pack8(0x18UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x2CU {
                return Pack8(0x00UL, 0x00UL, 0x18UL, 0x18UL, 0x30UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x2DU {
                return Pack8(0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x2EU {
                return Pack8(0x00UL, 0x00UL, 0x18UL, 0x18UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x2FU {
                return Pack8(0x20UL, 0x20UL, 0x40UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x30U {
                return Pack8(0x66UL, 0x66UL, 0x66UL, 0x3CUL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x31U {
                return Pack8(0x18UL, 0x18UL, 0x18UL, 0x7EUL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x32U {
                return Pack8(0x30UL, 0x60UL, 0x60UL, 0x7EUL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x33U {
                return Pack8(0x06UL, 0x06UL, 0x66UL, 0x3CUL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x34U {
                return Pack8(0x0CUL, 0x0CUL, 0x0CUL, 0x0CUL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x35U {
                return Pack8(0x06UL, 0x06UL, 0x66UL, 0x3CUL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x36U {
                return Pack8(0x66UL, 0x66UL, 0x66UL, 0x3CUL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x37U {
                return Pack8(0x30UL, 0x30UL, 0x30UL, 0x30UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x38U {
                return Pack8(0x66UL, 0x66UL, 0x66UL, 0x3CUL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x39U {
                return Pack8(0x18UL, 0x30UL, 0x60UL, 0x38UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x3AU {
                return Pack8(0x00UL, 0x18UL, 0x18UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x3BU {
                return Pack8(0x00UL, 0x18UL, 0x18UL, 0x30UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x3CU {
                return Pack8(0x30UL, 0x18UL, 0x0CUL, 0x06UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x3DU {
                return Pack8(0x7EUL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x3EU {
                return Pack8(0x0CUL, 0x18UL, 0x30UL, 0x60UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x3FU {
                return Pack8(0x18UL, 0x00UL, 0x18UL, 0x18UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x40U {
                return Pack8(0x60UL, 0x60UL, 0x66UL, 0x3CUL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x41U {
                return Pack8(0x66UL, 0x66UL, 0x66UL, 0x66UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x42U {
                return Pack8(0x66UL, 0x66UL, 0x66UL, 0x7CUL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x43U {
                return Pack8(0x60UL, 0x60UL, 0x66UL, 0x3CUL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x44U {
                return Pack8(0x66UL, 0x66UL, 0x6CUL, 0x78UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x45U {
                return Pack8(0x60UL, 0x60UL, 0x60UL, 0x7EUL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x46U {
                return Pack8(0x60UL, 0x60UL, 0x60UL, 0x60UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x47U {
                return Pack8(0x66UL, 0x66UL, 0x66UL, 0x3EUL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x48U {
                return Pack8(0x66UL, 0x66UL, 0x66UL, 0x66UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x49U {
                return Pack8(0x18UL, 0x18UL, 0x18UL, 0x3CUL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x4AU {
                return Pack8(0x0CUL, 0x6CUL, 0x6CUL, 0x38UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x4BU {
                return Pack8(0x66UL, 0x66UL, 0x66UL, 0x66UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x4CU {
                return Pack8(0x60UL, 0x60UL, 0x60UL, 0x7EUL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x4DU {
                return Pack8(0xC6UL, 0xC6UL, 0xC6UL, 0xC6UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x4EU {
                return Pack8(0x66UL, 0x66UL, 0x66UL, 0x66UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x4FU {
                return Pack8(0x66UL, 0x66UL, 0x66UL, 0x3CUL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x50U {
                return Pack8(0x60UL, 0x60UL, 0x60UL, 0x60UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x51U {
                return Pack8(0x66UL, 0x6EUL, 0x6CUL, 0x36UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x52U {
                return Pack8(0x66UL, 0x66UL, 0x66UL, 0x66UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x53U {
                return Pack8(0x06UL, 0x06UL, 0x66UL, 0x3CUL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x54U {
                return Pack8(0x18UL, 0x18UL, 0x18UL, 0x18UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x55U {
                return Pack8(0x66UL, 0x66UL, 0x66UL, 0x3CUL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x56U {
                return Pack8(0x66UL, 0x3CUL, 0x3CUL, 0x18UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x57U {
                return Pack8(0xFEUL, 0xFEUL, 0xEEUL, 0xC6UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x58U {
                return Pack8(0x66UL, 0x66UL, 0x66UL, 0x66UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x59U {
                return Pack8(0x18UL, 0x18UL, 0x18UL, 0x18UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x5AU {
                return Pack8(0x60UL, 0x60UL, 0x60UL, 0x7EUL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x5BU {
                return Pack8(0x30UL, 0x30UL, 0x30UL, 0x3CUL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x5CU {
                return Pack8(0x04UL, 0x04UL, 0x02UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x5DU {
                return Pack8(0x0CUL, 0x0CUL, 0x0CUL, 0x3CUL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x5EU {
                return Pack8(0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x5FU {
                return Pack8(0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x7EUL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x60U {
                return Pack8(0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x61U {
                return Pack8(0x66UL, 0x66UL, 0x66UL, 0x3EUL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x62U {
                return Pack8(0x66UL, 0x66UL, 0x66UL, 0x7CUL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x63U {
                return Pack8(0x60UL, 0x60UL, 0x66UL, 0x3CUL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x64U {
                return Pack8(0x66UL, 0x66UL, 0x66UL, 0x3EUL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x65U {
                return Pack8(0x60UL, 0x60UL, 0x66UL, 0x3CUL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x66U {
                return Pack8(0x30UL, 0x30UL, 0x30UL, 0x30UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x67U {
                return Pack8(0x66UL, 0x3EUL, 0x06UL, 0x66UL, 0x3CUL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x68U {
                return Pack8(0x66UL, 0x66UL, 0x66UL, 0x66UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x69U {
                return Pack8(0x18UL, 0x18UL, 0x18UL, 0x3CUL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x6AU {
                return Pack8(0x0CUL, 0x0CUL, 0x0CUL, 0x6CUL, 0x38UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x6BU {
                return Pack8(0x78UL, 0x6CUL, 0x66UL, 0x66UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x6CU {
                return Pack8(0x18UL, 0x18UL, 0x18UL, 0x3CUL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x6DU {
                return Pack8(0xD6UL, 0xD6UL, 0xD6UL, 0xC6UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x6EU {
                return Pack8(0x66UL, 0x66UL, 0x66UL, 0x66UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x6FU {
                return Pack8(0x66UL, 0x66UL, 0x66UL, 0x3CUL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x70U {
                return Pack8(0x66UL, 0x7CUL, 0x60UL, 0x60UL, 0x60UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x71U {
                return Pack8(0x66UL, 0x3EUL, 0x06UL, 0x06UL, 0x06UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x72U {
                return Pack8(0x60UL, 0x60UL, 0x60UL, 0x60UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x73U {
                return Pack8(0x06UL, 0x06UL, 0x66UL, 0x3CUL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x74U {
                return Pack8(0x18UL, 0x18UL, 0x18UL, 0x0EUL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x75U {
                return Pack8(0x66UL, 0x66UL, 0x66UL, 0x3EUL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x76U {
                return Pack8(0x66UL, 0x3CUL, 0x3CUL, 0x18UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x77U {
                return Pack8(0xD6UL, 0xFEUL, 0x6CUL, 0x44UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x78U {
                return Pack8(0x18UL, 0x3CUL, 0x66UL, 0x66UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x79U {
                return Pack8(0x66UL, 0x3EUL, 0x06UL, 0x66UL, 0x3CUL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x7AU {
                return Pack8(0x30UL, 0x60UL, 0x60UL, 0x7EUL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x7BU {
                return Pack8(0x18UL, 0x18UL, 0x18UL, 0x0EUL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x7CU {
                return Pack8(0x18UL, 0x18UL, 0x18UL, 0x18UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x7DU {
                return Pack8(0x18UL, 0x18UL, 0x18UL, 0x70UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            case 0x7EU {
                return Pack8(0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL)
            }
            default {
                return 0UL
            }
        }
    }
}
