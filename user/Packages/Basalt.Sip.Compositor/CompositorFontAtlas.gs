package Basalt.Sip.Compositor

import Basalt.Sip.Common

/// Pre-bakes a standalone anti-aliased R8_UNORM ASCII glyph atlas VMO for UI.COMP title-bar typography without any Base OS console dependency.
public shared class CompositorFontAtlas {
    /// Number of glyph columns packed horizontally in the R8_UNORM atlas (16 cells per row).
    public const AtlasCols uint32 = 16U

    /// Number of glyph rows packed vertically in the R8_UNORM atlas (6 rows covering ASCII 0x20..0x7F).
    public const AtlasRows uint32 = 6U

    /// Base glyph cell width in pixels at 1x UI scale.
    public const BaseCellW uint32 = 8U

    /// Base glyph cell height in pixels at 1x UI scale.
    public const BaseCellH uint32 = 12U

    /// Virtual scratch address used briefly while baking the R8_UNORM atlas VMO.
    private const BakeScratchBase uint64 = 0x0000008002140000UL

    /// Active scaled glyph cell width in pixels.
    public var CellWidth uint32 = 8U

    /// Active scaled glyph cell height in pixels.
    public var CellHeight uint32 = 12U

    /// Total R8_UNORM atlas width in pixels.
    public var AtlasWidth uint32 = 128U

    /// Total R8_UNORM atlas height in pixels.
    public var AtlasHeight uint32 = 72U

    /// Page-aligned byte length of the allocated atlas VMO.
    public var AtlasByteLength uint64 = 12288UL

    /// Allocates and bakes an anti-aliased R8_UNORM ASCII glyph atlas VMO scaled by <paramref name="uiScale"/>.
    /// @param uiScale Integer HiDPI UI scale factor (1 or 2).
    /// @param outAtlasVmo Receives the created root VMO handle on success, or 0 on failure.
    /// @returns True when the R8_UNORM glyph atlas was allocated and baked cleanly.
    public func CreateAtlasVmo(uiScale uint32, out outAtlasVmo uint64) bool {
        outAtlasVmo = 0UL
        let scale = if uiScale >= 2U {
            2U
        } else {
            1U
        }
        CellWidth = BaseCellW * scale
        CellHeight = BaseCellH * scale
        AtlasWidth = AtlasCols * CellWidth
        AtlasHeight = AtlasRows * CellHeight
        let rawBytes = uint64(AtlasWidth) * uint64(AtlasHeight)
        AtlasByteLength = (rawBytes + 4095UL) & 0xFFFFFFFFFFFFF000UL

        var vmo uint64 = 0UL
        var mapped uint64 = 0UL
        if SipAbi.VmoCreate(AtlasByteLength, out vmo) != 0L {
            return false
        }
        if SipAbi.VmoMap(0UL, vmo, BakeScratchBase, 0UL, AtlasByteLength, SipAbi.ProtReadWrite, out mapped) != 0L {
            let _ = SipAbi.CapRevoke(vmo, 1UL)
            return false
        }

        SipAbi.MemZero(BakeScratchBase, AtlasByteLength)

        var code uint32 = 0x20U
        while code < 0x7FU {
            let idx = code - 0x20U
            let cellX = (idx & 15U) * CellWidth
            let cellY = (idx >> 4) * CellHeight
            BakeGlyphAa(BakeScratchBase, AtlasWidth, cellX, cellY, scale, code)
            code = code + 1U
        }

        SipAbi.MemoryFence()
        let _ = SipAbi.VmoUnmap(0UL, vmo, BakeScratchBase, 0UL, AtlasByteLength)
        outAtlasVmo = vmo
        return true
    }

    /// Emits VkCmdBlitAlphaMask packets rendering up to 16 inline ASCII title characters into <paramref name="cmdBuf"/>.
    /// @param cmdBuf Writable command buffer virtual base address.
    /// @param cursor Current command buffer byte cursor updated in place.
    /// @param cmdLimit Exclusive upper byte bound reserving room for VkCmdEndRendering.
    /// @param atlasImgId Registered GPU.VK R8_UNORM glyph atlas image identifier.
    /// @param startX Left pixel X coordinate for the first glyph.
    /// @param startY Top pixel Y coordinate for the glyph baseline box.
    /// @param maxWidth Maximum pixel width available before truncating.
    /// @param title0 First 8-byte little-endian ASCII title word.
    /// @param title1 Second 8-byte little-endian ASCII title word.
    /// @param colorBgra 32-bit B8G8R8A8 foreground text color.
    public func EmitInlineTitle(
        cmdBuf uint64,
        ref cursor uint64,
        cmdLimit uint64,
        atlasImgId uint32,
        startX int32,
        startY int32,
        maxWidth uint32,
        title0 uint64,
        title1 uint64,
        colorBgra uint32
    ) void {
        if atlasImgId == 0U || maxWidth < CellWidth {
            return
        }
        let effTitle0 = if title0 == 0UL && title1 == 0UL {
            0x0000574F444E4957UL
        } else {
            title0
        }
        let effTitle1 = if title0 == 0UL && title1 == 0UL {
            0UL
        } else {
            title1
        }

        var drawnW uint32 = 0U
        var i uint32 = 0U
        while i < 16U {
            if (drawnW + CellWidth) > maxWidth || (cursor + 40UL) > cmdLimit {
                break
            }
            let raw = if i < 8U {
                uint32((effTitle0 >> int32(i * 8U)) & 0xFFUL)
            } else {
                uint32((effTitle1 >> int32((i - 8U) * 8U)) & 0xFFUL)
            }
            if raw == 0U {
                break
            }
            if raw > 0x20U && raw < 0x7FU {
                let idx = raw - 0x20U
                let srcX = (idx & 15U) * CellWidth
                let srcY = (idx >> 4) * CellHeight
                cursor = VulkanCapsuleProtocol.WriteCmdBlitAlphaMask(
                    cmdBuf,
                    cursor,
                    atlasImgId,
                    colorBgra,
                    srcX,
                    srcY,
                    startX + int32(drawnW),
                    startY,
                    CellWidth,
                    CellHeight
                )
            }
            drawnW = drawnW + CellWidth
            i = i + 1U
        }
    }

    /// Bakes one 5x7 vector-smoothed glyph into the R8_UNORM atlas with anti-aliased diagonal and subpixel edge coverage.
    /// @param atlasBase Writable atlas VMO base address.
    /// @param atlasStride Atlas row stride in bytes.
    /// @param cellX Target cell left X coordinate.
    /// @param cellY Target cell top Y coordinate.
    /// @param scale Integer HiDPI UI scale factor (1 or 2).
    /// @param code ASCII character code (0x20..0x7E).
    private func BakeGlyphAa(
        atlasBase uint64,
        atlasStride uint32,
        cellX uint32,
        cellY uint32,
        scale uint32,
        code uint32
    ) void {
        let ch = if code >= 0x61U && code <= 0x7AU {
            code - 0x20U
        } else {
            code
        }
        let bits = GlyphBits5x7(ch)
        if bits == 0UL {
            return
        }
        let offX = 1U * scale
        let offY = 2U * scale
        let stride64 = uint64(atlasStride)

        var row uint32 = 0U
        while row < 7U {
            var col uint32 = 0U
            while col < 5U {
                let on = SampleGlyphBit(bits, col, row)
                let up = row > 0U && SampleGlyphBit(bits, col, row - 1U)
                let dn = row < 6U && SampleGlyphBit(bits, col, row + 1U)
                let lt = col > 0U && SampleGlyphBit(bits, col - 1U, row)
                let rt = col < 4U && SampleGlyphBit(bits, col + 1U, row)

                if scale == 1U {
                    var cov uint32 = 0U
                    if on {
                        cov = 248U
                    } else if (up && lt) || (up && rt) || (dn && lt) || (dn && rt) {
                        cov = 96U
                    }
                    if cov > 0U {
                        let px = cellX + offX + col
                        let py = cellY + offY + row
                        SipAbi.WriteU8(atlasBase + (uint64(py) * stride64) + uint64(px), uint8(cov))
                    }
                } else {
                    var sy uint32 = 0U
                    while sy < 2U {
                        var sx uint32 = 0U
                        while sx < 2U {
                            var cov uint32 = 0U
                            if on {
                                cov = 255U
                            } else {
                                let nearV = if sy == 0U {
                                    up
                                } else {
                                    dn
                                }
                                let nearH = if sx == 0U {
                                    lt
                                } else {
                                    rt
                                }
                                if nearV && nearH {
                                    cov = 152U
                                } else if nearV || nearH {
                                    cov = 42U
                                }
                            }
                            if cov > 0U {
                                let px = cellX + offX + (col * 2U) + sx
                                let py = cellY + offY + (row * 2U) + sy
                                SipAbi.WriteU8(atlasBase + (uint64(py) * stride64) + uint64(px), uint8(cov))
                            }
                            sx = sx + 1U
                        }
                        sy = sy + 1U
                    }
                }
                col = col + 1U
            }
            row = row + 1U
        }
    }

    /// Samples one bit from a packed 35-bit 5x7 glyph bitmap.
    /// @param bits Packed 35-bit bitmap (row 0 in lowest 5 bits, bit 4 = left column).
    /// @param col Column index (0..4).
    /// @param row Row index (0..6).
    /// @returns True when the glyph stroke covers (col, row).
    private func SampleGlyphBit(bits uint64, col uint32, row uint32) bool {
        let shift = int32((row * 5U) + (4U - col))
        return ((bits >> shift) & 1UL) != 0UL
    }

    /// Packs seven 5-bit rows into a 35-bit glyph bitmap.
    /// @param r0 Row 0 mask (bits 4..0).
    /// @param r1 Row 1 mask.
    /// @param r2 Row 2 mask.
    /// @param r3 Row 3 mask.
    /// @param r4 Row 4 mask.
    /// @param r5 Row 5 mask.
    /// @param r6 Row 6 mask.
    /// @returns Packed 35-bit glyph mask.
    private func Pack5x7(r0 uint64, r1 uint64, r2 uint64, r3 uint64, r4 uint64, r5 uint64, r6 uint64) uint64 ->
    (r0 & 31UL) |
    ((r1 & 31UL) << 5) |
    ((r2 & 31UL) << 10) |
    ((r3 & 31UL) << 15) |
    ((r4 & 31UL) << 20) |
    ((r5 & 31UL) << 25) |
    ((r6 & 31UL) << 30)

    /// Returns the compact 35-bit 5x7 geometric sans-serif bitmap for uppercase ASCII, digits, and punctuation.
    /// @param ch Uppercase ASCII character code (0x21..0x5F).
    /// @returns Packed 35-bit bitmap, or 0 for blank space.
    private func GlyphBits5x7(ch uint32) uint64 {
        if ch == 0x41U {
            return Pack5x7(0x0EUL, 0x11UL, 0x11UL, 0x1FUL, 0x11UL, 0x11UL, 0x11UL)
        }
        if ch == 0x42U {
            return Pack5x7(0x1EUL, 0x11UL, 0x11UL, 0x1EUL, 0x11UL, 0x11UL, 0x1EUL)
        }
        if ch == 0x43U {
            return Pack5x7(0x0EUL, 0x11UL, 0x10UL, 0x10UL, 0x10UL, 0x11UL, 0x0EUL)
        }
        if ch == 0x44U {
            return Pack5x7(0x1CUL, 0x12UL, 0x11UL, 0x11UL, 0x11UL, 0x12UL, 0x1CUL)
        }
        if ch == 0x45U {
            return Pack5x7(0x1FUL, 0x10UL, 0x10UL, 0x1EUL, 0x10UL, 0x10UL, 0x1FUL)
        }
        if ch == 0x46U {
            return Pack5x7(0x1FUL, 0x10UL, 0x10UL, 0x1EUL, 0x10UL, 0x10UL, 0x10UL)
        }
        if ch == 0x47U {
            return Pack5x7(0x0EUL, 0x11UL, 0x10UL, 0x17UL, 0x11UL, 0x11UL, 0x0FUL)
        }
        if ch == 0x48U {
            return Pack5x7(0x11UL, 0x11UL, 0x11UL, 0x1FUL, 0x11UL, 0x11UL, 0x11UL)
        }
        if ch == 0x49U {
            return Pack5x7(0x0EUL, 0x04UL, 0x04UL, 0x04UL, 0x04UL, 0x04UL, 0x0EUL)
        }
        if ch == 0x4AU {
            return Pack5x7(0x07UL, 0x02UL, 0x02UL, 0x02UL, 0x12UL, 0x12UL, 0x0CUL)
        }
        if ch == 0x4BU {
            return Pack5x7(0x11UL, 0x12UL, 0x14UL, 0x18UL, 0x14UL, 0x12UL, 0x11UL)
        }
        if ch == 0x4CU {
            return Pack5x7(0x10UL, 0x10UL, 0x10UL, 0x10UL, 0x10UL, 0x10UL, 0x1FUL)
        }
        if ch == 0x4DU {
            return Pack5x7(0x11UL, 0x1BUL, 0x15UL, 0x15UL, 0x11UL, 0x11UL, 0x11UL)
        }
        if ch == 0x4EU {
            return Pack5x7(0x11UL, 0x19UL, 0x15UL, 0x13UL, 0x11UL, 0x11UL, 0x11UL)
        }
        if ch == 0x4FU {
            return Pack5x7(0x0EUL, 0x11UL, 0x11UL, 0x11UL, 0x11UL, 0x11UL, 0x0EUL)
        }
        if ch == 0x50U {
            return Pack5x7(0x1EUL, 0x11UL, 0x11UL, 0x1EUL, 0x10UL, 0x10UL, 0x10UL)
        }
        if ch == 0x51U {
            return Pack5x7(0x0EUL, 0x11UL, 0x11UL, 0x11UL, 0x15UL, 0x12UL, 0x0DUL)
        }
        if ch == 0x52U {
            return Pack5x7(0x1EUL, 0x11UL, 0x11UL, 0x1EUL, 0x14UL, 0x12UL, 0x11UL)
        }
        if ch == 0x53U {
            return Pack5x7(0x0FUL, 0x10UL, 0x10UL, 0x0EUL, 0x01UL, 0x01UL, 0x1EUL)
        }
        if ch == 0x54U {
            return Pack5x7(0x1FUL, 0x04UL, 0x04UL, 0x04UL, 0x04UL, 0x04UL, 0x04UL)
        }
        if ch == 0x55U {
            return Pack5x7(0x11UL, 0x11UL, 0x11UL, 0x11UL, 0x11UL, 0x11UL, 0x0EUL)
        }
        if ch == 0x56U {
            return Pack5x7(0x11UL, 0x11UL, 0x11UL, 0x11UL, 0x11UL, 0x0AUL, 0x04UL)
        }
        if ch == 0x57U {
            return Pack5x7(0x11UL, 0x11UL, 0x11UL, 0x15UL, 0x15UL, 0x1BUL, 0x11UL)
        }
        if ch == 0x58U {
            return Pack5x7(0x11UL, 0x11UL, 0x0AUL, 0x04UL, 0x0AUL, 0x11UL, 0x11UL)
        }
        if ch == 0x59U {
            return Pack5x7(0x11UL, 0x11UL, 0x0AUL, 0x04UL, 0x04UL, 0x04UL, 0x04UL)
        }
        if ch == 0x5AU {
            return Pack5x7(0x1FUL, 0x01UL, 0x02UL, 0x04UL, 0x08UL, 0x10UL, 0x1FUL)
        }
        if ch == 0x30U {
            return Pack5x7(0x0EUL, 0x11UL, 0x13UL, 0x15UL, 0x19UL, 0x11UL, 0x0EUL)
        }
        if ch == 0x31U {
            return Pack5x7(0x04UL, 0x0CUL, 0x04UL, 0x04UL, 0x04UL, 0x04UL, 0x0EUL)
        }
        if ch == 0x32U {
            return Pack5x7(0x0EUL, 0x11UL, 0x01UL, 0x06UL, 0x08UL, 0x10UL, 0x1FUL)
        }
        if ch == 0x33U {
            return Pack5x7(0x1EUL, 0x01UL, 0x01UL, 0x0EUL, 0x01UL, 0x01UL, 0x1EUL)
        }
        if ch == 0x34U {
            return Pack5x7(0x02UL, 0x06UL, 0x0AUL, 0x12UL, 0x1FUL, 0x02UL, 0x02UL)
        }
        if ch == 0x35U {
            return Pack5x7(0x1FUL, 0x10UL, 0x1EUL, 0x01UL, 0x01UL, 0x11UL, 0x0EUL)
        }
        if ch == 0x36U {
            return Pack5x7(0x06UL, 0x08UL, 0x10UL, 0x1EUL, 0x11UL, 0x11UL, 0x0EUL)
        }
        if ch == 0x37U {
            return Pack5x7(0x1FUL, 0x01UL, 0x02UL, 0x04UL, 0x08UL, 0x08UL, 0x08UL)
        }
        if ch == 0x38U {
            return Pack5x7(0x0EUL, 0x11UL, 0x11UL, 0x0EUL, 0x11UL, 0x11UL, 0x0EUL)
        }
        if ch == 0x39U {
            return Pack5x7(0x0EUL, 0x11UL, 0x11UL, 0x0FUL, 0x01UL, 0x02UL, 0x0CUL)
        }
        if ch == 0x2EU {
            return Pack5x7(0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x0CUL, 0x0CUL)
        }
        if ch == 0x2DU {
            return Pack5x7(0x00UL, 0x00UL, 0x00UL, 0x1FUL, 0x00UL, 0x00UL, 0x00UL)
        }
        if ch == 0x5FU {
            return Pack5x7(0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x00UL, 0x1FUL)
        }
        if ch == 0x2FU {
            return Pack5x7(0x01UL, 0x01UL, 0x02UL, 0x04UL, 0x08UL, 0x10UL, 0x10UL)
        }
        if ch == 0x3AU {
            return Pack5x7(0x00UL, 0x04UL, 0x04UL, 0x00UL, 0x04UL, 0x04UL, 0x00UL)
        }
        if ch == 0x21U {
            return Pack5x7(0x04UL, 0x04UL, 0x04UL, 0x04UL, 0x04UL, 0x00UL, 0x04UL)
        }
        if ch == 0x28U {
            return Pack5x7(0x02UL, 0x04UL, 0x08UL, 0x08UL, 0x08UL, 0x04UL, 0x02UL)
        }
        if ch == 0x29U {
            return Pack5x7(0x08UL, 0x04UL, 0x02UL, 0x02UL, 0x02UL, 0x04UL, 0x08UL)
        }
        if ch == 0x5BU {
            return Pack5x7(0x0EUL, 0x08UL, 0x08UL, 0x08UL, 0x08UL, 0x08UL, 0x0EUL)
        }
        if ch == 0x5DU {
            return Pack5x7(0x0EUL, 0x02UL, 0x02UL, 0x02UL, 0x02UL, 0x02UL, 0x0EUL)
        }
        if ch == 0x2BU {
            return Pack5x7(0x00UL, 0x04UL, 0x04UL, 0x1FUL, 0x04UL, 0x04UL, 0x00UL)
        }
        if ch == 0x2AU {
            return Pack5x7(0x00UL, 0x15UL, 0x0EUL, 0x1FUL, 0x0EUL, 0x15UL, 0x00UL)
        }
        if ch == 0x3DU {
            return Pack5x7(0x00UL, 0x00UL, 0x1FUL, 0x00UL, 0x1FUL, 0x00UL, 0x00UL)
        }
        return 0UL
    }
}
