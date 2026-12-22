package Basalt.Sip.Compositor

import Basalt.Sip.Common

/// Renders and hit-tests Desktop GUI v1 Inline square-corner window chrome, Flush dividers, snap previews, and dimming scrims.
public shared class CompositorInlineChrome {
    /// Hit result indicating the pointer missed the window.
    public const HitNone uint32 = 0U

    /// Hit result indicating client content or an interactive shared title bar region.
    public const HitClient uint32 = 1U

    /// Hit result indicating the left-hand Basalt geometric window-menu symbol.
    public const HitSymbol uint32 = 2U

    /// Hit result indicating unused draggable title-bar space.
    public const HitDragTitle uint32 = 3U

    /// Hit result indicating the minimize button.
    public const HitMin uint32 = 4U

    /// Hit result indicating the maximize or restore button.
    public const HitMax uint32 = 5U

    /// Hit result indicating the close button.
    public const HitClose uint32 = 6U

    /// Hit result indicating the Always on top double-chevron toggle indicator.
    public const HitAlwaysOnTop uint32 = 7U

    /// Hit result indicating the left resize edge.
    public const HitResizeL uint32 = 8U

    /// Hit result indicating the right resize edge.
    public const HitResizeR uint32 = 9U

    /// Hit result indicating the top resize edge.
    public const HitResizeT uint32 = 10U

    /// Hit result indicating the bottom resize edge.
    public const HitResizeB uint32 = 11U

    /// Hit result indicating the top-left resize corner.
    public const HitResizeTL uint32 = 12U

    /// Hit result indicating the top-right resize corner.
    public const HitResizeTR uint32 = 13U

    /// Hit result indicating the bottom-left resize corner.
    public const HitResizeBL uint32 = 14U

    /// Hit result indicating the bottom-right resize corner.
    public const HitResizeBR uint32 = 15U

    /// Returns the Inline chrome hairline border width in pixels for <paramref name="uiScale"/>.
    /// @param uiScale Active integer HiDPI scale factor.
    /// @returns Border thickness in pixels.
    public func BorderPx(uiScale uint32) uint32 -> 1U * uiScale

    /// Returns the slim single-row Inline title-bar height in pixels for <paramref name="uiScale"/>.
    /// @param uiScale Active integer HiDPI scale factor.
    /// @returns Title-bar height in pixels.
    public func TitleBarH(uiScale uint32) uint32 -> 26U * uiScale

    /// Returns the invisible edge and corner resize grab margin in pixels for <paramref name="uiScale"/>.
    /// @param uiScale Active integer HiDPI scale factor.
    /// @returns Resize grab margin in pixels.
    public func ResizeMargin(uiScale uint32) uint32 -> 5U * uiScale

    /// Returns true when <paramref name="winFlags"/> designates a window without server-drawn title-bar chrome.
    /// @param winFlags Compositor window flag bitmask.
    /// @returns True for chromeless, custom-chrome, popup, shell overlay, trusted overlay, or fullscreen windows.
    public func IsServerFrameless(winFlags uint32) bool {
        let mask = VulkanCapsuleProtocol.WindowFlagChromeless |
        VulkanCapsuleProtocol.WindowFlagCustomChrome |
        VulkanCapsuleProtocol.WindowFlagPopupMenu |
        VulkanCapsuleProtocol.WindowFlagShellOverlay |
        VulkanCapsuleProtocol.WindowFlagTrustedOverlay |
        VulkanCapsuleProtocol.WindowFlagBorderlessFullscreen
        return (winFlags & mask) != 0U
    }

    /// Returns true when <paramref name="winFlags"/> allows edge or corner resizing in floating state.
    /// @param winFlags Compositor window flag bitmask.
    /// @param state Active WindowState constant.
    /// @returns True when resize handles are active.
    public func IsResizable(winFlags uint32, state uint32) bool {
        if state != VulkanCapsuleProtocol.WindowStateFloating {
            return false
        }
        let noResizeMask = VulkanCapsuleProtocol.WindowFlagChromeless |
        VulkanCapsuleProtocol.WindowFlagPopupMenu |
        VulkanCapsuleProtocol.WindowFlagShellOverlay |
        VulkanCapsuleProtocol.WindowFlagTrustedOverlay |
        VulkanCapsuleProtocol.WindowFlagBorderlessFullscreen
        return (winFlags & noResizeMask) == 0U
    }

    /// Hit-tests (<paramref name="px"/>, <paramref name="py"/>) against one visible window including resize borders, Inline buttons, and shared title-bar regions.
    /// @param px Desktop pointer X coordinate.
    /// @param py Desktop pointer Y coordinate.
    /// @param wx Client left X coordinate.
    /// @param wy Client top Y coordinate.
    /// @param ww Client width in pixels.
    /// @param wh Client height in pixels.
    /// @param winFlags Window flag bitmask.
    /// @param state Active WindowState constant.
    /// @param sharedX Shared title-bar interactive left X relative to client left.
    /// @param sharedY Shared title-bar interactive top Y relative to title-bar top.
    /// @param sharedW Shared title-bar interactive width in pixels.
    /// @param sharedH Shared title-bar interactive height in pixels.
    /// @param uiScale Active integer HiDPI scale factor.
    /// @returns One of the `Hit*` constants.
    public func HitTestWindow(
        px uint32,
        py uint32,
        wx uint32,
        wy uint32,
        ww uint32,
        wh uint32,
        winFlags uint32,
        state uint32,
        sharedX uint32,
        sharedY uint32,
        sharedW uint32,
        sharedH uint32,
        uiScale uint32
    ) uint32 {
        let frameless = IsServerFrameless(winFlags)
        let border = BorderPx(uiScale)
        let titleH = TitleBarH(uiScale)
        let chromeTop = titleH + border
        let outerX0 = if frameless {
            wx
        } else if wx >= border {
            wx - border
        } else {
            0U
        }
        let outerY0 = if frameless {
            wy
        } else if wy >= chromeTop {
            wy - chromeTop
        } else {
            0U
        }
        let outerX1 = wx +
            ww +
            (
            if frameless {
                0U
            } else {
                border
            }
        )
        let outerY1 = wy +
            wh +
            (
            if frameless {
                0U
            } else {
                border
            }
        )

        if IsResizable(winFlags, state) {
            let grab = ResizeMargin(uiScale)
            let gx0 = if outerX0 >= grab {
                outerX0 - grab
            } else {
                0U
            }
            let gy0 = if outerY0 >= grab {
                outerY0 - grab
            } else {
                0U
            }
            let gx1 = outerX1 + grab
            let gy1 = outerY1 + grab
            if px >= gx0 && px < gx1 && py >= gy0 && py < gy1 {
                let onL = px < (outerX0 + grab)
                let onR = px >= (
                    if outerX1 > grab {
                        outerX1 - grab
                    } else {
                        outerX0
                    }
                )
                let onT = py < (outerY0 + grab)
                let onB = py >= (
                    if outerY1 > grab {
                        outerY1 - grab
                    } else {
                        outerY0
                    }
                )
                if onT && onL {
                    return HitResizeTL
                }
                if onT && onR {
                    return HitResizeTR
                }
                if onB && onL {
                    return HitResizeBL
                }
                if onB && onR {
                    return HitResizeBR
                }
                if onL {
                    return HitResizeL
                }
                if onR {
                    return HitResizeR
                }
                if onT {
                    return HitResizeT
                }
                if onB {
                    return HitResizeB
                }
            }
        }

        if px < outerX0 || px >= outerX1 || py < outerY0 || py >= outerY1 {
            return HitNone
        }
        if frameless {
            return HitClient
        }
        if wy >= titleH && py < wy && py >= (wy - titleH) {
            let ty = wy - titleH
            let btnW = 24U * uiScale
            let btnStart = wx + ww
            let closeX = if ww > btnW {
                btnStart - btnW
            } else {
                wx
            }
            if ww > btnW && px >= closeX && px < btnStart {
                return HitClose
            }
            let maxX = if ww > (btnW * 2U) {
                closeX - btnW
            } else {
                wx
            }
            if ww > (btnW * 2U) && px >= maxX && px < closeX {
                return HitMax
            }
            let minX = if ww > (btnW * 3U) {
                maxX - btnW
            } else {
                wx
            }
            if ww > (btnW * 3U) && px >= minX && px < maxX {
                return HitMin
            }
            let isOnTop = (winFlags & VulkanCapsuleProtocol.WindowFlagAlwaysOnTop) != 0U
            if isOnTop && ww > (btnW * 4U) {
                let pinX = minX - btnW
                if px >= pinX && px < minX {
                    return HitAlwaysOnTop
                }
            }
            let symEnd = wx + (24U * uiScale)
            if px >= wx && px < symEnd {
                return HitSymbol
            }
            if (winFlags & VulkanCapsuleProtocol.WindowFlagSharedTitleBar) != 0U && sharedW > 0U && sharedH > 0U {
                let sx0 = wx + sharedX
                let sy0 = ty + sharedY
                if px >= sx0 && px < (sx0 + sharedW) && py >= sy0 && py < (sy0 + sharedH) {
                    return HitClient
                }
            }
            return HitDragTitle
        }
        return HitClient
    }

    /// Emits Inline square-corner window chrome, optional floating shadow, copper focus indicator, Basalt symbol, title, and controls.
    /// @param cmdBuf Writable command buffer virtual base.
    /// @param cursor Command buffer byte cursor updated in place.
    /// @param cmdLimit Exclusive command buffer limit preserving room for VkCmdEndRendering.
    /// @param fontAtlasImg Registered R8_UNORM glyph atlas image id, or 0.
    /// @param wx Client left X coordinate.
    /// @param wy Client top Y coordinate.
    /// @param ww Client width in pixels.
    /// @param wh Client height in pixels.
    /// @param winFlags Window flag bitmask.
    /// @param state Active WindowState constant.
    /// @param isFocused True when this window holds keyboard focus.
    /// @param title0 First 8-byte ASCII title word.
    /// @param title1 Second 8-byte ASCII title word.
    /// @param scX0 Active scissor left X.
    /// @param scY0 Active scissor top Y.
    /// @param scX1 Active scissor exclusive right X.
    /// @param scY1 Active scissor exclusive bottom Y.
    /// @param uiScale Active integer HiDPI scale factor.
    public func EmitInlineWindowChrome(
        cmdBuf uint64,
        ref cursor uint64,
        cmdLimit uint64,
        fontAtlasImg uint32,
        wx uint32,
        wy uint32,
        ww uint32,
        wh uint32,
        winFlags uint32,
        state uint32,
        isFocused bool,
        title0 uint64,
        title1 uint64,
        scX0 uint32,
        scY0 uint32,
        scX1 uint32,
        scY1 uint32,
        uiScale uint32
    ) void {
        if IsServerFrameless(winFlags) {
            return
        }
        let border = BorderPx(uiScale)
        let titleH = TitleBarH(uiScale)
        let chromeTop = titleH + border
        let bx = if wx >= border {
            wx - border
        } else {
            0U
        }
        let by = if wy >= chromeTop {
            wy - chromeTop
        } else {
            0U
        }
        let bxEnd = wx + ww + border
        let byEnd = wy + wh + border
        if state == VulkanCapsuleProtocol.WindowStateFloating && (cursor + 48UL) <= cmdLimit {
            let shadowBlur = 10U * uiScale
            let shadowOffY = 3U * uiScale
            cursor = VulkanCapsuleProtocol.WriteCmdDrawBoxShadow(
                cmdBuf,
                cursor,
                int32(bx),
                int32(by),
                bxEnd - bx,
                byEnd - by,
                0U,
                shadowBlur,
                0,
                CompositorTheme.ShadowColor(isFocused),
                0,
                int32(shadowOffY)
            )
        }
        if (cursor + 48UL) <= cmdLimit {
            cursor = VulkanCapsuleProtocol.WriteCmdDrawRoundedRect(
                cmdBuf,
                cursor,
                int32(bx),
                int32(by),
                bxEnd - bx,
                byEnd - by,
                0U,
                border,
                CompositorTheme.FrameFill(isFocused),
                CompositorTheme.FrameBorder(isFocused),
                0U
            )
        }
        let ty = if wy >= titleH {
            wy - titleH
        } else {
            0U
        }
        let th = wy - ty
        if th > 0U && (cursor + 48UL) <= cmdLimit {
            cursor = VulkanCapsuleProtocol.WriteCmdDrawLinearGradientRect(
                cmdBuf,
                cursor,
                int32(wx),
                int32(ty),
                ww,
                th,
                CompositorTheme.TitleBarTop(isFocused),
                CompositorTheme.TitleBarBottom(isFocused),
                0U,
                0U
            )
        }
        if th == 0U {
            return
        }
        let btnW = 24U * uiScale
        let isOnTop = (winFlags & VulkanCapsuleProtocol.WindowFlagAlwaysOnTop) != 0U
        let hasClose = ww > btnW
        let hasMax = ww > (btnW * 2U)
        let hasMin = ww > (btnW * 3U)
        let hasOnTopGlyph = isOnTop && ww > (btnW * 4U)
        let reservedRight = if hasOnTopGlyph {
            btnW * 4U
        } else if hasMin {
            btnW * 3U
        } else if hasMax {
            btnW * 2U
        } else if hasClose {
            btnW
        } else {
            4U * uiScale
        }
        let symColor = CompositorTheme.SymbolColor(isFocused)
        let symLeft = wx + (7U * uiScale)
        let symTop = ty + (6U * uiScale)
        EmitClippedRect(
            cmdBuf,
            ref cursor,
            cmdLimit,
            symLeft,
            symTop,
            3U * uiScale,
            14U * uiScale,
            scX0,
            scY0,
            scX1,
            scY1,
            symColor
        )
        EmitClippedRect(
            cmdBuf,
            ref cursor,
            cmdLimit,
            symLeft + (4U * uiScale),
            symTop + (2U * uiScale),
            3U * uiScale,
            12U * uiScale,
            scX0,
            scY0,
            scX1,
            scY1,
            symColor
        )
        EmitClippedRect(
            cmdBuf,
            ref cursor,
            cmdLimit,
            symLeft + (8U * uiScale),
            symTop + (5U * uiScale),
            3U * uiScale,
            9U * uiScale,
            scX0,
            scY0,
            scX1,
            scY1,
            symColor
        )

        if isFocused {
            let lineW = if ww > reservedRight {
                ww - reservedRight
            } else {
                ww
            }
            EmitClippedRect(
                cmdBuf,
                ref cursor,
                cmdLimit,
                wx,
                ty,
                lineW,
                2U * uiScale,
                scX0,
                scY0,
                scX1,
                scY1,
                CompositorTheme.CopperAccent()
            )
        }

        let titleLeftPad = 24U * uiScale
        if fontAtlasImg != 0U && ww > (titleLeftPad + reservedRight) {
            let textY = int32(ty) +
                int32(
                if th > CompositorFontAtlas.CellHeight {
                    (th - CompositorFontAtlas.CellHeight) / 2U
                } else {
                    0U
                }
            )
            CompositorFontAtlas.EmitInlineTitle(
                cmdBuf,
                ref cursor,
                cmdLimit,
                fontAtlasImg,
                int32(wx + titleLeftPad),
                textY,
                ww - titleLeftPad - reservedRight,
                title0,
                title1,
                CompositorTheme.TitleText(isFocused)
            )
        }

        let glyphCol = CompositorTheme.ControlGlyph(isFocused)
        if hasClose {
            let closeX = wx + ww - btnW
            let gx = int32(closeX + (8U * uiScale))
            let gy = int32(ty + (9U * uiScale))
            let sz = int32(8U * uiScale)
            if (cursor + 40UL) <= cmdLimit {
                cursor = VulkanCapsuleProtocol.WriteCmdDrawLine(
                    cmdBuf,
                    cursor,
                    gx,
                    gy,
                    gx + sz,
                    gy + sz,
                    uiScale,
                    glyphCol
                )
            }
            if (cursor + 40UL) <= cmdLimit {
                cursor = VulkanCapsuleProtocol.WriteCmdDrawLine(
                    cmdBuf,
                    cursor,
                    gx + sz,
                    gy,
                    gx,
                    gy + sz,
                    uiScale,
                    glyphCol
                )
            }
            if hasMax {
                let maxX = closeX - btnW
                if (cursor + 48UL) <= cmdLimit {
                    cursor = VulkanCapsuleProtocol.WriteCmdDrawRoundedRect(
                        cmdBuf,
                        cursor,
                        int32(maxX + (8U * uiScale)),
                        int32(ty + (9U * uiScale)),
                        9U * uiScale,
                        8U * uiScale,
                        0U,
                        uiScale,
                        0U,
                        glyphCol,
                        0U
                    )
                }
                if hasMin {
                    let minX = maxX - btnW
                    EmitClippedRect(
                        cmdBuf,
                        ref cursor,
                        cmdLimit,
                        minX + (8U * uiScale),
                        ty + (16U * uiScale),
                        8U * uiScale,
                        uiScale,
                        scX0,
                        scY0,
                        scX1,
                        scY1,
                        glyphCol
                    )
                    if hasOnTopGlyph {
                        let pinX = minX - btnW
                        let pinCol = CompositorTheme.AlwaysOnTopGlyph(isFocused)
                        let px = int32(pinX + (8U * uiScale))
                        let py = int32(ty + (10U * uiScale))
                        let half = int32(4U * uiScale)
                        if (cursor + 40UL) <= cmdLimit {
                            cursor = VulkanCapsuleProtocol.WriteCmdDrawLine(
                                cmdBuf,
                                cursor,
                                px,
                                py + half,
                                px + half,
                                py,
                                uiScale,
                                pinCol
                            )
                        }
                        if (cursor + 40UL) <= cmdLimit {
                            cursor = VulkanCapsuleProtocol.WriteCmdDrawLine(
                                cmdBuf,
                                cursor,
                                px + half,
                                py,
                                px + (half * 2),
                                py + half,
                                uiScale,
                                pinCol
                            )
                        }
                        if (cursor + 40UL) <= cmdLimit {
                            cursor = VulkanCapsuleProtocol.WriteCmdDrawLine(
                                cmdBuf,
                                cursor,
                                px,
                                py + half + int32(3U * uiScale),
                                px + half,
                                py + int32(3U * uiScale),
                                uiScale,
                                pinCol
                            )
                        }
                        if (cursor + 40UL) <= cmdLimit {
                            cursor = VulkanCapsuleProtocol.WriteCmdDrawLine(
                                cmdBuf,
                                cursor,
                                px + half,
                                py + int32(3U * uiScale),
                                px + (half * 2),
                                py + half + int32(3U * uiScale),
                                uiScale,
                                pinCol
                            )
                        }
                    }
                }
            }
        }
    }

    /// Emits a translucent snap preview outline rectangle while dragging a window near a display edge or corner.
    /// @param cmdBuf Writable command buffer virtual base.
    /// @param cursor Command buffer byte cursor updated in place.
    /// @param cmdLimit Exclusive command buffer limit.
    /// @param px Preview left X.
    /// @param py Preview top Y.
    /// @param pw Preview width.
    /// @param ph Preview height.
    /// @param uiScale Active integer HiDPI scale factor.
    public func EmitSnapPreviewOverlay(
        cmdBuf uint64,
        ref cursor uint64,
        cmdLimit uint64,
        px uint32,
        py uint32,
        pw uint32,
        ph uint32,
        uiScale uint32
    ) void {
        if pw == 0U || ph == 0U || (cursor + 48UL) > cmdLimit {
            return
        }
        cursor = VulkanCapsuleProtocol.WriteCmdDrawRoundedRect(
            cmdBuf,
            cursor,
            int32(px),
            int32(py),
            pw,
            ph,
            0U,
            2U * uiScale,
            CompositorTheme.SnapPreviewFill(),
            CompositorTheme.SnapPreviewBorder(),
            0U
        )
    }

    /// Emits a single highlighted hairline segment for an active or hovered Flush split divider.
    /// @param cmdBuf Writable command buffer virtual base.
    /// @param cursor Command buffer byte cursor updated in place.
    /// @param cmdLimit Exclusive command buffer limit.
    /// @param x Line left X coordinate.
    /// @param y Line top Y coordinate.
    /// @param w Segment width in pixels.
    /// @param h Segment height in pixels.
    /// @param highlighted True for active copper highlight, false for resting hairline.
    /// @param scX0 Scissor left X.
    /// @param scY0 Scissor top Y.
    /// @param scX1 Scissor exclusive right X.
    /// @param scY1 Scissor exclusive bottom Y.
    public func EmitFlushDividerOverlay(
        cmdBuf uint64,
        ref cursor uint64,
        cmdLimit uint64,
        x uint32,
        y uint32,
        w uint32,
        h uint32,
        highlighted bool,
        scX0 uint32,
        scY0 uint32,
        scX1 uint32,
        scY1 uint32
    ) void {
        let color = if highlighted {
            CompositorTheme.DividerHighlight()
        } else {
            CompositorTheme.HairlineDivider()
        }
        EmitClippedRect(cmdBuf, ref cursor, cmdLimit, x, y, w, h, scX0, scY0, scX1, scY1, color)
    }

    /// Emits a semi-transparent dimming scrim over a modal owner or the full desktop behind a trusted permission prompt.
    /// @param cmdBuf Writable command buffer virtual base.
    /// @param cursor Command buffer byte cursor updated in place.
    /// @param cmdLimit Exclusive command buffer limit.
    /// @param x Scrim left X.
    /// @param y Scrim top Y.
    /// @param w Scrim width.
    /// @param h Scrim height.
    /// @param trusted True for trusted prompt dimming, false for modal owner dimming.
    public func EmitDimScrim(
        cmdBuf uint64,
        ref cursor uint64,
        cmdLimit uint64,
        x uint32,
        y uint32,
        w uint32,
        h uint32,
        trusted bool
    ) void {
        if w == 0U || h == 0U || (cursor + 48UL) > cmdLimit {
            return
        }
        let color = if trusted {
            CompositorTheme.TrustedDimScrim()
        } else {
            CompositorTheme.ModalDimScrim()
        }
        cursor = VulkanCapsuleProtocol.WriteCmdDrawRoundedRect(
            cmdBuf,
            cursor,
            int32(x),
            int32(y),
            w,
            h,
            0U,
            0U,
            color,
            0U,
            0U
        )
    }

    /// Clips and emits a solid color rectangle packet into <paramref name="cmdBuf"/> when visible.
    /// @param cmdBuf Writable command buffer virtual base.
    /// @param cursor Command buffer byte cursor updated in place.
    /// @param cmdLimit Exclusive command buffer limit.
    /// @param rx Rectangle left X.
    /// @param ry Rectangle top Y.
    /// @param rw Rectangle width.
    /// @param rh Rectangle height.
    /// @param scX0 Scissor left X.
    /// @param scY0 Scissor top Y.
    /// @param scX1 Scissor exclusive right X.
    /// @param scY1 Scissor exclusive bottom Y.
    /// @param colorBgra 32-bit B8G8R8A8 fill color.
    private func EmitClippedRect(
        cmdBuf uint64,
        ref cursor uint64,
        cmdLimit uint64,
        rx uint32,
        ry uint32,
        rw uint32,
        rh uint32,
        scX0 uint32,
        scY0 uint32,
        scX1 uint32,
        scY1 uint32,
        colorBgra uint32
    ) void {
        let x0 = if rx > scX0 {
            rx
        } else {
            scX0
        }
        let y0 = if ry > scY0 {
            ry
        } else {
            scY0
        }
        let rxEnd = rx + rw
        let ryEnd = ry + rh
        let x1 = if rxEnd < scX1 {
            rxEnd
        } else {
            scX1
        }
        let y1 = if ryEnd < scY1 {
            ryEnd
        } else {
            scY1
        }
        if x0 < x1 && y0 < y1 && (cursor + 32UL) <= cmdLimit {
            cursor = VulkanCapsuleProtocol.WriteCmdClearColorRect(cmdBuf, cursor, x0, y0, x1 - x0, y1 - y0, colorBgra)
        }
    }
}
