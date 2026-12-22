package Basalt.Sip.Compositor

import Basalt.Sip.Common

/// Provides curated interactive desktop chrome color palettes and geometry tokens for UI.COMP themes.
public shared class CompositorTheme {
    /// Currently active interactive desktop theme identifier (CompThemeSlateDark, CompThemeMidnightIndigo, or CompThemeGraphiteLight).
    public var ActiveTheme uint32 = VulkanCapsuleProtocol.CompThemeSlateDark

    /// Updates the active theme preset when <paramref name="themeId"/> is valid.
    /// @param themeId Built-in theme identifier (0..2).
    /// @returns True when <paramref name="themeId"/> is recognized.
    public func SetTheme(themeId uint32) bool {
        if themeId > VulkanCapsuleProtocol.CompThemeGraphiteLight {
            return false
        }
        ActiveTheme = themeId
        return true
    }

    /// Returns the top wallpaper gradient color for the active theme.
    /// @returns 32-bit B8G8R8A8 top backdrop color.
    public func WallpaperTop() uint32 {
        if ActiveTheme == VulkanCapsuleProtocol.CompThemeMidnightIndigo {
            return 0xFF090C1DU
        }
        if ActiveTheme == VulkanCapsuleProtocol.CompThemeGraphiteLight {
            return 0xFFE8E6E0U
        }
        return 0xFF11141AU
    }

    /// Returns the bottom wallpaper gradient color for the active theme.
    /// @returns 32-bit B8G8R8A8 bottom backdrop color.
    public func WallpaperBottom() uint32 {
        if ActiveTheme == VulkanCapsuleProtocol.CompThemeMidnightIndigo {
            return 0xFF1A1638U
        }
        if ActiveTheme == VulkanCapsuleProtocol.CompThemeGraphiteLight {
            return 0xFFDAD6CCU
        }
        return 0xFF181D26U
    }

    /// Returns the outer window frame hairline border color for focused or unfocused state.
    /// @param focused True for the focused window.
    /// @returns 32-bit B8G8R8A8 border color.
    public func FrameBorder(focused bool) uint32 {
        if ActiveTheme == VulkanCapsuleProtocol.CompThemeMidnightIndigo {
            return if focused {
                0xFF818CF8U
            } else {
                0xFF3730A3U
            }
        }
        if ActiveTheme == VulkanCapsuleProtocol.CompThemeGraphiteLight {
            return if focused {
                0xFF8E887CU
            } else {
                0xFFC5C1B8U
            }
        }
        return if focused {
            0xFF4A5568U
        } else {
            0xFF2A313EU
        }
    }

    /// Returns the window frame backing fill color behind title and client edges.
    /// @param focused True for the focused window.
    /// @returns 32-bit B8G8R8A8 frame fill color.
    public func FrameFill(focused bool) uint32 {
        if ActiveTheme == VulkanCapsuleProtocol.CompThemeMidnightIndigo {
            return if focused {
                0xFF151332U
            } else {
                0xFF110F28U
            }
        }
        if ActiveTheme == VulkanCapsuleProtocol.CompThemeGraphiteLight {
            return if focused {
                0xFFF4F3EFU
            } else {
                0xFFE8E6E0U
            }
        }
        return if focused {
            0xFF161B23U
        } else {
            0xFF12161DU
        }
    }

    /// Returns the top gradient color of a window title bar.
    /// @param focused True for the focused window.
    /// @returns 32-bit B8G8R8A8 title bar top color.
    public func TitleBarTop(focused bool) uint32 {
        if ActiveTheme == VulkanCapsuleProtocol.CompThemeMidnightIndigo {
            return if focused {
                0xFF282256U
            } else {
                0xFF1B183CU
            }
        }
        if ActiveTheme == VulkanCapsuleProtocol.CompThemeGraphiteLight {
            return if focused {
                0xFFF8F7F4U
            } else {
                0xFFEBE9E4U
            }
        }
        return if focused {
            0xFF1C222DU
        } else {
            0xFF141820U
        }
    }

    /// Returns the bottom gradient color of a window title bar.
    /// @param focused True for the focused window.
    /// @returns 32-bit B8G8R8A8 title bar bottom color.
    public func TitleBarBottom(focused bool) uint32 {
        if ActiveTheme == VulkanCapsuleProtocol.CompThemeMidnightIndigo {
            return if focused {
                0xFF181438U
            } else {
                0xFF14122EU
            }
        }
        if ActiveTheme == VulkanCapsuleProtocol.CompThemeGraphiteLight {
            return if focused {
                0xFFF0EEE9U
            } else {
                0xFFE2E0D9U
            }
        }
        return if focused {
            0xFF171C25U
        } else {
            0xFF12161DU
        }
    }

    /// Returns the anti-aliased title bar label color.
    /// @param focused True for the focused window.
    /// @returns 32-bit B8G8R8A8 title text color.
    public func TitleText(focused bool) uint32 {
        if ActiveTheme == VulkanCapsuleProtocol.CompThemeGraphiteLight {
            return if focused {
                0xFF1B1917U
            } else {
                0xFF6B655CU
            }
        }
        return if focused {
            0xFFF1F3F5U
        } else {
            0xFF7D8798U
        }
    }

    /// Returns the drop shadow BGRA color including opacity for focused or unfocused floating windows.
    /// @param focused True for the focused window.
    /// @returns 32-bit B8G8R8A8 shadow color.
    public func ShadowColor(focused bool) uint32 {
        if ActiveTheme == VulkanCapsuleProtocol.CompThemeGraphiteLight {
            return if focused {
                0x361B1917U
            } else {
                0x1E1B1917U
            }
        }
        return if focused {
            0x6E000000U
        } else {
            0x44000000U
        }
    }

    /// Returns the restrained copper focus accent color for the active theme.
    /// @returns 32-bit B8G8R8A8 copper accent color.
    public func CopperAccent() uint32 {
        if ActiveTheme == VulkanCapsuleProtocol.CompThemeGraphiteLight {
            return 0xFFC86428U
        }
        return 0xFFD97736U
    }

    /// Returns the Basalt geometric title-bar symbol color for focused or unfocused windows.
    /// @param focused True for the focused window.
    /// @returns 32-bit B8G8R8A8 symbol color.
    public func SymbolColor(focused bool) uint32 {
        if focused {
            return CopperAccent()
        }
        if ActiveTheme == VulkanCapsuleProtocol.CompThemeGraphiteLight {
            return 0xFF8C867AU
        }
        return 0xFF566072U
    }

    /// Returns the resting hairline divider color between adjacent Flush split windows.
    /// @returns 32-bit B8G8R8A8 divider hairline color.
    public func HairlineDivider() uint32 {
        if ActiveTheme == VulkanCapsuleProtocol.CompThemeGraphiteLight {
            return 0xFFC5C1B8U
        }
        return 0xFF2A313EU
    }

    /// Returns the highlighted divider color used on hover, keyboard resize, or drag.
    /// @returns 32-bit B8G8R8A8 divider highlight color.
    public func DividerHighlight() uint32 -> CopperAccent()

    /// Returns the translucent snap preview fill color.
    /// @returns 32-bit B8G8R8A8 preview fill color.
    public func SnapPreviewFill() uint32 {
        if ActiveTheme == VulkanCapsuleProtocol.CompThemeGraphiteLight {
            return 0x26C86428U
        }
        return 0x28D97736U
    }

    /// Returns the snap preview outline border color.
    /// @returns 32-bit B8G8R8A8 preview border color.
    public func SnapPreviewBorder() uint32 -> CopperAccent()

    /// Returns the dimming scrim drawn over a parent window blocked by a modal dialog.
    /// @returns 32-bit B8G8R8A8 modal scrim color.
    public func ModalDimScrim() uint32 {
        if ActiveTheme == VulkanCapsuleProtocol.CompThemeGraphiteLight {
            return 0x4A1B1917U
        }
        return 0x70080A0EU
    }

    /// Returns the dimming scrim drawn behind a topmost trusted permission prompt.
    /// @returns 32-bit B8G8R8A8 trusted overlay scrim color.
    public func TrustedDimScrim() uint32 {
        if ActiveTheme == VulkanCapsuleProtocol.CompThemeGraphiteLight {
            return 0x66141210U
        }
        return 0x8C05070AU
    }

    /// Returns the minimal glyph color for Inline title-bar controls.
    /// @param focused True for the focused window.
    /// @returns 32-bit B8G8R8A8 control glyph color.
    public func ControlGlyph(focused bool) uint32 {
        if ActiveTheme == VulkanCapsuleProtocol.CompThemeGraphiteLight {
            return if focused {
                0xFF2B2723U
            } else {
                0xFF7D776DU
            }
        }
        return if focused {
            0xFFD8DEE9U
        } else {
            0xFF6B7485U
        }
    }

    /// Returns the double-chevron Always on top indicator glyph color.
    /// @param focused True for the focused window.
    /// @returns 32-bit B8G8R8A8 Always on top glyph color.
    public func AlwaysOnTopGlyph(focused bool) uint32 {
        if focused {
            return CopperAccent()
        }
        return ControlGlyph(false)
    }

    /// Returns the close button background color.
    /// @returns 32-bit B8G8R8A8 close button fill color.
    public func CloseButtonFill() uint32 -> 0xFF9F2D2DU

    /// Returns the close button glyph color.
    /// @returns 32-bit B8G8R8A8 close glyph color.
    public func CloseButtonGlyph() uint32 -> 0xFFF5F3F0U

    /// Returns the maximize/restore button background color.
    /// @returns 32-bit B8G8R8A8 maximize button fill color.
    public func MaxButtonFill() uint32 {
        if ActiveTheme == VulkanCapsuleProtocol.CompThemeGraphiteLight {
            return 0xFFD9D5CCU
        }
        return 0xFF252C38U
    }

    /// Returns the maximize/restore button glyph color.
    /// @returns 32-bit B8G8R8A8 maximize glyph color.
    public func MaxButtonGlyph() uint32 -> ControlGlyph(true)
}
