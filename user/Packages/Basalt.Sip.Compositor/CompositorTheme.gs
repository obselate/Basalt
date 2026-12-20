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
            return 0xFFE2E8F0U
        }
        return 0xFF0B1220U
    }

    /// Returns the bottom wallpaper gradient color for the active theme.
    /// @returns 32-bit B8G8R8A8 bottom backdrop color.
    public func WallpaperBottom() uint32 {
        if ActiveTheme == VulkanCapsuleProtocol.CompThemeMidnightIndigo {
            return 0xFF1A1638U
        }
        if ActiveTheme == VulkanCapsuleProtocol.CompThemeGraphiteLight {
            return 0xFFCBD5E1U
        }
        return 0xFF142138U
    }

    /// Returns the outer window frame border color for focused or unfocused state.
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
                0xFF0284C7U
            } else {
                0xFF94A3B8U
            }
        }
        return if focused {
            0xFF38BDF8U
        } else {
            0xFF334155U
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
                0xFFF8FAFCU
            } else {
                0xFFE2E8F0U
            }
        }
        return if focused {
            0xFF0F172AU
        } else {
            0xFF162033U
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
                0xFFFFFFFFU
            } else {
                0xFFE2E8F0U
            }
        }
        return if focused {
            0xFF1E293BU
        } else {
            0xFF1A2436U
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
                0xFFF1F5F9U
            } else {
                0xFFCBD5E1U
            }
        }
        return if focused {
            0xFF0F172AU
        } else {
            0xFF131C2EU
        }
    }

    /// Returns the anti-aliased title bar label color.
    /// @param focused True for the focused window.
    /// @returns 32-bit B8G8R8A8 title text color.
    public func TitleText(focused bool) uint32 {
        if ActiveTheme == VulkanCapsuleProtocol.CompThemeGraphiteLight {
            return if focused {
                0xFF0F172AU
            } else {
                0xFF475569U
            }
        }
        return if focused {
            0xFFF8FAFCU
        } else {
            0xFF94A3B8U
        }
    }

    /// Returns the drop shadow BGRA color including opacity for focused or unfocused windows.
    /// @param focused True for the focused window.
    /// @returns 32-bit B8G8R8A8 shadow color.
    public func ShadowColor(focused bool) uint32 {
        if ActiveTheme == VulkanCapsuleProtocol.CompThemeGraphiteLight {
            return if focused {
                0x480F172AU
            } else {
                0x280F172AU
            }
        }
        return if focused {
            0x88000000U
        } else {
            0x55000000U
        }
    }

    /// Returns the close button background color.
    /// @returns 32-bit B8G8R8A8 close button fill color.
    public func CloseButtonFill() uint32 -> 0xFFDC2626U

    /// Returns the close button glyph color.
    /// @returns 32-bit B8G8R8A8 close glyph color.
    public func CloseButtonGlyph() uint32 -> 0xFFF8FAFCU

    /// Returns the maximize/restore button background color.
    /// @returns 32-bit B8G8R8A8 maximize button fill color.
    public func MaxButtonFill() uint32 {
        if ActiveTheme == VulkanCapsuleProtocol.CompThemeGraphiteLight {
            return 0xFFCBD5E1U
        }
        return 0xFF334155U
    }

    /// Returns the maximize/restore button glyph color.
    /// @returns 32-bit B8G8R8A8 maximize glyph color.
    public func MaxButtonGlyph() uint32 {
        if ActiveTheme == VulkanCapsuleProtocol.CompThemeGraphiteLight {
            return 0xFF1E293BU
        }
        return 0xFFE2E8F0U
    }
}
