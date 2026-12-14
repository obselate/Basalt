namespace Basalt.Kernel.Arch.X86_64
{
    /// <summary>Provides stateless 8x16 monochrome ASCII glyph bitmaps for bare-metal UEFI GOP status overlays with zero heap or static constructor overhead.</summary>
    internal static class GopFont8x16
    {
        /// <summary>Returns eight packed bitmap rows for the upper or lower half of an 8x16 ASCII glyph.</summary>
        /// <param name="ascii">7-bit ASCII character code.</param>
        /// <param name="lowerHalf">False for rows 0 through 7, or true for rows 8 through 15.</param>
        /// <returns>64-bit packed row bitmask where byte 0 is the top row of the requested half and bit 7 is the leftmost pixel.</returns>
        internal static ulong GetGlyphHalf(byte ascii, bool lowerHalf)
        {
            if (ascii >= (byte)'a' && ascii <= (byte)'z')
            {
                ascii = (byte)(ascii - 32);
            }

            if (!lowerHalf)
            {
                return ascii switch
                {
                    (byte)' ' => 0x0000000000000000UL,
                    (byte)'0' => 0x666666663C000000UL,
                    (byte)'1' => 0x1818183818000000UL,
                    (byte)'2' => 0x180C06663C000000UL,
                    (byte)'3' => 0x1C0606663C000000UL,
                    (byte)'4' => 0x6666361E0E000000UL,
                    (byte)'5' => 0x7C6060607E000000UL,
                    (byte)'6' => 0x7C6060663C000000UL,
                    (byte)'7' => 0x180C06067E000000UL,
                    (byte)'8' => 0x3C6666663C000000UL,
                    (byte)'9' => 0x3E6666663C000000UL,
                    (byte)'A' => 0x6666663C18000000UL,
                    (byte)'B' => 0x7C6666667C000000UL,
                    (byte)'C' => 0x606060663C000000UL,
                    (byte)'D' => 0x6666666678000000UL,
                    (byte)'E' => 0x786060607E000000UL,
                    (byte)'F' => 0x786060607E000000UL,
                    (byte)'G' => 0x6E6060663C000000UL,
                    (byte)'H' => 0x7E66666666000000UL,
                    (byte)'I' => 0x181818183C000000UL,
                    (byte)'J' => 0x0C0C0C0C1E000000UL,
                    (byte)'K' => 0x786C666666000000UL,
                    (byte)'L' => 0x6060606060000000UL,
                    (byte)'M' => 0x667E7E6666000000UL,
                    (byte)'N' => 0x7E76666666000000UL,
                    (byte)'O' => 0x666666663C000000UL,
                    (byte)'P' => 0x7C6666667C000000UL,
                    (byte)'Q' => 0x666666663C000000UL,
                    (byte)'R' => 0x7C6666667C000000UL,
                    (byte)'S' => 0x3C6060663C000000UL,
                    (byte)'T' => 0x181818187E000000UL,
                    (byte)'U' => 0x6666666666000000UL,
                    (byte)'V' => 0x6666666666000000UL,
                    (byte)'W' => 0x6666666666000000UL,
                    (byte)'X' => 0x183C666666000000UL,
                    (byte)'Y' => 0x183C666666000000UL,
                    (byte)'Z' => 0x180C06067E000000UL,
                    (byte)'[' => 0x303030303C000000UL,
                    (byte)']' => 0x0C0C0C0C3C000000UL,
                    (byte)'(' => 0x3030180C06000000UL,
                    (byte)')' => 0x0C0C183060000000UL,
                    (byte)'=' => 0x7E00000000000000UL,
                    (byte)':' => 0x0018180000000000UL,
                    (byte)'/' => 0x180C060600000000UL,
                    (byte)'.' => 0x0000000000000000UL,
                    (byte)',' => 0x0000000000000000UL,
                    (byte)'-' => 0x7E00000000000000UL,
                    (byte)'_' => 0x0000000000000000UL,
                    (byte)'+' => 0x7E18180000000000UL,
                    (byte)'#' => 0x7E24247E24000000UL,
                    (byte)'!' => 0x1818181818000000UL,
                    (byte)'?' => 0x180C06663C000000UL,
                    _ => 0x666666667E000000UL
                };
            }

            return ascii switch
            {
                (byte)' ' => 0x0000000000000000UL,
                (byte)'0' => 0x0000003C66666666UL,
                (byte)'1' => 0x0000003C18181818UL,
                (byte)'2' => 0x0000007E60603018UL,
                (byte)'3' => 0x0000003C66060606UL,
                (byte)'4' => 0x0000000606067F66UL,
                (byte)'5' => 0x0000003C66060606UL,
                (byte)'6' => 0x0000003C66666666UL,
                (byte)'7' => 0x0000003030303018UL,
                (byte)'8' => 0x0000003C66666666UL,
                (byte)'9' => 0x0000003C66060606UL,
                (byte)'A' => 0x0000006666667E66UL,
                (byte)'B' => 0x0000007C66666666UL,
                (byte)'C' => 0x0000003C66606060UL,
                (byte)'D' => 0x0000007866666666UL,
                (byte)'E' => 0x0000007E60606060UL,
                (byte)'F' => 0x0000006060606060UL,
                (byte)'G' => 0x0000003E66666666UL,
                (byte)'H' => 0x0000006666666666UL,
                (byte)'I' => 0x0000003C18181818UL,
                (byte)'J' => 0x000000386C6C0C0CUL,
                (byte)'K' => 0x0000006666666C6CUL,
                (byte)'L' => 0x0000007E60606060UL,
                (byte)'M' => 0x0000006666666666UL,
                (byte)'N' => 0x0000006666666E6EUL,
                (byte)'O' => 0x0000003C66666666UL,
                (byte)'P' => 0x0000006060606060UL,
                (byte)'Q' => 0x000000366C766666UL,
                (byte)'R' => 0x0000006666666C6CUL,
                (byte)'S' => 0x0000003C66060606UL,
                (byte)'T' => 0x0000001818181818UL,
                (byte)'U' => 0x0000003C66666666UL,
                (byte)'V' => 0x000000183C666666UL,
                (byte)'W' => 0x00000066667E7E66UL,
                (byte)'X' => 0x0000006666663C3CUL,
                (byte)'Y' => 0x0000001818181818UL,
                (byte)'Z' => 0x0000007E60603018UL,
                (byte)'[' => 0x0000003C30303030UL,
                (byte)']' => 0x0000003C0C0C0C0CUL,
                (byte)'(' => 0x000000060C183030UL,
                (byte)')' => 0x0000006030180C0CUL,
                (byte)'=' => 0x00000000007E0000UL,
                (byte)':' => 0x0000000018180000UL,
                (byte)'/' => 0x0000000060603018UL,
                (byte)'.' => 0x0000001818000000UL,
                (byte)',' => 0x0000301818000000UL,
                (byte)'-' => 0x0000000000000000UL,
                (byte)'_' => 0x0000007E00000000UL,
                (byte)'+' => 0x0000000000181800UL,
                (byte)'#' => 0x000000247E242424UL,
                (byte)'!' => 0x0000001818000018UL,
                (byte)'?' => 0x0000001818001818UL,
                _ => 0x0000007E66666666UL
            };
        }
    }
}
