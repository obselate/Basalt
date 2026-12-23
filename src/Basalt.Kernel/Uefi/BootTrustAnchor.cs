namespace Basalt.Kernel.Uefi
{
    /// <summary>Provides the pinned 256-byte big-endian RSA-2048 DB modulus used for pre-execution boot-set authentication.</summary>
    internal static unsafe class BootTrustAnchor
    {
        /// <summary>Indicates whether unsigned verification boot sets are forbidden even when UEFI Secure Boot is disabled (false in development builds, true in release builds).</summary>
        internal const bool RequireStrictBootSetAuth = false;

        /// <summary>Populates the pinned 256-byte big-endian RSA-2048 modulus matching `PeAuthenticodeVerifier.gs`.</summary>
        /// <param name="dst">Destination 256-byte buffer.</param>
        internal static void PopulateDbModulusBytes(byte* dst)
        {
            WriteMod16(dst, 0, 0xC9EFEA73AC405F39UL, 0x5B91B69CCC3EDE96UL);
            WriteMod16(dst, 16, 0x5B02EE509E089F83UL, 0x7041D060D5ED5D2DUL);
            WriteMod16(dst, 32, 0xA6A07557AF9D71F3UL, 0x1D2BF977C6DE76A9UL);
            WriteMod16(dst, 48, 0x2429C8F2D240988DUL, 0xFE5174C6A36B17C0UL);
            WriteMod16(dst, 64, 0x6EAF9485783F1EE4UL, 0xD31C606E20C18B41UL);
            WriteMod16(dst, 80, 0xC90D45858534A0A9UL, 0xF2E748C3C26EC5D0UL);
            WriteMod16(dst, 96, 0x50202D92AAD1B687UL, 0x4F596C3AFC8394A4UL);
            WriteMod16(dst, 112, 0x62DB2C0762795A3FUL, 0x63CC07AB8EA35625UL);
            WriteMod16(dst, 128, 0xB9DC4170708E0A86UL, 0x5AB5E69196C0853CUL);
            WriteMod16(dst, 144, 0xEBBEEE8E9B4A4798UL, 0x8291635BA617D2BBUL);
            WriteMod16(dst, 160, 0x9969BA54E58EADDDUL, 0xE5233228A7866938UL);
            WriteMod16(dst, 176, 0x7F7CE9EE1FC829DFUL, 0x2C875D33CB5D5D8BUL);
            WriteMod16(dst, 192, 0x7866BF01676611AAUL, 0x0EB7E004C61DF42AUL);
            WriteMod16(dst, 208, 0xBB8F93E8FB638F1CUL, 0x9C4502600C63A865UL);
            WriteMod16(dst, 224, 0xD410DF20466A258CUL, 0xAF4180850217A1DAUL);
            WriteMod16(dst, 240, 0xEA87116F8CEE8E16UL, 0x562F7C77A7F145DBUL);
        }

        /// <summary>Writes 16 big-endian bytes into <paramref name="dst"/> starting at <paramref name="off"/>.</summary>
        /// <param name="dst">Destination buffer.</param>
        /// <param name="off">Starting byte offset.</param>
        /// <param name="hi">First 8 big-endian bytes.</param>
        /// <param name="lo">Second 8 big-endian bytes.</param>
        private static void WriteMod16(byte* dst, int off, ulong hi, ulong lo)
        {
            for (int i = 0; i < 8; i++)
            {
                int shift = (7 - i) * 8;
                dst[off + i] = (byte)((hi >> shift) & 0xFFUL);
                dst[off + 8 + i] = (byte)((lo >> shift) & 0xFFUL);
            }
        }
    }
}
