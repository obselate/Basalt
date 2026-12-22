package Basalt.Sip.Common

/// Provides the pinned DB RSA-2048 modulus and Tier-1 Offline Root SHAKE256-512 trust anchor for Base OS verification.
public shared class BaseTrustAnchors {
    /// Populates the 256-byte big-endian RSA-2048 modulus N pinned to the active Basalt DB signing key.
    /// @param dst Destination byte array with at least 256 bytes.
    public func PopulateDbModulusBytes(dst[]uint8) void {
        WriteMod16(dst, 0, 0xC9EFEA73AC405F39UL, 0x5B91B69CCC3EDE96UL)
        WriteMod16(dst, 16, 0x5B02EE509E089F83UL, 0x7041D060D5ED5D2DUL)
        WriteMod16(dst, 32, 0xA6A07557AF9D71F3UL, 0x1D2BF977C6DE76A9UL)
        WriteMod16(dst, 48, 0x2429C8F2D240988DUL, 0xFE5174C6A36B17C0UL)
        WriteMod16(dst, 64, 0x6EAF9485783F1EE4UL, 0xD31C606E20C18B41UL)
        WriteMod16(dst, 80, 0xC90D45858534A0A9UL, 0xF2E748C3C26EC5D0UL)
        WriteMod16(dst, 96, 0x50202D92AAD1B687UL, 0x4F596C3AFC8394A4UL)
        WriteMod16(dst, 112, 0x62DB2C0762795A3FUL, 0x63CC07AB8EA35625UL)
        WriteMod16(dst, 128, 0xB9DC4170708E0A86UL, 0x5AB5E69196C0853CUL)
        WriteMod16(dst, 144, 0xEBBEEE8E9B4A4798UL, 0x8291635BA617D2BBUL)
        WriteMod16(dst, 160, 0x9969BA54E58EADDDUL, 0xE5233228A7866938UL)
        WriteMod16(dst, 176, 0x7F7CE9EE1FC829DFUL, 0x2C875D33CB5D5D8BUL)
        WriteMod16(dst, 192, 0x7866BF01676611AAUL, 0x0EB7E004C61DF42AUL)
        WriteMod16(dst, 208, 0xBB8F93E8FB638F1CUL, 0x9C4502600C63A865UL)
        WriteMod16(dst, 224, 0xD410DF20466A258CUL, 0xAF4180850217A1DAUL)
        WriteMod16(dst, 240, 0xEA87116F8CEE8E16UL, 0x562F7C77A7F145DBUL)
    }

    /// Writes the 64-byte Tier-1 Offline Root SHAKE256-512 trust anchor into <paramref name="dst"/>.
    /// @param dst Destination byte array with at least 64 bytes.
    public func WriteTier1RootAnchor(dst[]uint8) void {
        BpkgProtocol.WriteU64Le(dst, 0, 0x18948B8624B8C9DAUL)
        BpkgProtocol.WriteU64Le(dst, 8, 0xEA4AA55ECEEB778FUL)
        BpkgProtocol.WriteU64Le(dst, 16, 0x67554FBF9EA1F789UL)
        BpkgProtocol.WriteU64Le(dst, 24, 0x16D21023B561D442UL)
        BpkgProtocol.WriteU64Le(dst, 32, 0x11DDE8E8B0DFADE0UL)
        BpkgProtocol.WriteU64Le(dst, 40, 0xE4E7083E18996003UL)
        BpkgProtocol.WriteU64Le(dst, 48, 0x70E66B838CEFDC77UL)
        BpkgProtocol.WriteU64Le(dst, 56, 0x6707BE1FBCFE558DUL)
    }

    /// Writes 16 big-endian bytes into <paramref name="dst"/> starting at <paramref name="off"/>.
    /// @param dst Destination byte array with at least 256 bytes.
    /// @param off Starting byte index (0..240, multiple of 16).
    /// @param hi First 8 big-endian bytes packed as a 64-bit word.
    /// @param lo Next 8 big-endian bytes packed as a 64-bit word.
    private func WriteMod16(dst[]uint8, off int32, hi uint64, lo uint64) void {
        var i int32 = 0
        while i < 8 {
            let shift = (7 - i) * 8
            dst[off + i] = uint8((hi >> shift) & 0xFFUL)
            dst[off + 8 + i] = uint8((lo >> shift) & 0xFFUL)
            i = i + 1
        }
    }
}
