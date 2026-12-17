package Basalt.Sip.Common

/// Shared 8 KB zero-copy argv, stdin, stdout, and exit-status VMO protocol for foreground native `KindApp` CLI packages (`pkg run`).
public shared class KindAppStdio {
    /// Leading 8-byte magic validating an initialized 8 KB `KindApp` stdio VMO ("BSLTAPIO").
    public const AppStdioMagic uint64 = 0xBA5A17415050494FUL

    /// Fixed byte size of the shared `KindApp` stdio VMO (2 pages = 8 KB).
    public const StdioVmoBytes uint64 = 8192UL

    /// Byte offset of the 32-bit argument count inside the stdio VMO header.
    public const OffArgc uint64 = 0x08UL

    /// Byte offset of the 32-bit serialized argv byte length inside the stdio VMO header.
    public const OffArgsLen uint64 = 0x0CUL

    /// Byte offset of the 32-bit stdin payload byte length inside the stdio VMO header.
    public const OffStdinLen uint64 = 0x10UL

    /// Byte offset of the 32-bit stdout payload byte length inside the stdio VMO header.
    public const OffStdoutLen uint64 = 0x14UL

    /// Byte offset of the signed 32-bit process exit code inside the stdio VMO header.
    public const OffExitCode uint64 = 0x18UL

    /// Byte offset of the 32-bit completion status bitmask (bit 0 = clean exit recorded).
    public const OffStatusFlags uint64 = 0x1CUL

    /// Byte offset of the 64-bit granted capability bitmask stamped by Supervisor prior to launch.
    public const OffGrantedCaps uint64 = 0x20UL

    /// Byte offset of the calibrated 64-bit hardware cycle frequency in Hertz stamped by Supervisor.
    public const OffTscHz uint64 = 0x28UL

    /// Byte offset where NUL-separated UTF-8 CLI argument tokens begin (1,024 bytes max).
    public const ArgsOffset uint64 = 0x100UL

    /// Maximum total bytes of NUL-separated CLI arguments stored at <see cref="ArgsOffset"/>.
    public const ArgsMaxBytes uint32 = 1024U

    /// Byte offset where UTF-8 standard input bytes begin (1,792 bytes max).
    public const StdinOffset uint64 = 0x500UL

    /// Maximum standard input bytes stored at <see cref="StdinOffset"/>.
    public const StdinMaxBytes uint32 = 1792U

    /// Byte offset where UTF-8 standard output bytes begin (5,120 bytes max).
    public const StdoutOffset uint64 = 0xC00UL

    /// Maximum standard output bytes stored at <see cref="StdoutOffset"/>.
    public const StdoutMaxBytes uint32 = 5120U

    /// Status flag bit indicating the foreground `KindApp` explicitly wrote its exit code before terminating.
    public const StatusFlagExited uint32 = 1U

    /// Zeroes an 8 KB mapped stdio VMO and writes <see cref="AppStdioMagic"/>.
    /// @param vaddr Mapped writable virtual base address of the 8 KB stdio VMO.
    public func InitBuffer(vaddr uint64) void {
        SipAbi.MemZero(vaddr, StdioVmoBytes)
        SipAbi.WriteU64(vaddr + 0x00UL, AppStdioMagic)
        SipAbi.MemoryFence()
    }

    /// Appends one UTF-8 argument slice followed by a NUL terminator into the stdio argv region.
    /// @param vaddr Mapped writable virtual base address of the 8 KB stdio VMO.
    /// @param src Source ASCII/UTF-8 byte array.
    /// @param off Starting offset inside <paramref name="src"/>.
    /// @param len Byte length of the argument token.
    /// @returns True when the argument fit within <see cref="ArgsMaxBytes"/>.
    public func AppendArgSlice(vaddr uint64, src[]uint8, off int32, len int32) bool {
        if len < 0 || off < 0 || (off + len) > src.Length {
            return false
        }
        let curLen = SipAbi.ReadU32(vaddr + OffArgsLen)
        let needed = curLen + uint32(len) + 1U
        if needed > ArgsMaxBytes {
            return false
        }
        var i int32 = 0
        while i < len {
            SipAbi.WriteU8(vaddr + ArgsOffset + uint64(curLen) + uint64(i), src[off + i])
            i = i + 1
        }
        SipAbi.WriteU8(vaddr + ArgsOffset + uint64(curLen) + uint64(len), 0U)
        SipAbi.WriteU32(vaddr + OffArgsLen, needed)
        SipAbi.WriteU32(vaddr + OffArgc, SipAbi.ReadU32(vaddr + OffArgc) + 1U)
        return true
    }

    /// Appends one string literal argument followed by a NUL terminator into the stdio argv region.
    /// @param vaddr Mapped writable virtual base address of the 8 KB stdio VMO.
    /// @param arg Literal argument token.
    /// @returns True when the argument fit within <see cref="ArgsMaxBytes"/>.
    public func AppendArgLiteral(vaddr uint64, arg string) bool {
        let len = arg.Length
        let curLen = SipAbi.ReadU32(vaddr + OffArgsLen)
        let needed = curLen + uint32(len) + 1U
        if needed > ArgsMaxBytes {
            return false
        }
        var i int32 = 0
        while i < len {
            SipAbi.WriteU8(vaddr + ArgsOffset + uint64(curLen) + uint64(i), uint8(arg[i]))
            i = i + 1
        }
        SipAbi.WriteU8(vaddr + ArgsOffset + uint64(curLen) + uint64(len), 0U)
        SipAbi.WriteU32(vaddr + OffArgsLen, needed)
        SipAbi.WriteU32(vaddr + OffArgc, SipAbi.ReadU32(vaddr + OffArgc) + 1U)
        return true
    }

    /// Copies up to <see cref="StdinMaxBytes"/> from <paramref name="src"/> into the stdio stdin buffer.
    /// @param vaddr Mapped writable virtual base address of the 8 KB stdio VMO.
    /// @param src Source stdin byte array.
    /// @param off Starting offset inside <paramref name="src"/>.
    /// @param len Byte length to copy (clamped to <see cref="StdinMaxBytes"/>).
    public func WriteStdinSlice(vaddr uint64, src[]uint8, off int32, len int32) void {
        if len <= 0 || off < 0 || (off + len) > src.Length {
            SipAbi.WriteU32(vaddr + OffStdinLen, 0U)
            return
        }
        let copyLen = if uint32(len) > StdinMaxBytes {
            int32(StdinMaxBytes)
        } else {
            len
        }
        var i int32 = 0
        while i < copyLen {
            SipAbi.WriteU8(vaddr + StdinOffset + uint64(i), src[off + i])
            i = i + 1
        }
        SipAbi.WriteU32(vaddr + OffStdinLen, uint32(copyLen))
    }

    /// Resolves the mapped address and byte length of zero-based CLI argument <paramref name="argIndex"/>.
    /// @param vaddr Mapped readable virtual base address of the 8 KB stdio VMO.
    /// @param argIndex Zero-based argument index.
    /// @param outAddr Receives the mapped virtual address of the argument bytes.
    /// @param outLen Receives the byte length of the argument excluding its NUL terminator.
    /// @returns True when <paramref name="argIndex"/> exists within the serialized argv region.
    public func TryGetArg(vaddr uint64, argIndex uint32, out outAddr uint64, out outLen uint32) bool {
        outAddr = 0UL
        outLen = 0U
        let argc = SipAbi.ReadU32(vaddr + OffArgc)
        let totalLen = SipAbi.ReadU32(vaddr + OffArgsLen)
        if argIndex >= argc || totalLen > ArgsMaxBytes {
            return false
        }
        var cur uint32 = 0U
        var pos uint32 = 0U
        while pos < totalLen {
            let start = pos
            while pos < totalLen && SipAbi.ReadU8(vaddr + ArgsOffset + uint64(pos)) != 0U {
                pos = pos + 1U
            }
            if cur == argIndex {
                outAddr = vaddr + ArgsOffset + uint64(start)
                outLen = pos - start
                return true
            }
            pos = pos + 1U
            cur = cur + 1U
        }
        return false
    }

    /// Appends one byte to the stdout buffer inside <paramref name="vaddr"/> if space remains.
    /// @param vaddr Mapped writable virtual base address of the 8 KB stdio VMO.
    /// @param b Byte to append.
    public func AppendStdoutByte(vaddr uint64, b uint8) void {
        let cur = SipAbi.ReadU32(vaddr + OffStdoutLen)
        if cur >= StdoutMaxBytes {
            return
        }
        SipAbi.WriteU8(vaddr + StdoutOffset + uint64(cur), b)
        SipAbi.WriteU32(vaddr + OffStdoutLen, cur + 1U)
    }

    /// Appends an ASCII string literal to the stdout buffer inside <paramref name="vaddr"/>.
    /// @param vaddr Mapped writable virtual base address of the 8 KB stdio VMO.
    /// @param text ASCII string literal to append.
    public func AppendStdoutLiteral(vaddr uint64, text string) void {
        var i int32 = 0
        while i < text.Length {
            AppendStdoutByte(vaddr, uint8(text[i]))
            i = i + 1
        }
    }

    /// Appends <paramref name="len"/> bytes from mapped virtual memory <paramref name="srcAddr"/> to stdout.
    /// @param vaddr Mapped writable virtual base address of the 8 KB stdio VMO.
    /// @param srcAddr Readable virtual source address.
    /// @param len Byte length to append.
    public func AppendStdoutMem(vaddr uint64, srcAddr uint64, len uint32) void {
        var i uint32 = 0U
        while i < len {
            AppendStdoutByte(vaddr, SipAbi.ReadU8(srcAddr + uint64(i)))
            i = i + 1U
        }
    }

    /// Compares a mapped argument byte range against an ASCII string literal for exact byte equality.
    /// @param argAddr Mapped virtual address of the argument bytes.
    /// @param argLen Byte length of the argument.
    /// @param lit Expected ASCII string literal.
    /// @returns True when lengths and all bytes match.
    public func ArgEqualsLiteral(argAddr uint64, argLen uint32, lit string) bool {
        if argLen != uint32(lit.Length) {
            return false
        }
        var i int32 = 0
        while i < lit.Length {
            if SipAbi.ReadU8(argAddr + uint64(i)) != uint8(lit[i]) {
                return false
            }
            i = i + 1
        }
        return true
    }

    /// Records the `KindApp` exit code and completion flag and issues a full memory fence.
    /// @param vaddr Mapped writable virtual base address of the 8 KB stdio VMO.
    /// @param exitCode Signed 32-bit process exit code (0 indicates success).
    public func MarkExited(vaddr uint64, exitCode int32) void {
        SipAbi.WriteU32(vaddr + OffExitCode, uint32(exitCode))
        SipAbi.WriteU32(vaddr + OffStatusFlags, StatusFlagExited)
        SipAbi.MemoryFence()
    }
}
