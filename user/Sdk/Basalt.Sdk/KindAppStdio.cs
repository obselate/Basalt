namespace Basalt.Sip.Common
{
    /// <summary>Shared 8 KB zero-copy argv, stdin, stdout, and exit-status VMO protocol for foreground native `KindApp` CLI packages (`pkg run`).</summary>
    public static class KindAppStdio
    {
        /// <summary>Leading 8-byte magic validating an initialized 8 KB `KindApp` stdio VMO ("BSLTAPIO").</summary>
        public const ulong AppStdioMagic = 0xBA5A17415050494FUL;

        /// <summary>Fixed byte size of the shared `KindApp` stdio VMO (2 pages = 8 KB).</summary>
        public const ulong StdioVmoBytes = 8192UL;

        /// <summary>Byte offset of the 32-bit argument count inside the stdio VMO header.</summary>
        public const ulong OffArgc = 0x08UL;

        /// <summary>Byte offset of the 32-bit serialized argv byte length inside the stdio VMO header.</summary>
        public const ulong OffArgsLen = 0x0CUL;

        /// <summary>Byte offset of the 32-bit stdin payload byte length inside the stdio VMO header.</summary>
        public const ulong OffStdinLen = 0x10UL;

        /// <summary>Byte offset of the 32-bit stdout payload byte length inside the stdio VMO header.</summary>
        public const ulong OffStdoutLen = 0x14UL;

        /// <summary>Byte offset of the signed 32-bit process exit code inside the stdio VMO header.</summary>
        public const ulong OffExitCode = 0x18UL;

        /// <summary>Byte offset of the 32-bit completion status bitmask (bit 0 = clean exit recorded).</summary>
        public const ulong OffStatusFlags = 0x1CUL;

        /// <summary>Byte offset of the 64-bit granted capability bitmask stamped by Supervisor prior to launch.</summary>
        public const ulong OffGrantedCaps = 0x20UL;

        /// <summary>Byte offset of the calibrated 64-bit hardware cycle frequency in Hertz stamped by Supervisor.</summary>
        public const ulong OffTscHz = 0x28UL;

        /// <summary>Byte offset of the initial Unix UTC epoch seconds stamped by Supervisor at app launch.</summary>
        public const ulong OffBootUtcSec = 0x30UL;

        /// <summary>Byte offset of the monotonic TSC timestamp paired with <see cref="OffBootUtcSec"/>.</summary>
        public const ulong OffBootUtcTsc = 0x38UL;

        /// <summary>Byte offset of the UTC wall-clock source flags bitmask stamped by Supervisor.</summary>
        public const ulong OffUtcFlags = 0x40UL;

        /// <summary>Byte offset of the 128-byte BasaltBootPlatformExt entropy and CPU-feature block stamped by Supervisor.</summary>
        public const ulong OffPlatformExt = 0x80UL;

        /// <summary>Byte offset where NUL-separated UTF-8 CLI argument tokens begin (1,024 bytes max).</summary>
        public const ulong ArgsOffset = 0x100UL;

        /// <summary>Maximum total bytes of NUL-separated CLI arguments stored at <see cref="ArgsOffset"/>.</summary>
        public const uint ArgsMaxBytes = 1024U;

        /// <summary>Byte offset where UTF-8 standard input bytes begin (1,792 bytes max).</summary>
        public const ulong StdinOffset = 0x500UL;

        /// <summary>Maximum standard input bytes stored at <see cref="StdinOffset"/>.</summary>
        public const uint StdinMaxBytes = 1792U;

        /// <summary>Byte offset where UTF-8 standard output bytes begin (5,120 bytes max).</summary>
        public const ulong StdoutOffset = 0xC00UL;

        /// <summary>Maximum standard output bytes stored at <see cref="StdoutOffset"/>.</summary>
        public const uint StdoutMaxBytes = 5120U;

        /// <summary>Status flag bit indicating the foreground `KindApp` explicitly wrote its exit code before terminating.</summary>
        public const uint StatusFlagExited = 1U;

        /// <summary>Status flag bit indicating stdin data exceeded <see cref="StdinMaxBytes"/> and was truncated.</summary>
        public const uint StatusFlagStdinTruncated = 2U;

        /// <summary>Status flag bit indicating stdout data exceeded <see cref="StdoutMaxBytes"/> and was truncated.</summary>
        public const uint StatusFlagStdoutTruncated = 4U;

        /// <summary>Zeroes an 8 KB mapped stdio VMO and writes <see cref="AppStdioMagic"/>.</summary>
        /// <param name="vaddr">Mapped writable virtual base address of the 8 KB stdio VMO.</param>
        public static void InitBuffer(ulong vaddr)
        {
            SipAbi.MemZero(vaddr, StdioVmoBytes);
            SipAbi.WriteU64(vaddr + 0x00UL, AppStdioMagic);
            SipAbi.MemoryFence();
        }

        /// <summary>Appends one UTF-8 argument slice followed by a NUL terminator into the stdio argv region.</summary>
        /// <param name="vaddr">Mapped writable virtual base address of the 8 KB stdio VMO.</param>
        /// <param name="src">Source ASCII/UTF-8 byte array.</param>
        /// <param name="off">Starting offset inside <paramref name="src"/>.</param>
        /// <param name="len">Byte length of the argument token.</param>
        /// <returns>True when the argument fit within <see cref="ArgsMaxBytes"/>.</returns>
        public static bool AppendArgSlice(ulong vaddr, byte[] src, int off, int len)
        {
            if (src == null || len < 0 || off < 0 || (off + len) > src.Length)
            {
                return false;
            }
            uint curLen = SipAbi.ReadU32(vaddr + OffArgsLen);
            uint needed = curLen + (uint)len + 1U;
            if (needed > ArgsMaxBytes)
            {
                return false;
            }
            for (int i = 0; i < len; i++)
            {
                SipAbi.WriteU8(vaddr + ArgsOffset + (ulong)curLen + (ulong)i, src[off + i]);
            }
            SipAbi.WriteU8(vaddr + ArgsOffset + (ulong)curLen + (ulong)len, 0);
            SipAbi.WriteU32(vaddr + OffArgsLen, needed);
            SipAbi.WriteU32(vaddr + OffArgc, SipAbi.ReadU32(vaddr + OffArgc) + 1U);
            return true;
        }

        /// <summary>Appends one string literal argument followed by a NUL terminator into the stdio argv region.</summary>
        /// <param name="vaddr">Mapped writable virtual base address of the 8 KB stdio VMO.</param>
        /// <param name="arg">Literal argument token.</param>
        /// <returns>True when the argument fit within <see cref="ArgsMaxBytes"/>.</returns>
        public static bool AppendArgLiteral(ulong vaddr, string arg)
        {
            if (arg == null)
            {
                return false;
            }
            int len = arg.Length;
            uint curLen = SipAbi.ReadU32(vaddr + OffArgsLen);
            uint needed = curLen + (uint)len + 1U;
            if (needed > ArgsMaxBytes)
            {
                return false;
            }
            for (int i = 0; i < len; i++)
            {
                SipAbi.WriteU8(vaddr + ArgsOffset + (ulong)curLen + (ulong)i, (byte)arg[i]);
            }
            SipAbi.WriteU8(vaddr + ArgsOffset + (ulong)curLen + (ulong)len, 0);
            SipAbi.WriteU32(vaddr + OffArgsLen, needed);
            SipAbi.WriteU32(vaddr + OffArgc, SipAbi.ReadU32(vaddr + OffArgc) + 1U);
            return true;
        }

        /// <summary>Copies up to <see cref="StdinMaxBytes"/> from <paramref name="src"/> into the stdio stdin buffer and records <see cref="StatusFlagStdinTruncated"/> on overflow.</summary>
        /// <param name="vaddr">Mapped writable virtual base address of the 8 KB stdio VMO.</param>
        /// <param name="src">Source stdin byte array.</param>
        /// <param name="off">Starting offset inside <paramref name="src"/>.</param>
        /// <param name="len">Byte length to copy (clamped to <see cref="StdinMaxBytes"/>).</param>
        /// <returns>Exact number of bytes copied into the stdin region.</returns>
        public static int WriteStdinSlice(ulong vaddr, byte[] src, int off, int len)
        {
            uint status = SipAbi.ReadU32(vaddr + OffStatusFlags) & ~StatusFlagStdinTruncated;
            if (src == null || len <= 0 || off < 0 || (off + len) > src.Length)
            {
                SipAbi.WriteU32(vaddr + OffStdinLen, 0U);
                SipAbi.WriteU32(vaddr + OffStatusFlags, status);
                return 0;
            }
            bool truncated = (uint)len > StdinMaxBytes;
            int copyLen = truncated ? (int)StdinMaxBytes : len;
            for (int i = 0; i < copyLen; i++)
            {
                SipAbi.WriteU8(vaddr + StdinOffset + (ulong)i, src[off + i]);
            }
            SipAbi.WriteU32(vaddr + OffStdinLen, (uint)copyLen);
            if (truncated)
            {
                status |= StatusFlagStdinTruncated;
            }
            SipAbi.WriteU32(vaddr + OffStatusFlags, status);
            return copyLen;
        }

        /// <summary>Resolves the mapped address and byte length of zero-based CLI argument <paramref name="argIndex"/>.</summary>
        /// <param name="vaddr">Mapped readable virtual base address of the 8 KB stdio VMO.</param>
        /// <param name="argIndex">Zero-based argument index.</param>
        /// <param name="outAddr">Receives the mapped virtual address of the argument bytes.</param>
        /// <param name="outLen">Receives the byte length of the argument excluding its NUL terminator.</param>
        /// <returns>True when <paramref name="argIndex"/> exists within the serialized argv region.</returns>
        public static bool TryGetArg(ulong vaddr, uint argIndex, out ulong outAddr, out uint outLen)
        {
            outAddr = 0UL;
            outLen = 0U;
            uint argc = SipAbi.ReadU32(vaddr + OffArgc);
            uint totalLen = SipAbi.ReadU32(vaddr + OffArgsLen);
            if (argIndex >= argc || totalLen > ArgsMaxBytes)
            {
                return false;
            }
            uint cur = 0U;
            uint pos = 0U;
            while (pos < totalLen)
            {
                uint start = pos;
                while (pos < totalLen && SipAbi.ReadU8(vaddr + ArgsOffset + (ulong)pos) != 0)
                {
                    pos++;
                }
                if (cur == argIndex)
                {
                    outAddr = vaddr + ArgsOffset + (ulong)start;
                    outLen = pos - start;
                    return true;
                }
                pos++;
                cur++;
            }
            return false;
        }

        /// <summary>Appends one byte to the stdout buffer inside <paramref name="vaddr"/>, setting <see cref="StatusFlagStdoutTruncated"/> if full.</summary>
        /// <param name="vaddr">Mapped writable virtual base address of the 8 KB stdio VMO.</param>
        /// <param name="b">Byte to append.</param>
        public static void AppendStdoutByte(ulong vaddr, byte b)
        {
            _ = TryAppendStdoutByte(vaddr, b);
        }

        /// <summary>Attempts to append one byte to the stdout buffer inside <paramref name="vaddr"/>, setting <see cref="StatusFlagStdoutTruncated"/> on overflow.</summary>
        /// <param name="vaddr">Mapped writable virtual base address of the 8 KB stdio VMO.</param>
        /// <param name="b">Byte to append.</param>
        /// <returns>True when the byte was written, or false when the 5,120-byte stdout buffer was full.</returns>
        public static bool TryAppendStdoutByte(ulong vaddr, byte b)
        {
            uint cur = SipAbi.ReadU32(vaddr + OffStdoutLen);
            if (cur >= StdoutMaxBytes)
            {
                uint status = SipAbi.ReadU32(vaddr + OffStatusFlags) | StatusFlagStdoutTruncated;
                SipAbi.WriteU32(vaddr + OffStatusFlags, status);
                return false;
            }
            SipAbi.WriteU8(vaddr + StdoutOffset + (ulong)cur, b);
            SipAbi.WriteU32(vaddr + OffStdoutLen, cur + 1U);
            return true;
        }

        /// <summary>Appends as many bytes as fit from <paramref name="srcAddr"/> into stdout and sets <see cref="StatusFlagStdoutTruncated"/> on overflow.</summary>
        /// <param name="vaddr">Mapped writable virtual base address of the 8 KB stdio VMO.</param>
        /// <param name="srcAddr">Readable virtual source address.</param>
        /// <param name="len">Requested byte length to append.</param>
        /// <returns>Exact number of bytes written to the stdout buffer.</returns>
        public static uint AppendStdoutBytes(ulong vaddr, ulong srcAddr, uint len)
        {
            uint written = 0U;
            while (written < len)
            {
                if (!TryAppendStdoutByte(vaddr, SipAbi.ReadU8(srcAddr + (ulong)written)))
                {
                    break;
                }
                written++;
            }
            return written;
        }

        /// <summary>Appends an ASCII string literal to the stdout buffer inside <paramref name="vaddr"/>.</summary>
        /// <param name="vaddr">Mapped writable virtual base address of the 8 KB stdio VMO.</param>
        /// <param name="text">ASCII string literal to append.</param>
        public static void AppendStdoutLiteral(ulong vaddr, string text)
        {
            if (text == null)
            {
                return;
            }
            for (int i = 0; i < text.Length; i++)
            {
                AppendStdoutByte(vaddr, (byte)text[i]);
            }
        }

        /// <summary>Appends <paramref name="len"/> bytes from mapped virtual memory <paramref name="srcAddr"/> to stdout.</summary>
        /// <param name="vaddr">Mapped writable virtual base address of the 8 KB stdio VMO.</param>
        /// <param name="srcAddr">Readable virtual source address.</param>
        /// <param name="len">Byte length to append.</param>
        public static void AppendStdoutMem(ulong vaddr, ulong srcAddr, uint len)
        {
            for (uint i = 0U; i < len; i++)
            {
                AppendStdoutByte(vaddr, SipAbi.ReadU8(srcAddr + (ulong)i));
            }
        }

        /// <summary>Compares a mapped argument byte range against an ASCII string literal for exact byte equality.</summary>
        /// <param name="argAddr">Mapped virtual address of the argument bytes.</param>
        /// <param name="argLen">Byte length of the argument.</param>
        /// <param name="lit">Expected ASCII string literal.</param>
        /// <returns>True when lengths and all bytes match.</returns>
        public static bool ArgEqualsLiteral(ulong argAddr, uint argLen, string lit)
        {
            if (lit == null || argLen != (uint)lit.Length)
            {
                return false;
            }
            for (int i = 0; i < lit.Length; i++)
            {
                if (SipAbi.ReadU8(argAddr + (ulong)i) != (byte)lit[i])
                {
                    return false;
                }
            }
            return true;
        }

        /// <summary>Records the `KindApp` exit code and completion flag while preserving truncation bits, and issues a full memory fence.</summary>
        /// <param name="vaddr">Mapped writable virtual base address of the 8 KB stdio VMO.</param>
        /// <param name="exitCode">Signed 32-bit process exit code (0 indicates success).</param>
        public static void MarkExited(ulong vaddr, int exitCode)
        {
            SipAbi.WriteU32(vaddr + OffExitCode, (uint)exitCode);
            uint flags = SipAbi.ReadU32(vaddr + OffStatusFlags) | StatusFlagExited;
            SipAbi.WriteU32(vaddr + OffStatusFlags, flags);
            SipAbi.MemoryFence();
        }
    }
}
