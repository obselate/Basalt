using Basalt.Kernel.Sync;

namespace Basalt.Kernel.Arch.X86_64
{
    /// <summary>Provides polled 115200 8N1 diagnostic serial output over PC COM1 (0x3F8) serialized by a rank-5 spinlock.</summary>
    internal static unsafe class SerialCom1
    {
        /// <summary>Base I/O port address for COM1 UART.</summary>
        private const ushort Com1Base = 0x3F8;

        /// <summary>Maximum LSR transmit-ready spin iterations before abandoning a stalled UART.</summary>
        private const uint MaxTxPollSpins = 65536u;

        /// <summary>True when a responsive 16550-compatible COM1 UART was detected during early initialization.</summary>
        internal static bool IsPresent;

        /// <summary>Innermost rank-5 IRQ-safe ticket spinlock serializing COM1 and telemetry lines across cores.</summary>
        internal static TicketSpinLock SerialLock;

        /// <summary>Detects COM1 UART presence and configures 115200 baud, 8 data bits, no parity, 1 stop bit, with FIFO enabled.</summary>
        internal static void Initialize()
        {
            byte lsr = CpuNative.InByte((ushort)(Com1Base + 5));
            if (lsr == 0xFF)
            {
                IsPresent = false;
                return;
            }

            CpuNative.OutByte((ushort)(Com1Base + 7), 0x5A);
            byte r0 = CpuNative.InByte((ushort)(Com1Base + 7));
            CpuNative.OutByte((ushort)(Com1Base + 7), 0xA5);
            byte r1 = CpuNative.InByte((ushort)(Com1Base + 7));
            if (r0 != 0x5A || r1 != 0xA5)
            {
                IsPresent = false;
                return;
            }

            CpuNative.OutByte((ushort)(Com1Base + 1), 0x00);
            CpuNative.OutByte((ushort)(Com1Base + 3), 0x80);
            CpuNative.OutByte((ushort)(Com1Base + 0), 0x01);
            CpuNative.OutByte((ushort)(Com1Base + 1), 0x00);
            CpuNative.OutByte((ushort)(Com1Base + 3), 0x03);
            CpuNative.OutByte((ushort)(Com1Base + 2), 0xC7);
            CpuNative.OutByte((ushort)(Com1Base + 4), 0x0B);
            IsPresent = true;
        }

        /// <summary>Waits until the UART transmit holding register is empty and writes one byte without acquiring <see cref="SerialLock"/>.</summary>
        /// <param name="value">Raw byte to transmit.</param>
        internal static void WriteByteUnlocked(byte value)
        {
            if (!IsPresent)
            {
                return;
            }
            bool ready = false;
            for (uint spins = 0; spins < MaxTxPollSpins; spins++)
            {
                if ((CpuNative.InByte((ushort)(Com1Base + 5)) & 0x20) != 0)
                {
                    ready = true;
                    break;
                }
                CpuNative.SpinPause();
            }
            if (!ready)
            {
                IsPresent = false;
                return;
            }
            CpuNative.OutByte(Com1Base, value);
        }

        /// <summary>Writes an ASCII-compatible string to COM1 without acquiring <see cref="SerialLock"/>, expanding LF to CRLF.</summary>
        /// <param name="text">The text string to emit.</param>
        internal static void WriteUnlocked(string text)
        {
            if (!IsPresent)
            {
                return;
            }
            fixed (char* ptr = text)
            {
                int len = text.Length;
                for (int i = 0; i < len; i++)
                {
                    char c = ptr[i];
                    if (c == '\n')
                    {
                        WriteByteUnlocked((byte)'\r');
                    }
                    WriteByteUnlocked((byte)c);
                }
            }
        }

        /// <summary>Writes a 64-bit unsigned integer as 0x followed by 16 uppercase hex digits without acquiring <see cref="SerialLock"/>.</summary>
        /// <param name="value">The value to format.</param>
        internal static void WriteHexUnlocked(ulong value)
        {
            if (!IsPresent)
            {
                return;
            }
            WriteUnlocked("0x");
            for (int shift = 60; shift >= 0; shift -= 4)
            {
                uint nibble = (uint)((value >> shift) & 0xFUL);
                byte ch = nibble < 10 ? (byte)('0' + nibble) : (byte)('A' + (nibble - 10));
                WriteByteUnlocked(ch);
            }
        }

        /// <summary>Writes a 64-bit unsigned integer formatted in base 10 without acquiring <see cref="SerialLock"/>.</summary>
        /// <param name="value">The value to format.</param>
        internal static void WriteDecUnlocked(ulong value)
        {
            if (!IsPresent)
            {
                return;
            }
            byte* digits = stackalloc byte[24];
            int count = 0;
            if (value == 0)
            {
                WriteByteUnlocked((byte)'0');
                return;
            }
            while (value > 0)
            {
                digits[count++] = (byte)('0' + (value % 10));
                value /= 10;
            }
            for (int i = count - 1; i >= 0; i--)
            {
                WriteByteUnlocked(digits[i]);
            }
        }

        /// <summary>Writes a single byte to COM1 under <see cref="SerialLock"/>.</summary>
        /// <param name="value">Raw byte to transmit.</param>
        internal static void WriteByte(byte value)
        {
            if (!IsPresent)
            {
                return;
            }
            fixed (TicketSpinLock* lk = &SerialLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.SerialTelemetry);
                WriteByteUnlocked(value);
                IrqSpinLock.Release(lk, tok);
            }
        }

        /// <summary>Writes an ASCII-compatible string to COM1 under <see cref="SerialLock"/>.</summary>
        /// <param name="text">The text string to emit.</param>
        internal static void Write(string text)
        {
            if (!IsPresent)
            {
                return;
            }
            fixed (TicketSpinLock* lk = &SerialLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.SerialTelemetry);
                WriteUnlocked(text);
                IrqSpinLock.Release(lk, tok);
            }
        }

        /// <summary>Writes a string followed by CRLF to COM1 atomically under <see cref="SerialLock"/>.</summary>
        /// <param name="text">The line text to emit.</param>
        internal static void WriteLine(string text)
        {
            if (!IsPresent)
            {
                return;
            }
            fixed (TicketSpinLock* lk = &SerialLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.SerialTelemetry);
                WriteUnlocked(text);
                WriteByteUnlocked((byte)'\r');
                WriteByteUnlocked((byte)'\n');
                IrqSpinLock.Release(lk, tok);
            }
        }

        /// <summary>Writes a string followed by CRLF to COM1 without locking, reserved for panic paths.</summary>
        /// <param name="text">The line text to emit.</param>
        internal static void WriteLineUnlocked(string text)
        {
            if (!IsPresent)
            {
                return;
            }
            WriteUnlocked(text);
            WriteByteUnlocked((byte)'\r');
            WriteByteUnlocked((byte)'\n');
        }

        /// <summary>Writes a 64-bit unsigned integer formatted as 0x followed by 16 uppercase hex digits under <see cref="SerialLock"/>.</summary>
        /// <param name="value">The value to format.</param>
        internal static void WriteHex(ulong value)
        {
            if (!IsPresent)
            {
                return;
            }
            fixed (TicketSpinLock* lk = &SerialLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.SerialTelemetry);
                WriteHexUnlocked(value);
                IrqSpinLock.Release(lk, tok);
            }
        }

        /// <summary>Writes a raw ASCII byte buffer to COM1 atomically under <see cref="SerialLock"/>, expanding LF to CRLF.</summary>
        /// <param name="data">Pointer to the ASCII byte buffer.</param>
        /// <param name="length">Number of bytes to emit.</param>
        internal static void WriteAsciiBuffer(byte* data, int length)
        {
            if (!IsPresent || data == null || length <= 0)
            {
                return;
            }
            fixed (TicketSpinLock* lk = &SerialLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.SerialTelemetry);
                for (int i = 0; i < length; i++)
                {
                    byte b = data[i];
                    if (b == (byte)'\n')
                    {
                        WriteByteUnlocked((byte)'\r');
                    }
                    WriteByteUnlocked(b);
                }
                IrqSpinLock.Release(lk, tok);
            }
        }

        /// <summary>Attempts a non-blocking single-byte read from COM1 under <see cref="SerialLock"/>.</summary>
        /// <param name="value">Receives the received byte on success, or 0 when the RX FIFO is empty.</param>
        /// <returns>True when a byte was dequeued from COM1.</returns>
        internal static bool TryReadByte(out byte value)
        {
            value = 0;
            if (!IsPresent)
            {
                return false;
            }
            bool got = false;
            fixed (TicketSpinLock* lk = &SerialLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.SerialTelemetry);
                byte lsr = CpuNative.InByte((ushort)(Com1Base + 5));
                if (lsr != 0xFF && (lsr & 0x01) != 0)
                {
                    value = CpuNative.InByte(Com1Base);
                    got = true;
                }
                IrqSpinLock.Release(lk, tok);
            }
            return got;
        }

        /// <summary>Writes a 64-bit unsigned integer formatted in base 10 under <see cref="SerialLock"/>.</summary>
        /// <param name="value">The value to format.</param>
        internal static void WriteDec(ulong value)
        {
            if (!IsPresent)
            {
                return;
            }
            fixed (TicketSpinLock* lk = &SerialLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.SerialTelemetry);
                WriteDecUnlocked(value);
                IrqSpinLock.Release(lk, tok);
            }
        }
    }
}
