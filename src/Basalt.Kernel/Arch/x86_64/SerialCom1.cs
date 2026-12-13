using Basalt.Kernel.Sync;

namespace Basalt.Kernel.Arch.X86_64
{
    /// <summary>Provides polled 115200 8N1 diagnostic serial output over PC COM1 (0x3F8) serialized by a rank-4 spinlock.</summary>
    internal static unsafe class SerialCom1
    {
        /// <summary>Base I/O port address for COM1 UART.</summary>
        private const ushort Com1Base = 0x3F8;

        /// <summary>Innermost rank-4 IRQ-safe ticket spinlock serializing COM1 and telemetry lines across cores.</summary>
        internal static TicketSpinLock SerialLock;

        /// <summary>Configures COM1 UART at 115200 baud, 8 data bits, no parity, 1 stop bit, with FIFO enabled.</summary>
        internal static void Initialize()
        {
            CpuNative.OutByte((ushort)(Com1Base + 1), 0x00);
            CpuNative.OutByte((ushort)(Com1Base + 3), 0x80);
            CpuNative.OutByte((ushort)(Com1Base + 0), 0x01);
            CpuNative.OutByte((ushort)(Com1Base + 1), 0x00);
            CpuNative.OutByte((ushort)(Com1Base + 3), 0x03);
            CpuNative.OutByte((ushort)(Com1Base + 2), 0xC7);
            CpuNative.OutByte((ushort)(Com1Base + 4), 0x0B);
        }

        /// <summary>Waits until the UART transmit holding register is empty and writes one byte without acquiring <see cref="SerialLock"/>.</summary>
        /// <param name="value">Raw byte to transmit.</param>
        internal static void WriteByteUnlocked(byte value)
        {
            while ((CpuNative.InByte((ushort)(Com1Base + 5)) & 0x20) == 0) { }
            CpuNative.OutByte(Com1Base, value);
        }

        /// <summary>Writes an ASCII-compatible string to COM1 without acquiring <see cref="SerialLock"/>, expanding LF to CRLF.</summary>
        /// <param name="text">The text string to emit.</param>
        internal static void WriteUnlocked(string text)
        {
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
            WriteUnlocked(text);
            WriteByteUnlocked((byte)'\r');
            WriteByteUnlocked((byte)'\n');
        }

        /// <summary>Writes a 64-bit unsigned integer formatted as 0x followed by 16 uppercase hex digits under <see cref="SerialLock"/>.</summary>
        /// <param name="value">The value to format.</param>
        internal static void WriteHex(ulong value)
        {
            fixed (TicketSpinLock* lk = &SerialLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.SerialTelemetry);
                WriteHexUnlocked(value);
                IrqSpinLock.Release(lk, tok);
            }
        }

        /// <summary>Writes a 64-bit unsigned integer formatted in base 10 under <see cref="SerialLock"/>.</summary>
        /// <param name="value">The value to format.</param>
        internal static void WriteDec(ulong value)
        {
            fixed (TicketSpinLock* lk = &SerialLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.SerialTelemetry);
                WriteDecUnlocked(value);
                IrqSpinLock.Release(lk, tok);
            }
        }
    }
}
