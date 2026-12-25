using System.Runtime.InteropServices;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Sync;

namespace Basalt.Kernel.Arch.Arm64
{
    /// <summary>Fixed 4 KB early-boot buffer capturing PL011 output emitted prior to ACPI SPCR discovery.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct EarlyPl011Buffer
    {
        /// <summary>Queued ASCII bytes awaiting SPCR UART adoption.</summary>
        internal fixed byte Bytes[4096];
    }

    /// <summary>Provides lock-ordered PL011 and SBSA UART serial telemetry output for ARM64 systems.</summary>
    internal static unsafe class SerialPl011
    {
        /// <summary>Capacity of the early-boot serial buffer in bytes.</summary>
        private const int EarlyBufferBytes = 4096;
        /// <summary>Default PL011 physical base address on QEMU virt when ACPI SPCR is not yet parsed.</summary>
        internal const ulong DefaultPl011BasePhys = 0x0900_0000UL;

        /// <summary>PL011 Data Register offset.</summary>
        private const ulong RegDr = 0x00UL;

        /// <summary>PL011 Flag Register offset.</summary>
        private const ulong RegFr = 0x18UL;

        /// <summary>PL011 Control Register offset.</summary>
        private const ulong RegCr = 0x30UL;

        /// <summary>PL011 Flag Register bit 4 indicating RX FIFO empty.</summary>
        private const uint FlagRxEmpty = 1u << 4;

        /// <summary>PL011 Flag Register bit 5 indicating TX FIFO full.</summary>
        private const uint FlagTxFull = 1u << 5;

        /// <summary>SMP-safe ticket spinlock serializing telemetry lines across ARM64 cores.</summary>
        internal static TicketSpinLock SerialLock;

        /// <summary>True when a valid PL011/SBSA UART base address is active.</summary>
        internal static bool IsPresent;

        /// <summary>True while early-boot output is buffered awaiting ACPI SPCR discovery.</summary>
        internal static bool IsBufferingEarly;

        /// <summary>Gets whether serial output is either live on hardware or buffered awaiting SPCR discovery.</summary>
        internal static bool IsAcceptingOutput => IsPresent || IsBufferingEarly;

        /// <summary>True when early-boot output exceeded <see cref="EarlyBufferBytes"/> prior to SPCR adoption.</summary>
        internal static bool EarlyBufferOverflowed;

        /// <summary>4 KB-aligned physical base address of the active PL011 UART.</summary>
        internal static ulong UartBasePhys = DefaultPl011BasePhys;

        /// <summary>Static backing storage for early-boot bytes emitted prior to SPCR parsing.</summary>
        private static EarlyPl011Buffer _earlyBuf;

        /// <summary>Number of queued bytes currently stored in <see cref="_earlyBuf"/>.</summary>
        private static int _earlyLen;

        /// <summary>Initializes early serial state without touching unverified MMIO before ACPI SPCR parsing.</summary>
        internal static void Initialize()
        {
            UartBasePhys = 0UL;
            IsPresent = false;
            IsBufferingEarly = true;
            EarlyBufferOverflowed = false;
            _earlyLen = 0;
        }

        /// <summary>Switches the active PL011 UART base address after ACPI SPCR discovery, enables TX/RX, and flushes buffered early output.</summary>
        /// <param name="basePhys">4 KB-aligned physical base address reported by ACPI SPCR.</param>
        internal static void AdoptSpcrBase(ulong basePhys)
        {
            if (basePhys == 0UL || (basePhys & 0xFFFUL) != 0UL)
            {
                return;
            }
            fixed (TicketSpinLock* lk = &SerialLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.SerialTelemetry);
                UartBasePhys = basePhys;
                IsPresent = true;
                IsBufferingEarly = false;
                uint cr = KernelPlatform.ReadMmioU32(UartBasePhys + RegCr);
                if ((cr & 0x0301u) != 0x0301u)
                {
                    KernelPlatform.WriteMmioU32(UartBasePhys + RegCr, cr | 0x0301u);
                }
                int pending = _earlyLen;
                _earlyLen = 0;
                if (pending > 0)
                {
                    fixed (EarlyPl011Buffer* buf = &_earlyBuf)
                    {
                        for (int i = 0; i < pending; i++)
                        {
                            WriteByteUnlocked(buf->Bytes[i]);
                        }
                    }
                }
                IrqSpinLock.Release(lk, tok);
            }
        }

        /// <summary>Writes one byte directly to the PL011 TX FIFO (or buffers it prior to SPCR adoption) while holding <see cref="SerialLock"/>.</summary>
        /// <param name="value">Byte to transmit.</param>
        internal static void WriteByteUnlocked(byte value)
        {
            if (!IsPresent || UartBasePhys == 0UL)
            {
                if (IsBufferingEarly)
                {
                    if (_earlyLen < EarlyBufferBytes)
                    {
                        fixed (EarlyPl011Buffer* buf = &_earlyBuf)
                        {
                            buf->Bytes[_earlyLen++] = value;
                        }
                    }
                    else
                    {
                        EarlyBufferOverflowed = true;
                    }
                }
                return;
            }
            bool ready = false;
            for (int spin = 0; spin < 100_000; spin++)
            {
                if ((KernelPlatform.ReadMmioU32(UartBasePhys + RegFr) & FlagTxFull) == 0u)
                {
                    ready = true;
                    break;
                }
            }
            if (!ready)
            {
                return;
            }
            KernelPlatform.WriteMmioU32(UartBasePhys + RegDr, value);
        }

        /// <summary>Writes an ASCII string without acquiring <see cref="SerialLock"/>.</summary>
        /// <param name="text">ASCII string to transmit.</param>
        internal static void WriteUnlocked(string text)
        {
            if (!IsAcceptingOutput || text == null)
            {
                return;
            }
            fixed (char* ptr = text)
            {
                int len = text.Length;
                for (int i = 0; i < len; i++)
                {
                    WriteByteUnlocked((byte)ptr[i]);
                }
            }
        }

        /// <summary>Writes an ASCII line terminated by CRLF without acquiring <see cref="SerialLock"/>.</summary>
        /// <param name="text">ASCII line to transmit.</param>
        internal static void WriteLineUnlocked(string text)
        {
            WriteUnlocked(text);
            WriteByteUnlocked((byte)'\r');
            WriteByteUnlocked((byte)'\n');
        }

        /// <summary>Writes a 64-bit unsigned integer in uppercase hexadecimal with 0x prefix without acquiring <see cref="SerialLock"/>.</summary>
        /// <param name="value">64-bit unsigned integer.</param>
        internal static void WriteHexUnlocked(ulong value)
        {
            WriteByteUnlocked((byte)'0');
            WriteByteUnlocked((byte)'x');
            for (int shift = 60; shift >= 0; shift -= 4)
            {
                uint nibble = (uint)((value >> shift) & 0xFUL);
                byte ch = nibble < 10u ? (byte)('0' + nibble) : (byte)('A' + (nibble - 10u));
                WriteByteUnlocked(ch);
            }
        }

        /// <summary>Writes a 64-bit unsigned integer in base 10 without acquiring <see cref="SerialLock"/>.</summary>
        /// <param name="value">64-bit unsigned integer.</param>
        internal static void WriteDecUnlocked(ulong value)
        {
            if (value == 0UL)
            {
                WriteByteUnlocked((byte)'0');
                return;
            }
            byte* digits = stackalloc byte[20];
            int count = 0;
            while (value > 0UL)
            {
                digits[count++] = (byte)('0' + (value % 10UL));
                value /= 10UL;
            }
            for (int i = count - 1; i >= 0; i--)
            {
                WriteByteUnlocked(digits[i]);
            }
        }

        /// <summary>Acquires <see cref="SerialLock"/> and writes an ASCII string.</summary>
        /// <param name="text">ASCII string to transmit.</param>
        internal static void Write(string text)
        {
            if (!IsAcceptingOutput)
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

        /// <summary>Acquires <see cref="SerialLock"/> and writes an ASCII line terminated by CRLF.</summary>
        /// <param name="text">ASCII string line.</param>
        internal static void WriteLine(string text)
        {
            if (!IsAcceptingOutput)
            {
                return;
            }
            fixed (TicketSpinLock* lk = &SerialLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.SerialTelemetry);
                WriteLineUnlocked(text);
                IrqSpinLock.Release(lk, tok);
            }
        }

        /// <summary>Acquires <see cref="SerialLock"/> and writes a 64-bit unsigned hexadecimal integer.</summary>
        /// <param name="value">64-bit unsigned integer.</param>
        internal static void WriteHex(ulong value)
        {
            if (!IsAcceptingOutput)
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

        /// <summary>Acquires <see cref="SerialLock"/> and writes a 64-bit unsigned decimal integer.</summary>
        /// <param name="value">64-bit unsigned integer.</param>
        internal static void WriteDec(ulong value)
        {
            if (!IsAcceptingOutput)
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

        /// <summary>Acquires <see cref="SerialLock"/> and writes a raw ASCII byte buffer.</summary>
        /// <param name="buffer">Pointer to ASCII bytes.</param>
        /// <param name="length">Number of bytes to transmit.</param>
        internal static void WriteAsciiBuffer(byte* buffer, int length)
        {
            if (!IsAcceptingOutput || buffer == null || length <= 0)
            {
                return;
            }
            fixed (TicketSpinLock* lk = &SerialLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.SerialTelemetry);
                for (int i = 0; i < length; i++)
                {
                    WriteByteUnlocked(buffer[i]);
                }
                IrqSpinLock.Release(lk, tok);
            }
        }
        /// <summary>Attempts a non-blocking single-byte read from the PL011 RX FIFO under <see cref="SerialLock"/>.</summary>
        /// <param name="value">Receives the dequeued byte on success, or 0 when the RX FIFO is empty.</param>
        /// <returns>True when a byte was dequeued from the PL011 UART.</returns>
        internal static bool TryReadByte(out byte value)
        {
            value = 0;
            if (!IsPresent || UartBasePhys == 0UL)
            {
                return false;
            }
            bool got = false;
            fixed (TicketSpinLock* lk = &SerialLock)
            {
                SpinLockToken tok = IrqSpinLock.Acquire(lk, LockRank.SerialTelemetry);
                if ((KernelPlatform.ReadMmioU32(UartBasePhys + RegFr) & FlagRxEmpty) == 0u)
                {
                    value = (byte)(KernelPlatform.ReadMmioU32(UartBasePhys + RegDr) & 0xFFu);
                    got = true;
                }
                IrqSpinLock.Release(lk, tok);
            }
            return got;
        }
    }
}
