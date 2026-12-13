namespace Basalt.Kernel.Arch.X86_64
{
    internal static unsafe class SerialCom1
    {
        private const ushort Com1Base = 0x3F8;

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

        internal static void WriteByte(byte value)
        {
            while ((CpuNative.InByte((ushort)(Com1Base + 5)) & 0x20) == 0) { }
            CpuNative.OutByte(Com1Base, value);
        }

        internal static void Write(string text)
        {
            fixed (char* ptr = text)
            {
                int len = text.Length;
                for (int i = 0; i < len; i++)
                {
                    char c = ptr[i];
                    if (c == '\n')
                    {
                        WriteByte((byte)'\r');
                    }
                    WriteByte((byte)c);
                }
            }
        }

        internal static void WriteLine(string text)
        {
            Write(text);
            WriteByte((byte)'\r');
            WriteByte((byte)'\n');
        }

        internal static void WriteHex(ulong value)
        {
            Write("0x");
            for (int shift = 60; shift >= 0; shift -= 4)
            {
                uint nibble = (uint)((value >> shift) & 0xFUL);
                byte ch = nibble < 10 ? (byte)('0' + nibble) : (byte)('A' + (nibble - 10));
                WriteByte(ch);
            }
        }

        internal static void WriteDec(ulong value)
        {
            byte* digits = stackalloc byte[24];
            int count = 0;
            if (value == 0)
            {
                WriteByte((byte)'0');
                return;
            }
            while (value > 0)
            {
                digits[count++] = (byte)('0' + (value % 10));
                value /= 10;
            }
            for (int i = count - 1; i >= 0; i--)
            {
                WriteByte(digits[i]);
            }
        }
    }
}
