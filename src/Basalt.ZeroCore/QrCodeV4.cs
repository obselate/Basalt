using System.Runtime.InteropServices;

namespace Basalt.ZeroCore
{
    /// <summary>Fixed 33x33 bit-packed QR Code Version 4 module matrix (137 bytes).</summary>
    [StructLayout(LayoutKind.Sequential)]
    public unsafe struct QrMatrix33
    {
        /// <summary>Width and height of a Version 4 QR Code matrix in modules (33).</summary>
        public const int Dimension = 33;

        /// <summary>Bit-packed row-major module bitmap (1089 bits stored in 137 bytes, bit 1 = dark module).</summary>
        public fixed byte Bits[137];
    }

    /// <summary>Pure-integer, zero-allocation ISO/IEC 18004 Version 4-L Byte-mode QR Code encoder (33x33 modules, 80 data + 20 GF(256) Reed-Solomon ECC codewords).</summary>
    public static unsafe class QrCodeV4
    {
        /// <summary>Maximum payload byte length encodable in a Version 4-L Byte-mode QR Code (78 bytes).</summary>
        public const int MaxPayloadBytes = 78;

        /// <summary>Number of data codewords in Version 4 ECC Level L (80).</summary>
        public const int DataCodewordCount = 80;

        /// <summary>Number of Reed-Solomon ECC codewords in Version 4 ECC Level L (20).</summary>
        public const int EccCodewordCount = 20;

        /// <summary>Total codeword count in Version 4 ECC Level L (100).</summary>
        public const int TotalCodewordCount = 100;

        /// <summary>GF(256) irreducible primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D).</summary>
        private const int GfPrimitivePoly = 0x11D;

        /// <summary>Encodes up to 78 payload bytes into a scannable Version 4-L QR Code matrix using mask pattern 0.</summary>
        /// <param name="payload">Pointer to raw ASCII or UTF-8 payload bytes.</param>
        /// <param name="length">Payload byte length (clamped to 0..78).</param>
        /// <param name="matrix">Receives the encoded 33x33 dark/light module matrix.</param>
        /// <returns>True when encoding completed cleanly.</returns>
        public static bool Encode(byte* payload, int length, out QrMatrix33 matrix)
        {
            matrix = default;
            if (length < 0 || (length > 0 && payload == null))
            {
                return false;
            }
            if (length > MaxPayloadBytes)
            {
                length = MaxPayloadBytes;
            }

            byte* codewords = stackalloc byte[TotalCodewordCount];
            BuildCodewords(payload, length, codewords);

            byte* isFunc = stackalloc byte[137];
            for (int i = 0; i < 137; i++)
            {
                isFunc[i] = 0;
            }

            fixed (byte* dstBits = matrix.Bits)
            {
                PlaceFunctionPatterns(dstBits, isFunc);
                PlaceDataAndApplyMask0(dstBits, isFunc, codewords);
                WriteFormatInfoLevelLMask0(dstBits);
            }
            return true;
        }

        /// <summary>Builds the 100 Version 4-L codewords (80 Byte-mode padded data codewords followed by 20 GF(256) Reed-Solomon ECC codewords).</summary>
        /// <param name="payload">Pointer to input payload bytes.</param>
        /// <param name="length">Payload byte length (0..78).</param>
        /// <param name="codewordsOut">Destination 100-byte codeword buffer.</param>
        public static void BuildCodewords(byte* payload, int length, byte* codewordsOut)
        {
            if (length < 0)
            {
                length = 0;
            }
            if (length > MaxPayloadBytes)
            {
                length = MaxPayloadBytes;
            }

            for (int i = 0; i < TotalCodewordCount; i++)
            {
                codewordsOut[i] = 0;
            }

            int bitPos = 0;
            AppendBits(codewordsOut, ref bitPos, 0x4u, 4);
            AppendBits(codewordsOut, ref bitPos, (uint)length, 8);
            for (int i = 0; i < length; i++)
            {
                AppendBits(codewordsOut, ref bitPos, payload[i], 8);
            }

            int maxDataBits = DataCodewordCount * 8;
            int termBits = maxDataBits - bitPos;
            if (termBits > 4)
            {
                termBits = 4;
            }
            if (termBits > 0)
            {
                AppendBits(codewordsOut, ref bitPos, 0u, termBits);
            }
            int rem = bitPos & 7;
            if (rem != 0)
            {
                AppendBits(codewordsOut, ref bitPos, 0u, 8 - rem);
            }

            int bytePos = bitPos >> 3;
            byte pad = 0xEC;
            while (bytePos < DataCodewordCount)
            {
                codewordsOut[bytePos++] = pad;
                pad = pad == 0xEC ? (byte)0x11 : (byte)0xEC;
            }

            ComputeReedSolomonEcc(codewordsOut, DataCodewordCount, codewordsOut + DataCodewordCount, EccCodewordCount);
        }

        /// <summary>Returns whether module (<paramref name="x"/>, <paramref name="y"/>) is dark in <paramref name="matrix"/>.</summary>
        /// <param name="matrix">Encoded Version 4 QR matrix.</param>
        /// <param name="x">Zero-based horizontal module coordinate (0..32).</param>
        /// <param name="y">Zero-based vertical module coordinate (0..32).</param>
        /// <returns>True when the module is dark (black), or false when light or out of bounds.</returns>
        public static bool GetModule(in QrMatrix33 matrix, int x, int y)
        {
            if (x < 0 || x >= QrMatrix33.Dimension || y < 0 || y >= QrMatrix33.Dimension)
            {
                return false;
            }
            int idx = (y * QrMatrix33.Dimension) + x;
            fixed (byte* bits = matrix.Bits)
            {
                return (bits[idx >> 3] & (1 << (idx & 7))) != 0;
            }
        }

        /// <summary>Multiplies two elements in GF(256) modulo the QR primitive polynomial 0x11D.</summary>
        /// <param name="a">First field element.</param>
        /// <param name="b">Second field element.</param>
        /// <returns>Product in GF(256).</returns>
        public static byte GfMul(byte a, byte b)
        {
            int acc = 0;
            int x = a;
            int y = b;
            for (int bit = 0; bit < 8; bit++)
            {
                if ((y & 1) != 0)
                {
                    acc ^= x;
                }
                bool carry = (x & 0x80) != 0;
                x <<= 1;
                if (carry)
                {
                    x ^= GfPrimitivePoly;
                }
                y >>= 1;
            }
            return (byte)acc;
        }

        /// <summary>Computes <paramref name="eccLen"/> Reed-Solomon parity bytes over <paramref name="data"/> in GF(256).</summary>
        /// <param name="data">Pointer to input data codewords.</param>
        /// <param name="dataLen">Number of input data codewords.</param>
        /// <param name="eccOut">Destination buffer receiving <paramref name="eccLen"/> parity codewords.</param>
        /// <param name="eccLen">Number of ECC parity codewords (1..32).</param>
        private static void ComputeReedSolomonEcc(byte* data, int dataLen, byte* eccOut, int eccLen)
        {
            byte* gen = stackalloc byte[33];
            for (int i = 0; i <= eccLen; i++)
            {
                gen[i] = 0;
            }
            gen[0] = 1;
            byte root = 1;
            for (int i = 0; i < eccLen; i++)
            {
                for (int j = i + 1; j >= 1; j--)
                {
                    gen[j] = (byte)(gen[j] ^ GfMul(gen[j - 1], root));
                }
                root = GfMul(root, 2);
            }

            for (int i = 0; i < eccLen; i++)
            {
                eccOut[i] = 0;
            }
            for (int i = 0; i < dataLen; i++)
            {
                byte factor = (byte)(data[i] ^ eccOut[0]);
                for (int j = 0; j < eccLen - 1; j++)
                {
                    eccOut[j] = eccOut[j + 1];
                }
                eccOut[eccLen - 1] = 0;
                for (int j = 0; j < eccLen; j++)
                {
                    eccOut[j] = (byte)(eccOut[j] ^ GfMul(gen[j + 1], factor));
                }
            }
        }

        /// <summary>Appends <paramref name="bitCount"/> most-significant bits of <paramref name="value"/> into <paramref name="buf"/>.</summary>
        /// <param name="buf">Destination big-endian bit stream buffer.</param>
        /// <param name="bitPos">Running bit offset incremented by <paramref name="bitCount"/>.</param>
        /// <param name="value">Bit field value.</param>
        /// <param name="bitCount">Number of bits to emit.</param>
        private static void AppendBits(byte* buf, ref int bitPos, uint value, int bitCount)
        {
            for (int i = bitCount - 1; i >= 0; i--)
            {
                if (((value >> i) & 1u) != 0u)
                {
                    buf[bitPos >> 3] |= (byte)(1 << (7 - (bitPos & 7)));
                }
                bitPos++;
            }
        }

        /// <summary>Sets a single module bit inside a 137-byte 33x33 packed bitmap.</summary>
        /// <param name="bits">137-byte bitmap buffer.</param>
        /// <param name="x">Horizontal coordinate (0..32).</param>
        /// <param name="y">Vertical coordinate (0..32).</param>
        /// <param name="dark">True to set bit to 1, false to clear to 0.</param>
        private static void SetBit(byte* bits, int x, int y, bool dark)
        {
            if (x < 0 || x >= QrMatrix33.Dimension || y < 0 || y >= QrMatrix33.Dimension)
            {
                return;
            }
            int idx = (y * QrMatrix33.Dimension) + x;
            byte mask = (byte)(1 << (idx & 7));
            if (dark)
            {
                bits[idx >> 3] |= mask;
            }
            else
            {
                bits[idx >> 3] &= (byte)~mask;
            }
        }

        /// <summary>Reads a single module bit from a 137-byte 33x33 packed bitmap.</summary>
        /// <param name="bits">137-byte bitmap buffer.</param>
        /// <param name="x">Horizontal coordinate (0..32).</param>
        /// <param name="y">Vertical coordinate (0..32).</param>
        /// <returns>True when the bit is set.</returns>
        private static bool GetBit(byte* bits, int x, int y)
        {
            int idx = (y * QrMatrix33.Dimension) + x;
            return (bits[idx >> 3] & (1 << (idx & 7))) != 0;
        }

        /// <summary>Places a function-pattern module and marks it occupied in <paramref name="isFunc"/>.</summary>
        /// <param name="bits">Module color bitmap.</param>
        /// <param name="isFunc">Function-module occupancy bitmap.</param>
        /// <param name="x">Horizontal coordinate (0..32).</param>
        /// <param name="y">Vertical coordinate (0..32).</param>
        /// <param name="dark">True for dark module, false for light module.</param>
        private static void SetFunc(byte* bits, byte* isFunc, int x, int y, bool dark)
        {
            if (x < 0 || x >= QrMatrix33.Dimension || y < 0 || y >= QrMatrix33.Dimension)
            {
                return;
            }
            SetBit(bits, x, y, dark);
            SetBit(isFunc, x, y, true);
        }

        /// <summary>Draws all Version 4 finder, separator, timing, alignment, dark, and reserved format modules.</summary>
        /// <param name="bits">Module color bitmap.</param>
        /// <param name="isFunc">Function-module occupancy bitmap.</param>
        private static void PlaceFunctionPatterns(byte* bits, byte* isFunc)
        {
            PlaceFinderWithSeparator(bits, isFunc, 0, 0);
            PlaceFinderWithSeparator(bits, isFunc, QrMatrix33.Dimension - 7, 0);
            PlaceFinderWithSeparator(bits, isFunc, 0, QrMatrix33.Dimension - 7);

            for (int i = 0; i < QrMatrix33.Dimension; i++)
            {
                if (!GetBit(isFunc, i, 6))
                {
                    SetFunc(bits, isFunc, i, 6, (i & 1) == 0);
                }
                if (!GetBit(isFunc, 6, i))
                {
                    SetFunc(bits, isFunc, 6, i, (i & 1) == 0);
                }
            }

            for (int dy = -2; dy <= 2; dy++)
            {
                for (int dx = -2; dx <= 2; dx++)
                {
                    int ax = dx < 0 ? -dx : dx;
                    int ay = dy < 0 ? -dy : dy;
                    int dist = ax > ay ? ax : ay;
                    SetFunc(bits, isFunc, 24 + dx, 24 + dy, dist != 1);
                }
            }

            for (int i = 0; i <= 8; i++)
            {
                if (i != 6)
                {
                    SetFunc(bits, isFunc, 8, i, false);
                    SetFunc(bits, isFunc, i, 8, false);
                }
            }
            for (int i = 0; i < 8; i++)
            {
                SetFunc(bits, isFunc, QrMatrix33.Dimension - 1 - i, 8, false);
                SetFunc(bits, isFunc, 8, QrMatrix33.Dimension - 1 - i, false);
            }
            SetFunc(bits, isFunc, 8, QrMatrix33.Dimension - 8, true);
        }

        /// <summary>Places one 7x7 finder pattern plus its 1-module white separator border.</summary>
        /// <param name="bits">Module color bitmap.</param>
        /// <param name="isFunc">Function-module occupancy bitmap.</param>
        /// <param name="left">Leftmost finder X coordinate.</param>
        /// <param name="top">Topmost finder Y coordinate.</param>
        private static void PlaceFinderWithSeparator(byte* bits, byte* isFunc, int left, int top)
        {
            for (int dy = -1; dy <= 7; dy++)
            {
                for (int dx = -1; dx <= 7; dx++)
                {
                    int x = left + dx;
                    int y = top + dy;
                    if (x < 0 || x >= QrMatrix33.Dimension || y < 0 || y >= QrMatrix33.Dimension)
                    {
                        continue;
                    }
                    bool inFinder = dx >= 0 && dx <= 6 && dy >= 0 && dy <= 6;
                    bool dark = false;
                    if (inFinder)
                    {
                        bool outer = dx == 0 || dx == 6 || dy == 0 || dy == 6;
                        bool inner = dx >= 2 && dx <= 4 && dy >= 2 && dy <= 4;
                        dark = outer || inner;
                    }
                    SetFunc(bits, isFunc, x, y, dark);
                }
            }
        }

        /// <summary>Places the 800 codeword bits plus 7 remainder zero bits in ISO/IEC 18004 zigzag order and applies mask 0.</summary>
        /// <param name="bits">Module color bitmap.</param>
        /// <param name="isFunc">Function-module occupancy bitmap.</param>
        /// <param name="codewords">100-byte codeword array.</param>
        private static void PlaceDataAndApplyMask0(byte* bits, byte* isFunc, byte* codewords)
        {
            int bitIndex = 0;
            int totalBits = TotalCodewordCount * 8;
            bool upward = true;

            for (int right = QrMatrix33.Dimension - 1; right >= 1; right -= 2)
            {
                if (right == 6)
                {
                    right = 5;
                }
                for (int step = 0; step < QrMatrix33.Dimension; step++)
                {
                    int y = upward ? (QrMatrix33.Dimension - 1 - step) : step;
                    for (int colOff = 0; colOff < 2; colOff++)
                    {
                        int x = right - colOff;
                        if (GetBit(isFunc, x, y))
                        {
                            continue;
                        }
                        bool bit = false;
                        if (bitIndex < totalBits)
                        {
                            bit = ((codewords[bitIndex >> 3] >> (7 - (bitIndex & 7))) & 1) != 0;
                            bitIndex++;
                        }
                        if (((x + y) & 1) == 0)
                        {
                            bit = !bit;
                        }
                        SetBit(bits, x, y, bit);
                    }
                }
                upward = !upward;
            }
        }

        /// <summary>Computes and writes the 15-bit BCH(15,5) format information for ECC Level L and Mask 0 into both redundant copies.</summary>
        /// <param name="bits">Module color bitmap.</param>
        private static void WriteFormatInfoLevelLMask0(byte* bits)
        {
            int data = (1 << 3) | 0;
            int rem = data;
            for (int i = 0; i < 10; i++)
            {
                rem = (rem << 1) ^ (((rem >> 9) & 1) * 0x537);
            }
            int fmt = ((data << 10) | rem) ^ 0x5412;

            for (int i = 0; i <= 5; i++)
            {
                SetBit(bits, 8, i, ((fmt >> i) & 1) != 0);
            }
            SetBit(bits, 8, 7, ((fmt >> 6) & 1) != 0);
            SetBit(bits, 8, 8, ((fmt >> 7) & 1) != 0);
            SetBit(bits, 7, 8, ((fmt >> 8) & 1) != 0);
            for (int i = 9; i < 15; i++)
            {
                SetBit(bits, 14 - i, 8, ((fmt >> i) & 1) != 0);
            }

            for (int i = 0; i < 8; i++)
            {
                SetBit(bits, QrMatrix33.Dimension - 1 - i, 8, ((fmt >> i) & 1) != 0);
            }
            for (int i = 8; i < 15; i++)
            {
                SetBit(bits, 8, QrMatrix33.Dimension - 15 + i, ((fmt >> i) & 1) != 0);
            }
            SetBit(bits, 8, QrMatrix33.Dimension - 8, true);
        }
    }
}
