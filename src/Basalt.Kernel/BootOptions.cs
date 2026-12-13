using System.Runtime.InteropServices;

namespace Basalt.Kernel
{
    /// <summary>Selects the runtime execution mode for a single Basalt EFI image.</summary>
    internal enum BootMode : uint
    {
        /// <summary>Standard production kernel boot path without self-verification harness workloads.</summary>
        Boot = 0,

        /// <summary>Executes in-kernel stage verification proofs selected by <see cref="BootConfig.Stage"/>.</summary>
        Verify = 1
    }

    /// <summary>Identifies which configuration source supplied the active <see cref="BootConfig"/>.</summary>
    internal enum BootConfigSource : byte
    {
        /// <summary>Built-in default configuration was used.</summary>
        Default = 0,

        /// <summary>Configuration was parsed from the ESP boot configuration file.</summary>
        BootCfgFile = 1,

        /// <summary>Configuration was parsed or overridden from UEFI LoadOptions.</summary>
        LoadOptions = 2
    }

    /// <summary>Holds parsed runtime boot parameters controlling mode, verification stage, seed, and smoke exit.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct BootConfig
    {
        /// <summary>Selected kernel execution mode.</summary>
        internal BootMode Mode;

        /// <summary>Target verification stage when <see cref="Mode"/> is <see cref="BootMode.Verify"/>.</summary>
        internal uint Stage;

        /// <summary>Deterministic 64-bit PRNG seed used by verification fuzz workloads.</summary>
        internal ulong Seed;

        /// <summary>Non-zero to exit cleanly after reaching the ready state in <see cref="BootMode.Boot"/>.</summary>
        internal byte BootSmoke;

        /// <summary>Indicates the highest-precedence source that configured these values.</summary>
        internal BootConfigSource Source;

        /// <summary>Reserved alignment padding.</summary>
        internal ushort Reserved;
    }

    /// <summary>Parses ASCII and UTF-16 key-value boot configuration text without heap allocations.</summary>
    internal static unsafe class BootOptions
    {
        /// <summary>Default deterministic 64-bit seed used when no seed key is provided.</summary>
        internal const ulong DefaultSeed = 0xBADA550000000001UL;

        /// <summary>Creates a <see cref="BootConfig"/> populated with safe production boot defaults.</summary>
        /// <returns>The default boot configuration structure.</returns>
        internal static BootConfig CreateDefault()
        {
            return new BootConfig
            {
                Mode = BootMode.Boot,
                Stage = 0,
                Seed = DefaultSeed,
                BootSmoke = 0,
                Source = BootConfigSource.Default
            };
        }

        /// <summary>Parses ASCII key-value pairs into <paramref name="config"/>.</summary>
        /// <param name="data">Pointer to the ASCII input buffer.</param>
        /// <param name="length">Number of bytes in <paramref name="data"/>.</param>
        /// <param name="source">Configuration source tag recorded when at least one known option is parsed.</param>
        /// <param name="config">Configuration structure updated in place.</param>
        /// <returns>True if at least one recognized key-value pair was applied.</returns>
        internal static bool ParseAscii(byte* data, int length, BootConfigSource source, ref BootConfig config)
        {
            if (data == null || length <= 0)
            {
                return false;
            }

            bool appliedAny = false;
            int pos = 0;
            while (pos < length)
            {
                while (pos < length && IsSpace((char)data[pos]))
                {
                    pos++;
                }
                if (pos >= length)
                {
                    break;
                }
                if (data[pos] == (byte)'#')
                {
                    while (pos < length && data[pos] != (byte)'\n')
                    {
                        pos++;
                    }
                    continue;
                }

                int tokenStart = pos;
                while (pos < length && !IsSpace((char)data[pos]))
                {
                    pos++;
                }
                int tokenLen = pos - tokenStart;
                if (ApplyAsciiToken(data + tokenStart, tokenLen, ref config))
                {
                    appliedAny = true;
                }
            }

            if (appliedAny)
            {
                config.Source = source;
            }
            return appliedAny;
        }

        /// <summary>Parses UTF-16 key-value pairs such as UEFI LoadOptions into <paramref name="config"/>.</summary>
        /// <param name="data">Pointer to the UTF-16 character buffer.</param>
        /// <param name="charCount">Number of UTF-16 code units in <paramref name="data"/>.</param>
        /// <param name="source">Configuration source tag recorded when at least one known option is parsed.</param>
        /// <param name="config">Configuration structure updated in place.</param>
        /// <returns>True if at least one recognized key-value pair was applied.</returns>
        internal static bool ParseUtf16(char* data, int charCount, BootConfigSource source, ref BootConfig config)
        {
            if (data == null || charCount <= 0)
            {
                return false;
            }

            byte* scratch = stackalloc byte[512];
            int count = charCount < 512 ? charCount : 512;
            int outLen = 0;
            for (int i = 0; i < count; i++)
            {
                char c = data[i];
                if (c == '\0')
                {
                    break;
                }
                scratch[outLen++] = c < 128 ? (byte)c : (byte)' ';
            }
            return ParseAscii(scratch, outLen, source, ref config);
        }

        /// <summary>Checks whether a character acts as a token delimiter.</summary>
        /// <param name="c">The character to test.</param>
        /// <returns>True for ASCII whitespace characters.</returns>
        private static bool IsSpace(char c)
        {
            return c == ' ' || c == '\t' || c == '\r' || c == '\n';
        }

        /// <summary>Converts an uppercase ASCII letter to lowercase.</summary>
        /// <param name="b">The ASCII byte.</param>
        /// <returns>The lowercase ASCII byte.</returns>
        private static byte ToLowerAscii(byte b)
        {
            return b >= (byte)'A' && b <= (byte)'Z' ? (byte)(b + 32) : b;
        }

        /// <summary>Performs a case-insensitive comparison between an ASCII buffer slice and a literal string.</summary>
        /// <param name="ptr">Pointer to the ASCII slice.</param>
        /// <param name="len">Length of the ASCII slice in bytes.</param>
        /// <param name="literal">Expected lowercase literal.</param>
        /// <returns>True if the slice matches <paramref name="literal"/>.</returns>
        private static bool EqualsIgnoreCase(byte* ptr, int len, string literal)
        {
            if (len != literal.Length)
            {
                return false;
            }
            fixed (char* lit = literal)
            {
                for (int i = 0; i < len; i++)
                {
                    if (ToLowerAscii(ptr[i]) != (byte)lit[i])
                    {
                        return false;
                    }
                }
            }
            return true;
        }

        /// <summary>Parses an unsigned 64-bit integer from decimal or hexadecimal ASCII text.</summary>
        /// <param name="ptr">Pointer to the numeric text.</param>
        /// <param name="len">Length of the numeric text in bytes.</param>
        /// <param name="value">Receives the parsed integer value.</param>
        /// <returns>True if the slice is a valid unsigned 64-bit integer.</returns>
        private static bool TryParseU64(byte* ptr, int len, out ulong value)
        {
            value = 0;
            if (len <= 0)
            {
                return false;
            }

            bool hex = false;
            int idx = 0;
            if (len > 2 && ptr[0] == (byte)'0' && (ptr[1] == (byte)'x' || ptr[1] == (byte)'X'))
            {
                hex = true;
                idx = 2;
            }

            if (idx >= len)
            {
                return false;
            }

            ulong acc = 0;
            for (; idx < len; idx++)
            {
                byte b = ptr[idx];
                ulong digit;
                if (b >= (byte)'0' && b <= (byte)'9')
                {
                    digit = (ulong)(b - (byte)'0');
                }
                else if (hex && b >= (byte)'a' && b <= (byte)'f')
                {
                    digit = (ulong)(10 + (b - (byte)'a'));
                }
                else if (hex && b >= (byte)'A' && b <= (byte)'F')
                {
                    digit = (ulong)(10 + (b - (byte)'A'));
                }
                else
                {
                    return false;
                }

                acc = hex ? ((acc << 4) | digit) : ((acc * 10UL) + digit);
            }

            value = acc;
            return true;
        }

        /// <summary>Applies a single key-value token to <paramref name="config"/>.</summary>
        /// <param name="token">Pointer to the token bytes.</param>
        /// <param name="length">Byte length of the token.</param>
        /// <param name="config">Configuration structure updated when recognized.</param>
        /// <returns>True if the token matched a recognized configuration key and valid value.</returns>
        private static bool ApplyAsciiToken(byte* token, int length, ref BootConfig config)
        {
            int eq = -1;
            for (int i = 0; i < length; i++)
            {
                if (token[i] == (byte)'=')
                {
                    eq = i;
                    break;
                }
            }
            if (eq <= 0 || eq >= length - 1)
            {
                return false;
            }

            byte* key = token;
            int keyLen = eq;
            byte* val = token + eq + 1;
            int valLen = length - eq - 1;

            if (EqualsIgnoreCase(key, keyLen, "mode"))
            {
                if (EqualsIgnoreCase(val, valLen, "boot"))
                {
                    config.Mode = BootMode.Boot;
                    return true;
                }
                if (EqualsIgnoreCase(val, valLen, "verify"))
                {
                    config.Mode = BootMode.Verify;
                    return true;
                }
                return false;
            }

            if (EqualsIgnoreCase(key, keyLen, "stage"))
            {
                if (EqualsIgnoreCase(val, valLen, "3a"))
                {
                    config.Stage = 3;
                    return true;
                }
                if (EqualsIgnoreCase(val, valLen, "3b"))
                {
                    config.Stage = 31;
                    return true;
                }
                if (TryParseU64(val, valLen, out ulong stageVal) && stageVal <= 64UL)
                {
                    config.Stage = (uint)stageVal;
                    return true;
                }
                return false;
            }

            if (EqualsIgnoreCase(key, keyLen, "seed"))
            {
                if (TryParseU64(val, valLen, out ulong seedVal) && seedVal != 0)
                {
                    config.Seed = seedVal;
                    return true;
                }
                return false;
            }

            if (EqualsIgnoreCase(key, keyLen, "boot_smoke"))
            {
                if (TryParseU64(val, valLen, out ulong smokeVal))
                {
                    config.BootSmoke = smokeVal != 0 ? (byte)1 : (byte)0;
                    return true;
                }
                return false;
            }

            return false;
        }
    }
}
