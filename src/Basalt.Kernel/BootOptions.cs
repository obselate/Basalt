using System.Runtime.InteropServices;

namespace Basalt.Kernel
{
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

    /// <summary>Holds parsed runtime boot parameters selecting the root Ring-3 image, profile, seed, and auto-halt policy.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct BootConfig
    {
        /// <summary>Little-endian 8-byte ASCII image tag of the root Ring-3 PE32+ image to launch.</summary>
        internal ulong RootImageTag;

        /// <summary>Deterministic 64-bit boot seed forwarded to the root Ring-3 task.</summary>
        internal ulong Seed;

        /// <summary>Numeric boot profile identifier forwarded to the root Ring-3 task.</summary>
        internal uint Profile;

        /// <summary>Completion action mode: 0 for interactive stay-up, 1 for halt after bounded profile execution, or 2 for hardware reboot on clean pass.</summary>
        internal byte AutoHalt;

        /// <summary>Non-zero when <see cref="AutoHalt"/> was explicitly set by a boot option token.</summary>
        internal byte AutoHaltExplicit;

        /// <summary>Indicates the highest-precedence source that configured these values.</summary>
        internal BootConfigSource Source;

        /// <summary>Non-zero when read-only hardware compatibility profile (profile=hwcheck) is active.</summary>
        internal byte HardwareCompat;

        /// <summary>KPTI policy override: 0 for automatic CPUID RDCL_NO detection, 1 to force KPTI enabled on x86_64.</summary>
        internal byte ForceKpti;
    }

    /// <summary>Parses ASCII and UTF-16 key-value boot configuration text without heap allocations.</summary>
    internal static unsafe class BootOptions
    {
        /// <summary>Default deterministic 64-bit seed used when no seed key is provided.</summary>
        internal const ulong DefaultSeed = 0xBADA550000000001UL;

        /// <summary>Default 8-byte ASCII image tag for SUPERVISOR.EXE.</summary>
        internal const ulong DefaultRootImageTag = 0x5349_5652_4550_5553UL;

        /// <summary>Creates a <see cref="BootConfig"/> populated with production boot defaults.</summary>
        /// <returns>The default boot configuration structure.</returns>
        internal static BootConfig CreateDefault()
        {
            return new BootConfig
            {
                RootImageTag = DefaultRootImageTag,
                Seed = DefaultSeed,
                Profile = 0u,
                AutoHalt = 0,
                AutoHaltExplicit = 0,
                Source = BootConfigSource.Default,
                HardwareCompat = 0,
                ForceKpti = 0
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

            return ParseBuffer(data, null, length, source, ref config);
        }

        /// <summary>Parses UTF-16 key-value pairs such as UEFI LoadOptions into <paramref name="config"/> without fixed-length truncation.</summary>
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

            return ParseBuffer(null, data, charCount, source, ref config);
        }

        /// <summary>Parses ASCII or UTF-16 key-value pairs directly from the caller buffer with zero truncation.</summary>
        /// <param name="ascii">Pointer to ASCII bytes, or null when parsing UTF-16.</param>
        /// <param name="utf16">Pointer to UTF-16 code units, or null when parsing ASCII.</param>
        /// <param name="length">Number of elements in the active input buffer.</param>
        /// <param name="source">Configuration source tag recorded when at least one known option is parsed.</param>
        /// <param name="config">Configuration structure updated in place.</param>
        /// <returns>True if at least one recognized key-value pair was applied.</returns>
        private static bool ParseBuffer(byte* ascii, char* utf16, int length, BootConfigSource source, ref BootConfig config)
        {
            bool appliedAny = false;
            int pos = 0;
            while (pos < length)
            {
                while (pos < length)
                {
                    if (utf16 != null && utf16[pos] == '\0')
                    {
                        pos = length;
                        break;
                    }
                    if (!IsSpaceAt(ascii, utf16, pos))
                    {
                        break;
                    }
                    pos++;
                }
                if (pos >= length)
                {
                    break;
                }
                if (ReadAsciiByte(ascii, utf16, pos) == (byte)'#')
                {
                    while (pos < length)
                    {
                        if (utf16 != null && utf16[pos] == '\0')
                        {
                            pos = length;
                            break;
                        }
                        if (ReadAsciiByte(ascii, utf16, pos) == (byte)'\n')
                        {
                            break;
                        }
                        pos++;
                    }
                    continue;
                }

                int tokenStart = pos;
                while (pos < length)
                {
                    if (utf16 != null && utf16[pos] == '\0')
                    {
                        break;
                    }
                    if (IsSpaceAt(ascii, utf16, pos))
                    {
                        break;
                    }
                    pos++;
                }
                int tokenLen = pos - tokenStart;
                byte* tokAscii = ascii != null ? (ascii + tokenStart) : null;
                char* tokUtf16 = utf16 != null ? (utf16 + tokenStart) : null;
                if (ApplyToken(tokAscii, tokUtf16, tokenLen, ref config))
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

        /// <summary>Reads one ASCII byte from either an ASCII buffer or a UTF-16 buffer, mapping non-ASCII code units to space.</summary>
        /// <param name="ascii">ASCII pointer, or null when reading UTF-16.</param>
        /// <param name="utf16">UTF-16 pointer, or null when reading ASCII.</param>
        /// <param name="index">Element index.</param>
        /// <returns>ASCII byte value.</returns>
        private static byte ReadAsciiByte(byte* ascii, char* utf16, int index)
        {
            if (ascii != null)
            {
                return ascii[index];
            }
            char c = utf16[index];
            return c < 128 ? (byte)c : (byte)' ';
        }

        /// <summary>Checks whether the element at <paramref name="index"/> is a token delimiter.</summary>
        /// <param name="ascii">ASCII pointer, or null when reading UTF-16.</param>
        /// <param name="utf16">UTF-16 pointer, or null when reading ASCII.</param>
        /// <param name="index">Element index.</param>
        /// <returns>True when the element acts as whitespace.</returns>
        private static bool IsSpaceAt(byte* ascii, char* utf16, int index)
        {
            return IsSpace((char)ReadAsciiByte(ascii, utf16, index));
        }

        /// <summary>Packs up to 8 uppercase ASCII stem characters from an image name into a little-endian 64-bit tag.</summary>
        /// <param name="ptr">Pointer to the ASCII image name or stem.</param>
        /// <param name="len">Length of the ASCII slice in bytes.</param>
        /// <returns>Packed 64-bit image tag, or 0 if invalid.</returns>
        internal static ulong PackImageStemTag(byte* ptr, int len)
        {
            if (ptr == null || len <= 0)
            {
                return 0UL;
            }
            return PackImageStemTagBuffer(ptr, null, len);
        }

        /// <summary>Packs up to 8 uppercase ASCII stem characters from either an ASCII or UTF-16 slice into a little-endian 64-bit tag.</summary>
        /// <param name="ascii">ASCII pointer, or null when reading UTF-16.</param>
        /// <param name="utf16">UTF-16 pointer, or null when reading ASCII.</param>
        /// <param name="len">Length of the input slice.</param>
        /// <returns>Packed 64-bit image tag, or 0 if invalid.</returns>
        private static ulong PackImageStemTagBuffer(byte* ascii, char* utf16, int len)
        {
            if ((ascii == null && utf16 == null) || len <= 0)
            {
                return 0UL;
            }
            int lastDot = -1;
            for (int i = 0; i < len; i++)
            {
                if (ReadAsciiByte(ascii, utf16, i) == (byte)'.')
                {
                    lastDot = i;
                }
            }
            int stemLen = lastDot > 0 ? lastDot : len;
            if (stemLen <= 0)
            {
                return 0UL;
            }
            int copyLen = stemLen < 8 ? stemLen : 8;
            ulong tag = 0UL;
            for (int i = 0; i < copyLen; i++)
            {
                byte b = ReadAsciiByte(ascii, utf16, i);
                if (b >= (byte)'a' && b <= (byte)'z')
                {
                    b = (byte)(b - 32);
                }
                if (b < 0x20 || b > 0x7E)
                {
                    return 0UL;
                }
                tag |= ((ulong)b) << (i * 8);
            }
            return tag;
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

        /// <summary>Performs a case-insensitive comparison between an ASCII or UTF-16 buffer slice and a literal string.</summary>
        /// <param name="ascii">ASCII pointer, or null when reading UTF-16.</param>
        /// <param name="utf16">UTF-16 pointer, or null when reading ASCII.</param>
        /// <param name="len">Length of the slice in elements.</param>
        /// <param name="literal">Expected lowercase literal.</param>
        /// <returns>True if the slice matches <paramref name="literal"/>.</returns>
        private static bool EqualsIgnoreCase(byte* ascii, char* utf16, int len, string literal)
        {
            if (len != literal.Length)
            {
                return false;
            }
            fixed (char* lit = literal)
            {
                for (int i = 0; i < len; i++)
                {
                    if (ToLowerAscii(ReadAsciiByte(ascii, utf16, i)) != (byte)lit[i])
                    {
                        return false;
                    }
                }
            }
            return true;
        }

        /// <summary>Parses an unsigned 64-bit integer from decimal or hexadecimal ASCII or UTF-16 text without silent overflow.</summary>
        /// <param name="ascii">ASCII pointer, or null when reading UTF-16.</param>
        /// <param name="utf16">UTF-16 pointer, or null when reading ASCII.</param>
        /// <param name="len">Length of the numeric text in elements.</param>
        /// <param name="value">Receives the parsed integer value.</param>
        /// <returns>True if the slice is a valid unsigned 64-bit integer within range.</returns>
        private static bool TryParseU64(byte* ascii, char* utf16, int len, out ulong value)
        {
            value = 0;
            if (len <= 0)
            {
                return false;
            }

            bool hex = false;
            int idx = 0;
            if (len > 2 && ReadAsciiByte(ascii, utf16, 0) == (byte)'0')
            {
                byte second = ReadAsciiByte(ascii, utf16, 1);
                if (second == (byte)'x' || second == (byte)'X')
                {
                    hex = true;
                    idx = 2;
                }
            }

            if (idx >= len)
            {
                return false;
            }

            ulong radix = hex ? 16UL : 10UL;
            ulong acc = 0;
            for (; idx < len; idx++)
            {
                byte b = ReadAsciiByte(ascii, utf16, idx);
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

                if (acc > (0xFFFF_FFFF_FFFF_FFFFUL - digit) / radix)
                {
                    return false;
                }
                acc = hex ? ((acc << 4) | digit) : ((acc * 10UL) + digit);
            }

            value = acc;
            return true;
        }

        /// <summary>Applies a single key-value token to <paramref name="config"/>.</summary>
        /// <param name="ascii">ASCII token pointer, or null when reading UTF-16.</param>
        /// <param name="utf16">UTF-16 token pointer, or null when reading ASCII.</param>
        /// <param name="length">Element length of the token.</param>
        /// <param name="config">Configuration structure updated when recognized.</param>
        /// <returns>True if the token matched a recognized configuration key and valid value.</returns>
        private static bool ApplyToken(byte* ascii, char* utf16, int length, ref BootConfig config)
        {
            int eq = -1;
            for (int i = 0; i < length; i++)
            {
                if (ReadAsciiByte(ascii, utf16, i) == (byte)'=')
                {
                    eq = i;
                    break;
                }
            }
            if (eq <= 0 || eq >= length - 1)
            {
                return false;
            }

            int keyLen = eq;
            byte* valAscii = ascii != null ? (ascii + eq + 1) : null;
            char* valUtf16 = utf16 != null ? (utf16 + eq + 1) : null;
            int valLen = length - eq - 1;

            if (EqualsIgnoreCase(ascii, utf16, keyLen, "root"))
            {
                ulong tag = PackImageStemTagBuffer(valAscii, valUtf16, valLen);
                if (tag == 0UL)
                {
                    return false;
                }
                config.RootImageTag = tag;
                if (config.AutoHaltExplicit == 0 && tag != DefaultRootImageTag)
                {
                    config.AutoHalt = 1;
                }
                return true;
            }

            if (EqualsIgnoreCase(ascii, utf16, keyLen, "profile"))
            {
                if (EqualsIgnoreCase(valAscii, valUtf16, valLen, "default"))
                {
                    config.Profile = 0u;
                    return true;
                }
                if (EqualsIgnoreCase(valAscii, valUtf16, valLen, "hwcheck") || EqualsIgnoreCase(valAscii, valUtf16, valLen, "hwcompat"))
                {
                    config.Profile = 11u;
                    config.HardwareCompat = 1;
                    return true;
                }
                if (EqualsIgnoreCase(valAscii, valUtf16, valLen, "early-boot"))
                {
                    config.Profile = 1u;
                    return true;
                }
                if (EqualsIgnoreCase(valAscii, valUtf16, valLen, "memory-caps"))
                {
                    config.Profile = 2u;
                    return true;
                }
                if (EqualsIgnoreCase(valAscii, valUtf16, valLen, "smp-preempt"))
                {
                    config.Profile = 3u;
                    return true;
                }
                if (EqualsIgnoreCase(valAscii, valUtf16, valLen, "ipc-supervisor"))
                {
                    config.Profile = 4u;
                    return true;
                }
                if (EqualsIgnoreCase(valAscii, valUtf16, valLen, "pico-isolation"))
                {
                    config.Profile = 5u;
                    return true;
                }
                if (EqualsIgnoreCase(valAscii, valUtf16, valLen, "iommu-dma"))
                {
                    config.Profile = 6u;
                    return true;
                }
                if (EqualsIgnoreCase(valAscii, valUtf16, valLen, "abi-chaos"))
                {
                    config.Profile = 7u;
                    return true;
                }
                if (EqualsIgnoreCase(valAscii, valUtf16, valLen, "quota-fairness"))
                {
                    config.Profile = 8u;
                    return true;
                }
                if (EqualsIgnoreCase(valAscii, valUtf16, valLen, "adversarial-r0"))
                {
                    config.Profile = 9u;
                    return true;
                }
                if (EqualsIgnoreCase(valAscii, valUtf16, valLen, "all-checks"))
                {
                    config.Profile = 99u;
                    return true;
                }
                if (TryParseU64(valAscii, valUtf16, valLen, out ulong profileVal) && profileVal <= 255UL)
                {
                    config.Profile = (uint)profileVal;
                    return true;
                }
                return false;
            }

            if (EqualsIgnoreCase(ascii, utf16, keyLen, "seed"))
            {
                if (TryParseU64(valAscii, valUtf16, valLen, out ulong seedVal) && seedVal != 0)
                {
                    config.Seed = seedVal;
                    return true;
                }
                return false;
            }

            if (EqualsIgnoreCase(ascii, utf16, keyLen, "auto_halt"))
            {
                if (TryParseU64(valAscii, valUtf16, valLen, out ulong haltVal))
                {
                    config.AutoHalt = haltVal == 0UL ? (byte)0 : (haltVal == 2UL ? (byte)2 : (byte)1);
                    config.AutoHaltExplicit = 1;
                    return true;
                }
                return false;
            }

            if (EqualsIgnoreCase(ascii, utf16, keyLen, "kpti"))
            {
                if (EqualsIgnoreCase(valAscii, valUtf16, valLen, "on") || EqualsIgnoreCase(valAscii, valUtf16, valLen, "1"))
                {
                    config.ForceKpti = 1;
                    return true;
                }
                if (EqualsIgnoreCase(valAscii, valUtf16, valLen, "auto") || EqualsIgnoreCase(valAscii, valUtf16, valLen, "0"))
                {
                    config.ForceKpti = 0;
                    return true;
                }
                return false;
            }

            return false;
        }
    }
}
