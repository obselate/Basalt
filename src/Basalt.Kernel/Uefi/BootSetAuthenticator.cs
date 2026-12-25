namespace Basalt.Kernel.Uefi
{
    /// <summary>Enumerates outcomes from pre-execution Base OS boot-set manifest authentication.</summary>
    internal enum BootSetAuthResult : byte
    {
        /// <summary>Manifest signature, policy, kernel, architecture, and all seven Base SIPs authenticated cleanly.</summary>
        Ok = 0,

        /// <summary>BOOT.CFG was missing or empty.</summary>
        MissingBootCfg = 1,

        /// <summary>Manifest marker, version, hash line, or signature syntax was missing or malformed.</summary>
        InvalidManifest = 2,

        /// <summary>RSA-2048 PKCS#1 v1.5 SHA-256 signature verification failed.</summary>
        BadSignature = 3,

        /// <summary>Manifest architecture or kernel PE32+ machine did not match the running architecture.</summary>
        ArchMismatch = 4,

        /// <summary>Staged kernel binary was missing or its SHA-256 digest mismatched the manifest.</summary>
        KernelMismatch = 5,

        /// <summary>Parsed BOOT.CFG options violated the signed policy declaration.</summary>
        PolicyViolation = 6,

        /// <summary>UEFI LoadOptions attempted to override a security-sensitive boot parameter on a signed boot set.</summary>
        LoadOptionsViolation = 7,

        /// <summary>The boot slot did not contain exactly the seven required Base SIP executables.</summary>
        IncompleteOrExtraSips = 8,

        /// <summary>One or more staged Base SIP executables did not match the manifest SHA-256 digest.</summary>
        SipDigestMismatch = 9,

        /// <summary>One or more staged Base SIP executables had an invalid PE32+ header or wrong machine architecture.</summary>
        SipArchMismatch = 10
    }

    /// <summary>Pure zero-allocation SHA-256 and RSA-2048 PKCS#1 v1.5 pre-execution boot-set verifier pinned to the Basalt DB public key.</summary>
    internal static unsafe class BootSetAuthenticator
    {
        /// <summary>Count of 32-bit limbs representing a 2048-bit RSA modulus.</summary>
        private const int RsaLimbs = 64;

        /// <summary>Exact count of required Base OS Ring-3 SIP executables.</summary>
        internal const int RequiredBaseSipCount = 7;

        /// <summary>8-byte little-endian ASCII tag for AHCI.EXE.</summary>
        private const ulong TagAhci = 0x0000_0000_4943_4841UL;

        /// <summary>8-byte little-endian ASCII tag for CONSOLE.EXE.</summary>
        private const ulong TagConsole = 0x0045_4C4F_534E_4F43UL;

        /// <summary>8-byte little-endian ASCII tag for FS.EXE.</summary>
        private const ulong TagFs = 0x0000_0000_0000_5346UL;

        /// <summary>8-byte little-endian ASCII tag for NET.EXE.</summary>
        private const ulong TagNet = 0x0000_0000_0054_454EUL;

        /// <summary>8-byte little-endian ASCII tag for NVME.EXE.</summary>
        private const ulong TagNvme = 0x0000_0000_454D_564EUL;

        /// <summary>8-byte little-endian ASCII tag for SUPERVISOR.EXE.</summary>
        private const ulong TagSupervisor = 0x5349_5652_4550_5553UL;

        /// <summary>8-byte little-endian ASCII tag for XHCI.EXE.</summary>
        private const ulong TagXhci = 0x0000_0000_4943_4858UL;

        /// <summary>Checks whether <paramref name="bootCfgPtr"/> contains the signed boot-set manifest header marker.</summary>
        /// <param name="bootCfgPtr">Pointer to ASCII BOOT.CFG bytes.</param>
        /// <param name="bootCfgLen">Byte length of BOOT.CFG.</param>
        /// <returns>True when `# BASALT-BOOTSET-V1` appears as a line.</returns>
        internal static bool HasManifestMarker(byte* bootCfgPtr, int bootCfgLen)
        {
            if (bootCfgPtr == null || bootCfgLen <= 0)
            {
                return false;
            }
            int pos = 0;
            while (pos < bootCfgLen)
            {
                int lineStart = pos;
                while (pos < bootCfgLen && bootCfgPtr[pos] != (byte)'\n')
                {
                    pos++;
                }
                int lineLen = pos - lineStart;
                if (lineLen > 0 && bootCfgPtr[lineStart + lineLen - 1] == (byte)'\r')
                {
                    lineLen--;
                }
                if (EqualsAscii(bootCfgPtr + lineStart, lineLen, "# BASALT-BOOTSET-V1"))
                {
                    return true;
                }
                if (pos < bootCfgLen)
                {
                    pos++;
                }
            }
            return false;
        }

        /// <summary>Checks whether a staged image tag identifies a verification harness or non-Base binary.</summary>
        /// <param name="nameTag">8-byte little-endian ASCII image tag.</param>
        /// <returns>True when the tag is one of the seven canonical Base OS SIP tags.</returns>
        internal static bool IsBaseSipTag(ulong nameTag)
        {
            return nameTag == TagAhci ||
                   nameTag == TagConsole ||
                   nameTag == TagFs ||
                   nameTag == TagNet ||
                   nameTag == TagNvme ||
                   nameTag == TagSupervisor ||
                   nameTag == TagXhci;
        }

        /// <summary>Finds the unique `# sig_rsa2048=` line and verifies it is the final line of `BOOT.CFG` with at most one optional CR/LF terminator and no trailing bytes.</summary>
        /// <param name="bootCfgPtr">Pointer to ASCII `BOOT.CFG` bytes.</param>
        /// <param name="bootCfgLen">Exact byte length of `BOOT.CFG`.</param>
        /// <param name="signedLen">Receives the signed prefix length immediately preceding `# sig_rsa2048=`.</param>
        /// <returns>True when a single final signature line is found with no trailing bytes.</returns>
        internal static bool TryGetSignedLength(byte* bootCfgPtr, int bootCfgLen, out int signedLen)
        {
            signedLen = 0;
            if (bootCfgPtr == null || bootCfgLen <= 0)
            {
                return false;
            }
            int pos = 0;
            while (pos < bootCfgLen)
            {
                int lineStart = pos;
                while (pos < bootCfgLen && bootCfgPtr[pos] != (byte)'\n')
                {
                    pos++;
                }
                int rawLineEnd = pos;
                bool hasLf = pos < bootCfgLen;
                if (hasLf)
                {
                    pos++;
                }
                int lineLen = rawLineEnd - lineStart;
                if (hasLf && lineLen > 0 && bootCfgPtr[lineStart + lineLen - 1] == (byte)'\r')
                {
                    lineLen--;
                }
                if (StartsWithAscii(bootCfgPtr + lineStart, lineLen, "# sig_rsa2048="))
                {
                    if (pos != bootCfgLen || lineStart <= 0)
                    {
                        return false;
                    }
                    signedLen = lineStart;
                    return true;
                }
            }
            return false;
        }

        /// <summary>Validates a signed Base OS `BOOT.CFG`, boot policy, LoadOptions restriction, kernel binary, and exact seven Base SIPs.</summary>
        /// <param name="bootCfgPtr">Pointer to the slot's ASCII `BOOT.CFG` buffer.</param>
        /// <param name="bootCfgLen">Exact byte length of `BOOT.CFG`.</param>
        /// <param name="parsedCfg">Boot configuration parsed from <paramref name="bootCfgPtr"/>.</param>
        /// <param name="loadOptionsOverrideForbidden">True when non-empty UEFI LoadOptions attempted to alter a policy-locked field.</param>
        /// <param name="expectedPeMachine">Running architecture PE32+ machine code (`0x8664` or `0xAA64`).</param>
        /// <param name="kernelPtr">Pointer to the slot's staged kernel EFI binary.</param>
        /// <param name="kernelLen">Exact byte length of the staged kernel EFI binary.</param>
        /// <param name="stagedCount">Number of staged binaries in the candidate slot.</param>
        /// <param name="tags">Pointer to array of <paramref name="stagedCount"/> staged image tags.</param>
        /// <param name="dataPtrs">Pointer to array of <paramref name="stagedCount"/> readable image pointers.</param>
        /// <param name="lengths">Pointer to array of <paramref name="stagedCount"/> exact image lengths.</param>
        /// <returns><see cref="BootSetAuthResult.Ok"/> when the complete boot set is authentic, or the first failure reason.</returns>
        internal static BootSetAuthResult VerifyBootSet(
            byte* bootCfgPtr,
            int bootCfgLen,
            in BootConfig parsedCfg,
            bool loadOptionsOverrideForbidden,
            uint expectedPeMachine,
            byte* kernelPtr,
            nuint kernelLen,
            uint stagedCount,
            ulong* tags,
            byte** dataPtrs,
            nuint* lengths)
        {
            if (bootCfgPtr == null || bootCfgLen <= 0)
            {
                return BootSetAuthResult.MissingBootCfg;
            }
            if (loadOptionsOverrideForbidden)
            {
                return BootSetAuthResult.LoadOptionsViolation;
            }
            if (!TryGetSignedLength(bootCfgPtr, bootCfgLen, out int expectedSignedLen))
            {
                return BootSetAuthResult.InvalidManifest;
            }

            bool sawMarker = false;
            bool sawArch = false;
            bool sawVersion = false;
            bool sawPolicy = false;
            bool sawKernelHash = false;
            bool sawSig = false;
            int kernelHashLineStart = -1;
            int lastSipLineStart = -1;
            int sigPrefixLen = 0;
            uint archMachineFromManifest = 0u;
            uint policyMode = 0u;
            uint sipSeenMask = 0u;

            byte* kernelExpectedHash = stackalloc byte[32];
            byte* sipExpectedHashes = stackalloc byte[RequiredBaseSipCount * 32];
            byte* sigBytes = stackalloc byte[256];

            int pos = 0;
            while (pos < bootCfgLen)
            {
                int lineStart = pos;
                while (pos < bootCfgLen && bootCfgPtr[pos] != (byte)'\n')
                {
                    pos++;
                }
                int rawLineEnd = pos;
                bool hasLf = pos < bootCfgLen;
                if (hasLf)
                {
                    pos++;
                }
                int lineLen = rawLineEnd - lineStart;
                if (hasLf && lineLen > 0 && bootCfgPtr[lineStart + lineLen - 1] == (byte)'\r')
                {
                    lineLen--;
                }
                byte* line = bootCfgPtr + lineStart;

                if (sawSig && lineLen > 0)
                {
                    return BootSetAuthResult.InvalidManifest;
                }

                if (EqualsAscii(line, lineLen, "# BASALT-BOOTSET-V1"))
                {
                    if (sawMarker)
                    {
                        return BootSetAuthResult.InvalidManifest;
                    }
                    sawMarker = true;
                }
                else if (StartsWithAscii(line, lineLen, "# arch="))
                {
                    if (sawArch)
                    {
                        return BootSetAuthResult.InvalidManifest;
                    }
                    byte* val = line + 7;
                    int valLen = lineLen - 7;
                    if (EqualsAscii(val, valLen, "x64"))
                    {
                        archMachineFromManifest = 0x8664u;
                    }
                    else if (EqualsAscii(val, valLen, "arm64"))
                    {
                        archMachineFromManifest = 0xAA64u;
                    }
                    else
                    {
                        return BootSetAuthResult.ArchMismatch;
                    }
                    sawArch = true;
                }
                else if (StartsWithAscii(line, lineLen, "# version="))
                {
                    if (sawVersion)
                    {
                        return BootSetAuthResult.InvalidManifest;
                    }
                    int valLen = lineLen - 10;
                    if (!IsValidVersion(line + 10, valLen))
                    {
                        return BootSetAuthResult.InvalidManifest;
                    }
                    sawVersion = true;
                }
                else if (StartsWithAscii(line, lineLen, "# policy="))
                {
                    if (sawPolicy)
                    {
                        return BootSetAuthResult.InvalidManifest;
                    }
                    byte* val = line + 9;
                    int valLen = lineLen - 9;
                    if (EqualsAscii(val, valLen, "base-default"))
                    {
                        policyMode = 1u;
                    }
                    else if (EqualsAscii(val, valLen, "base-hwcheck"))
                    {
                        policyMode = 2u;
                    }
                    else
                    {
                        return BootSetAuthResult.PolicyViolation;
                    }
                    sawPolicy = true;
                }
                else if (StartsWithAscii(line, lineLen, "# kernel_sha256="))
                {
                    if (sawKernelHash || !TryParseHexBytes(line + 16, lineLen - 16, kernelExpectedHash, 32))
                    {
                        return BootSetAuthResult.InvalidManifest;
                    }
                    kernelHashLineStart = lineStart;
                    sawKernelHash = true;
                }
                else if (StartsWithAscii(line, lineLen, "# sip."))
                {
                    int sipSlot = MatchSipManifestLine(line, lineLen, out int valOffset);
                    if (sipSlot < 0 ||
                        (sipSeenMask & (1u << sipSlot)) != 0u ||
                        !TryParseHexBytes(line + valOffset, lineLen - valOffset, sipExpectedHashes + (sipSlot * 32), 32))
                    {
                        return BootSetAuthResult.InvalidManifest;
                    }
                    if (lineStart > lastSipLineStart)
                    {
                        lastSipLineStart = lineStart;
                    }
                    sipSeenMask |= 1u << sipSlot;
                }
                else if (StartsWithAscii(line, lineLen, "# sig_rsa2048="))
                {
                    if (sawSig ||
                        lineStart != expectedSignedLen ||
                        pos != bootCfgLen ||
                        !TryParseHexBytes(line + 14, lineLen - 14, sigBytes, 256))
                    {
                        return BootSetAuthResult.InvalidManifest;
                    }
                    sigPrefixLen = lineStart;
                    sawSig = true;
                    break;
                }
            }

            if (!sawMarker || !sawArch || !sawVersion || !sawPolicy || !sawKernelHash || !sawSig || sipSeenMask != 0x7Fu ||
                kernelHashLineStart < 0 || kernelHashLineStart >= sigPrefixLen || lastSipLineStart < 0 || lastSipLineStart >= sigPrefixLen)
            {
                return BootSetAuthResult.InvalidManifest;
            }

            if (sigPrefixLen <= 0 || !VerifyRsa2048Sha256Signature(bootCfgPtr, (nuint)sigPrefixLen, sigBytes))
            {
                return BootSetAuthResult.BadSignature;
            }

            if (archMachineFromManifest != expectedPeMachine)
            {
                return BootSetAuthResult.ArchMismatch;
            }

            if (parsedCfg.RootImageTag != TagSupervisor)
            {
                return BootSetAuthResult.PolicyViolation;
            }
            if (policyMode == 1u && (parsedCfg.HardwareCompat != 0 || parsedCfg.Profile != 0u || parsedCfg.AutoHalt != 0))
            {
                return BootSetAuthResult.PolicyViolation;
            }
            if (policyMode == 2u && (parsedCfg.HardwareCompat == 0 || parsedCfg.Profile != 11u || (parsedCfg.AutoHalt != 0 && parsedCfg.AutoHalt != 1)))
            {
                return BootSetAuthResult.PolicyViolation;
            }

            if (kernelPtr == null || kernelLen < 256 || !CheckPeMachine(kernelPtr, kernelLen, expectedPeMachine))
            {
                return BootSetAuthResult.ArchMismatch;
            }
            byte* actualHash = stackalloc byte[32];
            ComputeSha256(kernelPtr, kernelLen, actualHash);
            if (!ConstantTimeEquals32(actualHash, kernelExpectedHash))
            {
                return BootSetAuthResult.KernelMismatch;
            }

            if (stagedCount != RequiredBaseSipCount || tags == null || dataPtrs == null || lengths == null)
            {
                return BootSetAuthResult.IncompleteOrExtraSips;
            }

            uint foundMask = 0u;
            for (uint i = 0; i < stagedCount; i++)
            {
                int slot = SipSlotForTag(tags[i]);
                if (slot < 0 || (foundMask & (1u << slot)) != 0u)
                {
                    return BootSetAuthResult.IncompleteOrExtraSips;
                }
                foundMask |= 1u << slot;
                byte* ptr = dataPtrs[i];
                nuint len = lengths[i];
                if (ptr == null || len < 256 || !CheckPeMachine(ptr, len, expectedPeMachine))
                {
                    return BootSetAuthResult.SipArchMismatch;
                }
                ComputeSha256(ptr, len, actualHash);
                if (!ConstantTimeEquals32(actualHash, sipExpectedHashes + (slot * 32)))
                {
                    return BootSetAuthResult.SipDigestMismatch;
                }
            }

            return foundMask == 0x7Fu ? BootSetAuthResult.Ok : BootSetAuthResult.IncompleteOrExtraSips;
        }

        /// <summary>Computes a standard FIPS 180-4 SHA-256 digest without heap allocations or vector instructions.</summary>
        /// <param name="data">Pointer to input bytes.</param>
        /// <param name="length">Exact byte count to hash.</param>
        /// <param name="out32">Pointer to 32-byte destination buffer.</param>
        internal static void ComputeSha256(byte* data, nuint length, byte* out32)
        {
            uint* k = stackalloc uint[64]
            {
                0x428A2F98u, 0x71374491u, 0xB5C0FBCFu, 0xE9B5DBA5u, 0x3956C25Bu, 0x59F111F1u, 0x923F82A4u, 0xAB1C5ED5u,
                0xD807AA98u, 0x12835B01u, 0x243185BEu, 0x550C7DC3u, 0x72BE5D74u, 0x80DEB1FEu, 0x9BDC06A7u, 0xC19BF174u,
                0xE49B69C1u, 0xEFBE4786u, 0x0FC19DC6u, 0x240CA1CCu, 0x2DE92C6Fu, 0x4A7484AAu, 0x5CB0A9DCu, 0x76F988DAu,
                0x983E5152u, 0xA831C66Du, 0xB00327C8u, 0xBF597FC7u, 0xC6E00BF3u, 0xD5A79147u, 0x06CA6351u, 0x14292967u,
                0x27B70A85u, 0x2E1B2138u, 0x4D2C6DFCu, 0x53380D13u, 0x650A7354u, 0x766A0ABBu, 0x81C2C92Eu, 0x92722C85u,
                0xA2BFE8A1u, 0xA81A664Bu, 0xC24B8B70u, 0xC76C51A3u, 0xD192E819u, 0xD6990624u, 0xF40E3585u, 0x106AA070u,
                0x19A4C116u, 0x1E376C08u, 0x2748774Cu, 0x34B0BCB5u, 0x391C0CB3u, 0x4ED8AA4Au, 0x5B9CCA4Fu, 0x682E6FF3u,
                0x748F82EEu, 0x78A5636Fu, 0x84C87814u, 0x8CC70208u, 0x90BEFFFAu, 0xA4506CEBu, 0xBEF9A3F7u, 0xC67178F2u
            };
            uint* h = stackalloc uint[8]
            {
                0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
                0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u
            };
            byte* block = stackalloc byte[64];
            uint* w = stackalloc uint[64];

            nuint offset = 0;
            while (length - offset >= 64)
            {
                Sha256Compress(data + offset, h, k, w);
                offset += 64;
            }

            nuint rem = length - offset;
            for (int i = 0; i < 64; i++)
            {
                block[i] = 0;
            }
            for (nuint i = 0; i < rem; i++)
            {
                block[i] = data[offset + i];
            }
            block[rem] = 0x80;
            if (rem >= 56)
            {
                Sha256Compress(block, h, k, w);
                for (int i = 0; i < 64; i++)
                {
                    block[i] = 0;
                }
            }
            ulong bitLen = (ulong)length * 8UL;
            for (int i = 0; i < 8; i++)
            {
                block[56 + i] = (byte)((bitLen >> ((7 - i) * 8)) & 0xFFUL);
            }
            Sha256Compress(block, h, k, w);

            for (int i = 0; i < 8; i++)
            {
                uint word = h[i];
                out32[(i * 4) + 0] = (byte)(word >> 24);
                out32[(i * 4) + 1] = (byte)(word >> 16);
                out32[(i * 4) + 2] = (byte)(word >> 8);
                out32[(i * 4) + 3] = (byte)word;
            }
        }

        /// <summary>Executes one SHA-256 compression round over a 64-byte block.</summary>
        /// <param name="block">Pointer to 64 input bytes.</param>
        /// <param name="h">Eight-word running hash state updated in place.</param>
        /// <param name="k">64 SHA-256 round constants.</param>
        /// <param name="w">Scratch 64-word message schedule buffer.</param>
        private static void Sha256Compress(byte* block, uint* h, uint* k, uint* w)
        {
            for (int i = 0; i < 16; i++)
            {
                int b = i * 4;
                w[i] = ((uint)block[b] << 24) | ((uint)block[b + 1] << 16) | ((uint)block[b + 2] << 8) | block[b + 3];
            }
            for (int i = 16; i < 64; i++)
            {
                uint s0 = Rotr32(w[i - 15], 7) ^ Rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
                uint s1 = Rotr32(w[i - 2], 17) ^ Rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16] + s0 + w[i - 7] + s1;
            }

            uint a = h[0];
            uint b0 = h[1];
            uint c = h[2];
            uint d = h[3];
            uint e = h[4];
            uint f = h[5];
            uint g = h[6];
            uint hh = h[7];

            for (int i = 0; i < 64; i++)
            {
                uint s1 = Rotr32(e, 6) ^ Rotr32(e, 11) ^ Rotr32(e, 25);
                uint ch = (e & f) ^ (~e & g);
                uint temp1 = hh + s1 + ch + k[i] + w[i];
                uint s0 = Rotr32(a, 2) ^ Rotr32(a, 13) ^ Rotr32(a, 22);
                uint maj = (a & b0) ^ (a & c) ^ (b0 & c);
                uint temp2 = s0 + maj;

                hh = g;
                g = f;
                f = e;
                e = d + temp1;
                d = c;
                c = b0;
                b0 = a;
                a = temp1 + temp2;
            }

            h[0] += a;
            h[1] += b0;
            h[2] += c;
            h[3] += d;
            h[4] += e;
            h[5] += f;
            h[6] += g;
            h[7] += hh;
        }

        /// <summary>Rotates a 32-bit unsigned word right by <paramref name="bits"/> positions.</summary>
        /// <param name="v">Input 32-bit value.</param>
        /// <param name="bits">Right rotation count (1..31).</param>
        /// <returns>Rotated 32-bit value.</returns>
        private static uint Rotr32(uint v, int bits) => (v >> bits) | (v << (32 - bits));

        /// <summary>Verifies an RSASSA-PKCS1-v1_5 SHA-256 signature against the pinned Basalt DB RSA-2048 modulus (e = 65537).</summary>
        /// <param name="data">Signed payload bytes.</param>
        /// <param name="dataLen">Length of <paramref name="data"/> in bytes.</param>
        /// <param name="sig256">256-byte big-endian RSA-2048 signature.</param>
        /// <returns>True when signature decryption and PKCS#1 v1.5 SHA-256 DigestInfo padding match.</returns>
        internal static bool VerifyRsa2048Sha256Signature(byte* data, nuint dataLen, byte* sig256)
        {
            byte* modBytes = stackalloc byte[256];
            BootTrustAnchor.PopulateDbModulusBytes(modBytes);

            uint* modN = stackalloc uint[RsaLimbs];
            uint* sigLimbs = stackalloc uint[RsaLimbs];
            uint* montR2 = stackalloc uint[RsaLimbs];
            uint* acc = stackalloc uint[RsaLimbs];
            uint* baseMont = stackalloc uint[RsaLimbs];
            uint* tmp = stackalloc uint[RsaLimbs];
            uint* one = stackalloc uint[RsaLimbs];
            uint* montT = stackalloc uint[130];

            LoadBigEndianToLimbs(modBytes, modN);
            LoadBigEndianToLimbs(sig256, sigLimbs);
            if (CompareLimbs(sigLimbs, modN) >= 0)
            {
                return false;
            }

            uint n0Inv = ComputeMontInv32(modN[0]);
            ComputeMontR2(modN, montR2);
            for (int i = 0; i < RsaLimbs; i++)
            {
                one[i] = 0u;
            }
            one[0] = 1u;

            MontMul(sigLimbs, montR2, modN, n0Inv, baseMont, montT);
            CopyLimbs(baseMont, acc);
            for (int bit = 0; bit < 16; bit++)
            {
                MontMul(acc, acc, modN, n0Inv, tmp, montT);
                CopyLimbs(tmp, acc);
            }
            MontMul(acc, baseMont, modN, n0Inv, tmp, montT);
            MontMul(tmp, one, modN, n0Inv, acc, montT);

            byte* em = stackalloc byte[256];
            StoreLimbsToBigEndian(acc, em);
            if (em[0] != 0x00 || em[1] != 0x01)
            {
                return false;
            }
            int psEnd = 2;
            while (psEnd < 256 && em[psEnd] == 0xFF)
            {
                psEnd++;
            }
            if (psEnd < 10 || psEnd >= 256 || em[psEnd] != 0x00)
            {
                return false;
            }
            int infoOff = psEnd + 1;
            if (infoOff + 19 + 32 != 256)
            {
                return false;
            }

            byte* prefix = stackalloc byte[19]
            {
                0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
                0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20
            };
            byte diff = 0;
            for (int i = 0; i < 19; i++)
            {
                diff |= (byte)(em[infoOff + i] ^ prefix[i]);
            }
            byte* expectedDigest = stackalloc byte[32];
            ComputeSha256(data, dataLen, expectedDigest);
            for (int i = 0; i < 32; i++)
            {
                diff |= (byte)(em[infoOff + 19 + i] ^ expectedDigest[i]);
            }
            return diff == 0;
        }

        /// <summary>Loads 256 big-endian bytes into 64 little-endian 32-bit limbs.</summary>
        /// <param name="src256">256-byte big-endian buffer.</param>
        /// <param name="dst64">64-limb little-endian output buffer.</param>
        private static void LoadBigEndianToLimbs(byte* src256, uint* dst64)
        {
            for (int i = 0; i < RsaLimbs; i++)
            {
                int off = 252 - (i * 4);
                dst64[i] = ((uint)src256[off] << 24) | ((uint)src256[off + 1] << 16) | ((uint)src256[off + 2] << 8) | src256[off + 3];
            }
        }

        /// <summary>Stores 64 little-endian 32-bit limbs into 256 big-endian bytes.</summary>
        /// <param name="src64">64-limb little-endian input buffer.</param>
        /// <param name="dst256">256-byte big-endian output buffer.</param>
        private static void StoreLimbsToBigEndian(uint* src64, byte* dst256)
        {
            for (int i = 0; i < RsaLimbs; i++)
            {
                int off = 252 - (i * 4);
                uint v = src64[i];
                dst256[off + 0] = (byte)(v >> 24);
                dst256[off + 1] = (byte)(v >> 16);
                dst256[off + 2] = (byte)(v >> 8);
                dst256[off + 3] = (byte)v;
            }
        }

        /// <summary>Copies 64 32-bit limbs from <paramref name="src"/> to <paramref name="dst"/>.</summary>
        /// <param name="src">Source 64-limb buffer.</param>
        /// <param name="dst">Destination 64-limb buffer.</param>
        private static void CopyLimbs(uint* src, uint* dst)
        {
            for (int i = 0; i < RsaLimbs; i++)
            {
                dst[i] = src[i];
            }
        }

        /// <summary>Compares two 64-limb unsigned integers.</summary>
        /// <param name="a">First operand.</param>
        /// <param name="b">Second operand.</param>
        /// <returns>-1 if a &lt; b, 0 if equal, or 1 if a &gt; b.</returns>
        private static int CompareLimbs(uint* a, uint* b)
        {
            for (int i = RsaLimbs - 1; i >= 0; i--)
            {
                if (a[i] < b[i])
                {
                    return -1;
                }
                if (a[i] > b[i])
                {
                    return 1;
                }
            }
            return 0;
        }

        /// <summary>Computes `-n0^-1 mod 2^32` using Newton-Raphson iterations.</summary>
        /// <param name="n0">Least significant odd 32-bit limb of modulus N.</param>
        /// <returns>32-bit Montgomery inverse constant.</returns>
        private static uint ComputeMontInv32(uint n0)
        {
            uint inv = 1u;
            for (int i = 0; i < 5; i++)
            {
                inv *= 2u - (n0 * inv);
            }
            return 0u - inv;
        }

        /// <summary>Computes `R^2 mod N` where `R = 2^2048` by repeated modular doubling.</summary>
        /// <param name="modN">64-limb RSA-2048 modulus N.</param>
        /// <param name="outR2">Destination 64-limb buffer receiving `R^2 mod N`.</param>
        private static void ComputeMontR2(uint* modN, uint* outR2)
        {
            for (int i = 0; i < RsaLimbs; i++)
            {
                outR2[i] = 0u;
            }
            outR2[0] = 1u;
            for (int step = 0; step < 4096; step++)
            {
                ulong carry = 0UL;
                for (int i = 0; i < RsaLimbs; i++)
                {
                    ulong doubled = ((ulong)outR2[i] << 1) | carry;
                    outR2[i] = (uint)doubled;
                    carry = doubled >> 32;
                }
                if (carry != 0UL || CompareLimbs(outR2, modN) >= 0)
                {
                    long borrow = 0L;
                    for (int i = 0; i < RsaLimbs; i++)
                    {
                        long diff = (long)outR2[i] - (long)modN[i] + borrow;
                        if (diff < 0L)
                        {
                            diff += 0x1_0000_0000L;
                            borrow = -1L;
                        }
                        else
                        {
                            borrow = 0L;
                        }
                        outR2[i] = (uint)diff;
                    }
                }
            }
        }

        /// <summary>Computes CIOS Montgomery multiplication `a * b * R^-1 mod N`.</summary>
        /// <param name="a">64-limb operand A.</param>
        /// <param name="b">64-limb operand B.</param>
        /// <param name="modN">64-limb odd modulus N.</param>
        /// <param name="n0Inv">Precomputed `-N[0]^-1 mod 2^32`.</param>
        /// <param name="outRes">Destination 64-limb product.</param>
        /// <param name="t">Scratch 130-limb accumulator.</param>
        private static void MontMul(uint* a, uint* b, uint* modN, uint n0Inv, uint* outRes, uint* t)
        {
            for (int i = 0; i < RsaLimbs + 2; i++)
            {
                t[i] = 0u;
            }
            for (int i = 0; i < RsaLimbs; i++)
            {
                ulong carry = 0UL;
                ulong bi = b[i];
                for (int j = 0; j < RsaLimbs; j++)
                {
                    ulong prod = (ulong)t[j] + ((ulong)a[j] * bi) + carry;
                    t[j] = (uint)prod;
                    carry = prod >> 32;
                }
                ulong s = (ulong)t[RsaLimbs] + carry;
                t[RsaLimbs] = (uint)s;
                t[RsaLimbs + 1] = (uint)(s >> 32);

                uint m = t[0] * n0Inv;
                ulong rCarry = ((ulong)t[0] + ((ulong)m * (ulong)modN[0])) >> 32;
                for (int j = 1; j < RsaLimbs; j++)
                {
                    ulong red = (ulong)t[j] + ((ulong)m * (ulong)modN[j]) + rCarry;
                    t[j - 1] = (uint)red;
                    rCarry = red >> 32;
                }
                ulong top = (ulong)t[RsaLimbs] + rCarry;
                t[RsaLimbs - 1] = (uint)top;
                t[RsaLimbs] = t[RsaLimbs + 1] + (uint)(top >> 32);
                t[RsaLimbs + 1] = 0u;
            }
            for (int i = 0; i < RsaLimbs; i++)
            {
                outRes[i] = t[i];
            }
            if (t[RsaLimbs] != 0u || CompareLimbs(outRes, modN) >= 0)
            {
                long borrow = 0L;
                for (int i = 0; i < RsaLimbs; i++)
                {
                    long diff = (long)outRes[i] - (long)modN[i] + borrow;
                    if (diff < 0L)
                    {
                        diff += 0x1_0000_0000L;
                        borrow = -1L;
                    }
                    else
                    {
                        borrow = 0L;
                    }
                    outRes[i] = (uint)diff;
                }
            }
        }

        /// <summary>Verifies that a staged binary starts with a valid PE32+ header matching <paramref name="expectedMachine"/>.</summary>
        /// <param name="data">Pointer to PE32+ bytes.</param>
        /// <param name="length">Exact byte length.</param>
        /// <param name="expectedMachine">Expected COFF machine code (`0x8664` or `0xAA64`).</param>
        /// <returns>True when the header and machine code match.</returns>
        private static bool CheckPeMachine(byte* data, nuint length, uint expectedMachine)
        {
            if (length < 256 || data[0] != (byte)'M' || data[1] != (byte)'Z')
            {
                return false;
            }
            uint peOff = *(uint*)(data + 0x3C);
            if ((nuint)peOff + 26u > length)
            {
                return false;
            }
            uint peSig = *(uint*)(data + peOff);
            if (peSig != 0x00004550u)
            {
                return false;
            }
            ushort machine = *(ushort*)(data + peOff + 4u);
            ushort optMagic = *(ushort*)(data + peOff + 24u);
            return machine == expectedMachine && optMagic == 0x020Bu;
        }

        /// <summary>Maps one `# sip.&lt;NAME&gt;.EXE=` manifest line prefix to its canonical slot index (0..6).</summary>
        /// <param name="line">Pointer to ASCII line.</param>
        /// <param name="lineLen">Line length in bytes.</param>
        /// <param name="valOffset">Receives the offset immediately following `=`.</param>
        /// <returns>Canonical slot index 0..6, or -1 if unrecognized.</returns>
        private static int MatchSipManifestLine(byte* line, int lineLen, out int valOffset)
        {
            if (StartsWithAscii(line, lineLen, "# sip.AHCI.EXE="))
            {
                valOffset = 15;
                return 0;
            }
            if (StartsWithAscii(line, lineLen, "# sip.CONSOLE.EXE="))
            {
                valOffset = 18;
                return 1;
            }
            if (StartsWithAscii(line, lineLen, "# sip.FS.EXE="))
            {
                valOffset = 13;
                return 2;
            }
            if (StartsWithAscii(line, lineLen, "# sip.NET.EXE="))
            {
                valOffset = 14;
                return 3;
            }
            if (StartsWithAscii(line, lineLen, "# sip.NVME.EXE="))
            {
                valOffset = 15;
                return 4;
            }
            if (StartsWithAscii(line, lineLen, "# sip.SUPERVISOR.EXE="))
            {
                valOffset = 21;
                return 5;
            }
            if (StartsWithAscii(line, lineLen, "# sip.XHCI.EXE="))
            {
                valOffset = 15;
                return 6;
            }
            valOffset = 0;
            return -1;
        }

        /// <summary>Maps a staged 8-byte ASCII image tag to its canonical Base SIP slot index (0..6).</summary>
        /// <param name="tag">8-byte little-endian ASCII tag.</param>
        /// <returns>Canonical slot index 0..6, or -1 if not a Base SIP.</returns>
        private static int SipSlotForTag(ulong tag)
        {
            if (tag == TagAhci)
            {
                return 0;
            }
            if (tag == TagConsole)
            {
                return 1;
            }
            if (tag == TagFs)
            {
                return 2;
            }
            if (tag == TagNet)
            {
                return 3;
            }
            if (tag == TagNvme)
            {
                return 4;
            }
            if (tag == TagSupervisor)
            {
                return 5;
            }
            if (tag == TagXhci)
            {
                return 6;
            }
            return -1;
        }

        /// <summary>Validates that a manifest version field contains 1..32 ASCII digits, letters, dots, or hyphens.</summary>
        /// <param name="ptr">Pointer to version text.</param>
        /// <param name="len">Length in bytes.</param>
        /// <returns>True when syntactically valid.</returns>
        private static bool IsValidVersion(byte* ptr, int len)
        {
            if (len <= 0 || len > 32)
            {
                return false;
            }
            for (int i = 0; i < len; i++)
            {
                byte c = ptr[i];
                bool ok = (c >= (byte)'0' && c <= (byte)'9') ||
                          (c >= (byte)'a' && c <= (byte)'z') ||
                          (c >= (byte)'A' && c <= (byte)'Z') ||
                          c == (byte)'.' ||
                          c == (byte)'-';
                if (!ok)
                {
                    return false;
                }
            }
            return true;
        }

        /// <summary>Compares two 32-byte digests in constant time.</summary>
        /// <param name="a">First 32-byte buffer.</param>
        /// <param name="b">Second 32-byte buffer.</param>
        /// <returns>True when all 32 bytes match.</returns>
        private static bool ConstantTimeEquals32(byte* a, byte* b)
        {
            byte diff = 0;
            for (int i = 0; i < 32; i++)
            {
                diff |= (byte)(a[i] ^ b[i]);
            }
            return diff == 0;
        }

        /// <summary>Decodes exact <paramref name="outLen"/> bytes from lowercase or uppercase hexadecimal ASCII.</summary>
        /// <param name="hex">Pointer to hexadecimal text.</param>
        /// <param name="hexLen">Text length in bytes.</param>
        /// <param name="dst">Destination byte buffer.</param>
        /// <param name="outLen">Expected decoded byte count.</param>
        /// <returns>True when length and all digits are valid.</returns>
        private static bool TryParseHexBytes(byte* hex, int hexLen, byte* dst, int outLen)
        {
            if (hexLen != outLen * 2)
            {
                return false;
            }
            for (int i = 0; i < outLen; i++)
            {
                int hi = HexValue(hex[i * 2]);
                int lo = HexValue(hex[(i * 2) + 1]);
                if (hi < 0 || lo < 0)
                {
                    return false;
                }
                dst[i] = (byte)((hi << 4) | lo);
            }
            return true;
        }

        /// <summary>Converts one ASCII hexadecimal digit to its numeric nibble value.</summary>
        /// <param name="c">ASCII byte.</param>
        /// <returns>Value 0..15, or -1 if invalid.</returns>
        private static int HexValue(byte c)
        {
            if (c >= (byte)'0' && c <= (byte)'9')
            {
                return c - (byte)'0';
            }
            if (c >= (byte)'a' && c <= (byte)'f')
            {
                return c - (byte)'a' + 10;
            }
            if (c >= (byte)'A' && c <= (byte)'F')
            {
                return c - (byte)'A' + 10;
            }
            return -1;
        }

        /// <summary>Checks whether an ASCII slice equals a literal string.</summary>
        /// <param name="ptr">Pointer to ASCII bytes.</param>
        /// <param name="len">Slice byte length.</param>
        /// <param name="literal">Expected ASCII literal.</param>
        /// <returns>True when lengths and bytes match.</returns>
        private static bool EqualsAscii(byte* ptr, int len, string literal)
        {
            if (len != literal.Length)
            {
                return false;
            }
            fixed (char* lit = literal)
            {
                for (int i = 0; i < len; i++)
                {
                    if (ptr[i] != (byte)lit[i])
                    {
                        return false;
                    }
                }
            }
            return true;
        }

        /// <summary>Checks whether an ASCII slice starts with a literal prefix.</summary>
        /// <param name="ptr">Pointer to ASCII bytes.</param>
        /// <param name="len">Slice byte length.</param>
        /// <param name="prefix">Expected ASCII prefix.</param>
        /// <returns>True when the slice begins with <paramref name="prefix"/>.</returns>
        private static bool StartsWithAscii(byte* ptr, int len, string prefix)
        {
            if (len < prefix.Length)
            {
                return false;
            }
            fixed (char* pfx = prefix)
            {
                for (int i = 0; i < prefix.Length; i++)
                {
                    if (ptr[i] != (byte)pfx[i])
                    {
                        return false;
                    }
                }
            }
            return true;
        }
    }
}
