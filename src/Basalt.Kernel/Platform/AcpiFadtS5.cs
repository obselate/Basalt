using System.Runtime.InteropServices;

namespace Basalt.Kernel.Platform
{
    /// <summary>Captures parsed ACPI FADT and DSDT \_S5_ parameters required for hardware S5 soft power-off.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct AcpiS5Config
    {
        /// <summary>True when a valid FADT and DSDT \_S5_ package were parsed.</summary>
        internal bool Valid;

        /// <summary>True when FADT Flags bit 20 indicates HW-Reduced ACPI using SLEEP_CONTROL_REG.</summary>
        internal bool HwReduced;

        /// <summary>ACPI Generic Address Structure space ID for HW-Reduced SLEEP_CONTROL_REG (0=MMIO, 1=System I/O).</summary>
        internal byte SleepControlSpace;

        /// <summary>3-bit SLP_TYPa value parsed from DSDT \_S5_ element 0.</summary>
        internal byte SlpTypA;

        /// <summary>3-bit SLP_TYPb value parsed from DSDT \_S5_ element 1 (or matching <see cref="SlpTypA"/>).</summary>
        internal byte SlpTypB;

        /// <summary>16-bit x86 System I/O port for PM1a_CNT_BLK (or X_PM1a_CNT_BLK override).</summary>
        internal ushort Pm1aCntPort;

        /// <summary>Optional 16-bit x86 System I/O port for PM1b_CNT_BLK (or 0 if absent).</summary>
        internal ushort Pm1bCntPort;

        /// <summary>Physical MMIO or I/O address of HW-Reduced SLEEP_CONTROL_REG.</summary>
        internal ulong SleepControlAddr;
    }

    /// <summary>Parses ACPI FADT (FACP) and DSDT AML \_S5_ objects without heap allocations to support clean hardware S5 soft-off.</summary>
    internal static unsafe class AcpiFadtS5
    {
        /// <summary>ACPI DSDT 4-byte ASCII signature ("DSDT").</summary>
        internal const uint DsdtSignature = 0x54445344u;

        /// <summary>Active platform ACPI S5 configuration discovered at boot.</summary>
        internal static AcpiS5Config Current;

        /// <summary>Resolves ACPI XSDT or RSDT from <paramref name="rsdpPhys"/>, locates FACP and DSDT, and caches <see cref="Current"/>.</summary>
        /// <param name="rsdpPhys">Physical address of the verified ACPI RSDP.</param>
        /// <returns>True when a valid S5 power-off descriptor was parsed.</returns>
        internal static bool ParseFromRsdp(ulong rsdpPhys)
        {
            Current = default;
            if (!AcpiSdt.TryResolveRootSdt(rsdpPhys, out byte* entriesPtr, out uint entryCount, out bool is64Bit))
            {
                return false;
            }

            for (uint i = 0; i < entryCount; i++)
            {
                ulong tablePhys = is64Bit ? AcpiSdt.ReadU64Le(entriesPtr + (i * 8u)) : (ulong)AcpiSdt.ReadU32Le(entriesPtr + (i * 4u));
                if (tablePhys == 0UL)
                {
                    continue;
                }
                byte* table = (byte*)KernelPlatform.PhysToVirt(tablePhys);
                uint sig = AcpiSdt.ReadU32Le(table);
                uint len = AcpiSdt.ReadU32Le(table + 4);
                if (sig != AcpiSdt.FadtSignature || len < 116u || !AcpiSdt.VerifyChecksum(table, len))
                {
                    continue;
                }

                ulong dsdtPhys = 0UL;
                if (len >= 148u)
                {
                    dsdtPhys = AcpiSdt.ReadU64Le(table + 140);
                }
                if (dsdtPhys == 0UL)
                {
                    dsdtPhys = AcpiSdt.ReadU32Le(table + 40);
                }
                if (dsdtPhys == 0UL)
                {
                    return false;
                }

                byte* dsdt = (byte*)KernelPlatform.PhysToVirt(dsdtPhys);
                uint dsdtLen = AcpiSdt.ReadU32Le(dsdt + 4);
                if (dsdtLen < 36u || dsdtLen > (16u * 1024u * 1024u))
                {
                    return false;
                }
                if (TryParseFadtAndDsdt(table, len, dsdt, dsdtLen, out AcpiS5Config cfg))
                {
                    Current = cfg;
                    return true;
                }
                return false;
            }
            return false;
        }

        /// <summary>Validates raw ACPI FADT (FACP) and DSDT byte buffers and extracts PM1a/PM1b or HW-Reduced S5 power-off parameters.</summary>
        /// <param name="fadt">Pointer to the ACPI FACP table.</param>
        /// <param name="fadtLen">Total byte length of <paramref name="fadt"/>.</param>
        /// <param name="dsdt">Pointer to the ACPI DSDT table.</param>
        /// <param name="dsdtLen">Total byte length of <paramref name="dsdt"/>.</param>
        /// <param name="config">Receives the validated <see cref="AcpiS5Config"/>.</param>
        /// <returns>True when both tables passed signature and checksum checks and yielded valid S5 parameters.</returns>
        internal static bool TryParseFadtAndDsdt(byte* fadt, uint fadtLen, byte* dsdt, uint dsdtLen, out AcpiS5Config config)
        {
            config = default;
            if (fadt == null || dsdt == null || fadtLen < 116u || dsdtLen < 36u)
            {
                return false;
            }
            if (AcpiSdt.ReadU32Le(fadt) != AcpiSdt.FadtSignature ||
                AcpiSdt.ReadU32Le(fadt + 4) != fadtLen ||
                !AcpiSdt.VerifyChecksum(fadt, fadtLen))
            {
                return false;
            }
            if (AcpiSdt.ReadU32Le(dsdt) != DsdtSignature ||
                AcpiSdt.ReadU32Le(dsdt + 4) != dsdtLen ||
                !AcpiSdt.VerifyChecksum(dsdt, dsdtLen))
            {
                return false;
            }

            uint flags = AcpiSdt.ReadU32Le(fadt + 112);
            bool hwReduced = (flags & (1u << 20)) != 0u;
            config.HwReduced = hwReduced;

            if (hwReduced)
            {
                if (fadtLen < 256u)
                {
                    return false;
                }
                byte space = fadt[244];
                ulong addr = AcpiSdt.ReadU64Le(fadt + 248);
                if ((space != 0 && space != 1) || addr == 0UL || (space == 1 && addr > 0xFFFFUL))
                {
                    return false;
                }
                config.SleepControlSpace = space;
                config.SleepControlAddr = addr;
            }
            else
            {
                uint pm1a = AcpiSdt.ReadU32Le(fadt + 64);
                uint pm1b = AcpiSdt.ReadU32Le(fadt + 68);
                if (fadtLen >= 184u)
                {
                    byte xSpaceA = fadt[172];
                    ulong xAddrA = AcpiSdt.ReadU64Le(fadt + 176);
                    if (xSpaceA == 1 && xAddrA != 0UL && xAddrA <= 0xFFFFUL)
                    {
                        pm1a = (uint)xAddrA;
                    }
                }
                if (fadtLen >= 196u)
                {
                    byte xSpaceB = fadt[184];
                    ulong xAddrB = AcpiSdt.ReadU64Le(fadt + 188);
                    if (xSpaceB == 1 && xAddrB != 0UL && xAddrB <= 0xFFFFUL)
                    {
                        pm1b = (uint)xAddrB;
                    }
                }
                if (pm1a == 0u || pm1a > 0xFFFFu || pm1b > 0xFFFFu)
                {
                    return false;
                }
                config.Pm1aCntPort = (ushort)pm1a;
                config.Pm1bCntPort = (ushort)pm1b;
            }

            if (!TryExtractDsdtS5SleepTypes(dsdt, dsdtLen, out byte slpA, out byte slpB))
            {
                return false;
            }
            config.SlpTypA = slpA;
            config.SlpTypB = slpB;
            config.Valid = true;
            return true;
        }

        /// <summary>Scans a validated DSDT AML bytecode stream for NameOp + optional RootChar + "_S5_" + PackageOp to extract SLP_TYPa and SLP_TYPb.</summary>
        /// <param name="dsdt">Pointer to validated DSDT bytes.</param>
        /// <param name="dsdtLen">Total byte length of <paramref name="dsdt"/>.</param>
        /// <param name="slpTypA">Receives 3-bit SLP_TYPa value.</param>
        /// <param name="slpTypB">Receives 3-bit SLP_TYPb value.</param>
        /// <returns>True when a structurally valid \_S5_ AML package was decoded within bounds.</returns>
        internal static bool TryExtractDsdtS5SleepTypes(byte* dsdt, uint dsdtLen, out byte slpTypA, out byte slpTypB)
        {
            slpTypA = 0;
            slpTypB = 0;
            if (dsdt == null || dsdtLen < 44u)
            {
                return false;
            }

            for (uint i = 36u; i + 6u < dsdtLen; i++)
            {
                if (dsdt[i] != (byte)'_' || dsdt[i + 1u] != (byte)'S' || dsdt[i + 2u] != (byte)'5' || dsdt[i + 3u] != (byte)'_')
                {
                    continue;
                }
                bool validPrefix = dsdt[i - 1u] == 0x08
                    || (i >= 38u && dsdt[i - 1u] == (byte)'\\' && dsdt[i - 2u] == 0x08);
                if (!validPrefix)
                {
                    continue;
                }

                uint pos = i + 4u;
                if (pos >= dsdtLen || dsdt[pos] != 0x12)
                {
                    continue;
                }
                pos++;
                if (!TryDecodeAmlPkgLength(dsdt, dsdtLen, ref pos, out uint pkgEnd))
                {
                    continue;
                }
                if (pos >= pkgEnd)
                {
                    continue;
                }
                byte numElements = dsdt[pos++];
                if (numElements == 0)
                {
                    continue;
                }
                if (!TryDecodeAmlInteger(dsdt, pkgEnd, ref pos, out ulong valA))
                {
                    continue;
                }
                ulong valB = valA;
                if (numElements >= 2 && pos < pkgEnd)
                {
                    if (!TryDecodeAmlInteger(dsdt, pkgEnd, ref pos, out ulong parsedB))
                    {
                        continue;
                    }
                    valB = parsedB;
                }
                slpTypA = (byte)(valA & 0x07UL);
                slpTypB = (byte)(valB & 0x07UL);
                return true;
            }
            return false;
        }

        /// <summary>Decodes an ACPI AML 1-to-4-byte PkgLength field and computes its exclusive end offset inside <paramref name="bufLen"/>.</summary>
        /// <param name="buf">DSDT byte buffer.</param>
        /// <param name="bufLen">Total byte length of <paramref name="buf"/>.</param>
        /// <param name="pos">Offset pointing at the PkgLength lead byte, advanced past the encoded length bytes on success.</param>
        /// <param name="pkgEnd">Receives exclusive byte offset where the package terminates.</param>
        /// <returns>True when PkgLength decoded cleanly within <paramref name="bufLen"/>.</returns>
        private static bool TryDecodeAmlPkgLength(byte* buf, uint bufLen, ref uint pos, out uint pkgEnd)
        {
            pkgEnd = 0u;
            if (pos >= bufLen)
            {
                return false;
            }
            uint startPos = pos;
            byte lead = buf[pos++];
            uint followCount = (uint)(lead >> 6);
            if (pos + followCount > bufLen)
            {
                return false;
            }
            uint pkgLen;
            if (followCount == 0u)
            {
                pkgLen = (uint)(lead & 0x3F);
            }
            else
            {
                pkgLen = (uint)(lead & 0x0F);
                for (uint f = 0u; f < followCount; f++)
                {
                    pkgLen |= (uint)buf[pos++] << (int)(4u + (f * 8u));
                }
            }
            uint encodedBytes = 1u + followCount;
            if (pkgLen < encodedBytes || startPos + pkgLen > bufLen)
            {
                return false;
            }
            pkgEnd = startPos + pkgLen;
            return true;
        }

        /// <summary>Decodes one AML integer constant (ZeroOp, OneOp, OnesOp, BytePrefix, WordPrefix, or DwordPrefix) within <paramref name="limit"/>.</summary>
        /// <param name="buf">DSDT byte buffer.</param>
        /// <param name="limit">Exclusive byte end bound of the enclosing package.</param>
        /// <param name="pos">Current read cursor advanced past the integer object on success.</param>
        /// <param name="value">Receives decoded integer value.</param>
        /// <returns>True when a valid AML integer object was decoded.</returns>
        private static bool TryDecodeAmlInteger(byte* buf, uint limit, ref uint pos, out ulong value)
        {
            value = 0UL;
            if (pos >= limit)
            {
                return false;
            }
            byte op = buf[pos++];
            if (op == 0x00)
            {
                value = 0UL;
                return true;
            }
            if (op == 0x01)
            {
                value = 1UL;
                return true;
            }
            if (op == 0xFF)
            {
                value = 0xFFUL;
                return true;
            }
            if (op == 0x0A)
            {
                if (pos + 1u > limit)
                {
                    return false;
                }
                value = buf[pos++];
                return true;
            }
            if (op == 0x0B)
            {
                if (pos + 2u > limit)
                {
                    return false;
                }
                value = AcpiSdt.ReadU16Le(buf + pos);
                pos += 2u;
                return true;
            }
            if (op == 0x0C)
            {
                if (pos + 4u > limit)
                {
                    return false;
                }
                value = AcpiSdt.ReadU32Le(buf + pos);
                pos += 4u;
                return true;
            }
            if (op < 0x0A)
            {
                value = op;
                return true;
            }
            return false;
        }
    }
}
