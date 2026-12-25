using System.Runtime.InteropServices;
using Basalt.Kernel.Platform;

namespace Basalt.Kernel.Arch.Arm64
{
    /// <summary>Fixed backing store holding up to 1,024 discovered ARM64 MPIDR_EL1 affinity values from ACPI MADT GICC entries.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct Arm64MpidrStorage
    {
        /// <summary>64-bit MPIDR affinity values ordered with BSP at index 0.</summary>
        internal fixed ulong Mpidrs[1024];
    }

    /// <summary>Parses ARM64 ACPI MADT (GICC/GICD/GICR/GITS), GTDT, FADT (PSCI conduit), and SPCR (PL011 UART) tables.</summary>
    internal static unsafe class Arm64Acpi
    {
        /// <summary>Maximum number of logical CPUs tracked across ACPI MADT GICC entries.</summary>
        internal const int MaxCpus = CpuMask.MaxCpus;

        /// <summary>ACPI MADT signature ("APIC").</summary>
        internal const uint MadtSignature = 0x43495041u;

        /// <summary>ACPI FADT signature ("FACP").</summary>
        internal const uint FadtSignature = 0x50434146u;

        /// <summary>ACPI GTDT signature ("GTDT").</summary>
        internal const uint GtdtSignature = 0x54445447u;

        /// <summary>ACPI SPCR signature ("SPCR").</summary>
        internal const uint SpcrSignature = 0x52435053u;

        /// <summary>Default ARM Non-Secure EL1 physical timer PPI (INTID 30).</summary>
        internal const uint DefaultEl1PhysTimerGsiv = 30u;

        /// <summary>Number of enabled logical CPUs stored in <see cref="_cpuMpidrs"/> (at least 1, capped at <see cref="MaxCpus"/>).</summary>
        internal static uint DiscoveredCpuCount;

        /// <summary>Total count of enabled GICC entries reported by MADT before capping to <see cref="MaxCpus"/>.</summary>
        internal static uint TotalEnabledCpuCount;

        /// <summary>BSP 64-bit MPIDR affinity value (masked to Aff3:Aff2:Aff1:Aff0).</summary>
        internal static ulong BspMpidr;

        /// <summary>Physical base address of the GICv3 Distributor (GICD).</summary>
        internal static ulong GicdBasePhys;

        /// <summary>Physical base address of the GICv3 Redistributor discovery window (GICR).</summary>
        internal static ulong GicrBasePhys;

        /// <summary>Byte length of the GICv3 Redistributor discovery window.</summary>
        internal static uint GicrLengthBytes;

        /// <summary>Physical base address of the primary GICv3 ITS (GITS), or 0 if absent.</summary>
        internal static ulong GitsBasePhys;

        /// <summary>Identifier of the primary GICv3 ITS block.</summary>
        internal static uint GitsId;

        /// <summary>Non-Secure EL1 physical timer interrupt ID from GTDT (defaults to 30).</summary>
        internal static uint El1PhysTimerGsiv = DefaultEl1PhysTimerGsiv;

        /// <summary>True when ACPI FADT advertises PSCI 0.2+ compliance.</summary>
        internal static bool PsciCompliant;

        /// <summary>True when ACPI FADT specifies HVC #0 as the PSCI conduit rather than SMC #0.</summary>
        internal static bool PsciUseHvc = true;

        /// <summary>Physical base address of a PL011 or SBSA UART discovered in ACPI SPCR, or 0.</summary>
        internal static ulong SpcrUartBasePhys;

        /// <summary>Static storage holding discovered MPIDR affinities.</summary>
        private static Arm64MpidrStorage _cpuMpidrs;

        /// <summary>Masks raw MPIDR_EL1 to architectural affinity fields Aff3[39:32], Aff2[23:16], Aff1[15:8], Aff0[7:0].</summary>
        /// <param name="rawMpidr">Raw MPIDR_EL1 register value.</param>
        /// <returns>Canonical affinity-only MPIDR value.</returns>
        internal static ulong MaskMpidrAffinity(ulong rawMpidr)
        {
            return rawMpidr & 0x0000_00FF_00FF_FFFFUL;
        }

        /// <summary>Returns the discovered 64-bit MPIDR affinity for zero-based <paramref name="cpuId"/>.</summary>
        /// <param name="cpuId">Zero-based logical processor index.</param>
        /// <returns>Canonical MPIDR affinity value.</returns>
        internal static ulong GetCpuMpidr(uint cpuId)
        {
            if (cpuId >= (uint)MaxCpus)
            {
                return 0UL;
            }
            fixed (Arm64MpidrStorage* s = &_cpuMpidrs)
            {
                return s->Mpidrs[cpuId];
            }
        }

        /// <summary>Scans ACPI SPCR and FADT early before ExitBootServices to adopt the firmware PL011 base and PSCI conduit.</summary>
        /// <param name="rsdpPhys">Physical address of the validated ACPI RSDP.</param>
        internal static void ParseSpcrEarly(ulong rsdpPhys)
        {
            SpcrUartBasePhys = 0UL;
            if (!AcpiSdt.TryResolveRootSdt(rsdpPhys, out byte* entriesPtr, out uint entryCount, out bool is64Bit))
            {
                return;
            }
            for (uint i = 0; i < entryCount; i++)
            {
                ulong tablePhys = is64Bit ? AcpiSdt.ReadU64Le(entriesPtr + (i * 8u)) : (ulong)AcpiSdt.ReadU32Le(entriesPtr + (i * 4u));
                if (tablePhys == 0UL)
                {
                    continue;
                }
                byte* header = (byte*)KernelPlatform.PhysToVirt(tablePhys);
                uint sig = AcpiSdt.ReadU32Le(header);
                uint len = AcpiSdt.ReadU32Le(header + 4);
                if (len < 36u || !AcpiSdt.VerifyChecksum(header, len))
                {
                    continue;
                }
                if (SpcrUartBasePhys == 0UL && len >= 56u && sig == SpcrSignature)
                {
                    byte ifaceType = header[36];
                    byte addrSpace = header[40];
                    ulong baseAddr = AcpiSdt.ReadU64Le(header + 44);
                    if ((ifaceType == 3u || ifaceType == 0x0Eu) && addrSpace == 0u && baseAddr != 0UL && (baseAddr & 0xFFFUL) == 0UL)
                    {
                        SpcrUartBasePhys = baseAddr;
                        SerialPl011.AdoptSpcrBase(baseAddr);
                    }
                }
                else if (len >= 131u && sig == FadtSignature)
                {
                    ushort armBootArch = AcpiSdt.ReadU16Le(header + 129);
                    PsciCompliant = (armBootArch & 1u) != 0u;
                    PsciUseHvc = (armBootArch & 2u) != 0u;
                }
            }
        }

        /// <summary>Parses ACPI MADT, FADT, GTDT, and SPCR from <paramref name="rsdpPhys"/> in higher-half mode.</summary>
        /// <param name="rsdpPhys">Physical address of the validated ACPI RSDP.</param>
        /// <param name="bspRawMpidr">Raw MPIDR_EL1 read on the boot processor.</param>
        /// <returns>True when MADT and GICv3 base addresses were parsed cleanly.</returns>
        internal static bool ParseFromRsdp(ulong rsdpPhys, ulong bspRawMpidr)
        {
            BspMpidr = MaskMpidrAffinity(bspRawMpidr);
            DiscoveredCpuCount = 1u;
            TotalEnabledCpuCount = 1u;
            GicdBasePhys = 0UL;
            GicrBasePhys = 0UL;
            GicrLengthBytes = 0u;
            GitsBasePhys = 0UL;
            GitsId = 0u;
            El1PhysTimerGsiv = DefaultEl1PhysTimerGsiv;
            PsciCompliant = false;
            PsciUseHvc = true;

            fixed (Arm64MpidrStorage* s = &_cpuMpidrs)
            {
                for (int i = 0; i < MaxCpus; i++)
                {
                    s->Mpidrs[i] = 0UL;
                }
                s->Mpidrs[0] = BspMpidr;
            }

            if (!AcpiSdt.TryResolveRootSdt(rsdpPhys, out byte* entriesPtr, out uint entryCount, out bool is64Bit))
            {
                return false;
            }

            bool foundMadt = false;
            for (uint i = 0; i < entryCount; i++)
            {
                ulong tablePhys = is64Bit ? AcpiSdt.ReadU64Le(entriesPtr + (i * 8u)) : (ulong)AcpiSdt.ReadU32Le(entriesPtr + (i * 4u));
                if (tablePhys == 0UL)
                {
                    continue;
                }
                byte* header = (byte*)KernelPlatform.PhysToVirt(tablePhys);
                uint sig = AcpiSdt.ReadU32Le(header);
                uint len = AcpiSdt.ReadU32Le(header + 4);
                if (len < 36u || !AcpiSdt.VerifyChecksum(header, len))
                {
                    continue;
                }

                if (sig == MadtSignature)
                {
                    ParseMadt(header, len);
                    foundMadt = true;
                }
                else if (sig == FadtSignature && len >= 131u)
                {
                    ushort armBootArch = AcpiSdt.ReadU16Le(header + 129);
                    PsciCompliant = (armBootArch & 1u) != 0u;
                    PsciUseHvc = (armBootArch & 2u) != 0u;
                }
                else if (sig == GtdtSignature && len >= 64u)
                {
                    uint el1Gsiv = AcpiSdt.ReadU32Le(header + 56);
                    if (el1Gsiv >= 16u && el1Gsiv < 32u)
                    {
                        El1PhysTimerGsiv = el1Gsiv;
                    }
                }
                else if (sig == SpcrSignature && len >= 56u)
                {
                    byte ifaceType = header[36];
                    byte addrSpace = header[40];
                    ulong baseAddr = AcpiSdt.ReadU64Le(header + 44);
                    if ((ifaceType == 3u || ifaceType == 0x0Eu) && addrSpace == 0u && baseAddr != 0UL && (baseAddr & 0xFFFUL) == 0UL)
                    {
                        SpcrUartBasePhys = baseAddr;
                    }
                }
            }

            return foundMadt && GicdBasePhys != 0UL;
        }

        /// <summary>Decodes MADT GICC, GICD, GICR, and GITS subtables.</summary>
        /// <param name="table">Pointer to the validated MADT table.</param>
        /// <param name="length">Total MADT table length in bytes.</param>
        private static void ParseMadt(byte* table, uint length)
        {
            if (length < 44u)
            {
                return;
            }
            uint totalFound = 0u;
            uint count = 1u;
            bool bspSeen = false;

            uint offset = 44u;
            while (offset + 2u <= length)
            {
                byte entryType = table[offset];
                byte entryLen = table[offset + 1u];
                if (entryLen < 2u || offset + entryLen > length)
                {
                    break;
                }

                if (entryType == 0x0Bu && entryLen >= 76u)
                {
                    uint flags = AcpiSdt.ReadU32Le(table + offset + 12u);
                    bool enabled = (flags & 0x1u) != 0u || (flags & 0x8u) != 0u;
                    if (enabled)
                    {
                        ulong mpidr = MaskMpidrAffinity(AcpiSdt.ReadU64Le(table + offset + 68u));
                        totalFound++;
                        if (mpidr == BspMpidr)
                        {
                            bspSeen = true;
                        }
                        else if (count < (uint)MaxCpus)
                        {
                            bool dup = false;
                            fixed (Arm64MpidrStorage* s = &_cpuMpidrs)
                            {
                                for (uint k = 0; k < count; k++)
                                {
                                    if (s->Mpidrs[k] == mpidr)
                                    {
                                        dup = true;
                                        break;
                                    }
                                }
                                if (!dup)
                                {
                                    s->Mpidrs[count++] = mpidr;
                                }
                            }
                        }
                        if (entryLen >= 68u && GicrBasePhys == 0UL)
                        {
                            ulong perCpuGicr = AcpiSdt.ReadU64Le(table + offset + 60u);
                            if (perCpuGicr != 0UL && (perCpuGicr & 0xFFFUL) == 0UL)
                            {
                                GicrBasePhys = perCpuGicr;
                            }
                        }
                    }
                }
                else if (entryType == 0x0Cu && entryLen >= 24u)
                {
                    ulong gicdPhys = AcpiSdt.ReadU64Le(table + offset + 8u);
                    if (gicdPhys != 0UL && (gicdPhys & 0xFFFUL) == 0UL)
                    {
                        GicdBasePhys = gicdPhys;
                    }
                }
                else if (entryType == 0x0Eu && entryLen >= 16u)
                {
                    ulong gicrPhys = AcpiSdt.ReadU64Le(table + offset + 4u);
                    uint gicrLen = AcpiSdt.ReadU32Le(table + offset + 12u);
                    if (gicrPhys != 0UL && (gicrPhys & 0xFFFUL) == 0UL && gicrLen >= 0x20000u && GicrBasePhys == 0UL)
                    {
                        GicrBasePhys = gicrPhys;
                        GicrLengthBytes = gicrLen;
                    }
                }
                else if (entryType == 0x0Fu && entryLen >= 20u)
                {
                    uint itsId = AcpiSdt.ReadU32Le(table + offset + 4u);
                    ulong gitsPhys = AcpiSdt.ReadU64Le(table + offset + 8u);
                    if (gitsPhys != 0UL && (gitsPhys & 0xFFFUL) == 0UL && GitsBasePhys == 0UL)
                    {
                        GitsId = itsId;
                        GitsBasePhys = gitsPhys;
                    }
                }

                offset += entryLen;
            }

            DiscoveredCpuCount = count;
            TotalEnabledCpuCount = bspSeen ? totalFound : (totalFound + 1u);
            if (TotalEnabledCpuCount < DiscoveredCpuCount)
            {
                TotalEnabledCpuCount = DiscoveredCpuCount;
            }
        }
    }
}
