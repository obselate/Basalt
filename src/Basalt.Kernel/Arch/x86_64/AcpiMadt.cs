using System.Runtime.InteropServices;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Uefi;

namespace Basalt.Kernel.Arch.X86_64
{
    /// <summary>Represents the standard 36-byte ACPI System Description Table header.</summary>
    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    internal unsafe struct AcpiSdtHeader
    {
        /// <summary>4-byte ASCII table signature (such as XSDT, APIC, or FACP).</summary>
        internal uint Signature;

        /// <summary>Total byte length of the table including header and body.</summary>
        internal uint Length;

        /// <summary>Table format revision byte.</summary>
        internal byte Revision;

        /// <summary>Byte checksum making the sum of all table bytes equal 0 modulo 256.</summary>
        internal byte Checksum;

        /// <summary>6-byte OEM identifier.</summary>
        internal fixed byte OemId[6];

        /// <summary>8-byte OEM table identifier.</summary>
        internal ulong OemTableId;

        /// <summary>OEM revision number.</summary>
        internal uint OemRevision;

        /// <summary>Creator vendor identifier.</summary>
        internal uint CreatorId;

        /// <summary>Creator tool revision.</summary>
        internal uint CreatorRevision;
    }

    /// <summary>Fixed storage holding up to 1,024 discovered hardware Local APIC identifiers.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal unsafe struct CpuApicIdStorage
    {
        /// <summary>Hardware APIC IDs indexed by logical Basalt CPU ID (slot 0 is always the BSP).</summary>
        internal fixed uint Ids[CpuMask.MaxCpus];
    }

    /// <summary>Parses static ACPI XSDT or 32-bit RSDT, MADT (APIC), and FADT (FACP) tables without dynamic allocations.</summary>
    internal static unsafe class AcpiMadt
    {
        /// <summary>Maximum number of logical processors captured from MADT.</summary>
        internal const int MaxCpus = CpuMask.MaxCpus;

        /// <summary>ACPI RSDP 8-byte signature ("RSD PTR ").</summary>
        internal const ulong RsdpSignature = 0x2052545020445352UL;

        /// <summary>ACPI XSDT 4-byte signature ("XSDT").</summary>
        internal const uint XsdtSignature = 0x54445358u;

        /// <summary>ACPI 1.0 RSDT 4-byte signature ("RSDT").</summary>
        internal const uint RsdtSignature = 0x54445352u;

        /// <summary>ACPI MADT 4-byte signature ("APIC").</summary>
        internal const uint MadtSignature = 0x43495041u;

        /// <summary>ACPI FADT 4-byte signature ("FACP").</summary>
        internal const uint FadtSignature = 0x50434146u;

        /// <summary>Physical base address of the Local APIC MMIO registers reported by MADT.</summary>
        internal static ulong LocalApicPhysAddr;

        /// <summary>Total number of enabled logical CPUs stored in <see cref="CpuApicIds"/> (at least 1, capped at <see cref="MaxCpus"/>).</summary>
        internal static uint DiscoveredCpuCount;

        /// <summary>Total number of enabled logical CPUs reported by MADT before clamping to <see cref="MaxCpus"/>.</summary>
        internal static uint TotalEnabledCpuCount;

        /// <summary>Hardware Local APIC identifier of the Bootstrap Processor stored in slot 0.</summary>
        internal static uint BspApicId;

        /// <summary>Optional ACPI FADT 3.579545 MHz PM Timer I/O port address, or 0 if absent.</summary>
        internal static ushort PmTimerPort;

        /// <summary>True when the ACPI FADT PM Timer counter is 32-bit wide rather than 24-bit.</summary>
        internal static bool PmTimerIs32Bit;

        /// <summary>True when FADT bit 20 advertises HW-Reduced ACPI (no legacy PM Timer or fixed-hardware registers).</summary>
        internal static bool HwReducedAcpi;

        /// <summary>True when FADT bit 10 advertises an ACPI RESET_REG system reset register.</summary>
        internal static bool ResetRegSupported;

        /// <summary>ACPI Generic Address Structure space ID for RESET_REG (0 for MMIO, 1 for System I/O).</summary>
        internal static byte ResetRegSpace;

        /// <summary>Byte value written to <see cref="ResetRegAddr"/> to trigger a hardware reset.</summary>
        internal static byte ResetValue;

        /// <summary>Physical MMIO address or I/O port address of ACPI FADT RESET_REG.</summary>
        internal static ulong ResetRegAddr;

        /// <summary>True when MADT contained at least one Type 9 Processor Local x2APIC entry.</summary>
        internal static bool HasX2ApicEntries;

        /// <summary>Ordered table of enabled hardware APIC IDs with BSP in index 0.</summary>
        internal static CpuApicIdStorage CpuApicIds;

        /// <summary>Verifies that the sum of <paramref name="length"/> bytes at <paramref name="ptr"/> equals 0 modulo 256.</summary>
        /// <param name="ptr">Pointer to the first byte of the ACPI structure.</param>
        /// <param name="length">Byte length to sum.</param>
        /// <returns>True when the checksum byte sum equals zero.</returns>
        internal static bool VerifyChecksum(byte* ptr, uint length)
        {
            if (ptr == null || length == 0)
            {
                return false;
            }
            byte sum = 0;
            for (uint i = 0; i < length; i++)
            {
                sum = (byte)(sum + ptr[i]);
            }
            return sum == 0;
        }

        /// <summary>Returns the discovered hardware APIC ID for logical processor <paramref name="cpuId"/>.</summary>
        /// <param name="cpuId">Zero-based logical Basalt CPU index.</param>
        /// <returns>The hardware Local APIC identifier.</returns>
        internal static uint GetApicId(uint cpuId)
        {
            if (cpuId >= DiscoveredCpuCount)
            {
                return 0u;
            }
            fixed (CpuApicIdStorage* storage = &CpuApicIds)
            {
                return storage->Ids[cpuId];
            }
        }

        /// <summary>Replaces the BSP APIC ID in slot 0 and compacts out any duplicate slot if hardware x2APIC ID differs from initial CPUID.</summary>
        /// <param name="actualBspApicId">Authoritative hardware Local APIC ID read from the BSP.</param>
        internal static void SyncBspApicId(uint actualBspApicId)
        {
            BspApicId = actualBspApicId;
            if (DiscoveredCpuCount == 0)
            {
                return;
            }
            fixed (CpuApicIdStorage* storage = &CpuApicIds)
            {
                if (storage->Ids[0] == actualBspApicId)
                {
                    return;
                }
                for (uint i = 1; i < DiscoveredCpuCount; i++)
                {
                    if (storage->Ids[i] == actualBspApicId)
                    {
                        for (uint j = i; j + 1 < DiscoveredCpuCount; j++)
                        {
                            storage->Ids[j] = storage->Ids[j + 1];
                        }
                        DiscoveredCpuCount--;
                        storage->Ids[DiscoveredCpuCount] = 0;
                        storage->Ids[0] = actualBspApicId;
                        if (TotalEnabledCpuCount > DiscoveredCpuCount)
                        {
                            TotalEnabledCpuCount--;
                        }
                        return;
                    }
                }
                storage->Ids[0] = actualBspApicId;
            }
        }

        /// <summary>Resolves the ACPI root table (64-bit XSDT preferred, 32-bit RSDT fallback) from <paramref name="rsdpPhys"/>.</summary>
        /// <param name="rsdpPhys">Physical address of the ACPI RSDP.</param>
        /// <param name="entriesPtr">Receives pointer to the entry pointer array following the 36-byte SDT header.</param>
        /// <param name="entryCount">Receives number of table pointers in the root SDT.</param>
        /// <param name="is64Bit">True when <paramref name="entriesPtr"/> contains 64-bit XSDT pointers, or false for 32-bit RSDT pointers.</param>
        /// <returns>True when RSDP and root SDT signatures and checksums are valid.</returns>
        internal static bool TryResolveRootSdt(ulong rsdpPhys, out byte* entriesPtr, out uint entryCount, out bool is64Bit)
        {
            entriesPtr = null;
            entryCount = 0u;
            is64Bit = false;
            if (rsdpPhys == 0UL)
            {
                return false;
            }

            AcpiRsdp20* rsdp = (AcpiRsdp20*)KernelPlatform.PhysToVirt(rsdpPhys);
            if (rsdp->Signature != RsdpSignature || !VerifyChecksum((byte*)rsdp, 20u))
            {
                return false;
            }

            if (rsdp->Revision >= 2 && rsdp->Length >= 36u && rsdp->XsdtAddress != 0UL && VerifyChecksum((byte*)rsdp, rsdp->Length))
            {
                AcpiSdtHeader* xsdt = (AcpiSdtHeader*)KernelPlatform.PhysToVirt(rsdp->XsdtAddress);
                if (xsdt->Signature == XsdtSignature && xsdt->Length >= 36u && VerifyChecksum((byte*)xsdt, xsdt->Length))
                {
                    entriesPtr = (byte*)xsdt + 36;
                    entryCount = (xsdt->Length - 36u) >> 3;
                    is64Bit = true;
                    return true;
                }
            }

            if (rsdp->RsdtAddress != 0u)
            {
                AcpiSdtHeader* rsdt = (AcpiSdtHeader*)KernelPlatform.PhysToVirt(rsdp->RsdtAddress);
                if (rsdt->Signature == RsdtSignature && rsdt->Length >= 36u && VerifyChecksum((byte*)rsdt, rsdt->Length))
                {
                    entriesPtr = (byte*)rsdt + 36;
                    entryCount = (rsdt->Length - 36u) >> 2;
                    is64Bit = false;
                    return true;
                }
            }

            return false;
        }

        /// <summary>Parses ACPI RSDP, XSDT or RSDT, MADT, and FADT tables from physical RAM via <see cref="KernelPlatform.PhysToVirt"/>.</summary>
        /// <param name="rsdpPhys">Physical address of the verified ACPI RSDP.</param>
        /// <param name="bspApicId">Bootstrap Processor hardware Local APIC ID.</param>
        /// <returns>True when a valid MADT with at least one enabled processor was parsed.</returns>
        internal static bool ParseFromRsdp(ulong rsdpPhys, uint bspApicId)
        {
            LocalApicPhysAddr = 0;
            DiscoveredCpuCount = 0;
            TotalEnabledCpuCount = 0;
            BspApicId = bspApicId;
            PmTimerPort = 0;
            PmTimerIs32Bit = false;
            HwReducedAcpi = false;
            ResetRegSupported = false;
            ResetRegSpace = 0;
            ResetValue = 0;
            ResetRegAddr = 0;
            HasX2ApicEntries = false;

            fixed (CpuApicIdStorage* storage = &CpuApicIds)
            {
                for (int i = 0; i < MaxCpus; i++)
                {
                    storage->Ids[i] = 0;
                }
            }

            if (!TryResolveRootSdt(rsdpPhys, out byte* entriesPtr, out uint entryCount, out bool is64Bit))
            {
                return false;
            }

            bool foundMadt = false;
            for (uint i = 0; i < entryCount; i++)
            {
                ulong tablePhys = is64Bit ? ((ulong*)entriesPtr)[i] : (ulong)((uint*)entriesPtr)[i];
                if (tablePhys == 0)
                {
                    continue;
                }
                AcpiSdtHeader* header = (AcpiSdtHeader*)KernelPlatform.PhysToVirt(tablePhys);
                if (header->Length < 36u)
                {
                    continue;
                }
                if (header->Signature == MadtSignature && !foundMadt)
                {
                    if (ParseMadtTable((byte*)header, header->Length, bspApicId))
                    {
                        foundMadt = true;
                    }
                }
                else if (header->Signature == FadtSignature && PmTimerPort == 0)
                {
                    ParseFadtPmTimer((byte*)header, header->Length);
                }
            }

            return foundMadt && DiscoveredCpuCount >= 1u;
        }

        /// <summary>Parses a validated MADT table body to extract the Local APIC base and enabled processor APIC IDs.</summary>
        /// <param name="madt">Virtual pointer to the MADT header.</param>
        /// <param name="length">Total byte length of the MADT table.</param>
        /// <param name="bspApicId">Bootstrap Processor Local APIC ID placed at index 0.</param>
        /// <returns>True when the MADT checksum and structure are valid.</returns>
        private static bool ParseMadtTable(byte* madt, uint length, uint bspApicId)
        {
            if (length < 44u || !VerifyChecksum(madt, length))
            {
                return false;
            }

            LocalApicPhysAddr = *(uint*)(madt + 36);
            AddUniqueApicId(bspApicId);

            uint offset = 44u;
            while (offset + 2u <= length)
            {
                byte entryType = madt[offset];
                byte entryLen = madt[offset + 1u];
                if (entryLen < 2 || offset + entryLen > length)
                {
                    break;
                }

                if (entryType == 0 && entryLen >= 8)
                {
                    uint flags = *(uint*)(madt + offset + 4u);
                    uint apicId = madt[offset + 3u];
                    if ((flags & 1u) != 0 && apicId != 0xFFu)
                    {
                        AddUniqueApicId(apicId);
                    }
                }
                else if (entryType == 5 && entryLen >= 12)
                {
                    ulong overrideAddr = *(ulong*)(madt + offset + 4u);
                    if (overrideAddr != 0)
                    {
                        LocalApicPhysAddr = overrideAddr;
                    }
                }
                else if (entryType == 9 && entryLen >= 16)
                {
                    uint flags = *(uint*)(madt + offset + 8u);
                    uint x2ApicId = *(uint*)(madt + offset + 4u);
                    if ((flags & 1u) != 0 && x2ApicId != 0xFFFF_FFFFu)
                    {
                        HasX2ApicEntries = true;
                        AddUniqueApicId(x2ApicId);
                    }
                }

                offset += entryLen;
            }

            return LocalApicPhysAddr != 0 && DiscoveredCpuCount >= 1u;
        }

        /// <summary>Extracts the ACPI 2.0+ PM Timer I/O port and width flag from a validated FADT table.</summary>
        /// <param name="fadt">Virtual pointer to the FADT header.</param>
        /// <param name="length">Total byte length of the FADT table.</param>
        private static void ParseFadtPmTimer(byte* fadt, uint length)
        {
            if (length < 116u || !VerifyChecksum(fadt, length))
            {
                return;
            }

            uint flags = *(uint*)(fadt + 112u);
            PmTimerIs32Bit = (flags & (1u << 8)) != 0;
            HwReducedAcpi = (flags & (1u << 20)) != 0;
            ResetRegSupported = (flags & (1u << 10)) != 0;

            if (ResetRegSupported && length >= 129u)
            {
                byte rSpace = fadt[116u];
                ulong rAddr = *(ulong*)(fadt + 120u);
                byte rVal = fadt[128u];
                if ((rSpace == 0 || rSpace == 1) && rAddr != 0UL)
                {
                    ResetRegSpace = rSpace;
                    ResetRegAddr = rAddr;
                    ResetValue = rVal;
                }
                else
                {
                    ResetRegSupported = false;
                }
            }
            else
            {
                ResetRegSupported = false;
            }

            if (HwReducedAcpi)
            {
                return;
            }

            if (length >= 220u)
            {
                byte addrSpace = fadt[208u];
                ulong gasAddr = *(ulong*)(fadt + 212u);
                if (addrSpace == 1 && gasAddr != 0 && gasAddr <= 0xFFFFUL)
                {
                    PmTimerPort = (ushort)gasAddr;
                    return;
                }
            }

            uint legacyPort = *(uint*)(fadt + 76u);
            if (legacyPort != 0 && legacyPort <= 0xFFFFu)
            {
                PmTimerPort = (ushort)legacyPort;
            }
        }

        /// <summary>Appends <paramref name="apicId"/> to <see cref="CpuApicIds"/> if not already recorded and capacity remains.</summary>
        /// <param name="apicId">Enabled hardware Local APIC identifier.</param>
        private static void AddUniqueApicId(uint apicId)
        {
            fixed (CpuApicIdStorage* storage = &CpuApicIds)
            {
                for (uint i = 0; i < DiscoveredCpuCount; i++)
                {
                    if (storage->Ids[i] == apicId)
                    {
                        return;
                    }
                }
                if (DiscoveredCpuCount < MaxCpus)
                {
                    storage->Ids[DiscoveredCpuCount++] = apicId;
                }
                TotalEnabledCpuCount++;
            }
        }
    }
}
