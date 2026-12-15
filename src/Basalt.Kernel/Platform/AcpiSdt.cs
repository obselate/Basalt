using System.Runtime.InteropServices;
using Basalt.Kernel.Uefi;

namespace Basalt.Kernel.Platform
{
    /// <summary>Represents the standard 36-byte ACPI System Description Table header.</summary>
    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    internal unsafe struct AcpiSdtHeader
    {
        /// <summary>4-byte ASCII table signature (such as XSDT, APIC, FACP, MCFG, DMAR, IVRS, or IORT).</summary>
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

    /// <summary>Provides architecture-neutral ACPI RSDP, XSDT, RSDT, and table checksum helpers.</summary>
    internal static unsafe class AcpiSdt
    {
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

        /// <summary>ACPI SPCR 4-byte signature ("SPCR").</summary>
        internal const uint SpcrSignature = 0x52435053u;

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
    }
}
