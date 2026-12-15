using Basalt.Kernel.Uefi;

namespace Basalt.Kernel.Arch.X86_64
{
    /// <summary>Verifies the mandatory 2020+ x86_64 CPUID hardware baseline, XSAVE geometry, and ACPI 2.0+ RSDP presence.</summary>
    internal static unsafe class CpuIdFloor
    {
        /// <summary>Indicates whether the processor advertises Process Context Identifiers (PCID).</summary>
        internal static bool HasPcid;

        /// <summary>Indicates whether the processor advertises the INVPCID instruction.</summary>
        internal static bool HasInvpcid;

        /// <summary>Indicates whether the processor advertises x2APIC support.</summary>
        internal static bool HasX2Apic;

        /// <summary>Indicates whether the processor advertises APIC TSC-deadline timer support.</summary>
        internal static bool HasTscDeadline;

        /// <summary>Indicates whether the processor advertises XSAVEOPT support in CPUID leaf 0x0D subleaf 1.</summary>
        internal static bool HasXsaveOpt;

        /// <summary>Indicates whether the processor advertises User-Mode Instruction Prevention (UMIP).</summary>
        internal static bool HasUmip;

        /// <summary>Indicates whether the processor advertises CLFLUSHOPT in CPUID leaf 0x07 subleaf 0 EBX[23].</summary>
        internal static bool HasClflushOpt;

        /// <summary>Indicates whether CPUID leaf 0x01 ECX[31] reports execution inside a hypervisor (for example QEMU/KVM).</summary>
        internal static bool IsHypervisorPresent;

        /// <summary>Enabled XSAVE state buffer size in bytes reported by CPUID leaf 0x0D subleaf 0 EBX.</summary>
        internal static uint XsaveAreaSize;

        /// <summary>Active XCR0 feature bitmask programmed via XSETBV.</summary>
        internal static ulong Xcr0Mask;

        /// <summary>Physical address of the verified ACPI 2.0+ RSDP structure.</summary>
        internal static ulong RsdpPhysicalAddress;

        /// <summary>Probes CPUID leaves 0x1, 0x7, and 0x80000001 to enforce the mandatory x86-64-v3 security and ISA floor.</summary>
        /// <returns>True if all mandatory ISA and hardening features are present.</returns>
        internal static bool VerifyCpuIdFloor()
        {
            uint* regs = stackalloc uint[4];

            CpuNative.CpuId(0x00000000, 0, regs);
            uint maxBasicLeaf = regs[0];
            if (maxBasicLeaf < 0x0D)
            {
                Telemetry.Begin("early_boot", "cpuid_floor", "fail");
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] CPUID max leaf < 0x0D");
                return false;
            }

            CpuNative.CpuId(0x80000000, 0, regs);
            uint maxExtLeaf = regs[0];
            if (maxExtLeaf < 0x80000001)
            {
                Telemetry.Begin("early_boot", "cpuid_floor", "fail");
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] CPUID max ext leaf < 0x80000001");
                return false;
            }

            CpuNative.CpuId(0x00000001, 0, regs);
            uint leaf1Ecx = regs[2];
            uint leaf1Edx = regs[3];

            bool hasApic = (leaf1Edx & (1u << 9)) != 0;
            bool hasFma = (leaf1Ecx & (1u << 12)) != 0;
            bool hasMovbe = (leaf1Ecx & (1u << 22)) != 0;
            bool hasPopcnt = (leaf1Ecx & (1u << 23)) != 0;
            bool hasXsave = (leaf1Ecx & (1u << 26)) != 0;
            bool hasAvx = (leaf1Ecx & (1u << 28)) != 0;
            HasPcid = (leaf1Ecx & (1u << 17)) != 0;
            HasX2Apic = (leaf1Ecx & (1u << 21)) != 0;
            HasTscDeadline = (leaf1Ecx & (1u << 24)) != 0;
            IsHypervisorPresent = (leaf1Ecx & (1u << 31)) != 0;

            CpuNative.CpuId(0x00000007, 0, regs);
            uint leaf7Ebx = regs[1];
            uint leaf7Ecx = regs[2];

            bool hasFsGsBase = (leaf7Ebx & (1u << 0)) != 0;
            bool hasBmi1 = (leaf7Ebx & (1u << 3)) != 0;
            bool hasAvx2 = (leaf7Ebx & (1u << 5)) != 0;
            bool hasSmep = (leaf7Ebx & (1u << 7)) != 0;
            bool hasBmi2 = (leaf7Ebx & (1u << 8)) != 0;
            HasInvpcid = (leaf7Ebx & (1u << 10)) != 0;
            bool hasSmap = (leaf7Ebx & (1u << 20)) != 0;
            HasClflushOpt = (leaf7Ebx & (1u << 23)) != 0;
            HasUmip = (leaf7Ecx & (1u << 2)) != 0;

            CpuNative.CpuId(0x80000001, 0, regs);
            uint ext1Ecx = regs[2];
            uint ext1Edx = regs[3];

            bool hasLzcnt = (ext1Ecx & (1u << 5)) != 0;
            bool hasNx = (ext1Edx & (1u << 20)) != 0;

            if (!hasApic || !hasFma || !hasMovbe || !hasPopcnt || !hasXsave || !hasAvx ||
                !hasFsGsBase || !hasBmi1 || !hasAvx2 || !hasSmep || !hasBmi2 || !hasSmap ||
                !hasLzcnt || !hasNx)
            {
                Telemetry.Begin("early_boot", "cpuid_floor", "fail");
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] Mandatory 2020+ x86_64 CPUID floor unmet");
                return false;
            }

            Telemetry.Begin("early_boot", "cpuid_floor", "pass");
            Telemetry.FieldDec("pcid", HasPcid ? 1UL : 0UL);
            Telemetry.FieldDec("invpcid", HasInvpcid ? 1UL : 0UL);
            Telemetry.FieldDec("x2apic", HasX2Apic ? 1UL : 0UL);
            Telemetry.FieldDec("tscdl", HasTscDeadline ? 1UL : 0UL);
            Telemetry.End();

            SerialCom1.Write("[BASALT] CPUID floor verified (pcid=");
            SerialCom1.WriteDec(HasPcid ? 1UL : 0UL);
            SerialCom1.Write(" x2apic=");
            SerialCom1.WriteDec(HasX2Apic ? 1UL : 0UL);
            SerialCom1.Write(" tscdl=");
            SerialCom1.WriteDec(HasTscDeadline ? 1UL : 0UL);
            SerialCom1.WriteLine(")");
            return true;
        }

        /// <summary>Probes CPUID leaf 0x0D and programs XCR0 via XSETBV for x87, SSE, and AVX extended thread state.</summary>
        /// <returns>True when XCR0 is programmed and the enabled XSAVE area fits inside a 4 KiB frame.</returns>
        internal static bool InitializeXsave()
        {
            uint* regs = stackalloc uint[4];
            CpuNative.CpuId(0x0D, 0, regs);
            ulong supported = ((ulong)regs[3] << 32) | regs[0];
            ulong desired = supported & 0x07UL;
            if ((desired & 0x03UL) != 0x03UL)
            {
                return false;
            }

            CpuNative.Xsetbv(0u, desired);
            Xcr0Mask = desired;

            CpuNative.CpuId(0x0D, 0, regs);
            uint enabledSize = regs[1];
            if (enabledSize < 512u || enabledSize > 4096u)
            {
                return false;
            }
            XsaveAreaSize = enabledSize;

            CpuNative.CpuId(0x0D, 1, regs);
            HasXsaveOpt = (regs[0] & 1u) != 0;
            return true;
        }

        /// <summary>Programs XCR0 on an Application Processor using the BSP-validated <see cref="Xcr0Mask"/>.</summary>
        internal static void EnableCurrentCoreXsave()
        {
            if (Xcr0Mask != 0)
            {
                CpuNative.Xsetbv(0u, Xcr0Mask);
            }
        }

        /// <summary>Locates and validates the ACPI 2.0+ RSDP pointer inside the UEFI configuration table array.</summary>
        /// <param name="systemTable">Pointer to the UEFI system table.</param>
        /// <returns>True when a valid Revision 2+ RSDP is found.</returns>
        internal static bool VerifyAcpiRsdp(EfiSystemTable* systemTable)
        {
            EfiGuid target = EfiGuids.Acpi20Table;
            nuint count = systemTable->NumberOfTableEntries;
            EfiConfigurationTable* tables = systemTable->ConfigurationTable;

            for (nuint i = 0; i < count; i++)
            {
                if (tables[i].VendorGuid.EqualsGuid(in target))
                {
                    AcpiRsdp20* rsdp = (AcpiRsdp20*)tables[i].VendorTable;
                    if (rsdp != null && rsdp->Signature == 0x2052545020445352UL && rsdp->Revision >= 2)
                    {
                        RsdpPhysicalAddress = (ulong)rsdp;
                        Telemetry.Begin("early_boot", "acpi_rsdp", "pass");
                        Telemetry.FieldHex("rsdp", RsdpPhysicalAddress);
                        Telemetry.End();

                        SerialCom1.Write("[BASALT] ACPI 2.0+ RSDP verified at ");
                        SerialCom1.WriteHex(RsdpPhysicalAddress);
                        SerialCom1.WriteLine("");
                        return true;
                    }
                }
            }

            Telemetry.Begin("early_boot", "acpi_rsdp", "fail");
            Telemetry.End();
            SerialCom1.WriteLine("[FAIL] ACPI 2.0+ RSDP missing");
            return false;
        }
    }
}
