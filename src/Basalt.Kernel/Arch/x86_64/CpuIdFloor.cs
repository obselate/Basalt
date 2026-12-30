using Basalt.Kernel.Uefi;

namespace Basalt.Kernel.Arch.X86_64
{
    /// <summary>Verifies the universal x86-64-v1 hardware baseline, detects optional security and vector extensions, and locates the ACPI RSDP.</summary>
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

        /// <summary>Indicates whether the processor advertises XSAVE/XRSTOR support in CPUID leaf 0x01 ECX[26].</summary>
        internal static bool HasXsave;

        /// <summary>Indicates whether the processor advertises XSAVEOPT support in CPUID leaf 0x0D subleaf 1.</summary>
        internal static bool HasXsaveOpt;

        /// <summary>Indicates whether the processor advertises AVX support in CPUID leaf 0x01 ECX[28].</summary>
        internal static bool HasAvx;

        /// <summary>Indicates whether the processor advertises FSGSBASE instructions in CPUID leaf 0x07 subleaf 0 EBX[0].</summary>
        internal static bool HasFsgsbase;

        /// <summary>Indicates whether the processor advertises Supervisor Mode Execution Prevention (SMEP).</summary>
        internal static bool HasSmep;

        /// <summary>Indicates whether the processor advertises Supervisor Mode Access Prevention (SMAP).</summary>
        internal static bool HasSmap;

        /// <summary>Indicates whether the processor advertises User-Mode Instruction Prevention (UMIP).</summary>
        internal static bool HasUmip;

        /// <summary>Indicates whether the processor advertises CLFLUSHOPT in CPUID leaf 0x07 subleaf 0 EBX[23].</summary>
        internal static bool HasClflushOpt;

        /// <summary>Indicates whether CPUID leaf 0x06 EAX[7] advertises bare-metal Hardware P-States (HWP).</summary>
        internal static bool HasHwp;

        /// <summary>Indicates whether CPUID leaf 0x06 EAX[10] advertises HWP Energy-Performance Preference (EPP).</summary>
        internal static bool HasHwpEpp;

        /// <summary>Indicates whether CPUID leaf 0x01 ECX[30] advertises the hardware RDRAND instruction.</summary>
        internal static bool HasRdRand;

        /// <summary>Indicates whether CPUID leaf 0x07 subleaf 0 EBX[18] advertises the hardware RDSEED instruction.</summary>
        internal static bool HasRdSeed;

        /// <summary>Indicates whether CPUID leaf 0x01 ECX[25] advertises hardware AES-NI instructions.</summary>
        internal static bool HasAesNi;

        /// <summary>Indicates whether CPUID leaf 0x01 ECX[1] advertises hardware PCLMULQDQ carry-less multiplication.</summary>
        internal static bool HasPclmul;

        /// <summary>Indicates whether CPUID leaf 0x07 subleaf 0 EBX[5] advertises AVX2 vector instructions (with OS XSAVE AVX enabled).</summary>
        internal static bool HasAvx2;

        /// <summary>Indicates whether CPUID leaf 0x07 subleaf 0 EBX[8] advertises BMI2 instructions.</summary>
        internal static bool HasBmi2;

        /// <summary>Indicates whether CPUID leaf 0x07 subleaf 0 EBX[19] advertises ADX multi-precision instructions.</summary>
        internal static bool HasAdx;

        /// <summary>Indicates whether CPUID leaf 0x07 subleaf 0 EBX[29] advertises SHA-NI hardware hashing instructions.</summary>
        internal static bool HasShaNi;

        /// <summary>Indicates whether CPUID leaf 0x01 ECX[31] reports execution inside a hypervisor (for example QEMU/KVM).</summary>
        internal static bool IsHypervisorPresent;

        /// <summary>Indicates whether CPUID leaf 0x00 reports an AMD or Hygon processor architecturally immune to Meltdown.</summary>
        internal static bool IsAmdOrHygon;

        /// <summary>Indicates whether CPUID leaf 0x07 subleaf 0 EDX[29] advertises the IA32_ARCH_CAPABILITIES MSR (0x10A).</summary>
        internal static bool HasArchCapabilities;

        /// <summary>Indicates whether IA32_ARCH_CAPABILITIES bit 0 (RDCL_NO) reports hardware immunity to Rogue Data Cache Load (Meltdown).</summary>
        internal static bool HasRdclNo;

        /// <summary>Indicates whether conditional Kernel Page Table Isolation (KPTI) is required for this processor.</summary>
        internal static bool NeedsKpti;

        /// <summary>Indicates whether IA32_SPEC_CTRL.IBRS is supported via CPUID.</summary>
        internal static bool HasSpecCtrlIbrs;

        /// <summary>Indicates whether hardware-enhanced always-on IBRS or AMD AutoIBRS is supported.</summary>
        internal static bool HasEnhancedIbrs;

        /// <summary>Indicates whether AMD AutoIBRS (EFER bit 21) is supported.</summary>
        internal static bool HasAutoIbrs;

        /// <summary>Indicates whether IA32_PRED_CMD.IBPB is supported via CPUID.</summary>
        internal static bool HasIbpb;

        /// <summary>Indicates whether Ring-3 returns must execute VERW to clear microarchitectural buffers (MDS, TAA, or RFDS).</summary>
        internal static bool NeedsVerw;

        /// <summary>Model-Specific Register address for IA32_SPEC_CTRL.</summary>
        internal const uint MsrSpecCtrl = 0x0000_0048u;

        /// <summary>Model-Specific Register address for IA32_PRED_CMD.</summary>
        internal const uint MsrPredCmd = 0x0000_0049u;

        /// <summary>Model-Specific Register address for IA32_ARCH_CAPABILITIES.</summary>
        private const uint MsrArchCapabilities = 0x10Au;

        /// <summary>Model-Specific Register address for IA32_EFER.</summary>
        private const uint MsrEfer = 0xC000_0080u;

        /// <summary>IA32_EFER bit enabling AMD Automatic IBRS across privilege transitions.</summary>
        private const ulong EferAutoIbrs = 1UL << 21;

        /// <summary>Enabled extended thread state buffer size in bytes (512 for baseline FXSAVE64 or CPUID leaf 0x0D EBX for XSAVE).</summary>
        internal static uint XsaveAreaSize;

        /// <summary>Active XCR0 feature bitmask programmed via XSETBV, or 0 when running on baseline FXSAVE64.</summary>
        internal static ulong Xcr0Mask;

        /// <summary>Physical address of the verified ACPI RSDP structure.</summary>
        internal static ulong RsdpPhysicalAddress;

        /// <summary>Probes CPUID leaves to enforce the universal x86-64-v1 floor and record optional hardware extensions.</summary>
        /// <returns>True when all mandatory x86-64-v1 baseline features are present.</returns>
        internal static bool VerifyCpuIdFloor()
        {
            uint* regs = stackalloc uint[4];

            CpuNative.CpuId(0x00000000, 0, regs);
            uint maxBasicLeaf = regs[0];
            uint vendorB = regs[1];
            uint vendorC = regs[2];
            uint vendorD = regs[3];
            bool isAmd = vendorB == 0x68747541u && vendorD == 0x69746E65u && vendorC == 0x444D4163u;
            bool isHygon = vendorB == 0x6F677948u && vendorD == 0x6E65476Eu && vendorC == 0x656E6975u;
            IsAmdOrHygon = isAmd || isHygon;
            if (maxBasicLeaf < 0x01)
            {
                Telemetry.Begin("early_boot", "cpuid_floor", "fail");
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] CPUID max leaf < 0x01");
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

            bool hasTsc = (leaf1Edx & (1u << 4)) != 0;
            bool hasMsr = (leaf1Edx & (1u << 5)) != 0;
            bool hasPae = (leaf1Edx & (1u << 6)) != 0;
            bool hasApic = (leaf1Edx & (1u << 9)) != 0;
            bool hasFxsr = (leaf1Edx & (1u << 24)) != 0;
            bool hasSse = (leaf1Edx & (1u << 25)) != 0;
            bool hasSse2 = (leaf1Edx & (1u << 26)) != 0;

            HasPcid = (leaf1Ecx & (1u << 17)) != 0;
            HasX2Apic = (leaf1Ecx & (1u << 21)) != 0;
            HasTscDeadline = (leaf1Ecx & (1u << 24)) != 0;
            HasAesNi = (leaf1Ecx & (1u << 25)) != 0;
            HasPclmul = (leaf1Ecx & (1u << 1)) != 0;
            HasXsave = maxBasicLeaf >= 0x0Du && (leaf1Ecx & (1u << 26)) != 0;
            HasAvx = HasXsave && (leaf1Ecx & (1u << 28)) != 0;
            HasRdRand = (leaf1Ecx & (1u << 30)) != 0;
            IsHypervisorPresent = (leaf1Ecx & (1u << 31)) != 0;

            HasHwp = false;
            HasHwpEpp = false;
            if (maxBasicLeaf >= 0x06u)
            {
                CpuNative.CpuId(0x00000006, 0, regs);
                HasHwp = (regs[0] & (1u << 7)) != 0;
                HasHwpEpp = HasHwp && (regs[0] & (1u << 10)) != 0;
            }

            HasFsgsbase = false;
            HasSmep = false;
            HasSmap = false;
            HasInvpcid = false;
            HasClflushOpt = false;
            HasUmip = false;
            HasRdSeed = false;
            HasAvx2 = false;
            HasBmi2 = false;
            HasAdx = false;
            HasShaNi = false;
            HasArchCapabilities = false;
            HasRdclNo = false;
            bool hasRtm = false;
            bool mdClear = false;
            bool intelIbrsIbpb = false;
            bool archIbrsAll = false;
            bool hasMdsNo = false;
            bool hasTaaNo = false;
            bool hasRfdsNo = false;
            bool hasRfdsClear = false;
            if (maxBasicLeaf >= 0x07u)
            {
                CpuNative.CpuId(0x00000007, 0, regs);
                uint leaf7Ebx = regs[1];
                uint leaf7Ecx = regs[2];
                uint leaf7Edx = regs[3];

                HasFsgsbase = (leaf7Ebx & (1u << 0)) != 0;
                HasAvx2 = HasAvx && (leaf7Ebx & (1u << 5)) != 0;
                HasSmep = (leaf7Ebx & (1u << 7)) != 0;
                HasBmi2 = (leaf7Ebx & (1u << 8)) != 0;
                HasInvpcid = (leaf7Ebx & (1u << 10)) != 0;
                hasRtm = (leaf7Ebx & (1u << 11)) != 0;
                HasRdSeed = (leaf7Ebx & (1u << 18)) != 0;
                HasAdx = (leaf7Ebx & (1u << 19)) != 0;
                HasSmap = (leaf7Ebx & (1u << 20)) != 0;
                HasClflushOpt = (leaf7Ebx & (1u << 23)) != 0;
                HasShaNi = (leaf7Ebx & (1u << 29)) != 0;
                HasUmip = (leaf7Ecx & (1u << 2)) != 0;
                mdClear = (leaf7Edx & (1u << 10)) != 0;
                intelIbrsIbpb = (leaf7Edx & (1u << 26)) != 0;
                HasArchCapabilities = (leaf7Edx & (1u << 29)) != 0;
            }
            if (HasArchCapabilities)
            {
                ulong archCaps = CpuNative.ReadMsr(MsrArchCapabilities);
                HasRdclNo = (archCaps & 1UL) != 0UL;
                archIbrsAll = (archCaps & (1UL << 1)) != 0UL;
                hasMdsNo = (archCaps & (1UL << 5)) != 0UL;
                hasTaaNo = (archCaps & (1UL << 8)) != 0UL;
                hasRfdsNo = (archCaps & (1UL << 27)) != 0UL;
                hasRfdsClear = (archCaps & (1UL << 28)) != 0UL;
            }
            bool amdIbpb = false;
            bool amdIbrs = false;
            bool amdIbrsAlwaysOn = false;
            if (maxExtLeaf >= 0x80000008u)
            {
                CpuNative.CpuId(0x80000008u, 0, regs);
                uint ext8Ebx = regs[1];
                amdIbpb = (ext8Ebx & (1u << 12)) != 0;
                amdIbrs = (ext8Ebx & (1u << 14)) != 0;
                amdIbrsAlwaysOn = (ext8Ebx & (1u << 16)) != 0;
            }
            bool amdAutoIbrs = false;
            if (maxExtLeaf >= 0x80000021u)
            {
                CpuNative.CpuId(0x80000021u, 0, regs);
                amdAutoIbrs = (regs[0] & (1u << 8)) != 0;
            }
            NeedsKpti = !IsAmdOrHygon && !HasRdclNo;
            HasSpecCtrlIbrs = intelIbrsIbpb || amdIbrs;
            bool specCtrlEnhanced = (intelIbrsIbpb && archIbrsAll) || (amdIbrs && amdIbrsAlwaysOn);
            HasAutoIbrs = amdAutoIbrs;
            HasEnhancedIbrs = specCtrlEnhanced || HasAutoIbrs;
            HasIbpb = intelIbrsIbpb || amdIbpb;
            _ = mdClear;
            NeedsVerw = !IsAmdOrHygon && (!hasMdsNo || (hasRtm && !hasTaaNo) || (hasRfdsClear && !hasRfdsNo));

            CpuNative.CpuId(0x80000001, 0, regs);
            uint ext1Edx = regs[3];

            bool hasNx = (ext1Edx & (1u << 20)) != 0;
            bool hasLm = (ext1Edx & (1u << 29)) != 0;

            if (!hasTsc || !hasMsr || !hasPae || !hasApic || !hasFxsr || !hasSse || !hasSse2 || !hasNx || !hasLm)
            {
                Telemetry.Begin("early_boot", "cpuid_floor", "fail");
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] Mandatory x86-64-v1 CPUID floor unmet");
                return false;
            }

            Telemetry.Begin("early_boot", "cpuid_floor", "pass");
            Telemetry.FieldDec("pcid", HasPcid ? 1UL : 0UL);
            Telemetry.FieldDec("invpcid", HasInvpcid ? 1UL : 0UL);
            Telemetry.FieldDec("x2apic", HasX2Apic ? 1UL : 0UL);
            Telemetry.FieldDec("tscdl", HasTscDeadline ? 1UL : 0UL);
            Telemetry.FieldDec("xsave", HasXsave ? 1UL : 0UL);
            Telemetry.FieldDec("fsgsbase", HasFsgsbase ? 1UL : 0UL);
            Telemetry.FieldDec("smep", HasSmep ? 1UL : 0UL);
            Telemetry.FieldDec("smap", HasSmap ? 1UL : 0UL);
            Telemetry.FieldDec("rdcl_no", HasRdclNo ? 1UL : 0UL);
            Telemetry.FieldDec("kpti", NeedsKpti ? 1UL : 0UL);
            Telemetry.FieldDec("ibrs", HasSpecCtrlIbrs ? 1UL : 0UL);
            Telemetry.FieldDec("eibrs", HasEnhancedIbrs ? 1UL : 0UL);
            Telemetry.FieldDec("ibpb", HasIbpb ? 1UL : 0UL);
            Telemetry.FieldDec("verw", NeedsVerw ? 1UL : 0UL);
            Telemetry.End();

            ContextTagCache.ConfigureHardwareMaxTag(ContextTagCache.MaxX64KptiPcidTag);

            SerialCom1.Write("[BASALT] CPUID floor verified (x86-64-v1 xsave=");
            SerialCom1.WriteDec(HasXsave ? 1UL : 0UL);
            SerialCom1.Write(" fsgsbase=");
            SerialCom1.WriteDec(HasFsgsbase ? 1UL : 0UL);
            SerialCom1.Write(" pcid=");
            SerialCom1.WriteDec(HasPcid ? 1UL : 0UL);
            SerialCom1.Write(" x2apic=");
            SerialCom1.WriteDec(HasX2Apic ? 1UL : 0UL);
            SerialCom1.Write(" tscdl=");
            SerialCom1.WriteDec(HasTscDeadline ? 1UL : 0UL);
            SerialCom1.WriteLine(")");
            return true;
        }

        /// <summary>Builds the architecture-safe CR4 feature mask combining baseline PGE/SSE/FXSR with detected optional extensions.</summary>
        /// <returns>CR4 bitmask safe to apply identically on the BSP and every Application Processor.</returns>
        internal static ulong BuildEnabledCr4FeatureMask()
        {
            ulong mask = (1UL << 7) | (1UL << 9) | (1UL << 10);
            if (HasUmip)
            {
                mask |= 1UL << 11;
            }
            if (HasFsgsbase)
            {
                mask |= 1UL << 16;
            }
            if (HasPcid)
            {
                mask |= 1UL << 17;
            }
            if (HasXsave)
            {
                mask |= 1UL << 18;
            }
            if (HasSmep)
            {
                mask |= 1UL << 20;
            }
            if (HasSmap)
            {
                mask |= 1UL << 21;
            }
            return mask;
        }

        /// <summary>Probes CPUID leaf 0x0D and programs XCR0 via XSETBV when XSAVE is supported, or configures 512-byte FXSAVE64 fallback.</summary>
        /// <returns>True when extended state saving is ready on the BSP.</returns>
        internal static bool InitializeXsave()
        {
            if (!HasXsave)
            {
                Xcr0Mask = 0UL;
                XsaveAreaSize = 512u;
                HasXsaveOpt = false;
                return true;
            }

            uint* regs = stackalloc uint[4];
            CpuNative.CpuId(0x0D, 0, regs);
            ulong supported = ((ulong)regs[3] << 32) | regs[0];
            ulong desired = supported & (HasAvx ? 0x07UL : 0x03UL);
            if ((desired & 0x03UL) != 0x03UL)
            {
                HasXsave = false;
                Xcr0Mask = 0UL;
                XsaveAreaSize = 512u;
                HasXsaveOpt = false;
                return true;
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

        /// <summary>Enables AMD AutoIBRS or hardware-enhanced always-on IBRS on the executing logical processor without latching legacy slow IBRS.</summary>
        internal static void ConfigureCurrentCoreSpeculationControls()
        {
            if (HasAutoIbrs)
            {
                ulong efer = CpuNative.ReadMsr(MsrEfer);
                CpuNative.WriteMsr(MsrEfer, efer | EferAutoIbrs);
            }
            else if (HasEnhancedIbrs)
            {
                CpuNative.WriteMsr(MsrSpecCtrl, 1UL);
            }
        }

        /// <summary>Locates and validates the ACPI 2.0+ RSDP pointer inside the UEFI configuration table array.</summary>
        /// <param name="systemTable">Pointer to the UEFI system table.</param>
        /// <returns>True when a valid ACPI 2.0+ or ACPI 1.0 RSDP is found.</returns>
        internal static bool VerifyAcpiRsdp(EfiSystemTable* systemTable)
        {
            EfiGuid acpi20 = EfiGuids.Acpi20Table;
            EfiGuid acpi10 = EfiGuids.Acpi10Table;
            nuint count = systemTable->NumberOfTableEntries;
            EfiConfigurationTable* tables = systemTable->ConfigurationTable;

            for (nuint i = 0; i < count; i++)
            {
                if (tables[i].VendorGuid.EqualsGuid(in acpi20))
                {
                    AcpiRsdp20* rsdp = (AcpiRsdp20*)tables[i].VendorTable;
                    if (rsdp != null &&
                        rsdp->Signature == AcpiMadt.RsdpSignature &&
                        rsdp->Revision >= 2 &&
                        rsdp->Length >= 36u &&
                        rsdp->Length <= Basalt.Kernel.Platform.AcpiSdt.MaxRsdpLength &&
                        rsdp->XsdtAddress != 0UL &&
                        AcpiMadt.VerifyChecksum((byte*)rsdp, 20u) &&
                        AcpiMadt.VerifyChecksum((byte*)rsdp, rsdp->Length))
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

            for (nuint i = 0; i < count; i++)
            {
                if (tables[i].VendorGuid.EqualsGuid(in acpi10))
                {
                    AcpiRsdp20* rsdp = (AcpiRsdp20*)tables[i].VendorTable;
                    if (rsdp != null &&
                        rsdp->Signature == AcpiMadt.RsdpSignature &&
                        rsdp->RsdtAddress != 0u &&
                        AcpiMadt.VerifyChecksum((byte*)rsdp, 20u))
                    {
                        RsdpPhysicalAddress = (ulong)rsdp;
                        Telemetry.Begin("early_boot", "acpi_rsdp", "pass");
                        Telemetry.FieldHex("rsdp", RsdpPhysicalAddress);
                        Telemetry.End();

                        SerialCom1.Write("[BASALT] ACPI 1.0 RSDP verified at ");
                        SerialCom1.WriteHex(RsdpPhysicalAddress);
                        SerialCom1.WriteLine("");
                        return true;
                    }
                }
            }

            Telemetry.Begin("early_boot", "acpi_rsdp", "fail");
            Telemetry.End();
            SerialCom1.WriteLine("[FAIL] ACPI RSDP missing");
            return false;
        }
    }
}
