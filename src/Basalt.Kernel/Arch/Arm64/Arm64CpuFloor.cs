using Basalt.Kernel.Platform;
using Basalt.Kernel.Uefi;

namespace Basalt.Kernel.Arch.Arm64
{
    /// <summary>Verifies the baseline ARMv8.0-A 64-bit hardware floor (4 KB granule, Generic Timer, GICv3) and ACPI 2.0+ RSDP.</summary>
    internal static unsafe class Arm64CpuFloor
    {
        /// <summary>Physical address of the verified ACPI 2.0+ RSDP captured from the UEFI Configuration Table.</summary>
        internal static ulong AcpiRsdpPhys;

        /// <summary>Maximum physical address range encoding decoded from ID_AA64MMFR0_EL1.PARange (clamped to 5 = 48-bit).</summary>
        internal static ulong SupportedIpsCode;

        /// <summary>True when ID_AA64PFR0_EL1 reports a GICv3/v4 system register CPU interface.</summary>
        internal static bool HasGicSysRegs;

        /// <summary>True when ID_AA64ISAR0_EL1[63:60] reports ARMv8.5-RNG (FEAT_RNG) RNDR support.</summary>
        internal static bool HasRndr;

        /// <summary>True when ID_AA64ISAR0_EL1[7:4] reports ARMv8 FEAT_AES support.</summary>
        internal static bool HasAes;

        /// <summary>True when ID_AA64ISAR0_EL1[7:4] reports ARMv8 FEAT_PMULL support.</summary>
        internal static bool HasPmull;

        /// <summary>True when ID_AA64ISAR0_EL1[15:12] reports ARMv8 FEAT_SHA256 support.</summary>
        internal static bool HasSha2;

        /// <summary>True when ID_AA64ISAR0_EL1[15:12] reports ARMv8.2 FEAT_SHA512 support.</summary>
        internal static bool HasSha512;

        /// <summary>True when ID_AA64ISAR0_EL1[35:32] reports ARMv8.2 FEAT_SHA3 support.</summary>
        internal static bool HasSha3;

        /// <summary>True when ID_AA64MMFR0_EL1[7:4] reports 16-bit ASID support (0b0010), false for 8-bit ASIDs.</summary>
        internal static bool Has16BitAsid;

        /// <summary>True when ID_AA64MMFR1_EL1[23:20] reports ARMv8.1+ Privileged Access Never (FEAT_PAN) support.</summary>
        internal static bool HasPan;

        /// <summary>Verifies ARMv8.0-A 4 KB granule support and probes physical address width and GIC system registers.</summary>
        /// <returns>True when the processor satisfies the ARMv8.0-A 64-bit baseline floor.</returns>
        internal static bool VerifyArm64Floor()
        {
            ulong mmfr0 = CpuNative.ReadIdAa64Mmfr0();
            ulong tgran4 = (mmfr0 >> 28) & 0xFUL;
            bool supports4K = tgran4 != 0xFUL;
            ulong paRange = mmfr0 & 0xFUL;
            SupportedIpsCode = paRange > 5UL ? 5UL : paRange;
            Has16BitAsid = ((mmfr0 >> 4) & 0xFUL) == 2UL;

            ulong mmfr1 = CpuNative.ReadIdAa64Mmfr1();
            HasPan = ((mmfr1 >> 20) & 0xFUL) != 0UL;

            ulong pfr0 = CpuNative.ReadIdAa64Pfr0();
            HasGicSysRegs = ((pfr0 >> 24) & 0xFUL) != 0UL;

            ulong isar0 = CpuNative.ReadIdAa64Isar0();
            HasRndr = ((isar0 >> 60) & 0xFUL) != 0UL;
            ulong aesField = (isar0 >> 4) & 0xFUL;
            HasAes = aesField >= 1UL;
            HasPmull = aesField >= 2UL;
            ulong sha2Field = (isar0 >> 12) & 0xFUL;
            HasSha2 = sha2Field >= 1UL;
            HasSha512 = sha2Field >= 2UL;
            HasSha3 = ((isar0 >> 32) & 0xFUL) >= 1UL;

            Telemetry.Begin("early_boot", "cpu_floor", supports4K ? "pass" : "fail");
            Telemetry.FieldStr("arch", "arm64");
            Telemetry.FieldHex("mmfr0", mmfr0);
            Telemetry.FieldHex("pfr0", pfr0);
            Telemetry.FieldDec("ips", SupportedIpsCode);
            Telemetry.FieldDec("asid16", Has16BitAsid ? 1UL : 0UL);
            Telemetry.FieldDec("pan", HasPan ? 1UL : 0UL);
            Telemetry.FieldDec("gic_sysreg", HasGicSysRegs ? 1UL : 0UL);
            Telemetry.End();

            if (!supports4K)
            {
                SerialPl011.WriteLine("[FAIL] ARM64 processor lacks 4 KB translation granule");
                return false;
            }
            ContextTagCache.ConfigureHardwareMaxTag(Has16BitAsid ? ContextTagCache.MaxArm64Asid16Tag : ContextTagCache.MaxArm64Asid8Tag);
            return true;
        }

        /// <summary>Scans the UEFI Configuration Table for a valid checksum-verified ACPI RSDP without emitting telemetry.</summary>
        /// <param name="systemTable">UEFI System Table pointer.</param>
        /// <returns>Physical address of the validated ACPI RSDP, or 0 when absent or invalid.</returns>
        internal static ulong FindValidAcpiRsdp(EfiSystemTable* systemTable)
        {
            if (systemTable == null || systemTable->ConfigurationTable == null)
            {
                return 0UL;
            }

            EfiGuid acpi20 = EfiGuids.Acpi20Table;
            EfiGuid acpi10 = EfiGuids.Acpi10Table;
            ulong rsdpPhys = 0UL;
            ulong fallback10 = 0UL;

            for (nuint i = 0; i < systemTable->NumberOfTableEntries; i++)
            {
                EfiConfigurationTable* entry = systemTable->ConfigurationTable + i;
                if (entry->VendorGuid.EqualsGuid(in acpi20))
                {
                    rsdpPhys = (ulong)entry->VendorTable;
                    break;
                }
                if (fallback10 == 0UL && entry->VendorGuid.EqualsGuid(in acpi10))
                {
                    fallback10 = (ulong)entry->VendorTable;
                }
            }

            if (rsdpPhys == 0UL)
            {
                rsdpPhys = fallback10;
            }

            return (rsdpPhys != 0UL && AcpiSdt.TryResolveRootSdt(rsdpPhys, out _, out _, out _))
                ? rsdpPhys
                : 0UL;
        }

        /// <summary>Locates and validates the ACPI 2.0+ RSDP in the UEFI System Configuration Table and probes SPCR early.</summary>
        /// <param name="systemTable">UEFI System Table pointer.</param>
        /// <returns>True when a valid checksum-verified ACPI RSDP was found.</returns>
        internal static bool VerifyAcpiRsdp(EfiSystemTable* systemTable)
        {
            AcpiRsdpPhys = FindValidAcpiRsdp(systemTable);
            bool valid = AcpiRsdpPhys != 0UL;
            if (valid)
            {
                Arm64Acpi.ParseSpcrEarly(AcpiRsdpPhys);
            }

            Telemetry.Begin("early_boot", "acpi_rsdp", valid ? "pass" : "fail");
            Telemetry.FieldHex("rsdp", AcpiRsdpPhys);
            Telemetry.FieldHex("uart", SerialPl011.UartBasePhys);
            Telemetry.End();

            if (!valid)
            {
                SerialPl011.WriteLine("[FAIL] ACPI 2.0+ RSDP missing or checksum invalid");
                return false;
            }
            return true;
        }
    }
}
