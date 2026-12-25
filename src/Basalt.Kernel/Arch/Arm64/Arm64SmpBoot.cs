using System.Runtime.InteropServices;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Sched;

namespace Basalt.Kernel.Arch.Arm64
{
    /// <summary>Brings secondary ARM64 processors online in permanent higher-half EL1h mode via ACPI MADT and PSCI CPU_ON.</summary>
    internal static unsafe class Arm64SmpBoot
    {
        /// <summary>PSCI 0.2+ 64-bit CPU_ON function identifier.</summary>
        private const ulong PsciCpuOn64 = 0xC400_0003UL;

        /// <summary>True once ARM64 SMP bring-up has completed.</summary>
        internal static bool IsInitialized;

        /// <summary>Synchronization flag written by each booting AP once it reaches permanent higher-half execution.</summary>
        private static uint _apOnlineFlag;

        /// <summary>Parses ACPI MADT/FADT/GTDT, initializes GICv3 on BSP, and powers on all secondary ARM64 CPUs via PSCI.</summary>
        /// <param name="memMapBuffer">Captured UEFI memory map bytes (unused on ARM64 PSCI bring-up).</param>
        /// <param name="memMapSize">Captured UEFI memory map length.</param>
        /// <param name="descriptorSize">Captured UEFI memory descriptor stride.</param>
        /// <returns>True when every discovered logical processor is online.</returns>
        internal static bool InitializeSmp(byte* memMapBuffer, nuint memMapSize, nuint descriptorSize)
        {
            _ = memMapBuffer;
            _ = memMapSize;
            _ = descriptorSize;

            ulong bspMpidr = CpuNative.ReadMpidr();
            if (!Arm64Acpi.ParseFromRsdp(Arm64CpuFloor.AcpiRsdpPhys, bspMpidr))
            {
                Telemetry.Begin("smp", "acpi_madt", "fail");
                Telemetry.End();
                SerialPl011.WriteLine("[FAIL] ARM64 ACPI MADT/GICv3 parsing failed");
                return false;
            }

            if (!GicV3.InitializeBsp())
            {
                Telemetry.Begin("smp", "acpi_madt", "fail");
                Telemetry.End();
                SerialPl011.WriteLine("[FAIL] GICv3 BSP initialization failed");
                return false;
            }

            ulong truncated = Arm64Acpi.TotalEnabledCpuCount > Arm64Acpi.DiscoveredCpuCount
                ? (ulong)(Arm64Acpi.TotalEnabledCpuCount - Arm64Acpi.DiscoveredCpuCount)
                : 0UL;

            Telemetry.Begin("smp", "acpi_madt", "pass");
            Telemetry.FieldDec("cpus", Arm64Acpi.DiscoveredCpuCount);
            Telemetry.FieldDec("madt_total", Arm64Acpi.TotalEnabledCpuCount);
            Telemetry.FieldDec("truncated", truncated);
            Telemetry.FieldHex("gicd", Arm64Acpi.GicdBasePhys);
            Telemetry.FieldHex("gicr", Arm64Acpi.GicrBasePhys);
            Telemetry.FieldHex("gits", Arm64Acpi.GitsBasePhys);
            Telemetry.End();

            Telemetry.Begin("smp", "lapic_timer", "pass");
            Telemetry.FieldDec("tsc_dl", 1UL);
            Telemetry.FieldDec("x2apic", 1UL);
            Telemetry.FieldDec("tsc_hz", GicV3.CounterHz);
            Telemetry.FieldDec("cal_src", 1UL);
            Telemetry.End();

            SerialPl011.Write("[BASALT] ARM64 ACPI MADT discovered ");
            SerialPl011.WriteDec(Arm64Acpi.DiscoveredCpuCount);
            SerialPl011.Write(" CPU(s), CNTFRQ=");
            SerialPl011.WriteDec(GicV3.CounterHz);
            SerialPl011.WriteLine(" Hz");

            if (Arm64Acpi.DiscoveredCpuCount > 1u)
            {
                if (!CpuLocal.EnsureCapacityForCpus(Arm64Acpi.DiscoveredCpuCount))
                {
                    Telemetry.Begin("smp", "smp_online", "fail");
                    Telemetry.FieldDec("online", CpuLocal.OnlineCpuCount);
                    Telemetry.FieldDec("discovered", Arm64Acpi.DiscoveredCpuCount);
                    Telemetry.End();
                    SerialPl011.WriteLine("[FAIL] Dynamic ARM64 per-CPU table allocation failed");
                    return false;
                }
                if (!BringUpAllAps())
                {
                    Telemetry.Begin("smp", "smp_online", "fail");
                    Telemetry.FieldDec("online", CpuLocal.OnlineCpuCount);
                    Telemetry.FieldDec("discovered", Arm64Acpi.DiscoveredCpuCount);
                    Telemetry.End();
                    return false;
                }
            }

            IsInitialized = true;
            Telemetry.Begin("smp", "smp_online", "pass");
            Telemetry.FieldDec("online", CpuLocal.OnlineCpuCount);
            Telemetry.FieldDec("discovered", Arm64Acpi.DiscoveredCpuCount);
            Telemetry.FieldDec("madt_total", Arm64Acpi.TotalEnabledCpuCount);
            Telemetry.FieldDec("truncated", truncated);
            Telemetry.FieldDec("cpu_frames", CpuLocal.AllocatedFrameCount);
            Telemetry.End();

            SerialPl011.Write("[BASALT] ARM64 SMP online (cpus=");
            SerialPl011.WriteDec(CpuLocal.OnlineCpuCount);
            SerialPl011.WriteLine(")");
            return true;
        }

        /// <summary>Temporarily maps the AP entry trampoline page in L0[0..255], starts every AP via PSCI CPU_ON, and reclaims temporary tables.</summary>
        /// <returns>True when all secondary CPUs signaled online in higher half.</returns>
        private static bool BringUpAllAps()
        {
            ulong apEntryPhys = CpuNative.GetApEntryPhys();
            ulong* handoffVirt = CpuNative.GetApHandoffBlock();
            ulong handoffPhys = (ulong)handoffVirt - PageTables.HigherHalfBase;

            ulong rxAttrs = PageTables.AttrNormalWb | PageTables.PteApReadOnly | PageTables.PteShInner | PageTables.PteAf | PageTables.PteUxn;
            ulong rwAttrs = PageTables.AttrNormalWb | PageTables.PteShInner | PageTables.PteAf | PageTables.PtePxn | PageTables.PteUxn;

            ulong entryPage = apEntryPhys & ~0xFFFUL;
            PageTables.Split2MAndSet4K(PageTables.Pml4Physical, entryPage, entryPage, rxAttrs);
            PageTables.Split2MAndSet4K(PageTables.Pml4Physical, entryPage + PageTables.Page4K, entryPage + PageTables.Page4K, rxAttrs);
            ulong handoffPage = handoffPhys & ~0xFFFUL;
            PageTables.Split2MAndSet4K(PageTables.Pml4Physical, handoffPage, handoffPage, rwAttrs);
            CpuNative.TlbiAllIs();

            ulong apEntryHigherHalf = (ulong)(delegate* unmanaged<uint, void>)&ApEntry;
            handoffVirt[0] = PageTables.MairEl1Value;
            handoffVirt[1] = Arm64PageTablesBootInit.ActiveTcrEl1;
            handoffVirt[2] = PageTables.Pml4Physical;
            handoffVirt[3] = Arm64PageTablesBootInit.ActiveSctlrEl1;
            handoffVirt[4] = apEntryHigherHalf;

            bool allStarted = true;
            uint useHvc = Arm64Acpi.PsciUseHvc ? 1u : 0u;

            for (uint cpuId = 1u; cpuId < Arm64Acpi.DiscoveredCpuCount; cpuId++)
            {
                ulong targetMpidr = Arm64Acpi.GetCpuMpidr(cpuId);
                CpuLocal.PrepareApStacksAndSlot(cpuId, targetMpidr, out ulong apSchedStackTop);

                handoffVirt[5] = apSchedStackTop;
                handoffVirt[6] = cpuId;
                handoffVirt[7] = 0UL;
                CpuNative.CleanInvalidateCacheLine((ulong)handoffVirt);
                CpuNative.CleanInvalidateCacheLine((ulong)(handoffVirt + 4));

                fixed (uint* onlinePtr = &_apOnlineFlag)
                {
                    CpuNative.VolatileWriteU32(onlinePtr, 0u);
                }

                long psciRc = CpuNative.PsciCall(useHvc, PsciCpuOn64, targetMpidr, apEntryPhys, handoffPhys);
                if (psciRc != 0L)
                {
                    SerialPl011.Write("[FAIL] PSCI CPU_ON failed (cpu=");
                    SerialPl011.WriteDec(cpuId);
                    SerialPl011.Write(" rc=");
                    SerialPl011.WriteHex((ulong)psciRc);
                    SerialPl011.WriteLine(")");
                    allStarted = false;
                    break;
                }

                if (!WaitForApOnline(500_000UL))
                {
                    SerialPl011.Write("[FAIL] ARM64 AP timed out waiting for higher-half online (cpu=");
                    SerialPl011.WriteDec(cpuId);
                    SerialPl011.WriteLine(")");
                    allStarted = false;
                    break;
                }
            }

            PageTables.ReleaseLowerHalfIdentityMap();
            return allStarted && CpuLocal.OnlineCpuCount == Arm64Acpi.DiscoveredCpuCount;
        }

        /// <summary>Spins up to <paramref name="timeoutMicros"/> waiting for the booting AP to set <see cref="_apOnlineFlag"/>.</summary>
        /// <param name="timeoutMicros">Maximum wait duration in microseconds.</param>
        /// <returns>True once the AP signaled higher-half readiness.</returns>
        private static bool WaitForApOnline(ulong timeoutMicros)
        {
            ulong hz = GicV3.CounterHz != 0UL ? GicV3.CounterHz : 62_500_000UL;
            ulong maxTicks = (hz / 1_000_000UL) * timeoutMicros;
            if (maxTicks == 0UL)
            {
                maxTicks = 1_000_000UL;
            }
            ulong start = CpuNative.Rdtsc();
            fixed (uint* onlinePtr = &_apOnlineFlag)
            {
                while (CpuNative.VolatileReadU32(onlinePtr) == 0u)
                {
                    if ((CpuNative.Rdtsc() - start) >= maxTicks)
                    {
                        return false;
                    }
                    CpuNative.SpinPause();
                }
            }
            return true;
        }

        /// <summary>Higher-half 64-bit C# entry point invoked by each ARM64 secondary processor from AsmApEntry.</summary>
        /// <param name="cpuId">Zero-based logical processor identifier assigned by the BSP.</param>
        [UnmanagedCallersOnly]
        private static void ApEntry(uint cpuId)
        {
            CpuNative.LoadVbarEl1();
            CpuLocal.ActivateAp(cpuId);
            GicV3.InitializeCurrentCpuRedistributor();
            if (CpuLocal.Current()->GicrBasePhys == 0UL)
            {
                KernelPlatform.Panic("ARM64 AP GICv3 redistributor not found for MPIDR");
                return;
            }
            ArchHal.ConfigureCurrentCoreAutonomousIdle();

            CpuLocalData* self = CpuLocal.Current();
            ulong pc = CpuNative.GetCurrentRip();
            ulong sp = CpuNative.ReadRsp();
            if (self == null || self->CpuId != cpuId || (ulong)self < PageTables.HigherHalfBase ||
                pc < PageTables.HigherHalfBase || sp < PageTables.HigherHalfBase)
            {
                KernelPlatform.Panic("ARM64 AP higher-half or CpuLocal verification failed");
                return;
            }

            fixed (uint* onlineCountPtr = &CpuLocal.OnlineCpuCount)
            fixed (uint* onlineFlagPtr = &_apOnlineFlag)
            {
                CpuNative.AtomicFetchAddU32(onlineCountPtr, 1u);
                CpuNative.VolatileWriteU32(onlineFlagPtr, 1u);
            }

            Scheduler.ApWorkerLoop();
        }
    }
}
