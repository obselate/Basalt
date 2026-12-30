using System.Runtime.InteropServices;
using Basalt.Kernel.Memory;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Sched;
using Basalt.Kernel.Uefi;

namespace Basalt.Kernel.Arch.X86_64
{
    /// <summary>Coordinates ACPI MADT discovery, Local APIC setup, and INIT-SIPI-SIPI Application Processor bring-up.</summary>
    internal static unsafe class SmpBoot
    {
        /// <summary>CR0 Write Protect bit enforced on every AP (bit 16).</summary>
        private const ulong Cr0Wp = 1UL << 16;

        /// <summary>CR4 Physical Address Extension bit enforced on every AP (bit 5).</summary>
        private const ulong Cr4Pae = 1UL << 5;

        /// <summary>Synchronization flag set to 1 by each Application Processor once fully online in higher half.</summary>
        private static uint _apOnlineFlag;

        /// <summary>Tracks whether SMP initialization has already completed during this boot.</summary>
        internal static bool IsInitialized;

        /// <summary>Parses MADT, initializes BSP Local APIC and clocks, and brings all discovered APs online in higher half.</summary>
        /// <param name="memMapBuffer">Captured UEFI memory map buffer used to choose a safe low-memory startup page.</param>
        /// <param name="memMapSize">Valid byte size of <paramref name="memMapBuffer"/>.</param>
        /// <param name="descriptorSize">Byte stride of each <see cref="EfiMemoryDescriptor"/> entry.</param>
        /// <returns>True when MADT, Local APIC, and all discovered processors are online.</returns>
        internal static bool InitializeSmp(byte* memMapBuffer, nuint memMapSize, nuint descriptorSize)
        {
            if (IsInitialized)
            {
                return true;
            }
            if ((PageTables.Pml4Physical >> 32) != 0)
            {
                SerialCom1.WriteLine("[FAIL] Kernel PML4 physical address exceeds 4 GB AP bootstrap range");
                return false;
            }

            uint initialBspApicId = CpuLocal.GetCpuSlot(0u)->ApicId;
            if (!AcpiMadt.ParseFromRsdp(CpuIdFloor.RsdpPhysicalAddress, initialBspApicId))
            {
                Telemetry.Begin("smp", "acpi_madt", "fail");
                Telemetry.End();
                SerialCom1.WriteLine("[FAIL] ACPI XSDT/MADT parsing failed");
                return false;
            }
            AcpiFadtS5.ParseFromRsdp(CpuIdFloor.RsdpPhysicalAddress);

            LocalApic.InitializeBsp(AcpiMadt.LocalApicPhysAddr, AcpiMadt.PmTimerPort, AcpiMadt.PmTimerIs32Bit);
            uint bspApicId = LocalApic.ReadId();
            CpuLocal.GetCpuSlot(0u)->ApicId = bspApicId;
            AcpiMadt.SyncBspApicId(bspApicId);

            ulong truncated = AcpiMadt.TotalEnabledCpuCount > AcpiMadt.DiscoveredCpuCount ? 1UL : 0UL;
            Telemetry.Begin("smp", "acpi_madt", "pass");
            Telemetry.FieldDec("cpus", AcpiMadt.DiscoveredCpuCount);
            Telemetry.FieldDec("madt_total", AcpiMadt.TotalEnabledCpuCount);
            Telemetry.FieldDec("truncated", truncated);
            Telemetry.FieldHex("lapic", AcpiMadt.LocalApicPhysAddr);
            Telemetry.FieldHex("pm_port", AcpiMadt.PmTimerPort);
            Telemetry.End();

            Telemetry.Begin("smp", "lapic_timer", "pass");
            Telemetry.FieldDec("tsc_dl", LocalApic.UseTscDeadline ? 1UL : 0UL);
            Telemetry.FieldDec("x2apic", LocalApic.UseX2Apic ? 1UL : 0UL);
            Telemetry.FieldDec("tsc_hz", LocalApic.TscHz);
            Telemetry.FieldDec("cal_src", (ulong)LocalApic.CalibrationSource);
            Telemetry.End();

            SerialCom1.Write("[BASALT] ACPI MADT discovered ");
            SerialCom1.WriteDec(AcpiMadt.DiscoveredCpuCount);
            SerialCom1.Write(" CPUs (x2apic=");
            SerialCom1.WriteDec(LocalApic.UseX2Apic ? 1UL : 0UL);
            SerialCom1.Write(" tsc_dl=");
            SerialCom1.WriteDec(LocalApic.UseTscDeadline ? 1UL : 0UL);
            SerialCom1.WriteLine(")");

            if (AcpiMadt.DiscoveredCpuCount > 1u)
            {
                if (!CpuLocal.EnsureCapacityForCpus(AcpiMadt.DiscoveredCpuCount))
                {
                    Telemetry.Begin("smp", "smp_online", "fail");
                    Telemetry.FieldDec("online", CpuLocal.OnlineCpuCount);
                    Telemetry.FieldDec("discovered", AcpiMadt.DiscoveredCpuCount);
                    Telemetry.End();
                    SerialCom1.WriteLine("[FAIL] Dynamic per-CPU table allocation failed");
                    return false;
                }
                if (!BringUpAllAps(memMapBuffer, memMapSize, descriptorSize))
                {
                    Telemetry.Begin("smp", "smp_online", "fail");
                    Telemetry.FieldDec("online", CpuLocal.OnlineCpuCount);
                    Telemetry.FieldDec("discovered", AcpiMadt.DiscoveredCpuCount);
                    Telemetry.End();
                    return false;
                }
            }

            IsInitialized = true;

            Telemetry.Begin("smp", "smp_online", "pass");
            Telemetry.FieldDec("online", CpuLocal.OnlineCpuCount);
            Telemetry.FieldDec("discovered", AcpiMadt.DiscoveredCpuCount);
            Telemetry.FieldDec("madt_total", AcpiMadt.TotalEnabledCpuCount);
            Telemetry.FieldDec("truncated", truncated);
            Telemetry.FieldDec("cpu_frames", CpuLocal.AllocatedFrameCount);
            Telemetry.End();

            SerialCom1.Write("[BASALT] SMP online (cpus=");
            SerialCom1.WriteDec(CpuLocal.OnlineCpuCount);
            SerialCom1.Write(" cpu_frames=");
            SerialCom1.WriteDec(CpuLocal.AllocatedFrameCount);
            SerialCom1.WriteLine(")");
            return true;
        }

        /// <summary>Selects a 4 KB-aligned low-memory page in [0x8000, 0x9F000) for the real-mode AP startup trampoline (preferring Conventional Memory, falling back to reclaimable UEFI Loader/BootServices types).</summary>
        /// <param name="memMapBuffer">Captured UEFI memory map bytes.</param>
        /// <param name="memMapSize">Valid byte length of the memory map.</param>
        /// <param name="descriptorSize">Stride of each descriptor in bytes.</param>
        /// <returns>4 KB-aligned low physical address below 1 MB, or 0 if no usable page is available.</returns>
        internal static ulong SelectTrampolinePage(byte* memMapBuffer, nuint memMapSize, nuint descriptorSize)
        {
            if (memMapBuffer != null && descriptorSize >= (nuint)sizeof(EfiMemoryDescriptor))
            {
                nuint count = memMapSize / descriptorSize;
                for (int pass = 0; pass < 2; pass++)
                {
                    for (nuint i = 0; i < count; i++)
                    {
                        EfiMemoryDescriptor* d = (EfiMemoryDescriptor*)(memMapBuffer + (i * descriptorSize));
                        bool eligible = pass == 0
                            ? (d->Type == 7u)
                            : (d->Type >= 1u && d->Type <= 4u);
                        if (!eligible || d->NumberOfPages == 0)
                        {
                            continue;
                        }
                        ulong start = d->PhysicalStart;
                        ulong end = start + (d->NumberOfPages * PhysicalAllocator.Page4K);
                        ulong candidate = start < 0x8000UL ? 0x8000UL : ((start + 0xFFFUL) & ~0xFFFUL);
                        if (candidate >= 0x8000UL && candidate + PhysicalAllocator.Page4K <= 0x9F000UL && candidate + PhysicalAllocator.Page4K <= end)
                        {
                            return candidate;
                        }
                    }
                }
            }
            return 0UL;
        }

        /// <summary>Maps a temporary low-memory startup trampoline, starts every AP via INIT-SIPI-SIPI, restores memory, and clears PML4[0].</summary>
        /// <param name="memMapBuffer">Captured UEFI memory map bytes.</param>
        /// <param name="memMapSize">Valid byte length of the memory map.</param>
        /// <param name="descriptorSize">Stride of each descriptor in bytes.</param>
        /// <returns>True when every discovered AP signaled higher-half online completion.</returns>
        private static bool BringUpAllAps(byte* memMapBuffer, nuint memMapSize, nuint descriptorSize)
        {
            ulong trampPhys = SelectTrampolinePage(memMapBuffer, memMapSize, descriptorSize);
            if (trampPhys == 0)
            {
                SerialCom1.WriteLine("[FAIL] No conventional low-memory page in [0x8000, 0x70000] for AP trampoline");
                return false;
            }
            ulong trampLen = CpuNative.GetApTrampolineEnd() - CpuNative.GetApTrampolineStart();
            if (trampLen == 0 || trampLen > 0x0D00UL)
            {
                SerialCom1.WriteLine("[FAIL] AP trampoline size exceeds 0x0D00 bytes");
                return false;
            }

            ulong backupPhys = PhysicalAllocator.AllocZeroFrame4K();
            if (backupPhys == 0)
            {
                SerialCom1.WriteLine("[FAIL] Failed to allocate AP trampoline backup frame");
                return false;
            }

            byte* trampVirt = (byte*)PhysicalAllocator.PhysToVirt(trampPhys);
            byte* backupVirt = (byte*)PhysicalAllocator.PhysToVirt(backupPhys);
            for (int i = 0; i < 4096; i++)
            {
                backupVirt[i] = trampVirt[i];
                trampVirt[i] = 0;
            }

            byte* trampSrc = (byte*)CpuNative.GetApTrampolineStart();
            for (ulong i = 0; i < trampLen; i++)
            {
                trampVirt[i] = trampSrc[i];
            }

            ulong pm32Off = CpuNative.GetApTrampolinePm32Offset();
            ulong lm64Off = CpuNative.GetApTrampolineLm64Offset();
            byte* mbox = trampVirt + 0x0F00;

            *(ushort*)(mbox + 0x00) = 31;
            *(uint*)(mbox + 0x02) = (uint)(trampPhys + 0x0F20UL);

            *(uint*)(mbox + 0x08) = (uint)(trampPhys + pm32Off);
            *(ushort*)(mbox + 0x0C) = 0x0008;

            *(uint*)(mbox + 0x10) = (uint)(trampPhys + lm64Off);
            *(ushort*)(mbox + 0x14) = 0x0018;

            ulong* bootGdt = (ulong*)(mbox + 0x20);
            bootGdt[0] = 0x0000000000000000UL;
            bootGdt[1] = 0x00CF9B000000FFFFUL;
            bootGdt[2] = 0x00CF93000000FFFFUL;
            bootGdt[3] = 0x00AF9B000000FFFFUL;

            *(ulong*)(mbox + 0x40) = PageTables.Pml4Physical;
            ulong apEntryVirt = (ulong)(delegate* unmanaged<uint, void>)&ApEntry;
            if (apEntryVirt < PageTables.HigherHalfBase)
            {
                apEntryVirt += PageTables.HigherHalfBase;
            }
            *(ulong*)(mbox + 0x50) = apEntryVirt;
            ulong sanitizedApCr4 = Cr4Pae | CpuIdFloor.BuildEnabledCr4FeatureMask();
            *(ulong*)(mbox + 0x60) = sanitizedApCr4;
            *(ulong*)(mbox + 0x68) = CpuIdFloor.Xcr0Mask;

            PageTables.Split2MAndSet4K(PageTables.Pml4Physical, trampPhys, trampPhys, PageTables.PtePresent);
            KernelPlatform.FlushTlbGlobal();

            byte vectorPage = (byte)(trampPhys >> 12);
            bool allStarted = true;

            for (uint cpuId = 1u; cpuId < AcpiMadt.DiscoveredCpuCount; cpuId++)
            {
                uint apicId = AcpiMadt.GetApicId(cpuId);
                CpuLocal.PrepareApStacksAndSlot(cpuId, apicId, out ulong apSchedStackTop);

                *(ulong*)(mbox + 0x48) = apSchedStackTop;
                *(uint*)(mbox + 0x58) = cpuId;
                CpuNative.VolatileWriteU32((uint*)(mbox + 0x5C), 0u);
                fixed (uint* onlinePtr = &_apOnlineFlag)
                {
                    CpuNative.VolatileWriteU32(onlinePtr, 0u);
                }

                LocalApic.SendInitIpi(apicId);
                LocalApic.DelayMicroseconds(10_000UL);

                LocalApic.SendStartupIpi(apicId, vectorPage);
                if (!WaitForApOnline(500UL))
                {
                    if (CpuNative.VolatileReadU32((uint*)(mbox + 0x5C)) == 0u)
                    {
                        LocalApic.SendStartupIpi(apicId, vectorPage);
                    }
                    if (!WaitForApOnline(500_000UL))
                    {
                        SerialCom1.Write("[FAIL] AP failed to come online (cpu=");
                        SerialCom1.WriteDec(cpuId);
                        SerialCom1.Write(" apic=");
                        SerialCom1.WriteDec(apicId);
                        SerialCom1.WriteLine(")");
                        allStarted = false;
                        break;
                    }
                }
            }

            for (int i = 0; i < 4096; i++)
            {
                trampVirt[i] = backupVirt[i];
            }
            PhysicalAllocator.FreeFrame4K(backupPhys);
            PageTables.ReleaseLowerHalfIdentityMap();
            TlbShootdown.Shootdown(null, 0, fullFlush: true);

            return allStarted && CpuLocal.OnlineCpuCount == AcpiMadt.DiscoveredCpuCount;
        }

        /// <summary>Spins up to <paramref name="timeoutMicros"/> waiting for the booting AP to set <see cref="_apOnlineFlag"/>.</summary>
        /// <param name="timeoutMicros">Maximum wait time in microseconds.</param>
        /// <returns>True once the AP signaled higher-half readiness.</returns>
        private static bool WaitForApOnline(ulong timeoutMicros)
        {
            ulong hz = LocalApic.TscHz != 0 ? LocalApic.TscHz : 2_000_000_000UL;
            ulong maxTicks = (hz / 1_000_000UL) * timeoutMicros;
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

        /// <summary>Higher-half 64-bit C# entry point invoked by each Application Processor from the startup trampoline.</summary>
        /// <param name="cpuId">Logical processor identifier assigned by the BSP.</param>
        [UnmanagedCallersOnly]
        private static void ApEntry(uint cpuId)
        {
            ulong cr0 = CpuNative.ReadCr0();
            CpuNative.WriteCr0(cr0 | Cr0Wp);
            CpuNative.WriteMsr(PageTables.MsrPat, PageTables.PatMsrValue);

            ulong cr4 = Cr4Pae | CpuIdFloor.BuildEnabledCr4FeatureMask();
            CpuNative.WriteCr4(cr4);
            CpuIdFloor.EnableCurrentCoreXsave();
            CpuIdFloor.ConfigureCurrentCoreSpeculationControls();

            DescriptorTables.LoadSharedIdt();
            CpuLocal.ActivateAp(cpuId);
            LocalApic.EnableCurrentCore();
            ArchHal.ConfigureCurrentCoreAutonomousIdle();

            CpuLocalData* self = CpuLocal.Current();
            ulong rip = CpuNative.GetCurrentRip();
            ulong rsp = CpuNative.ReadRsp();
            if (self == null || self->CpuId != cpuId || (ulong)self < PageTables.HigherHalfBase ||
                rip < PageTables.HigherHalfBase || rsp < PageTables.HigherHalfBase)
            {
                KernelPlatform.Panic("AP higher-half or CpuLocal verification failed");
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
